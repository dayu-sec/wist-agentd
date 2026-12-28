//! Structured record sinks for local `warp-parse` style output.

use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::config::agent_config::{AgentConfig, LogsOutputSection};
use crate::telemetry::uplink_tls::{self, TcpTlsIdentity};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use wist_contracts::telemetry_record::{DataFrame, TelemetryRecord};
use wist_shared::fs::ensure_parent;

use crate::telemetry::metrics::samples::VmMetricLine;

pub(crate) trait RecordSink {
    async fn write_records(&mut self, records: &[TelemetryRecord]) -> RecordWrite;
}

/// 一批记录写到出口的结果：**按记录前缀**记账。
///
/// 为什么不是 `io::Result<()>`：慢对端（背压）下写停住时，前面的记录已经完整在线上；
/// 把它们也算成失败，调用方就会把整批落 spool 重放 —— 同一条日志投递两次，而且在下游
/// 持续背压时被反复放大（issue #55）。
#[derive(Debug)]
#[must_use = "忽略投递结果会静默丢掉没送达的记录（见 issue #55）"]
pub(crate) struct RecordWrite {
    delivered: usize,
    error: Option<io::Error>,
}

impl RecordWrite {
    pub(crate) fn complete(delivered: usize) -> Self {
        Self {
            delivered,
            error: None,
        }
    }

    pub(crate) fn partial(delivered: usize, error: io::Error) -> Self {
        Self {
            delivered,
            error: Some(error),
        }
    }

    /// 已经**完整**写到出口的记录数：`records[..delivered()]` 不必重发。
    pub(crate) fn delivered(&self) -> usize {
        self.delivered
    }

    /// 整批写完时 `None`。
    pub(crate) fn into_error(self) -> Option<io::Error> {
        self.error
    }
}

impl<T> RecordSink for &mut T
where
    T: RecordSink + ?Sized,
{
    async fn write_records(&mut self, records: &[TelemetryRecord]) -> RecordWrite {
        (**self).write_records(records).await
    }
}

/// 出口写失败的**标记**：把「写出口失败」与「读 / 解析失败」分开。
///
/// 为什么要一个专用类型：上层（daemon）要把两者归到不同失败类（出口失败 vs 处理失败），
/// 而靠错误**文本**嗅探是不行的 —— 文本是给人看的，会被改动。
#[derive(Debug)]
pub(crate) struct UplinkWriteError {
    detail: String,
}

impl std::fmt::Display for UplinkWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for UplinkWriteError {}

/// 把出口错误包成带标记的 `io::Error`。
///
/// **保留 `kind()`**：退避窗口的 `WouldBlock` 等语义不能丢（测试也钉着它）。
fn uplink_write_error(err: io::Error) -> io::Error {
    let detail = err.to_string();
    io::Error::new(err.kind(), UplinkWriteError { detail })
}

/// 若这个错误来自出口写入，取出它的可读原因（含目标地址）。
///
/// 供 daemon 把回放阶段的出口失败也归到出口失败类（而不是含混的「处理失败」）。
pub(crate) fn uplink_write_detail(err: &io::Error) -> Option<&str> {
    err.get_ref()?
        .downcast_ref::<UplinkWriteError>()
        .map(|marker| marker.detail.as_str())
}

#[derive(Debug)]
pub(crate) enum TelemetryRecordSink {
    File(FileRecordSink),
    Tcp(TcpRecordSink),
}

impl RecordSink for TelemetryRecordSink {
    async fn write_records(&mut self, records: &[TelemetryRecord]) -> RecordWrite {
        match self {
            Self::File(sink) => sink.write_records(records).await,
            Self::Tcp(sink) => sink.write_records(records).await,
        }
    }
}

/// sink 的**身份**：写到哪里 + 怎么分帧。
///
/// 两个 sink 身份相同即行为相同，因此可以在 tick 之间复用同一个实例 —— 连接与退避状态
/// 都挂在实例上（见 [`TcpRecordSink`]），复用的收益全在“保留这些状态”。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SinkIdentity {
    File {
        path: String,
    },
    Tcp {
        addr: String,
        /// 首选目标端口：托管模式启用 TLS 时优先走安全入口 `9443`；
        /// standalone / 非默认端口则保持配置或下发的端口。
        port: u16,
        /// 明文回退端口：仅托管模式过渡期有值（优先 `9443` 失败后回退旧入口 `9000`）。
        fallback_port: Option<u16>,
        framing: TcpFraming,
        tls: Option<Box<TcpTlsIdentity>>,
    },
}

impl SinkIdentity {
    /// 唯一构造点：`SinkIdentity` 与跨 tick 复用键都走这里，避免两处判定漂移。
    ///
    /// TCP 上送的分帧**不看配置**：固定 `len`。`line` 的帧边界是 `\n`，连接在帧中途断掉时
    /// （对端 RST、进程被杀、tick future 被取消）线上留下的是一条没有换行的前缀；接收端只要
    /// 在 EOF 上把残行当记录交付，数据面就会收到半条 JSON（issue #34、#43）。`len` 自带长度
    /// 前缀，半帧永远凑不齐。配置里的 `line` 仍然接受（升级不破坏旧配置），但会提示一次。
    /// 带 Agent 配置的构造入口：数据面 TLS 需要 `control_plane.trust_bundle` 与 `paths.state_dir`。
    ///
    /// `config = None` 只用于旧测试/无 TLS 场景，保持明文；托管模式的自动 TLS 由
    /// `config.control_plane.enabled` 决定（本地证书/信任锚是否可用在 `connector()` 建连时校验）。
    pub(crate) fn resolve_with_config(
        output: &LogsOutputSection,
        config: Option<&AgentConfig>,
    ) -> io::Result<Self> {
        match output.kind.as_str() {
            "file" => Ok(Self::File {
                path: output.file.path.clone(),
            }),
            "tcp" => {
                // 仍然解析一次：非法值要在建 sink 时就是一个显式错误（配置校验之外的第二道）。
                TcpFraming::parse(&output.tcp.framing)?;
                let tls = match config {
                    Some(config) => TcpTlsIdentity::resolve(config).map(Box::new),
                    None => None,
                };
                let configured_port = output.tcp.port;
                // 过渡期：托管模式优先安全入口 9443，失败再回退旧明文入口 9000。
                // 仅在网关下发默认端口（9000 / 已切到 9443）时映射；自定义端口视为显式，
                // 仍在原端口上走 TLS，不猜另一个端口。
                let (port, fallback_port) = match &tls {
                    Some(_)
                        if configured_port == UPLINK_LEGACY_PLAINTEXT_PORT
                            || configured_port == PREFERRED_TLS_UPLINK_PORT =>
                    {
                        (
                            PREFERRED_TLS_UPLINK_PORT,
                            Some(UPLINK_LEGACY_PLAINTEXT_PORT),
                        )
                    }
                    _ => (configured_port, None),
                };
                Ok(Self::Tcp {
                    addr: output.tcp.addr.clone(),
                    port,
                    fallback_port,
                    framing: TcpFraming::Len,
                    tls,
                })
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported telemetry output kind: {other}"),
            )),
        }
    }

    pub(crate) fn sink(&self) -> TelemetryRecordSink {
        match self {
            Self::File { path } => {
                TelemetryRecordSink::File(FileRecordSink::new(PathBuf::from(path)))
            }
            Self::Tcp {
                addr,
                port,
                fallback_port,
                framing,
                tls,
            } => {
                let sink = TcpRecordSink::new(addr.clone(), *port, *framing);
                let sink = match fallback_port {
                    Some(port) => sink.with_plaintext_fallback(addr.clone(), *port),
                    None => sink,
                };
                TelemetryRecordSink::Tcp(match tls {
                    Some(tls) => sink.with_tls(tls.as_ref().clone()),
                    None => sink,
                })
            }
        }
    }
}

impl TelemetryRecordSink {
    /// 上送一帧指标帧。指标走 TCP uplink，与日志复用同一连接、靠 ` METRICS:` 帧标记区分；
    /// 文件输出仅承载日志（本地调试），不承载指标，返回 Ok 跳过。
    pub(crate) async fn write_metrics(
        &mut self,
        envelope: &DataFrame,
        metrics: &VmMetricLine,
    ) -> io::Result<()> {
        match self {
            Self::File(_) => Ok(()),
            Self::Tcp(sink) => sink.write_metrics(envelope, metrics).await,
        }
    }

    /// 上送一帧事实帧（` OBSFACT:` 标记 + 契约对象 JSON）。
    ///
    /// 与指标**故意不同的一点**：文件输出下指标是静默跳过（本地调试不需要指标），事实则返回
    /// `Err` —— 「事实发不出去」是一个必须被看见的配置错误：数据面上行没开，网关就永远拿不到
    /// 事实（用途推断与资产清单全空），而这种故障在两侧都不显形。
    pub(crate) async fn write_fact(&mut self, envelope: &DataFrame, body: &[u8]) -> io::Result<()> {
        match self {
            Self::File(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fact frames need the data-plane TCP uplink; set [telemetry.logs.output] kind = \"tcp\"",
            )),
            Self::Tcp(sink) => sink.write_fact(envelope, body).await,
        }
    }

    /// 这条 sink 到底**能不能**承载事实帧。
    ///
    /// 事实帧只有数据面 TCP 一条通道；file sink 只承载日志（本地调试）。与 [`Self::write_fact`]
    /// 的 `Err` 不同，这个是给调用方在**发送前**判断用的：生效输出是 file（本机调试）时，
    /// 事实本就不该上送，也就不该走 `write_fact` 的 `Err` 分支 —— 否则正常状态会被报成故障。
    /// （`write_fact` 的 `Err` 保留，作为真正误配时的兜底。）
    pub(crate) fn carries_fact_frames(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    /// 上送一帧原文发现快照（` DSNAP:` 标记 + `ReportDiscoverySnapshot` JSON）。
    ///
    /// 与事实帧分开标记：原文快照体积大、消费者是 atlas 而非网关，不能让网关的
    /// `agent-facts` 通道误收。file sink 只承载日志，这里静默跳过（由调用方的
    /// `carries_discovery_frames()` 在发送前判断）。
    pub(crate) async fn write_discovery(
        &mut self,
        envelope: &DataFrame,
        body: &[u8],
    ) -> io::Result<()> {
        match self {
            Self::File(_) => Ok(()),
            Self::Tcp(sink) => sink.write_discovery(envelope, body).await,
        }
    }

    pub(crate) fn carries_discovery_frames(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    /// 上送一帧**调查报告**（` IVSREP: ` 标记 + `Report` JSON）。
    ///
    /// 为什么与事实/快照同一条闸：它是**控制类帧**（小、结构化、消费者是网关自己），
    /// 不是主机日志内容。file sink 只承载日志（本机调试），这里静默跳过 —— 由调用方的
    /// [`Self::carries_investigation_frames`] 在发送前判断（与事实帧同一套写法，
    /// 不让正常状态走 `Err` 被报成故障）。
    pub(crate) async fn write_investigation(
        &mut self,
        envelope: &DataFrame,
        body: &[u8],
    ) -> io::Result<()> {
        match self {
            Self::File(_) => Ok(()),
            Self::Tcp(sink) => sink.write_investigation(envelope, body).await,
        }
    }

    /// 一次性控制帧通道（报告 / 扩展事实）发完后的优雅关闭；持久日志/指标通道不调用。
    pub(crate) async fn close_gracefully(&mut self) {
        if let Self::Tcp(sink) = self {
            sink.close_gracefully().await;
        }
    }

    /// 这条 sink 能不能承载调查帧（只有数据面 TCP 能）。
    pub(crate) fn carries_investigation_frames(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    /// 上送一帧**流记录**（` FLOW: ` 标记 + `HostFlowRecord` JSON），
    /// 并如实报告能否安全重发（见 [`FlowFrameWrite`]）。
    ///
    /// 为什么单开标记：数据面按**标记**分 sink，流记录与日志/事实的保留期和消费者
    /// 都不同（窄、短时、量大；见设计文档 §5.2）。
    ///
    /// 为什么不能只返回 `Result`：调用方（重发队列）必须区分「一个字节都没出去」与
    /// 「可能写了半帧」—— 前者重发安全，后者重发会让下游重复计数。
    /// file sink 承载不了它，由调用方的 [`Self::carries_flow_frames`] 在发送前拦。
    pub(crate) async fn write_flow_measured(
        &mut self,
        envelope: &DataFrame,
        body: &[u8],
    ) -> FlowFrameWrite {
        match self {
            // 调用方已用 `carries_flow_frames` 拦过：走到这里说明状态不一致，如实报不可重发。
            Self::File(_) => FlowFrameWrite::NotSent(io::Error::new(
                io::ErrorKind::Unsupported,
                "FLOW frames need the data-plane TCP uplink",
            )),
            Self::Tcp(sink) => sink.write_flow_measured(envelope, body).await,
        }
    }

    /// 这条 sink 能不能承载流记录帧（只有数据面 TCP 能）。
    pub(crate) fn carries_flow_frames(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }
}

#[derive(Debug, Clone, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub(crate) struct FileRecordSink {
    path: PathBuf,
}

impl FileRecordSink {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl RecordSink for FileRecordSink {
    async fn write_records(&mut self, records: &[TelemetryRecord]) -> RecordWrite {
        if records.is_empty() {
            return RecordWrite::complete(0);
        }
        match self.write_records_inner(records).await {
            Ok(delivered) => RecordWrite::complete(delivered),
            Err((delivered, err)) => RecordWrite::partial(delivered, uplink_write_error(err)),
        }
    }
}

impl FileRecordSink {
    /// 逐条写，失败时返回**已经写完的条数**：调用方只需要补写剩下的，不必整批重发。
    async fn write_records_inner(
        &mut self,
        records: &[TelemetryRecord],
    ) -> Result<usize, (usize, io::Error)> {
        ensure_parent(&self.path).map_err(|err| (0, err))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
            .map_err(|err| (0, err))?;
        let mut delivered = 0usize;
        for record in records {
            let encoded =
                serde_json::to_vec(record).map_err(|err| (delivered, io::Error::other(err)))?;
            file.write_all(&encoded)
                .await
                .map_err(|err| (delivered, err))?;
            file.write_all(b"\n")
                .await
                .map_err(|err| (delivered, err))?;
            delivered += 1;
        }
        file.sync_all().await.map_err(|err| (delivered, err))?;
        Ok(delivered)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpFraming {
    /// `{帧}\n`。**只用于测试与协议兼容**：上送链路不再使用它。
    ///
    /// 帧边界是 `\n`，而 TCP 是字节流：连接在帧中途断掉时，线上留下的是一条没有
    /// 换行的前缀，接收端无法把它和「一条完整记录」区分开（见 `SinkIdentity::resolve_with_config`）。
    Line,
    /// `{字节长度} {帧}`。上送固定使用这一种：半帧凑不齐长度，接收端天然可以丢弃。
    Len,
}

impl TcpFraming {
    pub(crate) fn parse(raw: &str) -> io::Result<Self> {
        match raw {
            "line" => Ok(Self::Line),
            "len" => Ok(Self::Len),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported tcp framing: {raw}"),
            )),
        }
    }
}

/// TCP 连接超时：避免死网卡/黑洞地址让 tick 永久挂起。
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// 安全数据面入口的约定端口（wparse source `tcp_tls`）。
const PREFERRED_TLS_UPLINK_PORT: u16 = 9443;
/// 旧明文数据面入口的约定端口（wparse source `tcp_1`，过渡期保留）。
const UPLINK_LEGACY_PLAINTEXT_PORT: u16 = 9000;
/// 上送连接的空闲探测周期。
///
/// 原来不需要：连接每 tick 都重建，永远不会“老”。现在 sink 跨 tick 复用（见
/// `TelemetrySinkSlot`），一条连接会活几小时 —— 而它中间一旦被 NAT / 防火墙 /
/// 对端重启静默弄死，**本端第一次写仍会成功**（数据进了对端内核缓冲，甚至可能是
/// 已被 RST 的一个哑连接），要等下一次写才 EPIPE。开 kernel keepalive 就是把这个
/// “静默窗口”从无限缩短到分钟级：连接死了，写就会失败，于是落 spool 重放。
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// TCP 写超时窗口：判的是**没有进展**，不是整次写的时长。
///
/// 为什么必须是「无进展」而不是 `timeout(_, write_all)`：后者会把一个**慢但一直在推进**的
/// 连接当场取消，取消点落在任意字节上，于是线上留下半帧。上送固定 `len` 分帧，接收端在
/// EOF 上会把凑不齐长度的尾巴丢掉（不会产出半条记录），但那一帧也就丢了，只能等 spool
/// 重放；所以仍然不能随便取消。见 [`finish_in_background`]。
const TCP_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(5);
/// 单次 payload 写（一条连接上的一次写单元）的**总时长**上限。
///
/// 只判「无进展」还不够：对端每 4.9 秒滴 1 字节也能让无进展窗口永不触发，而主循环是
/// **串行**的 —— 卡住等于不采集、不上报、不看控制面。3 秒一拍，一次写超过这个上限本身
/// 就是故障现场：交给后台收尾，本轮按失败落 spool（数据不会丢，重放会补上）。
const TCP_WRITE_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
/// 写停住后，「把剩下的半帧写完」的上限。
///
/// 只保「不留半帧」，不保「很快」，而且**只用于不落 spool 的控制类帧**：那些帧没有第二次
/// 机会。记录帧会落 spool 重放，停住时直接放弃尾巴（见 [`StallTail`]）。
const TCP_WRITE_FINISH_TIMEOUT: Duration = Duration::from_secs(60);
/// 一次性控制帧通道的优雅关闭上限：flush + shutdown 后等对端关闭读侧的时间。
const TCP_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
/// 退避初始时长与上限（失败翻倍；整段写成功才重置为初始值）。
const TCP_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const TCP_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// 给上送连接开 kernel keepalive（理由见 [`TCP_KEEPALIVE_IDLE`]）。
///
/// 只设空闲时长与探测间隔，不设重试次数：各平台默认值足够，而 `with_retries`
/// 在非 Linux 上会被默默忽略——写一个“看起来生效但没生效”的参数比不写更坏。
///
/// 失败不影响功能（拿不到 keepalive 只是回到「靠 write 发现死连接」），所以要看得见。
fn enable_keepalive(stream: &TcpStream) {
    let socket = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    if let Err(err) = socket.set_tcp_keepalive(&keepalive) {
        log::warn!("event=UplinkKeepaliveUnavailable detail=\"{err}\"");
    }
}

/// 上送连接：明文 TCP 或 TLS(mTLS) 包装。
///
/// TLS 只改变传输层；`write_payload_bytes` / `finish_in_background` 仍按
/// `AsyncWrite` 逐字节写出，分帧与 spool 语义不变。
enum UplinkStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl UplinkStream {
    #[cfg(test)]
    fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => stream.get_ref().0,
        }
    }
}

impl std::fmt::Debug for UplinkStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("Plain(TcpStream)"),
            Self::Tls(_) => f.write_str("Tls(TlsStream<TcpStream>)"),
        }
    }
}

impl AsyncRead for UplinkStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UplinkStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub(crate) struct TcpRecordSink {
    /// 首选目标地址（TLS 启用时是安全入口）。
    target_addr: String,
    /// 明文回退地址（仅托管模式过渡期有值）。
    fallback_addr: Option<String>,
    /// 当前连接实际落在哪个地址上；`None` = 未连接 / 首选地址。
    active_addr: Option<String>,
    framing: TcpFraming,
    tls: Option<Box<TcpTlsIdentity>>,
    stream: Option<UplinkStream>,
    /// 退避窗口内不允许再尝试连接的时间点（指数退避）。
    next_attempt_at: Option<Instant>,
    /// 当前退避时长：**写失败**翻倍、整段写成功才重置为初始值。
    ///
    /// 为什么不是 connect 成功就重置：背压事故的形态正是「连接能建、写不出去」（下游端口
    /// 可连、读得极慢）。那样重置会让退避永远停在第二个档位，等于没有退避（issue #55）。
    backoff: Duration,
}

impl TcpRecordSink {
    pub(crate) fn new(addr: String, port: u16, framing: TcpFraming) -> Self {
        Self {
            target_addr: format!("{addr}:{port}"),
            fallback_addr: None,
            active_addr: None,
            framing,
            tls: None,
            stream: None,
            next_attempt_at: None,
            backoff: TCP_BACKOFF_INITIAL,
        }
    }

    /// 启用数据面 TLS/mTLS：下次建连时先按给定身份握手。
    /// 失败时是否回退明文由 [`Self::with_plaintext_fallback`] 显式决定。
    pub(crate) fn with_tls(mut self, tls: TcpTlsIdentity) -> Self {
        self.tls = Some(Box::new(tls));
        self
    }

    /// 过渡期：TLS 建连失败时回退到给定明文地址（wparse `tcp_1:9000`）。
    ///
    /// 仅在网关下发默认端口时由 [`SinkIdentity::resolve_with_config`] 设置；
    /// 回退会打一条告警，连接复用期间不会反复重试 9443，直到当前连接失败。
    pub(crate) fn with_plaintext_fallback(mut self, addr: String, port: u16) -> Self {
        self.fallback_addr = Some(format!("{addr}:{port}"));
        self
    }

    fn in_backoff(&self) -> bool {
        self.next_attempt_at.is_some_and(|at| Instant::now() < at)
    }

    fn schedule_backoff(&mut self) {
        self.backoff = self.backoff.saturating_mul(2).min(TCP_BACKOFF_MAX);
        self.next_attempt_at = Some(Instant::now() + self.backoff);
    }

    /// 给出口错误挂上**目标地址**。
    ///
    /// 为什么必须挂：目标现在由控制面下发（见 `agent-uplink-authorization.md`），填错是常见故障；
    /// 而 OS 的 "Connection refused (os error 61)" 只说“连不上”，不说“连谁”——
    /// 运维看到第一行必须能知道是哪个 `host:port`。
    fn tag_target(&self, err: io::Error) -> io::Error {
        let target = self.active_addr.as_deref().unwrap_or(&self.target_addr);
        io::Error::new(err.kind(), format!("{target}: {err}"))
    }

    fn backoff_error(&self) -> io::Error {
        self.tag_target(io::Error::new(
            io::ErrorKind::WouldBlock,
            "tcp uplink in backoff",
        ))
    }

    async fn connect_plain(&self, addr: &str) -> io::Result<UplinkStream> {
        match timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                enable_keepalive(&stream);
                Ok(UplinkStream::Plain(stream))
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tcp connect timed out",
            )),
        }
    }

    async fn connect_tls(&self, tls: &TcpTlsIdentity) -> io::Result<UplinkStream> {
        let (connector, server_name) = tls.connector()?;
        let attempt = async {
            let stream = TcpStream::connect(&self.target_addr).await?;
            enable_keepalive(&stream);
            connector.connect(server_name, stream).await.map_err(|err| {
                io::Error::new(err.kind(), uplink_tls::describe_handshake_error(&err))
            })
        };
        // 连接 + 握手共用一个上限：两者都在串行的主循环里，不能无限等。
        match timeout(TCP_CONNECT_TIMEOUT, attempt).await {
            Ok(Ok(stream)) => {
                log::info!(
                    "event=UplinkTlsConnected target={} server_name={}",
                    self.target_addr,
                    tls.server_name
                );
                Ok(UplinkStream::Tls(Box::new(stream)))
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tcp connect / tls handshake timed out",
            )),
        }
    }

    /// 确保连接可用：无连接则先 connect（带超时）；退避窗口内直接失败交给 spool。
    ///
    /// 托管模式过渡期：先 TLS 连安全入口；失败且配置了明文回退时，再连旧入口。
    /// 两条都失败才进入退避。
    async fn ensure_connected(&mut self) -> io::Result<()> {
        if self.stream.is_some() {
            return Ok(());
        }
        if self.in_backoff() {
            return Err(self.backoff_error());
        }
        let connected: io::Result<(UplinkStream, Option<String>)> = if let Some(tls) =
            self.tls.as_deref()
        {
            match self.connect_tls(tls).await {
                Ok(stream) => Ok((stream, None)),
                Err(primary_err) => match self.fallback_addr.as_deref() {
                    Some(fallback) => {
                        log::warn!(
                            "event=UplinkTlsFallbackPlaintext primary={} fallback={} reason=\"{}\"",
                            self.target_addr,
                            fallback,
                            primary_err
                        );
                        match self.connect_plain(fallback).await {
                            Ok(stream) => Ok((stream, Some(fallback.to_string()))),
                            Err(fallback_err) => Err(io::Error::new(
                                fallback_err.kind(),
                                format!(
                                    "tls {} failed: {}; plaintext fallback {} failed: {}",
                                    self.target_addr, primary_err, fallback, fallback_err
                                ),
                            )),
                        }
                    }
                    None => Err(primary_err),
                },
            }
        } else {
            self.connect_plain(&self.target_addr)
                .await
                .map(|stream| (stream, None))
        };
        match connected {
            Ok((stream, active)) => {
                self.stream = Some(stream);
                self.active_addr = active;
                // 只清窗口，**不动退避**：能连上不等于对端在收，退避的复位在
                // `write_payload` 整段写成功那一支。
                self.next_attempt_at = None;
                Ok(())
            }
            Err(err) => {
                self.schedule_backoff();
                self.active_addr = None;
                Err(if self.tls.is_some() && self.fallback_addr.is_some() {
                    err
                } else {
                    self.tag_target(err)
                })
            }
        }
    }

    /// 写一段已分帧的字节；失败时丢掉连接并进入指数退避，下次重连。
    ///
    /// `tail` 决定写停住后线上那条尾巴怎么处理：记录帧会落 spool 重放，所以直接放弃；
    /// 不落 spool 的控制类帧才需要后台补完（见 [`StallTail`]）。
    async fn write_payload(&mut self, payload: &[u8], tail: StallTail) -> PayloadOutcome {
        if let Err(err) = self.ensure_connected().await {
            // 连接没建起来：一个字节都没出去，**整批可以安全重试**。
            // 不能报成 `unknown`（那在流记录侧等于「可能已经写了半帧」只能丢）。
            return PayloadOutcome::not_sent(err);
        }
        let mut stream = self.stream.take().expect("connected");
        match write_payload_bytes(
            &mut stream,
            payload,
            TCP_WRITE_STALL_TIMEOUT,
            TCP_WRITE_TOTAL_TIMEOUT,
        )
        .await
        {
            PayloadWrite::Complete => {
                // 整段写成功才是「对端真的在收」—— 退避只在这里复位。
                //
                // 已知局限：指标 / 事实这类**小帧**即使对端不读也能塞进发送缓冲，
                // 它们的成功会把这个共享 sink 的退避拉回初始值，从而部分减弱背压时的退避
                // 保护。代价仅限重试节奏；真正止血的是 spool 游标（不重发已送达部分），
                // 所以这里不引入“成功了多少字节才算健康”的启发式。
                self.backoff = TCP_BACKOFF_INITIAL;
                self.stream = Some(stream);
                PayloadOutcome::complete(payload.len())
            }
            PayloadWrite::Failed(err) => {
                self.schedule_backoff();
                // 连接已坏：错误前出去多少字节**不可知**，只能当作一条都没写出去（宁重不丢）。
                let tagged = self.tag_target(err);
                self.active_addr = None;
                PayloadOutcome::unknown(tagged)
            }
            PayloadWrite::Stalled { written } => {
                self.schedule_backoff();
                if tail == StallTail::Finish && should_finish_in_background(written, payload.len())
                {
                    // 线上已经有半帧：交给后台把剩余字节写完再关。绝不在这里直接关。
                    finish_in_background(stream, payload[written..].to_vec());
                }
                // 其余情况（`written == 0`，或记录帧选择放弃尾巴）直接关：
                // 一个字节都没出去是干净的；`len` 分帧下半帧会被接收端丢掉，数据由 spool 兜住。
                let tagged = self.tag_target(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tcp write stalled (no progress)",
                ));
                self.active_addr = None;
                PayloadOutcome::stalled(written, tagged)
            }
        }
    }

    /// 写一帧**不落 spool** 的帧：停住时补完尾巴，丢一帧就没有第二次。
    async fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        let payload = build_payload_bytes(frame, self.framing);
        match self.write_payload(&payload, StallTail::Finish).await.error {
            None => Ok(()),
            Some(err) => Err(err),
        }
    }

    /// 一次性控制帧通道的优雅收尾：flush + shutdown（TLS 发 close_notify / TCP 发 FIN）后，
    /// 读到对端关闭（或超时）再释放连接。
    ///
    /// 为什么不能直接 drop：报告等帧可能几十 KB，写进 socket 缓冲后立刻 close，对端还没读完
    /// 就可能收到 RST（TLS 客户端本地还有未读的会话票据，直接 close 会触发 RST），`len` 分帧
    /// 的整帧被对端丢弃且无日志 —— 页面表现为「报告已回传但报告列表没有」。
    pub(crate) async fn close_gracefully(&mut self) {
        let Some(mut stream) = self.stream.take() else {
            self.active_addr = None;
            return;
        };
        self.active_addr = None;
        let _ = timeout(TCP_CLOSE_DRAIN_TIMEOUT, async {
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            let mut sink = [0u8; 256];
            loop {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await;
    }

    /// 写入一帧指标帧（` METRICS: ` 标记 + 结构化 JSON 正文）。
    pub(crate) async fn write_metrics(
        &mut self,
        envelope: &DataFrame,
        metrics: &VmMetricLine,
    ) -> io::Result<()> {
        let frame = build_metrics_frame(envelope, metrics)?;
        self.write_frame(&frame).await
    }

    /// 写入一帧事实帧（` OBSFACT: ` 标记 + 契约对象 JSON 正文）。
    pub(crate) async fn write_fact(&mut self, envelope: &DataFrame, body: &[u8]) -> io::Result<()> {
        let frame = build_fact_frame(envelope, body)?;
        self.write_frame(&frame).await
    }

    /// 写入一帧原文发现快照（` DSNAP: ` 标记 + 契约对象 JSON 正文）。
    pub(crate) async fn write_discovery(
        &mut self,
        envelope: &DataFrame,
        body: &[u8],
    ) -> io::Result<()> {
        let frame = build_discovery_frame(envelope, body)?;
        self.write_frame(&frame).await
    }

    /// 写入一帧调查报告（` IVSREP: ` 标记 + `Report` JSON 正文）。
    pub(crate) async fn write_investigation(
        &mut self,
        envelope: &DataFrame,
        body: &[u8],
    ) -> io::Result<()> {
        let frame = build_investigation_frame(envelope, body)?;
        self.write_frame(&frame).await
    }

    /// 写入一帧流记录，并如实区分三种结果 —— 这是「能不能重发」的唯一依据。
    ///
    /// 为什么不能只返回 `Result`：重发要求「上一次一定没写出去」。同一条错误类型里，
    /// 连接没建起来（零字节）与写到一半超时（可能已有半帧在线）的处置正好相反 ——
    /// 前者重发是安全的，后者重发会让下游按 `COUNT(*)` 重复计数。
    pub(crate) async fn write_flow_measured(
        &mut self,
        envelope: &DataFrame,
        body: &[u8],
    ) -> FlowFrameWrite {
        let frame = match build_flow_frame(envelope, body) {
            Ok(frame) => frame,
            // 编不出帧：一个字节都没出去。但重发也不会变好，调用方按「不可重发」处理即可。
            Err(err) => return FlowFrameWrite::NotSent(err),
        };
        let payload = build_payload_bytes(&frame, self.framing);
        let outcome = self.write_payload(&payload, StallTail::Finish).await;
        match (outcome.error, outcome.delivered_bytes) {
            (None, _) => FlowFrameWrite::Complete,
            (Some(err), Some(0)) => FlowFrameWrite::NotSent(err),
            // `None`（连接坏了，写了多少不可知）与 `Some(n>0)` 同罪：都不能重发。
            (Some(err), _) => FlowFrameWrite::Partial(err),
        }
    }

    /// 测试用：缩短退避窗口，避免真实等待默认的 1s。
    #[cfg(test)]
    fn with_backoff(mut self, initial: Duration) -> Self {
        self.backoff = initial;
        self
    }

    /// 测试用：当前连接上的 `SO_KEEPALIVE`。没连接时为 `None`。
    ///
    /// 需要这个缝隙是因为 keepalive 只能在**真连上**之后才能回答——
    /// 单测 `enable_keepalive` 本身盖不住“`ensure_connected` 到底调没调它”。
    #[cfg(test)]
    fn stream_keepalive(&self) -> Option<bool> {
        let stream = self.stream.as_ref()?;
        socket2::SockRef::from(stream.tcp()).keepalive().ok()
    }
}

impl RecordSink for TcpRecordSink {
    async fn write_records(&mut self, records: &[TelemetryRecord]) -> RecordWrite {
        if records.is_empty() {
            return RecordWrite::complete(0);
        }

        let (payload, frame_ends) = match build_records_payload(records, self.framing) {
            Ok(built) => built,
            Err(err) => return RecordWrite::partial(0, uplink_write_error(err)),
        };

        // 记录帧会落 spool 重放：停住时直接放弃半帧（`len` 下接收端会丢弃它），
        // 比「后台补完 + 整批重放」造成的双投好（issue #55）。
        // `line` 分帧没有长度前缀，残尾会被当成一条记录，所以那种情况仍按旧行为补完，
        // 且不按前缀记账（补完的那部分马上会被重放一遍）。
        let tail = match self.framing {
            TcpFraming::Len => StallTail::Abandon,
            TcpFraming::Line => StallTail::Finish,
        };
        let outcome = self.write_payload(&payload, tail).await;
        match outcome.error {
            None => RecordWrite::complete(records.len()),
            Some(err) => {
                let delivered =
                    delivered_records(&frame_ends, outcome.delivered_bytes, self.framing);
                RecordWrite::partial(delivered, uplink_write_error(err))
            }
        }
    }
}

/// 把一批记录拼成**一个** payload，并记下每一帧的结束偏移。
///
/// 结束偏移是「停住时知道哪几条已经完整送达」的唯一依据：帧是串行写出的，
/// 落在第 k 个结束偏移之前的字节，就是前 k 条记录的完整帧。
fn build_records_payload(
    records: &[TelemetryRecord],
    framing: TcpFraming,
) -> io::Result<(Vec<u8>, Vec<usize>)> {
    let mut payload = Vec::new();
    let mut frame_ends = Vec::with_capacity(records.len());
    for record in records {
        let frame = build_record_frame(record)?;
        payload.extend_from_slice(&build_payload_bytes(&frame, framing));
        frame_ends.push(payload.len());
    }
    Ok((payload, frame_ends))
}

/// 已经完整写到出口的记录数。
///
/// `written == None` = 不可知（连接坏了）：只能当作一条都没写出去 —— 宁重不丢。
fn delivered_records(frame_ends: &[usize], written: Option<usize>, framing: TcpFraming) -> usize {
    let Some(written) = written else {
        return 0;
    };
    if framing == TcpFraming::Line {
        // `line` 下停住的残尾会被后台补完、当场送达；按前缀记账会让它再被重放一次。
        return 0;
    }
    frame_ends.partition_point(|end| *end <= written)
}

/// 一帧流记录的一次写出结果。
///
/// 只有三种结果，因为重发判定只需要一个事实：**线上有没有可能已经有这帧的一部分**。
#[derive(Debug)]
pub(crate) enum FlowFrameWrite {
    /// 整帧写完（含分帧前缀）。
    Complete,
    /// 一个字节都没出去：整帧可以原样重发，不会重复。
    NotSent(io::Error),
    /// 可能已经写了半帧（或写了多少不可知）：不能重发，只能丢。
    ///
    /// 重发会让下游把它当成两条（`flow_peer_stat` 是 `COUNT(*)`，不做 `seq` 去重）。
    Partial(io::Error),
}

/// 写停住后怎么处理线上那条尾巴。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StallTail {
    /// 把剩余字节写完再关（见 [`finish_in_background`]）。
    ///
    /// 用于**不落 spool** 的控制类帧（指标 / 事实 / 快照 / 调查 / 流）：丢一帧就没有第二次。
    Finish,
    /// 直接关连接，让接收端按分帧规则丢掉尾巴。
    ///
    /// 只用于**会落 spool 重放**的记录帧：放弃的只是那一条，重放会补上；而补完会让它
    /// 当场送达一次、重放再送达一次（issue #55）。
    Abandon,
}

/// 一次 payload 写的结局。
#[derive(Debug)]
enum PayloadWrite {
    /// 全部写入（含下层的 flush）。
    Complete,
    /// 我们不再等了（`stall` 窗口内无进展，或总时长用尽）；`written` 字节已经在线上。
    Stalled { written: usize },
    /// 连接出错；出错前可能已有部分字节在线上，而错误后的连接已不可再写。
    ///
    /// 这种残尾**没法在本端收尾**（socket 已经坏了）；`len` 分帧下接收端会把它丢掉，
    /// 不会变成半条记录。数据本身由 spool 兜住，这里只是如实区分「我们主动不等了」与
    /// 「链路断了」。
    Failed(io::Error),
}

/// [`TcpRecordSink::write_payload`] 的返回：把「写到哪儿了」与「怎么错的」分开。
#[derive(Debug)]
struct PayloadOutcome {
    /// 完整写出的字节数；`None` = 不可知（连接坏了）。
    delivered_bytes: Option<usize>,
    error: Option<io::Error>,
}

impl PayloadOutcome {
    fn complete(delivered_bytes: usize) -> Self {
        Self {
            delivered_bytes: Some(delivered_bytes),
            error: None,
        }
    }

    fn stalled(written: usize, error: io::Error) -> Self {
        Self {
            delivered_bytes: Some(written),
            error: Some(error),
        }
    }

    fn unknown(error: io::Error) -> Self {
        Self {
            delivered_bytes: None,
            error: Some(error),
        }
    }

    /// 一定没写过任何字节的失败（连接未建立 / 在退避期）。
    fn not_sent(error: io::Error) -> Self {
        Self {
            delivered_bytes: Some(0),
            error: Some(error),
        }
    }
}

/// 写停住后是否需要把剩余字节交给后台补完。
///
/// 只有「已经出去了一部分、但还没写完」才需要；`written == 0` 时线上没有半帧，
/// 直接关连接是干净的。
fn should_finish_in_background(written: usize, total: usize) -> bool {
    written > 0 && written < total
}

/// 把 `payload` 写进 `stream`：`stall` 管「多久没进展就算停住」，`total` 管「这次写最多占多久」。
///
/// 两个上限都要：只有 `stall` 时，对端慢慢滴数据可以无限拖住串行的主循环；
/// 只有 `total` 时，慢但对端一直在推进的连接会被误杀（就是本 issue 的半帧来源）。
///
/// 逐次 `write`（而不是 `write_all`）是为了在停住时**知道已经出去了多少字节** ——
/// 收尾只需要写剩下的部分，不必重发、也不会把重复的字节拼进帧里。
async fn write_payload_bytes<S>(
    stream: &mut S,
    payload: &[u8],
    stall: Duration,
    total: Duration,
) -> PayloadWrite
where
    S: AsyncWrite + Unpin,
{
    let deadline = Instant::now() + total;
    let mut written = 0usize;
    while written < payload.len() {
        let now = Instant::now();
        if now >= deadline {
            return PayloadWrite::Stalled { written };
        }
        let window = stall.min(deadline - now);
        match timeout(window, stream.write(&payload[written..])).await {
            Ok(Ok(0)) => {
                return PayloadWrite::Failed(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "tcp write accepted zero bytes",
                ));
            }
            Ok(Ok(written_now)) => written += written_now,
            Ok(Err(err)) => return PayloadWrite::Failed(err),
            Err(_) => return PayloadWrite::Stalled { written },
        }
    }
    match stream.flush().await {
        Ok(()) => PayloadWrite::Complete,
        Err(err) => PayloadWrite::Failed(err),
    }
}

/// 把「已经写了半截」的剩余字节写完再关连接。
///
/// 只用于 [`StallTail::Finish`]（不落 spool 的控制类帧）：那些帧没有第二次机会，
/// 写完才能当场送达。记录帧走 [`StallTail::Abandon`] —— 它们会落 spool 重放，
/// 补完反而会让同一批数据投递两次（issue #55）。
///
/// 为什么放后台而不是这里 await：这一轮已经失败，但半帧不能就这么留在线上；
/// 进度等不起，收尾可以慢慢来。
///
/// 剩余字节写不完（对端真的死了）时只能如实告警：那种情况下没有数据面侧能做的事。
fn finish_in_background<S>(mut stream: S, rest: Vec<u8>)
where
    S: AsyncWrite + Send + Unpin + 'static,
{
    // 拿不到 runtime（进程正在退出）时不 spawn：`tokio::spawn` 在无上下文时会 panic，
    // 而这条路径本身就是「尽力而为」，宁可留下半帧也不能让收尾把进程带崩。
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::warn!("uplink: no runtime available to finish a stalled frame");
        return;
    };
    handle.spawn(async move {
        match timeout(TCP_WRITE_FINISH_TIMEOUT, stream.write_all(&rest)).await {
            Ok(Ok(())) => {
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
            Ok(Err(err)) => log::warn!(
                "uplink: failed to finish a stalled frame; the peer may see a truncated tail: {err}"
            ),
            Err(_) => log::warn!(
                "uplink: gave up finishing a stalled frame after {}s; the peer may see a truncated tail",
                TCP_WRITE_FINISH_TIMEOUT.as_secs()
            ),
        }
    });
}

/// TCP 上送帧：结构化信封（不含原文）与 `LOGRAW:` 原始行分离，避免把 raw 塞进 JSON。
///
/// `{envelope} LOGRAW: <body>`，其中 envelope 承载通用字段（`schema`/`agent`/`ts`/`seq`，短名）
/// 与**来源身份**（`family`/`unit`、`container`、k8s 的 `namespace`/`pod_name`/`log_path` 等）；
/// body 保持原文、不转义，供数据面审计核对与回放。内部路由用的细节（`input`/偏移）不进帧。
fn build_record_frame(record: &TelemetryRecord) -> io::Result<Vec<u8>> {
    let envelope = DataFrame::from(record);
    let mut frame = serde_json::to_vec(&envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    // LOGRAW: 后跟一个空格分隔帧标记与原文，保证原文从正文首字符开始、不带标记前缀。
    frame.extend_from_slice(b" LOGRAW: ");
    frame.extend_from_slice(record.body.as_bytes());
    Ok(frame)
}

/// TCP 指标帧：与日志帧共用 `DataFrame` 信封，但帧标记为 ` METRICS: `，正文是 VM JSON line。
///
/// `{envelope} METRICS: {"metric":{...},"value":<number>}`；信封 `seq` 参与 `(agent, seq)` 去重/查缺。
fn build_metrics_frame(envelope: &DataFrame, metrics: &VmMetricLine) -> io::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    frame.extend_from_slice(b" METRICS: ");
    let body = serde_json::to_vec(metrics)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// TCP 事实帧：与日志/指标共用 `DataFrame` 信封，帧标记为 ` OBSFACT: `，正文是**契约对象原样**
/// （`ReportAgentFactSummary` 的 JSON 字节）。
///
/// 为什么正文由调用方给字节、不在这里重建：它必须与 `wist-contracts` 的类型表达同一件事，
/// 而「谁负责构造契约对象」只应有一处（daemon 侧）。这里只做分帧 —— 与指标帧同一个道理，
/// 只是指标那侧顺手把序列化也放进来了。
fn build_fact_frame(envelope: &DataFrame, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    frame.extend_from_slice(b" OBSFACT: ");
    frame.extend_from_slice(body);
    Ok(frame)
}

/// TCP 原文发现快照帧：与事实帧同构，但帧标记为 ` DSNAP: `，正文是
/// `ReportDiscoverySnapshot`（`kind = report_discovery_snapshot`）的 JSON。
fn build_discovery_frame(envelope: &DataFrame, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    frame.extend_from_slice(b" DSNAP: ");
    frame.extend_from_slice(body);
    Ok(frame)
}

/// TCP 调查报告帧：与事实/快照帧同构，但帧标记为 ` IVSREP: `（investigation report），
/// 正文是 `wist-agentd investigate` 的 `Report` JSON（含 `command_id`，与控制面 ack 关联）。
///
/// 为什么单开一个标记而不是复用 `OBSFACT`：两者的**消费者与保留策略不同** —— 事实是资产
/// 清单的原料（可长期留），调查是某次提问的证据（含路径/文件名，通常短期保留）。
/// 混在一个标记里，数据面只能用同一条 sink 规则，等于把两者的保留期与可见性绑死。
fn build_investigation_frame(envelope: &DataFrame, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    frame.extend_from_slice(b" IVSREP: ");
    frame.extend_from_slice(body);
    Ok(frame)
}

/// TCP 流记录帧：与事实/快照帧同构，但帧标记为 ` FLOW: `（host flow record），
/// 正文是一条窗口记录，版本闸门看采集面：`host_flow/v1`（公网面）或 `nic_flow/v1`（全流量面）。
///
/// 为什么不蹭 `LOGRAW`：`LOGRAW` 的正文是「原文、不转义」，要走各采集面的 WPL + raw_log
/// 兜底 —— 流记录会变成“日志”，占日志保留期且抽不出五元组；为什么不蹭 `METRICS`：
/// 那是 VM 单样本 `{metric,values,timestamps}`，进指标存储，不是事件。
fn build_flow_frame(envelope: &DataFrame, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    frame.extend_from_slice(b" FLOW: ");
    frame.extend_from_slice(body);
    Ok(frame)
}

fn build_payload_bytes(data: &[u8], framing: TcpFraming) -> Vec<u8> {
    match framing {
        TcpFraming::Line => {
            if data.last() == Some(&b'\n') {
                data.to_vec()
            } else {
                let mut buf = Vec::with_capacity(data.len() + 1);
                buf.extend_from_slice(data);
                buf.push(b'\n');
                buf
            }
        }
        TcpFraming::Len => {
            let mut buf = Vec::with_capacity(16 + data.len());
            buf.extend_from_slice(data.len().to_string().as_bytes());
            buf.push(b' ');
            buf.extend_from_slice(data);
            buf
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::Instant;

    use super::{
        FileRecordSink, RecordSink, SinkIdentity, TCP_BACKOFF_INITIAL, TCP_BACKOFF_MAX, TcpFraming,
        TcpRecordSink, build_payload_bytes,
    };

    use crate::config::agent_config::{
        AgentConfig, AgentSection, ControlPlaneSection, ExecutionSection, LogsTcpOutputSection,
        PathsSection,
    };
    use crate::telemetry::metrics::samples::{VmMetricLabels, VmMetricLine};
    use crate::telemetry::uplink_tls::{TcpTlsIdentity, test_pki};
    use crate::telemetry::warp_parse::LogsOutputSection;
    use wist_contracts::telemetry_record::{DataFrame, TelemetryRecord};

    fn record(body: &str) -> TelemetryRecord {
        TelemetryRecord::new_log(
            "agent-a".to_string(),
            "2026-04-14T00:00:00Z".to_string(),
            "input-a".to_string(),
            "/tmp/app.log".to_string(),
            body.to_string(),
            0,
            body.len() as u64,
            0,
        )
    }

    fn temp_file(name: &str) -> std::path::PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        std::env::temp_dir().join(format!("wist-agentd-warp-parse-{name}-{suffix}.ndjson"))
    }

    /// 一批记录整批写完（`RecordWrite` 不是 `Result`，用不了 `.expect`）。
    fn assert_complete(outcome: super::RecordWrite, expected: usize) {
        assert_eq!(outcome.delivered(), expected, "整批都该送达");
        assert!(outcome.into_error().is_none(), "整批写完不该带错误");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn file_record_sink_writes_ndjson() {
        let path = temp_file("file-sink");
        let mut sink = FileRecordSink::new(path.clone());

        assert_complete(sink.write_records(&[record("a"), record("b")]).await, 2);

        let written = fs::read_to_string(&path).expect("read output");
        assert!(written.contains("\"body\":\"a\""));
        assert!(written.contains("\"body\":\"b\""));
        fs::remove_file(path).ok();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_record_sink_sends_envelope_and_raw_frame() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind listener: {err}"),
        };
        let port = listener.local_addr().expect("listener addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            let n = socket.read(&mut buf).await.expect("read");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Line);

        assert_complete(
            sink.write_records(&[record("line-a"), record("line-b")])
                .await,
            2,
        );

        let body = server.await.expect("join");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            let (envelope, raw) = line.split_once(" LOGRAW: ").expect("LOGRAW marker");
            assert!(envelope.starts_with('{'), "envelope json: {envelope}");
            assert!(envelope.contains("\"agent\":\"agent-a\""));
            assert!(
                !envelope.contains("\"body\""),
                "raw must not be in envelope"
            );
            assert!(raw.starts_with("line-"), "raw body: {raw}");
        }
    }

    /// 拿一个“确定会拒连”的端口。
    ///
    /// 不能直接用 `bind(127.0.0.1:0)` 再 drop：拿到的 ephemeral 端口会在 drop 之后
    /// **被内核再次分配**给别人（同一轮测试里另一个 bind、或机器上任何新连接），
    /// 于是 connect 有时会成功 —— 这就是这个用例偶发失败的原因。
    ///
    /// 所以先试 **ephemeral 段之外**的固定端口，并且**绑一次、关一次、真的 connect 一次确认拒连**
    /// 才用。两者都失败的候选直接跳过（并行用例 / 系统服务占着就换下一个）。
    async fn closed_port() -> u16 {
        let mut candidates: Vec<u16> = (0..24).map(|step| 29_417 + step * 2).collect();
        for _ in 0..8 {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            candidates.push(listener.local_addr().expect("addr").port());
            drop(listener);
        }

        for candidate in candidates {
            {
                let Ok(listener) = TcpListener::bind(("127.0.0.1", candidate)).await else {
                    continue; // 有人占着
                };
                drop(listener);
            }
            // connect 失败才算「确定拒连」；成功说明刚被别的连接抢到了。
            if tokio::net::TcpStream::connect(("127.0.0.1", candidate))
                .await
                .is_err()
            {
                return candidate;
            }
        }
        panic!("找不到一个确实拒连的端口");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_sink_backs_off_after_connect_failure() {
        let port = closed_port().await;
        // 退避窗口取**足够长**：“窗口内不再重连”不能依赖两次调用只隔几毫秒 ——
        // 并行跑测试时调度延迟完全可能跨过一个小窗口（这条用例以前就是这么偶发变红的）。
        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Line)
            .with_backoff(Duration::from_secs(30));

        // 第一次 connect 失败，进入退避（30s → 翻倍后被上限 30s 截住）。
        let err = sink
            .write_records(&[record("a")])
            .await
            .into_error()
            .expect("connect refused");
        // 错误必须挂上**目标地址**：OS 只说“连不上”，不说“连谁”；
        // 而目标现在由控制面下发，运维看到第一行就得知道是哪个 `host:port`。
        assert!(
            err.to_string().contains(&format!("127.0.0.1:{port}:")),
            "出口错误必须带目标地址：{err}"
        );
        assert!(sink.in_backoff(), "失败后必须进入退避窗口");

        // 退避窗口内：快速返回 WouldBlock，不再尝试 connect；同样带目标。
        let err = sink
            .write_records(&[record("b")])
            .await
            .into_error()
            .expect("backoff");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(
            err.to_string().contains(&format!("127.0.0.1:{port}:")),
            "退避错误也要能看出目标：{err}"
        );

        // 越过退避窗口：**手动**把窗口挪到过去，不靠 sleep —— 睡多久都会在读侧变成
        // “够不够长”的猜测，而这正是偶发红的根源。窗口过了，下一次调用必须真的重连；
        // 仍然失败，但错误回到连接错误本身（不再是 WouldBlock）。
        sink.next_attempt_at = Some(Instant::now());
        let err = sink
            .write_records(&[record("c")])
            .await
            .into_error()
            .expect("retried connect must fail");
        assert_ne!(
            err.kind(),
            io::ErrorKind::WouldBlock,
            "窗口已过，必须真的重连：{err}"
        );
        assert!(
            err.to_string().contains(&format!("127.0.0.1:{port}:")),
            "重连失败同样带目标：{err}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_sink_backoff_doubles_and_caps() {
        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), 1, TcpFraming::Line);

        // 1s → 2s → 4s → 8s → 16s → 30s（封顶）。
        let mut expected = TCP_BACKOFF_INITIAL;
        for _ in 0..5 {
            sink.schedule_backoff();
            expected = expected.saturating_mul(2).min(TCP_BACKOFF_MAX);
            assert_eq!(sink.backoff, expected);
        }

        // 已封顶：继续失败不再增长。
        let capped = sink.backoff;
        assert_eq!(capped, TCP_BACKOFF_MAX);
        sink.schedule_backoff();
        assert_eq!(sink.backoff, capped);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_sink_resets_backoff_after_a_fully_written_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.expect("accept");
            // 保持连接一小段时间，确保客户端 connect + write 完成。
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Line);
        // 直接置为非初始退避态（窗口已过期），模拟之前失败过。
        sink.backoff = TCP_BACKOFF_MAX;
        sink.next_attempt_at = Some(Instant::now() - Duration::from_secs(1));

        assert_complete(sink.write_records(&[record("a")]).await, 1);

        // 整段写成功 = 对端真的在收：退避重置为初始值、退避窗口清除。
        assert_eq!(sink.backoff, TCP_BACKOFF_INITIAL);
        assert!(sink.next_attempt_at.is_none());
        server.await.expect("server");
    }

    /// 写停住时，报告的是**真正到过对端的字节数**（不是「全写了」也不是「一点没写」）。
    ///
    /// 这个数字是收尾的唯一依据：多算会把重复字节拼进帧，少算会丢字节。
    #[tokio::test(flavor = "current_thread")]
    async fn stalled_write_reports_the_bytes_that_reached_the_peer() {
        // `duplex(64)`：写满 64 字节后不再有进展，可确定性地触发「停住」。
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let payload = vec![b'a'; 1024];

        let outcome = super::write_payload_bytes(
            &mut writer,
            &payload,
            Duration::from_millis(20),
            Duration::from_secs(5),
        )
        .await;

        let written = match outcome {
            super::PayloadWrite::Stalled { written } => written,
            other => panic!("expected a stall, got {other:?}"),
        };
        assert!(
            written > 0 && written < payload.len(),
            "must report a partial write, got {written}"
        );

        let mut got = vec![0u8; written];
        reader.read_exact(&mut got).await.expect("read prefix");
        assert_eq!(
            got,
            payload[..written],
            "reported bytes must match what the peer got"
        );
    }

    /// 停住之后必须把剩余字节写完再关：对端最终拿到的是**完整帧**，而不是半截。
    ///
    /// `len` 分帧下截断不会变成一条脏记录（接收端会丢弃凑不齐长度的尾巴），但这一帧
    /// 就白白丢了；后台补完才能让它当即送达。
    #[tokio::test(flavor = "current_thread")]
    async fn a_stalled_frame_is_finished_before_the_stream_closes() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let payload = vec![b'f'; 4096];

        let stalled = super::write_payload_bytes(
            &mut writer,
            &payload,
            Duration::from_millis(20),
            Duration::from_secs(5),
        )
        .await;
        let written = match stalled {
            super::PayloadWrite::Stalled { written } => written,
            other => panic!("expected a stall, got {other:?}"),
        };

        super::finish_in_background(writer, payload[written..].to_vec());

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), reader.read_to_end(&mut got))
            .await
            .expect("background finish must not hang")
            .expect("read to end");
        assert_eq!(
            got, payload,
            "the peer must end up with the whole frame, not a truncated tail"
        );
    }

    /// 总时长上限必须能单独生效：否则「对端每 4.9 秒收 1 字节」能把串行的主循环无限拖住
    /// （无进展窗口永远不触发）。
    #[tokio::test(flavor = "current_thread")]
    async fn the_total_budget_caps_a_write_before_the_stall_window_would() {
        // `duplex(1)`：只能收下 1 字节，之后无进展；无进展窗口故意设成 30s，只有总预算能做主。
        let (mut writer, _reader) = tokio::io::duplex(1);
        let payload = vec![b'z'; 1024];

        let outcome = super::write_payload_bytes(
            &mut writer,
            &payload,
            Duration::from_secs(30),
            Duration::from_millis(50),
        )
        .await;

        match outcome {
            super::PayloadWrite::Stalled { written } => assert_eq!(
                written, 1,
                "the total budget must cut the write and keep the progress count"
            ),
            other => panic!("expected the total budget to cut the write, got {other:?}"),
        }
    }

    #[test]
    fn record_frame_keeps_raw_outside_json_envelope() {
        let frame = super::build_record_frame(&record("raw 行内容")).expect("build frame");
        let text = String::from_utf8_lossy(&frame);
        let (envelope, raw) = text.split_once(" LOGRAW: ").expect("LOGRAW marker");
        let parsed: serde_json::Value = serde_json::from_str(envelope).expect("valid envelope");
        assert_eq!(parsed["schema"], "v1");
        assert_eq!(parsed["agent"], "agent-a");
        assert_eq!(parsed["ts"], "2026-04-14T00:00:00Z");
        assert_eq!(parsed["seq"], 0);
        assert!(parsed.get("body").is_none(), "raw must not be in envelope");
        assert!(
            parsed.get("input_id").is_none(),
            "input_id must not be in envelope"
        );
        assert!(
            parsed.get("signal_kind").is_none(),
            "signal_kind must not be in envelope"
        );
        assert_eq!(raw, "raw 行内容");
    }

    #[test]
    fn payload_builder_matches_line_and_len_contract() {
        assert_eq!(build_payload_bytes(b"abc", TcpFraming::Line), b"abc\n");
        assert_eq!(build_payload_bytes(b"hello", TcpFraming::Len), b"5 hello");
    }

    #[test]
    fn a_line_configured_tcp_uplink_still_uses_length_framing() {
        // 配置里的 `line` 只用于兼容旧配置；上送链路一律 `len`。
        let output = LogsOutputSection {
            kind: "tcp".to_string(),
            tcp: crate::config::agent_config::LogsTcpOutputSection {
                framing: "line".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };

        let identity = SinkIdentity::resolve_with_config(&output, None).expect("line sink");
        match identity {
            SinkIdentity::Tcp { framing, .. } => assert_eq!(framing, TcpFraming::Len),
            other => panic!("tcp output must build a tcp identity, got {other:?}"),
        }
    }

    /// 与数据面相同的 `{len} {payload}` 拆帧器：只返回**凑齐了长度**的帧。
    fn extract_len_frames(payload: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut rest = payload;
        while let Some(space) = rest.iter().position(|byte| *byte == b' ') {
            let Ok(len) = std::str::from_utf8(&rest[..space])
                .expect("ascii length")
                .parse::<usize>()
            else {
                break;
            };
            let start = space + 1;
            let end = start + len;
            if rest.len() < end {
                break;
            }
            frames.push(rest[start..end].to_vec());
            rest = &rest[end..];
        }
        frames
    }

    #[test]
    fn a_torn_length_framed_payload_never_exposes_a_partial_frame() {
        // issue #43：连接在帧中途断掉时，line 分帧会把残行交给解析器。
        // len 分帧下同一个断点只是一段「凑不齐长度」的尾巴，拆帧器不会产出任何半帧。
        let frames = vec![
            super::build_record_frame(&record("first")).expect("frame"),
            super::build_record_frame(&record("second")).expect("frame"),
        ];
        let mut payload = Vec::new();
        for frame in &frames {
            payload.extend_from_slice(&build_payload_bytes(frame, TcpFraming::Len));
        }

        for cut in 0..=payload.len() {
            let visible = extract_len_frames(&payload[..cut]);
            assert!(visible.len() <= frames.len());
            for (index, frame) in visible.iter().enumerate() {
                assert_eq!(
                    frame, &frames[index],
                    "only complete frames may surface (cut={cut}, frame={index})"
                );
            }
            if cut < payload.len() {
                assert!(
                    visible.len() < frames.len(),
                    "a torn payload must not look complete (cut={cut})"
                );
            }
        }
    }

    #[test]
    fn only_a_partial_write_needs_a_background_finish() {
        // 0 字节：线上没有半帧，直接关；若也交给后台重写，会与 spool 重放重复。
        assert!(!super::should_finish_in_background(0, 10));
        assert!(super::should_finish_in_background(1, 10));
        assert!(!super::should_finish_in_background(10, 10));
    }

    #[test]
    fn delivered_records_only_counts_complete_frames_in_len_framing() {
        // 一批 3 条，帧结束偏移分别是 10 / 30 / 60。
        let ends = [10usize, 30, 60];

        assert_eq!(super::delivered_records(&ends, Some(0), TcpFraming::Len), 0);
        assert_eq!(super::delivered_records(&ends, Some(9), TcpFraming::Len), 0);
        assert_eq!(
            super::delivered_records(&ends, Some(10), TcpFraming::Len),
            1,
            "刚好写到第一帧末尾：第一条算送达"
        );
        assert_eq!(
            super::delivered_records(&ends, Some(45), TcpFraming::Len),
            2,
            "停在第二帧中间：只能算前两条"
        );
        assert_eq!(
            super::delivered_records(&ends, Some(60), TcpFraming::Len),
            3
        );

        // 连接坏了：写出多少不可知，只能当作一条都没写出去（宁重不丢）。
        assert_eq!(super::delivered_records(&ends, None, TcpFraming::Len), 0);
        // `line` 分帧下残尾会被后台补完、当场送达，按前缀记账会让它再被重放一次。
        assert_eq!(
            super::delivered_records(&ends, Some(45), TcpFraming::Line),
            0
        );
    }

    #[test]
    fn record_payload_frames_line_up_with_the_frame_ends() {
        // 记账的依据是「帧结束偏移」：它必须与真实拼出的字节一一对应，否则会少算/多算。
        let records = [record("a"), record("b"), record("c")];
        let (payload, ends) =
            super::build_records_payload(&records, TcpFraming::Len).expect("build payload");

        assert_eq!(ends.len(), records.len());
        assert_eq!(*ends.last().expect("last end"), payload.len());

        let frames = extract_len_frames(&payload);
        assert_eq!(frames.len(), records.len(), "每一帧都必须能被完整拆出");
        for (index, frame) in frames.iter().enumerate() {
            let expected = super::build_record_frame(&records[index]).expect("frame");
            assert_eq!(frame, &expected, "frame {index} 内容不一致");
            assert!(
                *ends.get(index).expect("end") >= expected.len(),
                "结束偏移必须盖住整帧"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_successful_connect_alone_does_not_reset_the_backoff() {
        // 背压的形态是「能连、写不出去」：connect 成功若复位退避，重试节奏会永远停在第二档。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Len);
        sink.backoff = TCP_BACKOFF_MAX;
        sink.next_attempt_at = Some(Instant::now() - Duration::from_secs(1));

        sink.ensure_connected().await.expect("connect");

        assert_eq!(
            sink.backoff, TCP_BACKOFF_MAX,
            "仅仅连上不代表对端在收，退避要到整段写成功才复位"
        );
        assert!(sink.next_attempt_at.is_none());
        server.await.expect("server");
    }

    #[test]
    fn a_len_frame_preserves_the_body_line_terminator() {
        // len 按字节原样携带正文：文件行自带的 `\n` 不再被行分帧吃掉。
        // 这是 0.30.1 起数据面能看到的内容变化，必须显式钉住。
        let body = "install: done\n";
        let frame = super::build_record_frame(&record(body)).expect("frame");
        let text = String::from_utf8(frame).expect("utf8 frame");
        let (_, raw) = text.split_once(" LOGRAW: ").expect("LOGRAW marker");
        assert_eq!(raw, body, "len framing carries the body verbatim");
    }

    /// 与修好的数据面 `Auto` 一致：长度前缀未收齐时**不**回退按行。
    fn len_prefix_in_progress(payload: &[u8]) -> bool {
        let mut digits = 0;
        while digits < payload.len() && digits < 10 && payload[digits].is_ascii_digit() {
            digits += 1;
        }
        if digits == 0 || digits >= payload.len() || payload[digits] != b' ' {
            return false;
        }
        let Ok(len) = std::str::from_utf8(&payload[..digits])
            .expect("ascii length")
            .parse::<usize>()
        else {
            return false;
        };
        len > 0 && payload.len() < digits + 1 + len
    }

    fn take_len_frame(payload: &[u8]) -> Option<(Vec<u8>, &[u8])> {
        let space = payload.iter().position(|byte| *byte == b' ')?;
        let len = std::str::from_utf8(&payload[..space])
            .ok()?
            .parse::<usize>()
            .ok()?;
        if len == 0 || payload.len() < space + 1 + len {
            return None;
        }
        Some((
            payload[space + 1..space + 1 + len].to_vec(),
            &payload[space + 1 + len..],
        ))
    }

    fn extract_auto_frames(mut payload: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            if let Some((frame, rest)) = take_len_frame(payload) {
                out.push(frame);
                payload = rest;
                continue;
            }
            if len_prefix_in_progress(payload) {
                break;
            }
            let Some(newline) = payload.iter().position(|byte| *byte == b'\n') else {
                break;
            };
            out.push(payload[..newline].to_vec());
            payload = &payload[newline + 1..];
        }
        out
    }

    #[test]
    fn a_torn_multiline_length_frame_is_not_delivered_as_lines() {
        // container_cri / indented 的正文会含 `\n`；read 边界可能切在任意位置。
        // 修好后的 `Auto` 在长度前缀进行中不回退按行，所以任何截断都不会产出半帧。
        let body = "line-A\nline-B\nline-C\n";
        let frame = super::build_record_frame(&record(body)).expect("frame");
        let payload = build_payload_bytes(&frame, TcpFraming::Len);

        for cut in 1..payload.len() {
            let visible = extract_auto_frames(&payload[..cut]);
            assert!(
                visible.is_empty(),
                "incomplete multi-line len frame must not surface as lines (cut={cut})"
            );
        }
        assert_eq!(extract_auto_frames(&payload), vec![frame]);
    }

    /// 连上之后必须开 kernel keepalive。
    ///
    /// 这条钉子跟的是“连接跨 tick 存活”带来的新风险：一条活了小时的连接被中间设备静默
    /// 弄死时，本端**第一次写仍会成功**，下一次才 EPIPE —— 至多丢一帧且发现得晚。
    /// 有 keepalive，kernel 会在分钟级把连接判死，写随即失败，数据落 spool。
    #[tokio::test(flavor = "current_thread")]
    async fn a_connected_uplink_socket_has_tcp_keepalive_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            // 读到一帧就够：本用例只关心连接建立时 socket 的选项。
            let _ = socket.read(&mut buf).await;
        });

        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Line);
        assert_eq!(sink.stream_keepalive(), None, "还没连，没有连接可选");
        sink.write_fact(&DataFrame::new("agent-1", "2026-11-08T00:00:00Z", 1), b"{}")
            .await
            .expect("write fact");
        assert_eq!(
            sink.stream_keepalive(),
            Some(true),
            "连接建立时必须开 keepalive（否则跨 tick 的长连接死了没人知道）"
        );

        drop(sink);
        server.await.expect("server task");
    }

    /// 分帧现在恒定是 `len`：`line`/`len` 配置不再造成重建；换目标仍必须重建。
    ///
    /// 报告与调查帧共用同一个 sink 槽位，重建就意味着丢连接；分帧已经不会变，
    /// 所以只有目标变化（或 kind 变化）才应该触发。
    #[test]
    fn sink_identity_reuses_across_line_and_len_configs() {
        let output = LogsOutputSection {
            kind: "tcp".to_string(),
            tcp: crate::config::agent_config::LogsTcpOutputSection {
                addr: "10.0.0.1".to_string(),
                port: 9000,
                framing: "line".to_string(),
            },
            ..Default::default()
        };
        let line = SinkIdentity::resolve_with_config(&output, None).expect("line sink");
        assert_eq!(
            line,
            SinkIdentity::resolve_with_config(&output, None).expect("same config, same identity"),
            "配置没变，身份必须逐字相同（否则每拍都会重建）"
        );
        match &line {
            SinkIdentity::Tcp { framing, .. } => {
                assert_eq!(*framing, TcpFraming::Len, "上送固定 len");
            }
            other => panic!("expected a tcp identity, got {other:?}"),
        }

        let mut len_config = output.clone();
        len_config.tcp.framing = "len".to_string();
        assert_eq!(
            line,
            SinkIdentity::resolve_with_config(&len_config, None).expect("len sink"),
            "分帧不再随配置变：line/len 应复用同一身份"
        );

        let mut moved = output.clone();
        moved.tcp.port = 9001;
        assert_ne!(
            line,
            SinkIdentity::resolve_with_config(&moved, None).expect("moved sink"),
            "换目标必须重建（旧连接指向旧目标）"
        );
    }

    #[test]
    fn metrics_frame_uses_metrics_marker_with_json_body() {
        let envelope = DataFrame::new("agent-001", "2026-04-14T00:00:00Z", 42);
        let metrics = VmMetricLine {
            metric: VmMetricLabels {
                name: "system_load_average_1m".to_string(),
                agent: "agent-001".to_string(),
                instance: "host-1".to_string(),
                disk_role: None,
                mountpoint: None,
                fstype: None,
                device: None,
                disk_kind: None,
                cpu: None,
                mode: None,
                state: None,
                group: None,
                topic: None,
                be: None,
                wait_type: None,
                op: None,
                backend: None,
                table: None,
                slot: None,
                target_kind: None,
                outcome: None,
                host_name: None,
                host_ip: None,
                os: None,
                arch: None,
                kernel: None,
                selection: Default::default(),
            },
            values: vec![serde_json::Number::from_f64(0.25).expect("finite")],
            timestamps: vec![1_234_567_890_000],
        };
        let frame = super::build_metrics_frame(&envelope, &metrics).expect("build frame");
        let text = String::from_utf8_lossy(&frame);
        let (env, body) = text.split_once(" METRICS: ").expect("METRICS marker");

        let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");
        assert_eq!(parsed_env["agent"], "agent-001");
        assert_eq!(parsed_env["seq"], 42);
        assert!(
            parsed_env.get("kind").is_none(),
            "envelope stays signal-agnostic"
        );

        let parsed_body: serde_json::Value = serde_json::from_str(body).expect("valid metrics");
        assert_eq!(parsed_body["metric"]["__name__"], "system_load_average_1m");
        assert_eq!(parsed_body["metric"]["agent"], "agent-001");
        assert_eq!(parsed_body["metric"]["instance"], "host-1");
        assert_eq!(parsed_body["values"][0], 0.25);
        assert_eq!(parsed_body["timestamps"][0], 1_234_567_890_000_i64);
    }

    #[test]
    fn discovery_frame_uses_dsnap_marker_and_keeps_body() {
        let envelope = DataFrame::new("agent-001", "2026-04-14T00:00:00Z", 43);
        let body = br#"{"api_version":"v1","kind":"report_discovery_snapshot"}"#;

        let frame = super::build_discovery_frame(&envelope, body).expect("build frame");
        let text = String::from_utf8_lossy(&frame);
        let (env, parsed_body) = text.split_once(" DSNAP: ").expect("DSNAP marker");

        let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");
        assert_eq!(parsed_env["agent"], "agent-001");
        assert_eq!(parsed_env["seq"], 43);
        assert_eq!(parsed_body, String::from_utf8_lossy(body));
    }

    #[test]
    fn investigation_frame_uses_ivsrep_marker_and_keeps_body() {
        let envelope = DataFrame::new("agent-001", "2026-10-30T00:00:00Z", 44);
        let body = br#"{"command":"investigate","topic":"disk","command_id":"cmd_1"}"#;

        let frame = super::build_investigation_frame(&envelope, body).expect("build frame");
        let text = String::from_utf8_lossy(&frame);
        let (env, parsed_body) = text.split_once(" IVSREP: ").expect("IVSREP marker");

        let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");
        assert_eq!(parsed_env["agent"], "agent-001");
        assert_eq!(parsed_env["seq"], 44);
        assert_eq!(parsed_body, String::from_utf8_lossy(body));
        // 不许蹭别的帧标记：数据面按标记分 sink，串台会把报告写进日志/事实的保留策略里。
        for other in [" LOGRAW: ", " METRICS: ", " OBSFACT: ", " DSNAP: "] {
            assert!(!text.contains(other), "must not carry {other}: {text}");
        }
    }

    #[test]
    fn flow_frame_uses_flow_marker_and_keeps_body() {
        let envelope = DataFrame::new("agent-001", "2026-11-26T00:00:00Z", 45);
        let body = br#"{"record_schema":"wist.host_flow/v1","direction":"out"}"#;

        let frame = super::build_flow_frame(&envelope, body).expect("build frame");
        let text = String::from_utf8_lossy(&frame);
        let (env, parsed_body) = text.split_once(" FLOW: ").expect("FLOW marker");

        let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");
        assert_eq!(parsed_env["agent"], "agent-001");
        assert_eq!(parsed_env["seq"], 45);
        assert_eq!(parsed_body, String::from_utf8_lossy(body));
        // 流记录不能蹭日志/事实/指标/快照/报告的标记（保留期与消费者都不同）。
        for other in [
            " LOGRAW: ",
            " METRICS: ",
            " OBSFACT: ",
            " DSNAP: ",
            " IVSREP: ",
        ] {
            assert!(!text.contains(other), "must not carry {other}: {text}");
        }
    }

    #[test]
    fn investigation_frame_envelope_carries_the_command_id() {
        // 信封里必须有一份：数据面（WPL/OML）解不了 body 里的 JSON，证据服务的
        // 幂等键只能从信封取。正文那份保留给网关用，两份必须一致。
        let envelope = DataFrame::new("agent-001", "2026-10-30T00:00:00Z", 45)
            .with_command_id("cmd_agent-001_investigate_45");
        let body = br#"{"command":"investigate","topic":"disk","command_id":"cmd_agent-001_investigate_45"}"#;

        let frame = super::build_investigation_frame(&envelope, body).expect("build frame");
        let text = String::from_utf8_lossy(&frame);
        let (env, parsed_body) = text.split_once(" IVSREP: ").expect("IVSREP marker");
        let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");

        assert_eq!(parsed_env["command_id"], "cmd_agent-001_investigate_45");
        // 正文仍然字节级不变（网关按 `body` 读报告）。
        assert_eq!(parsed_body, String::from_utf8_lossy(body));
    }

    #[test]
    fn only_investigation_frames_carry_a_command_id() {
        // 事实/快照帧共用同一个 `DataFrame`：`command_id` 是调查专用关联键，
        // 出现在别的帧上会被数据面当成调查产物。
        let envelope = DataFrame::new("agent-001", "2026-10-30T00:00:00Z", 46);
        let body = br#"{"kind":"x"}"#;
        for (marker, frame) in [
            (
                " OBSFACT: ",
                super::build_fact_frame(&envelope, body).expect("fact frame"),
            ),
            (
                " DSNAP: ",
                super::build_discovery_frame(&envelope, body).expect("discovery frame"),
            ),
        ] {
            let text = String::from_utf8_lossy(&frame);
            let (env, _) = text.split_once(marker).expect("frame marker");
            let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");
            assert!(
                parsed_env.get("command_id").is_none(),
                "{marker}帧不该带 command_id: {env}"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn only_the_tcp_sink_carries_investigation_frames() {
        let file = super::TelemetryRecordSink::File(super::FileRecordSink::new(
            std::path::PathBuf::from("/tmp/wist-agentd-investigation-sink.ndjson"),
        ));
        assert!(!file.carries_investigation_frames());
        // 与事实帧同一道闸：两者都是控制类帧，只走 TCP。
        assert_eq!(
            file.carries_fact_frames(),
            file.carries_investigation_frames()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_record_sink_writes_discovery_frame() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind listener: {err}"),
        };
        let port = listener.local_addr().expect("listener addr").port();
        // 收满一帧即返回：sink 会把连接留着复用，读 EOF 会挂到测试结束。
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut body = Vec::new();
            let mut buf = vec![0u8; 8192];
            loop {
                let n = socket.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
                if body.contains(&b'\n') {
                    break;
                }
            }
            body
        });
        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Line);

        // 正文故意超过单次读缓冲：分帧只能依赖标记与结尾换行，不能假设「一次 write 一个包」。
        let payload = format!(
            r#"{{"kind":"report_discovery_snapshot","pad":"{}"}}"#,
            "x".repeat(20_000)
        );
        let envelope = DataFrame::new("agent-001", "2026-04-14T00:00:00Z", 11);
        sink.write_discovery(&envelope, payload.as_bytes())
            .await
            .expect("write discovery");

        let body = server.await.expect("join");
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.ends_with('\n'),
            "line framing must terminate the frame"
        );
        assert!(
            !text.ends_with("\n\n"),
            "only one trailing newline (a second one would be an empty record)"
        );
        assert_eq!(text.matches(" DSNAP: ").count(), 1, "exactly one marker");

        let (env, parsed) = text
            .trim_end_matches('\n')
            .split_once(" DSNAP: ")
            .expect("DSNAP marker");
        let parsed_env: serde_json::Value = serde_json::from_str(env).expect("valid envelope");
        assert_eq!(parsed_env["agent"], "agent-001");
        assert_eq!(parsed_env["seq"], 11);
        // 正文必须字节级不变：适配器按契约解，中间任何重编码都是隐患。
        assert_eq!(parsed, payload);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_record_sink_len_framing_prefixes_the_discovery_frame_length() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind listener: {err}"),
        };
        let port = listener.local_addr().expect("listener addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut body = Vec::new();
            let mut buf = vec![0u8; 8192];
            loop {
                let n = socket.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
                // 头是「<len> <frame>」；这里只等到拿全头 + 长度足够。
                let text = String::from_utf8_lossy(&body);
                if let Some((len, rest)) = text.split_once(' ')
                    && let Ok(len) = len.parse::<usize>()
                    && rest.len() >= len
                {
                    break;
                }
            }
            body
        });
        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Len);
        let envelope = DataFrame::new("agent-001", "2026-04-14T00:00:00Z", 12);

        sink.write_discovery(&envelope, br#"{"kind":"report_discovery_snapshot"}"#)
            .await
            .expect("write discovery");

        let body = server.await.expect("join");
        let text = String::from_utf8_lossy(&body);
        let (len, frame) = text.split_once(' ').expect("length prefix");
        let len: usize = len.parse().expect("numeric length");
        assert_eq!(len, frame.len(), "length must describe the frame bytes");
        assert!(frame.contains(" DSNAP: "), "frame: {frame}");
        assert!(
            !frame.ends_with('\n'),
            "len framing carries the frame verbatim, no trailing newline"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn file_sink_swallows_discovery_frames() {
        // file sink 只承载日志记录。发现快照必须显式不可用，否则它会被静默写进
        // 日志文件（到那时没人会去那里找资产，体积还白担）。
        let path = temp_file("discovery-file-sink");
        let envelope = DataFrame::new("agent-001", "2026-04-14T00:00:00Z", 3);
        let body = br#"{"kind":"report_discovery_snapshot"}"#;

        let mut sink = super::TelemetryRecordSink::File(FileRecordSink::new(path.clone()));
        assert!(
            !sink.carries_discovery_frames(),
            "file sink only carries logs"
        );
        sink.write_discovery(&envelope, body)
            .await
            .expect("file sink must swallow the frame");
        assert!(
            !path.exists(),
            "file sink must not create a file for a discovery frame"
        );

        let tcp_sink = TcpRecordSink::new("127.0.0.1".to_string(), 9, TcpFraming::Line);
        let tcp = super::TelemetryRecordSink::Tcp(tcp_sink);
        assert!(tcp.carries_discovery_frames());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_record_sink_writes_metrics_frame() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind listener: {err}"),
        };
        let port = listener.local_addr().expect("listener addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 2048];
            let n = socket.read(&mut buf).await.expect("read");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), port, TcpFraming::Line);

        let envelope = DataFrame::new("agent-001", "2026-04-14T00:00:00Z", 7);
        let metrics = VmMetricLine {
            metric: VmMetricLabels {
                name: "system_load_average_1m".to_string(),
                agent: "agent-001".to_string(),
                instance: "host-1".to_string(),
                disk_role: None,
                mountpoint: None,
                fstype: None,
                device: None,
                disk_kind: None,
                cpu: None,
                mode: None,
                state: None,
                group: None,
                topic: None,
                be: None,
                wait_type: None,
                op: None,
                backend: None,
                table: None,
                slot: None,
                target_kind: None,
                outcome: None,
                host_name: None,
                host_ip: None,
                os: None,
                arch: None,
                kernel: None,
                selection: Default::default(),
            },
            values: vec![serde_json::Number::from_f64(0.25).expect("finite")],
            timestamps: vec![1_234_567_890_000],
        };

        sink.write_metrics(&envelope, &metrics)
            .await
            .expect("write metrics");

        let body = server.await.expect("join");
        assert!(body.contains(" METRICS: "), "frame: {body}");
        assert!(body.contains("\"agent\":\"agent-001\""), "frame: {body}");
        assert!(
            body.contains("\"__name__\":\"system_load_average_1m\""),
            "frame: {body}"
        );
    }

    fn temp_state_dir(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "wist-agentd-warp-parse-tls-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn tls_test_config(state_dir: &std::path::Path, ca_pem: &str) -> AgentConfig {
        AgentConfig::new(
            AgentSection::default(),
            ControlPlaneSection {
                enabled: true,
                endpoint: Some("https://localhost".to_string()),
                trust_bundle: Some(ca_pem.to_string()),
                ..Default::default()
            },
            PathsSection {
                state_dir: state_dir.display().to_string(),
                ..Default::default()
            },
            ExecutionSection::default(),
        )
    }

    fn tls_output(port: u16) -> LogsOutputSection {
        LogsOutputSection {
            kind: "tcp".to_string(),
            tcp: LogsTcpOutputSection {
                addr: "127.0.0.1".to_string(),
                port,
                framing: "len".to_string(),
            },
            ..Default::default()
        }
    }

    async fn spawn_mtls_test_server(
        pki: test_pki::TestPki,
    ) -> (u16, tokio::task::JoinHandle<Result<Vec<u8>, String>>) {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(test_pki::server_config(&pki)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|err| err.to_string())?;
            let mut stream = acceptor
                .accept(stream)
                .await
                .map_err(|err| err.to_string())?;
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            let marker = b" OBSFACT: ";
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => return Ok(seen),
                    Ok(read) => {
                        seen.extend_from_slice(&buf[..read]);
                        if seen.windows(marker.len()).any(|window| window == marker) {
                            return Ok(seen);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(seen),
                    Err(err) => return Err(err.to_string()),
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn managed_default_port_prefers_tls_9443_with_plaintext_fallback() {
        let root = temp_state_dir("prefer-9443");
        let config = tls_test_config(
            &root.join("state"),
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        );
        match SinkIdentity::resolve_with_config(&tls_output(9000), Some(&config)).expect("resolve")
        {
            SinkIdentity::Tcp {
                port,
                fallback_port,
                tls,
                ..
            } => {
                assert_eq!(port, 9443, "托管模式默认端口应优先走 TLS 9443");
                assert_eq!(fallback_port, Some(9000), "9443 不行要能回退旧明文 9000");
                assert!(tls.is_some());
            }
            other => panic!("expected tcp identity, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn managed_configured_9443_keeps_tls_and_plaintext_fallback() {
        let root = temp_state_dir("prefer-9443-configured");
        let config = tls_test_config(
            &root.join("state"),
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        );
        match SinkIdentity::resolve_with_config(&tls_output(9443), Some(&config)).expect("resolve")
        {
            SinkIdentity::Tcp {
                port,
                fallback_port,
                tls,
                ..
            } => {
                assert_eq!(port, 9443);
                assert_eq!(fallback_port, Some(9000));
                assert!(tls.is_some());
            }
            other => panic!("expected tcp identity, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn standalone_mode_keeps_configured_port_without_tls_or_fallback() {
        let root = temp_state_dir("standalone-port");
        let mut config = tls_test_config(&root.join("state"), "bundle");
        config.control_plane.enabled = false;
        match SinkIdentity::resolve_with_config(&tls_output(9000), Some(&config)).expect("resolve")
        {
            SinkIdentity::Tcp {
                port,
                fallback_port,
                tls,
                ..
            } => {
                assert_eq!(port, 9000, "standalone 保持配置端口，不做 9443 映射");
                assert_eq!(fallback_port, None, "standalone 不回退明文");
                assert!(tls.is_none(), "standalone 不自动上 TLS");
            }
            other => panic!("expected tcp identity, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn custom_port_keeps_configured_target_without_implicit_fallback() {
        let root = temp_state_dir("custom-port");
        let config = tls_test_config(&root.join("state"), "bundle");
        match SinkIdentity::resolve_with_config(&tls_output(9123), Some(&config)).expect("resolve")
        {
            SinkIdentity::Tcp {
                port,
                fallback_port,
                tls,
                ..
            } => {
                assert_eq!(port, 9123);
                assert_eq!(fallback_port, None);
                assert!(tls.is_some());
            }
            other => panic!("expected tcp identity, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_sink_falls_back_to_plaintext_when_9443_unavailable() {
        let root = temp_state_dir("fallback");
        let state_dir = root.join("state");
        let pki = test_pki::issue("localhost", "agent-a");
        test_pki::write_identity(&state_dir, &pki);
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let tls =
            crate::telemetry::uplink_tls::TcpTlsIdentity::resolve(&config).expect("tls identity");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plaintext fallback");
        let fallback_port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.expect("read");
            buf[..n].to_vec()
        });

        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), 1, TcpFraming::Len)
            .with_plaintext_fallback("127.0.0.1".to_string(), fallback_port)
            .with_tls(tls);
        sink.write_fact(&DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 1), b"{}")
            .await
            .expect("write fact over plaintext fallback");

        let seen = server.await.expect("server task");
        let text = String::from_utf8_lossy(&seen);
        assert!(
            text.contains(" OBSFACT: "),
            "fallback must carry frame: {text}"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_record_sink_writes_frames_over_mtls() {
        let root = temp_state_dir("mtls");
        let state_dir = root.join("state");
        let pki = test_pki::issue("wparse", "agent-a");
        test_pki::write_identity(&state_dir, &pki);

        let (port, server) = spawn_mtls_test_server(pki.clone()).await;
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let output = tls_output(port);
        let mut sink = SinkIdentity::resolve_with_config(&output, Some(&config))
            .expect("tls identity")
            .sink();

        sink.write_fact(&DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 1), b"{}")
            .await
            .expect("write fact over mTLS");

        let seen = server
            .await
            .expect("server task")
            .expect("server handshake");
        drop(sink);
        let text = String::from_utf8_lossy(&seen);
        assert!(
            text.contains(" OBSFACT: "),
            "frame must reach the TLS server: {text}"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_record_sink_close_gracefully_delivers_a_large_frame_before_release() {
        let root = temp_state_dir("mtls-large-close");
        let state_dir = root.join("state");
        let pki = test_pki::issue("wparse", "agent-a");
        test_pki::write_identity(&state_dir, &pki);

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(test_pki::server_config(&pki)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|err| err.to_string())?;
            let mut stream = acceptor
                .accept(stream)
                .await
                .map_err(|err| err.to_string())?;
            // 模拟数据面还没来得及读：客户端先写完整帧再优雅关闭，服务端稍后读。
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => return Ok(seen),
                    Ok(read) => seen.extend_from_slice(&buf[..read]),
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(seen),
                    Err(err) => return Err(err.to_string()),
                }
            }
        });
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let output = tls_output(port);
        let mut sink = SinkIdentity::resolve_with_config(&output, Some(&config))
            .expect("tls identity")
            .sink();
        let body = format!(r#"{{"pad":"{}"}}"#, "x".repeat(30_000));
        sink.write_fact(
            &DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 2),
            body.as_bytes(),
        )
        .await
        .expect("write large fact over mTLS");
        sink.close_gracefully().await;

        let seen = server
            .await
            .expect("server task")
            .expect("server handshake");
        let text = String::from_utf8_lossy(&seen);
        assert!(
            text.contains(body.as_str()),
            "large frame must arrive whole"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_record_sink_rejects_hostname_mismatch() {
        let root = temp_state_dir("hostname-mismatch");
        let state_dir = root.join("state");
        // 服务端证书是给 other.example 签的，客户端固定按 wparse 校验 → 必须拒绝。
        let pki = test_pki::issue("other.example", "agent-a");
        test_pki::write_identity(&state_dir, &pki);

        let (port, server) = spawn_mtls_test_server(pki.clone()).await;
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let output = tls_output(port);
        let mut sink = SinkIdentity::resolve_with_config(&output, Some(&config))
            .expect("tls identity")
            .sink();

        let err = sink
            .write_fact(&DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 1), b"{}")
            .await
            .expect_err("hostname mismatch must fail");
        let text = err.to_string();
        assert!(
            text.contains("TLS certificate verification failed") || text.contains("handshake"),
            "unexpected error: {text}"
        );
        if let Ok(seen) = server.await.expect("server task") {
            let text = String::from_utf8_lossy(&seen);
            assert!(
                !text.contains(" OBSFACT: "),
                "no application frame may reach the server after a failed handshake: {text}"
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_record_sink_rejects_client_identity_from_another_ca() {
        let root = temp_state_dir("wrong-client-ca");
        let state_dir = root.join("state");
        let server_pki = test_pki::issue("wparse", "agent-a");
        let client_pki = test_pki::issue("wparse", "agent-a");
        test_pki::write_identity(&state_dir, &client_pki);

        let (port, server) = spawn_mtls_test_server(server_pki.clone()).await;
        let config = tls_test_config(&state_dir, &server_pki.ca_pem);
        let output = tls_output(port);
        let mut sink = SinkIdentity::resolve_with_config(&output, Some(&config))
            .expect("tls identity")
            .sink();

        // TLS 1.3 下客户端的第一次 write 可能在服务端的 client-cert alert 到达前就本地成功；
        // 这里不依赖本端立刻报错，而是验证服务端确实拒绝了握手（未授权证书进不了应用层）。
        let _ = sink
            .write_fact(&DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 1), b"{}")
            .await;
        let server_result = server.await.expect("server task");
        assert!(
            server_result.is_err(),
            "server must reject a client certificate signed by another CA"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_record_sink_rejects_control_plane_domain_certificate() {
        let root = temp_state_dir("domain-cert-rejected");
        let state_dir = root.join("state");
        // 控制面域名证书（SAN = gw.example.com）不得通过数据面 wparse 校验。
        let pki = test_pki::issue("gw.example.com", "agent-a");
        test_pki::write_identity(&state_dir, &pki);

        let (port, server) = spawn_mtls_test_server(pki.clone()).await;
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let output = tls_output(port);
        let mut sink = SinkIdentity::resolve_with_config(&output, Some(&config))
            .expect("tls identity")
            .sink();

        let err = sink
            .write_fact(&DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 1), b"{}")
            .await
            .expect_err("control-plane domain cert must not be accepted for data plane");
        let text = err.to_string();
        assert!(
            text.contains("TLS certificate verification failed") || text.contains("handshake"),
            "unexpected error: {text}"
        );
        if let Ok(seen) = server.await.expect("server task") {
            let text = String::from_utf8_lossy(&seen);
            assert!(
                !text.contains(" OBSFACT: "),
                "no frame may reach a server presenting a control-plane certificate: {text}"
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tls_sink_falls_back_to_plaintext_when_handshake_fails() {
        let root = temp_state_dir("fallback-handshake");
        let state_dir = root.join("state");
        let pki = test_pki::issue("wparse", "agent-a");
        test_pki::write_identity(&state_dir, &pki);
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let tls = TcpTlsIdentity::resolve(&config).expect("tls identity");

        // 主入口接受 TCP 后立即断开 → TLS 握手失败。
        let primary = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind primary");
        let primary_port = primary.local_addr().expect("addr").port();
        let primary_task = tokio::spawn(async move {
            let (stream, _) = primary.accept().await.expect("accept primary");
            drop(stream);
        });

        let fallback = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fallback");
        let fallback_port = fallback.local_addr().expect("addr").port();
        let fallback_task = tokio::spawn(async move {
            let (mut socket, _) = fallback.accept().await.expect("accept fallback");
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            let marker = b" OBSFACT: ";
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) => return seen,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        if seen.windows(marker.len()).any(|w| w == marker) {
                            return seen;
                        }
                    }
                    Err(_) => return seen,
                }
            }
        });

        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), primary_port, TcpFraming::Len)
            .with_plaintext_fallback("127.0.0.1".to_string(), fallback_port)
            .with_tls(tls);
        sink.write_fact(&DataFrame::new("agent-a", "2026-05-01T00:00:00Z", 1), b"{}")
            .await
            .expect("write fact over plaintext fallback");

        let seen = fallback_task.await.expect("fallback task");
        let text = String::from_utf8_lossy(&seen);
        assert!(
            text.contains(" OBSFACT: "),
            "fallback must carry frame after TLS handshake failure: {text}"
        );
        primary_task.await.expect("primary task");
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn plaintext_fallback_is_sticky_until_connection_breaks() {
        let root = temp_state_dir("fallback-sticky");
        let state_dir = root.join("state");
        let pki = test_pki::issue("wparse", "agent-a");
        test_pki::write_identity(&state_dir, &pki);
        let config = tls_test_config(&state_dir, &pki.ca_pem);
        let tls = TcpTlsIdentity::resolve(&config).expect("tls identity");

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_bg = attempts.clone();
        let primary = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind primary");
        let primary_port = primary.local_addr().expect("addr").port();
        let primary_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = primary.accept().await else {
                    return;
                };
                attempts_bg.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        let fallback = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fallback");
        let fallback_port = fallback.local_addr().expect("addr").port();
        let fallback_task = tokio::spawn(async move {
            let (mut socket, _) = fallback.accept().await.expect("accept fallback");
            let mut seen = Vec::new();
            let mut buf = [0u8; 8192];
            let marker = b" OBSFACT: ";
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) => return seen,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        let count = seen.windows(marker.len()).filter(|w| *w == marker).count();
                        if count >= 2 {
                            return seen;
                        }
                    }
                    Err(_) => return seen,
                }
            }
        });

        let mut sink = TcpRecordSink::new("127.0.0.1".to_string(), primary_port, TcpFraming::Len)
            .with_plaintext_fallback("127.0.0.1".to_string(), fallback_port)
            .with_tls(tls);
        for seq in 1..=2 {
            sink.write_fact(
                &DataFrame::new("agent-a", "2026-05-01T00:00:00Z", seq),
                b"{}",
            )
            .await
            .expect("write fact over fallback");
        }

        let seen = fallback_task.await.expect("fallback task");
        let text = String::from_utf8_lossy(&seen);
        assert_eq!(
            text.matches(" OBSFACT: ").count(),
            2,
            "both frames must use the sticky fallback connection: {text}"
        );
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "fallback connection must be sticky: no second primary attempt while connected"
        );
        primary_task.abort();
        let _ = fs::remove_dir_all(root);
    }
}
