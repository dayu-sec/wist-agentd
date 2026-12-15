/*
 * 主机流记录：tc clsact 上的 egress / ingress 计数程序。
 *
 * 设计见 docs/design/host-ebpf-flow-collection.md：
 * - 只在 `__sk_buff` 暴露的字段上取值（len / gso_segs），**不用 CO-RE**，
 *   因此不依赖目标内核的 BTF；
 * - 在 BPF 侧按 (窗口, 网卡, 方向, 五元组) 聚合，用户态按窗口扫表 —— 不逐包上送；
 * - `window_id` 是 **UTC 整分序号**（`floor(epoch/60)`）：单调时钟加上用户态写入的
 *   墙钟偏移，桶边界因此落在整分上，用户态不需要再按「桶差」回推窗口时间。
 * - 不认识的协议、链路本地/组播、ICMPv6 邻居发现一律丢掉，并计入 drops。
 *
 * 方向由程序入口决定（两个程序分别挂 egress / ingress），不靠 skb 字段推断。
 *
 * 注意 BPF 的两个硬限制（踩过）：inline 函数最多 5 个参数（多了会退化成栈传参，
 * clang 直接报 "stack arguments are not supported"）；`__builtin_memcpy` 的长度必须是
 * 编译期常量（不能写 `family == 4 ? 4 : 16`）。
 */
#include <linux/bpf.h>

#include "bpf_min.h"

#define TC_ACT_OK 0

#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
#define ETH_P_9100 0x9100 /* 历史 QinQ TPID（部分厂商） */

#define DIR_IN 0
#define DIR_OUT 1

#define FLAG_PORT_UNAVAILABLE 1
#define FLAG_WIRE_BYTES_MISSING 2

#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17
#define PROTO_ICMPV6 58

#define FLOW_WINDOW_NS 60000000000ULL

/* 采集面（位掩码，与 Rust `FlowPlane::bit` 同一套值）：
 * - internet：只留「一端是公网」（`HostFlow` 的口径）；
 * - full：不过滤（`InterfaceFlow` 的口径）。
 * 同一个程序可以同时给一张卡出两个面（平台显式指定 + `auto` 选中同一张卡），
 * 所以这里是**位掩码**而不是枚举。 */
#define PLANE_INTERNET 1u
#define PLANE_FULL 2u
#define PLANE_INTERNET_IDX 0u
#define PLANE_FULL_IDX 1u

/* 802.1ad 的上限就是两层（S-tag + C-tag）。三层以上是非标准形态：不解析，
 * 但要让它们**可见**（进 drops），而不是无声消失。 */
#define MAX_VLAN_TAGS 2

/* 与 Rust 侧 RawFlowKey 逐字节一致（packed，无隐式填充）。 */
struct flow_key {
    __u64 window_id;
    __u32 ifindex;
    __u8 direction;
    __u8 protocol;
    __u8 family;
    __u8 flags;
    __u8 src[16];
    __u8 dst[16];
    __u16 src_port; /* 网络序（原样），Rust 侧 from_be */
    __u16 dst_port;
    __u8 icmp_type;
    __u8 icmp_code;
    __u8 pad[6];
} __attribute__((packed));

/* 与 Rust 侧 RawFlowVal 逐字节一致。 */
struct flow_val {
    __u64 packets;    /* Σ gso_segs：估算的 L3 报文数 */
    __u64 bytes;      /* Σ skb->len：L3 字节，不含 L2 */
    __u64 wire_bytes; /* Σ wire_len：本版恒 0（不读 5.14+ 的 ctx 字段），保留字段给变体 */
    __u64 skb_count;  /* 观察到的 skb 数 */
    __u64 gso_skb_count;
    __u32 dropped;
    __u32 flags;
} __attribute__((packed));

/* 主机指标（`system_network_*_bytes_total`）专用的按窗口字节计数键。
 *
 * 为什么与五元组聚合表分开：五元组表是 LRU（65536），高连接数网关上会
 * 静默淘汰旧条目、且 flush 有批量上限；拿它累加指标会让带宽在繁忙主机上
 * 系统性偏低（告警漏报），而指标只需要 (窗口, 网卡, 方向, 面) 四个维度。
 * 这张表条目数极少（每网卡每窗口每方向每面 1 条），不会再淘汰。
 * 与 Rust 侧 `RawTrafficKey` 逐字节一致。 */
struct traffic_key {
    __u64 window_id;
    __u32 ifindex;
    __u8 direction;
    __u8 plane; /* PLANE_INTERNET_IDX / PLANE_FULL_IDX */
    __u16 pad;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flow_map SEC(".maps");

/* 全流量面的聚合表：与 `flow_map` **分开一张**，因为 LRU 是整表淘汰 ——
 * 共用一张表时，一张繁忙的网卡会把另一个面的桶挤掉（设计 §10.2 的同一条理由）。 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flow_map_full SEC(".maps");

/* 每 (窗口, 网卡, 方向, 面) 的 L3 字节累计（per-CPU 写，用户态按窗口取走）。
 * 上限 1024 = 64 张卡 × 2 方向 × 2 面 × 4 个在途窗口，足够覆盖 `iface_cfg` 的上限。 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct traffic_key);
    __type(value, __u64);
} traffic_map SEC(".maps");

/* 每张卡的观测计划（attach 前由用户态写入，按 `skb->ifindex` 取）：
 * - `l2_len`：14 = 以太网（要剥 VLAN），0 = L3 设备（tun / wireguard，包从 IP 头开始）；
 * - `planes`：这张卡要出哪几个面（上面的位掩码）。
 * 为什么按 ifindex 而不是单条目：同一份 BPF 对象同时挂多张网卡，而不同卡的
 * 链路层与面都可能不同。上限 64 张卡：单机观测的网卡数远低于这个数，
 * 真超了用户态 insert 会报错、采集器起不来（宁可起不来，不要静默少采）。 */
struct iface_cfg {
    __u32 l2_len;
    __u32 planes;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct iface_cfg);
} iface_cfg SEC(".maps");

/* 「墙钟 − 单调时钟」的偏移（纳秒，u64 补码），用户态在 start 时写入、之后每拍刷新。
 *
 * `window_id = (bpf_ktime_get_ns() + offset) / 60e9` 就是 `floor(epoch/60)` —— 桶边界
 * 落在 UTC 整分上。刷新是为了跟随 NTP 慢速纠偏：只写一次的话，ppm 级偏差一小时后
 * 就能让桶边界偏出好几秒。 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} clock_offset SEC(".maps");

/* 每次 flush 由用户态读走：非零 → 这个面的这一批记录不完整（表满被淘汰）。
 * 按面分开（索引见 `PLANE_*_IDX`）：全流量面表满不能污染公网面的 `truncated` 判定。 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

/* 被范围过滤掉的包数（per-cpu，只增）：开着过滤却一条流都没有时，它回答“是被过滤了”。
 * 与 `drops` 同口径：**每个 skb 记 1**（不按 gso_segs 展开），所以它是“有没有东西被丢”
 * 的信号，不是可以拿去和 `packets` 对账的精确报文数。 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} filtered SEC(".maps");

static __always_inline int proto_collected(__u8 proto)
{
    return proto == PROTO_TCP || proto == PROTO_UDP || proto == PROTO_ICMP ||
           proto == PROTO_ICMPV6;
}

static __always_inline int proto_has_ports(__u8 proto)
{
    return proto == PROTO_TCP || proto == PROTO_UDP;
}

/* 链路本地 / 组播 / 广播：对「和谁通信过」没有信息量，还会在 v6 主机上淹掉真实流量。 */
static __always_inline int v4_noise(const __u8 *a)
{
    return a[0] >= 224; /* 224/4 组播 + 240/4 保留（含 255.255.255.255） */
}

static __always_inline int v6_noise(const __u8 *a)
{
    int link_local = a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
    int multicast = a[0] == 0xff;
    return link_local || multicast;
}

/* 计一次丢弃。`planes` 是位掩码：解析层的丢弃（噪声地址 / 扩展头 / 三层 VLAN）
 * 对**每个在采的面**都算一次，否则「两个面都少了一段」时只有一个面看得见。 */
static __always_inline void note_drop(__u32 planes)
{
    if (planes & PLANE_INTERNET) {
        __u32 idx = PLANE_INTERNET_IDX;
        __u64 *counter = bpf_map_lookup_elem(&drops, &idx);
        if (counter)
            *counter += 1;
    }
    if (planes & PLANE_FULL) {
        __u32 idx = PLANE_FULL_IDX;
        __u64 *counter = bpf_map_lookup_elem(&drops, &idx);
        if (counter)
            *counter += 1;
    }
}

static __always_inline void note_filtered(void)
{
    __u32 zero = 0;
    __u64 *counter = bpf_map_lookup_elem(&filtered, &zero);
    if (counter)
        *counter += 1;
}

/* ── 采集范围：内网 / 保留 / 不可路由地址 ──
 *
 * 与 `scope.rs` 的注释同一张表（设计 §10.2）。必须在**逐包**路径上，所以只能做
 * 常量比较，不能查 LPM。站点自定义内网段（如 VPC 用公网段）属于后续项，
 * 目前只认下面这些标准段：漏判的方向是“多采”（而不是丢数据）。 */
static __always_inline int v4_internal(const __u8 *a)
{
    if (a[0] == 0)
        return 1; /* 0/8 本网络 */
    if (a[0] == 10)
        return 1; /* 10/8 */
    if (a[0] == 127)
        return 1; /* 127/8 环回 */
    if (a[0] == 169 && a[1] == 254)
        return 1; /* 169.254/16 链路本地 */
    if (a[0] == 172 && a[1] >= 16 && a[1] <= 31)
        return 1; /* 172.16/12 */
    if (a[0] == 192 && a[1] == 168)
        return 1; /* 192.168/16 */
    if (a[0] == 100 && a[1] >= 64 && a[1] <= 127)
        return 1; /* 100.64/10 CGNAT（云上常见） */
    if (a[0] >= 224)
        return 1; /* 224/4 组播 + 240/4 保留（含 255.255.255.255） */
    return 0;
}

static __always_inline int v6_internal(const __u8 *a)
{
    if (a[0] == 0) {
        /* `::/8`：含 `::`、`::1`；v4-mapped（`::ffff:a.b.c.d`，前 10 字节为 0）要看内嵌的 v4。
         * 边角：已废弃的 IPv4-compatible 写法 `::a.b.c.d` 会被当成内网（少采）——
         * Linux 不产生这种地址，不值得在逐包路径上多比 9 个字节。 */
        int v4_mapped = a[10] == 0xff && a[11] == 0xff;
        if (v4_mapped)
            return v4_internal(&a[12]);
        return 1;
    }
    if ((a[0] & 0xfe) == 0xfc)
        return 1; /* fc00::/7 ULA */
    if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
        return 1; /* fe80::/10 链路本地 */
    if (a[0] == 0xff)
        return 1; /* ff00::/8 组播 */
    return 0;
}

/* 这个包该不该进**公网面**的聚合表。
 *
 * `src` / `dst` **任意一个是公网**就留（只判 dst 会把入站全丢掉）。
 * 返回 0 = 丢弃（由调用方计 filtered）。
 *
 * 这是 `internet` 面**定义的一部分**，不是开关：全流量面（`full`）根本不走这里 ——
 * 所以这里不再读 map，「全采」不再是一个能被配错的状态。 */
static __always_inline int keep_in_scope(struct flow_key *key)
{
    if (key->family == 4) {
        if (!v4_internal(key->src) || !v4_internal(key->dst))
            return 1;
    } else {
        if (!v6_internal(key->src) || !v6_internal(key->dst))
            return 1;
    }
    return 0;
}

/* UTC 整分序号的桶：`(单调时钟 + 墙钟偏移) / 60s`。
 *
 * 直接算 `floor(epoch/60)`，桶边界就是 UTC 整分 —— 用户态拿到 `window_id` 乘 60 就是
 * 窗口起点，不需要再按「桶差」回推。偏移读不到（理论上不该发生）时退化为单调分桶，
 * 并给这一批记录标上 `truncated`，而不是静默换一种时间口径。 */
static __always_inline __u64 wall_window_id(__u32 planes)
{
    __u32 zero = 0;
    __u64 *offset = bpf_map_lookup_elem(&clock_offset, &zero);
    if (!offset) {
        note_drop(planes);
        return bpf_ktime_get_ns() / FLOW_WINDOW_NS;
    }
    return (bpf_ktime_get_ns() + *offset) / FLOW_WINDOW_NS;
}

/* 往一张表里累加。两张表各一份：BPF 里 map 指针必须是编译期常量（传参 / 用三元
 * 选表都会被 verifier 拒），所以宁可两段几乎一样的代码，并靠注释钉住同步。 */
static __always_inline int accumulate_net(struct flow_key *key, __u32 segments,
                                         __u32 l3_len)
{
    struct flow_val *value = bpf_map_lookup_elem(&flow_map, key);
    if (value) {
        value->packets += segments;
        value->bytes += l3_len;
        value->skb_count += 1;
        if (segments > 1)
            value->gso_skb_count += 1;
        /* `skb->wire_len` 是 5.14+ 的 ctx 字段：在 5.4/5.10 上访问它会让 verifier
         * **拒绝加载整个程序**（不是退化成 0）。为了守住 5.4 基线，这里不读它，
         * 线缆字节统一报 unavailable；5.14+ 的精确口径留给后续的程序变体。 */
        value->flags |= FLAG_WIRE_BYTES_MISSING;
        return 1;
    }

    struct flow_val fresh = {};
    fresh.packets = segments;
    fresh.bytes = l3_len;
    fresh.skb_count = 1;
    fresh.gso_skb_count = segments > 1;
    fresh.flags = FLAG_WIRE_BYTES_MISSING;
    /* LRU 满时会淘汰旧条目；更新失败说明真丢了，由调用方计入 drops。 */
    return bpf_map_update_elem(&flow_map, key, &fresh, BPF_ANY) == 0;
}

/* 与 `accumulate_net` 完全同构，只换表（见上面的注释）。 */
static __always_inline int accumulate_full(struct flow_key *key, __u32 segments,
                                           __u32 l3_len)
{
    struct flow_val *value = bpf_map_lookup_elem(&flow_map_full, key);
    if (value) {
        value->packets += segments;
        value->bytes += l3_len;
        value->skb_count += 1;
        if (segments > 1)
            value->gso_skb_count += 1;
        value->flags |= FLAG_WIRE_BYTES_MISSING;
        return 1;
    }

    struct flow_val fresh = {};
    fresh.packets = segments;
    fresh.bytes = l3_len;
    fresh.skb_count = 1;
    fresh.gso_skb_count = segments > 1;
    fresh.flags = FLAG_WIRE_BYTES_MISSING;
    return bpf_map_update_elem(&flow_map_full, key, &fresh, BPF_ANY) == 0;
}

/* 往指标字节计数表累加。per-CPU 表不能用 BPF_ANY 覆盖初始化：
 * 别的 CPU 可能已经在同一键上累加过；先 NOEXIST 建键，撞键再 lookup 累加。 */
static __always_inline int add_traffic(struct traffic_key *tkey, __u64 bytes)
{
    __u64 *value = bpf_map_lookup_elem(&traffic_map, tkey);
    if (value) {
        *value += bytes;
        return 1;
    }
    __u64 fresh = bytes;
    if (bpf_map_update_elem(&traffic_map, tkey, &fresh, BPF_NOEXIST) == 0)
        return 1;
    value = bpf_map_lookup_elem(&traffic_map, tkey);
    if (!value)
        return 0;
    *value += bytes;
    return 1;
}

/* 一次解析、按面入账。两个面共享同一份 skb 计数 —— 同一条公网流在两个面的记录里
 * `packets` / `bytes` 必须逐字段相同（下游不得相加，但可以互相校验）。
 *
 * `l2_hdr_len` 是**解析出来的** L2 头长度（以太头 + 已剥的 VLAN tag），
 * 不能传 `iface_cfg.l2_len`：那只是「这张卡有没有以太头」（14 / 0），
 * 拿它减带 tag 的包会每层少减 4 字节，`bytes` 因此偏大（真机用例钉着这条）。
 * L3 设备上它是 0，`skb->len` 本来就不含 L2，别硬减 14。
 * inline 函数最多 5 个参数（多了 clang 会退化成栈传参而拒绝编译），这里 5 个。
 * `record_flow` = 1 时同时进五元组聚合表（TCP/UDP/ICMP/ICMPv6）；= 0 时只进
 * 指标字节计数表（GRE/ESP 等其它 IP 协议、IPv6 扩展头）：带宽指标按 IP 字节算，
 * 不应因为流记录不解析该协议就漏掉；五元组记录仍守协议闭集。 */
static __always_inline int account(struct __sk_buff *skb, struct flow_key *key,
                                   __u32 l2_hdr_len, __u32 planes, int record_flow)
{
    key->window_id = wall_window_id(planes);
    key->ifindex = skb->ifindex;

    __u32 segments = skb->gso_segs ? skb->gso_segs : 1;
    __u32 l3_len = skb->len > l2_hdr_len ? skb->len - l2_hdr_len : skb->len;

    struct traffic_key tkey = {};
    tkey.window_id = key->window_id;
    tkey.ifindex = key->ifindex;
    tkey.direction = key->direction;

    int internet_kept = 0;
    if (planes & PLANE_INTERNET) {
        /* 范围过滤在**聚合之前**：东西向的包根本不进公网表，也就不会被每拍扫到、
         * 不会挤掉对外流（LRU 淘汰按写入顺序，这条顺序很重要）。 */
        internet_kept = keep_in_scope(key);
        if (!internet_kept)
            note_filtered();
    }

    if (planes & PLANE_FULL) {
        tkey.plane = PLANE_FULL_IDX;
        if (!add_traffic(&tkey, l3_len))
            note_drop(PLANE_FULL);
        if (record_flow && !accumulate_full(key, segments, l3_len))
            note_drop(PLANE_FULL);
    }
    if ((planes & PLANE_INTERNET) && internet_kept) {
        tkey.plane = PLANE_INTERNET_IDX;
        if (!add_traffic(&tkey, l3_len))
            note_drop(PLANE_INTERNET);
        if (record_flow && !accumulate_net(key, segments, l3_len))
            note_drop(PLANE_INTERNET);
    }
    return TC_ACT_OK;
}

static __always_inline int handle(struct __sk_buff *skb, __u8 direction)
{
    /* 这张卡的观测计划（attach 前用户态写入）。读不到就**不采** —— 宁可不采，
     * 也不要猜一个 L2/L3 形态把包解析错（猜错的后果是静默的错数据）。
     * 但“不采”必须**看得见**：计到两个面上（这时不知道哪个面该负责，两边都算不完整）。 */
    __u32 ifindex = skb->ifindex;
    struct iface_cfg *cfg = bpf_map_lookup_elem(&iface_cfg, &ifindex);
    if (!cfg || cfg->planes == 0) {
        note_drop(PLANE_INTERNET | PLANE_FULL);
        return TC_ACT_OK;
    }
    __u32 l2_len = cfg->l2_len;
    __u32 planes = cfg->planes;

    /* 按**包长**加载（上限 80）：
     * - 固定读 64 会让小于 64 字节的包（TCP ACK、UDP 探测、DNS 查询）整个失败；
     * - 用固定的几档（64/42/34）又会让"中间长度"的包丢端口 —— 例如 58 字节的 QinQ 帧
     *   （14 + 8 标签 + 20 + 8 + 8）端口落在 46，档位 42 就够不着。
     * 上限 80 而不是 64：QinQ(22) + IPv6 头(40) + 端口(4) = 66，64 会把端口切掉。
     * 栈缓冲先清零：未加载的尾部是 0，verifier 也只接受已初始化的读。 */
    __u8 buf[80] = {};
    __u32 len = skb->len;
    /* 下界：以太网 34 = 以太(14) + IPv4(20)；L3 设备只要 20（IPv4 头）。
     * 先判下界：只能读到的就是它自己那几十字节，不值得为它再进一次 helper。 */
    __u32 l3_min = l2_len == 0 ? 20 : 34;
    if (len < l3_min)
        return TC_ACT_OK;
    /* 上限**内联在三元表达式里**，不落成具名变量：真机 verifier 踩过 ——
     * 落成变量时 clang 会把**未收敛的** `skb->len` spill 到栈槽，再把栈值当
     * `bpf_skb_load_bytes` 的 size 参数，于是报 "R4 invalid zero-sized read:
     * u64=[0,4294967295]"。三元的结果是唯一会被 spill 的值，它的范围就是 [0,80]。 */
    if (bpf_skb_load_bytes(skb, 0, buf, len > 80 ? 80 : len) < 0) {
        /* 读不出来（截断帧 / 竞态）：计 drop，别让包无声消失。 */
        note_drop(planes);
        return TC_ACT_OK;
    }
    __u32 have = len > 80 ? 80 : len;

    __u32 l3;
    __u16 eth_proto;
    if (l2_len == 0) {
        /* L3 设备（tun / wireguard）：**没有以太头**，`buf[0]` 就是 IP 头首字节。
         * 读 `buf[12..13]` 当 ethertype 会静默一条流都采不到，所以这里用版本号推。 */
        l3 = 0;
        __u8 version_nibble = buf[0] >> 4;
        if (version_nibble == 4) {
            eth_proto = ETH_P_IP;
        } else if (version_nibble == 6) {
            eth_proto = ETH_P_IPV6;
        } else {
            return TC_ACT_OK;
        }
    } else {
        /* 剥 VLAN：单层 802.1Q 与 QinQ（802.1ad + 802.1Q）各一层，最多剥两层。
         * 每层 4 字节（TCI + 内层 ethertype）。 */
        l3 = ETH_HLEN;
        eth_proto = (__u16)((buf[12] << 8) | buf[13]);
#pragma unroll
        for (int tag = 0; tag < MAX_VLAN_TAGS; tag++) {
            if (eth_proto != ETH_P_8021Q && eth_proto != ETH_P_8021AD &&
                eth_proto != ETH_P_9100)
                break;
            if (have < l3 + 4)
                return TC_ACT_OK;
            l3 += 4;
            eth_proto = (__u16)((buf[l3 - 2] << 8) | buf[l3 - 1]);
        }
        /* 剥完上限仍是 VLAN TPID：三层以上标签，本版不解析。计 drop，别让它无声消失。 */
        if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD ||
            eth_proto == ETH_P_9100) {
            note_drop(planes);
            return TC_ACT_OK;
        }
    }

    struct flow_key key = {};
    key.direction = direction;

    __u8 version = buf[l3] >> 4;
    if (eth_proto == ETH_P_IP && version == 4) {
        /* 截断帧：头都没读全时地址会是 0。宁可少一条，也不要一条 0.0.0.0 的假流。 */
        if (have < l3 + 20)
            return TC_ACT_OK;
        __u32 ihl = (__u32)(buf[l3] & 0x0f) * 4;
        if (ihl < 20 || ihl > 40)
            return TC_ACT_OK;
        __u8 protocol = buf[l3 + 9];
        const __u8 *src = &buf[l3 + 12];
        const __u8 *dst = &buf[l3 + 16];
        if (v4_noise(src) || v4_noise(dst)) {
            /* 与改前一致：只有进采集集的协议把噪声计到 drops；非采集协议静默略过，
             * 避免把 IGMP 等组播计入 drops 后把同批正常流全部标成 truncated。 */
            if (proto_collected(protocol))
                note_drop(planes);
            return TC_ACT_OK;
        }
        key.family = 4;
        key.protocol = protocol;
        __builtin_memcpy(key.src, src, 4);
        __builtin_memcpy(key.dst, dst, 4);
        /* 不认识的协议（GRE / ESP 等）不进五元组记录，但带宽指标仍按 IP 字节计入。 */
        if (!proto_collected(protocol))
            return account(skb, &key, l3, planes, 0);

        /* 分片：非首片没有端口，仍记录字节/报文，但标 port_unavailable（不做重组）。 */
        __u16 frag = (__u16)(((buf[l3 + 6] & 0x1f) << 8) | buf[l3 + 7]);
        __u32 port_at = l3 + ihl;
        if (frag & 0x1fff || port_at + 4 > have) {
            key.flags |= FLAG_PORT_UNAVAILABLE;
        } else {
            if (proto_has_ports(protocol)) {
                __builtin_memcpy(&key.src_port, &buf[port_at], 2);
                __builtin_memcpy(&key.dst_port, &buf[port_at + 2], 2);
            } else {
                key.icmp_type = buf[port_at];
                key.icmp_code = buf[port_at + 1];
            }
        }
        return account(skb, &key, l3, planes, 1);
    }

    if (eth_proto == ETH_P_IPV6 && version == 6) {
        if (have < l3 + 40)
            return TC_ACT_OK;
        __u8 protocol = buf[l3 + 6];
        const __u8 *src = &buf[l3 + 8];
        const __u8 *dst = &buf[l3 + 24];
        if (v6_noise(src) || v6_noise(dst)) {
            if (proto_collected(protocol) || protocol == 0 || protocol == 43 ||
                protocol == 44 || protocol == 60)
                note_drop(planes);
            return TC_ACT_OK;
        }
        key.family = 6;
        key.protocol = protocol;
        __builtin_memcpy(key.src, src, 16);
        __builtin_memcpy(key.dst, dst, 16);
        if (!proto_collected(protocol)) {
            /* 扩展头（0 hop-by-hop / 43 routing / 44 fragment / 60 dest-opts）本版不解析。
             * 但要让这部分**可见**（进 drops）：否则 v6 主机上这段流量会无声消失。
             * 带宽指标按 IP 总长计入，五元组记录不产出。 */
            if (protocol == 0 || protocol == 43 || protocol == 44 || protocol == 60)
                note_drop(planes);
            return account(skb, &key, l3, planes, 0);
        }

        /* 不做扩展头解析：端口只在「直接是 TCP/UDP/ICMPv6」时可得（见设计 §7.5）。 */
        __u32 port_at = l3 + 40;
        if (port_at + 4 > have) {
            key.flags |= FLAG_PORT_UNAVAILABLE;
            return account(skb, &key, l3, planes, 1);
        }
        if (proto_has_ports(protocol)) {
            __builtin_memcpy(&key.src_port, &buf[port_at], 2);
            __builtin_memcpy(&key.dst_port, &buf[port_at + 2], 2);
        } else {
            key.icmp_type = buf[port_at];
            key.icmp_code = buf[port_at + 1];
            /* ICMPv6 的 ND（133-137）与 MLD（130-132,143）是持续噪音。 */
            if (key.icmp_type >= 130 && key.icmp_type <= 143) {
                note_drop(planes);
                return TC_ACT_OK;
            }
        }
        return account(skb, &key, l3, planes, 1);
    }

    return TC_ACT_OK;
}

SEC("classifier")
int flow_egress(struct __sk_buff *skb)
{
    return handle(skb, DIR_OUT);
}

SEC("classifier")
int flow_ingress(struct __sk_buff *skb)
{
    return handle(skb, DIR_IN);
}

char _license[] SEC("license") = "GPL";
