//! 采集范围：**默认（也是现在的唯一行为）只留「一端是公网」的流量**。
//!
//! **出站和入站都在内** —— 判据是**对端**，不是方向：`src` / `dst` **任意一个是公网**就保留，
//! 两端都是内网（东西向）才丢。所以：
//!
//! | 场景 | `src` | `dst` | 结果 |
//! |---|---|---|---|
//! | 本机主动连公网 | 私网 | **公网** | 保留 |
//! | 公网回包 / 公网连进来 | **公网** | 私网 | 保留 |
//! | 本机有公网 IP，公网直连 | **公网** | **公网** | 保留 |
//! | 内网东西向（k8s / mesh / 同 VPC） | 私网 | 私网 | **丢弃**（计 `filtered`） |
//!
//! 只判 `dst` 会把入站整片丢掉（入站包的 `dst` 就是本机私网地址），而「谁在访问我」
//! 恰恰是最有价值的观测之一（暴露面分析的另一半）；入站连接数通常很少（只有开放端口），
//! 成本几乎不涨。这条取舍在 `linux.rs` 的真机用例里有专门一条断言钉着。
//!
//! 为什么默认只留涉公网：主机上真正有信息量的是「这台机器跟公网上谁通信」——暴露面、
//! 外联基线、C2/挖矿判定都要它；而东西向（内网互通，尤其 k8s / service mesh）在
//! **连接条数**上通常比对外多两个数量级，正好是聚合表容量与每拍扫描成本的大头。
//! 丢掉东西向不是省一点，是换一个量级（见设计 §10.2）。
//!
//! 真正的判定在 BPF 侧（`flow.bpf.c` 的 `v4_internal` / `v6_internal`）：
//! 那边必须逐包做，且不能查表。**两边的地址表必须一致** —— 改动时对照
//! `docs/design/host-ebpf-flow-collection.md` §10.2 的表格。
//!
//! 为什么**没有**配置项：规模化的部署里没人会去改每一台机器的 `agentd.toml`，
//! 本机开关加进去等于永远停在默认值（一个假的配置面）。真要让站点/主机改口径，
//! 只能走平台下发（现有 `discovery-policies:poll` 是最近的落点），那是单独的契约改动，
//! 见设计 §10.2 / §13 #9。

use super::FlowPlane;

/// 采集范围（**采集器级**的选面：同一个采集实例的所有网卡共用）。
///
/// 平台下发后，口径是**按网卡**（`iface:<name>`）的，那时这个枚举会被每个网卡的
/// 观测计划取代（见设计文档「采集面与观测计划」）。现在只有真机用例会选 `All`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FlowScope {
    /// 只保留「一端是公网」的流量（`src` 或 `dst` 是公网；**出站、入站都留**）。
    /// **生产唯一路径。**
    #[default]
    Internet,
    /// 不做地址范围过滤（含内网东西向）。成本随连接数线性上升。
    ///
    /// 目前只有真机用例走这条（它们发往私网地址，不切全采就测不到流）；
    /// 将来平台按 `iface:<name>` 下发全流量面。所以生产构建里它是"未构造"的。
    #[cfg_attr(not(test), allow(dead_code))]
    All,
}

impl FlowScope {
    /// 这个范围对应出哪个面（写进 BPF `iface_cfg.planes`）。
    ///
    /// 两个面是**互斥的选面**，不是叠加：`All` 走全流量表就不再同时写公网表 ——
    /// 否则同一张卡同一窗口会出两份记录，下游必须去重才能用，那是把一致性推给消费者。
    ///
    /// 为什么不再有 `as_str`：状态快照已经改成按 `planes`（两个面）描述，
    /// 这个枚举只剩「`auto` 选出的网卡进哪个面」这一个用途。
    pub(crate) const fn plane(self) -> FlowPlane {
        match self {
            Self::Internet => FlowPlane::Internet,
            Self::All => FlowPlane::Full,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_internet_only() {
        assert_eq!(FlowScope::default(), FlowScope::Internet);
        assert_eq!(FlowScope::default().plane(), FlowPlane::Internet);
    }

    #[test]
    fn scopes_map_to_planes() {
        // 两个面互斥：`all` 不是「两个面都写」，否则同一窗口会出两份记录。
        assert_eq!(FlowScope::Internet.plane(), FlowPlane::Internet);
        assert_eq!(FlowScope::All.plane(), FlowPlane::Full);
        // BPF 侧的位掩码与数组下标是两套值，别有地方把两者弄反。
        assert_eq!(FlowPlane::Internet.bit(), 1);
        assert_eq!(FlowPlane::Full.bit(), 2);
        assert_eq!(FlowPlane::Internet.index(), 0);
        assert_eq!(FlowPlane::Full.index(), 1);
    }
}
