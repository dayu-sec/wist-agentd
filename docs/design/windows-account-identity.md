# 账号字段决策记录（SID）

> 状态：**已定**，2026-12-12。
> 本文只记"为什么这么定"。实现与落点见 [windows-server-v1-scope.md](./windows-server-v1-scope.md) §5.1。

## 决定

```text
account: { kind: "windows-sid" | "unix-uid", id: "S-1-5-21-…" | "1000", name: "CORP\\alice" | null }
```

- `id` 是平台无关的**外部键**：Windows 填 SID（一律大写），Linux 填 uid；
- `name` 只做展示，解析不出来就是 `null`，**不上报 `"unknown"`**；
- 一个版本内与旧字段 `uid` 双写，下一版删除 `uid`。

## 为什么是 SID，不是名字

Windows 只给 SID：进程 token、文件属主、事件日志（4624 `TargetUserSid`、4688 `SubjectUserSid`）里都是 SID，没有 `uid`。名字有三个致命问题：

| 场景 | 用名字 | 用 SID |
|---|---|---|
| 账号改名 | 历史断成两个人 | 同一个人 |
| 两台机器的本地 `Administrator` | 撞成一个 | 两个主体 |
| 删号后重建同名账号 | 合成一个人 | 两个主体 |
| 账号已删除（事件里） | 解析不出名字，彻底丢失 | 仍可追溯 |

## v1 不做什么

- **不做 AID**（平台账号表主键）、不做 SID→AID 映射、不做别名链、不做域迁移处理；
- **不采 ACL**：只采 owner，权限详情是另一个课题；
- **不采机器 SID 做资产身份**：它随重装变化，机器身份用 SMBIOS UUID。

## 什么条件下再引入 AID

同时满足才引入，否则 SID 直接当键就够：

1. 平台已有**账号主数据**（AD 同步 / HR / SSO），同一人会有多个来源；
2. 需要按账号**跨机聚合**（"这个人在哪些机器上登录过"）；
3. 需要账号级的**权限或告警订阅**（要挂在一个稳定对象上）。

届时的规则（先记在这里，不提前实现）：AID 单调分配不复用；同 SID 复同一 AID；**同名不同 SID 必须不同 AID**；改名沿用 AID、旧名进 alias。

## 已知边界

- Windows 上 SID 取数尚未实现（事件日志 exporter 在 P2、exec 在 P4）；在此之前 `account` 如实为 `null`，不编值；
- 桌面版的账号名可能属个人信息，采集范围另行处理（server 版不受影响）。
