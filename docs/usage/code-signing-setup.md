# 代码签名建立指南（Windows 制品）

> 目标：让 `wist-agentd` 的 Windows 制品在客户机上**不被 SmartScreen / EDR 拦**。
> 结论：**可以在 GitHub CI 里完成**，但方式取决于你用哪条路（云签名 vs 硬件 Token）。

## 0. 先记住一条硬规则

2023-06 起 CA/B Forum 要求：**OV/EV 代码签名私钥必须存放在 FIPS 140-2 Level 2 的
硬件（Token / HSM）里，不可导出**。所以：

- ❌ 不能把 `.pfx` 放进 GitHub Secrets 然后 `signtool /f`（拿不到合规证书，也导出不了）；
- ✅ 要么用**云签名服务**（私钥在云 HSM，CI 调 API）；
- ✅ 要么用**自托管 runner / 内网签名机**（Token 插在那台机器上）。

## 1. 三条路线对比

| 路线 | 能在 GitHub CI 完成？ | 成本 | 周期 | 适用 |
|---|---|---|---|---|
| **A. Azure Trusted Signing** | ✅ 托管 runner 即可 | ≈ $9.99/月 | 身份验证 1–3 工作日 | 小团队、CI 优先 |
| **B. OV/EV + 硬件 Token** | ⚠️ 只能用**自托管 runner**（Token 插不上托管 runner） | OV ≈ $200–400/年；EV ≈ $400–700/年 | 组织验证 + 邮寄 1–3 周 | 客户/招标指定 CA |
| C. 自签名 | ✅ 随便签 | 0 | 分钟级 | 只用于内部流程演练 |

## 2. 路线 A：Azure Trusted Signing（推荐，纯 CI）

```
1. Azure 订阅 → 创建 Trusted Signing Account（East US / West Europe）
2. Identity Validation（组织：营业执照；个人：证件）→ 1–3 工作日
3. 建 Certificate Profile（Public Trust）
4. 建 Service Principal，授予该账户的 "Trusted Signing Certificate Profile Signer"
5. 在 GitHub 仓库配置：
     secrets: AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET
     vars:    ENABLE_CODE_SIGNING=true
              TRUSTED_SIGNING_ENDPOINT=https://eus.codesigning.azure.net/
              TRUSTED_SIGNING_ACCOUNT=<account>
              TRUSTED_SIGNING_PROFILE=<profile>
```

CI 已经接好（`.github/workflows/release.yml`）：签名步骤在 **打包之前** 签 exe，
随后有一步 `Verify signatures` 做 `Get-AuthenticodeSignature` 校验，不通过就让发布失败。

> 为什么签名必须在打包之前：zip 是快照。先打 zip 再签 exe，zip 里仍是未签名的那一份
> —— 这也是本地打包脚本 `dev/package-agentd-windows.ps1` 早期的一个真 bug，已修。

## 3. 路线 B：OV/EV + 硬件 Token（自托管 runner）

```
1. 选 CA（Sectigo / DigiCert / GlobalSign / Certum…）→ 提交组织验证
2. 收到 Token（FIPS 140-2 L2）→ 导入到一台 Windows 机器（签名机）
3. 把这台机器注册为 **self-hosted runner**（仓库私有，只接 release tag 任务）
4. runner 上装 Windows SDK（提供 signtool）+ CA 中间证书
5. CI 用与本地脚本相同的命令签名：
     signtool sign /sha1 <thumbprint> /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 <exe>
```

安全注意：

- 自托管 runner **不要**对 PR 开放（否则任何人 push PR 就能用你的证书签名）；
- 只允许 `push tag` 触发；runner 组权限收紧到 release workflow；
- 签名机上的 Token 设 PIN，且不落盘。

## 4. 验证（签完必须过）

```powershell
signtool verify /pa /v .\wist-agentd.exe
Get-AuthenticodeSignature .\wist-agentd.exe | Format-List Status, SignerCertificate
Get-AuthenticodeSignature .\wist-agentd.exe | Select-Object -ExpandProperty TimeStamperCertificate
```

| 检查 | 期望 |
|---|---|
| `Status` | `Valid` |
| `SignerCertificate.Subject` | 你的公司名 |
| `TimeStamperCertificate` | **非空**（没有时间戳，证书过期后签名失效） |

## 5. OV vs EV 怎么选

| | OV | EV |
|---|---|---|
| SmartScreen | 需要累积信誉（新证书前几周会弹窗） | 立即有信誉 |
| 价格 | 便宜一半 | 贵 |
| 适用 | 内部推广 / 灰度 | 对外大规模分发、客户要求 |

我们当前处境（试点 + 少量客户机器）：**先上 Azure Trusted Signing**；
若客户招标指定 CA，再按路线 B 买 OV（对外大规模分发时升级 EV）。

## 6. 自签名（今天就能跑通流水线）

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=Dayu Security (Test)" -KeyUsage DigitalSignature `
  -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2)

pwsh dev/package-agentd-windows.ps1 -Version <v> -BinDir <release> -CertThumbprint $cert.Thumbprint
```

自签名制品**外部机器仍会拦**，只用于验证"签名 → 验签 → 打包"链路。

## 7. macOS（如果继续做）

| 项 | 内容 |
|---|---|
| 证书 | Apple Developer Program（$99/年）→ **Developer ID Application** |
| 签名 | `codesign --sign "Developer ID Application: …" --options runtime --timestamp` |
| 公证 | `xcrun notarytool submit --wait` + `xcrun stapler staple` |
| 必需 | Hardened Runtime；无公证 = Gatekeeper 直接拦，与 Windows 未签名等价 |
