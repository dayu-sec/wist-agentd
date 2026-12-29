# 代码签名建立指南（Windows 制品）

> 目标：让 `wist-agentd` 的 Windows 制品在客户机上**不被 SmartScreen / EDR 拦**。
> 结论：**可以在 GitHub CI 里完成**，但方式取决于你用哪条路（云签名 vs 硬件 Token）。

## 0. 先记住一条硬规则

2023-06 起 CA/B Forum 要求：**OV/EV 代码签名私钥必须存放在 FIPS 140-2 Level 2 的
硬件（Token / HSM）里，不可导出**。所以：

- ❌ 不能把 `.pfx` 放进 GitHub Secrets 然后 `signtool /f`（拿不到合规证书，也导出不了）；
- ✅ 要么用**云签名服务**（私钥在云 HSM，CI 调 API）；
- ✅ 要么用**自托管 runner / 内网签名机**（Token 插在那台机器上）。

### 0.1 地域资格（2026-12 官方口径，重要）

Azure Artifact Signing（原 Trusted Signing）的 **Public Trust** 身份验证只接受以下
国家/地区注册的组织：美国、加拿大、欧盟、英国、澳大利亚、新西兰、日本、韩国、新加坡、
瑞士、挪威、以色列；Individual 仅限美国/加拿大且需付费订阅。**中国大陆、香港、台湾
不在名单内**（UAE 也不在）。开源项目身份不会豁免这条地域要求。

因此：

- 主体在 support 区域（或有真实海外主体）：走路线 A；
- 只有中国大陆主体：走路线 B（OV/EV）或开源专用路线（SignPath Foundation /
  Certum Open Source），不要押 Azure Public Trust。
- 地区名单会变，注册前以[官方 quickstart](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart) 为准。

## 1. 三条路线对比

| 路线 | 能在 GitHub CI 完成？ | 成本 | 周期 | 适用 |
|---|---|---|---|---|
| **A. Azure Artifact Signing** | ✅ 托管 runner 即可 | ≈ $9.99/月 | 身份验证 1–30 工作日 | 小团队、CI 优先（主体须在支持地区） |
| **B. OV/EV + 硬件 Token** | ⚠️ 只能用**自托管 runner**（Token 插不上托管 runner） | OV ≈ $200–400/年；EV ≈ $400–700/年 | 组织验证 + 邮寄 1–3 周 | 客户/招标指定 CA |
| C. 自签名 | ✅ 随便签 | 0 | 分钟级 | 只用于内部流程演练 |

## 2. 路线 A：Azure Artifact Signing（原 Trusted Signing，纯 CI）

```
1. Azure 订阅 → 创建 Artifact Signing Account（East US / West Europe）
2. Identity Validation（组织：营业执照；个人：证件）→ 1–3 工作日
3. 建 Certificate Profile（Public Trust）
4. 建 Service Principal，授予该账户的 "Artifact Signing Certificate Profile Signer"
5. 在 GitHub 仓库配置：
     secrets: AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET
     vars:    ENABLE_CODE_SIGNING=true
              TRUSTED_SIGNING_ENDPOINT=https://eus.codesigning.azure.net/
              TRUSTED_SIGNING_ACCOUNT=<account>
              TRUSTED_SIGNING_PROFILE=<profile>
```

CI 已经接好（`.github/workflows/release.yml`）：签名步骤在 **打包之前** 签 exe，
随后有一步 `Verify signatures` 做 `Get-AuthenticodeSignature` 校验，不通过就让发布失败。

> 服务已更名为 **Artifact Signing**；GitHub Action 也从 `azure/trusted-signing-action`
> 改名为 **`azure/artifact-signing-action`**，输入名改为 `signing-account-name`。
> 当前 `release.yml` 仍是旧 action/旧输入名；真正启用 Azure 前要先同步升级。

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

## 3.1 路线 D：GlobalSign OV + Azure Key Vault HSM（现行，已落地）

私钥在 Key Vault Premium 的 HSM 里生成（RSA-HSM **4096**——GlobalSign 中国站对
3072 的 CSR 直接报「Key算法错误」，其官方 Azure 指南写的也是 4096）、不可导出；
CI 用 GitHub OIDC 联合凭据换短期 Azure 令牌，AzureSignTool 调 Key Vault 签名。
没有 client secret、没有 .pfx。

已建资源（2026-12-29）：

- Key Vault `dayu-codesigning`（资源组 `rg-codesigning`，East Asia，Premium），
  证书 `codesigning4096`，GlobalSign OV，指纹
  `FC3EC213AF5FDCBA2FF9B42B3E8DEBBAED0028B0`，有效期至 2027-12-30；
- Entra 应用 `wist-agentd-signing`，联合凭据主体限定：
  `repo:dayu-sec@267215319/wist-agentd@1368345856:ref:refs/tags/v*`（正式发版）与
  `repo:dayu-sec@267215319/wist-agentd@1368345856:ref:refs/heads/alpha`（发版分支）。
  注意本仓库已启用不可变 OIDC subject（`use_immutable_subject: true`），
  主体必须带 `@<owner-id>/<repo>@<repo-id>` 前缀，写成
  `repo:dayu-sec/wist-agentd:...` 会报 `AADSTS700213`；
- Key Vault access policy（最小权限）：证书 Get、密钥 Sign/Get、机密 Get
  （AzureSignTool 读证书时要 secret get，缺了会 403）。

GitHub 仓库 vars（Settings → Secrets and variables → Actions → Variables，
都是非机密标识，不要放 secrets）：

```
ENABLE_CODE_SIGNING=true
AZURE_CLIENT_ID=<wist-agentd-signing 的应用程序(客户端) ID>
AZURE_TENANT_ID=52e83708-689b-4028-8e9f-58d616715d3c
AZURE_SUBSCRIPTION_ID=2f86d948-fbd1-4383-a6ab-45fcbc0eb842
```

流程：`release.yml` 在 Windows 矩阵项打包前签三件 exe 并验签（Status=Valid、
指纹断言、时间戳非空）；手动验证走 `.github/workflows/signing-azure.yml`
（workflow_dispatch，构建→签 exe→打 MSI 并签→验签→上传 artifact，不发 Release）。
本地打包脚本对应 `-SignMode Azure`（先 `az login`）。

注意：

- OV 证书 SmartScreen 信誉靠下载量累积，初期仍可能弹窗；这不是签名坏了；
- Azure 订阅免费额度到期（约 2027-01-24）前必须转即用即付，否则 Key Vault
  停用、签名全线断；
- 证书 2027-12-30 到期，续费要提前走组织验证 + 新 CSR（仍 4096）。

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

我们当前处境（试点 + 少量客户机器）：中国大陆主体不满足 Azure Public Trust
地域要求（§0.1），已走路线 D（GlobalSign OV + Key Vault HSM）；对外大规模
分发或客户招标要求时再评估 EV。

## 6. 自签名（今天就能跑通流水线）

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=Dayu Security (Test)" -KeyUsage DigitalSignature `
  -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2)

pwsh dev/package-agentd-windows.ps1 -Version <v> -BinDir <release> -CertThumbprint $cert.Thumbprint
```

自签名制品**外部机器仍会拦**，只用于验证"签名 → 验签 → 打包"链路。

### 6.1 GitHub Actions 自签名冒烟（已落地）

`.github/workflows/signing-smoke.yml` 在 `windows-2022` 上完整验证：

1. `cargo build --release --target x86_64-pc-windows-msvc`
2. 生成一次性自签名 Code Signing 证书（`New-SelfSignedCertificate`，私钥只在本次
   runner 的 CurrentUser store；证书仅导出 `.cer` 公钥）；
3. 把公钥证书临时导入 **LocalMachine Root + TrustedPublisher**（只在本 runner 内，
   不改变任何客户机信任）；
4. 用 `dev/package-agentd-windows.ps1 -BuildMsi -CertThumbprint`：先签三件 exe，再打
   zip，最后签 MSI；
5. 解压 zip 并用 `Get-AuthenticodeSignature` 逐件校验：`Status = Valid`、发布者
   thumbprint 与本次证书一致、`TimeStamperCertificate` 非空；MSI 同样校验；
6. 上传 zip / MSI / 公钥证书为 **workflow artifact**（不创建 GitHub Release）。

- 触发：手动 `workflow_dispatch`，或推送 `signing-smoke-*` tag；
- 该自签名证书**只用于验证流程**，制品不可对客户分发；正式签名仍走路线 A/B。
- 当前 workflow 已在 `1d02d77` 提交并跑通（run 50631235464）。

## 7. macOS（如果继续做）

| 项 | 内容 |
|---|---|
| 证书 | Apple Developer Program（$99/年）→ **Developer ID Application** |
| 签名 | `codesign --sign "Developer ID Application: …" --options runtime --timestamp` |
| 公证 | `xcrun notarytool submit --wait` + `xcrun stapler staple` |
| 必需 | Hardened Runtime；无公证 = Gatekeeper 直接拦，与 Windows 未签名等价 |
