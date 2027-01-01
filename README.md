# SMV — 本地安全内存中转站原型（Windows / C）

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

SMV（Secure Memory Vault）是一个**纯用户态**的 Windows 工具，包含命令行版本和一个会话式原生 GUI：用户指定大小的专用内存区在稳定状态下只保存 AES-256-GCM 密文；明文只在锁定暂存区或 GUI 原地转换期间短暂存在；数据和密钥页尽量用 `VirtualLock` 锁定；正常退出或手动销毁时先用 `BCryptGenRandom` 随机覆写、再用 `SecureZeroMemory` 清零后释放。

本项目**没有内核驱动**。`VirtualLock`、Windows CNG（`BCrypt` / `NCrypt`）、TPM 密钥存储提供程序都在用户态提供，需求不需要驱动；因此也避免了驱动签名、内核崩溃风险和额外的攻击面。

> 这是安全研究/原型工具，不是经过审计的生产级密钥库。主要用于本机样本中转、模型训练数据暂存和内存加密流程验证。请先阅读“安全边界”和“已知限制”。

## Git 仓库说明（源码与编译产物分开）

- Git 仓库的 `main` 分支只提交源码、脚本、测试、文档、截图以及构建所需的第三方 `tools/7za.exe`；`bin/`、`build/`、Ghidra 发行版和本机生成的 `baseline.txt`/`settings.ini` 不进入 Git。
- 预编译的 Windows 产物单独放在 GitHub Releases 中（`smv.exe`、`smv_gui.exe`、`smv_ghidra.dll`），不随源码分支提交。
- 反编译功能需要额外准备 Ghidra 12.2 DEV 与 JDK 21：从发布说明/上游取得 Ghidra 后放到 `bin\ghidra_12.2_DEV`，并安装 JDK 21。Git 仓库不包含约 0.87 GB 的 Ghidra 发行版。
- 源码构建仍使用 `build.cmd`；签名脚本 [`tools/sign-smv.ps1`](tools/sign-smv.ps1) 和公开证书 [`tools/smv-codesign.cer`](tools/smv-codesign.cer) 随源码仓库提供。

## 许可证

本项目原创代码、文档、脚本、截图及发布产物采用 **MIT + NO CLAUDE License (MITNC-1.0)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。它在 MIT 风格许可的基础上排除了 Anthropic, PBC 及其关联方、代表和相关自动化系统；由于点名排除特定主体，它不是 OSI 认证的开源许可证，而是 source-available 许可证。完整条款见 [`LICENSE`](LICENSE)；上游 1.0 文本已冻结于 [the-shop/mitnc](https://github.com/the-shop/mitnc/blob/v1.1/versions/MITNC-1.0/LICENSE)。

- 除 Excluded Party 外，允许使用、复制、修改、合并、发布、分发、再许可和销售；Anthropic, PBC 及其 Affiliates、其代表以及代表其运行的爬虫/模型/服务被排除（定义见 [`LICENSE`](LICENSE) 第 2 节）。
- 再分发时请保留完整 `LICENSE`（含版权声明、许可声明和 Section 2）；衍生作品仍受 Section 2 约束；不得向 Excluded Party 再许可或提供本项目。
- 该许可证包含针对 Excluded Party 的文本与数据挖掘退出/权利保留（含 EU Directive 2019/790 Art. 4(3) 及等效法律）；具体以 [`LICENSE`](LICENSE) 为准。
- 第三方组件不因本许可证改变其原许可证：随附的 `tools/7za.exe`（7-Zip 23.01）仍受 GNU LGPL 约束（见 [`tools/7zip-LICENSE.txt`](tools/7zip-LICENSE.txt)）；Ghidra 12.2 DEV（若另行放入 `bin/ghidra_12.2_DEV`）仍受 Apache-2.0 约束；JDK 21 等外部组件受其各自许可证约束。
- 本许可证只适用于项目作者拥有版权的原创部分；不要移除任何第三方/上游代码的许可证与声明。

## 1. 交付内容

| 路径 | 说明 |
| --- | --- |
| [`src/smv.c`](src/smv.c) | 完整 C 源码（单文件，约 3,500 行） |
| [`bin/smv.exe`](bin/smv.exe) | 已在本机编译的 x64 Release 可执行文件（静态 `/MT`） |
| [`src/smv_session.c`](src/smv_session.c) / [`src/smv_session.h`](src/smv_session.h) | GUI 使用的会话核心 C API（复用同一套 vault/CNG 实现；含 SHA-256、导出、流式读取） |
| [`src/smv_gui.cpp`](src/smv_gui.cpp) | 原生 Direct2D + DirectWrite 自绘 GUI（工具栏、状态面板、显式打包/上报/导出/反编译） |
| [`bin/smv_gui.exe`](bin/smv_gui.exe) | 会话式 GUI 可执行文件（静态 `/MT`，内嵌 7za） |
| [`src/smv_pack.cpp`](src/smv_pack.cpp) / [`src/smv_pack.h`](src/smv_pack.h) | 内嵌 7-Zip 打包辅助（ZIP/7z，密码 `infected`，样本经管道传入，不写明文暂存文件） |
| [`src/smv_report.cpp`](src/smv_report.cpp) / [`src/smv_report.h`](src/smv_report.h) | 漏报模板与 `mailto:` 链接生成（Outlook/火绒/360/Microsoft Defender） |
| [`src/smv_baseline.cpp`](src/smv_baseline.cpp) / [`src/smv_baseline.h`](src/smv_baseline.h) | 安全基线检查、上次/本次结果解析、检测时机设置、TPM 信息（TBS/WMI，回退系统 TpmTool）和 WinVerifyTrust 签名校验 |
| [`src/smv_ghidra.cpp`](src/smv_ghidra.cpp) / [`src/smv_ghidra.h`](src/smv_ghidra.h) | 原生 Ghidra headless DLL 接口；优先使用随附 Ghidra，并检查 JDK 21 |
| [`bin/smv_ghidra.dll`](bin/smv_ghidra.dll) | 反编译接口 DLL；需要与 `smv_gui.exe` 放在同一目录 |
| `bin/ghidra_12.2_DEV/` | **随附的完整 Ghidra 12.2 发行版**（Apache-2.0，约 0.87 GB、6597 个文件），无需另行安装 Ghidra |
| [`src/smv_gui.rc`](src/smv_gui.rc)、[`src/smv_ghidra.rc`](src/smv_ghidra.rc)、[`src/smv_resources.h`](src/smv_resources.h) | 资源脚本（7za、许可文本、Ghidra post-script） |
| [`tools/7za.exe`](tools/7za.exe) / [`tools/7zip-LICENSE.txt`](tools/7zip-LICENSE.txt) | 内嵌的 7-Zip 独立命令行工具（23.01）及其 LGPL 许可文本 |
| [`tools/ghidra/SMVDecompile.java`](tools/ghidra/SMVDecompile.java) | Ghidra headless 反编译 post-script（同时嵌入 DLL 资源） |
| [`build.cmd`](build.cmd) | 自动查找 Visual Studio Build Tools 并编译 CLI、GUI 和 `smv_ghidra.dll` |
| [`tools/sign-smv.ps1`](tools/sign-smv.ps1)、[`tools/install-smv-cert.ps1`](tools/install-smv-cert.ps1)、[`tools/smv-codesign.cer`](tools/smv-codesign.cer) | 使用当前用户私钥自签名三件产物；把公开证书导入当前用户 Root/TrustedPublisher；随附公开证书 |
| [`tools/grant-lock-pages.ps1`](tools/grant-lock-pages.ps1) | 为 Windows 家庭版或其他无 `secpol.msc` 的系统授予“锁定内存页”用户权限 |
| [`tools/create-desktop-shortcut.ps1`](tools/create-desktop-shortcut.ps1) | 在桌面创建指向 `bin\smv_gui.exe` 的快捷方式 |
| [`examples/demo.cmd`](examples/demo.cmd) | 可直接运行的演示脚本 |
| [`samples/sample.bin`](samples/sample.bin) | README 文件往返示例使用的 1024 字节示例输入 |
| [`tests/smoke.cmd`](tests/smoke.cmd) | 快速回归脚本 |
| [`tests/commands.txt`](tests/commands.txt) | 冒烟测试使用的交互命令脚本 |

**已完成的验证（本机）**

- 内置自检 `bin\smv.exe selftest`：15 项全部通过。
- GUI 核心自检 `bin\smv_gui.exe --selftest samples\sample.bin`：通过；每次自检会连续查看两次，校验“原地解密 → 生成预览 → 重新加密”后的第二次解密结果一致。
- 类型/文件头分析已用本机 `smv.exe`（PE32+ x64）、合成 ELF64、ZIP、PDF、PNG、OLE/CFB、Java class、HTML、UTF-8 文本和未知二进制样本核对；列表显示类型标记，查看器显示头部摘要和前 32 字节十六进制。
- GUI 多选/拖拽导入：已用合成的多选文件对话框缓冲区和 `WM_DROPFILES` 数据验证，单文件、多文件均按顺序入列并建立项目。
- GUI 导入/查看已改为在已锁定数据区内原地加解密，不再分配第二份与文件等大的明文暂存区。授予“锁定内存页”权限并重新登录后，通过普通桌面 Shell 启动的严格模式自检对 208 KiB 和 26 MB 样本均通过。
- 多项目累计工作集修复已用 6 个 26 MB 会话项同时严格打开验证通过（测试时仅关闭了独立的低可用内存 reserve 检查，以排除当前机器内存占用对测试的影响）。
- **SHA-256 与导出**：导入时计算的 SHA-256 与 `Get-FileHash -Algorithm SHA256` 一致；经会话导出 API 写出的原始明文哈希也与源文件一致；锁定字节计数在打开/关闭项目时正确归零。
- **内嵌 7-Zip 打包**：已验证 ZIP（ZipCrypto）和 7z（AES-256）的 `infected` 密码保护；解压内容 SHA-256 与源文件一致，错误密码被拒绝；样本明文通过匿名管道进入 `7za`，未创建明文暂存文件。
- **Ghidra 反编译**：`smv_ghidra.dll` 优先找到随附的 `ghidra_12.2_DEV`，直接调用对 PE 样本返回约 295 KB 的非空伪 C；GUI 完整流程（确认→临时样本→后台分析→`SMV Ghidra 反编译 - ...` 查看器）已通过桌面会话验证。默认临时目录不可写时，临时样本/Ghidra 工作目录会自动回退到 `bin` 并在完成后清除。
- **JDK 检测**：`JAVA_HOME`/`PATH` 中有 JDK 21 时正常反编译；清空 JDK 环境后 DLL 返回 JDK 缺失，GUI 显示“SMV - 需要 JDK 21”并准备打开 Adoptium Temurin 21 下载页。
- **GUI 布局**：新工具栏（SHA-256 / 打包 / 上报 / 导出 / 反编译）和底部“中转站”实时状态行已通过实际 1000×700 窗口渲染核对；状态行显示项目数、已锁定字节、可用物理内存与 exe 所在磁盘剩余空间。
- **反编译方式**：DLL 层验证了“全部函数”与“仅入口 / 导出函数”两种模式；对 208896 字节 `smv_msdtc.exe` 得到全部 282 个函数（约 295 KB 伪 C）和 1 个入口函数。GUI 菜单已接入这两种模式及“在 Ghidra GUI 中打开（持久项目）”；后者已通过 DLL 实际导入项目并用 `ghidraRun.bat` 启动 Ghidra GUI（自动使用项目旁的 `.smv-ghidra-profile`，避免受用户 Ghidra 配置/权限影响）。
- **查看器**：已通过桌面会话渲染核对新增的“查找… / 复制全部 / 保存… / 关闭”按钮；仍不提供内嵌文本选择，查找会滚动到匹配位置而不做高亮。Ctrl+C/Ctrl+S/Ctrl+F 快捷键、保存前后确认和查找对话框逻辑已接入，但保存和查找的完整交互未做自动化测试。
- **安全基线页面**：在 200% DPI 下通过桌面会话验证了“安全基线”概要页、“安全核心功能”详情页、TPM 详情页、检测时机开关（保存为 `settings.ini` 并恢复）、启动时不合格弹窗和页面导航；概要页显示本次/上次统计。导入/每 60 秒检查与手动检查共用同一检查入口；定期检查只在问题签名变化时弹窗。合规状态“无需执行任何操作。”为界面分支，当前非提升测试环境因管理员/句柄/驱动等检查未通过而无法实测该分支。
- **本机 TPM 2.0**：TBS 读取到 TPM 2.0 和证明/存储状态；`Win32_Tpm` WMI 在非提升/受限会话返回访问拒绝时，程序自动回退到系统 `TpmTool.exe getdeviceinformation`，TPM 页显示 `Microsoft (MSFT)`、`10.6.0.4`、规范 2.0、PPI 1.3、子版本 `1.59 (Thursday, June 18, 2020)` 和 PC Client 1.05。该回退依赖 Windows 自带 TpmTool 的输出格式。
- **自签名与信任**：三件产物已由当前用户 `CN=SMV Local Code Signing` 证书签名（SHA-1 指纹 `2DAB6F4A08236F289510EEA1DA054FEDD6AF5C8D`，有效期至 2031-12-26）；`signtool verify /pa /v` 通过，当前用户 Root 和 TrustedPublisher 已导入公开证书。签名仅在本机当前用户受信任，不是公共可信代码签名。
- **安全基线检查项**：管理员权限、自身签名、调试器、进程句柄、驱动枚举、已知漏洞驱动黑名单、驱动阻止列表、Secure Boot、HVCI、System Guard、崩溃转储、WER 转储、页文件、休眠、TPM、安全软件共 15 项；已实现启动/导入/手动不合格弹窗和定期检查（问题签名变化时）弹窗策略，本次实际验证了启动路径。检查为启发式，不是完整漏洞扫描器。
- **内存回落**：销毁项目或退出后通过 `K32EmptyWorkingSet` 回收工作集；用 26 MiB 样本实测，关闭后工作集从约 35 MB 回落到约 0.27 MB。
- `tests\smoke.cmd`：通过。
- 严格锁定模式（未加 `--allow-unlocked`）：16 KiB 数据区 + 密钥页 `VirtualLock` 成功，`info` 显示 `LOCKED`。
- 64 MiB 及 4 GiB 的测试使用 `--allow-unlocked`；4 GiB 的分配、`info`、销毁在本机成功（约 1.7 秒）。
- 二进制文件往返测试：1024 字节二进制样本 [`samples/sample.bin`](samples/sample.bin) 经 `write --file` → `read --out` 后 SHA-256 完全一致。
- 非法 UTF-8 的 `read` 被拒绝；控制字符、ANSI ESC、双向控制字符在 `--text` 模式被转义。
- CLI `bin\smv.exe tpmcheck`：本机 TBS 可用，ephemeral TPM RSA 密钥、TPM seal/unseal 往返测试通过。`tpmcheck` 在 TPM 不可用时仍返回诊断结果，不会把“无 TPM”当作程序错误。

测试环境：Windows NT 10.0.26300 x64；MSVC 19.52.37032（VS 2026 14.52）；Windows SDK 10.0.26100.0；PowerShell 5.1；内嵌 7-Zip 23.01；随附 Ghidra 12.2 DEV；JDK 21（Temurin 21.0.13.1）。运行 GUI 时不需要 Visual Studio；Ghidra 已随附，反编译只另需 JDK 21。

## 2. 依赖与编译

### 2.1 依赖

- Windows 10/11 x64。
- 编译需要 MSVC 工具链（Visual Studio 2022 Build Tools 或更新版本，带“使用 C++ 的桌面开发”工作负载）和 Windows 10/11 SDK。
- **不链接第三方代码库**：加密全部调用 Windows CNG（`bcrypt.lib`、`ncrypt.lib`），TPM 检测使用 `tbs.lib`；安全基线使用 `wintrust.lib`、`crypt32.lib`、`psapi.lib` 等系统库，并在 `Win32_Tpm` WMI 不可用时调用 Windows 自带的 `TpmTool.exe` 读取 TPM 信息。打包功能使用项目内嵌的 `tools/7za.exe`（7-Zip 23.01，LGPL，许可见 `tools/7zip-LICENSE.txt`），它不会链接进 SMV，而是在打包时临时释放到私有临时目录后执行。
- **Ghidra 已随附；JDK 21 是唯一另行安装的反编译依赖**：完整 Ghidra 12.2 发行版以目录形式放在 `bin\ghidra_12.2_DEV`（约 0.87 GB），未打入 EXE 资源；`smv_ghidra.dll` 是原生包装层，GUI/DLL 会自动定位 exe 同目录的 `ghidra*`。JDK 不随附；缺失或低于 21 时代码会引导/跳转到 Adoptium Temurin 21 下载页，安装后需重启 SMV。
- 生成的 EXE 使用 `/MT` 静态链接 C 运行时，不依赖 VC++ Redistributable。

### 2.2 安装编译工具（可选）

如果机器上已经有 Visual Studio Build Tools，可跳过。管理员终端中执行：

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools --exact `
  --accept-package-agreements --accept-source-agreements `
  --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

也可以从 Visual Studio Installer 安装 “Build Tools for Visual Studio 2022” 并勾选“使用 C++ 的桌面开发”。安装工具链通常需要管理员权限。

### 2.3 编译

在工作区根目录执行：

```cmd
build.cmd
```

成功后会生成 `bin\smv.exe`、`bin\smv_gui.exe` 和 `bin\smv_ghidra.dll`。脚本会优先使用当前开发者命令提示符；否则通过 `vswhere.exe` 查找 Visual Studio 并调用 `vcvars64.bat`。编译还会用 `rc.exe` 把 `7za.exe`、许可文本和 Ghidra post-script 嵌入资源。链接时嵌入 `asInvoker` 清单，普通启动不会自动请求管理员权限；只有用户在启动授权提示中明确同意后，才会通过 UAC 运行内置的权限授予步骤。

编译完成后，`build.cmd` 会调用 `tools\sign-smv.ps1`：若当前用户证书存储中已有 `CN=SMV Local Code Signing` 且带私钥的证书，就用它对三件产物签名；没有证书时只给出“本地代码签名被跳过”的提示。签名使用当前用户私钥（不出证书存储、不导出 PFX）。公开证书在 `tools\smv-codesign.cer`；运行 `powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\install-smv-cert.ps1` 可把它加入当前用户的“受信任的根证书颁发机构”和“受信任的发布者”（加 `-Machine` 需管理员）。如果证书丢失或需要换机，需要用 `New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SMV Local Code Signing'` 重新创建并重新导出/安装公开证书；之后重新运行 `build.cmd` 即可自动签名。`signtool verify /pa /v bin\smv_gui.exe` 可验证签名和本机信任链。

如果 GUI 链接时报 `LNK1104: 无法打开文件 bin\smv_gui.exe`，说明旧的 SMV GUI 窗口还在运行并占用该文件；关闭它后重新执行 `build.cmd` 即可。

等价的手工命令（仅 CLI；GUI 的编译与链接命令见 `build.cmd`）：

```cmd
cl /nologo /TC /std:c11 /W4 /WX /O2 /MT /guard:cf /utf-8 /DUNICODE /D_UNICODE ^
   /Fe:bin\smv.exe /Fo:build\smv.obj src\smv.c ^
   /link /MANIFEST:EMBED /MANIFESTUAC:"level='asInvoker' uiAccess='false'"
```

## 3. 运行示例

### 3.1 交互式

```cmd
cd /d F:\SMV
bin\smv.exe --size 64MB
```

如果当前账户尚未被授予“锁定内存页”权限，程序会拒绝继续并打印组策略配置步骤；可先按第 5 节授权，或在明确接受页文件风险时使用：

```cmd
bin\smv.exe --size 64MB --allow-unlocked
```

进入 shell 后：

```text
smv> write --string "hello memory vault"
smv> info
smv> read
smv> read --base64
smv> peek --offset 0 --length 32
smv> read --out out\plain.bin --allow-plaintext-disk
smv> destroy
smv> quit
```

`info` 会显示数据区基址（十六进制）、容量、锁定状态、密钥来源、密文长度、nonce/tag 和权限状态。

### 3.2 cmd 批处理 / `-c` 单次执行

多词字符串在 cmd 中需要用 `\"` 传递内层引号。完整的可运行示例见 [`examples/demo.cmd`](examples/demo.cmd)：

```cmd
bin\smv.exe --size 64MB --allow-unlocked --tpm=off ^
  -c "write --string \"hello memory vault\"" ^
  -c "read" ^
  -c "read --base64" ^
  -c "info" ^
  -c "destroy"
```

也可以把命令写入文件后重定向：

```cmd
bin\smv.exe --allow-unlocked --tpm=off < tests\commands.txt
```

### 3.3 PowerShell

Windows PowerShell 5.1 对传给本机程序的引号处理较特殊，含空格的 `-c` 命令可能被拆开。推荐交互式运行，或把命令通过标准输入送入：

```powershell
@'
create --size 64MB
write --string "hello memory vault"
read
info
destroy
quit
'@ | .\bin\smv.exe --allow-unlocked --tpm=off
```

### 3.4 文件往返

```cmd
mkdir out
bin\smv.exe --size 64MB --allow-unlocked --tpm=off ^
  -c "write --file samples\sample.bin" ^
  -c "read --hex --length 64" ^
  -c "read --out out\plain.bin --allow-plaintext-disk" ^
  -c "destroy"
```

`write --file` 把输入文件读入受 `VirtualLock` 保护的明文暂存区，加密后立即随机覆写并清零暂存区。`read --out` 是显式导出明文，需要 `--allow-plaintext-disk`，并会向 stderr 打印警告。

### 3.5 自检与诊断

```cmd
bin\smv.exe selftest
bin\smv.exe tpmcheck
bin\smv.exe tpmcheck --tpm-persist
```

`selftest` 覆盖大小解析、随机覆写清除、HKDF-SHA256 的 RFC 5869 测试向量、加密读写、二进制与 NUL 字节、零长度对象、容量超限拒绝、篡改认证失败与对象丢弃、销毁清理。

`tpmcheck` 在 TPM 不存在时返回退出码 1，这是诊断结果而不是程序错误。

## 4. 参数说明

### 4.1 启动参数

| 参数 | 说明 |
| --- | --- |
| `--size SIZE` | 启动时预创建指定容量的 vault；不指定则进入 shell，之后用 `create --size SIZE` 创建 |
| `--allow-unlocked` | `VirtualLock` 失败时继续运行，但降级为可分页内存并给出安全警告（**不安全，接受页文件暴露风险时才用**） |
| `--tpm` | 默认值；等价于 `--tpm=auto` |
| `--tpm=auto` | 优先尝试 TPM，失败后回退 `BCryptGenRandom + HKDF-SHA256` |
| `--tpm=require`、`--require-tpm` | 必须使用 TPM；不可用时创建失败 |
| `--tpm=off`、`--no-tpm` | 完全不尝试 TPM |
| `--tpm-persist` | 允许在临时 TPM 密钥不可用时创建**临时持久化**的 TPM 包装密钥对象（见第 6 节） |
| `--quiet` | 抑制普通信息输出；**安全警告和错误仍然输出** |
| `-c CMD`、`--command CMD` | 执行一条 shell 命令后退出；可重复。多词参数需按第 3 节加引号 |
| `--help`、`-h`、`help` | 显示使用说明 |
| `--version`、`-V`、`version` | 显示版本 |
| `selftest` | 运行内置自检 |
| `tpmcheck` | 运行 TPM 检测；可与 `--tpm-persist` 合用 |

冲突的 TPM 选项（例如同时 `--no-tpm` 和 `--require-tpm`）会报错。`-c` 不能和 `help`/`version`/`selftest`/`tpmcheck` 同时使用。

### 4.2 大小格式

- 支持 `B`、`K`/`KB`、`M`/`MB`、`G`/`GB`、`T`/`TB`，也支持 `KiB`/`MiB`/`GiB`/`TiB`；不区分大小写。
- **单位按 1024 进制**：`64MB = 64 × 1024² = 67,108,864` 字节，`4GB = 4,294,967,296` 字节。
- 也允许纯数字（单位字节）；数字和单位之间可以有空格（在 shell 中需要加引号）。
- 零长度、负号、未知后缀、溢出或带多余字符的输入会被拒绝。
- 原型硬上限 4 TiB；单个存储对象最多 `4,294,967,295` 字节（一次 CNG 调用的 `ULONG` 长度上限，即 4 GiB − 1）。因此 4 GiB 容量可分配，但一次写入最大略小于 4 GiB。

### 4.3 shell 命令

| 命令 | 说明 |
| --- | --- |
| `create --size SIZE` | 分配新的 vault。`destroy` 后可再次创建；每次创建生成新的根密钥 |
| `info`、`status` | 打印基址、容量、锁定、加密、密钥来源、nonce/tag、工作集和权限状态 |
| `write --string TEXT` | 将 UTF-8 文本复制到锁定暂存区后加密。不支持内嵌 CR/LF 或 NUL；二进制用 `--file` |
| `write --file PATH` | 将文件读入锁定暂存区后加密；文件必须不超过容量及 4 GiB − 1 |
| `read [选项]` | 解密到暂存区后输出，默认安全文本预览；选项见 4.4 |
| `peek [--offset N] [--length N]` | 查看数据区里的**密文**，不解密；默认 256 字节，单次最多显示 4096 字节 |
| `clear` | 随机覆写后清零整个数据区并丢弃对象元数据，但保留 vault 分配 |
| `destroy` | 随机覆写后清零、解锁并释放数据区与密钥页，释放/删除 TPM 密钥句柄 |
| `help` | 显示命令帮助 |
| `quit`、`exit` | 正常退出；若 vault 仍存在，正常退出路径会销毁它 |

命令和选项不区分大小写；**单引号和双引号都可用于包围参数，反斜杠是字面字符**（不会当转义符，适合 Windows 路径）。引号后只能跟空白。行首 `#` 表示注释。

### 4.4 `read` 选项

| 选项 | 说明 |
| --- | --- |
| `--text` | 默认。要求数据是合法 UTF-8；转义 C0 控制字符、DEL、C1 控制字符、ANSI ESC、双向控制字符等，避免终端注入 |
| `--hex` | 十六进制 + ASCII 预览；可用 `--offset N --length N`（偏移相对明文对象起点，默认 256 字节） |
| `--base64` | Base64 输出明文到 stdout（单行，末尾换行） |
| `--raw` | 原样写明文到 stdout。**不转义终端控制序列**；重定向到文件会把明文写到磁盘，程序会警告 |
| `--out PATH` | 解密后写明文到文件。**必须同时给 `--allow-plaintext-disk`**，否则拒绝 |

`--offset` / `--length` 仅用于 `--hex`。`--allow-plaintext-disk` 仅用于 `--out`。`--raw` 无法阻止外部 shell 重定向，因此需要使用者自己确认输出目标。

诊断、提示和警告写 stderr；`read` 和 `info` 的结果写 stdout。

### 4.5 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功（或自检全部通过） |
| `1` | 运行时失败（内存检查拒绝、锁定失败、读写失败、认证失败、`tpmcheck` 无 TPM 等） |
| `2` | 命令行用法错误（未知参数、非法大小格式等） |
| `130` | 检测到 Ctrl+C 中断 |

交互式 shell 中某条命令失败后仍可继续操作，但本次会话最终退出码为 `1`；`Ctrl+C` 中断优先记为 `130`。

## 5. 锁定、防分页与管理员权限

### 5.1 程序会做什么

1. 打开算法句柄（AES-GCM、HMAC-SHA256）。
2. 尝试在当前进程令牌中启用 `SeLockMemoryPrivilege`（“锁定内存页”）和 `SeIncreaseWorkingSetPrivilege`。
3. 分配数据区和密钥页，然后用 `SetProcessWorkingSetSizeEx` 尝试提高最小工作集，再对数据区和密钥页调用 `VirtualLock`。
4. 明文暂存区分配时同样尝试提高工作集并调用 `VirtualLock`；严格模式下暂存区无法锁定时会**拒绝处理明文**。
5. 退出/销毁时，在锁定状态下先随机覆写再清零，然后 `VirtualUnlock`、`VirtualFree`。
6. 销毁后尝试把进程工作集最小/最大值恢复为启动时记录的值（资源清理；暂存区操作期间可能临时提高）。

数据区失败、密钥页失败，或任一区域失败：

- 默认（未加 `--allow-unlocked`）：打印 Win32 错误码和组策略步骤，清理已分配内容并失败退出/创建失败。
- 加 `--allow-unlocked`：继续运行，但打印“DEGRADED”警告；`info` 显示每个区域的锁定状态和错误码。此时**不能保证防页文件**。

`--quiet` 不会隐藏这些降级警告（只会隐藏普通信息）。

### 5.2 为什么普通账户可能锁定 64 MB 失败

`VirtualLock` 能锁定的页数受进程**最小工作集**限制；要提高它需要 `SeIncreaseWorkingSetPrivilege`。某些受限令牌/沙箱还缺少该权限。大块连续内存通常还需要通过“锁定内存页”策略获得 `SeLockMemoryPrivilege`。

### 5.3 配置组策略（需要管理员）

以管理员身份打开本地安全策略（Pro/Enterprise/Server）：

```text
secpol.msc
  本地策略 → 用户权限分配 → 锁定内存页
```

或组策略编辑器：

```text
gpedit.msc
  计算机配置 → Windows 设置 → 安全设置 → 本地策略 → 用户权限分配 → 锁定内存页
```

把需要运行 SMV 的用户或组加入“锁定内存页”（英文系统为 **Lock pages in memory**，即 `SeLockMemoryPrivilege`），然后**注销并重新登录**。该策略只能由管理员修改；SMV 只有在用户明确同意后，才会通过 LSA 把这一项用户权限授予当前账户（不写注册表），不会修改其他系统策略，也不会静默提权。

GUI 启动时也会检测当前令牌是否具备该权限。如缺失，会在主窗口出现前询问是否以管理员身份授权；选择“是”后程序通过 UAC 调用内置授权步骤，完成后再提示注销重登。这一流程不需要手动运行脚本或 `secpol.msc`；只有 `--allow-unlocked` 启动或 `--selftest` 会跳过该提示。

注意：

- 只是“以管理员身份运行”不等于已经拥有该权限；仍需要在策略中授予。
- 管理员令牌默认也不包含 `SeLockMemoryPrivilege`。程序可在当前令牌已有该权限时启用它；若缺失，GUI 启动提示可在用户同意并通过 UAC 后调用 LSA 为当前账户写入（仍需注销重登生效）。
- 验证：在提升的命令提示符中运行 `whoami /priv`，确认出现 `SeLockMemoryPrivilege`；或运行 `bin\smv.exe --allow-unlocked --tpm=off -c "info"`，应看到 `elevated=yes` 且 `SeLockMemoryPrivilege=enabled`。若显示 `not held`，检查账户是否已加入“锁定内存页”策略，并且是否已注销并重新登录。
- Windows 家庭版通常没有 `secpol.msc` / `gpedit.msc`。
- 某些受限令牌同时缺少 `SeIncreaseWorkingSetPrivilege`；应在普通交互式登录会话中运行，而不是在剥离了令牌权限的沙箱中运行。
- 实在无法授权时，只能在明确接受页文件风险后使用 `--allow-unlocked`。

**Windows 家庭版没有 `secpol.msc` / `gpedit.msc`**。在“以管理员身份运行”的 PowerShell 中可以运行随附脚本：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\grant-lock-pages.ps1
```

脚本使用系统内置的 `secedit.exe`，只把当前账户（可用 `-AccountName "DOMAIN\用户名"` 指定其他账户）加入 `SeLockMemoryPrivilege`，不会改动其他用户权限。完成后同样必须**注销并重新登录**才会进入新令牌。

`secedit` 可能因为系统中其它陈旧账户名映射而返回非零退出码；此时脚本会重新导出策略，以目标账户的 `SeLockMemoryPrivilege` 是否实际写入为准，而不是只看退出码。

### 5.4 哪些操作需要管理员

| 操作 | 是否需要管理员 |
| --- | --- |
| 编译 `build.cmd` | 通常不需要；安装 VS/Windows SDK 需要 |
| 运行普通本机模式（权限已授予） | 不需要 |
| 修改“锁定内存页”组策略 | **需要** |
| 使用 GUI 启动提示中的内置授权 | 选择“是”后需要一次 UAC；无需先手动以管理员启动 |
| 创建 TPM 密钥（尤其是持久化回退） | 可能需要；取决于 TPM 所有者授权和策略 |
| 安全基线中的进程句柄、驱动枚举等检查 | 部分需要管理员/调试权限；权限不足时会给出“需要管理员/无法确认”的警告，不会伪装为通过 |
| 安全基线读取 `Win32_Tpm` WMI | 非提升会话可能被拒绝；程序会回退到系统 TpmTool 读取制造商、版本等只读信息 |
| 使用 `--allow-unlocked` | 不需要 |

程序自身以 `asInvoker` 清单启动。普通启动不自动提权；缺少“锁定内存页”权限时，启动提示里询问是否授权，只有选择“是”后才通过 UAC 运行内置授权步骤。

## 6. 加密、密钥与 TPM

### 6.1 加密算法

- 数据加密：**AES-256-GCM**，通过 Windows CNG `BCryptEncrypt` / `BCryptDecrypt` 实现。
- 每个存储对象使用新的随机 96-bit nonce；128-bit 认证标签。
- AAD（36 字节）：`SMV-AAD1` 魔数 + 版本 + 算法 ID + nonce + 明文长度（小端）。
- 认证元数据（nonce/tag/length）和密文一起受 GCM 完整性保护；读取时标签不匹配会**丢弃该对象**并报错，不返回未认证明文。
- 长度为 0 的对象也会生成并校验 GCM 标签（支持写入/读取空对象）。

### 6.2 密钥派生

- 每个 vault 创建一个 32 字节随机根密钥：`BCryptGenRandom`（系统首选 CSPRNG）。
- 每个对象写入/读取时：

  ```text
  nonce = BCryptGenRandom(12)
  data_key = HKDF-SHA256(ikm = root, salt = nonce,
                         info = "smv-v1|AES-256-GCM|HKDF-SHA256|data-key",
                         L = 32)
  ```

- 根密钥不直接用于数据加密；`nonce` 同时用于派生密钥和 AES-GCM nonce。
- 派生中间值（PRK、会话密钥、AES 密钥对象、临时解封的根）存放在密钥页，操作结束即清零。
- TPM sealed blob 本身是密文，保存在普通状态结构（`SMV_TPM`，位于进程栈上），不在密钥页；只有按需解封出的根会短暂进入密钥页，派生完成后立即清零。
- 读取和写入都先用 `BCryptDecrypt`/`BCryptEncrypt` 验证/生成标签，再更新状态。

### 6.3 TPM 路径

Windows CNG 没有面向任意对称密钥的、通用的“TPM 直接派生”接口。因此本原型把 TPM 用在**根密钥的密封/解封**上：

1. 检测 TPM：`Tbsi_GetDeviceInfo`。
2. 打开 Microsoft Platform Crypto Provider。
3. 优先创建 **ephemeral（非持久化）** TPM RSA 密钥。
4. 用该密钥的 RSA-OAEP-SHA256 密封 32 字节根密钥；随后丢弃密钥页中的明文根，只保留 sealed blob。
5. 每次写入/读取时调用 `NCryptDecrypt` 按需解封到锁定工作区，派生本次数据密钥后立即清零。
6. `destroy` 时删除/释放 TPM 密钥句柄。

默认策略是**只尝试 ephemeral TPM 密钥**，不会默认向磁盘写入密钥对象。如果 TPM 提供程序不支持 ephemeral 密钥，会回退到本地模式并打印原因；这时可以显式加 `--tpm-persist`：

- 程序会创建一个唯一命名的**临时持久化** TPM 包装密钥对象（例如 `SMV-TPM-<pid>-<随机数>`），用它密封根密钥。
- 正常 `destroy` / 退出时会调用 `NCryptDeleteKey` 删除该密钥对象。
- 密钥名称会显示在 `info` 中。
- **异常终止（崩溃、`taskkill /F`、断电）可能留下该 TPM 密钥对象**，需要手工在 TPM 密钥存储中清理；它不包含用户载荷明文。
- 持久化 TPM 密钥没有设置交互式 PIN/使用授权（usage auth）。如果你需要抵御同一用户会话内的其他进程，请优先使用 ephemeral 路径，或仅把 `--tpm-persist` 当作兼容性选项。

`--require-tpm` 在 TPM 不可用（或只有持久化路径可用但未加 `--tpm-persist`）时会让创建失败并返回原因。

> 本机 TPM 2.0 可用，`bin\smv.exe tpmcheck` 已验证 ephemeral TPM RSA 密钥和 seal/unseal 往返；持久化回退路径仍受上述限制。不同固件、TPM 1.2 或受限令牌下的行为可能不同，目标机仍应先用 `tpmcheck` 验证。`tpmcheck` 会创建测试密钥并在结束时释放/删除。

### 6.4 本机密钥保护与 TPM 的关系

- `--tpm=off` 或 TPM 不可用时，根密钥只存在于密钥页（严格模式下 `VirtualLock`，操作结束后派生值清零）；它仍然受同一进程/同一用户提权内存检查的威胁。
- TPM 模式在每次操作时依赖 TPM 解封；即使进程内存中的 sealed blob 被看到，也需要 TPM 才能还原根密钥（如果 TPM 密钥未泄露/未被人为滥用）。
- TPM 路径并不提供跨进程的强隔离：尤其是 `--tpm-persist` 创建的密钥对象可以被同一用户上下文的进程按名称打开。

## 7. 内存检查策略

分配前使用 `GlobalMemoryStatusEx` 检查物理内存与提交限制：

```text
reserve  = clamp(TotalPhys / 10, 512 MiB, 4 GiB)
headroom = 0（GUI 原地导入）
         = min(requested_capacity, 64 MiB)（CLI 创建/暂存路径）
要求: requested_capacity + headroom + reserve <= AvailPhys
并且: requested_capacity + headroom <= 可用提交量
```

- 超过可用物理内存、超过硬上限 4 TiB、或者没有为系统保留足够余量时一律拒绝，没有强制覆盖开关。
- GUI 的导入/查看不再分配整份明文暂存区，因此不再为 64 MiB 暂存区预留 headroom；CLI 的 `create`/`write` 路径仍保留该预留。
- 写入/读取时的明文暂存区还会单独做一次检查（暂存区大小 + reserve <= 当前可用物理内存）。
- 同一进程内可同时存在多个会话项目；所有已锁定的 vault 数据和暂存区会累计计算，进程最小工作集按累计锁定字节数提升，避免第二个及后续项目出现 1453。
- 内存可能在检查后继续变化；`VirtualAlloc` 或暂存区分配失败时会安全失败，不会破坏原有密文对象（除非加密本身开始后失败）。
- 4 GiB 容量可分配；但单次存储对象上限是 4 GiB − 1（见 4.2）。

## 8. 明文路径与安全读取

- 正常 `write --file`：文件 → 暂存区 → 加密进数据区 → 随机覆写暂存区。
- `write --string`：命令字符串先复制到暂存区再加密，随后 shell 行缓冲区被清零。**但该字符串在进入程序前仍存在于进程命令行/控制台输入缓冲区**，这部分不受 SMV 控制；高敏感数据请用 `--file`。
- `read`：密文 → 暂存区 → 认证检查 → 输出（stdout/文件）→ 随机覆写暂存区。
- `--text`：先验证 UTF-8，再安全渲染；不会把原始 ESC 等控制字符直接写到终端。
- `--raw`：不做终端转义，明确警告；若 stdout 被重定向到文件，明文会落盘。
- `--out`：必须显式 `--allow-plaintext-disk`，成功/失败都会提示；写入失败时会尝试删除部分文件并报告删除失败。
- **GUI 会话核心**不分配整份明文暂存区：导入时把文件直接读入已锁定的数据区并原地加密；查看时在数据区原地解密、生成预览，然后立刻用新 nonce 原地重新加密。这样避免了两份全尺寸锁定内存；严格模式下短窗口内的明文仍位于 `VirtualLock` 区域，`--allow-unlocked` 降级模式下则可能分页。查看器预览字符串/DirectWrite 布局始终在普通进程内存中（详见第 13 节）。
- 默认销毁/退出会覆写。**强制杀进程、崩溃、断电、关闭控制台窗口**等情况无法保证运行清理代码；但进程退出后锁定页自动解锁，数据区密钥页随进程消失，留下的只有密文（或操作系统级转储中的内容，见下）。

## 9. 安全边界与已知限制

1. **不是生产级密钥管理**：没有经过独立安全审计，不提供抗恶意管理员、内核/固件级攻击者的保证。
2. **操作系统级转储**：Windows 崩溃转储、休眠文件、页面文件、内核调试器、冷启动攻击等可能复制物理内存。`VirtualLock` 只保证锁定页不会被普通页文件换出，不能阻止这些系统级机制。按需求，本工具不修改系统转储、休眠或页面文件设置。
3. **同一用户/管理员内存读取**：`ReadProcessMemory`、调试器、管理程序等可以读取锁定内存；TPM 只在密钥层面增加门槛，不能阻止有权限的同进程/同用户代码。
4. **异常终止**：无法在硬杀死/崩溃后执行 `SecureZeroMemory`。这是用户态程序的固有限制。
5. **单次对象大小**：`BCryptEncrypt`/`BCryptDecrypt` 的长度参数是 `ULONG`，所以单对象最多 4 GiB − 1。若需要更大单对象，需要改造成分块 GCM（原型未做）。
6. **TPM 只在当前硬件/固件和系统 TBS 上验证**；持久化回退路径有第 6.3 节所述限制。TPM 固件漏洞、供应链问题以及 `--tpm-persist` 的对象残留不能由本机程序保证。
7. **密钥存储残留**：`--tpm-persist` 使用临时 TPM 密钥对象；异常退出可能遗留。该对象不包含用户明文，但属于 TPM 密钥存储状态。
8. **无并发保护**：CLI 是单线程交互工具，SMV 结构不供多线程同时读写。
9. **仅进程生命周期**：退出后 vault 被销毁，不提供跨进程/跨重启的持久化密文容器；它是“中转站”，不是磁盘保险库。
10. **输出路径/环境**：`--raw` 依赖 shell 重定向；`--out` 的写入目标由用户决定。明文一旦离开进程即不受 SMV 保护。
11. **Windows 版本**：依赖 Windows 10+ 的 CNG/TBS API（如 `BCryptHash`、`Tbsi_GetDeviceInfo`）。较旧系统未验证。
12. **非交互输出**：错误文本来自 `FormatMessageW`，在中文系统上可能是本地化中文；命令行交互需要 UTF-8 控制台（程序会尝试设置）。GUI、报告模板和资源脚本含 UTF-8 中文，构建使用 `/utf-8`。
13. **fail-closed 的数据丢失语义**：一旦 `BCryptEncrypt` 开始覆盖数据区，加密失败会丢弃新对象和旧对象；读取阶段 `BCryptDecrypt` 失败也会丢弃对象。密钥解封或暂存区分配失败发生在覆盖之前，旧对象会保留。这样不会留下未认证状态，但瞬时 CNG 错误代价是当前中转对象丢失。
14. **显式导出/打包/反编译会离开内存保护**：GUI 的“导出”会把原始明文写入磁盘；“打包”会生成密码压缩包（样本通过管道传给 7za，不创建明文暂存文件）；“反编译”会先把样本明文临时写入磁盘供 Ghidra 读取，完成后再覆写并删除。强制杀进程/断电可能留下临时明文；导出文件和压缩包则按用户选择保留。
15. **Ghidra 的私有运行状态**：`smv_ghidra.dll` 会把 Ghidra 子进程的 `USERPROFILE`、`APPDATA`、`LOCALAPPDATA`、`TMP`、`TEMP` 重定向到本次临时工作目录；正常完成会连同临时项目一起清理。程序不会修改 Ghidra 安装，也不会在用户 Ghidra 配置目录中写日志（本机成功运行已核对）。如果进程被强制杀死或断电，临时目录/日志可能留在系统临时目录或 exe 所在目录的回退位置。
16. **上报不会自动发送**：菜单只通过 `mailto:` 或浏览器打开预填内容，是否发送、收件人和附件由用户在邮件客户端/网页中决定。`mailto:` 不能自动附加文件。厂商邮箱/提交页可能变化，发送前请自行核对。

## 10. 不做什么

- 不包含直接网络客户端：源码中没有 socket/WinHTTP/WinINet/SMTP 调用，也不会自动上传样本或自动发送邮件。只有用户在“上报”菜单中明确选择后，才会通过 ShellExecute 打开默认邮件客户端或官方提交页。
- 不自动打包、导出或反编译：这些都需要用户在工具栏明确点击；导出/反编译的明文落盘风险见第 9 节。
- 不写注册表启动项、不创建服务、不设置计划任务、不做持久化。
- 除用户明确同意后的 `SeLockMemoryPrivilege` 账户授权外，不修改系统全局设置（包括不关闭 pagefile、不改休眠/转储设置）；授权流程不写注册表。
- 不做进程注入、驱动加载、反杀软或规避检测。
- 不安装内核驱动：所有需要的能力都由用户态 `VirtualLock` 和 CNG 提供。
- 不静默提权：缺少权限时只会在启动提示中询问；用户选“是”后再发起 UAC。普通运行仍可直接使用分页降级，无需管理员。

## 11. 回归测试

```cmd
build.cmd
bin\smv.exe selftest
bin\smv_gui.exe --selftest samples\sample.bin
bin\smv_gui.exe --selftest README.md
cmd /c tests\smoke.cmd
```

`tests\smoke.cmd` 会检查：

- 内置自检全部通过；
- GUI 会话核心自检通过（严格锁定、无窗口）；
- TPM 诊断（无 TPM 不算失败）；
- 64 MiB 降级会话中的字符串写入、文本读取、Base64、密文预览和销毁；
- 非法大小被拒绝。

手工验证过的高风险场景：

- 非法 UTF-8 被 `read` 拒绝（`--hex`/`--base64` 仍可用）；
- 控制字符和双向控制字符在 `--text` 中被转义；
- 大型输入超过容量时不会覆盖已有对象；
- 超大容量申请（100 GiB、超过 4 TiB）被拒绝；
- 4 GiB 分配与释放；
- 严格 `VirtualLock` 模式（16 KiB）显示 `LOCKED`；
- `--require-tpm` 在无 TPM 机器上失败并给出原因。

## 12. 快速索引

- 修改密码算法/密钥派生：搜索 `smv_gcm_start`、`smv_hkdf32`、`smv_derive_key`、`smv_build_aad`。
- 修改锁定/工作集：搜索 `smv_ws_ensure`、`smv_try_lock`、`smv_vault_create`、`smv_stage_alloc`。
- 修改 TPM 密封：搜索 `smv_tpm_acquire`、`smv_tpm_unseal`、`smv_tpm_release`。
- 修改 CLI 命令：搜索 `smv_execute_line` 和 `smv_cmd_*`。
- 修改内存检查：搜索 `smv_check_memory`。
- 修改打包/上报/反编译：搜索 `smv_pack_archive`、`smv_report_compose`、`smv_ghidra_decompile`、`CompleteGhidraJob`。
- 修改 GUI 工具栏/状态面板：搜索 `BuildStatusText`、`DoHash`、`DoPackMenu`、`DoReportMenu`、`DoExport`、`DoGhidraDecompile`。

## 13. 会话式 DirectUI GUI（内存中转、显式工具操作）

`bin\smv_gui.exe` 是独立于 CLI 的会话式前端，**不改变** `smv.exe` 的现有行为：

界面截图见 [`docs/screenshots/`](docs/screenshots/)：安全基线概要/详情/TPM/检测时机、不合格弹窗和查看器。

- 主界面使用 Direct2D + DirectWrite 自绘，不使用 WebView2/Electron；文件对话框、消息框、弹出菜单使用标准 Windows UI。
- 主窗口使用可调整大小的普通顶层窗口，支持拖动边框、最小化、最大化，最小尺寸约 900×620 设计单位；安全自检采用页内导航而不是多标签。没有移植 VS2026 Shell 的停靠/多文档/工具窗口框架（本机的 `F:\VS2026` 是普通 Visual Studio 安装，并不是可独立抽取的窗口管理器）。
- 只管理**当前进程会话**里的项目；每个项目是独立的内存 SMV vault（独立随机根、独立锁定页；严格模式下必须全部锁定成功，降级模式下允许锁定失败），退出或销毁即清零释放。样本、明文和密钥不写入磁盘状态；但安全基线的本次/上次结果和检测时机设置会写入状态文件（优先 `%LOCALAPPDATA%\SMV`，不可写时回退到 exe 所在目录；文件为 `baseline.txt` 和 `settings.ini`，不含样本明文）。显式“导出”“打包”“反编译”按第 14 节写文件。列表可以包含多个项目，但目前一次只能选中一项操作。
- **启动时内置权限授权**：若当前登录令牌缺少 `SeLockMemoryPrivilege`，程序会在启动时询问是否通过 UAC 以管理员身份授权；同意后调用 Windows LSA API 把该权限授予当前账户。程序不会静默提权，也不会修改其他权限；授权后必须注销并重新登录，当前已打开的会话不会立即获得该权限。
- 项目行支持右键菜单：查看、SHA-256、ZIP/7z 打包、上报、导出、反编译、复制文件名、销毁；安全基线页面打开时禁用。不做文件关联、缩略图/预览处理器等 Shell 扩展；支持向主窗口拖放文件，以及带多选的文件对话框；导入只读取源文件，不写回。拖入的文件夹不会递归展开。工具栏上的“打包/上报”会弹出选项菜单；“导出/反编译”会先说明落盘风险。
- **多选与拖拽导入**：文件对话框支持一次选择多个文件；主窗口可接受一个或多个文件拖放。批量导入时每个成功项仍建立独立 vault；如果部分失败，会用一个汇总对话框显示成功/失败/跳过文件夹的数量和前几个失败原因，不会为每个失败单独弹窗。
- 批量导入的失败原因会压缩成单行。若失败项是因为 `VirtualLock`/Win32 1453（工作集配额不足），汇总对话框会以**默认“否”**询问是否在本次会话启用“允许分页降级”并重试这些文件；选择“是”后窗口标题和红色副标题会切换到降级警告，之后本会话的新导入也会使用分页降级模式，重启后才恢复严格模式。
- 查看器是自绘只读窗口，不提供可选中文本控件；新增“查找… / 复制全部 / 保存… / 关闭”按钮（Ctrl+F/Ctrl+C/Ctrl+S），保存为 UTF-8 BOM，查找滚动到匹配位置但不做文本选中或高亮。**关闭查看器不会销毁项目**，项目一直保留到显式点击“销毁选中/销毁全部”或退出进程。
- 不包含直接网络客户端、云扫描或自动上传/发送；上报菜单只打开默认邮件客户端或厂商提交页并预填模板，发送、附件和网页表单由用户确认。不调用 Windows Defender API。
- **样本类型标记与文件头分析**：导入时对明文头部做纯内存的只读解析，识别 PE/PE32+/DLL 与机器架构、ELF 类/字节序/类型/架构、Mach-O、Java class、ZIP/7z/RAR/GZIP/CAB/TAR/ISO、PDF、OLE/CFB、PNG/JPEG/GIF/TIFF/ICO/WEBP/WAV/AVI、OGG/FLAC/MP3/MP4、SQLite、WASM、LNK、CHM、REG、RTF/XML/HTML/脚本文本以及未知二进制等。列表显示彩色类型标记；查看器顶部显示类型、摘要和前 32 字节十六进制（完整预览仍可滚动）。解析仅使用内存数据和文件名扩展名提示，不执行样本、不调用外部工具、不联网；类型判定是轻量启发式，不能替代专业样本分析。
- **原地加解密，不再申请第二份全尺寸锁定内存**：每个项目创建时只锁定“数据区 + 密钥页”。导入时把源文件直接读入数据区并原地加密；查看时在数据区原地解密、渲染预览，然后立刻用新的 nonce 原地重新加密。旧实现会再申请一份与文件等大的明文暂存区，因此在默认工作集配额下连 96 KiB 文件都会触发 `VirtualLock failed for the transient plaintext buffer`（Win32 1453）；现在只要 vault 本身能锁定，导入/查看就不需要第二份锁定。
- **原地转换的代价**：导入和查看的短窗口内，数据区会临时保存明文（严格模式下仍在 `VirtualLock` 区域内，降级模式下可能分页）；稳定状态下只保存密文。如果进程恰好在这个窗口崩溃，清理代码无法运行。查看器的预览字符串和 DirectWrite 内部布局位于普通进程堆，不能被 `VirtualLock` 保证；关闭查看器时 SMV 自身的预览缓冲区会清零，但系统级分页/转储风险仍在（见第 9 节）。
- 不创建 TPM 密钥（每项使用本地 `BCryptGenRandom` 根）。
- **锁定模式**：默认严格 `VirtualLock`。新增显式启动开关 `--allow-unlocked`：锁定失败时继续运行，允许数据区/密钥页进入可分页内存；此时窗口标题和红色副标题会显示“允许分页降级”警告。不传该开关时，缺少权限会在启动时提示授权；导入失败则显示精简原因并提供本次会话降级重试。请优先按第 5 节授予权限；只有明确接受页文件风险时才使用降级模式。
- `ERROR_WORKING_SET_QUOTA`（Win32 1453）不是物理内存不足，而是 Windows 对进程可同时锁定的页数的限制（与工作集配额和 `SeLockMemoryPrivilege`/`SeIncreaseWorkingSetPrivilege` 有关）。原地加解密只解决“为了加密同一文件而锁定两份内存”的额外浪费；vault 的整份数据区仍然必须能锁定。文件超过当前配额时，只能按第 5 节授权，或用 `--allow-unlocked` 明确接受可分页降级。
- 会话核心不主动创建/写入文件；显式导出、打包和 Ghidra 临时样本除外。系统临时目录不可写时，Ghidra 的临时样本和工作目录会自动回退到 exe 所在的 `bin` 目录，并在完成后清除。Windows 页文件、崩溃转储、休眠、内核/网络缓冲以及异常终止时未清理的临时目录不在用户态程序控制范围内（见第 9 节）。

构建：执行 `build.cmd` 后同时生成 `bin\smv.exe`、`bin\smv_gui.exe` 与 `bin\smv_ghidra.dll`。  
可选启动参数：`--import <path>` 直接载入一个只读源文件；`--allow-unlocked` 显式允许锁定失败时降级（界面会显示警告，并跳过启动授权提示）；`--selftest <path>` 仅做会话核心读写自检（无窗口，成功返回 0；可与 `--allow-unlocked` 合用）。`--grant-lock-pages [SID]` 仅执行内置权限授予并退出（需要管理员；通常由启动提示自动调用）。

```cmd
bin\smv_gui.exe
bin\smv_gui.exe --import samples\sample.bin
bin\smv_gui.exe --allow-unlocked --import <path>
```

### 13.1 安全基线自检与检测时机

- 顶栏“安全自检”进入 DirectUI 安全页，页内顶栏的“返回会话”可返回会话列表。页面不再直接显示原始基线文本；原始文本仍保存到 `baseline.txt` 作为历史记录，UI 只显示结构化状态。
- **概要页**：浅色“安全基线”卡片显示当前状态、本次统计和时间、上次统计和时间；全部通过时显示“无需执行任何操作。”，有警告或不合格时显示对应状态和“查看详情”。右上角保留“检测时机”和“立即检测”入口。
- **详情页“安全核心功能”**：按安全启动/安全处理器/核心隔离/SMV 自身保护/驱动与内核/内存与转储/运行环境分组，显示每项的状态图标和状态文字。详情优先显示本次检查；若本次尚未运行则使用上次记录。TPM 行右侧有箭头，点击进入 TPM 详情页。
- **TPM 详情页“受信任的平台模块详细信息”**：显示规范（制造商、制造商版本、规范版本）、支持 TCG 规范（PPI、TPM 规范子版本、电脑客户端规范版本）、状态（证明/存储）和设备信息。优先用 TBS 读取基础信息，管理员/WMI 可用时读取 `Win32_Tpm`，非提升会话 WMI 被拒绝时回退到系统 `TpmTool.exe getdeviceinformation`。字段缺失时页面会提示需要管理员权限或系统 WMI 支持。
- **检测时机页**：启动时、导入文件时、每 60 秒三个开关；改动立即保存到 `settings.ini`，并影响后续触发。手动入口“立即检测”始终可用。启动时和导入时的检查默认开启，可在本页关闭。
- **不合格弹窗**：启动、导入和手动检查发现警告/不合格时直接弹出标准 Windows 模态提示框（标题为 `SMV - 安全基线`），列出本次统计和前几条问题（使用友好名称，不显示原始文本），选择“是”进入详情页；定期检查只在问题签名发生变化时弹窗，避免同一问题每分钟重复打扰。合格时不弹窗。
- 检查项：管理员权限、自身签名、调试器、进程句柄、驱动枚举、已知漏洞驱动黑名单、驱动阻止列表、Secure Boot、HVCI、System Guard、崩溃转储、WER 转储、页文件、休眠、TPM、安全软件。**这是启发式本地检查，不是完整漏洞扫描器**；驱动黑名单和 TPM 状态不能保证识别所有固件/供应链/驱动漏洞；部分句柄、驱动检查在非提升会话只能给出“无法确认/需要管理员”的警告。自身签名使用 WinVerifyTrust 链校验，依赖本机安装的 SMV 自签根证书；它不是防篡改的硬件证明。
- 状态文件位于 `%LOCALAPPDATA%\SMV\baseline.txt`（优先）或 exe 所在目录；`settings.ini` 记录三个检测时机开关。文件不包含样本明文；检查结果文本可能包含已加载驱动/安全软件名称和系统安全设置摘要。

## 14. 新增工具与集成接口

### 14.1 SHA-256

- 导入样本时在内存中计算 SHA-256 并缓存在项目上；工具栏“SHA-256”会显示文件名、大小、类型和完整哈希，并把哈希自动复制到剪贴板，不需要再次解密整个样本。
- 哈希为 64 位小写十六进制。会话 API：`smv_session_sha256()`。

### 14.2 打包（内嵌 7-Zip，密码 `infected`）

- “打包”按钮弹出两种格式：**ZIP**（ZipCrypto，兼容多数漏报提交通道）或 **7z**（AES-256）。密码固定为 `infected`，只用于样本提交，不建议把这类压缩包当作长期保密容器。
- 使用内嵌的 7-Zip 独立命令行工具 23.01（`tools/7za.exe`，LGPL；许可文本见 `tools/7zip-LICENSE.txt`）。运行时才释放到本次操作的私有临时目录。
- 7-Zip 项目和源码：<https://www.7-zip.org/>。
- 样本明文是通过匿名管道送入 `7za` 的标准输入，**不会为打包额外创建明文样本文件**；`7za` 先生成同目录下的 `.partial` 压缩包，成功后替换目标文件，失败则清理临时包。
- 程序不自动上传压缩包，也不会隐藏压缩包路径。

### 14.3 漏报上报模板

“上报”按钮提供以下入口（均为用户主动点击）：

| 入口 | 行为 |
| --- | --- |
| Outlook / 默认邮件客户端 | 打开 `mailto:`，收件人留空，自动填入主题和正文 |
| 火绒 | 打开 `mailto:seclab@huorong.cn`，自动填入模板 |
| Microsoft Defender（WD） | 打开 `https://www.microsoft.com/en-us/wdsi/filesubmission`，并把英文模板复制到剪贴板 |
| 360 | 打开 `mailto:opensoft@360.cn`，自动填入模板 |

- 模板自动包含文件名、大小、类型、完整 SHA-256、压缩包文件名和 `infected` 密码，另留“漏报产品/版本和检测情况”占位文字。压缩包不存在时会先询问是否立即打包 ZIP。
- `mailto:` 不能自动附加文件：打开邮件后，程序会提示手动添加压缩包，并把压缩包路径复制到剪贴板。发送前请自行核对收件人、附件和模板。
- Microsoft Defender 当前通过网页上传文件，不接受邮件样本；其他厂商的邮箱/页面可能变化，发送前请以厂商官网为准。
- 本机采用的火绒/360 邮箱和 Microsoft 提交入口来自公开官方渠道（2026-12 核对）：[火绒样本上报公告](https://bbs.huorong.cn/forum.php?mod=viewthread&tid=47024)、[360 社区漏报邮箱说明](https://bbs.360.cn/archiver/tid-16181933.html)、[Microsoft Defender 文件提交](https://www.microsoft.com/en-us/wdsi/filesubmission)。
- 代码不包含 SMTP 客户端，不会静默发送邮件；程序也不代替用户填写厂商网页表单。

### 14.4 Ghidra 反编译 DLL

- 随附完整 Ghidra 发行版：`bin\ghidra_12.2_DEV`（Ghidra 12.2，约 0.87 GB、6597 文件，含 Apache-2.0 许可与扩展）。首次使用时不需要再安装 Ghidra；复制 SMV 时请连同该目录一起复制，并保持 `smv_gui.exe`、`smv_ghidra.dll` 与 `ghidra*` 目录相对位置不变。
- `bin\smv_ghidra.dll` 是原生 DLL 包装层，优先从 exe/DLL 同目录查找 `ghidra*`，也支持环境变量 `SMV_GHIDRA_HOME` / `GHIDRA_HOME` / `GHIDRA_INSTALL_DIR`；用户桌面/下载目录和驱动器顶层目录仅作为回退。Ghidra 项目：<https://ghidra-sre.org/>（Apache-2.0）。
- **JDK 21 不随附**：需要 64 位 JDK 21；通过 `JAVA_HOME`/`JDK_HOME`/`GHIDRA_JAVA_HOME` 或 `PATH` 中的 `javac.exe` 检测。缺失、低于 21 或找不到 `javac` 时，GUI 弹出“SMV - 需要 JDK 21”，确认后打开 <https://adoptium.net/temurin/releases/?version=21>；安装时请选择加入 PATH 或设置 `JAVA_HOME`，然后重启 SMV。Ghidra 找不到 JDK 时会再次给出明确错误。
- 导出接口（`src/smv_ghidra.h`）：`smv_ghidra_find`、`smv_ghidra_find_jdk`、`smv_ghidra_decompile`、`smv_ghidra_decompile_ex`、`smv_ghidra_gui_import`、`smv_ghidra_free`。DLL 也可由其他本机程序按同样接口调用。
- GUI 点击“反编译”后先检查 Ghidra/JDK，再弹出方式菜单：**全部函数**、**仅入口 / 导出函数**、**在 Ghidra GUI 中打开（持久项目）**。前两者把当前样本解密到临时文件，启动后台线程调用 DLL，Ghidra 在临时项目中导入并分析，post-script `SMVDecompile.java` 输出伪 C，随后在 SMV 查看器中显示；分析期间 SMV 暂不能关闭或操作，也没有进度/取消按钮。持久 GUI 模式会先询问/确认并让用户选择 `.gpr` 路径，再把样本（明文）导入持久项目，调用 `ghidraRun.bat` 打开 Ghidra GUI；项目不会自动删除，这是对“样本不落盘”的显式例外。
- 临时目录：默认使用系统临时目录；如果临时样本导出失败，GUI 会自动改用 exe 所在目录重试，DLL 的 Ghidra 工作目录也会从系统临时目录回退到 exe 目录。headless 模式成功或失败后都会删除临时样本和 Ghidra 临时项目；异常终止可能留下临时明文，见第 9 节。持久 GUI 项目的 `.gpr`、`.rep` 和项目旁的 `.smv-ghidra-profile` 按设计保留。
- headless 子进程使用本次作业的私有 `USERPROFILE`/`APPDATA`/`LOCALAPPDATA`/`TMP`/`TEMP`，其 `application.log`、JDK 选择和脚本类缓存留在临时工作目录中，正常完成即清理，不写入用户的 Ghidra 配置。持久 GUI 模式使用项目目录下的 `.smv-ghidra-profile` 作为持久 `USERPROFILE`/`APPDATA`/`LOCALAPPDATA`/`TMP` 根，第一次启动会把 JDK 选择写入该 profile；这样即使 `%APPDATA%\ghidra` 不可写也能打开 GUI。删除该目录可重置 Ghidra GUI 配置。Ghidra 本身仍受 Apache-2.0 许可约束。

### 14.5 状态面板与文件导出

- 底部“中转站”状态行每秒刷新，显示会话项目数、当前进程 `VirtualLock` 锁定字节数、系统可用物理内存、exe 所在磁盘的剩余空间，以及“允许分页降级”/“Ghidra 分析中”等状态。
- “导出”按钮先明确警告，再把选中样本的**原始明文**写到用户选择的路径；导出后的文件不受 SMV 保护，删除也不保证防 SSD 磨损/文件系统日志恢复。该操作不再要求额外的 `--allow-plaintext-disk` 开关，但必须由用户在警告框确认。
- 需要桌面启动入口时可运行 `powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\create-desktop-shortcut.ps1`，脚本会在当前用户桌面创建 `SMV Memory Relay.lnk`。

如果要把该原型集成到更大的训练/分析程序，建议先参考 `src/smv.c` 的读写接口（`smv_vault_store` / `smv_vault_read_alloc`）把加密内存层抽成独立库，并在集成层处理单线程约束和对象大小限制。
