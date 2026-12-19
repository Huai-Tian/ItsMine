# ItsMine（`im`）

简体中文 | [English](README.md)

> 拿回顽固 NTFS 文件权限的控制权——无界面、零依赖、单文件的 Windows 双向 NTFS 所有者 / DACL / MIC 锁定与解锁命令行工具。

## 这是干嘛的

在 Windows 上，普通的“获取管理员权限”脚本和资源管理器安全属性页经常在顽固 NTFS 权限面前翻车：显式 `DENY` 会一票否决 `ALLOW`、`icacls /reset` 清不掉高完整性强制标签（MIC）、`Advapi32` 高层包装在父目录锁死或非规范路径下频频报错，超过 260 字符的超长路径或带尾随点/空格的畸形文件名更是直接劝退。

**ItsMine（`im.exe`）** 是一个极简原生 C++20 Win32 工具（约 171 KB，静态链接 `/MT`，仅依赖系统自带的 `KERNEL32.dll` 和 `ADVAPI32.dll`），交互风格向 `sc`、`icacls` 等原生 Windows 系统命令看齐：

- **拖拽即用，双向自动翻转**：直接把文件或文件夹拖到 `im.exe` 图标上松手——自动检测当前权限状态，正常对象一键锁死、已锁/受限对象一键解锁，干完活干净退出，无 GUI、无烦人弹窗。
- **原生命令行体验**：在管理员终端中运行（`im <路径>`），原地打印简洁的纯英文回显与标准退出码（成功 `0`、失败 `1`）。
- **彻底的双向 NTFS 锁定 / 解锁**：
  - **锁定**：向 12 组通用及 Win10/11 现代主体 SID（含 `Everyone`、`Administrators`、`SYSTEM`、`Users`、`Authenticated Users`、`ALL APPLICATION PACKAGES`、`ALL RESTRICTED APPLICATION PACKAGES` 及当前用户 SID）写入显式 `DENY_ACCESS`（`GENERIC_ALL`）并启用 `SE_DACL_PROTECTED`，叠加贴上 **High 强制完整性标签**（`S-1-16-12288`，`NO_READ_UP | NO_WRITE_UP | NO_EXECUTE_UP`），并将所有者切换为独立锁定 SID。
  - **解锁**：启用 `SeTakeOwnershipPrivilege`、`SeRestorePrivilege`、`SeBackupPrivilege`；以 `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` 打开句柄；先将所有者收回为 **`Authenticated Users`（`S-1-5-11`）**（兼顾管理员提权与普通用户日常读写），再彻底清空强制完整性标签、剥离显式 `DENY` 并干净恢复父目录继承（父目录无可用继承时自动兜底授予完全控制）。
- **默认真·O(1) 纯本体操作**：默认模式通过 `SetKernelObjectSecurity`（直通 `NtSetSecurityObject`）严格只修改目标对象本体，绝不触发子项遍历、不污染子文件原有 ACL，百万级文件的目录也能亚毫秒完成。
- **不越界碰文件属性**：严格只操作 NTFS 安全描述符，绝不改动 `Hidden`、`System`、`ReadOnly` 等文件属性。
- **极端边界加固**：原生支持 `\\?\` 超长路径（>260 字符）、畸形文件名（尾随空格/尾随点、`CON` 等保留名）、完整 Unicode（含中日文与零宽字符 `U+200B`），递归时自动跳过重解析点（Junction / 符号链接）防跑偏。

## 使用方法

```text
ItsMine (im) - Bidirectional NTFS DACL Lock / Unlock

Usage:
  im [options] <path> [path2 ...]

Options:
  -l, --lock       Lock target (skip auto-detect)
  -u, --unlock     Unlock target (skip auto-detect)
  -i, --inherit    Propagate via NTFS inheritance (OI)(CI) on directories
  -r, --recursive  Recurse explicitly into subdirectories (skips reparse points)
  -h, --help       Show this help message
```

### 常见示例

```powershell
# 直接把文件或文件夹拖到 im.exe 上，或在管理员终端执行：
im D:\1.txt

# 对目录启用 NTFS 原生 (OI)(CI) 继承锁定（同步封堵直接路径访问子文件）
im -i D:\SecretDir

# 解锁用 -i 锁过的目录（直接拖放或无参执行即可自动识别并清理子项继承拒绝与 MIC 标签）
im D:\SecretDir

# 强制自顶向下递归解锁整个嵌套目录树（自动跳过目录联接与符号链接）
im -ur D:\StubbornDir

# 处理以 '-' 开头的文件名
im -- -weird.txt
```

## 诚实边界与设计原则

`im.exe` 严格在标准 UAC **管理员（High 完整性）**权限与公开 Win32 安全 API 范围内工作：

- **可解决的范围**：显式 `DENY`、空 DACL、孤儿/未知所有者 SID、`High` 强制完整性标签（`icacls /reset` 无法清除的那种）、无内核过滤驱动拦截的静态 `TrustedInstaller` 对象、超长路径（>260 字符）、尾随点/空格畸形路径以及深层嵌套锁死目录。
- **无法且不会绕过的物理边界**：
  - **内核文件系统微过滤驱动（Minifilter）**（例如 `WdFilter.sys` 对 `C:\Program Files\Windows Defender` 的防篡改自保护、加密驱动或只读卷）会在 NTFS 之上拦截 `IRP_MJ_SET_SECURITY`，任何用户态 API 均无法穿越。
  - **`System` 级强制完整性标签（`S-1-16-16384`）**：需 `SYSTEM` 完整性及 `SeRelabelPrivilege`，超出标准管理员 Token 权限上限。
- **完全信任使用者，不做保姆式拦截**：与 Windows 原生命令 `sc`、`takeown`、`icacls` 一致，`im.exe` 不内置路径黑名单，也不会弹出“你确定吗”确认框。

## 从源码构建

需要 CMake 3.20+ 与 Visual Studio（MSVC C++20 工具集，x64）：

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
```

构建产物为 `build\Release\im.exe`（静态 CRT `/MT`，内嵌 `requireAdministrator` 与 `longPathAware` 清单）。

### 自动化回归测试

项目附带 13 关独立沙盒回归测试脚本 [tests/run_tests.ps1](tests/run_tests.ps1)（覆盖全部命令行参数、SHA-256 与只读属性零污染、纯本体 / `-i` / `-r`、Junction 联接点防跑偏、>320 字符长路径、`CON` 与尾随点/空格、Unicode 与 `U+200B`、3 种外部野路子锁首次识别）。在**管理员 PowerShell** 中运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

## ⚖️ 免责声明

- **用途限制**：
  本项目仅供**个人文件管理、Windows NTFS 权限维护与安全机制学习研究**使用。请勿在受企业/组织管控的设备上使用本项目规避管理策略，亦请勿将本项目用于任何非法用途。

- **系统稳定性与使用后果自负警告**：
  对系统目录或关键程序文件修改 NTFS 所有者、DACL 或强制完整性标签，可能导致 Windows 无法启动、软件崩溃或无法访问个人数据。与原生命令行工具（`takeown`、`icacls`、`sc`）一致，`im.exe` 执行操作前不弹确认提示、不设路径黑名单。使用前请自行评估风险并做好数据备份。开发者及贡献者**不对因使用本软件导致的系统异常、无法开机、数据丢失或其他任何损失承担责任**。

- **无担保声明**：
  本软件根据其许可证条款（GPL-3.0）提供，**不附带任何形式的明示或暗示的担保**，包括但不限于对适销性、特定用途适用性及非侵权性的担保。

- **兼容性免责**：
  本软件**不保证与所有 Windows 版本、非 NTFS 文件系统或第三方文件系统过滤驱动完全兼容**。因系统更新、文件系统驱动或其他不可控因素导致的功能异常或损失，开发者不承担责任。

- **责任限制**：
  在适用法律允许的最大范围内，作者及贡献者**在任何情况下均不对**因使用或无法使用本软件而导致的任何直接、间接、偶然、特殊或后果性损害承担责任，即使已被告知可能发生此类损害。

- **用户责任**：
  使用者需自行承担因使用本项目而产生的一切法律责任。

- **最终解释**：
  本免责声明的最终解释权归本项目作者所有。

## 🚫 非商业声明

本项目由开发者出于个人兴趣发起，具有**非商业**性质：

- **永久免费**：没有任何付费功能、会员、订阅或内购
- **无赞助渠道**：作者从未开设任何赞助渠道，也不接受任何形式的金钱捐赠
- **研究与个人使用导向**：定位于个人 Windows NTFS 工具与安全架构学习研究项目，而非商业产品

**许可仅为 GPL-3.0，不设商业例外。** 本项目以 GPL-3.0 条款提供（见 [LICENSE](LICENSE)），**任何使用均须完整遵守该协议**。GPL 要求的——衍生品须以同协议提供源码——就是使用本项目的全部含义。**无法接受 GPL 条款的商业使用，不获作者授权**：作者不提供、也不接受洽谈双许可、商业例外或闭源再分发。无视 GPL 义务倒卖构建产物牟利，即构成版权侵权。

- **署名与声明完整**：
  再分发未修改的构建产物时，必须连同本声明一并保留并正确署名。**禁止在再分发时移除、篡改或隐匿本非商业声明。**
- **仅限官方渠道**：
  请**仅**从本仓库（GitHub）或其官方 Releases 获取本工具。任何其他来源的构建均为非官方、未经验证，下载者自行承担全部风险。开发者对非官方来源产生的任何问题概不负责，并**保留对违反上述条款行为追究法律责任的权利**。

## ⭐ 支持项目

如果这个极简小工具帮你省去了和 Windows 安全属性页斗智斗勇的时间，欢迎在 GitHub 上点一个 ⭐。
