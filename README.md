# ItsMine (`im`)

English | [简体中文](README_ZH.md)

> Take back control of stubborn NTFS permissions — a single-file, zero-dependency, GUI-less Windows command-line utility for bidirectional NTFS Owner / DACL / MIC locking and unlocking.

## What It Does

On Windows, standard "Take Ownership" scripts and Explorer's Security tab frequently fail on stubborn NTFS permissions: explicit `DENY` ACEs override `ALLOW`, `icacls /reset` does not strip High Mandatory Integrity Labels (MIC), `Advapi32` wrapper calls silently break on locked parent handles, and paths longer than 260 characters or ending with dots/spaces choke standard Win32 tools.

**ItsMine (`im.exe`)** is a native C++20 Win32 utility (~171 KB, statically linked, depends only on `KERNEL32.dll` and `ADVAPI32.dll`) designed in the spirit of classic Windows system commands like `sc` and `icacls`:

- **Drag-and-drop instant toggle**: Drag any file or folder directly onto `im.exe` — it auto-detects the current security state, locks normal objects, or unlocks locked/restricted objects, then exits cleanly with no GUI or popups.
- **Native CLI ergonomics**: Run from an elevated terminal (`im <path>`) to see concise status output and standard exit codes (`0` on success, `1` on error).
- **Bidirectional NTFS lock / unlock**:
  - **Lock**: Applies explicit `DENY_ACCESS` (`GENERIC_ALL`) across 12 standard & modern Win10/11 well-known SIDs (including `Everyone`, `Administrators`, `SYSTEM`, `Users`, `Authenticated Users`, `ALL APPLICATION PACKAGES`, `ALL RESTRICTED APPLICATION PACKAGES`, plus the current user SID) with `SE_DACL_PROTECTED`, adds a **High Mandatory Integrity Label** (`S-1-16-12288`, `NO_READ_UP | NO_WRITE_UP | NO_EXECUTE_UP`), and assigns a synthetic owner SID.
  - **Unlock**: Enables `SeTakeOwnershipPrivilege`, `SeRestorePrivilege`, and `SeBackupPrivilege`; opens handles with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`; reclaims ownership to **`Authenticated Users` (`S-1-5-11`)**; clears Mandatory Integrity Labels; strips explicit `DENY` ACEs; and cleanly restores parent inheritance (with an automatic fallback grant when the parent has no inheritable `ALLOW` ACEs).
- **True O(1) pure-body default**: Default mode operates strictly on the target object itself via `SetKernelObjectSecurity` (direct `NtSetSecurityObject` wrapper), leaving child ACLs completely untouched and finishing in sub-millisecond time even on huge folders.
- **No file attribute tampering**: Strictly touches NTFS security descriptors only — never alters `Hidden`, `System`, or `ReadOnly` attributes.
- **Edge-case hardened**: Supports `\\?\` extended paths (>260 chars), malformed Win32 names (trailing spaces/dots, reserved names like `CON`), full Unicode (including CJK and zero-width characters), and skips reparse points (junctions/symlinks) during recursion.

## Usage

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

### Examples

```powershell
# Drag a file or folder directly onto im.exe, or run in an elevated terminal:
im D:\1.txt

# Lock a directory with NTFS native (OI)(CI) inheritance (blocks direct child access)
im -i D:\SecretDir

# Unlock a directory locked with -i (plain toggle auto-detects and cleans inherited DENY/MIC)
im D:\SecretDir

# Force-unlock an entire nested directory tree (top-down, skips junctions/symlinks)
im -ur D:\StubbornDir

# Handle filenames starting with '-'
im -- -weird.txt
```

## Honest Boundaries

`im.exe` operates strictly within standard UAC **Administrator (High Integrity)** privileges using documented Win32 Security APIs:

- **What it handles**: Explicit `DENY` ACEs, empty/broken DACLs, orphan/unknown Owner SIDs, `High` Mandatory Integrity Labels (which `icacls /reset` cannot clear), static `TrustedInstaller`-owned objects without kernel filter locks, long paths (>260 chars), trailing dots/spaces, and deep nested directory locks.
- **What it intentionally does NOT bypass**:
  - **Kernel filesystem minifilter drivers** (e.g., antivirus self-protection such as `WdFilter.sys` on `C:\Program Files\Windows Defender`, encryption drivers, or read-only volumes) intercept `IRP_MJ_SET_SECURITY` above NTFS; no user-mode API can bypass them.
  - **`System` Mandatory Integrity Labels (`S-1-16-16384`)**: Requires `SYSTEM` integrity / `SeRelabelPrivilege`, which exceeds a standard Administrator token.
- **No path nanny / confirmation prompts**: Like `sc`, `takeown`, and `icacls`, `im.exe` fully trusts the administrator invoking it. It does not block system paths or prompt "Are you sure?".

## Build from Source

Requires CMake 3.20+ and Visual Studio (MSVC C++20 toolset, x64):

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
```

The standalone binary is produced at `build\Release\im.exe` (static CRT `/MT`, embedded `requireAdministrator` + `longPathAware` manifest).

### Automated Regression Suite

An isolated 13-suite integration test runner is included in [tests/run_tests.ps1](tests/run_tests.ps1) (covers CLI flags, SHA-256 & attribute preservation, pure-body vs `-i` vs `-r`, junction safety, >320-char paths, `CON`/trailing dots/spaces, Unicode/`U+200B`, and foreign locks). Run from an **Elevated PowerShell**:

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

## ⚖️ Disclaimer

- **Purpose Limitation**:
  This project is intended for **personal file management, Windows NTFS permission administration, and educational research** only. Do not use this project on managed/corporate devices to violate organizational policies, or for any illegal purpose.

- **System Stability & Usage Risk Warning**:
  Modifying NTFS ownership, DACLs, or Mandatory Integrity Labels on system directories or critical application files can render Windows unbootable, break installed software, or lock you out of your own data. Like native Windows tools (`takeown`, `icacls`, `sc`), `im.exe` performs operations immediately without confirmation prompts or path blocklists. Assess the impact and maintain backups before use. The developer and contributors **are not responsible for any system instability, data loss, unbootable OS, or other losses** arising from use of this software.

- **No Warranty**:
  This software is provided under the terms of its license (GPL-3.0), **without any express or implied warranties**, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement.

- **Compatibility Disclaimer**:
  This software **does not guarantee full compatibility with all Windows versions, non-NTFS filesystems, or third-party filesystem filter drivers**. The developer assumes no responsibility for functional issues or losses caused by OS updates, filesystem drivers, or other uncontrollable factors.

- **Limitation of Liability**:
  To the fullest extent permitted by applicable law, **in no event shall the author or contributors be liable** for any direct, indirect, incidental, special, or consequential damages arising out of or in connection with the use or inability to use this software, even if advised of the possibility of such damages.

- **User Responsibility**:
  Users assume all legal responsibilities arising from the use of this project.

- **Final Interpretation**:
  The final interpretation of this disclaimer belongs to the author of this project.

## 🚫 Non-Commercial Statement

This project was started by the developer out of personal interest and is **non-commercial** in nature:

- **Permanently free**: no paid features, memberships, subscriptions, or in-app purchases
- **No sponsorship channels**: the author has never opened sponsorship channels and accepts no donations of any kind
- **Research & personal-use oriented**: positioned as a personal Windows NTFS utility and security-architecture learning project, not a commercial product

**License is GPL-3.0 only — no commercial exceptions.** This project is offered under the terms of the GPL-3.0 (see [LICENSE](LICENSE)), and **every use must comply with that license in full**. What GPL requires — source availability and the same license for derivatives — is exactly what it means to use this project. **Commercial use that cannot accept GPL terms does not have the author's authorization**: the author does not offer, and will not negotiate, dual licensing, commercial exceptions, or proprietary redistribution. Reselling builds for profit while ignoring GPL obligations is copyright infringement.

- **Attribution and statement integrity**:
  Redistribution of unmodified builds is permitted only together with this statement and proper attribution. **Removing, altering, or obscuring this non-commercial statement when redistributing is prohibited.**
- **Official channels only**:
  Obtain this utility **only** from this repository (GitHub) or its official Releases. Builds from any other source are unofficial, unverified, and used entirely at the downloader's own risk. The developer assumes no responsibility for any issues arising from unofficial sources, and **reserves the right to pursue legal remedies against violations of the above terms**.

## ⭐ Support the Project

If this tiny utility saved you from fighting Windows Security tabs, consider giving it a ⭐ on GitHub.
