<#
.SYNOPSIS
    Automated end-to-end regression suite (13 tricky test suites) for ItsMine (im.exe).
.DESCRIPTION
    Run from an Elevated PowerShell (Administrator) window:
        .\tests\run_tests.ps1
    Creates an isolated sandbox under build\test_sandbox, exercises all CLI flags
    and NTFS edge cases, verifies exact Owner/DACL/MIC state via SDDL, and cleans up.
#>
[CmdletBinding()]
param(
    [string]$ImExe = "",
    [switch]$KeepSandbox
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- Ensure Administrator ---
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[ERROR] Please run this script from an Elevated (Administrator) PowerShell." -ForegroundColor Red
    exit 1
}

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } else { (Get-Location).Path }

if ([string]::IsNullOrWhiteSpace($ImExe)) {
    $candidates = @(
        (Join-Path $scriptDir "im.exe"),
        (Join-Path (Get-Location).Path "im.exe")
    )
    $parentDir = Split-Path -Parent $scriptDir
    if ($parentDir) {
        $candidates += (Join-Path $parentDir "build\Release\im.exe")
    }
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) {
            $ImExe = $c
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ImExe) -or -not (Test-Path -LiteralPath $ImExe)) {
    Write-Host "[ERROR] im.exe not found. Put im.exe next to run_tests.ps1 or pass -ImExe <path>." -ForegroundColor Red
    exit 1
}

# --- Native Win32 helpers (locale-independent SDDL + \\?\ verbatim file ops) ---
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class Win32TestUtil {
    public const uint GENERIC_READ  = 0x80000000;
    public const uint GENERIC_WRITE = 0x40000000;
    public const uint READ_CONTROL  = 0x00020000;
    public const uint FILE_SHARE_ALL = 0x7;
    public const uint CREATE_ALWAYS = 2;
    public const uint OPEN_EXISTING = 3;
    public const uint FILE_ATTRIBUTE_NORMAL = 0x80;
    public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;

    public const uint OWNER_SECURITY_INFORMATION = 0x00000001;
    public const uint DACL_SECURITY_INFORMATION  = 0x00000004;
    public const uint LABEL_SECURITY_INFORMATION = 0x00000010;
    public const int  SE_FILE_OBJECT = 1;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateDirectoryW(string lpPathName, IntPtr lpSecurityAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool DeleteFileW(string lpFileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool RemoveDirectoryW(string lpPathName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteFile(
        IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite,
        out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool GetKernelObjectSecurity(
        IntPtr Handle, uint RequestedInformation,
        IntPtr pSecurityDescriptor, uint nLength, out uint lpnLengthNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        IntPtr SecurityDescriptor, uint RequestedStringSDRevision,
        uint SecurityInformation, out IntPtr StringSecurityDescriptor,
        out uint StringSecurityDescriptorLen);

    public static bool WriteVerbatimFile(string extPath, string content) {
        IntPtr h = CreateFileW(extPath, GENERIC_WRITE, 0, IntPtr.Zero, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (h == new IntPtr(-1)) return false;
        try {
            byte[] data = Encoding.UTF8.GetBytes(content);
            uint written;
            return WriteFile(h, data, (uint)data.Length, out written, IntPtr.Zero);
        } finally {
            CloseHandle(h);
        }
    }

    public static bool CanOpenForRead(string extPath) {
        IntPtr h = CreateFileW(extPath, GENERIC_READ, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h == new IntPtr(-1)) return false;
        CloseHandle(h);
        return true;
    }

    public static bool CanOpenForWrite(string extPath) {
        IntPtr h = CreateFileW(extPath, GENERIC_WRITE, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h == new IntPtr(-1)) return false;
        CloseHandle(h);
        return true;
    }

    public static string GetSddl(string extPath) {
        IntPtr h = CreateFileW(extPath, READ_CONTROL, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h == new IntPtr(-1)) {
            return "OPEN_ERR:" + Marshal.GetLastWin32Error();
        }
        try {
            uint info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
            uint needed = 0;
            GetKernelObjectSecurity(h, info, IntPtr.Zero, 0, out needed);
            if (needed == 0) return "KOS_SIZE_ERR:" + Marshal.GetLastWin32Error();
            IntPtr sd = Marshal.AllocHGlobal((int)needed);
            try {
                if (!GetKernelObjectSecurity(h, info, sd, needed, out needed)) {
                    return "KOS_ERR:" + Marshal.GetLastWin32Error();
                }
                IntPtr strPtr;
                uint len;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, info, out strPtr, out len)) {
                    return "SDDL_ERR:" + Marshal.GetLastWin32Error();
                }
                try {
                    return Marshal.PtrToStringUni(strPtr);
                } finally {
                    LocalFree(strPtr);
                }
            } finally {
                Marshal.FreeHGlobal(sd);
            }
        } finally {
            CloseHandle(h);
        }
    }
}
"@

function Format-Arg([string]$a) {
    if ($a -eq "") { return '""' }
    if ($a -notmatch '[\s"]') { return $a }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    for ($i = 0; $i -lt $a.Length; $i++) {
        $c = $a[$i]
        if ($c -eq '\') {
            $bs++
        } elseif ($c -eq '"') {
            [void]$sb.Append('\', $bs * 2 + 1)
            [void]$sb.Append('"')
            $bs = 0
        } else {
            if ($bs -gt 0) { [void]$sb.Append('\', $bs); $bs = 0 }
            [void]$sb.Append($c)
        }
    }
    if ($bs -gt 0) { [void]$sb.Append('\', $bs * 2) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-Im([string[]]$ArgList) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ImExe
    $psi.Arguments = (($ArgList | ForEach-Object { Format-Arg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()

    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $outTask.Result
        StdErr   = $errTask.Result
    }
}

function To-Ext([string]$p) {
    if ($p.StartsWith("\\?\")) { return $p }
    return "\\?\" + $p
}

$script:Passed = 0
$script:Failed = 0

function Run-Suite([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        Write-Host ("[PASS] {0}" -f $Name) -ForegroundColor Green
        $script:Passed++
    } catch {
        Write-Host ("[FAIL] {0}: {1}" -f $Name, $_.Exception.Message) -ForegroundColor Red
        $script:Failed++
    }
}

function Assert-True([bool]$Cond, [string]$Msg) {
    if (-not $Cond) { throw $Msg }
}

# --- Prepare clean sandbox ---
$sandbox  = Join-Path $env:TEMP "ItsMine_test_sandbox"
$external = Join-Path $env:TEMP "ItsMine_test_external_victim"

function Cleanup-Dir([string]$dir) {
    if (Test-Path -LiteralPath $dir) {
        [void](Invoke-Im @("-ur", $dir))
        cmd /c "rmdir /s /q `"$dir`"" 2>$null | Out-Null
    }
}

Cleanup-Dir $sandbox
Cleanup-Dir $external
New-Item -ItemType Directory -Path $sandbox -Force | Out-Null
New-Item -ItemType Directory -Path $external -Force | Out-Null

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " ItsMine (im.exe) Automated Regression Suite" -ForegroundColor Cyan
Write-Host " Binary : $ImExe" -ForegroundColor Cyan
Write-Host " Sandbox: $sandbox" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# T01: Help & empty args
Run-Suite "T01 Help and empty arguments" {
    $r0 = Invoke-Im @()
    Assert-True ($r0.ExitCode -eq 0 -and $r0.StdOut -match "Usage:") "Empty args should show usage with exit 0"
    $r1 = Invoke-Im @("-h")
    Assert-True ($r1.ExitCode -eq 0 -and $r1.StdOut -match "--recursive") "-h should show usage"
    $r2 = Invoke-Im @("--help")
    Assert-True ($r2.ExitCode -eq 0 -and $r2.StdOut -match "--inherit") "--help should show usage"
}

# T02: Invalid & conflicting flags
Run-Suite "T02 Invalid options and missing path errors" {
    $r1 = Invoke-Im @("-l", "-u", (Join-Path $sandbox "x.txt"))
    Assert-True ($r1.ExitCode -eq 1 -and $r1.StdErr -match "Cannot combine") "-l -u should fail"
    $r2 = Invoke-Im @("-z", (Join-Path $sandbox "x.txt"))
    Assert-True ($r2.ExitCode -eq 1 -and $r2.StdErr -match "Unknown option") "-z should fail"
    $r3 = Invoke-Im @((Join-Path $sandbox "does_not_exist_12345.txt"))
    Assert-True ($r3.ExitCode -eq 1 -and $r3.StdErr -match "\[ERROR\]") "Missing path should fail"
}

# T03: Single file auto-toggle + SHA-256 + attributes + MIC + Owner SDDL
Run-Suite "T03 Single file toggle + SHA-256 + ReadOnly attribute untouched + SDDL" {
    $f = Join-Path $sandbox "t03_file.txt"
    Set-Content -LiteralPath $f -Value "ItsMine integrity payload 12345" -Encoding UTF8
    Set-ItemProperty -LiteralPath $f -Name IsReadOnly -Value $true
    $hashBefore = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
    $attrBefore = (Get-Item -LiteralPath $f).Attributes

    # Lock
    $rLock = Invoke-Im @($f)
    Assert-True ($rLock.ExitCode -eq 0 -and $rLock.StdOut -match "\[LOCKED\]") "Lock failed: $($rLock.StdErr)"
    Assert-True (-not [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "Locked file should deny read"

    # Unlock
    $rUnlock = Invoke-Im @($f)
    Assert-True ($rUnlock.ExitCode -eq 0 -and $rUnlock.StdOut -match "\[UNLOCKED\]") "Unlock failed: $($rUnlock.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForRead((To-Ext $f))) "Unlocked file should allow read"

    $sddl = [Win32TestUtil]::GetSddl((To-Ext $f))
    Assert-True ($sddl -match "O:AU") "Owner should be Authenticated Users (O:AU), got: $sddl"
    Assert-True ($sddl -notmatch "S:\(ML;;[^)]*HI\)") "High MIC label should be cleared, got: $sddl"
    Assert-True ($sddl -notmatch "\(D;") "No DENY ACE should remain, got: $sddl"

    $hashAfter = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
    $attrAfter = (Get-Item -LiteralPath $f).Attributes
    Assert-True ($hashBefore -eq $hashAfter) "File content hash changed!"
    Assert-True ($attrBefore -eq $attrAfter) "File attributes were modified ($attrBefore -> $attrAfter)!"
    Set-ItemProperty -LiteralPath $f -Name IsReadOnly -Value $false
}

# T04: Mixed-state batch multi-target
Run-Suite "T04 Multi-target mixed-state batch toggle" {
    $f1 = Join-Path $sandbox "t04_a.txt"
    $f2 = Join-Path $sandbox "t04_b.txt"
    $f3 = Join-Path $sandbox "t04_c.txt"
    "a" | Set-Content -LiteralPath $f1
    "b" | Set-Content -LiteralPath $f2
    "c" | Set-Content -LiteralPath $f3

    # Pre-lock f1 only
    $pre = Invoke-Im @("-l", $f1)
    Assert-True ($pre.ExitCode -eq 0) "Pre-lock f1 failed"

    # Single batch toggle: f1->unlock, f2->lock, f3->lock
    $r = Invoke-Im @($f1, $f2, $f3)
    Assert-True ($r.ExitCode -eq 0) "Batch toggle failed: $($r.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForRead((To-Ext $f1))) "f1 should now be unlocked"
    Assert-True (-not [Win32TestUtil]::CanOpenForRead((To-Ext $f2))) "f2 should now be locked"
    Assert-True (-not [Win32TestUtil]::CanOpenForRead((To-Ext $f3))) "f3 should now be locked"

    [void](Invoke-Im @("-u", $f2, $f3))
}

# T05: Force -l / -u idempotency + '--' dash-prefixed filename
Run-Suite "T05 Force -l/-u idempotency and '--' dash-prefixed filename" {
    $f = Join-Path $sandbox "-weird.txt"
    "dash" | Set-Content -LiteralPath $f

    $r1 = Invoke-Im @("-l", "--", $f)
    Assert-True ($r1.ExitCode -eq 0 -and -not [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "-l -- failed"
    $r2 = Invoke-Im @("-l", "--", $f)
    Assert-True ($r2.ExitCode -eq 0 -and -not [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "Idempotent -l failed"
    $r3 = Invoke-Im @("-u", "--", $f)
    Assert-True ($r3.ExitCode -eq 0 -and [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "-u -- failed"
    $r4 = Invoke-Im @("-u", "--", $f)
    Assert-True ($r4.ExitCode -eq 0 -and [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "Idempotent -u failed"
}

# T06: Pure-body O(1) directory lock leaves child untouched
Run-Suite "T06 Pure-body directory lock preserves child ACL untouched" {
    $dir = Join-Path $sandbox "t06_plain_dir"
    New-Item -ItemType Directory -Path $dir | Out-Null
    $child = Join-Path $dir "child.txt"
    "hello" | Set-Content -LiteralPath $child
    $childSddlBefore = [Win32TestUtil]::GetSddl((To-Ext $child))

    $r1 = Invoke-Im @($dir)
    Assert-True ($r1.ExitCode -eq 0 -and $r1.StdOut -match "\[LOCKED\]") "Pure-body dir lock failed"
    # Child ACL must be untouched
    $childSddlDuring = [Win32TestUtil]::GetSddl((To-Ext $child))
    Assert-True ($childSddlBefore -eq $childSddlDuring) "Pure-body lock unexpectedly altered child ACL`n  Before: $childSddlBefore`n  During: $childSddlDuring"

    $r2 = Invoke-Im @($dir)
    Assert-True ($r2.ExitCode -eq 0 -and $r2.StdOut -match "\[UNLOCKED\]") "Pure-body dir unlock failed"
    Assert-True (@(Get-ChildItem -LiteralPath $dir).Count -eq 1) "Dir enumeration after unlock failed"
}

# T07: Inherited (-i) directory lock + plain unlock WITHOUT -i
Run-Suite "T07 Inherited (-i) directory lock + auto-cleanup unlock without -i" {
    $dir = Join-Path $sandbox "t07_inh_dir"
    New-Item -ItemType Directory -Path $dir | Out-Null
    $child = Join-Path $dir "child.txt"
    "secret" | Set-Content -LiteralPath $child

    $r1 = Invoke-Im @("-i", $dir)
    Assert-True ($r1.ExitCode -eq 0 -and $r1.StdOut -match "\[LOCKED\]") "-i lock failed: $($r1.StdErr)"
    Assert-True (-not [Win32TestUtil]::CanOpenForRead((To-Ext $child))) "Child should be blocked via inherited DENY"

    # Unlock WITHOUT passing -i (simulating plain drag-and-drop)
    $r2 = Invoke-Im @($dir)
    Assert-True ($r2.ExitCode -eq 0 -and $r2.StdOut -match "\[UNLOCKED\]") "Plain unlock failed: $($r2.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForRead((To-Ext $child))) "Child should be accessible after plain unlock"
    $childSddl = [Win32TestUtil]::GetSddl((To-Ext $child))
    Assert-True ($childSddl -notmatch "S:\(ML;;[^)]*HI\)") "Child inherited High MIC label should be cleared: $childSddl"
}

# T08: 5-level deep recursive -r + half-broken tree healed with -ur
Run-Suite "T08 5-level recursive -r (bottom-up lock / top-down unlock) and -ur" {
    $root = Join-Path $sandbox "t08_deep"
    $leafDir = Join-Path $root "l1\l2\l3\l4\l5"
    New-Item -ItemType Directory -Path $leafDir -Force | Out-Null
    $leafFile = Join-Path $leafDir "leaf.txt"
    "deep" | Set-Content -LiteralPath $leafFile

    $r1 = Invoke-Im @("-r", $root)
    Assert-True ($r1.ExitCode -eq 0 -and $r1.StdOut -match "\[LOCKED\]") "-r lock failed: $($r1.StdErr)"
    Assert-True (-not [Win32TestUtil]::CanOpenForRead((To-Ext $leafFile))) "Deep leaf should be locked"

    $r2 = Invoke-Im @("-r", $root)
    Assert-True ($r2.ExitCode -eq 0 -and $r2.StdOut -match "\[UNLOCKED\]") "-r unlock failed: $($r2.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForRead((To-Ext $leafFile))) "Deep leaf should be unlocked"

    # Half-broken tree: root unlocked, deep leaf locked -> single 'im -ur' heals it
    [void](Invoke-Im @("-l", $leafFile))
    Assert-True (-not [Win32TestUtil]::CanOpenForRead((To-Ext $leafFile))) "Setup lock leaf failed"
    $r3 = Invoke-Im @("-ur", $root)
    Assert-True ($r3.ExitCode -eq 0 -and [Win32TestUtil]::CanOpenForRead((To-Ext $leafFile))) "-ur should heal half-broken tree"
}

# T09: Junction reparse point safety (external victim untouched)
Run-Suite "T09 Directory Junction reparse-point safety under -r" {
    $victimFile = Join-Path $external "innocent.txt"
    "safe" | Set-Content -LiteralPath $victimFile
    $victimSddlBefore = [Win32TestUtil]::GetSddl((To-Ext $victimFile))

    $holder = Join-Path $sandbox "t09_junction_holder"
    New-Item -ItemType Directory -Path $holder | Out-Null
    $junc = Join-Path $holder "link_to_external"
    cmd /c "mklink /J `"$junc`" `"$external`"" | Out-Null
    Assert-True (Test-Path -LiteralPath $junc) "Failed to create test junction"

    $r1 = Invoke-Im @("-r", $holder)
    Assert-True ($r1.ExitCode -eq 0 -and $r1.StdOut -match "reparse skipped") "Should skip junction: $($r1.StdOut) $($r1.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForRead((To-Ext $victimFile))) "External victim MUST remain readable!"
    Assert-True ($victimSddlBefore -eq [Win32TestUtil]::GetSddl((To-Ext $victimFile))) "External victim ACL MUST be untouched!"

    $r2 = Invoke-Im @("-r", $holder)
    Assert-True ($r2.ExitCode -eq 0) "Unlock holder failed"
    cmd /c "rmdir `"$junc`"" | Out-Null
}

# T10: Long Path (>320 chars)
Run-Suite "T10 Extended long path (>320 chars)" {
    $cur = Join-Path $sandbox "t10_long"
    $extCur = To-Ext $cur
    [void][Win32TestUtil]::CreateDirectoryW($extCur, [IntPtr]::Zero)
    for ($i = 1; $i -le 6; $i++) {
        $seg = "segment_{0}_{1}" -f $i, ("x" * 40)
        $cur = Join-Path $cur $seg
        $extCur = To-Ext $cur
        Assert-True ([Win32TestUtil]::CreateDirectoryW($extCur, [IntPtr]::Zero)) "CreateDirectoryW failed at depth $i"
    }
    $longFile = Join-Path $cur "deep_long_file.txt"
    Assert-True ($longFile.Length -gt 320) "Expected path length > 320, got $($longFile.Length)"
    Assert-True ([Win32TestUtil]::WriteVerbatimFile((To-Ext $longFile), "longpath")) "Failed to create long file"

    $r1 = Invoke-Im @($longFile)
    Assert-True ($r1.ExitCode -eq 0 -and -not [Win32TestUtil]::CanOpenForRead((To-Ext $longFile))) "Long path lock failed: $($r1.StdErr)"
    $r2 = Invoke-Im @($longFile)
    Assert-True ($r2.ExitCode -eq 0 -and [Win32TestUtil]::CanOpenForRead((To-Ext $longFile))) "Long path unlock failed: $($r2.StdErr)"
}

# T11: Malformed Win32 filenames (trailing dots, trailing space, reserved device name CON)
Run-Suite "T11 Malformed filenames (trailing dots, trailing space, CON)" {
    $dir = Join-Path $sandbox "t11_malformed"
    New-Item -ItemType Directory -Path $dir | Out-Null
    $cases = @(
        (Join-Path $dir "trail_dot.."),
        (Join-Path $dir "trail_space "),
        (Join-Path $dir "CON")
    )
    foreach ($p in $cases) {
        $ext = To-Ext $p
        Assert-True ([Win32TestUtil]::WriteVerbatimFile($ext, "odd")) "Failed creating $p"
        $r1 = Invoke-Im @($p)
        Assert-True ($r1.ExitCode -eq 0 -and -not [Win32TestUtil]::CanOpenForRead($ext)) "Lock failed for [$p]: $($r1.StdErr)"
        $r2 = Invoke-Im @($p)
        Assert-True ($r2.ExitCode -eq 0 -and [Win32TestUtil]::CanOpenForRead($ext)) "Unlock failed for [$p]: $($r2.StdErr)"
        Assert-True ([Win32TestUtil]::DeleteFileW($ext)) "Cleanup failed for [$p]"
    }
}

# T12: Tricky Unicode (CJK + symbols + U+200B zero-width space)
Run-Suite "T12 Unicode + special chars + zero-width space (U+200B)" {
    $zwsp = [char]0x200B
    $f = Join-Path $sandbox ("测试 目录 (1) [日本語] & 特殊!{0}.txt" -f $zwsp)
    Assert-True ([Win32TestUtil]::WriteVerbatimFile((To-Ext $f), "unicode")) "Failed creating Unicode file"

    $r1 = Invoke-Im @($f)
    Assert-True ($r1.ExitCode -eq 0 -and -not [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "Unicode lock failed: $($r1.StdErr)"
    $r2 = Invoke-Im @($f)
    Assert-True ($r2.ExitCode -eq 0 -and [Win32TestUtil]::CanOpenForRead((To-Ext $f))) "Unicode unlock failed: $($r2.StdErr)"
}

# T13: 3 Foreign / wild locks (not made by im.exe) -> first toggle MUST unlock!
Run-Suite "T13 Foreign locks (Empty DACL, High-MIC-only, ReadOnly-greyed DACL)" {
    # 13a: Empty DACL (protected, 0 ACEs)
    $fEmpty = Join-Path $sandbox "t13_empty_dacl.txt"
    "e" | Set-Content -LiteralPath $fEmpty
    icacls $fEmpty /inheritance:r | Out-Null
    $r1 = Invoke-Im @($fEmpty)
    Assert-True ($r1.ExitCode -eq 0 -and $r1.StdOut -match "\[UNLOCKED\]") "Empty DACL should unlock on first toggle: $($r1.StdOut) $($r1.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForWrite((To-Ext $fEmpty))) "Empty DACL file should be writable after unlock"

    # 13b: Open DACL + High Mandatory Label ONLY (icacls /reset cannot clear this!)
    $fMic = Join-Path $sandbox "t13_high_mic_only.txt"
    "m" | Set-Content -LiteralPath $fMic
    icacls $fMic /setintegritylevel "H:(NR)(NW)" | Out-Null
    $r2 = Invoke-Im @($fMic)
    Assert-True ($r2.ExitCode -eq 0 -and $r2.StdOut -match "\[UNLOCKED\]") "High-MIC-only file should unlock on first toggle: $($r2.StdOut) $($r2.StdErr)"
    $micSddl = [Win32TestUtil]::GetSddl((To-Ext $fMic))
    Assert-True ($micSddl -notmatch "S:\(ML;;[^)]*HI\)") "High MIC label should be removed: $micSddl"

    # 13c: Greyed-out ReadOnly DACL (Admins:RX, Users:RX, no WRITE_DAC)
    $fRo = Join-Path $sandbox "t13_readonly_dacl.txt"
    "r" | Set-Content -LiteralPath $fRo
    icacls $fRo /inheritance:r /grant "*S-1-5-32-544:(RX)" /grant "*S-1-5-32-545:(RX)" | Out-Null
    $r3 = Invoke-Im @($fRo)
    Assert-True ($r3.ExitCode -eq 0 -and $r3.StdOut -match "\[UNLOCKED\]") "ReadOnly DACL should unlock on first toggle: $($r3.StdOut) $($r3.StdErr)"
    Assert-True ([Win32TestUtil]::CanOpenForWrite((To-Ext $fRo))) "ReadOnly DACL file should be writable after unlock"
}

# --- Cleanup ---
if (-not $KeepSandbox) {
    Cleanup-Dir $sandbox
    Cleanup-Dir $external
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host (" Result: {0} passed, {1} failed" -f $script:Passed, $script:Failed) -ForegroundColor $(if ($script:Failed -eq 0) { "Green" } else { "Red" })
Write-Host "============================================================" -ForegroundColor Cyan

if ($script:Failed -gt 0) { exit 1 } else { exit 0 }
