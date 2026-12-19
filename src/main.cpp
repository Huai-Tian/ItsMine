#include "acl_engine.hpp"
#include "console_io.hpp"
#include "path_utils.hpp"
#include "privileges.hpp"

#include <string>
#include <vector>

namespace {

void PrintUsage() {
    im::WriteStdout(
        L"ItsMine (im) - Bidirectional NTFS DACL Lock / Unlock\n"
        L"\n"
        L"Usage:\n"
        L"  im [options] <path> [path2 ...]\n"
        L"\n"
        L"Options:\n"
        L"  -l, --lock       Lock target (skip auto-detect)\n"
        L"  -u, --unlock     Unlock target (skip auto-detect)\n"
        L"  -i, --inherit    Propagate via NTFS inheritance (OI)(CI) on directories\n"
        L"  -r, --recursive  Recurse explicitly into subdirectories (skips reparse points)\n"
        L"  -h, --help       Show this help message\n"
        L"\n"
        L"Default behavior:\n"
        L"  Auto-detects lock state and toggles lock/unlock on the target object only.\n"
        L"  Drag files or folders onto im.exe to toggle immediately.\n");
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    if (argc <= 1) {
        PrintUsage();
        return 0;
    }

    im::RunOptions opts{};
    bool sawLock = false;
    bool sawUnlock = false;
    bool endOfOptions = false;
    std::vector<std::wstring> rawTargets;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (!endOfOptions && arg == L"--") {
            endOfOptions = true;
            continue;
        }

        if (!endOfOptions && arg.size() >= 2 && arg[0] == L'-') {
            if (arg == L"--help") {
                PrintUsage();
                return 0;
            }
            if (arg == L"--lock") {
                sawLock = true;
                continue;
            }
            if (arg == L"--unlock") {
                sawUnlock = true;
                continue;
            }
            if (arg == L"--inherit") {
                opts.inheritPropagation = true;
                continue;
            }
            if (arg == L"--recursive") {
                opts.recursive = true;
                continue;
            }

            if (arg[1] != L'-') {
                for (size_t j = 1; j < arg.size(); ++j) {
                    switch (arg[j]) {
                        case L'h':
                            PrintUsage();
                            return 0;
                        case L'l':
                            sawLock = true;
                            break;
                        case L'u':
                            sawUnlock = true;
                            break;
                        case L'i':
                            opts.inheritPropagation = true;
                            break;
                        case L'r':
                            opts.recursive = true;
                            break;
                        default:
                            im::WriteStderr(L"[ERROR]    Unknown option: -" + std::wstring(1, arg[j]) + L"\n");
                            return 1;
                    }
                }
                continue;
            }

            im::WriteStderr(L"[ERROR]    Unknown option: " + arg + L"\n");
            return 1;
        }

        rawTargets.push_back(std::move(arg));
    }

    if (sawLock && sawUnlock) {
        im::WriteStderr(L"[ERROR]    Cannot combine -l and -u.\n");
        return 1;
    }
    if (sawLock) {
        opts.action = im::ActionMode::ForceLock;
    } else if (sawUnlock) {
        opts.action = im::ActionMode::ForceUnlock;
    }

    if (rawTargets.empty()) {
        PrintUsage();
        return 0;
    }

    const im::PrivilegeStatus privs = im::EnableRequiredPrivileges();
    if (!privs.restore && !privs.takeOwnership) {
        if (!im::IsProcessElevated()) {
            im::WriteStderr(L"[ERROR]    Administrator privileges are required.\n");
            return 1;
        }
    }

    im::AclEngine engine;
    DWORD initErr = ERROR_SUCCESS;
    if (!engine.Initialize(initErr)) {
        im::WriteStderr(
            L"[ERROR]    Failed to initialize SIDs: " + im::FormatWin32Error(initErr) +
            L" (error " + std::to_wstring(initErr) + L")\n");
        return 1;
    }

    bool anyFailed = false;
    for (const auto& raw : rawTargets) {
        const std::wstring norm = im::NormalizePath(raw);
        if (norm.empty()) {
            im::WriteStderr(L"[ERROR]    Invalid path: " + raw + L"\n");
            anyFailed = true;
            continue;
        }

        const im::TargetReport report = engine.ProcessTarget(norm, opts);
        if (report.success) {
            std::wstring line = report.locked ? L"[LOCKED]   " : L"[UNLOCKED] ";
            line += report.path;
            if (opts.recursive && (report.itemsProcessed > 1 || report.reparseSkipped > 0)) {
                line += L" (" + std::to_wstring(report.itemsProcessed) +
                        (report.itemsProcessed == 1 ? L" item" : L" items");
                if (report.reparseSkipped > 0) {
                    line += L", " + std::to_wstring(report.reparseSkipped) + L" reparse skipped";
                }
                line += L")";
            }
            line += L"\n";
            im::WriteStdout(line);
        } else {
            anyFailed = true;
            std::wstring line = L"[ERROR]    " + report.path + L": " +
                                im::FormatWin32Error(report.lastError) +
                                L" (error " + std::to_wstring(report.lastError) + L")";
            if (opts.recursive && (report.itemsProcessed > 0 || report.itemsFailed > 0)) {
                line += L" [" + std::to_wstring(report.itemsProcessed) + L" ok, " +
                        std::to_wstring(report.itemsFailed) + L" failed]";
            }
            line += L"\n";
            im::WriteStderr(line);
        }
    }

    return anyFailed ? 1 : 0;
}
