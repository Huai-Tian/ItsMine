#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace im {

enum class ActionMode {
    AutoToggle,
    ForceLock,
    ForceUnlock
};

struct RunOptions {
    ActionMode action = ActionMode::AutoToggle;
    bool inheritPropagation = false; // -i: (OI)(CI) NTFS native inheritance on directories
    bool recursive = false;          // -r: explicit recursive traversal
};

struct TargetReport {
    std::wstring path;
    bool locked = false;       // true => performed Lock; false => performed Unlock
    bool success = false;
    uint64_t itemsProcessed = 0;
    uint64_t itemsFailed = 0;
    uint64_t reparseSkipped = 0;
    DWORD lastError = ERROR_SUCCESS;
    std::wstring detail;
};

class AclEngine {
public:
    AclEngine();
    bool Initialize(DWORD& outError);

    TargetReport ProcessTarget(const std::wstring& normalizedPath, const RunOptions& opts) const;

private:
    struct InspectResult {
        bool exists = false;
        bool isDirectory = false;
        bool isReparsePoint = false;
        bool isLocked = false;
        bool hasInheritableDeny = false;
        bool hasInheritableLabel = false;
        DWORD error = ERROR_SUCCESS;
    };

    InspectResult InspectObject(const std::wstring& extPath) const;

    DWORD LockSingle(const std::wstring& extPath, bool isDirectory, bool inheritPropagation) const;
    DWORD UnlockSingle(
        const std::wstring& normalizedPath,
        const std::wstring& extPath,
        bool isDirectory,
        bool useNamedDaclPropagation,
        bool useNamedLabelPropagation) const;

    DWORD ClearMandatoryLabel(
        const std::wstring& extPath,
        bool isDirectory,
        bool useNamedPropagation) const;

    DWORD UnlockDaclViaHandle(
        const std::wstring& normalizedPath,
        const std::wstring& extPath,
        bool isDirectory) const;

    DWORD EnsureAccessibleFallback(const std::wstring& extPath, bool isDirectory) const;

    void LockTreeBottomUp(
        const std::wstring& extPath,
        bool isDirectory,
        TargetReport& report) const;

    void UnlockTreeTopDown(
        const std::wstring& normalizedPath,
        const std::wstring& extPath,
        bool isDirectory,
        bool useNamedDaclPropagation,
        bool useNamedLabelPropagation,
        TargetReport& report) const;

    bool IsKnownUsefulTrustee(PSID sid) const;
    bool BuildHighMandatoryLabelSacl(bool inheritPropagation, std::vector<BYTE>& outSaclBuf) const;

    std::vector<BYTE> m_lockOwnerSid;
    std::vector<BYTE> m_highIntegritySid;
    std::vector<BYTE> m_authUsersSid;
    std::vector<BYTE> m_adminsSid;
    std::vector<BYTE> m_systemSid;
    std::vector<BYTE> m_everyoneSid;
    std::vector<BYTE> m_usersSid;
    std::vector<BYTE> m_creatorOwnerSid;
    std::vector<BYTE> m_currentUserSid;
    std::vector<std::vector<BYTE>> m_denySids;
};

} // namespace im
