#include "privileges.hpp"

namespace im {
namespace {

bool EnableSinglePrivilege(HANDLE token, LPCWSTR privilegeName) {
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, privilegeName, &luid)) {
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    SetLastError(ERROR_SUCCESS);
    if (!AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        return false;
    }

    return GetLastError() == ERROR_SUCCESS;
}

} // namespace

PrivilegeStatus EnableRequiredPrivileges() {
    PrivilegeStatus status{};
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return status;
    }

    status.takeOwnership = EnableSinglePrivilege(token, SE_TAKE_OWNERSHIP_NAME);
    status.restore = EnableSinglePrivilege(token, SE_RESTORE_NAME);
    status.backup = EnableSinglePrivilege(token, SE_BACKUP_NAME);

    CloseHandle(token);
    return status;
}

bool IsProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }

    TOKEN_ELEVATION elevation{};
    DWORD retLen = 0;
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &retLen)) {
        elevated = (elevation.TokenIsElevated != 0);
    }

    CloseHandle(token);
    return elevated;
}

std::vector<BYTE> GetCurrentUserSid() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return {};
    }

    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required == 0) {
        CloseHandle(token);
        return {};
    }

    std::vector<BYTE> tokenBuf(required);
    if (!GetTokenInformation(token, TokenUser, tokenBuf.data(), required, &required)) {
        CloseHandle(token);
        return {};
    }
    CloseHandle(token);

    const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(tokenBuf.data());
    if (tokenUser->User.Sid == nullptr || !IsValidSid(tokenUser->User.Sid)) {
        return {};
    }

    const DWORD sidLen = GetLengthSid(tokenUser->User.Sid);
    std::vector<BYTE> sidCopy(sidLen);
    if (!CopySid(sidLen, sidCopy.data(), tokenUser->User.Sid)) {
        return {};
    }
    return sidCopy;
}

} // namespace im
