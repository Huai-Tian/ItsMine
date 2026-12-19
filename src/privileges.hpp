#pragma once

#include <windows.h>
#include <vector>

namespace im {

struct PrivilegeStatus {
    bool takeOwnership = false;
    bool restore = false;
    bool backup = false;
};

PrivilegeStatus EnableRequiredPrivileges();
bool IsProcessElevated();
std::vector<BYTE> GetCurrentUserSid();

} // namespace im
