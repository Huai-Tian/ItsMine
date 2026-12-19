#include "acl_engine.hpp"

#include "console_io.hpp"
#include "path_utils.hpp"
#include "privileges.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <cstring>

namespace im {
namespace {

struct UniqueHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit UniqueHandle(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~UniqueHandle() {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
    }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    void Reset(HANDLE newHandle = INVALID_HANDLE_VALUE) {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
        h = newHandle;
    }
    bool Valid() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
};

struct UniqueLocalMem {
    HLOCAL ptr = nullptr;
    explicit UniqueLocalMem(HLOCAL p = nullptr) : ptr(p) {}
    ~UniqueLocalMem() {
        if (ptr != nullptr) {
            LocalFree(ptr);
        }
    }
    UniqueLocalMem(const UniqueLocalMem&) = delete;
    UniqueLocalMem& operator=(const UniqueLocalMem&) = delete;
};

struct UniqueFindHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit UniqueFindHandle(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~UniqueFindHandle() {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            FindClose(h);
        }
    }
    UniqueFindHandle(const UniqueFindHandle&) = delete;
    UniqueFindHandle& operator=(const UniqueFindHandle&) = delete;
    bool Valid() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
};

bool MakeWellKnownSid(WELL_KNOWN_SID_TYPE type, std::vector<BYTE>& out) {
    DWORD size = SECURITY_MAX_SID_SIZE;
    out.resize(size);
    if (!CreateWellKnownSid(type, nullptr, out.data(), &size)) {
        out.clear();
        return false;
    }
    out.resize(size);
    return true;
}

bool CopyRawSid(PSID rawSid, std::vector<BYTE>& out) {
    if (rawSid == nullptr || !IsValidSid(rawSid)) {
        out.clear();
        return false;
    }
    const DWORD len = GetLengthSid(rawSid);
    out.resize(len);
    if (!CopySid(len, out.data(), rawSid)) {
        out.clear();
        return false;
    }
    return true;
}

bool MakeLockOwnerSid(std::vector<BYTE>& out) {
    // Deterministic synthetic SID with valid 32-bit sub-authorities:
    // S-1-5-21-19990719-20261219-17531753-9999
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID rawSid = nullptr;
    if (!AllocateAndInitializeSid(
            &ntAuthority,
            5,
            SECURITY_NT_NON_UNIQUE,
            19990719u,
            20261219u,
            17531753u,
            9999u,
            0,
            0,
            0,
            &rawSid)) {
        return false;
    }

    const bool ok = CopyRawSid(rawSid, out);
    FreeSid(rawSid);
    return ok;
}

bool MakeHighIntegritySid(std::vector<BYTE>& out) {
    // S-1-16-12288 (SECURITY_MANDATORY_HIGH_RID = 0x3000)
    SID_IDENTIFIER_AUTHORITY labelAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID rawSid = nullptr;
    if (!AllocateAndInitializeSid(
            &labelAuthority,
            1,
            SECURITY_MANDATORY_HIGH_RID,
            0, 0, 0, 0, 0, 0, 0,
            &rawSid)) {
        return false;
    }

    const bool ok = CopyRawSid(rawSid, out);
    FreeSid(rawSid);
    return ok;
}

bool MakeRestrictedAppPackagesSid(std::vector<BYTE>& out) {
    // S-1-15-2-2 (ALL RESTRICTED APPLICATION PACKAGES)
    SID_IDENTIFIER_AUTHORITY appPkgAuthority = { { 0, 0, 0, 0, 0, 15 } };
    PSID rawSid = nullptr;
    if (!AllocateAndInitializeSid(
            &appPkgAuthority,
            2,
            2u,
            2u,
            0, 0, 0, 0, 0, 0,
            &rawSid)) {
        return false;
    }

    const bool ok = CopyRawSid(rawSid, out);
    FreeSid(rawSid);
    return ok;
}

bool SidListContains(const std::vector<std::vector<BYTE>>& list, PSID sid) {
    if (sid == nullptr || !IsValidSid(sid)) {
        return false;
    }
    for (const auto& item : list) {
        if (!item.empty() && EqualSid(const_cast<BYTE*>(item.data()), sid)) {
            return true;
        }
    }
    return false;
}

bool IsOwnerUnresolvable(PSID ownerSid) {
    if (ownerSid == nullptr || !IsValidSid(ownerSid)) {
        return true;
    }
    DWORD nameLen = 0;
    DWORD domainLen = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountSidW(nullptr, ownerSid, nullptr, &nameLen, nullptr, &domainLen, &use);
    const DWORD err = GetLastError();
    return err == ERROR_NONE_MAPPED;
}

bool IsNonMicFilesystemError(DWORD err) {
    return err == ERROR_NOT_SUPPORTED || err == ERROR_INVALID_FUNCTION;
}

DWORD ApplyKernelSecurity(HANDLE h, SECURITY_INFORMATION info, PSECURITY_DESCRIPTOR sd) {
    return SetKernelObjectSecurity(h, info, sd) ? ERROR_SUCCESS : GetLastError();
}

DWORD ApplyOwnerOnHandle(HANDLE h, PSID ownerSid) {
    SECURITY_DESCRIPTOR sd{};
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&sd, ownerSid, FALSE)) {
        return GetLastError();
    }
    return ApplyKernelSecurity(h, OWNER_SECURITY_INFORMATION, &sd);
}

DWORD ApplyDaclOnHandle(HANDLE h, PACL dacl, bool protectedDacl) {
    SECURITY_DESCRIPTOR sd{};
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE)) {
        return GetLastError();
    }
    const SECURITY_DESCRIPTOR_CONTROL ctrlBits = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED;
    const SECURITY_DESCRIPTOR_CONTROL ctrlVal = protectedDacl ? SE_DACL_PROTECTED : SE_DACL_AUTO_INHERITED;
    if (!SetSecurityDescriptorControl(&sd, ctrlBits, ctrlVal)) {
        return GetLastError();
    }
    return ApplyKernelSecurity(h, DACL_SECURITY_INFORMATION, &sd);
}

DWORD ApplyLabelOnHandle(HANDLE h, PACL labelSacl) {
    SECURITY_DESCRIPTOR sd{};
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorSacl(&sd, TRUE, labelSacl, FALSE)) {
        return GetLastError();
    }
    return ApplyKernelSecurity(h, LABEL_SECURITY_INFORMATION, &sd);
}

HANDLE OpenObjectHandle(const std::wstring& extPath, DWORD desiredAccess) {
    return CreateFileW(
        extPath.c_str(),
        desiredAccess,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
}

PSID GetAceSid(PACE_HEADER hdr) {
    if (hdr == nullptr) {
        return nullptr;
    }
    if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
        return reinterpret_cast<PSID>(&reinterpret_cast<PACCESS_ALLOWED_ACE>(hdr)->SidStart);
    }
    if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) {
        return reinterpret_cast<PSID>(&reinterpret_cast<PACCESS_DENIED_ACE>(hdr)->SidStart);
    }
    return nullptr;
}

ACCESS_MASK GetAceMask(PACE_HEADER hdr) {
    if (hdr == nullptr) {
        return 0;
    }
    if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
        return reinterpret_cast<PACCESS_ALLOWED_ACE>(hdr)->Mask;
    }
    if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) {
        return reinterpret_cast<PACCESS_DENIED_ACE>(hdr)->Mask;
    }
    return 0;
}

bool BuildInheritedAclFromParent(
    PACL parentDacl,
    bool targetIsDirectory,
    PSID creatorOwnerSid,
    std::vector<BYTE>& outAclBuf) {
    outAclBuf.clear();
    if (parentDacl == nullptr) {
        return false;
    }

    struct CopiedAce {
        std::vector<BYTE> raw;
    };
    std::vector<CopiedAce> aces;

    for (WORD i = 0; i < parentDacl->AceCount; ++i) {
        LPVOID rawAce = nullptr;
        if (!GetAce(parentDacl, i, &rawAce) || rawAce == nullptr) {
            continue;
        }

        const auto* hdr = reinterpret_cast<const ACE_HEADER*>(rawAce);
        const BYTE flags = hdr->AceFlags;
        const bool hasCI = (flags & CONTAINER_INHERIT_ACE) != 0;
        const bool hasOI = (flags & OBJECT_INHERIT_ACE) != 0;
        const bool noProp = (flags & NO_PROPAGATE_INHERIT_ACE) != 0;

        if (!hasCI && !hasOI) {
            continue;
        }

        BYTE newFlags = INHERITED_ACE;
        if (targetIsDirectory) {
            if (hasCI) {
                if (!noProp) {
                    newFlags |= (flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE));
                }
                PSID aceSid = GetAceSid(const_cast<PACE_HEADER>(hdr));
                if (aceSid != nullptr && creatorOwnerSid != nullptr && EqualSid(aceSid, creatorOwnerSid)) {
                    if (noProp) {
                        continue;
                    }
                    newFlags |= INHERIT_ONLY_ACE;
                }
            } else {
                if (noProp) {
                    continue;
                }
                newFlags |= OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE;
            }
        } else {
            if (!hasOI) {
                continue;
            }
            PSID aceSid = GetAceSid(const_cast<PACE_HEADER>(hdr));
            if (aceSid != nullptr && creatorOwnerSid != nullptr && EqualSid(aceSid, creatorOwnerSid)) {
                continue;
            }
        }

        CopiedAce copy;
        copy.raw.resize(hdr->AceSize);
        std::memcpy(copy.raw.data(), rawAce, hdr->AceSize);
        reinterpret_cast<PACE_HEADER>(copy.raw.data())->AceFlags = newFlags;
        aces.push_back(std::move(copy));
    }

    DWORD totalSize = sizeof(ACL);
    for (const auto& ace : aces) {
        totalSize += static_cast<DWORD>(ace.raw.size());
    }
    totalSize = (totalSize + 3u) & ~3u;

    outAclBuf.resize(totalSize, 0);
    auto* acl = reinterpret_cast<PACL>(outAclBuf.data());
    if (!InitializeAcl(acl, totalSize, ACL_REVISION)) {
        outAclBuf.clear();
        return false;
    }

    for (const auto& ace : aces) {
        if (!AddAce(acl, ACL_REVISION, MAXDWORD, const_cast<BYTE*>(ace.raw.data()), static_cast<DWORD>(ace.raw.size()))) {
            outAclBuf.clear();
            return false;
        }
    }

    return true;
}

} // namespace

AclEngine::AclEngine() = default;

bool AclEngine::Initialize(DWORD& outError) {
    outError = ERROR_SUCCESS;

    if (!MakeLockOwnerSid(m_lockOwnerSid) ||
        !MakeHighIntegritySid(m_highIntegritySid) ||
        !MakeWellKnownSid(WinAuthenticatedUserSid, m_authUsersSid) ||
        !MakeWellKnownSid(WinBuiltinAdministratorsSid, m_adminsSid) ||
        !MakeWellKnownSid(WinLocalSystemSid, m_systemSid) ||
        !MakeWellKnownSid(WinWorldSid, m_everyoneSid) ||
        !MakeWellKnownSid(WinBuiltinUsersSid, m_usersSid) ||
        !MakeWellKnownSid(WinCreatorOwnerSid, m_creatorOwnerSid)) {
        outError = GetLastError();
        if (outError == ERROR_SUCCESS) {
            outError = ERROR_INVALID_SID;
        }
        return false;
    }

    m_currentUserSid = GetCurrentUserSid();

    const WELL_KNOWN_SID_TYPE denyTypes[] = {
        WinWorldSid,
        WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
        WinBuiltinUsersSid,
        WinAuthenticatedUserSid,
        WinInteractiveSid,
        WinLocalServiceSid,
        WinNetworkServiceSid,
        WinCreatorOwnerSid,
        WinAnonymousSid,
        WinBuiltinAnyPackageSid,
    };

    m_denySids.clear();
    for (WELL_KNOWN_SID_TYPE type : denyTypes) {
        std::vector<BYTE> sid;
        if (MakeWellKnownSid(type, sid) && !SidListContains(m_denySids, sid.data())) {
            m_denySids.push_back(std::move(sid));
        }
    }

    {
        std::vector<BYTE> restrictedAppPkgSid;
        if (MakeRestrictedAppPackagesSid(restrictedAppPkgSid) &&
            !SidListContains(m_denySids, restrictedAppPkgSid.data())) {
            m_denySids.push_back(std::move(restrictedAppPkgSid));
        }
    }

    if (!m_currentUserSid.empty() && !SidListContains(m_denySids, m_currentUserSid.data())) {
        m_denySids.push_back(m_currentUserSid);
    }

    return true;
}

bool AclEngine::IsKnownUsefulTrustee(PSID sid) const {
    if (sid == nullptr || !IsValidSid(sid)) {
        return false;
    }
    auto match = [sid](const std::vector<BYTE>& candidate) {
        return !candidate.empty() && EqualSid(const_cast<BYTE*>(candidate.data()), sid);
    };
    return match(m_everyoneSid) ||
           match(m_authUsersSid) ||
           match(m_usersSid) ||
           match(m_adminsSid) ||
           match(m_currentUserSid);
}

bool AclEngine::BuildHighMandatoryLabelSacl(bool inheritPropagation, std::vector<BYTE>& outSaclBuf) const {
    outSaclBuf.clear();
    if (m_highIntegritySid.empty()) {
        return false;
    }

    const DWORD sidLen = static_cast<DWORD>(m_highIntegritySid.size());
    const DWORD aceSize = static_cast<DWORD>(sizeof(SYSTEM_MANDATORY_LABEL_ACE) - sizeof(DWORD) + sidLen);
    const DWORD aclSize = ((sizeof(ACL) + aceSize) + 3u) & ~3u;

    outSaclBuf.resize(aclSize, 0);
    auto* sacl = reinterpret_cast<PACL>(outSaclBuf.data());
    if (!InitializeAcl(sacl, aclSize, ACL_REVISION)) {
        outSaclBuf.clear();
        return false;
    }

    const DWORD aceFlags = inheritPropagation ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : 0;
    constexpr DWORD kPolicy =
        SYSTEM_MANDATORY_LABEL_NO_WRITE_UP |
        SYSTEM_MANDATORY_LABEL_NO_READ_UP |
        SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP;

    if (!AddMandatoryAce(
            sacl,
            ACL_REVISION,
            aceFlags,
            kPolicy,
            const_cast<BYTE*>(m_highIntegritySid.data()))) {
        outSaclBuf.clear();
        return false;
    }

    return true;
}

AclEngine::InspectResult AclEngine::InspectObject(const std::wstring& extPath) const {
    InspectResult res{};

    const DWORD attrs = GetFileAttributesW(extPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND || err == ERROR_INVALID_NAME) {
            res.exists = false;
            res.error = err;
            return res;
        }
        if (err == ERROR_ACCESS_DENIED) {
            res.exists = true;
            res.isLocked = true;
        } else {
            res.exists = false;
            res.error = err;
            return res;
        }
    } else {
        res.exists = true;
        res.isDirectory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        res.isReparsePoint = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    UniqueHandle handle(OpenObjectHandle(extPath, READ_CONTROL));
    if (!handle.Valid()) {
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            res.exists = true;
            res.isLocked = true;
            return res;
        }
        res.error = err;
        return res;
    }

    if (attrs == INVALID_FILE_ATTRIBUTES) {
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileInformationByHandle(handle.h, &info)) {
            res.isDirectory = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            res.isReparsePoint = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        }
    }

    PSID pOwner = nullptr;
    PACL pDacl = nullptr;
    PACL pSacl = nullptr;
    PSECURITY_DESCRIPTOR pSd = nullptr;
    const DWORD secErr = GetSecurityInfo(
        handle.h,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
        &pOwner,
        nullptr,
        &pDacl,
        &pSacl,
        &pSd);
    UniqueLocalMem sdGuard(pSd);

    if (secErr != ERROR_SUCCESS) {
        if (secErr == ERROR_ACCESS_DENIED) {
            res.isLocked = true;
            return res;
        }
        res.error = secErr;
        return res;
    }

    if (pOwner != nullptr && IsValidSid(pOwner)) {
        if (EqualSid(pOwner, const_cast<BYTE*>(m_lockOwnerSid.data())) || IsOwnerUnresolvable(pOwner)) {
            res.isLocked = true;
        }
    }

    // Check Mandatory Integrity Label (SACL): High/System label with restriction flags => locked.
    if (pSacl != nullptr) {
        for (WORD i = 0; i < pSacl->AceCount; ++i) {
            LPVOID rawAce = nullptr;
            if (!GetAce(pSacl, i, &rawAce) || rawAce == nullptr) {
                continue;
            }
            const auto* hdr = reinterpret_cast<const ACE_HEADER*>(rawAce);
            if (hdr->AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
                continue;
            }
            const auto* labelAce = reinterpret_cast<const SYSTEM_MANDATORY_LABEL_ACE*>(rawAce);
            PSID labelSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&labelAce->SidStart));
            if (IsValidSid(labelSid)) {
                const UCHAR count = *GetSidSubAuthorityCount(labelSid);
                if (count >= 1) {
                    const DWORD rid = *GetSidSubAuthority(labelSid, count - 1);
                    const bool restricts =
                        (labelAce->Mask & (SYSTEM_MANDATORY_LABEL_NO_WRITE_UP |
                                           SYSTEM_MANDATORY_LABEL_NO_READ_UP |
                                           SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)) != 0;
                    if (rid >= SECURITY_MANDATORY_HIGH_RID && restricts && (hdr->AceFlags & INHERITED_ACE) == 0) {
                        res.isLocked = true;
                        if ((hdr->AceFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) != 0) {
                            res.hasInheritableLabel = true;
                        }
                    }
                }
            }
        }
    }

    if (pDacl != nullptr) {
        if (pDacl->AceCount == 0) {
            res.isLocked = true;
            return res;
        }

        bool hasFullControlAllow = false;
        constexpr ACCESS_MASK kFullControlBits = WRITE_DAC | FILE_READ_DATA | FILE_WRITE_DATA;
        for (WORD i = 0; i < pDacl->AceCount; ++i) {
            LPVOID rawAce = nullptr;
            if (!GetAce(pDacl, i, &rawAce) || rawAce == nullptr) {
                continue;
            }

            auto* hdr = reinterpret_cast<PACE_HEADER>(rawAce);
            const bool isInherited = (hdr->AceFlags & INHERITED_ACE) != 0;
            const bool isInheritOnly = (hdr->AceFlags & INHERIT_ONLY_ACE) != 0;

            if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) {
                if (!isInherited) {
                    res.isLocked = true;
                    if ((hdr->AceFlags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) != 0) {
                        res.hasInheritableDeny = true;
                    }
                }
            } else if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE && !isInheritOnly) {
                PSID aceSid = GetAceSid(hdr);
                const ACCESS_MASK mask = GetAceMask(hdr);
                const bool hasFull =
                    ((mask & kFullControlBits) == kFullControlBits) || ((mask & GENERIC_ALL) != 0);
                if (IsKnownUsefulTrustee(aceSid) && hasFull) {
                    hasFullControlAllow = true;
                }
            }
        }

        // If neither Administrators, Authenticated Users, CurrentUser, Users, nor Everyone
        // holds Full Control (e.g. TrustedInstaller-only / read-only / greyed-out Security tab),
        // treat the object as locked so the first drag unlocks it instead of locking it further.
        if (!hasFullControlAllow) {
            res.isLocked = true;
        }
    }

    return res;
}

DWORD AclEngine::LockSingle(const std::wstring& extPath, bool isDirectory, bool inheritPropagation) const {
    const DWORD inheritance =
        (isDirectory && inheritPropagation) ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : NO_INHERITANCE;

    std::vector<EXPLICIT_ACCESSW> eas(m_denySids.size());
    for (size_t i = 0; i < m_denySids.size(); ++i) {
        EXPLICIT_ACCESSW& ea = eas[i];
        ea.grfAccessPermissions = GENERIC_ALL;
        ea.grfAccessMode = DENY_ACCESS;
        ea.grfInheritance = inheritance;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(const_cast<BYTE*>(m_denySids[i].data()));
    }

    PACL denyDacl = nullptr;
    DWORD err = SetEntriesInAclW(static_cast<ULONG>(eas.size()), eas.data(), nullptr, &denyDacl);
    if (err != ERROR_SUCCESS) {
        return err;
    }
    UniqueLocalMem daclGuard(denyDacl);

    std::vector<BYTE> highLabelSaclBuf;
    const bool hasLabelSacl = BuildHighMandatoryLabelSacl(isDirectory && inheritPropagation, highLabelSaclBuf);
    PACL highLabelSacl = hasLabelSacl ? reinterpret_cast<PACL>(highLabelSaclBuf.data()) : nullptr;

    if (isDirectory && inheritPropagation) {
        // Ensure WRITE_DAC | WRITE_OWNER succeeds for SetNamedSecurityInfoW even on foreign-owned folders.
        {
            UniqueHandle ownerHandle(OpenObjectHandle(extPath, WRITE_OWNER));
            if (ownerHandle.Valid()) {
                SetSecurityInfo(
                    ownerHandle.h,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    const_cast<BYTE*>(m_adminsSid.data()),
                    nullptr,
                    nullptr,
                    nullptr);
            }
        }

        std::wstring mutablePath = extPath;
        err = SetNamedSecurityInfoW(
            mutablePath.data(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            denyDacl,
            nullptr);
        if (err != ERROR_SUCCESS) {
            return err;
        }

        if (highLabelSacl != nullptr) {
            const DWORD labelErr = SetNamedSecurityInfoW(
                mutablePath.data(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
                nullptr,
                nullptr,
                nullptr,
                highLabelSacl);
            if (labelErr != ERROR_SUCCESS && !IsNonMicFilesystemError(labelErr)) {
                return labelErr;
            }
        }

        UniqueHandle ownerHandle(OpenObjectHandle(extPath, WRITE_OWNER));
        if (!ownerHandle.Valid()) {
            return GetLastError();
        }
        return ApplyOwnerOnHandle(ownerHandle.h, const_cast<BYTE*>(m_lockOwnerSid.data()));
    }

    // Pure-body O(1) lock via SetKernelObjectSecurity (direct NtSetSecurityObject wrapper):
    // strictly touches ONLY this object — zero Advapi32 inheritance walk, zero child ACL modification.
    UniqueHandle handle(OpenObjectHandle(extPath, WRITE_DAC | WRITE_OWNER));
    if (!handle.Valid() && GetLastError() == ERROR_ACCESS_DENIED) {
        UniqueHandle takeHandle(OpenObjectHandle(extPath, WRITE_OWNER));
        if (takeHandle.Valid()) {
            ApplyOwnerOnHandle(takeHandle.h, const_cast<BYTE*>(m_adminsSid.data()));
        }
        handle.Reset(OpenObjectHandle(extPath, WRITE_DAC | WRITE_OWNER));
    }
    if (!handle.Valid()) {
        return GetLastError();
    }

    err = ApplyDaclOnHandle(handle.h, denyDacl, true);
    if (err != ERROR_SUCCESS) {
        return err;
    }

    if (highLabelSacl != nullptr) {
        const DWORD labelErr = ApplyLabelOnHandle(handle.h, highLabelSacl);
        if (labelErr != ERROR_SUCCESS && !IsNonMicFilesystemError(labelErr)) {
            return labelErr;
        }
    }

    return ApplyOwnerOnHandle(handle.h, const_cast<BYTE*>(m_lockOwnerSid.data()));
}

DWORD AclEngine::ClearMandatoryLabel(
    const std::wstring& extPath,
    bool isDirectory,
    bool useNamedPropagation) const {
    if (isDirectory && useNamedPropagation) {
        std::wstring mutablePath = extPath;
        const DWORD err = SetNamedSecurityInfoW(
            mutablePath.data(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            nullptr,
            nullptr);
        if (err == ERROR_SUCCESS || IsNonMicFilesystemError(err)) {
            return ERROR_SUCCESS;
        }
        if (err != ERROR_ACCESS_DENIED) {
            return err;
        }
    }

    UniqueHandle handle(OpenObjectHandle(extPath, WRITE_OWNER));
    if (!handle.Valid()) {
        return GetLastError();
    }

    const DWORD err = ApplyLabelOnHandle(handle.h, nullptr);
    if (IsNonMicFilesystemError(err)) {
        return ERROR_SUCCESS;
    }
    return err;
}

DWORD AclEngine::UnlockDaclViaHandle(
    const std::wstring& normalizedPath,
    const std::wstring& extPath,
    bool isDirectory) const {
    std::vector<BYTE> inheritedAclBuf;
    const std::wstring parentNorm = GetParentPath(normalizedPath);
    if (!parentNorm.empty()) {
        const std::wstring parentExt = ToExtendedPath(parentNorm);
        UniqueHandle parentHandle(OpenObjectHandle(parentExt, READ_CONTROL));
        if (parentHandle.Valid()) {
            PACL parentDacl = nullptr;
            PSECURITY_DESCRIPTOR parentSd = nullptr;
            if (GetSecurityInfo(
                    parentHandle.h,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    nullptr,
                    nullptr,
                    &parentDacl,
                    nullptr,
                    &parentSd) == ERROR_SUCCESS) {
                UniqueLocalMem parentSdGuard(parentSd);
                if (parentDacl != nullptr) {
                    BuildInheritedAclFromParent(
                        parentDacl,
                        isDirectory,
                        const_cast<BYTE*>(m_creatorOwnerSid.data()),
                        inheritedAclBuf);
                }
            }
        }
    }

    BYTE emptyAclBuf[sizeof(ACL)]{};
    auto* emptyAcl = reinterpret_cast<PACL>(emptyAclBuf);
    InitializeAcl(emptyAcl, sizeof(emptyAclBuf), ACL_REVISION);

    PACL targetAcl = inheritedAclBuf.empty() ? emptyAcl : reinterpret_cast<PACL>(inheritedAclBuf.data());

    UniqueHandle handle(OpenObjectHandle(extPath, WRITE_DAC));
    if (!handle.Valid()) {
        return GetLastError();
    }

    return ApplyDaclOnHandle(handle.h, targetAcl, false);
}

DWORD AclEngine::EnsureAccessibleFallback(const std::wstring& extPath, bool isDirectory) const {
    UniqueHandle readHandle(OpenObjectHandle(extPath, READ_CONTROL));
    if (!readHandle.Valid()) {
        return GetLastError();
    }

    PACL pDacl = nullptr;
    PSECURITY_DESCRIPTOR pSd = nullptr;
    DWORD err = GetSecurityInfo(
        readHandle.h,
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        &pDacl,
        nullptr,
        &pSd);
    UniqueLocalMem sdGuard(pSd);
    if (err != ERROR_SUCCESS) {
        return err;
    }

    if (pDacl == nullptr) {
        return ERROR_SUCCESS;
    }
    for (WORD i = 0; i < pDacl->AceCount; ++i) {
        LPVOID rawAce = nullptr;
        if (!GetAce(pDacl, i, &rawAce) || rawAce == nullptr) {
            continue;
        }
        auto* hdr = reinterpret_cast<PACE_HEADER>(rawAce);
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE &&
            (hdr->AceFlags & INHERIT_ONLY_ACE) == 0 &&
            IsKnownUsefulTrustee(GetAceSid(hdr))) {
            return ERROR_SUCCESS;
        }
    }

    const DWORD inheritFlags = isDirectory ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : NO_INHERITANCE;
    const std::vector<BYTE>* grantSids[] = { &m_authUsersSid, &m_adminsSid, &m_systemSid };

    EXPLICIT_ACCESSW eas[3]{};
    for (size_t i = 0; i < 3; ++i) {
        eas[i].grfAccessPermissions = GENERIC_ALL;
        eas[i].grfAccessMode = GRANT_ACCESS;
        eas[i].grfInheritance = inheritFlags;
        eas[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        eas[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        eas[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(const_cast<BYTE*>(grantSids[i]->data()));
    }

    PACL fallbackDacl = nullptr;
    err = SetEntriesInAclW(3, eas, nullptr, &fallbackDacl);
    if (err != ERROR_SUCCESS) {
        return err;
    }
    UniqueLocalMem daclGuard(fallbackDacl);

    UniqueHandle writeHandle(OpenObjectHandle(extPath, WRITE_DAC));
    if (!writeHandle.Valid()) {
        return GetLastError();
    }

    return ApplyDaclOnHandle(writeHandle.h, fallbackDacl, false);
}

DWORD AclEngine::UnlockSingle(
    const std::wstring& normalizedPath,
    const std::wstring& extPath,
    bool isDirectory,
    bool useNamedDaclPropagation,
    bool useNamedLabelPropagation) const {
    // Step 1: Seize ownership FIRST -> Authenticated Users (S-1-5-11).
    {
        UniqueHandle ownerHandle(OpenObjectHandle(extPath, WRITE_OWNER));
        if (!ownerHandle.Valid()) {
            return GetLastError();
        }

        const DWORD ownerErr = ApplyOwnerOnHandle(ownerHandle.h, const_cast<BYTE*>(m_authUsersSid.data()));
        if (ownerErr != ERROR_SUCCESS) {
            return ownerErr;
        }
    }

    // Step 2: Strip any Mandatory Integrity Label (High/Medium/Low) so Medium-integrity apps are unblocked.
    const DWORD labelErr = ClearMandatoryLabel(extPath, isDirectory, useNamedLabelPropagation);
    if (labelErr != ERROR_SUCCESS) {
        return labelErr;
    }

    // Step 3: Strip explicit DENY and restore parent inheritance.
    DWORD daclErr = ERROR_SUCCESS;
    if (!isDirectory || useNamedDaclPropagation) {
        BYTE emptyAclBuf[sizeof(ACL)]{};
        auto* emptyAcl = reinterpret_cast<PACL>(emptyAclBuf);
        InitializeAcl(emptyAcl, sizeof(emptyAclBuf), ACL_REVISION);

        std::wstring mutablePath = extPath;
        daclErr = SetNamedSecurityInfoW(
            mutablePath.data(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            emptyAcl,
            nullptr);

        if (daclErr == ERROR_ACCESS_DENIED) {
            daclErr = UnlockDaclViaHandle(normalizedPath, extPath, isDirectory);
        }
    } else {
        daclErr = UnlockDaclViaHandle(normalizedPath, extPath, true);
    }

    if (daclErr != ERROR_SUCCESS) {
        return daclErr;
    }

    // Step 4: Guarantee access even if parent directory has no inheritable ALLOW ACEs.
    return EnsureAccessibleFallback(extPath, isDirectory);
}

void AclEngine::LockTreeBottomUp(
    const std::wstring& extPath,
    bool isDirectory,
    TargetReport& report) const {
    if (isDirectory) {
        const std::wstring pattern = extPath + L"\\*";
        WIN32_FIND_DATAW fd{};
        UniqueFindHandle find(FindFirstFileExW(
            pattern.c_str(),
            FindExInfoBasic,
            &fd,
            FindExSearchNameMatch,
            nullptr,
            FIND_FIRST_EX_LARGE_FETCH));

        if (find.Valid()) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
                    continue;
                }
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    ++report.reparseSkipped;
                    continue;
                }

                const std::wstring childExt = extPath + L"\\" + fd.cFileName;
                const bool childIsDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                LockTreeBottomUp(childExt, childIsDir, report);
            } while (FindNextFileW(find.h, &fd));
        } else {
            const DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_NO_MORE_FILES) {
                ++report.itemsFailed;
                if (report.lastError == ERROR_SUCCESS) {
                    report.lastError = err;
                }
            }
        }
    }

    const DWORD err = LockSingle(extPath, isDirectory, false);
    if (err == ERROR_SUCCESS) {
        ++report.itemsProcessed;
    } else {
        ++report.itemsFailed;
        if (report.lastError == ERROR_SUCCESS) {
            report.lastError = err;
        }
    }
}

void AclEngine::UnlockTreeTopDown(
    const std::wstring& normalizedPath,
    const std::wstring& extPath,
    bool isDirectory,
    bool useNamedDaclPropagation,
    bool useNamedLabelPropagation,
    TargetReport& report) const {
    const DWORD err = UnlockSingle(
        normalizedPath,
        extPath,
        isDirectory,
        useNamedDaclPropagation,
        useNamedLabelPropagation);
    if (err == ERROR_SUCCESS) {
        ++report.itemsProcessed;
    } else {
        ++report.itemsFailed;
        if (report.lastError == ERROR_SUCCESS) {
            report.lastError = err;
        }
    }

    if (!isDirectory) {
        return;
    }

    const std::wstring pattern = extPath + L"\\*";
    WIN32_FIND_DATAW fd{};
    UniqueFindHandle find(FindFirstFileExW(
        pattern.c_str(),
        FindExInfoBasic,
        &fd,
        FindExSearchNameMatch,
        nullptr,
        FIND_FIRST_EX_LARGE_FETCH));

    if (!find.Valid()) {
        const DWORD findErr = GetLastError();
        if (findErr != ERROR_FILE_NOT_FOUND && findErr != ERROR_NO_MORE_FILES) {
            ++report.itemsFailed;
            if (report.lastError == ERROR_SUCCESS) {
                report.lastError = findErr;
            }
        }
        return;
    }

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ++report.reparseSkipped;
            continue;
        }

        const std::wstring childNorm =
            (!normalizedPath.empty() && normalizedPath.back() == L'\\')
                ? (normalizedPath + fd.cFileName)
                : (normalizedPath + L"\\" + fd.cFileName);
        const std::wstring childExt = extPath + L"\\" + fd.cFileName;
        const bool childIsDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

        UnlockTreeTopDown(childNorm, childExt, childIsDir, false, false, report);
    } while (FindNextFileW(find.h, &fd));
}

TargetReport AclEngine::ProcessTarget(const std::wstring& normalizedPath, const RunOptions& opts) const {
    TargetReport report{};
    report.path = normalizedPath;

    const std::wstring extPath = ToExtendedPath(normalizedPath);
    const InspectResult info = InspectObject(extPath);
    if (!info.exists) {
        report.success = false;
        report.lastError = (info.error != ERROR_SUCCESS) ? info.error : ERROR_FILE_NOT_FOUND;
        return report;
    }

    bool shouldLock = false;
    switch (opts.action) {
        case ActionMode::AutoToggle:
            shouldLock = !info.isLocked;
            break;
        case ActionMode::ForceLock:
            shouldLock = true;
            break;
        case ActionMode::ForceUnlock:
            shouldLock = false;
            break;
    }

    report.locked = shouldLock;

    if (opts.recursive && info.isDirectory && !info.isReparsePoint) {
        if (shouldLock) {
            LockTreeBottomUp(extPath, true, report);
        } else {
            UnlockTreeTopDown(
                normalizedPath,
                extPath,
                true,
                opts.inheritPropagation || info.hasInheritableDeny,
                opts.inheritPropagation || info.hasInheritableLabel,
                report);
        }
        report.success = (report.itemsFailed == 0);
        return report;
    }

    DWORD err = ERROR_SUCCESS;
    if (shouldLock) {
        err = LockSingle(extPath, info.isDirectory, opts.inheritPropagation);
    } else {
        const bool useNamedDacl = opts.inheritPropagation || info.hasInheritableDeny;
        const bool useNamedLabel = opts.inheritPropagation || info.hasInheritableLabel;
        err = UnlockSingle(normalizedPath, extPath, info.isDirectory, useNamedDacl, useNamedLabel);
    }

    if (err == ERROR_SUCCESS) {
        report.itemsProcessed = 1;
        report.success = true;
    } else {
        report.itemsFailed = 1;
        report.lastError = err;
        report.success = false;
    }
    return report;
}

} // namespace im
