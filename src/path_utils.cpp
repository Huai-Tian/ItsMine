#include "path_utils.hpp"

#include <windows.h>
#include <algorithm>
#include <vector>

namespace im {
namespace {

bool IsDriveRoot(const std::wstring& p) {
    // e.g. "C:\" or "\\?\C:\"
    if (p.size() == 3 && p[1] == L':' && p[2] == L'\\') {
        return true;
    }
    if (p.size() == 7 && p.rfind(L"\\\\?\\", 0) == 0 && p[5] == L':' && p[6] == L'\\') {
        return true;
    }
    return false;
}

bool IsAsciiAlpha(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

bool HasRelativeDotSegments(const std::wstring& p) {
    size_t pos = 0;
    while (pos < p.size()) {
        size_t next = p.find(L'\\', pos);
        if (next == std::wstring::npos) {
            next = p.size();
        }
        const std::wstring_view seg(p.data() + pos, next - pos);
        if (seg == L"." || seg == L"..") {
            return true;
        }
        pos = next + 1;
    }
    return false;
}

bool IsVerbatimAbsolutePath(const std::wstring& p) {
    // "X:\..." with no "." or ".." path segments.
    if (p.size() >= 3 && IsAsciiAlpha(p[0]) && p[1] == L':' && p[2] == L'\\') {
        return !HasRelativeDotSegments(p.substr(3));
    }
    // "\\server\share..." UNC path with no "." or ".." path segments.
    if (p.size() >= 3 && p[0] == L'\\' && p[1] == L'\\' && p[2] != L'?' && p[2] != L'.') {
        return !HasRelativeDotSegments(p.substr(2));
    }
    return false;
}

void TrimTrailingBackslashes(std::wstring& p) {
    while (p.size() > 3 && !IsDriveRoot(p) && p.back() == L'\\') {
        p.pop_back();
    }
}

} // namespace

std::wstring NormalizePath(std::wstring_view rawPath) {
    std::wstring path(rawPath);

    // Strip optional surrounding quotes.
    if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') {
        path = path.substr(1, path.size() - 2);
    }

    if (path.empty()) {
        return {};
    }

    std::replace(path.begin(), path.end(), L'/', L'\\');

    // Already an extended/device path: keep verbatim (do not strip trailing dots/spaces).
    if (path.rfind(L"\\\\?\\", 0) == 0 || path.rfind(L"\\\\.\\", 0) == 0) {
        while (path.size() > 7 && path.back() == L'\\') {
            path.pop_back();
        }
        return path;
    }

    // Absolute path without relative segments: bypass GetFullPathNameW so trailing dots/spaces
    // and reserved Win32 names (e.g. "CON", "dir. ") survive intact into the \\?\ namespace.
    if (IsVerbatimAbsolutePath(path)) {
        TrimTrailingBackslashes(path);
        return path;
    }

    // Relative path: preserve trailing dots/spaces on the leaf component if present.
    std::wstring trailingSpecial;
    if (!path.empty() && (path.back() == L' ' || path.back() == L'.')) {
        size_t sep = path.find_last_of(L'\\');
        std::wstring_view leaf = (sep == std::wstring::npos) ? std::wstring_view(path) : std::wstring_view(path).substr(sep + 1);
        if (leaf != L"." && leaf != L"..") {
            size_t end = path.size();
            while (end > 0 && (path[end - 1] == L' ' || path[end - 1] == L'.')) {
                --end;
            }
            if (end > (sep == std::wstring::npos ? 0 : sep + 1)) {
                trailingSpecial = path.substr(end);
            }
        }
    }

    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0) {
        return path;
    }

    std::vector<wchar_t> buf(needed + 1);
    DWORD written = GetFullPathNameW(path.c_str(), static_cast<DWORD>(buf.size()), buf.data(), nullptr);
    if (written == 0) {
        return path;
    }

    std::wstring full(buf.data(), written);
    TrimTrailingBackslashes(full);
    if (!trailingSpecial.empty() && !IsDriveRoot(full)) {
        full += trailingSpecial;
    }
    return full;
}

std::wstring ToExtendedPath(const std::wstring& normalizedPath) {
    if (normalizedPath.empty()) {
        return {};
    }
    if (normalizedPath.rfind(L"\\\\?\\", 0) == 0 || normalizedPath.rfind(L"\\\\.\\", 0) == 0) {
        return normalizedPath;
    }
    if (normalizedPath.rfind(L"\\\\", 0) == 0) {
        return L"\\\\?\\UNC\\" + normalizedPath.substr(2);
    }
    return L"\\\\?\\" + normalizedPath;
}

std::wstring GetParentPath(const std::wstring& normalizedPath) {
    if (normalizedPath.empty() || IsDriveRoot(normalizedPath)) {
        return {};
    }

    const size_t sep = normalizedPath.find_last_of(L'\\');
    if (sep == std::wstring::npos) {
        return {};
    }

    // e.g. "D:\1.txt" -> "D:\"
    if (sep == 2 && normalizedPath[1] == L':') {
        return normalizedPath.substr(0, 3);
    }
    // e.g. "\\?\D:\1.txt" -> "\\?\D:\"
    if (sep == 6 && normalizedPath.rfind(L"\\\\?\\", 0) == 0 && normalizedPath[5] == L':') {
        return normalizedPath.substr(0, 7);
    }

    return normalizedPath.substr(0, sep);
}

} // namespace im
