#include "console_io.hpp"

#include <vector>

namespace im {
namespace {

void WriteToHandle(DWORD stdHandleId, std::wstring_view text) {
    if (text.empty()) {
        return;
    }

    HANDLE handle = GetStdHandle(stdHandleId);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        return;
    }

    DWORD mode = 0;
    if (GetFileType(handle) == FILE_TYPE_CHAR && GetConsoleMode(handle, &mode)) {
        DWORD written = 0;
        WriteConsoleW(handle, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
        return;
    }

    int utf8Len = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (utf8Len <= 0) {
        return;
    }

    std::vector<char> utf8(static_cast<size_t>(utf8Len));
    WideCharToMultiByte(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), utf8Len, nullptr, nullptr);

    DWORD written = 0;
    WriteFile(handle, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
}

} // namespace

void WriteStdout(std::wstring_view text) {
    WriteToHandle(STD_OUTPUT_HANDLE, text);
}

void WriteStderr(std::wstring_view text) {
    WriteToHandle(STD_ERROR_HANDLE, text);
}

std::wstring FormatWin32Error(DWORD code) {
    LPWSTR buffer = nullptr;
    constexpr DWORD kFlags =
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;

    DWORD len = FormatMessageW(
        kFlags,
        nullptr,
        code,
        MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
        reinterpret_cast<LPWSTR>(&buffer),
        0,
        nullptr);

    if (len == 0) {
        len = FormatMessageW(
            kFlags,
            nullptr,
            code,
            0,
            reinterpret_cast<LPWSTR>(&buffer),
            0,
            nullptr);
    }

    if (len == 0 || buffer == nullptr) {
        return L"Unknown error";
    }

    std::wstring message(buffer, len);
    LocalFree(buffer);

    while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' || message.back() == L' ')) {
        message.pop_back();
    }
    return message;
}

} // namespace im
