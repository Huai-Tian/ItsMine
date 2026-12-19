#pragma once

#include <windows.h>
#include <string>
#include <string_view>

namespace im {

void WriteStdout(std::wstring_view text);
void WriteStderr(std::wstring_view text);
std::wstring FormatWin32Error(DWORD code);

} // namespace im
