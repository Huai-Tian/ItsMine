#pragma once

#include <string>
#include <string_view>

namespace im {

std::wstring NormalizePath(std::wstring_view rawPath);
std::wstring ToExtendedPath(const std::wstring& normalizedPath);
std::wstring GetParentPath(const std::wstring& normalizedPath);

} // namespace im
