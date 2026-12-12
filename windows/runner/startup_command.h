// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <windows.h>
#include <string>

namespace fuzevpn_startup {
inline constexpr wchar_t kRegistryPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
inline constexpr wchar_t kValueName[] = L"FuzeVPN";

inline std::wstring Command(const std::wstring& executable) {
  return executable.empty() ? std::wstring() : L"\"" + executable + L"\" --minimized";
}

// The Run value can have been replaced by a portable copy or another installation.
// Match the complete value, including its type, terminating NUL and arguments.
inline bool Matches(const std::wstring& expected, const wchar_t* stored, DWORD bytes) {
  return !expected.empty() && bytes == (expected.size() + 1) * sizeof(wchar_t) &&
      stored[expected.size()] == L'\0' &&
      CompareStringOrdinal(expected.c_str(), static_cast<int>(expected.size()),
                           stored, static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL;
}

template <typename Read, typename Remove>
LSTATUS RemoveIfMatching(HKEY run, const std::wstring& expected, Read read, Remove remove) {
  wchar_t stored[32768]{};
  DWORD bytes = sizeof(stored);
  const auto status = read(run, nullptr, kValueName, RRF_RT_REG_SZ | RRF_NOEXPAND,
                           nullptr, stored, &bytes);
  if (status == ERROR_FILE_NOT_FOUND || status == ERROR_UNSUPPORTED_TYPE ||
      status == ERROR_MORE_DATA) return ERROR_SUCCESS;
  if (status != ERROR_SUCCESS) return status;
  if (!Matches(expected, stored, bytes)) return ERROR_SUCCESS;
  const auto removed = remove(run, kValueName);
  return removed == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : removed;
}

inline LSTATUS Remove(HKEY user, const std::wstring& expected) {
  HKEY run = nullptr;
  const auto status = RegOpenKeyExW(user, kRegistryPath, 0,
                                    KEY_QUERY_VALUE | KEY_SET_VALUE, &run);
  if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
  if (status != ERROR_SUCCESS) return status;
  const auto removed = RemoveIfMatching(run, expected, RegGetValueW, RegDeleteValueW);
  RegCloseKey(run);
  return removed;
}
}  // namespace fuzevpn_startup
