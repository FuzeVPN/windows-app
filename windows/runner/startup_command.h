// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <windows.h>
#include <string>
#include <string_view>

namespace fuzevpn_startup {
inline constexpr wchar_t kRegistryPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
inline constexpr wchar_t kValueName[] = L"FuzeVPN";
// Where the Windows settings and Task Manager keep the person's own choice,
// apart from the Run value. Only ever read: it is not ours to change.
inline constexpr wchar_t kApprovalPath[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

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

// Whether Windows was told not to start the Run value: the first byte of its
// record is then odd. No record means allowed.
template <typename Read>
bool BlockedByWindows(HKEY user, Read read) {
  BYTE state[64]{};
  DWORD bytes = sizeof(state);
  return read(user, kApprovalPath, kValueName, RRF_RT_REG_BINARY, nullptr, state, &bytes) == ERROR_SUCCESS &&
      bytes != 0 && (state[0] & 1) != 0;
}

// The executable of another copy of FuzeVPN (portable or installed) that the
// Run value starts, or nothing. Only the exact form of Command() is read.
template <typename Read>
std::wstring OtherCopy(HKEY user, const std::wstring& expected, Read read) {
  constexpr std::wstring_view kName = L"\\fuzevpn_windows.exe";
  constexpr std::wstring_view kArguments = L"\" --minimized";
  wchar_t stored[32768]{};
  DWORD bytes = sizeof(stored);
  if (expected.empty() ||
      read(user, kRegistryPath, kValueName, RRF_RT_REG_SZ | RRF_NOEXPAND, nullptr, stored, &bytes) != ERROR_SUCCESS ||
      Matches(expected, stored, bytes)) return {};
  const std::wstring_view command(stored);
  if (command.size() <= 1 + kName.size() + kArguments.size() || command.front() != L'"' ||
      command.substr(command.size() - kArguments.size()) != kArguments) return {};
  const auto executable = command.substr(1, command.size() - 1 - kArguments.size());
  const auto name = executable.substr(executable.size() - kName.size());
  if (executable.find(L'"') != std::wstring_view::npos ||
      CompareStringOrdinal(name.data(), static_cast<int>(name.size()), kName.data(),
                           static_cast<int>(kName.size()), TRUE) != CSTR_EQUAL) return {};
  return std::wstring(executable);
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
