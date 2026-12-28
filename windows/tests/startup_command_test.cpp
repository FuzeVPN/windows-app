// SPDX-License-Identifier: MPL-2.0
// AUDIT151-51: the choice Windows keeps for a startup app. AUDIT8516-326: a
// startup command that belongs to another copy. No registry access.
#include "startup_command.h"

#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void Require(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

bool Blocked(LSTATUS status, const std::vector<BYTE>& record) {
  HKEY user = reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(51));
  return fuzevpn_startup::BlockedByWindows(user,
      [&](HKEY key, LPCWSTR path, LPCWSTR name, DWORD flags, LPDWORD, PVOID value, LPDWORD bytes) {
        Require(key == user && std::wstring(name) == L"FuzeVPN" && flags == RRF_RT_REG_BINARY &&
                std::wstring(path) == L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
                "wrong read target");
        if (status != ERROR_SUCCESS) return status;
        Require(record.size() <= *bytes, "test buffer too small");
        if (!record.empty()) std::memcpy(value, record.data(), record.size());
        *bytes = static_cast<DWORD>(record.size());
        return status;
      });
}

// What the interface installed in Program Files makes of a stored command.
std::wstring Other(const std::wstring& stored, LSTATUS status = ERROR_SUCCESS) {
  HKEY user = reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(326));
  return fuzevpn_startup::OtherCopy(user,
      fuzevpn_startup::Command(L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe"),
      [&](HKEY key, LPCWSTR path, LPCWSTR name, DWORD flags, LPDWORD, PVOID value, LPDWORD bytes) {
        Require(key == user && std::wstring(name) == L"FuzeVPN" && flags == (RRF_RT_REG_SZ | RRF_NOEXPAND) &&
                std::wstring(path) == L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "wrong read target");
        if (status != ERROR_SUCCESS) return status;
        *bytes = static_cast<DWORD>((stored.size() + 1) * sizeof(wchar_t));
        std::memcpy(value, stored.c_str(), *bytes);
        return status;
      });
}
}  // namespace

int main() {
  try {
    Require(Other(L"\"D:\\Tools\\FuzeVPN\\fuzevpn_windows.exe\" --minimized") ==
                L"D:\\Tools\\FuzeVPN\\fuzevpn_windows.exe" &&
            !Other(L"\"e:\\My tools\\FUZEVPN_Windows.EXE\" --minimized").empty(),
            "AUDIT8516-326: another copy that starts with Windows is reported");
    Require(Other(L"\"c:\\program files\\fuzevpn\\fuzevpn_windows.exe\" --minimized").empty(),
            "AUDIT8516-326: this copy is not another copy");
    Require(Other(L"", ERROR_FILE_NOT_FOUND).empty() && Other(L"", ERROR_UNSUPPORTED_TYPE).empty(),
            "AUDIT8516-326: no startup command, no other copy");
    for (const wchar_t* foreign :
         {L"", L"\"", L"\"\\fuzevpn_windows.exe\" --minimized", L"D:\\FuzeVPN\\fuzevpn_windows.exe --minimized",
          L"\"D:\\FuzeVPN\\fuzevpn_windows.exe\"", L"\"D:\\FuzeVPN\\other.exe\" --minimized",
          L"\"D:\\a.exe\" \"D:\\FuzeVPN\\fuzevpn_windows.exe\" --minimized"})
      Require(Other(foreign).empty(), "a command that no copy of FuzeVPN writes is not reported");

    const std::vector<BYTE> since = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0x01};
    const auto record = [&](BYTE state) {
      std::vector<BYTE> value = {state, 0, 0, 0};
      value.insert(value.end(), since.begin(), since.end());
      return value;
    };
    for (const BYTE state : std::vector<BYTE>{0x03, 0x07, 0x09})
      Require(Blocked(ERROR_SUCCESS, record(state)), "AUDIT151-51: an app turned off in Windows is reported");
    for (const BYTE state : std::vector<BYTE>{0x00, 0x02, 0x06})
      Require(!Blocked(ERROR_SUCCESS, record(state)), "AUDIT151-51: an app allowed in Windows is not reported");
    Require(!Blocked(ERROR_SUCCESS, {}), "an empty record blocks nothing");
    for (const LSTATUS status : {ERROR_FILE_NOT_FOUND, ERROR_UNSUPPORTED_TYPE, ERROR_MORE_DATA, ERROR_ACCESS_DENIED})
      Require(!Blocked(status, record(0x03)), "without a readable record, Windows starts the app");
    std::cout << "Startup choice kept by Windows passed.\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
