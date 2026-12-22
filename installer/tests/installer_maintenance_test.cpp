// SPDX-License-Identifier: MPL-2.0
#include "../driver_restart.h"
#include "../../windows/runner/startup_command.h"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <set>
#include <string>

namespace {
void Require(bool valid, const char* message) {
  if (!valid) { std::cerr << message << '\n'; std::exit(1); }
}

void DriverRestarts() {
  using namespace fuzevpn::installer::restart;
  std::set<std::wstring> keys;
  const auto write = [&](const wchar_t* name) { keys.emplace(name); return true; };
  const auto read = [&](const wchar_t* name) {
    return keys.contains(name) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
  };
  unsigned requests = 0;
  const auto report = [&](UINT result = ERROR_SUCCESS) {
    return ReportPending(7, read, [&](MSIHANDLE install, MSIRUNMODE mode, BOOL on) {
      Require(install == 7 && mode == MSIRUNMODE_REBOOTATEND && on, "expected MSI reboot-at-end");
      ++requests;
      return result;
    }, [&](const wchar_t* name) { keys.erase(name); });
  };
  RecordUpgrade(false, ERROR_FILE_NOT_FOUND, write);
  RecordUpgrade(false, ERROR_ACCESS_DENIED, write);
  Require(keys.empty() && report() == Report::none && requests == 0, "no invented restarts");
  auto recorded = RecordUpgrade(true, ERROR_FILE_NOT_FOUND, write);
  Require(recorded.runtime_ok && recorded.installer_ok && keys.size() == 2, "record upgrade");
  Require(report(ERROR_ACCESS_DENIED) == Report::failed && keys.size() == 2,
          "report failure must keep the request");
  Require(report() == Report::reported && keys.size() == 1 && keys.contains(kRuntime),
          "driver must remain unavailable until the reboot");
  RecordUpgrade(false, read(kRuntime), write);
  Require(keys.size() == 2 && report() == Report::reported, "repair before reboot");
  keys.clear();
  Require(report() == Report::none, "no pending request after restart");
  write(kInstaller);
  Require(report() == Report::reported && keys.empty(), "full uninstall");
  write(kSplitTunnel);
  Require(report() == Report::reported && keys.size() == 1 && keys.contains(kSplitTunnel),
          "a stuck split tunnel driver asks for a restart on install, repair and upgrade too");
  keys.clear();
  recorded = RecordUpgrade(true, ERROR_FILE_NOT_FOUND, [&](const wchar_t* name) {
    return name != kRuntime && write(name);
  });
  Require(!recorded.runtime_ok && recorded.installer_ok && report() == Report::reported,
          "runtime marker failure must not hide a Windows restart request");
}

void StartupRemoval() {
  using namespace fuzevpn_startup;
  const auto image = L"D:\\Applications protégées\\FuzeVPN\\fuzevpn_windows.exe";
  const auto expected = Command(image);
  Require(expected == L"\"D:\\Applications protégées\\FuzeVPN\\fuzevpn_windows.exe\" --minimized",
          "startup command format");
  // Distinct handles model two users. No registry access in this test.
  std::wstring current = expected;
  const std::wstring other = expected;
  const HKEY user = reinterpret_cast<HKEY>(&current);
  const auto remove = [&](LSTATUS status = ERROR_SUCCESS) {
    return RemoveIfMatching(user, expected,
        [&](HKEY key, LPCWSTR path, LPCWSTR name, DWORD flags, LPDWORD, PVOID value, LPDWORD bytes) {
          Require(key == user && !path && std::wstring(name) == L"FuzeVPN" &&
                  flags == (RRF_RT_REG_SZ | RRF_NOEXPAND), "wrong read target");
          if (status != ERROR_SUCCESS) return status;
          const DWORD size = static_cast<DWORD>((current.size() + 1) * sizeof(wchar_t));
          Require(size <= *bytes, "test buffer too small");
          std::memcpy(value, current.c_str(), size);
          *bytes = size;
          return status;
        },
        [&](HKEY key, LPCWSTR name) {
          Require(key == user && std::wstring(name) == L"FuzeVPN", "wrong removal target");
          current.clear();
          return ERROR_SUCCESS;
        });
  };
  Require(remove() == ERROR_SUCCESS && current.empty() && other == expected, "matching startup");
  for (const auto& unrelated : {
      Command(L"D:\\Portable\\fuzevpn_windows.exe"), expected + L" --other",
      expected + std::wstring(1, L'\0') + L"suffix", std::wstring(image)}) {
    current = unrelated;
    Require(remove() == ERROR_SUCCESS && current == unrelated, "unrelated command removed");
  }
  current = expected;
  for (const auto status : {ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_UNSUPPORTED_TYPE}) {
    Require(remove(status) == ERROR_SUCCESS && current == expected, "unexpected registry entry");
  }
  Require(remove(ERROR_ACCESS_DENIED) == ERROR_ACCESS_DENIED && current == expected,
          "registry error must not trigger removal");
}
}  // namespace

int main() {
  DriverRestarts();
  StartupRemoval();
  std::cout << "Installer restart reporting and per-user startup cleanup passed.\n";
}
