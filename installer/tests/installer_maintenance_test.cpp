// SPDX-License-Identifier: MPL-2.0
#include "../driver_restart.h"
#include "../maintenance_failure.h"
#include "../tunnel_service.h"
#include "../ui_exit_request.h"
#include "../../windows/runner/startup_command.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <vector>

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
  // AUDIT8516-346: SYSTEM creates the driver markers with its default rights.
  // An MSI started without elevation reports from the user's own token.
  for (const wchar_t* denied : {kRuntime, kSplitTunnel}) {
    const auto result = ReportPending(7,
        [&](const wchar_t* name) -> LSTATUS {
          return std::wstring(name) == denied ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND;
        },
        [](MSIHANDLE, MSIRUNMODE, BOOL) -> UINT { return ERROR_SUCCESS; }, [](const wchar_t*) {});
    Require(result == Report::reported, "AUDIT8516-346: a marker the user may not open is a pending restart");
  }
  const auto unreadable = ReportPending(7,
      [](const wchar_t*) -> LSTATUS { return ERROR_NOT_ENOUGH_MEMORY; },
      [](MSIHANDLE, MSIRUNMODE, BOOL) -> UINT { return ERROR_SUCCESS; }, [](const wchar_t*) {});
  Require(unreadable == Report::none, "AUDIT8516-346: a failed read proves no marker");
  recorded = RecordUpgrade(true, ERROR_FILE_NOT_FOUND, [&](const wchar_t* name) {
    return name != kRuntime && write(name);
  });
  Require(!recorded.runtime_ok && recorded.installer_ok && report() == Report::reported,
          "runtime marker failure must not hide a Windows restart request");
}

// AUDIT8516-343: BeginMaintenance returns before the files are copied. The
// signal must outlive it: an application opened during the copy would otherwise
// take the gate for an interrupted installation and stay open.
void UiExitSignal() {
  const auto token = L"test-" + std::to_wstring(GetCurrentProcessId());
  const auto exit_requested = [&] {
    const HANDLE event = OpenEventW(SYNCHRONIZE, FALSE, fuzevpn_maintenance::ExitEvent(token).c_str());
    const bool requested = event && WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
    if (event) CloseHandle(event);
    return requested;
  };
  {
    const fuzevpn::installer::UiExitRequest request(token);
    Require(exit_requested(), "the application must exit while setup waits");
  }
  Require(!exit_requested(), "an abandoned installation must let the application open");
  {
    fuzevpn::installer::UiExitRequest request(token);
    request.KeepUntilProcessExit();
  }
  Require(exit_requested(), "AUDIT8516-343: an application opened while files are copied must exit");
}

// AUDIT8516-349: a portable copy keeps the machine runtime until its window is
// quit, even while disconnected. Setup must say so instead of a Windows code.
void MaintenanceFailures() {
  using fuzevpn::installer::DescribeMaintenanceFailure;
  using fuzevpn::installer::l10n::Message;
  for (const wchar_t* stage : {L"runtime_mutex", L"wireguard_state"}) {
    const auto busy = DescribeMaintenanceFailure(stage, ERROR_BUSY);
    Require(busy.message == Message::Native11 && !busy.show_code,
            "AUDIT8516-349: a copy of FuzeVPN still running must be named");
    const auto other = DescribeMaintenanceFailure(stage, ERROR_ACCESS_DENIED);
    Require(other.message == Message::Native10 && other.show_code,
            "AUDIT8516-349: an unreadable state must keep its Windows code");
  }
  for (const wchar_t* stage : {L"service_stop_confirmation", L"network_quiescence"}) {
    const auto failure = DescribeMaintenanceFailure(stage, ERROR_BUSY);
    Require(failure.message == Message::Native10 && failure.show_code,
            "AUDIT8516-349: an unconfirmed stop must keep its own message");
  }
}

// AUDIT151-93: a folder other accounts can modify, on a second disk for
// instance, is refused before the VPN is stopped. The message must be about it.
void RefusedFolder() {
  using fuzevpn::installer::l10n::Message;
  const auto failure = fuzevpn::installer::DescribeMaintenanceFailure(L"target_security", ERROR_ACCESS_DENIED);
  Require(failure.message == Message::Native6 && !failure.show_code,
          "AUDIT151-93: a refused folder must not be reported as a VPN that did not stop");
}

// AUDIT8516-340 and AUDIT8516-344: both causes have their own message.
void NamedCauses() {
  using namespace fuzevpn::installer;
  using l10n::Message;
  const auto engine = DescribeMaintenanceFailure(L"filtering_engine", EPT_S_NOT_REGISTERED);
  Require(engine.message == Message::Native15 && engine.show_code,
          "AUDIT8516-340: a disabled filtering engine must be named as the cause");
  const auto object = DescribeMaintenanceFailure(L"target_security", ERROR_ACCESS_DENIED, true);
  Require(object.message == Message::Native16 && !object.show_code,
          "AUDIT8516-344: an existing installation must name the object to correct");
}

// AUDIT151-96: an uninstallation left the stopped tunnel service behind.
void TunnelServiceOwner() {
  using fuzevpn::installer::OwnTunnelService;
  const std::wstring tail = L" --fuzevpn-wireguard-service \"C:\\ProgramData\\FuzeVPN\\FuzeVPN.conf\"";
  const std::vector<std::filesystem::path> removed = {
      L"C:\\Program Files\\FuzeVPN", L"C:\\Program Files\\FuzeVPN Runtime"};
  for (const wchar_t* image : {L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe",
                               L"c:\\program files\\fuzevpn\\fuzevpn-service.exe",
                               L"C:\\Program Files\\FuzeVPN Runtime\\1.5.1-0a\\fuzevpn-tunnel.exe"})
    Require(OwnTunnelService(L"\"" + std::wstring(image) + L"\"" + tail, removed),
            "AUDIT151-96: a tunnel service of a removed folder must go with it");
  for (const wchar_t* image : {L"C:\\Program Files\\WireGuard\\wireguard.exe",
                               L"C:\\Program Files\\FuzeVPN Other\\fuzevpn-tunnel.exe",
                               L"C:\\Program Files\\FuzeVPN\\..\\WireGuard\\wireguard.exe",
                               L"\\\\server\\share\\fuzevpn-tunnel.exe"})
    Require(!OwnTunnelService(L"\"" + std::wstring(image) + L"\"" + tail, removed),
            "AUDIT151-96: another product's tunnel must be left alone");
  for (const wchar_t* command : {L"", L"\"", L"\"\"", L"\"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe",
                                 L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe"})
    Require(!OwnTunnelService(command, removed), "AUDIT151-96: an ambiguous command must be left alone");
  Require(!OwnTunnelService(L"\"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe\"", {{}}),
          "AUDIT151-96: an unknown folder owns nothing");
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
  UiExitSignal();
  MaintenanceFailures();
  RefusedFolder();
  NamedCauses();
  TunnelServiceOwner();
  StartupRemoval();
  std::cout << "Installer restart reporting and per-user startup cleanup passed.\n";
}
