// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <windows.h>
#include <msi.h>
#include <msiquery.h>

namespace fuzevpn::installer::restart {
// Preserve the legacy name for outstanding removal requests. The runtime
// marker is shared with openvpn_dco_driver.cpp and lasts until the reboot.
inline constexpr wchar_t kInstaller[] = L"SOFTWARE\\FuzeVPN-UninstallRestartPending";
inline constexpr wchar_t kRuntime[] = L"SOFTWARE\\FuzeVPN\\PendingDcoRestart";
// The split tunnel driver's marker (split_tunnel_driver_package.h): a driver
// that could not be reset stays loaded until Windows restarts. Volatile, and
// never cleared here either.
inline constexpr wchar_t kSplitTunnel[] = L"SOFTWARE\\FuzeVPN\\PendingSplitTunnelRestart";

struct Records {
  bool runtime_ok;
  bool installer_ok;
};

// Keep reporting pending restarts on a repair. An uncertain registry read
// prevents a driver upgrade but does not by itself warrant a reboot.
template <typename Write>
Records RecordUpgrade(bool required, LSTATUS previous, Write write) {
  const bool runtime = !required || write(kRuntime);
  const bool installer = (!required && previous != ERROR_SUCCESS) || write(kInstaller);
  return {runtime, installer};
}

enum class Report { none, reported, failed };

// The immediate action runs after InstallFinalize. Never consume a pending
// request on failure, and never clear the marker that protects the runtime.
template <typename Read, typename SetMode, typename Clear>
Report ReportPending(MSIHANDLE install, Read read, SetMode set_mode, Clear clear) {
  // Without elevation this action may not open the markers SYSTEM created with
  // its default rights. Access denied proves that one exists: a missing key is
  // reported as not found, even below a key the caller may not open.
  const auto pending = [&read](const wchar_t* name) {
    const LSTATUS status = read(name);
    return status == ERROR_SUCCESS || status == ERROR_ACCESS_DENIED;
  };
  if (!pending(kInstaller) && !pending(kRuntime) && !pending(kSplitTunnel))
    return Report::none;
  if (set_mode(install, MSIRUNMODE_REBOOTATEND, TRUE) != ERROR_SUCCESS)
    return Report::failed;
  clear(kInstaller);
  return Report::reported;
}
}  // namespace fuzevpn::installer::restart
