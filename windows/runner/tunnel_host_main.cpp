// SPDX-License-Identifier: MPL-2.0
// fuzevpn-tunnel.exe: the image of the per-session WireGuardTunnel$FuzeVPN
// service, registered by the privileged broker (wireguard_tunnel.cpp). It only
// hosts the embeddable WireGuard tunnel.dll, whose Go runtime is not CET
// shadow-stack compatible (wireguard_tunnel_host.h). It contains no IPC, key
// store, Flutter code or network policy; the broker keeps all of that.
#include <windows.h>

#include "crash_reports.h"
#include "runtime_architecture.h"
#include "wireguard_tunnel_host.h"

namespace {

// Process mitigations that cannot affect the Go runtime or WireGuardNT: no
// legacy injected DLLs (AppInit, global hooks, Winsock LSPs) and no image from
// a network share or with a low integrity label. A failure keeps the default.
// The host statically imports only KERNEL32 (no SHELL32, hence no user32,
// which is what loads AppInit_DLLs), and this runs first in wWinMain, so the
// AppInit part takes effect before anything can map user32.
void HardenTunnelHostProcess() {
  PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension_points{};
  extension_points.DisableExtensionPoints = 1;
  SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &extension_points,
                             sizeof(extension_points));
  PROCESS_MITIGATION_IMAGE_LOAD_POLICY image_load{};
  image_load.NoRemoteImages = 1;
  image_load.NoLowMandatoryLabelImages = 1;
  SetProcessMitigationPolicy(ProcessImageLoadPolicy, &image_load, sizeof(image_load));
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE, _In_opt_ HINSTANCE, _In_ wchar_t*, _In_ int) {
  HardenTunnelHostProcess();
  ExcludeHeapFromCrashReports();
  if (!fuzevpn_architecture::NativeSystemMatchesBuild()) return ERROR_BAD_EXE_FORMAT;
  const auto configuration =
      fuzevpn_tunnel_host::ServiceConfigurationFromCommandLine(GetCommandLineW());
  // Any other invocation (a user double-click, a stale or edited ImagePath)
  // exits before tunnel.dll and its Go runtime are mapped.
  if (!configuration.has_value()) return ERROR_INVALID_PARAMETER;
  const auto tunnel_service = fuzevpn_tunnel_host::LoadTunnelService();
  if (tunnel_service == nullptr) return EXIT_FAILURE;
  return tunnel_service(configuration->c_str()) ? EXIT_SUCCESS : EXIT_FAILURE;
}
