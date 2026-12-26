// SPDX-License-Identifier: MPL-2.0
// Manual administrator probe for the Mullvad split tunnel driver, for a
// disposable test VM only: never part of CTest, INSTALL or a release. It
// drives the production controller and loader (split_tunnel_driver.cpp)
// against a sublayer of its own, in a dynamic WFP session, and resets the
// driver before it exits.
//
//   fuzevpn-split-tunnel-probe status
//   fuzevpn-split-tunnel-probe engage <tunnel LUID or 0> <seconds> <C:\path\app.exe>...
//   fuzevpn-split-tunnel-probe reset
//
// `engage` with LUID 0 uses the stand-in tunnel address of a prepared
// connection. While it waits, an excluded application should reach the
// internet through the physical interface (curl ifconfig.me), and every
// other application through the tunnel.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <rpc.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <string>
#include <vector>

#include "../runner/protected_store.h"
#include "../runner/split_tunnel_apps.h"
#include "../runner/split_tunnel_driver.h"
#include "../runner/split_tunnel_driver_package.h"
#include "../runner/split_tunnel_resolve.h"

// The probe acts for the administrator who starts it.
bool DuplicateProtectedStoreUser(void** token) {
  *token = nullptr;
  return true;
}

namespace {
namespace package = fuzevpn::split_tunnel_package;
namespace protocol = fuzevpn::split_tunnel_driver;

// {5b0c8a3e-2f7d-4c61-9a0e-7e3f1d2c4b18}
constexpr GUID kProbeSublayer = {0x5b0c8a3e, 0x2f7d, 0x4c61, {0x9a, 0x0e, 0x7e, 0x3f, 0x1d, 0x2c, 0x4b, 0x18}};

std::wstring Address(const std::uint8_t* bytes, bool ipv6) {
  wchar_t text[64]{};
  if (ipv6) InetNtopW(AF_INET6, bytes, text, 64);
  else InetNtopW(AF_INET, bytes, text, 64);
  return text;
}

int Status() {
  std::wstring directory(32768, L'\0');
  directory.resize(GetModuleFileNameW(nullptr, directory.data(), static_cast<DWORD>(directory.size())));
  directory = directory.substr(0, directory.find_last_of(L'\\'));
  const auto facts = package::ObserveAvailability(directory, false);
  std::wprintf(L"availability: %hs\n", package::AvailabilityCode(package::Classify(facts)));
  std::wprintf(L"bundled=%d own_running=%d device_present=%d restart_pending=%d\n", facts.bundled,
               facts.own_running, facts.device_present, facts.restart_pending);
  const auto products = package::InstalledProducts();
  for (const auto& conflict : facts.conflicts)
    std::wprintf(L"conflict: service=%ls running=%d automatic=%d image=%ls product=%ls\n",
                 conflict.service.c_str(), conflict.running, conflict.automatic, conflict.image_path.c_str(),
                 package::ConflictLabel(conflict, products).c_str());
  const HANDLE device = package::OpenDevice();
  if (device == INVALID_HANDLE_VALUE) {
    std::wprintf(L"device: not opened (win32=%lu)\n", GetLastError());
    return 0;
  }
  protocol::State state{};
  if (package::QueryState(device, &state))
    std::wprintf(L"device state: %llu\n", static_cast<unsigned long long>(state));
  CloseHandle(device);
  return 0;
}

int Engage(int argc, wchar_t** argv) {
  if (argc < 5) return 2;
  const std::uint64_t luid = std::wcstoull(argv[2], nullptr, 10);
  const unsigned long seconds = std::wcstoul(argv[3], nullptr, 10);
  std::vector<std::wstring> apps;
  for (int index = 4; index < argc; ++index) {
    if (!fuzevpn::IsCanonicalSplitTunnelAppPath(argv[index]) || fuzevpn::IsForbiddenSplitTunnelApp(argv[index])) {
      std::wprintf(L"rejected path: %ls\n", argv[index]);
      return 2;
    }
    apps.emplace_back(argv[index]);
  }
  const auto devices = fuzevpn::ResolveSplitTunnelAppDevices(apps);
  for (const auto& device : devices) std::wprintf(L"device path: %ls\n", device.c_str());
  if (devices.empty()) return 3;

  // The probe's own sublayer, gone with its dynamic session.
  FWPM_SESSION0 session{};
  session.flags = FWPM_SESSION_FLAG_DYNAMIC;
  HANDLE engine = nullptr;
  if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine) != ERROR_SUCCESS) return 4;
  FWPM_SUBLAYER0 sublayer{};
  sublayer.subLayerKey = kProbeSublayer;
  sublayer.displayData.name = const_cast<wchar_t*>(L"FuzeVPN split tunnel probe");
  sublayer.weight = 0x100;
  if (FwpmSubLayerAdd0(engine, &sublayer, nullptr) != ERROR_SUCCESS) {
    FwpmEngineClose0(engine);
    return 4;
  }
  auto& driver = fuzevpn::SplitTunnelDriverForNetworkProtection();
  driver.SetSublayer(kProbeSublayer);
  driver.SetAddressChangeHandler([] { std::wprintf(L"network changed\n"); });
  const bool engaged = driver.Engage(devices, luid, true);
  std::wprintf(L"engage: %ls %hs\n", engaged ? L"ok" : L"failed", driver.error().c_str());
  if (engaged) {
    const auto& registered = driver.registered();
    std::wprintf(L"tunnel %ls / %ls, internet %ls / %ls\n", Address(registered.tunnel_ipv4.data(), false).c_str(),
                 Address(registered.tunnel_ipv6.data(), true).c_str(),
                 Address(registered.internet_ipv4.data(), false).c_str(),
                 Address(registered.internet_ipv6.data(), true).c_str());
    for (unsigned long elapsed = 0; elapsed < seconds; ++elapsed) {
      Sleep(1000);
      if (!driver.Refresh()) {
        std::wprintf(L"refresh failed: %hs\n", driver.error().c_str());
        break;
      }
    }
  }
  const bool released = driver.Release();
  std::wprintf(L"release: %ls %hs\n", released ? L"ok" : L"failed", driver.error().c_str());
  FwpmEngineClose0(engine);
  return engaged && released ? 0 : 1;
}

int Reset() {
  switch (package::ResetAndUnloadOwnDriver()) {
    case package::UnloadResult::not_loaded: std::wprintf(L"not loaded\n"); return 0;
    case package::UnloadResult::unloaded: std::wprintf(L"reset and unloaded\n"); return 0;
    case package::UnloadResult::restart_required: std::wprintf(L"reset failed: restart Windows\n"); return 1;
    case package::UnloadResult::failed: std::wprintf(L"unload failed\n"); return 1;
  }
  return 1;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc >= 2 && std::wcscmp(argv[1], L"status") == 0) return Status();
  if (argc >= 2 && std::wcscmp(argv[1], L"engage") == 0) {
    const int result = Engage(argc, argv);
    if (result != 2) return result;
  }
  if (argc >= 2 && std::wcscmp(argv[1], L"reset") == 0) return Reset();
  std::wprintf(L"usage: status | engage <luid|0> <seconds> <C:\\app.exe>... | reset\n");
  return 2;
}
