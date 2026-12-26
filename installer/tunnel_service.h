// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <windows.h>
#include <winsvc.h>
#include <filesystem>
#include <string>
#include <vector>

#include "installation_security.h"

namespace fuzevpn::installer {
inline constexpr wchar_t kTunnelService[] = L"WireGuardTunnel$FuzeVPN";

// The official WireGuard application gives the same service name to a tunnel
// called "FuzeVPN". Only an image inside a folder the uninstallation removes
// is ours.
inline bool OwnTunnelService(const std::wstring& command,
                             const std::vector<std::filesystem::path>& removed_folders) {
  const auto end = command.find(L'"', 1);
  if (command.empty() || command.front() != L'"' || end == std::wstring::npos) return false;
  const std::filesystem::path image(command.substr(1, end - 1));
  if (!fuzevpn_installation::IsCanonicalLocalAbsolutePath(image)) return false;
  for (const auto& folder : removed_folders)
    if (!folder.empty() && fuzevpn_installation::IsDescendant(image, folder)) return true;
  return false;
}

enum class TunnelServiceRemoval { absent, removed, kept, failed };

// FuzeVPN keeps its tunnel service registered between connections. The caller
// holds the machine runtime, so that no other copy of FuzeVPN is using it.
inline TunnelServiceRemoval RemoveTunnelService(
    const std::vector<std::filesystem::path>& removed_folders, DWORD* error) {
  struct Service {
    SC_HANDLE value = nullptr;
    ~Service() { if (value) CloseServiceHandle(value); }
  };
  *error = ERROR_SUCCESS;
  const auto fail = [error] { *error = GetLastError(); return TunnelServiceRemoval::failed; };
  Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
  if (!manager.value) return fail();
  Service service{OpenServiceW(manager.value, kTunnelService,
      SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | DELETE)};
  if (!service.value)
    return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST ? TunnelServiceRemoval::absent : fail();
  DWORD bytes = 0;
  QueryServiceConfigW(service.value, nullptr, 0, &bytes);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes > 65536) return fail();
  std::vector<BYTE> storage(bytes);
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
  SERVICE_STATUS status{};
  if (!QueryServiceConfigW(service.value, config, bytes, &bytes) ||
      !QueryServiceStatus(service.value, &status)) return fail();
  if (status.dwCurrentState != SERVICE_STOPPED ||
      !OwnTunnelService(config->lpBinaryPathName, removed_folders)) return TunnelServiceRemoval::kept;
  if (!DeleteService(service.value) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) return fail();
  return TunnelServiceRemoval::removed;
}
}  // namespace fuzevpn::installer
