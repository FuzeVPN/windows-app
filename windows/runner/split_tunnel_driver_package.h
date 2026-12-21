// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DRIVER_PACKAGE_H_
#define RUNNER_SPLIT_TUNNEL_DRIVER_PACKAGE_H_

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "split_tunnel_driver_protocol.h"

// The Mullvad split tunnel driver as FuzeVPN registers it. Header-only and
// shared with the installer custom actions (installer/custom_actions.cpp),
// like openvpn_dco_package.h.
//
// FuzeVPN never installs the driver through its INF. The service creates a
// demand-start kernel service of its own, `FuzeVPNSplitTunnel`, pointing at
// the bundled image in the installation directory, starts it while
// applications are excluded and unloads it afterwards. One copy of the
// driver can be loaded per machine (its device name is fixed): when another
// product has loaded it, FuzeVPN leaves it alone and the feature is
// unavailable. The driver must be reset before it is unloaded; unloading an
// initialized driver can bug-check Windows.
namespace fuzevpn::split_tunnel_package {

inline constexpr wchar_t kServiceName[] = L"FuzeVPNSplitTunnel";
inline constexpr wchar_t kServiceDisplayName[] = L"FuzeVPN split tunnel driver";
inline constexpr wchar_t kDriverFileName[] = L"mullvad-split-tunnel.sys";
// Must equal the mullvad_split_tunnel pin of tools/dependency-pins.json
// (checked when CMake configures the runner). An upgrade that changes it
// installs the image beside the previous one, never over a loaded file.
inline constexpr wchar_t kDriverVersion[] = L"1.3.1.0";
inline constexpr wchar_t kDriverDirectory[] = L"split-tunnel";
// Volatile: present until the next Windows restart once a reset failed.
inline constexpr wchar_t kRestartPendingKey[] = L"SOFTWARE\\FuzeVPN\\PendingSplitTunnelRestart";
inline constexpr DWORD kControlTimeoutMs = 10000;
inline constexpr DWORD kServiceTimeoutMs = 30000;

// "<directory>\split-tunnel\<version>\mullvad-split-tunnel.sys".
inline std::wstring BundledDriverPath(const std::wstring& application_directory) {
  if (application_directory.empty()) return {};
  return application_directory + L"\\" + kDriverDirectory + L"\\" + kDriverVersion + L"\\" +
         kDriverFileName;
}

// Invariant lower case (kernel32 only: the portable runtime and the
// installer custom actions import no user32).
inline std::wstring Fold(std::wstring_view text) {
  std::wstring folded(text);
  if (folded.empty()) return folded;
  const int length = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, folded.data(),
                                   static_cast<int>(folded.size()), nullptr, 0, nullptr, nullptr, 0);
  if (length != static_cast<int>(folded.size())) return folded;
  LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, text.data(), static_cast<int>(text.size()),
                folded.data(), length, nullptr, nullptr, 0);
  return folded;
}

inline std::wstring_view FileName(std::wstring_view path) {
  const auto separator = path.find_last_of(L"\\/");
  return separator == std::wstring_view::npos ? path : path.substr(separator + 1);
}

// A service ImagePath as a DOS path: "\??\C:\x", "\\?\C:\x",
// "\SystemRoot\x", "System32\x" (relative to the Windows directory) or "C:\x".
inline std::wstring DosImagePath(std::wstring_view image_path, std::wstring_view windows_directory) {
  std::wstring path(image_path);
  if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') path = path.substr(1, path.size() - 2);
  if (path.rfind(L"\\??\\", 0) == 0 || path.rfind(L"\\\\?\\", 0) == 0) return path.substr(4);
  const std::wstring folded = Fold(path);
  if (folded.rfind(L"\\systemroot\\", 0) == 0)
    return std::wstring(windows_directory) + path.substr(std::wstring_view(L"\\SystemRoot").size());
  if (path.size() >= 3 && path[1] == L':' && path[2] == L'\\') return path;
  if (!path.empty() && path.front() != L'\\') return std::wstring(windows_directory) + L"\\" + path;
  return path;
}

inline bool IsSplitTunnelDriverImage(std::wstring_view image_path) {
  return Fold(FileName(image_path)) == Fold(kDriverFileName);
}

struct DriverService {
  std::wstring name;
  std::wstring display_name;
  std::wstring image_path;  // DOS form
  DWORD start_type = SERVICE_DEMAND_START;
  DWORD state = SERVICE_STOPPED;
  // The image file exists: the service can load the driver.
  bool image_present = true;
};

// Another product's service of the driver: running, or installed (its image
// exists), since the driver admits one instance per machine and FuzeVPN's
// copy would take the device name it needs. A stopped registration whose
// image is gone is a leftover and loads nothing.
struct Conflict {
  std::wstring service;
  std::wstring display_name;
  std::wstring image_path;
  bool running = false;
  // Boot, system or automatic start: it takes the driver back at the next
  // Windows start even when it is stopped now.
  bool automatic = false;
};

inline std::vector<Conflict> FindConflicts(const std::vector<DriverService>& services) {
  std::vector<Conflict> result;
  for (const auto& service : services) {
    if (Fold(service.name) == Fold(kServiceName) || !IsSplitTunnelDriverImage(service.image_path)) continue;
    if (service.state == SERVICE_STOPPED && !service.image_present) continue;
    Conflict conflict;
    conflict.service = service.name;
    conflict.display_name = service.display_name;
    conflict.image_path = service.image_path;
    conflict.running = service.state != SERVICE_STOPPED;
    conflict.automatic = service.start_type == SERVICE_BOOT_START ||
                         service.start_type == SERVICE_SYSTEM_START ||
                         service.start_type == SERVICE_AUTO_START;
    result.push_back(std::move(conflict));
  }
  return result;
}

struct Product {
  std::wstring name;
  std::wstring location;
};

// The product whose installation directory holds `image_path`; empty when
// none does (a driver copied to System32, for instance).
inline std::wstring ProductForImage(std::wstring_view image_path, const std::vector<Product>& products) {
  const std::wstring image = Fold(image_path);
  std::size_t best = 0;
  std::wstring result;
  for (const auto& product : products) {
    std::wstring location = Fold(product.location);
    while (!location.empty() && (location.back() == L'\\' || location.back() == L'"')) location.pop_back();
    if (!location.empty() && location.front() == L'"') location.erase(0, 1);
    if (location.size() < 4 || product.name.empty()) continue;
    if (image.size() > location.size() && image.compare(0, location.size(), location) == 0 &&
        image[location.size()] == L'\\' && location.size() > best) {
      best = location.size();
      result = product.name;
    }
  }
  return result;
}

// What the user is told to uninstall: the product, else the service's name.
inline std::wstring ConflictLabel(const Conflict& conflict, const std::vector<Product>& products) {
  auto label = ProductForImage(conflict.image_path, products);
  if (label.empty()) label = conflict.display_name.empty() ? conflict.service : conflict.display_name;
  return label;
}

enum class Availability { available, not_bundled, portable, conflict, restart_required };

struct AvailabilityFacts {
  bool bundled = false;
  bool portable = false;
  bool own_running = false;
  bool device_present = false;
  bool restart_pending = false;
  std::vector<Conflict> conflicts;
};

inline Availability Classify(const AvailabilityFacts& facts) {
  if (facts.restart_pending) return Availability::restart_required;
  if (facts.portable) return Availability::portable;
  if (!facts.bundled) return Availability::not_bundled;
  // A device without our service running belongs to someone else, even
  // when no service of theirs could be identified.
  if (!facts.conflicts.empty() || (facts.device_present && !facts.own_running)) return Availability::conflict;
  return Availability::available;
}

inline const char* AvailabilityCode(Availability availability) {
  switch (availability) {
    case Availability::available: return "available";
    case Availability::not_bundled: return "not_bundled";
    case Availability::portable: return "portable";
    case Availability::conflict: return "conflict";
    case Availability::restart_required: return "restart_required";
  }
  return "not_bundled";
}

// ---------------------------------------------------------------------------
// Windows side.

struct ServiceHandle {
  SC_HANDLE value = nullptr;
  ServiceHandle() = default;
  explicit ServiceHandle(SC_HANDLE handle) : value(handle) {}
  ServiceHandle(const ServiceHandle&) = delete;
  ServiceHandle& operator=(const ServiceHandle&) = delete;
  ~ServiceHandle() { if (value) CloseServiceHandle(value); }
};

inline std::wstring WindowsDirectory() {
  wchar_t buffer[MAX_PATH]{};
  const UINT length = GetSystemWindowsDirectoryW(buffer, MAX_PATH);
  return length == 0 || length >= MAX_PATH ? std::wstring(L"C:\\Windows") : std::wstring(buffer, length);
}

inline bool ReadServiceConfig(SC_HANDLE service, DriverService* result) {
  DWORD needed = 0;
  QueryServiceConfigW(service, nullptr, 0, &needed);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) return false;
  std::vector<std::uint8_t> buffer(needed);
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
  if (!QueryServiceConfigW(service, config, needed, &needed)) return false;
  result->start_type = config->dwStartType;
  result->image_path = config->lpBinaryPathName ? DosImagePath(config->lpBinaryPathName, WindowsDirectory())
                                                : std::wstring();
  if (config->lpDisplayName) result->display_name = config->lpDisplayName;
  return true;
}

// Every kernel driver service. A service whose configuration cannot be read
// is listed without an image (it cannot be identified as a conflict).
inline bool EnumerateDriverServices(std::vector<DriverService>* services) {
  services->clear();
  ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE));
  if (!manager.value) return false;
  DWORD needed = 0, count = 0, resume = 0;
  std::vector<std::uint8_t> buffer;
  for (;;) {
    const BOOL done = EnumServicesStatusExW(manager.value, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                            buffer.empty() ? nullptr : buffer.data(),
                                            static_cast<DWORD>(buffer.size()), &needed, &count, &resume, nullptr);
    if (!done && GetLastError() != ERROR_MORE_DATA) return false;
    const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    for (DWORD index = 0; index < count && entries; ++index) {
      DriverService service;
      service.name = entries[index].lpServiceName ? entries[index].lpServiceName : L"";
      service.display_name = entries[index].lpDisplayName ? entries[index].lpDisplayName : L"";
      service.state = entries[index].ServiceStatusProcess.dwCurrentState;
      ServiceHandle handle(OpenServiceW(manager.value, service.name.c_str(), SERVICE_QUERY_CONFIG));
      if (handle.value) ReadServiceConfig(handle.value, &service);
      service.image_present =
          !service.image_path.empty() && GetFileAttributesW(service.image_path.c_str()) != INVALID_FILE_ATTRIBUTES;
      services->push_back(std::move(service));
    }
    if (done) return true;
    if (needed == 0) return false;
    buffer.assign(static_cast<std::size_t>(needed) + buffer.size(), 0);
    count = 0;
  }
}

inline void ReadProducts(HKEY root, REGSAM view, std::vector<Product>* products) {
  HKEY uninstall = nullptr;
  if (RegOpenKeyExW(root, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0,
                    KEY_READ | view, &uninstall) != ERROR_SUCCESS) return;
  for (DWORD index = 0; index < 4096; ++index) {
    wchar_t name[256]{};
    DWORD length = static_cast<DWORD>(std::size(name));
    if (RegEnumKeyExW(uninstall, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
    wchar_t display[512]{}, location[1024]{};
    DWORD display_size = sizeof(display), location_size = sizeof(location);
    if (RegGetValueW(uninstall, name, L"DisplayName", RRF_RT_REG_SZ, nullptr, display, &display_size) ==
            ERROR_SUCCESS &&
        RegGetValueW(uninstall, name, L"InstallLocation", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr,
                     location, &location_size) == ERROR_SUCCESS &&
        display[0] && location[0])
      products->push_back({display, location});
  }
  RegCloseKey(uninstall);
}

inline std::vector<Product> InstalledProducts() {
  std::vector<Product> products;
  ReadProducts(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, &products);
  ReadProducts(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, &products);
  return products;
}

// Whether a driver instance exists. Opening it is only allowed to SYSTEM and
// administrators, and to one handle at a time: access denied means present.
inline bool DevicePresent() {
  const HANDLE device = CreateFileW(split_tunnel_driver::kDevicePath, 0, 0, nullptr, OPEN_EXISTING, 0, nullptr);
  if (device != INVALID_HANDLE_VALUE) {
    CloseHandle(device);
    return true;
  }
  const DWORD error = GetLastError();
  return error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND;
}

// The key exists. The unprivileged UI may not open it (SYSTEM creates it with
// default rights), so anything but "not found" counts.
inline bool RestartPending() {
  HKEY key = nullptr;
  const LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRestartPendingKey, 0, KEY_QUERY_VALUE, &key);
  if (key) RegCloseKey(key);
  return status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND;
}

inline void MarkRestartPending() {
  HKEY key = nullptr;
  if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRestartPendingKey, 0, nullptr, REG_OPTION_VOLATILE, KEY_SET_VALUE,
                      nullptr, &key, nullptr) == ERROR_SUCCESS)
    RegCloseKey(key);
}

// Not a service state: the state could not be read. Every caller compares
// with SERVICE_STOPPED, so it counts as loaded.
inline constexpr DWORD kServiceStateUnknown = 0;

// SERVICE_STOPPED when the service does not exist.
inline DWORD OwnServiceState(bool* exists = nullptr) {
  if (exists) *exists = false;
  ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager.value) return kServiceStateUnknown;
  ServiceHandle service(OpenServiceW(manager.value, kServiceName, SERVICE_QUERY_STATUS));
  if (!service.value)
    return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST ? SERVICE_STOPPED : kServiceStateUnknown;
  if (exists) *exists = true;
  SERVICE_STATUS status{};
  return QueryServiceStatus(service.value, &status) ? status.dwCurrentState : kServiceStateUnknown;
}

inline bool WaitServiceState(SC_HANDLE service, DWORD wanted, DWORD timeout_ms) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  for (;;) {
    SERVICE_STATUS status{};
    if (!QueryServiceStatus(service, &status)) return false;
    if (status.dwCurrentState == wanted) return true;
    if (wanted == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED) return false;
    if (GetTickCount64() >= deadline) return false;
    Sleep(50);
  }
}

inline bool StopOwnService() {
  ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager.value) return false;
  ServiceHandle service(OpenServiceW(manager.value, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS));
  if (!service.value) return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
  SERVICE_STATUS status{};
  if (!ControlService(service.value, SERVICE_CONTROL_STOP, &status) &&
      GetLastError() != ERROR_SERVICE_NOT_ACTIVE)
    return false;
  return WaitServiceState(service.value, SERVICE_STOPPED, kServiceTimeoutMs);
}

// Exclusive, overlapped handle on the driver; INVALID_HANDLE_VALUE on failure.
inline HANDLE OpenDevice() {
  return CreateFileW(split_tunnel_driver::kDevicePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, nullptr);
}

// One IOCTL, waited for at most `timeout_ms`. A request the driver never
// completes, even once cancelled, keeps its buffers: they are deliberately
// leaked rather than freed under the driver.
inline bool Control(HANDLE device, DWORD code, const void* input, DWORD input_size, void* output,
                    DWORD output_size, DWORD timeout_ms = kControlTimeoutMs, DWORD* error = nullptr) {
  struct Pending {
    OVERLAPPED overlapped{};
    std::vector<std::uint8_t> input;
    std::vector<std::uint8_t> output;
    ~Pending() { if (overlapped.hEvent) CloseHandle(overlapped.hEvent); }
  };
  auto pending = std::make_unique<Pending>();
  pending->overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!pending->overlapped.hEvent) {
    if (error) *error = GetLastError();
    return false;
  }
  if (input_size) {
    const auto* bytes = static_cast<const std::uint8_t*>(input);
    pending->input.assign(bytes, bytes + input_size);
  }
  pending->output.resize(output_size);
  DWORD transferred = 0;
  DWORD status = ERROR_SUCCESS;
  if (!DeviceIoControl(device, code, input_size ? pending->input.data() : nullptr, input_size,
                       output_size ? pending->output.data() : nullptr, output_size, nullptr,
                       &pending->overlapped)) {
    status = GetLastError();
    if (status != ERROR_IO_PENDING) {
      if (error) *error = status;
      return false;
    }
  }
  if (GetOverlappedResultEx(device, &pending->overlapped, &transferred, timeout_ms, FALSE)) {
    status = ERROR_SUCCESS;
  } else {
    status = GetLastError();
    if (status == WAIT_TIMEOUT || status == WAIT_IO_COMPLETION) {
      CancelIoEx(device, &pending->overlapped);
      if (GetOverlappedResultEx(device, &pending->overlapped, &transferred, 5000, FALSE)) {
        // Completed before the cancellation took effect.
        status = ERROR_SUCCESS;
      } else {
        const DWORD grace = GetLastError();
        if (grace == WAIT_TIMEOUT || grace == WAIT_IO_COMPLETION) {
          pending.release();  // Still owned by the driver.
          if (error) *error = ERROR_TIMEOUT;
          return false;
        }
        status = ERROR_TIMEOUT;
      }
    }
  }
  if (status != ERROR_SUCCESS) {
    if (error) *error = status;
    return false;
  }
  if (output_size) std::memcpy(output, pending->output.data(), (std::min)(output_size, transferred));
  if (error) *error = ERROR_SUCCESS;
  return true;
}

inline bool QueryState(HANDLE device, split_tunnel_driver::State* state) {
  std::uint64_t value = 0;
  if (!Control(device, split_tunnel_driver::kGetState, nullptr, 0, &value, sizeof(value))) return false;
  *state = static_cast<split_tunnel_driver::State>(value);
  return true;
}

// Returns a driver held through `device` to `started`. False when it is, or
// became, a zombie: Windows must restart before it can unload.
inline bool ResetDevice(HANDLE device) {
  split_tunnel_driver::State state{};
  if (!QueryState(device, &state)) return false;
  if (state == split_tunnel_driver::State::started) return true;
  if (state == split_tunnel_driver::State::zombie) return false;
  if (!Control(device, split_tunnel_driver::kReset, nullptr, 0, nullptr, 0)) return false;
  return QueryState(device, &state) && state == split_tunnel_driver::State::started;
}

enum class UnloadResult { not_loaded, unloaded, restart_required, failed };

// Resets and unloads the driver FuzeVPN's own service loaded and nobody holds
// anymore (a crashed or stopped FuzeVPN service, or an uninstallation).
// Never touches a driver another product loaded.
inline UnloadResult ResetAndUnloadOwnDriver() {
  if (OwnServiceState() == SERVICE_STOPPED) return UnloadResult::not_loaded;
  const HANDLE device = OpenDevice();
  if (device == INVALID_HANDLE_VALUE) {
    // Already unloading, or held by a FuzeVPN process that is still running.
    return OwnServiceState() == SERVICE_STOPPED ? UnloadResult::not_loaded : UnloadResult::failed;
  }
  const bool reset = ResetDevice(device);
  CloseHandle(device);
  if (!reset) {
    MarkRestartPending();
    return UnloadResult::restart_required;
  }
  return StopOwnService() ? UnloadResult::unloaded : UnloadResult::failed;
}

// Full uninstallation (installer commit, SYSTEM): unloads FuzeVPN's driver
// and deletes its service. When the driver cannot be reset, the service is
// only marked for deletion: Windows removes it at the next restart, which
// *restart_required asks for. Another product's driver is never touched.
inline bool RemoveForUninstall(std::wstring* error, bool* restart_required) {
  if (error) error->clear();
  if (restart_required) *restart_required = false;
  const auto unloaded = ResetAndUnloadOwnDriver();
  ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager.value) {
    if (error) *error = L"split_tunnel_scm_unavailable";
    return false;
  }
  ServiceHandle service(OpenServiceW(manager.value, kServiceName, DELETE | SERVICE_QUERY_STATUS));
  if (!service.value) {
    if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return unloaded != UnloadResult::failed;
    if (error) *error = L"split_tunnel_service_unavailable";
    return false;
  }
  const bool deleted = DeleteService(service.value) || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE;
  if (unloaded == UnloadResult::restart_required || unloaded == UnloadResult::failed) {
    if (restart_required) *restart_required = true;
    if (error) *error = unloaded == UnloadResult::failed ? L"split_tunnel_driver_unload_failed"
                                                         : L"split_tunnel_driver_restart_required";
  }
  if (!deleted && error) *error = L"split_tunnel_service_delete_failed";
  return deleted && unloaded != UnloadResult::failed;
}

// Read-only facts for the unprivileged UI: nothing is started or opened for
// writing. `application_directory` holds the bundled image in installed mode.
inline AvailabilityFacts ObserveAvailability(const std::wstring& application_directory, bool portable) {
  AvailabilityFacts facts;
  facts.portable = portable;
  const auto image = BundledDriverPath(application_directory);
  const DWORD attributes = image.empty() ? INVALID_FILE_ATTRIBUTES : GetFileAttributesW(image.c_str());
  facts.bundled = attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
  facts.restart_pending = RestartPending();
  facts.own_running = OwnServiceState() != SERVICE_STOPPED;
  // Never probed while FuzeVPN's service holds it: the device admits one
  // handle, and the probe would race the service's own open.
  facts.device_present = !facts.own_running && DevicePresent();
  std::vector<DriverService> services;
  if (EnumerateDriverServices(&services)) facts.conflicts = FindConflicts(services);
  return facts;
}

}  // namespace fuzevpn::split_tunnel_package

#endif  // RUNNER_SPLIT_TUNNEL_DRIVER_PACKAGE_H_
