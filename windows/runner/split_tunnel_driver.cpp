// SPDX-License-Identifier: MPL-2.0
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <tlhelp32.h>

#include "split_tunnel_driver.h"
#include "split_tunnel_resolve.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "network_protection_persistence.h"
#include "protected_store.h"
#include "split_tunnel_apps.h"
#include "split_tunnel_driver_package.h"

#ifndef FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256
#define FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256 ""
#endif

namespace {
namespace package = fuzevpn::split_tunnel_package;
namespace protocol = fuzevpn::split_tunnel_driver;

std::wstring ExecutableDirectory() {
  std::wstring path(32768, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
  if (length == 0 || length >= path.size()) return {};
  path.resize(length);
  const auto separator = path.find_last_of(L"\\/");
  return separator == std::wstring::npos ? std::wstring() : path.substr(0, separator);
}

std::string WithWin32(const char* code, DWORD error) {
  return std::string(code) + " (win32=" + std::to_string(error) + ")";
}

bool ParseDigest(const char* text, std::array<std::uint8_t, 32>* digest) {
  if (std::strlen(text) != 64) return false;
  const auto nibble = [](char character) -> int {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
  };
  for (std::size_t index = 0; index < 32; ++index) {
    const int high = nibble(text[2 * index]), low = nibble(text[2 * index + 1]);
    if (high < 0 || low < 0) return false;
    (*digest)[index] = static_cast<std::uint8_t>(high * 16 + low);
  }
  return true;
}

// SHA-256 of the whole file behind `file`, read from its start.
bool FileDigest(HANDLE file, std::array<std::uint8_t, 32>* digest) {
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_HASH_HANDLE hash = nullptr;
  bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
            BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) >= 0;
  LARGE_INTEGER start{};
  ok = ok && SetFilePointerEx(file, start, nullptr, FILE_BEGIN);
  std::vector<std::uint8_t> buffer(64 * 1024);
  while (ok) {
    DWORD read = 0;
    if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
      ok = false;
      break;
    }
    if (read == 0) break;
    ok = BCryptHashData(hash, buffer.data(), read, 0) >= 0;
  }
  ok = ok && BCryptFinishHash(hash, digest->data(), static_cast<ULONG>(digest->size()), 0) >= 0;
  if (hash) BCryptDestroyHash(hash);
  if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
  return ok;
}

std::uint64_t FileTimeValue(const FILETIME& time) {
  return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

bool LinkLocalIpv6(const IN6_ADDR& address) {
  return address.u.Byte[0] == 0xfe && (address.u.Byte[1] & 0xc0) == 0x80;
}

class WindowsSplitTunnelDriverIo final : public fuzevpn::SplitTunnelDriverIo {
 public:
  bool Load(std::string* error) override {
    if (package::RestartPending()) {
      *error = "split_tunnel_driver_restart_required";
      return false;
    }
    const auto image = package::BundledDriverPath(ExecutableDirectory());
    // Held, unshared for writing, while it is verified and loaded.
    const HANDLE file = image.empty() ? INVALID_HANDLE_VALUE
        : CreateFileW(image.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                      FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
      *error = "split_tunnel_driver_missing";
      return false;
    }
    struct FileCloser {
      HANDLE value;
      ~FileCloser() { CloseHandle(value); }
    } file_closer{file};
    std::array<std::uint8_t, 32> expected{}, actual{};
    if (!ParseDigest(FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256, &expected) || !FileDigest(file, &actual) ||
        expected != actual) {
      *error = "split_tunnel_driver_invalid";
      return false;
    }
    std::vector<package::DriverService> services;
    if (package::EnumerateDriverServices(&services) && !package::FindConflicts(services).empty()) {
      *error = "split_tunnel_driver_conflict";
      return false;
    }
    if (package::OwnServiceState() == SERVICE_STOPPED && package::DevicePresent()) {
      *error = "split_tunnel_driver_conflict";
      return false;
    }
    package::ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!manager.value) {
      *error = WithWin32("split_tunnel_driver_load_failed", GetLastError());
      return false;
    }
    const std::wstring binary = L"\\??\\" + image;
    package::ServiceHandle service(OpenServiceW(manager.value, package::kServiceName, SERVICE_ALL_ACCESS));
    if (!service.value) {
      if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
        *error = WithWin32("split_tunnel_driver_load_failed", GetLastError());
        return false;
      }
      service.value = CreateServiceW(manager.value, package::kServiceName, package::kServiceDisplayName,
                                     SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                     SERVICE_ERROR_NORMAL, binary.c_str(), nullptr, nullptr, nullptr, nullptr,
                                     nullptr);
      if (!service.value) {
        *error = WithWin32("split_tunnel_driver_load_failed", GetLastError());
        return false;
      }
    } else {
      package::DriverService current;
      const bool read = package::ReadServiceConfig(service.value, &current);
      if (!read || package::Fold(current.image_path) != package::Fold(image) ||
          current.start_type != SERVICE_DEMAND_START) {
        // An image left by an earlier FuzeVPN version, or a changed start
        // type: never restart a loaded driver, re-point a stopped one.
        if (package::OwnServiceState() != SERVICE_STOPPED &&
            package::ResetAndUnloadOwnDriver() != package::UnloadResult::unloaded) {
          *error = "split_tunnel_driver_restart_required";
          return false;
        }
        if (!ChangeServiceConfigW(service.value, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                  SERVICE_ERROR_NORMAL, binary.c_str(), nullptr, nullptr, nullptr, nullptr,
                                  nullptr, package::kServiceDisplayName)) {
          *error = WithWin32("split_tunnel_driver_load_failed", GetLastError());
          return false;
        }
      }
    }
    if (!StartServiceW(service.value, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
      *error = WithWin32("split_tunnel_driver_load_failed", GetLastError());
      return false;
    }
    if (!package::WaitServiceState(service.value, SERVICE_RUNNING, package::kServiceTimeoutMs)) {
      *error = "split_tunnel_driver_load_failed";
      return false;
    }
    return true;
  }

  bool Unload() override { return package::StopOwnService(); }

  bool Open(std::string* error) override {
    Close();
    device_ = package::OpenDevice();
    if (device_ == INVALID_HANDLE_VALUE) {
      *error = WithWin32("split_tunnel_driver_open_failed", GetLastError());
      return false;
    }
    return true;
  }

  void Close() override {
    if (device_ != INVALID_HANDLE_VALUE) CloseHandle(device_);
    device_ = INVALID_HANDLE_VALUE;
  }

  bool Control(DWORD code, const void* input, DWORD input_size, void* output, DWORD output_size) override {
    return device_ != INVALID_HANDLE_VALUE &&
           package::Control(device_, code, input, input_size, output, output_size);
  }

  bool Processes(std::vector<protocol::ProcessRecord>* processes) override {
    processes->clear();
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::vector<wchar_t> path(32768);
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
      const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
      if (!process) {
        // Idle and System aside, usually a process that exited since the
        // snapshot. It is registered anyway, without image, parent or
        // creation time: the driver then handles its queued departure and
        // clears the parent link of a child it started meanwhile, which the
        // snapshot missed. Otherwise that link would outlive it and follow
        // whatever process reuses its identifier.
        if (entry.th32ProcessID != 0 && entry.th32ProcessID != 4)
          processes->push_back({entry.th32ProcessID, 0, 0, std::wstring()});
        continue;
      }
      protocol::ProcessRecord record;
      record.process_id = entry.th32ProcessID;
      record.parent_process_id = entry.th32ParentProcessID;
      DWORD size = static_cast<DWORD>(path.size());
      if (QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, path.data(), &size))
        record.image.assign(path.data(), size);
      FILETIME creation{}, exit{}, kernel{}, user{};
      if (GetProcessTimes(process, &creation, &exit, &kernel, &user)) record.creation_time = FileTimeValue(creation);
      CloseHandle(process);
      processes->push_back(std::move(record));
    }
    CloseHandle(snapshot);
    return !processes->empty();
  }

  bool TunnelAddresses(std::uint64_t luid, protocol::IpAddresses* addresses) override {
    PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &table) != NO_ERROR || !table) return false;
    bool found = false;
    for (ULONG index = 0; index < table->NumEntries; ++index) {
      const auto& row = table->Table[index];
      if (row.InterfaceLuid.Value != luid) continue;
      if (row.Address.si_family == AF_INET && protocol::IsZeroAddress(addresses->tunnel_ipv4)) {
        std::memcpy(addresses->tunnel_ipv4.data(), &row.Address.Ipv4.sin_addr, 4);
        found = true;
      } else if (row.Address.si_family == AF_INET6 && !LinkLocalIpv6(row.Address.Ipv6.sin6_addr) &&
                 protocol::IsZeroAddress(addresses->tunnel_ipv6)) {
        std::memcpy(addresses->tunnel_ipv6.data(), &row.Address.Ipv6.sin6_addr, 16);
        found = true;
      }
    }
    FreeMibTable(table);
    return found;
  }

  bool InternetAddresses(std::uint64_t tunnel_luid, protocol::IpAddresses* addresses) override {
    // The interface of the best default route of each family, outside the
    // tunnel. Split tunnelling never gives the tunnel a /0 (it routes both
    // halves instead), so the physical default route stays in place.
    std::uint64_t best[2] = {0, 0};
    ULONG best_metric[2] = {ULONG_MAX, ULONG_MAX};
    PMIB_IPFORWARD_TABLE2 routes = nullptr;
    if (GetIpForwardTable2(AF_UNSPEC, &routes) != NO_ERROR || !routes) return false;
    for (ULONG index = 0; index < routes->NumEntries; ++index) {
      const auto& route = routes->Table[index];
      if (route.DestinationPrefix.PrefixLength != 0 || route.InterfaceLuid.Value == tunnel_luid) continue;
      const auto family = route.DestinationPrefix.Prefix.si_family;
      if (family != AF_INET && family != AF_INET6) continue;
      MIB_IPINTERFACE_ROW interface_row{};
      interface_row.Family = family;
      interface_row.InterfaceLuid = route.InterfaceLuid;
      if (GetIpInterfaceEntry(&interface_row) != NO_ERROR || !interface_row.Connected) continue;
      const ULONG metric = route.Metric + interface_row.Metric;
      const int slot = family == AF_INET ? 0 : 1;
      if (metric < best_metric[slot]) {
        best_metric[slot] = metric;
        best[slot] = route.InterfaceLuid.Value;
      }
    }
    FreeMibTable(routes);
    PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &table) != NO_ERROR || !table) return false;
    bool temporary = false;
    for (ULONG index = 0; index < table->NumEntries; ++index) {
      const auto& row = table->Table[index];
      if (row.DadState != IpDadStatePreferred) continue;
      if (row.Address.si_family == AF_INET && best[0] && row.InterfaceLuid.Value == best[0] &&
          protocol::IsZeroAddress(addresses->internet_ipv4)) {
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(&row.Address.Ipv4.sin_addr);
        if (bytes[0] == 169 && bytes[1] == 254) continue;
        std::memcpy(addresses->internet_ipv4.data(), bytes, 4);
      } else if (row.Address.si_family == AF_INET6 && best[1] && row.InterfaceLuid.Value == best[1] &&
                 !LinkLocalIpv6(row.Address.Ipv6.sin6_addr)) {
        // A temporary address is the one outgoing connections use.
        const bool random = row.SuffixOrigin == IpSuffixOriginRandom;
        if (protocol::IsZeroAddress(addresses->internet_ipv6) || (random && !temporary)) {
          std::memcpy(addresses->internet_ipv6.data(), &row.Address.Ipv6.sin6_addr, 16);
          temporary = random;
        }
      }
    }
    FreeMibTable(table);
    return !protocol::IsZeroAddress(addresses->internet_ipv4) || !protocol::IsZeroAddress(addresses->internet_ipv6);
  }

  bool Watch(std::function<void()> changed) override {
    // Cancelling waits for running callbacks, which only take watch_mutex_
    // briefly: never cancel while holding it.
    for (auto* handle : {&route_notification_, &interface_notification_, &address_notification_}) {
      if (*handle) CancelMibChangeNotify2(*handle);
      *handle = nullptr;
    }
    {
      std::lock_guard<std::mutex> lock(watch_mutex_);
      changed_ = std::move(changed);
      if (!changed_) return true;
    }
    if (NotifyRouteChange2(AF_UNSPEC, &RouteChanged, this, FALSE, &route_notification_) != NO_ERROR ||
        NotifyIpInterfaceChange(AF_UNSPEC, &InterfaceChanged, this, FALSE, &interface_notification_) != NO_ERROR ||
        NotifyUnicastIpAddressChange(AF_UNSPEC, &AddressChanged, this, FALSE, &address_notification_) != NO_ERROR) {
      Watch({});  // Cancel any registrations that already succeeded.
      return false;
    }
    return true;
  }

  Orphan UnloadOrphan() override {
    if (package::RestartPending()) return Orphan::restart_required;
    switch (package::ResetAndUnloadOwnDriver()) {
      case package::UnloadResult::not_loaded: return Orphan::none;
      case package::UnloadResult::unloaded: return Orphan::released;
      case package::UnloadResult::restart_required: return Orphan::restart_required;
      case package::UnloadResult::failed: break;
    }
    return Orphan::held;
  }

  void MarkRestartRequired() override { package::MarkRestartPending(); }

 private:
  void Changed() {
    std::function<void()> callback;
    {
      std::lock_guard<std::mutex> lock(watch_mutex_);
      callback = changed_;
    }
    if (callback) callback();
  }
  static VOID NETIOAPI_API_ RouteChanged(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
    static_cast<WindowsSplitTunnelDriverIo*>(context)->Changed();
  }
  static VOID NETIOAPI_API_ InterfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
    static_cast<WindowsSplitTunnelDriverIo*>(context)->Changed();
  }
  static VOID NETIOAPI_API_ AddressChanged(PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
    static_cast<WindowsSplitTunnelDriverIo*>(context)->Changed();
  }

  HANDLE device_ = INVALID_HANDLE_VALUE;
  HANDLE route_notification_ = nullptr;
  HANDLE interface_notification_ = nullptr;
  HANDLE address_notification_ = nullptr;
  std::mutex watch_mutex_;
  std::function<void()> changed_;
};

// The final path of an existing local file, as NT device path and as DOS
// path. Follows links: the driver matches the image a process really runs.
bool FinalPaths(const std::wstring& path, std::wstring* device, std::wstring* dos) {
  // The service is not long-path aware: a path of MAX_PATH or more (up to
  // kMaxSplitTunnelAppPathLength) is only reachable with the \\?\ prefix,
  // valid here since the path is canonical (split_tunnel_apps.h).
  const std::wstring open = path.size() >= MAX_PATH ? L"\\\\?\\" + path : path;
  const HANDLE file = CreateFileW(open.c_str(), FILE_READ_ATTRIBUTES,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION information{};
  std::vector<wchar_t> buffer(32768);
  bool ok = GetFileInformationByHandle(file, &information) &&
            !(information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
  DWORD length = ok ? GetFinalPathNameByHandleW(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                                                FILE_NAME_NORMALIZED | VOLUME_NAME_NT) : 0;
  ok = ok && length > 0 && length < buffer.size();
  if (ok) device->assign(buffer.data(), length);
  length = ok ? GetFinalPathNameByHandleW(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                                          FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) : 0;
  ok = ok && length > 0 && length < buffer.size();
  if (ok) {
    dos->assign(buffer.data(), length);
    if (dos->rfind(L"\\\\?\\", 0) == 0) dos->erase(0, 4);
  }
  CloseHandle(file);
  return ok;
}

// A drive letter mapped to a share, whatever its network provider: Windows
// marks it with "\;" (\Device\Mup\;LanmanRedirector\;Z:...\server\share).
bool IsNetworkDriveTarget(std::wstring_view target) {
  return target.find(L"\\;") != std::wstring_view::npos || package::Fold(target).rfind(L"\\??\\unc\\", 0) == 0;
}

// Until the end of the scope, this thread opens files as `user`. Null: as the
// process itself.
class ScopedCaller {
 public:
  explicit ScopedCaller(HANDLE user) : active_(user && ImpersonateLoggedOnUser(user)), valid_(!user || active_) {}
  ~ScopedCaller() {
    if (active_) RevertToSelf();
  }
  ScopedCaller(const ScopedCaller&) = delete;
  ScopedCaller& operator=(const ScopedCaller&) = delete;
  bool valid() const { return valid_; }

 private:
  bool active_;
  bool valid_;
};

// The device path of one application, opened as the account that listed it: a
// link may lead to a share, where the service would sign in as the computer.
// Nothing if it cannot be excluded.
std::optional<std::wstring> AppDevice(const std::wstring& app, HANDLE user, const std::wstring& installation) {
  std::wstring device, dos;
  {
    const ScopedCaller caller(user);
    if (!caller.valid()) return std::nullopt;
    // This account's own drive letters exist here. A share is refused below,
    // but without waiting for its server when its letter already tells.
    std::vector<wchar_t> target(32768);
    if (QueryDosDeviceW(app.substr(0, 2).c_str(), target.data(), static_cast<DWORD>(target.size())) == 0 ||
        IsNetworkDriveTarget(target.data())) return std::nullopt;
    if (!FinalPaths(app, &device, &dos)) return std::nullopt;  // Absent, or a volume not mounted now.
  }
  // Network files have no stable local image identity.
  if (package::Fold(device).rfind(L"\\device\\mup\\", 0) == 0) return std::nullopt;
  // A link may lead to an executable that may never leave the tunnel.
  if (fuzevpn::IsForbiddenSplitTunnelApp(dos) || !fuzevpn::IsCanonicalSplitTunnelAppPath(dos))
    return std::nullopt;
  if (!installation.empty() && package::Fold(dos).rfind(installation + L"\\", 0) == 0) return std::nullopt;
  return device;
}

constexpr std::chrono::milliseconds kAppResolutionLimit{10000};
// Threads left blocked on a stalled volume, over every connection.
constexpr std::size_t kMaxStalledApps = 64;

struct StalledApps {
  std::mutex mutex;
  std::multiset<std::wstring> paths;
};
StalledApps& TheStalledApps() {
  // Never destroyed: a blocked thread may outlive everything else.
  static auto* stalled = new StalledApps();
  return *stalled;
}

using AppResolver = std::function<std::optional<std::wstring>(const std::wstring&)>;

// Resolves each path on a thread of its own, so that one leading to a stalled
// volume only costs its own application, and returns in order what is known
// after `limit`. A path whose thread is still blocked by then is neither tried
// nor waited for again until that thread ends.
std::vector<std::optional<std::wstring>> ResolveEach(const std::vector<std::wstring>& apps,
                                                     std::chrono::milliseconds limit,
                                                     const AppResolver& resolve) {
  struct State {
    std::mutex mutex;
    std::condition_variable done_signal;
    std::vector<std::optional<std::wstring>> results;
    std::set<std::size_t> pending;
    bool expired = false;
  };
  auto& stalled = TheStalledApps();
  auto state = std::make_shared<State>();
  std::unique_lock<std::mutex> lock(state->mutex);
  state->results.resize(apps.size());
  for (std::size_t index = 0; index < apps.size(); ++index) {
    {
      std::lock_guard<std::mutex> stalled_lock(stalled.mutex);
      if (stalled.paths.count(apps[index]) != 0 || stalled.paths.size() >= kMaxStalledApps) continue;
    }
    state->pending.insert(index);
    try {
      std::thread([&stalled, state, resolve, index, app = apps[index]] {
        std::optional<std::wstring> device;
        try {
          device = resolve(app);
        } catch (...) {
          // Out of memory: unresolved.
        }
        std::lock_guard<std::mutex> state_lock(state->mutex);
        state->pending.erase(index);
        if (state->expired) {
          std::lock_guard<std::mutex> stalled_lock(stalled.mutex);
          const auto path = stalled.paths.find(app);
          if (path != stalled.paths.end()) stalled.paths.erase(path);
          return;
        }
        state->results[index] = std::move(device);
        state->done_signal.notify_all();
      }).detach();
    } catch (const std::system_error&) {
      state->pending.erase(index);
    }
  }
  if (!state->done_signal.wait_for(lock, limit, [&] { return state->pending.empty(); })) {
    state->expired = true;
    std::lock_guard<std::mutex> stalled_lock(stalled.mutex);
    for (const auto index : state->pending) stalled.paths.insert(apps[index]);
  }
  return state->results;
}

}  // namespace

namespace fuzevpn {

SplitTunnelDriver& SplitTunnelDriverForNetworkProtection() {
  // Never destroyed: address notifications may still run during process exit.
  static SplitTunnelDriver* driver = [] {
    auto* created = new SplitTunnelDriver(std::make_unique<WindowsSplitTunnelDriverIo>());
    created->SetSublayer(fuzevpn_network_persistence::kSublayer);
    return created;
  }();
  return *driver;
}

std::vector<std::wstring> ResolveSplitTunnelAppDevices(const std::vector<std::wstring>& apps,
                                                       std::size_t* resolved) {
  if (resolved) *resolved = 0;
  void* token = nullptr;
  if (apps.empty() || !DuplicateProtectedStoreUser(&token)) return {};
  const std::shared_ptr<void> user(token, [](void* handle) {
    if (handle) CloseHandle(handle);
  });
  const auto installation = package::Fold(ExecutableDirectory());
  std::vector<std::wstring> devices;
  for (const auto& device : ResolveEach(apps, kAppResolutionLimit, [user, installation](const std::wstring& app) {
         return AppDevice(app, user.get(), installation);
       })) {
    if (!device) continue;
    if (resolved) ++*resolved;
    if (std::find(devices.begin(), devices.end(), *device) == devices.end()) devices.push_back(*device);
  }
  return devices;
}

bool ResolveSplitTunnelApps(SplitTunnelPolicy* policy) {
  if (!policy) return false;
  std::size_t resolved = 0;
  policy->app_devices = ResolveSplitTunnelAppDevices(policy->apps, &resolved);
  policy->apps_incomplete = resolved < policy->apps.size();
  return true;
}

}  // namespace fuzevpn
