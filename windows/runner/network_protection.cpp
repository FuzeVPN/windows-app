// SPDX-License-Identifier: MPL-2.0
#include "network_protection.h"
#include "network_protection_lifecycle.h"

#include "privileged_runtime.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <rpc.h>
#include <softpub.h>
#include <wintrust.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <map>
#include <set>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "installation_security.h"
#include "network_protection_host_services.h"
#include "network_protection_persistence.h"
#include "split_tunnel_driver.h"
#include "wireguard_tunnel_host.h"

namespace {
using fuzevpn_network_failure::Capture;
using fuzevpn_network_failure::Stage;

std::mutex protection_mutex;
HANDLE engine_handle = nullptr;
HANDLE transient_engine_handle = nullptr;
std::set<HANDLE> transient_engines;
std::map<HANDLE, std::vector<UINT64>> installed_filter_ids;
std::map<HANDLE, fuzevpn_network_persistence::Intent> installing_intents;
fuzevpn::NetworkProtectionLifecycle protection_lifecycle;
std::uint64_t protected_tunnel_luid = 0;
std::wstring authenticated_broker_ui_path;
std::uint64_t protection_generation = 1;
fuzevpn_network_persistence::Intent protection_intent;
// The published policy is a fail-closed block restored from a
// connection attempt that never reached its tunnel. No account owns it: any
// account may bind, stop or replace it (IsRetainedNetworkProtectionUnowned).
bool unowned_retained = false;
// The settings of an attempt without the kill switch that found a kill-switch
// block in place. The published policy is still that block, opened to this
// attempt alone; these settings replace it once the tunnel is established
// (PromoteUnderBlockLocked).
std::optional<NetworkProtectionOptions> attempt_under_block;
// SetSplitTunnelUnroutedRanges, for the tunnel of the last attempt.
struct UnroutedRanges {
  NetworkProtectionOwner owner;
  std::vector<fuzevpn::IpPrefix> ranges;
};
std::optional<UnroutedRanges> unrouted_ranges;
thread_local unsigned internal_stop_depth = 0;
// Addresses the split-tunnel domain resolver learned, and the policy they
// belong to. Dynamic sessions built for another policy never receive them.
fuzevpn::SplitTunnelPolicy split_domain_policy;
std::vector<fuzevpn::IpPrefix> split_domain_addresses;
// Their filters in each dynamic session, so that one address can be removed.
struct SplitDomainFilters {
  fuzevpn::IpPrefix address;
  std::vector<UINT64> ids;
};
std::map<HANDLE, std::vector<SplitDomainFilters>> split_domain_filters;
// API addresses returned by this engine's own bootstrap resolver, most recent
// last. They narrow the prepared UI exception (RecordNetworkProtectionApiAddresses).
std::vector<fuzevpn::IpPrefix> api_bootstrap_hosts;
constexpr std::size_t kMaxApiBootstrapHosts = 32;
// Dynamic session whose UI exception is limited to api_bootstrap_hosts, and
// the frontend image it names. Only that session may be extended in place.
HANDLE ui_permit_session = nullptr;
std::wstring ui_permit_path;
// Addresses that session's UI exception admits (committed filters only).
std::vector<fuzevpn::IpPrefix> ui_permit_hosts;
// VPN transport endpoints of the connection being established or kept.
// A host name (`any_address`) pins only the port.
struct TransportEndpoint {
  bool any_address = false;
  fuzevpn::IpPrefix address;
  UINT16 port = 0;
};
struct TransportDeclaration {
  bool declared = false;
  NetworkProtectionOwner owner = NetworkProtectionOwner::wire_guard;
  bool amneziawg = false;
  std::vector<TransportEndpoint> endpoints;
  bool stealth = false;

  bool Matches(NetworkProtectionOwner expected_owner, bool expected_amneziawg,
               bool expected_stealth = false) const {
    return declared && owner == expected_owner && amneziawg == expected_amneziawg &&
           stealth == expected_stealth;
  }

  bool IsStealthRelay(bool ipv4_only) const {
    return Matches(NetworkProtectionOwner::wire_guard, false, true) &&
           endpoints.size() == 1 && !endpoints.front().any_address &&
           !(ipv4_only && endpoints.front().address.ipv6);
  }
};
// Three bindings, so that a declaration only ever reaches the attempt that
// configuration actually arms:
// - pending: declared by the broker for the connect request it is serving.
//   Consumed by that request's PrepareNetworkProtection of the same owner;
//   withdrawn at the end of the request, so a request that never reaches its
//   Prepare (refused, cancelled, broker not ready) leaves nothing behind;
// - attempt: what every installation of the current attempt admits;
// - established: the attempt that last reached its tunnel, which is what a
//   cached reconnect (no declaration) connects to again.
TransportDeclaration pending_transport;
TransportDeclaration attempt_transport;
TransportDeclaration established_transport;
constexpr std::size_t kMaxTransportEndpoints = 16;

// Without the kill switch the confinement belongs to its tunnel: a
// periodic check releases it once the protected interface is gone, or has
// reported its link down for kTunnelDownChecks consecutive checks (ovpn-dco
// keeps its adapter and only reports the link down). A state that cannot be
// read keeps the confinement. The status queries also release a removed
// interface, should the timer be unavailable.
constexpr DWORD kTunnelWatchPeriodMs = 1000;
constexpr unsigned kTunnelDownChecks = 3;
unsigned tunnel_down_checks = 0;
// Created once and closed only at exit: the callback may disarm it while it
// runs, but nothing ever waits for the callback while holding the lock (the
// callback only try-locks protection_mutex). Declared after every global the
// callback reads, so that it is destroyed, and its callbacks drained, first.
struct TunnelWatch {
  PTP_TIMER timer = nullptr;
  bool armed = false;
  TunnelWatch() = default;
  TunnelWatch(const TunnelWatch&) = delete;
  TunnelWatch& operator=(const TunnelWatch&) = delete;
  ~TunnelWatch() {
    if (!timer) return;
    SetThreadpoolTimer(timer, nullptr, 0, 0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
  }
} tunnel_watch;

// The physical network changed while the split tunnel driver is engaged: its
// addresses are registered again once the change settles. As for
// tunnel_watch, the callback only try-locks protection_mutex and re-arms
// itself when the lock is busy.
constexpr DWORD kSplitAddressSettleMs = 500;
constexpr DWORD kSplitAddressRetryMs = 200;
std::atomic<bool> split_addresses_changed{false};
struct SplitAddressWatch {
  PTP_TIMER timer = nullptr;
  SplitAddressWatch() = default;
  SplitAddressWatch(const SplitAddressWatch&) = delete;
  SplitAddressWatch& operator=(const SplitAddressWatch&) = delete;
  ~SplitAddressWatch() {
    if (!timer) return;
    // Address notifications of the (never destroyed) driver controller may
    // still arrive during exit: they find no timer to arm.
    const auto closing = timer;
    timer = nullptr;
    SetThreadpoolTimer(closing, nullptr, 0, 0);
    WaitForThreadpoolTimerCallbacks(closing, TRUE);
    CloseThreadpoolTimer(closing);
  }
} split_address_watch;

constexpr wchar_t kUiExecutableName[] = L"fuzevpn_windows.exe";
constexpr wchar_t kServiceExecutableName[] = L"fuzevpn-service.exe";

// The accounts a filter applies to, beside the image it names: any account can
// start a Windows or FuzeVPN executable and run its own code inside it.
// - the engine runs as SYSTEM, or elevated in the portable edition: exactly
//   the accounts that may already change the policy (kManagementSddl);
// - Windows services carry the fixed SID of their name (NT SERVICE\Dhcp and
//   NT SERVICE\Dnscache), which Windows' own firewall rules match the same way.
// CC is FWP_ACTRL_MATCH_FILTER.
constexpr wchar_t kEngineAccountSddl[] = L"O:SYG:SYD:(A;;CCRC;;;SY)(A;;CCRC;;;BA)";
constexpr wchar_t kDhcpClientSddl[] = L"O:SYG:SYD:(A;;CCRC;;;"
    L"S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582)";
constexpr wchar_t kDnsClientSddl[] = L"O:SYG:SYD:(A;;CCRC;;;"
    L"S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)";

struct FwpmMemoryDeleter {
  void operator()(FWP_BYTE_BLOB* value) const {
    if (value != nullptr) {
      void* memory = value;
      FwpmFreeMemory0(&memory);
    }
  }
};

using AppId = std::unique_ptr<FWP_BYTE_BLOB, FwpmMemoryDeleter>;

void CloseEngine(HANDLE* handle) {
  if (handle != nullptr && *handle != nullptr) {
    FwpmEngineClose0(*handle);
    installed_filter_ids.erase(*handle);
    split_domain_filters.erase(*handle);
    installing_intents.erase(*handle);
    transient_engines.erase(*handle);
    if (ui_permit_session == *handle) {
      ui_permit_session = nullptr;
      ui_permit_hosts.clear();
    }
    *handle = nullptr;
  }
}

NetworkProtectionOwner IntentOwner(const fuzevpn_network_persistence::Intent& intent) {
  return intent.wireguard ? NetworkProtectionOwner::wire_guard : NetworkProtectionOwner::open_vpn;
}

// The options a record keeps: the others are runtime-only.
NetworkProtectionOptions IntentOptions(const fuzevpn_network_persistence::Intent& intent) {
  return {intent.kill_switch, intent.dns, intent.web_rtc, {}, intent.amneziawg, false, intent.ipv4_only};
}

VOID CALLBACK TunnelWatchTick(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER);

bool GuardingPreparationLocked(NetworkProtectionOwner owner) {
  const auto& options = protection_lifecycle.options();
  return transient_engine_handle && !protection_lifecycle.IsTunnel(owner) &&
         (options.amneziawg || options.ipv4_only);
}

// Poll a kill-switch-off policy while it owns a tunnel or needs cleanup.
// A prepared guard remains until the owner stops it or attempts again.
void UpdateTunnelWatchLocked() {
  const bool wanted = engine_handle != nullptr && !protection_intent.kill_switch &&
      !GuardingPreparationLocked(IntentOwner(protection_intent));
  if (!wanted) tunnel_down_checks = 0;
  if (wanted == tunnel_watch.armed) return;
  if (wanted && !tunnel_watch.timer) {
    tunnel_watch.timer = CreateThreadpoolTimer(TunnelWatchTick, nullptr, nullptr);
    if (!tunnel_watch.timer) return;
  }
  if (!tunnel_watch.timer) return;
  if (wanted) {
    // Relative due time, in 100 ns units.
    ULARGE_INTEGER relative{};
    relative.QuadPart = static_cast<ULONGLONG>(-static_cast<LONGLONG>(kTunnelWatchPeriodMs) * 10000);
    FILETIME due{relative.LowPart, relative.HighPart};
    SetThreadpoolTimer(tunnel_watch.timer, &due, kTunnelWatchPeriodMs, 100);
  } else {
    // Already queued callbacks may still run; they find nothing to release.
    SetThreadpoolTimer(tunnel_watch.timer, nullptr, 0, 0);
  }
  tunnel_watch.armed = wanted;
}

bool CloseEngineLocked() {
  struct WatchUpdate {
    ~WatchUpdate() { UpdateTunnelWatchLocked(); }
  } watch_update;
  ++protection_generation;
  // The excluded applications lose their exception first, and the driver's
  // filters leave FuzeVPN's sublayer so that it can be deleted. A driver that
  // cannot be reset keeps them until Windows restarts: the sublayer stays.
  auto& split_driver = fuzevpn::SplitTunnelDriverForNetworkProtection();
  split_driver.Release();
  // Remove ephemeral exceptions first. If persistent removal fails, only the
  // conservative prepared baseline remains; never claim a live tunnel permit.
  CloseEngine(&transient_engine_handle);
  if (engine_handle) {
    protection_lifecycle.ActivatePrepared(IntentOwner(protection_intent), IntentOptions(protection_intent));
    protected_tunnel_luid = 0;
  }
  if (engine_handle != nullptr) {
    HANDLE session = engine_handle;
    HANDLE reopened = nullptr;
    if (FwpmTransactionBegin0(session, 0) != ERROR_SUCCESS) {
      // BFE restarted: this session is gone for good, but the persistent
      // filters were loaded again. Any session of this account removes them.
      if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &reopened) != ERROR_SUCCESS)
        return false;
      session = reopened;
      if (FwpmTransactionBegin0(session, 0) != ERROR_SUCCESS) {
        CloseEngine(&reopened);
        return false;
      }
    }
    const bool removed = fuzevpn_network_persistence::RemoveInTransaction(
        session, false, split_driver.sublayer_in_use()) == ERROR_SUCCESS &&
        FwpmTransactionCommit0(session) == ERROR_SUCCESS;
    if (!removed) FwpmTransactionAbort0(session);
    CloseEngine(&reopened);
    if (!removed) return false;
  }
  CloseEngine(&engine_handle);
  protected_tunnel_luid = 0;
  protection_lifecycle.Clear();
  unowned_retained = false;
  attempt_under_block.reset();
  split_domain_policy = {};
  split_domain_addresses.clear();
  return true;
}

enum class TunnelPresence { up, link_down, gone };

TunnelPresence ProtectedTunnelPresenceLocked() {
  NET_LUID luid{};
  luid.Value = protected_tunnel_luid;
  NET_IFINDEX index = 0;
  if (luid.Value == 0 || ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR || index == 0)
    return TunnelPresence::gone;
  MIB_IF_ROW2 row{};
  row.InterfaceLuid = luid;
  const DWORD status = GetIfEntry2(&row);
  if (status == ERROR_FILE_NOT_FOUND) return TunnelPresence::gone;
  if (status != NO_ERROR) return TunnelPresence::up;
  if (row.OperStatus == IfOperStatusNotPresent) return TunnelPresence::gone;
  return row.MediaConnectState == MediaConnectStateDisconnected ? TunnelPresence::link_down
                                                                 : TunnelPresence::up;
}

// Interfaces of this host's internal virtual networks (Hyper-V/WSL2 NAT
// switches, connection sharing, hotspot), read when a policy is installed.
// Any failure yields none: their host services then stay blocked, as before.
std::vector<UINT64> HostInternalInterfaces(UINT64 tunnel_luid) {
  std::vector<fuzevpn_host_services::InterfaceFacts> facts;
  PMIB_IF_TABLE2 interfaces = nullptr;
  if (GetIfTable2(&interfaces) != NO_ERROR || interfaces == nullptr) return {};
  for (ULONG index = 0; index < interfaces->NumEntries; ++index) {
    const auto& row = interfaces->Table[index];
    fuzevpn_host_services::InterfaceFacts entry;
    entry.luid = row.InterfaceLuid.Value;
    entry.type = row.Type;
    entry.up = row.OperStatus == IfOperStatusUp;
    entry.hardware = row.InterfaceAndOperStatusFlags.HardwareInterface != FALSE;
    facts.push_back(std::move(entry));
  }
  FreeMibTable(interfaces);
  const auto find = [&](UINT64 luid) {
    return std::find_if(facts.begin(), facts.end(),
                        [&](const fuzevpn_host_services::InterfaceFacts& entry) { return entry.luid == luid; });
  };
  // An interface whose default route cannot be ruled out is not internal.
  PMIB_IPFORWARD_TABLE2 routes = nullptr;
  if (GetIpForwardTable2(AF_UNSPEC, &routes) != NO_ERROR || routes == nullptr) return {};
  for (ULONG index = 0; index < routes->NumEntries; ++index) {
    const auto& route = routes->Table[index];
    if (route.DestinationPrefix.PrefixLength != 0) continue;
    const auto entry = find(route.InterfaceLuid.Value);
    if (entry != facts.end()) entry->default_route = true;
  }
  FreeMibTable(routes);
  PMIB_UNICASTIPADDRESS_TABLE addresses = nullptr;
  if (GetUnicastIpAddressTable(AF_INET, &addresses) != NO_ERROR || addresses == nullptr) return {};
  for (ULONG index = 0; index < addresses->NumEntries; ++index) {
    const auto& address = addresses->Table[index];
    if (address.Address.si_family != AF_INET) continue;
    const auto entry = find(address.InterfaceLuid.Value);
    if (entry == facts.end()) continue;
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(&address.Address.Ipv4.sin_addr);
    entry->ipv4.push_back({bytes[0], bytes[1], bytes[2], bytes[3]});
  }
  FreeMibTable(addresses);
  wchar_t scope[64]{};
  DWORD scope_size = sizeof(scope);
  const bool configured = RegGetValueW(HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters", L"ScopeAddress",
      RRF_RT_REG_SZ, nullptr, scope, &scope_size) == ERROR_SUCCESS;
  return fuzevpn_host_services::SelectInternalInterfaces(
      facts, tunnel_luid, fuzevpn_host_services::ParseScopeAddress(configured ? scope : nullptr));
}

bool PrepareAfterTunnelLossLocked(NetworkProtectionOwner owner);

// Removes the tunnel exception from a kill-switch-off policy whose tunnel
// went away without a Disconnect (service crash, adapter removed, fatal
// OpenVPN event).
// `periodic` is the timer tick: only it may count link-down checks or retry a
// failed release; a status query releases only a removed interface. A
// kill-switch policy is never touched: blocking after a drop is its purpose.
bool ReleaseVanishedTunnelLocked(bool periodic) {
  if (!engine_handle || protection_intent.kill_switch) return false;
  const auto owner = IntentOwner(protection_intent);
  if (transient_engine_handle && protection_lifecycle.IsTunnel(owner)) {
    const auto presence = ProtectedTunnelPresenceLocked();
    if (presence == TunnelPresence::up) {
      tunnel_down_checks = 0;
      return false;
    }
    if (presence == TunnelPresence::link_down &&
        (!periodic || ++tunnel_down_checks < kTunnelDownChecks)) return false;
    if (protection_lifecycle.options().ipv4_only)
      return PrepareAfterTunnelLossLocked(owner);
  } else if (!periodic || GuardingPreparationLocked(owner)) {
    return false;
  }
  // Also the retry of an earlier failed release: without the kill switch a
  // policy that is not a live tunnel enforces nothing worth keeping.
  tunnel_down_checks = 0;
  return CloseEngineLocked();
}

VOID CALLBACK TunnelWatchTick(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) {
  // Never wait for the lock: the policy owner may hold it while it disarms
  // this timer. A skipped tick is simply retried on the next one.
  std::unique_lock<std::mutex> lock(protection_mutex, std::try_to_lock);
  if (lock.owns_lock()) ReleaseVanishedTunnelLocked(true);
}

// "address:port", "[ipv6]:port" or "host.name:port", as WireGuard writes an
// endpoint. A host name keeps only its port (the engine resolves it).
bool ParseTransportEndpoint(const std::string& text, TransportEndpoint* endpoint) {
  if (text.empty() || text.size() > 261) return false;
  std::string host, port;
  const bool bracketed = text.front() == '[';
  if (bracketed) {
    const auto close = text.find(']');
    if (close == std::string::npos || close + 1 >= text.size() || text[close + 1] != ':') return false;
    host = text.substr(1, close - 1);
    port = text.substr(close + 2);
  } else {
    const auto colon = text.find(':');
    if (colon == std::string::npos || text.find(':', colon + 1) != std::string::npos) return false;
    host = text.substr(0, colon);
    port = text.substr(colon + 1);
  }
  if (host.empty() || port.empty() || port.size() > 5) return false;
  unsigned number = 0;
  for (const char c : port) {
    if (c < '0' || c > '9') return false;
    number = number * 10 + static_cast<unsigned>(c - '0');
  }
  if (number == 0 || number > 65535) return false;
  TransportEndpoint parsed;
  parsed.port = static_cast<UINT16>(number);
  if (host.find('/') == std::string::npos && fuzevpn::ParseIpPrefix(host, &parsed.address)) {
    if (bracketed != parsed.address.ipv6) return false;
  } else {
    if (bracketed || host.size() > 253) return false;
    bool letter = false;
    for (const char c : host) {
      const bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
      if (!alpha && !(c >= '0' && c <= '9') && c != '-' && c != '.') return false;
      letter = letter || alpha || c == '-';
    }
    // A malformed numeric address is not a host name.
    if (!letter || host.front() == '.' || host.find("..") != std::string::npos) return false;
    parsed.any_address = true;
  }
  *endpoint = parsed;
  return true;
}

bool ParseTransportEndpoints(const std::vector<std::string>& texts, std::vector<TransportEndpoint>* endpoints) {
  if (texts.size() > kMaxTransportEndpoints) return false;
  std::vector<TransportEndpoint> parsed;
  for (const auto& text : texts) {
    TransportEndpoint endpoint;
    if (!ParseTransportEndpoint(text, &endpoint)) return false;
    parsed.push_back(endpoint);
  }
  *endpoints = std::move(parsed);
  return true;
}

bool IsAmneziaWgTransport(NetworkProtectionOwner owner,
                          const std::vector<TransportEndpoint>& endpoints) {
  return owner == NetworkProtectionOwner::wire_guard && endpoints.size() == 1 &&
      !endpoints.front().any_address && !endpoints.front().address.ipv6 &&
      endpoints.front().port == kAmneziaWgTransportPort;
}

// The SID string of this process's account, formatted as ProtectedStoreUserId
// formats it, for comparison only.
DWORD CurrentProcessAccount(std::string* account) {
  account->clear();
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<BYTE> storage(size);
  DWORD status = ERROR_SUCCESS;
  LPSTR sid = nullptr;
  if (size == 0 || !GetTokenInformation(token, TokenUser, storage.data(), size, &size)) {
    status = GetLastError();
  } else if (ConvertSidToStringSidA(reinterpret_cast<const TOKEN_USER*>(storage.data())->User.Sid, &sid)) {
    *account = sid;
    LocalFree(sid);
    if (!fuzevpn_network_persistence::ValidUser(*account)) status = ERROR_INVALID_DATA;
  } else {
    status = GetLastError();
  }
  CloseHandle(token);
  // Never report success for an account that could not be established.
  if (status != ERROR_SUCCESS) account->clear();
  return status != ERROR_SUCCESS ? status : account->empty() ? ERROR_NO_SUCH_USER : ERROR_SUCCESS;
}

bool ExecutablePath(std::wstring* path) {
  std::wstring value(MAX_PATH, L'\0');
  while (true) {
    const DWORD length = GetModuleFileNameW(
        nullptr, value.data(), static_cast<DWORD>(value.size()));
    if (length == 0) {
      return false;
    }
    if (length < value.size() - 1) {
      value.resize(length);
      *path = std::move(value);
      return true;
    }
    value.resize(value.size() * 2);
  }
}

bool IsFileTrusted(const std::wstring& path) {
  WINTRUST_FILE_INFO file{};
  file.cbStruct = sizeof(file);
  file.pcwszFilePath = path.c_str();
  GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  WINTRUST_DATA trust{};
  trust.cbStruct = sizeof(trust);
  trust.dwUIChoice = WTD_UI_NONE;
  trust.fdwRevocationChecks = WTD_REVOKE_NONE;
  trust.dwUnionChoice = WTD_CHOICE_FILE;
  trust.pFile = &file;
  trust.dwStateAction = WTD_STATEACTION_VERIFY;
  trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
  const LONG status = WinVerifyTrust(nullptr, &policy, &trust);
  trust.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &policy, &trust);
  return status == ERROR_SUCCESS;
}

bool PreConnectUiPath(const std::wstring& current_executable,
                      std::wstring* ui_path) {
  // Called under protection_mutex. Services retain their installed sibling;
  // only a broker with a pinned, authenticated frontend may override it.
  if (!IsVpnServiceRuntime() && !authenticated_broker_ui_path.empty()) {
    *ui_path = authenticated_broker_ui_path;
    return true;
  }
  const std::filesystem::path current(current_executable);
  const std::filesystem::path candidate =
      current.parent_path() / kUiExecutableName;
  const std::wstring candidate_text = candidate.wstring();

  // Production runs in the dedicated signed service. Unsigned development
  // launches the fixed sibling service executable as an elevated broker; its
  // IPC bootstrap has already authenticated that exact unsigned pair.
  if (IsVpnServiceRuntime()) {
    if (!IsFileTrusted(candidate_text)) {
      return false;
    }
  } else {
    const std::wstring current_name = current.filename().wstring();
    if (_wcsicmp(current_name.c_str(), kServiceExecutableName) != 0) {
      return false;
    }
  }
  *ui_path = candidate_text;
  return true;
}

bool SystemExecutablePath(const wchar_t* executable_name,
                          std::wstring* executable_path) {
  std::wstring system_directory(MAX_PATH, L'\0');
  while (true) {
    const UINT length = GetSystemDirectoryW(
        system_directory.data(), static_cast<UINT>(system_directory.size()));
    if (length == 0) {
      return false;
    }
    if (length < system_directory.size()) {
      system_directory.resize(length);
      *executable_path =
          (std::filesystem::path(system_directory) / executable_name).wstring();
      return true;
    }
    system_directory.resize(static_cast<std::size_t>(length) + 1);
  }
}

bool AddFilter(HANDLE engine, const FWPM_FILTER0& filter) {
  FWPM_FILTER0 persistent = filter;
  persistent.providerKey = const_cast<GUID*>(&fuzevpn_network_persistence::kProvider);
  std::vector<UINT8> bytes;
  bool intent_filter = false;
  if (transient_engines.find(engine) == transient_engines.end()) {
    if (!(persistent.flags & FWPM_FILTER_FLAG_BOOTTIME)) persistent.flags |= FWPM_FILTER_FLAG_PERSISTENT;
    if (installed_filter_ids[engine].empty()) {
      persistent.filterKey = fuzevpn_network_persistence::kIntentFilter;
      bytes = fuzevpn_network_persistence::Encode(installing_intents.at(engine));
      if (bytes.empty()) return false;
      persistent.providerData = {static_cast<UINT32>(bytes.size()), bytes.data()};
      intent_filter = true;
    }
  }
  // Only the intent filter is readable by every account; every enforcing
  // filter keeps the management descriptor (network_protection_persistence.h).
  fuzevpn_network_persistence::SecurityDescriptor security(intent_filter);
  if (!security.value) return false;
  UINT64 id = 0;
  if (Capture(Stage::filter_add, FwpmFilterAdd0(engine, &persistent, security.value, &id)) != ERROR_SUCCESS)
    return false;
  installed_filter_ids[engine].push_back(id);
  return true;
}

// A kill-switch policy always holds persistent filters (the intent first).
// Without the kill switch the persistent session holds none: the whole
// policy is the dynamic session, which must then exist and be non-empty.
bool PolicyFiltersPresentLocked() {
  const auto persistent = installed_filter_ids.find(engine_handle);
  if (persistent != installed_filter_ids.end() && !persistent->second.empty()) return true;
  if (protection_intent.kill_switch || !transient_engine_handle) return false;
  const auto transient = installed_filter_ids.find(transient_engine_handle);
  return transient != installed_filter_ids.end() && !transient->second.empty();
}

// `accept_boot_time`: a boot-time filter counts even when reported disabled.
bool FilterEnforced(HANDLE session, UINT64 id, bool accept_boot_time) {
  FWPM_FILTER0* filter = nullptr;
  const DWORD status = FwpmFilterGetById0(session, id, &filter);
  const bool enforced = filter && (!(filter->flags & FWPM_FILTER_FLAG_DISABLED) ||
                                  (accept_boot_time && (filter->flags & FWPM_FILTER_FLAG_BOOTTIME)));
  if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
  return status == ERROR_SUCCESS && enforced;
}

bool VerifyFiltersLocked() {
  if (engine_handle == nullptr) return true;
  if (!fuzevpn_network_persistence::ProviderEnforced(engine_handle)) return false;
  if (!PolicyFiltersPresentLocked()) return false;
  const auto found = installed_filter_ids.find(engine_handle);
  for (const UINT64 id : found == installed_filter_ids.end() ? std::vector<UINT64>{} : found->second)
    if (!FilterEnforced(engine_handle, id, true)) return false;
  if (transient_engine_handle) {
    const auto transient = installed_filter_ids.find(transient_engine_handle);
    if (transient == installed_filter_ids.end() || transient->second.empty()) return false;
    for (const auto id : transient->second)
      if (!FilterEnforced(transient_engine_handle, id, false)) return false;
  }
  return true;
}

bool AddWeightedFilter(HANDLE engine, const GUID& layer, const GUID& sublayer,
                       FWP_ACTION_TYPE action, UINT8 weight,
                       FWPM_FILTER_CONDITION0* conditions, UINT32 condition_count,
                       const wchar_t* name) {
  FWPM_FILTER0 filter{};
  filter.layerKey = layer;
  filter.subLayerKey = sublayer;
  filter.displayData.name = const_cast<wchar_t*>(name);
  filter.action.type = action;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.numFilterConditions = condition_count;
  filter.filterCondition = conditions;
  return AddFilter(engine, filter);
}

bool AddPermitFilter(HANDLE engine, const GUID& layer, const GUID& sublayer,
                     FWPM_FILTER_CONDITION0* conditions,
                     UINT32 condition_count,
                     const wchar_t* name) {
  return AddWeightedFilter(engine, layer, sublayer, FWP_ACTION_PERMIT, 0xF, conditions,
                           condition_count, name);
}

bool AddPermitFilter(HANDLE engine, const GUID& layer, const GUID& sublayer,
                     const FWPM_FILTER_CONDITION0& condition,
                     const wchar_t* name) {
  return AddPermitFilter(
      engine, layer, sublayer,
      const_cast<FWPM_FILTER_CONDITION0*>(&condition), 1, name);
}

bool AddBlockFilter(HANDLE engine, const GUID& layer, const GUID& sublayer,
                    FWPM_FILTER_CONDITION0* conditions,
                    UINT32 condition_count, const wchar_t* name) {
  FWPM_FILTER0 filter{};
  filter.layerKey = layer;
  filter.subLayerKey = sublayer;
  filter.displayData.name = const_cast<wchar_t*>(name);
  filter.action.type = FWP_ACTION_BLOCK;
  filter.weight.type = FWP_EMPTY;
  filter.numFilterConditions = condition_count;
  filter.filterCondition = conditions;
  return AddFilter(engine, filter);
}

FWPM_FILTER_CONDITION0 NumberCondition(const GUID& field, UINT16 value) {
  FWPM_FILTER_CONDITION0 condition{};
  condition.fieldKey = field;
  condition.matchType = FWP_MATCH_EQUAL;
  condition.conditionValue.type = FWP_UINT16;
  condition.conditionValue.uint16 = value;
  return condition;
}

FWPM_FILTER_CONDITION0 ProtocolCondition(UINT8 value) {
  FWPM_FILTER_CONDITION0 condition{};
  condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
  condition.matchType = FWP_MATCH_EQUAL;
  condition.conditionValue.type = FWP_UINT8;
  condition.conditionValue.uint8 = value;
  return condition;
}

FWPM_FILTER_CONDITION0 AppCondition(FWP_BYTE_BLOB* app_id) {
  FWPM_FILTER_CONDITION0 condition{};
  condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
  condition.matchType = FWP_MATCH_EQUAL;
  condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
  condition.conditionValue.byteBlob = app_id;
  return condition;
}

// Backing storage for an account condition; it must outlive FwpmFilterAdd0.
// Without `valid` no filter may be added: it would apply to every account.
class AccountMatch {
 public:
  explicit AccountMatch(const wchar_t* sddl) {
    ULONG size = 0;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor_, &size))
      blob_ = {size, static_cast<UINT8*>(descriptor_)};
  }
  ~AccountMatch() { if (descriptor_) LocalFree(descriptor_); }
  AccountMatch(const AccountMatch&) = delete;
  AccountMatch& operator=(const AccountMatch&) = delete;

  bool valid() const { return blob_.data != nullptr; }
  FWPM_FILTER_CONDITION0 Condition() {
    FWPM_FILTER_CONDITION0 condition{};
    condition.fieldKey = FWPM_CONDITION_ALE_USER_ID;
    condition.matchType = FWP_MATCH_EQUAL;
    condition.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
    condition.conditionValue.sd = &blob_;
    return condition;
  }

 private:
  PSECURITY_DESCRIPTOR descriptor_ = nullptr;
  FWP_BYTE_BLOB blob_{};
};

FWPM_FILTER_CONDITION0 InterfaceCondition(const GUID& field, UINT64* luid) {
  FWPM_FILTER_CONDITION0 condition{};
  condition.fieldKey = field;
  condition.matchType = FWP_MATCH_EQUAL;
  condition.conditionValue.type = FWP_UINT64;
  condition.conditionValue.uint64 = luid;
  return condition;
}

FWPM_FILTER_CONDITION0 FlagsNoneSetCondition(UINT32 flags) {
  FWPM_FILTER_CONDITION0 condition{};
  condition.fieldKey = FWPM_CONDITION_FLAGS;
  condition.matchType = FWP_MATCH_FLAGS_NONE_SET;
  condition.conditionValue.type = FWP_UINT32;
  condition.conditionValue.uint32 = flags;
  return condition;
}

// Backing storage for an address condition; it must outlive FwpmFilterAdd0.
struct AddressMask {
  FWP_V4_ADDR_AND_MASK ipv4{};
  FWP_V6_ADDR_AND_MASK ipv6{};
};

FWPM_FILTER_CONDITION0 PrefixCondition(const GUID& field, const fuzevpn::IpPrefix& prefix,
                                       AddressMask* storage) {
  FWPM_FILTER_CONDITION0 condition{};
  condition.fieldKey = field;
  condition.matchType = FWP_MATCH_EQUAL;
  if (prefix.ipv6) {
    std::memcpy(storage->ipv6.addr, prefix.bytes.data(), sizeof(storage->ipv6.addr));
    storage->ipv6.prefixLength = prefix.length;
    condition.conditionValue.type = FWP_V6_ADDR_MASK;
    condition.conditionValue.v6AddrMask = &storage->ipv6;
  } else {
    // FWP_V4_ADDR_AND_MASK is in host byte order.
    storage->ipv4.addr = (UINT32(prefix.bytes[0]) << 24) | (UINT32(prefix.bytes[1]) << 16) |
                         (UINT32(prefix.bytes[2]) << 8) | UINT32(prefix.bytes[3]);
    storage->ipv4.mask = prefix.length == 0 ? 0 : ~UINT32(0) << (32 - prefix.length);
    condition.conditionValue.type = FWP_V4_ADDR_MASK;
    condition.conditionValue.v4AddrMask = &storage->ipv4;
  }
  return condition;
}

// Forwarded traffic (WSL2/Hyper-V/Docker NAT, Internet Connection Sharing)
// is routed by this host without any ALE classification. Weak-host
// pass-through packets are this host's own traffic, already authorized at
// the ALE layers; they are left to that decision.
constexpr UINT32 kPassThroughFlags =
    FWP_CONDITION_FLAG_IS_INBOUND_PASS_THRU | FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU;

bool IsForwardLayer(const GUID& layer) {
  return layer == FWPM_LAYER_IPFORWARD_V4 || layer == FWPM_LAYER_IPFORWARD_V6;
}

// Split-tunnel exceptions sit between the runtime permits (weight range 0xF:
// engine, UI, tunnel interface, DHCP/NDP) and the auto-weighted baseline
// blocks (range 0). Within that band, the DNS and protected-range blocks
// outrank the bypass permits, so no exception can carry DNS off the tunnel.
constexpr UINT8 kSplitTunnelBlockWeight = 0xE;
constexpr UINT8 kSplitTunnelPermitWeight = 0xD;

bool IsIpv6Layer(const GUID& layer) {
  return layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6 ||
         layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 ||
         layer == FWPM_LAYER_IPFORWARD_V6;
}

// At the ALE layers the range is the remote address. Traffic to this
// machine's own addresses stays loopback, as for every baseline block.
bool AddSplitTunnelRangeFilter(HANDLE engine, const GUID& layer, const GUID& sublayer,
                               const fuzevpn::IpPrefix& prefix, FWP_ACTION_TYPE action,
                               UINT8 weight, const FWPM_FILTER_CONDITION0& not_loopback,
                               const wchar_t* name) {
  AddressMask storage;
  FWPM_FILTER_CONDITION0 conditions[]{
      PrefixCondition(FWPM_CONDITION_IP_REMOTE_ADDRESS, prefix, &storage), not_loopback};
  return AddWeightedFilter(engine, layer, sublayer, action, weight, conditions,
                           static_cast<UINT32>(std::size(conditions)), name);
}

// Unicast private ranges: where NAT, virtual-machine, WSL2 and
// connection-sharing clients live (fixed list, never an announced subnet).
const std::vector<fuzevpn::IpPrefix>& PrivateUnicastPrefixes() {
  static const std::vector<fuzevpn::IpPrefix> prefixes{
      fuzevpn::MakeIpPrefix("10.0.0.0/8"),     fuzevpn::MakeIpPrefix("172.16.0.0/12"),
      fuzevpn::MakeIpPrefix("192.168.0.0/16"), fuzevpn::MakeIpPrefix("169.254.0.0/16"),
      fuzevpn::MakeIpPrefix("fe80::/10"),      fuzevpn::MakeIpPrefix("fc00::/7")};
  return prefixes;
}

// The forwarding layers have no local/remote side and no flow state.
// - Outbound: the range is the destination.
// - Replies (`reply`): the range is the source AND the destination is a
//   private address (the client behind this host). A source match alone
//   would admit everything a VM sends, since VMs live in private ranges.
// Conditions on the same field are alternatives (WFP ORs them); different
// fields must all match. Weak-host pass-through is left to ALE.
bool AddForwardedRangeFilter(HANDLE engine, const GUID& layer, const GUID& sublayer,
                             const fuzevpn::IpPrefix& prefix, FWP_ACTION_TYPE action,
                             UINT8 weight, bool reply, const wchar_t* name) {
  std::array<AddressMask, 8> storage{};
  std::vector<FWPM_FILTER_CONDITION0> conditions{FlagsNoneSetCondition(kPassThroughFlags),
      PrefixCondition(reply ? FWPM_CONDITION_IP_SOURCE_ADDRESS : FWPM_CONDITION_IP_DESTINATION_ADDRESS,
                      prefix, &storage[0])};
  if (reply) {
    std::size_t used = 1;
    for (const auto& client : PrivateUnicastPrefixes()) {
      if (client.ipv6 != prefix.ipv6) continue;
      if (used == storage.size()) return false;
      conditions.push_back(
          PrefixCondition(FWPM_CONDITION_IP_DESTINATION_ADDRESS, client, &storage[used++]));
    }
  }
  return AddWeightedFilter(engine, layer, sublayer, action, weight, conditions.data(),
                           static_cast<UINT32>(conditions.size()), name);
}

// Host prefixes learned by the split-tunnel domain resolver, with the same
// weights as the listed ranges: an exclusion permit, or an inclusion block
// outside the tunnel when the kill switch is on. Like the ranges, they are
// mirrored on the forwarding layers.
bool AddSplitTunnelDomainFilters(HANDLE engine, const GUID& sublayer,
                                 const NetworkProtectionOptions& options,
                                 const std::vector<fuzevpn::IpPrefix>& addresses,
                                 const FWPM_FILTER_CONDITION0& not_loopback) {
  const bool include = options.split.mode == fuzevpn::SplitTunnelMode::include;
  if (include && !options.kill_switch) return true;
  const auto& installed = installed_filter_ids[engine];
  for (const auto& address : addresses) {
    const auto first = static_cast<std::ptrdiff_t>(installed.size());
    for (const GUID& layer :
         {address.ipv6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4,
          address.ipv6 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}) {
      const bool added = include
          ? AddSplitTunnelRangeFilter(engine, layer, sublayer, address, FWP_ACTION_BLOCK,
                                      kSplitTunnelBlockWeight, not_loopback,
                                      L"FuzeVPN - split tunnel, protected domain")
          : AddSplitTunnelRangeFilter(engine, layer, sublayer, address, FWP_ACTION_PERMIT,
                                      kSplitTunnelPermitWeight, not_loopback,
                                      L"FuzeVPN - split tunnel, excluded domain");
      if (!added) return false;
    }
    const GUID& forward = address.ipv6 ? FWPM_LAYER_IPFORWARD_V6 : FWPM_LAYER_IPFORWARD_V4;
    if (include
            ? !AddForwardedRangeFilter(engine, forward, sublayer, address, FWP_ACTION_BLOCK,
                                       kSplitTunnelBlockWeight, false,
                                       L"FuzeVPN - split tunnel, protected domain")
            : !AddForwardedRangeFilter(engine, forward, sublayer, address, FWP_ACTION_PERMIT,
                                       kSplitTunnelPermitWeight, false,
                                       L"FuzeVPN - split tunnel, excluded domain") ||
              !AddForwardedRangeFilter(engine, forward, sublayer, address, FWP_ACTION_PERMIT,
                                       kSplitTunnelPermitWeight, true,
                                       L"FuzeVPN - split tunnel, excluded domain")) return false;
    split_domain_filters[engine].push_back({address, {installed.begin() + first, installed.end()}});
  }
  return true;
}

// The ranges an exclusion opens outside the tunnel, and the local network it
// blocks there. An inclusion has neither.
struct SplitExclusions {
  std::vector<fuzevpn::IpPrefix> bypass, blocked_lan;
};

SplitExclusions SplitExclusionRanges(const fuzevpn::SplitTunnelPolicy& split, bool confined) {
  if (split.mode == fuzevpn::SplitTunnelMode::include) return {};
  SplitExclusions ranges{split.prefixes, {}};
  if (split.allow_lan) {
    const auto& lan = fuzevpn::LocalNetworkPrefixes();
    ranges.bypass.insert(ranges.bypass.end(), lan.begin(), lan.end());
  } else if (confined) {
    // Local network access switched off means blocked, kill switch or not:
    // its on-link routes would otherwise keep it reachable.
    ranges.blocked_lan = fuzevpn::BlockedLocalNetworkPrefixes(split);
  }
  return ranges;
}

// The forwarding layers expose no port: forwarded DNS follows the
// address rules (see network-protection-recovery.md). The blocked local
// network needs no rule here: the baseline already blocks it, and a
// destination block would also catch replies to the clients.
bool AddForwardedSplitFilters(HANDLE engine, const GUID& layer, const GUID& sublayer,
                              const fuzevpn::SplitTunnelPolicy& split,
                              const std::vector<fuzevpn::IpPrefix>& bypass) {
  const bool ipv6_layer = IsIpv6Layer(layer);
  if (split.mode == fuzevpn::SplitTunnelMode::include) {
    for (const auto& prefix : split.prefixes) {
      if (prefix.ipv6 != ipv6_layer) continue;
      if (!AddForwardedRangeFilter(engine, layer, sublayer, prefix, FWP_ACTION_BLOCK,
                                   kSplitTunnelBlockWeight, false,
                                   L"FuzeVPN - split tunnel, protected range")) return false;
    }
    auto outside = FlagsNoneSetCondition(kPassThroughFlags);
    return AddWeightedFilter(engine, layer, sublayer, FWP_ACTION_PERMIT,
                             kSplitTunnelPermitWeight, &outside, 1,
                             L"FuzeVPN - split tunnel, outside the VPN");
  }
  for (const auto& prefix : bypass) {
    if (prefix.ipv6 != ipv6_layer) continue;
    for (const bool reply : {false, true})
      if (!AddForwardedRangeFilter(engine, layer, sublayer, prefix, FWP_ACTION_PERMIT,
                                   kSplitTunnelPermitWeight, reply,
                                   L"FuzeVPN - split tunnel, exclusion")) return false;
  }
  return true;
}

// Split tunneling always keeps DNS in the VPN, whatever the selective
// settings: without a /0, wireguard-windows never blocks physical DNS.
bool AddSplitTunnelDnsBlocks(HANDLE engine, const GUID& layer, const GUID& sublayer,
                             FWP_BYTE_BLOB* system_app_id, AccountMatch* dns_client,
                             const FWPM_FILTER_CONDITION0& not_loopback) {
  for (const UINT16 port : {UINT16(53), UINT16(853)}) {
    FWPM_FILTER_CONDITION0 conditions[]{not_loopback,
        NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, port)};
    if (!AddWeightedFilter(engine, layer, sublayer, FWP_ACTION_BLOCK,
                           kSplitTunnelBlockWeight, conditions,
                           static_cast<UINT32>(std::size(conditions)),
                           L"FuzeVPN - split tunnel, DNS in the VPN")) return false;
  }
  if (layer != FWPM_LAYER_ALE_AUTH_CONNECT_V4 && layer != FWPM_LAYER_ALE_AUTH_CONNECT_V6) return true;
  // An encrypted resolver set on an adapter answers on port 443, over TCP or
  // QUIC, like any web site: there, only the DNS Client is kept in the VPN.
  FWPM_FILTER_CONDITION0 conditions[]{not_loopback, AppCondition(system_app_id),
      dns_client->Condition(), NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 443)};
  return AddWeightedFilter(engine, layer, sublayer, FWP_ACTION_BLOCK,
                           kSplitTunnelBlockWeight, conditions,
                           static_cast<UINT32>(std::size(conditions)),
                           L"FuzeVPN - split tunnel, encrypted DNS in the VPN");
}

// The ranges of the layer's family, for this host's own traffic.
bool AddSplitTunnelRanges(HANDLE engine, const GUID& layer, const GUID& sublayer,
                          const std::vector<fuzevpn::IpPrefix>& prefixes, FWP_ACTION_TYPE action,
                          UINT8 weight, const FWPM_FILTER_CONDITION0& not_loopback,
                          const wchar_t* name) {
  const bool ipv6_layer = IsIpv6Layer(layer);
  for (const auto& prefix : prefixes) {
    if (prefix.ipv6 != ipv6_layer) continue;
    if (!AddSplitTunnelRangeFilter(engine, layer, sublayer, prefix, action, weight, not_loopback, name))
      return false;
  }
  return true;
}

// Installed only in the dynamic session, for both the prepared and tunnel
// phases: exclusions keep working while the tunnel is down or reconnecting,
// and vanish with the runtime so a crash falls back to the persistent policy.
// The address rules are mirrored on the forwarding layers, so that virtual
// machines, WSL2 and shared-connection clients follow the user's split policy.
// `confined`: the plan blocks IPv4 outside the tunnel. An IPv4-only guard
// without the kill switch does not, and no tunnel carries DNS then: only the
// ranges reserved to the VPN stay blocked.
bool AddSplitTunnelFilters(HANDLE engine, const GUID& sublayer,
                           const NetworkProtectionOptions& options, bool confined,
                           FWP_BYTE_BLOB* system_app_id,
                           const FWPM_FILTER_CONDITION0& not_loopback) {
  const auto& split = options.split;
  if (!split.active()) return true;
  AccountMatch dns_client(kDnsClientSddl);
  if (!dns_client.valid()) return false;
  if (!split.domains.empty() && fuzevpn::SameSplitTunnelPolicy(split_domain_policy, split) &&
      !AddSplitTunnelDomainFilters(engine, sublayer, options, split_domain_addresses,
                                   not_loopback)) return false;
  const auto exclusions = SplitExclusionRanges(split, confined);
  for (const GUID& layer :
       {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6}) {
    if (IsForwardLayer(layer)) {
      if (!AddForwardedSplitFilters(engine, layer, sublayer, split, exclusions.bypass)) return false;
      continue;
    }
    if (confined && !AddSplitTunnelDnsBlocks(engine, layer, sublayer, system_app_id, &dns_client,
                                             not_loopback)) return false;
    if (split.mode == fuzevpn::SplitTunnelMode::include) {
      // As long as this policy is in place, listed ranges never leave outside
      // the tunnel: not while it is down, not when an engine has no route for
      // their family (IPv6 range on an IPv4-only tunnel), and not for the VPN
      // endpoint carved out of the routes (TunnelCrack ServerIP), which only
      // the engine's own exception reaches.
      auto outside = not_loopback;
      if (!AddSplitTunnelRanges(engine, layer, sublayer, split.prefixes, FWP_ACTION_BLOCK,
                                kSplitTunnelBlockWeight, not_loopback,
                                L"FuzeVPN - split tunnel, protected range") ||
          !AddWeightedFilter(engine, layer, sublayer, FWP_ACTION_PERMIT,
                             kSplitTunnelPermitWeight, &outside, 1,
                             L"FuzeVPN - split tunnel, outside the VPN")) return false;
    } else if (!AddSplitTunnelRanges(engine, layer, sublayer, exclusions.bypass, FWP_ACTION_PERMIT,
                                     kSplitTunnelPermitWeight, not_loopback,
                                     L"FuzeVPN - split tunnel, exclusion") ||
               !AddSplitTunnelRanges(engine, layer, sublayer, exclusions.blocked_lan, FWP_ACTION_BLOCK,
                                     kSplitTunnelBlockWeight, not_loopback,
                                     L"FuzeVPN - split tunnel, local network")) {
      return false;
    }
  }
  return true;
}

bool AddControlTrafficPermits(HANDLE engine, const GUID& sublayer,
                              FWP_BYTE_BLOB* system_app_id, bool ipv4_only) {
  const auto system_app = AppCondition(system_app_id);
  AccountMatch dhcp_client(kDhcpClientSddl);
  if (!dhcp_client.valid()) return false;
  // Only the system's DHCP Client service using the DHCP client/server port
  // pair may perform address assignment. Unicast renewals are required as well
  // as broadcast discovery, so the server is not pinned. This does not admit
  // application UDP or DNS.
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}) {
    FWPM_FILTER_CONDITION0 conditions[]{system_app, dhcp_client.Condition(), ProtocolCondition(IPPROTO_UDP),
        NumberCondition(FWPM_CONDITION_IP_LOCAL_PORT, 68),
        NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 67)};
    if (!AddPermitFilter(engine, layer, sublayer, conditions,
                          static_cast<UINT32>(std::size(conditions)),
                          L"FuzeVPN - DHCP IPv4 configuration")) return false;
  }
  if (ipv4_only) return true;
  FWP_V6_ADDR_AND_MASK link_local{};
  link_local.addr[0] = 0xfe;
  link_local.addr[1] = 0x80;
  link_local.prefixLength = 10;
  FWPM_FILTER_CONDITION0 local_link{};
  local_link.fieldKey = FWPM_CONDITION_IP_LOCAL_ADDRESS;
  local_link.matchType = FWP_MATCH_EQUAL;
  local_link.conditionValue.type = FWP_V6_ADDR_MASK;
  local_link.conditionValue.v6AddrMask = &link_local;
  auto remote_link = local_link;
  remote_link.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  FWP_BYTE_ARRAY16 dhcp_multicast{};
  dhcp_multicast.byteArray16[0] = 0xff;
  dhcp_multicast.byteArray16[1] = 0x02;
  dhcp_multicast.byteArray16[13] = 1;
  dhcp_multicast.byteArray16[15] = 2;
  FWPM_FILTER_CONDITION0 remote_multicast{};
  remote_multicast.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  remote_multicast.matchType = FWP_MATCH_EQUAL;
  remote_multicast.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
  remote_multicast.conditionValue.byteArray16 = &dhcp_multicast;
  for (unsigned variant = 0; variant < 3; ++variant) {
    const bool inbound = variant == 2;
    FWPM_FILTER_CONDITION0 conditions[]{system_app, dhcp_client.Condition(), ProtocolCondition(IPPROTO_UDP),
        NumberCondition(FWPM_CONDITION_IP_LOCAL_PORT, 546),
        NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 547), local_link,
        variant == 0 ? remote_multicast : remote_link};
    if (!AddPermitFilter(engine, inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
                                        : FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                          sublayer, conditions, static_cast<UINT32>(std::size(conditions)),
                          L"FuzeVPN - DHCP IPv6 configuration")) return false;
  }
  FWP_BYTE_ARRAY16 routers{};
  routers.byteArray16[0] = 0xff;
  routers.byteArray16[1] = 0x02;
  routers.byteArray16[15] = 2;
  auto router_multicast = remote_multicast;
  router_multicast.conditionValue.byteArray16 = &routers;
  // ALE exposes ICMP type/code through the port condition aliases. Router
  // requests are link-local multicast; advertisements/redirects must originate
  // link-local. Neighbour discovery is restricted to its two type/code pairs.
  // Windows validates the NDP hop-limit and message format in the IPv6 stack.
  for (const UINT16 type : {UINT16(133), UINT16(134), UINT16(135), UINT16(136), UINT16(137)}) {
    for (const bool inbound : {false, true}) {
      if ((type == 133 && inbound) || ((type == 134 || type == 137) && !inbound)) continue;
      std::vector<FWPM_FILTER_CONDITION0> conditions{
          ProtocolCondition(IPPROTO_ICMPV6), NumberCondition(FWPM_CONDITION_ICMP_TYPE, type),
          NumberCondition(FWPM_CONDITION_ICMP_CODE, 0)};
      if (type == 133) conditions.push_back(router_multicast);
      if (type == 134 || type == 137) conditions.push_back(remote_link);
      if (!AddPermitFilter(engine, inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
                                          : FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            sublayer, conditions.data(), static_cast<UINT32>(conditions.size()),
                            L"FuzeVPN - IPv6 neighbor discovery")) return false;
    }
  }
  return true;
}

// The DHCP server and DNS proxy this host runs for its
// internal virtual networks (network_protection_host_services.h), inbound
// from those interfaces only. Only the system service host may answer, on
// the server ports alone: DHCP from client port 68 to server port 67 (and the
// server's broadcast or unicast answers), DNS to local port 53 over UDP or
// TCP. Replies of an accepted DNS query follow its flow. The DNS proxy's own
// upstream queries remain this host's traffic, confined to the tunnel.
// Nothing here is forwarded: guests still reach only the tunnel.
// The local interface is the one that owns the local address. ICS and
// Hyper-V NAT enable forwarding on their interfaces, which makes the host
// accept a packet for an internal address on any interface (weak host): a
// LAN host routing to 192.168.137.1 through the physical NIC must not reach
// these services. The packet must therefore also arrive on (inbound), or
// leave through (the DHCP server's answers), an internal interface.
bool AddHostServicePermits(HANDLE engine, const GUID& sublayer, FWP_BYTE_BLOB* system_app_id,
                           std::vector<UINT64>* interfaces) {
  if (interfaces->empty()) return true;
  const auto app = AppCondition(system_app_id);
  const auto on_internal = [&](std::vector<FWPM_FILTER_CONDITION0> conditions, const GUID& path_field) {
    // Conditions on the same field are alternatives (any listed interface);
    // the two fields must both hold.
    for (const GUID* field : {&FWPM_CONDITION_IP_LOCAL_INTERFACE, &path_field})
      for (auto& luid : *interfaces) conditions.push_back(InterfaceCondition(*field, &luid));
    return conditions;
  };
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V4}) {
    const bool inbound = layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    auto dhcp = on_internal({app, ProtocolCondition(IPPROTO_UDP),
        NumberCondition(FWPM_CONDITION_IP_LOCAL_PORT, 67),
        NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 68)},
        inbound ? FWPM_CONDITION_IP_ARRIVAL_INTERFACE : FWPM_CONDITION_IP_NEXTHOP_INTERFACE);
    if (!AddPermitFilter(engine, layer, sublayer, dhcp.data(), static_cast<UINT32>(dhcp.size()),
                         L"FuzeVPN - DHCP server of internal virtual networks")) return false;
  }
  auto dns = on_internal({app, ProtocolCondition(IPPROTO_UDP), ProtocolCondition(IPPROTO_TCP),
      NumberCondition(FWPM_CONDITION_IP_LOCAL_PORT, 53)}, FWPM_CONDITION_IP_ARRIVAL_INTERFACE);
  return AddPermitFilter(engine, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, sublayer, dns.data(),
                         static_cast<UINT32>(dns.size()),
                         L"FuzeVPN - DNS proxy of internal virtual networks");
}

// The privileged engine is the only process with a standing exception, and
// only for its bootstrap resolver: DNS to port 53 over UDP, with the TCP
// fallback. The resolvers follow the adapters, so their addresses are not
// pinned: the engine's account is. Replies follow the flow the query opened.
bool AddEnginePermits(HANDLE engine, const GUID& sublayer,
                      FWP_BYTE_BLOB* engine_app_id, bool ipv4_only) {
  const auto app = AppCondition(engine_app_id);
  AccountMatch account(kEngineAccountSddl);
  if (!account.valid()) return false;
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6}) {
    if (ipv4_only && IsIpv6Layer(layer)) continue;
    FWPM_FILTER_CONDITION0 dns_udp[]{app, account.Condition(), ProtocolCondition(IPPROTO_UDP),
        NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 53)};
    FWPM_FILTER_CONDITION0 dns_tcp[]{app, account.Condition(), ProtocolCondition(IPPROTO_TCP),
        NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 53)};
    if (!AddPermitFilter(engine, layer, sublayer, dns_udp, static_cast<UINT32>(std::size(dns_udp)),
                         L"FuzeVPN - VPN engine, bootstrap DNS") ||
        !AddPermitFilter(engine, layer, sublayer, dns_tcp, static_cast<UINT32>(std::size(dns_tcp)),
                         L"FuzeVPN - VPN engine, bootstrap DNS over TCP")) return false;
  }
  return true;
}

// The VPN transport (WireGuard, OpenVPN "proto udp4") of the
// connection being established or kept. Its endpoints are declared by the
// broker for each connect request (DeclareNetworkProtectionEngineEndpoints),
// bound to the attempt by its Prepare, and may be narrowed live once a host
// name is resolved (ApplyNetworkProtectionEngineEndpoints). The permit admits
// UDP to and from those endpoints only, in the dynamic session, so that it is
// replaced in the same transaction as every other runtime exception and never
// outlives the runtime. A host name admits its port at any address until
// narrowed. While no endpoint of this owner is bound (no connect request of
// this protocol has reached its Prepare in this process), the transport keeps
// the former permit: any UDP, DNS included. Both are for the engine's account
// only: any other could run its code in these executables.
bool AddTransportPermits(HANDLE engine, const GUID& sublayer, FWP_BYTE_BLOB* app_id,
                         NetworkProtectionOwner owner, const wchar_t* name,
                         bool amneziawg = false) {
  const auto app = AppCondition(app_id);
  const auto& transport_declaration = attempt_transport;
  const bool known = transport_declaration.Matches(owner, amneziawg);
  if (amneziawg && (!known || !IsAmneziaWgTransport(owner, transport_declaration.endpoints)))
    return false;
  AccountMatch account(kEngineAccountSddl);
  if (!account.valid()) return false;
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    if (!known) {
      FWPM_FILTER_CONDITION0 udp[]{app, account.Condition(), ProtocolCondition(IPPROTO_UDP)};
      if (!AddPermitFilter(engine, layer, sublayer, udp, static_cast<UINT32>(std::size(udp)), name))
        return false;
      continue;
    }
    const bool ipv6_layer = IsIpv6Layer(layer);
    for (const auto& endpoint : transport_declaration.endpoints) {
      if (!endpoint.any_address && endpoint.address.ipv6 != ipv6_layer) continue;
      AddressMask storage;
      std::vector<FWPM_FILTER_CONDITION0> conditions{app, ProtocolCondition(IPPROTO_UDP),
          NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, endpoint.port)};
      conditions.push_back(endpoint.any_address ? account.Condition()
          : PrefixCondition(FWPM_CONDITION_IP_REMOTE_ADDRESS, endpoint.address, &storage));
      if (!AddPermitFilter(engine, layer, sublayer, conditions.data(),
                           static_cast<UINT32>(conditions.size()), name)) return false;
    }
  }
  return true;
}

// WireGuardNT attributes its UDP sockets to the process that configures the
// adapter: the WireGuard tunnel service image, fuzevpn-tunnel.exe, beside the
// engine (wireguard_tunnel_host.h). WireGuard needs UDP only; that image
// resolves nothing and accepts no TCP. Its UDP is the WireGuard transport,
// limited to the declared endpoints like the engine's (AddTransportPermits).
bool AddTunnelHostPermits(HANDLE engine, const GUID& sublayer, FWP_BYTE_BLOB* host_app_id) {
  return AddTransportPermits(engine, sublayer, host_app_id, NetworkProtectionOwner::wire_guard,
                             L"FuzeVPN - VPN engine, WireGuard tunnel");
}

// WireGuardNT and the helper exchange UDP on loopback, already outside the
// confinement blocks. The only external flow starts in the helper. Replies
// follow its TCP flow, so no inbound listener exception is necessary.
bool AddStealthPermit(HANDLE engine, const GUID& sublayer, FWP_BYTE_BLOB* helper,
                      const TransportEndpoint& relay) {
  AddressMask storage;
  FWPM_FILTER_CONDITION0 conditions[]{
      AppCondition(helper), ProtocolCondition(IPPROTO_TCP),
      NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, relay.port),
      PrefixCondition(FWPM_CONDITION_IP_REMOTE_ADDRESS, relay.address, &storage)};
  const GUID& layer = relay.address.ipv6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6
                                        : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
  return AddPermitFilter(engine, layer, sublayer, conditions,
                         static_cast<UINT32>(std::size(conditions)),
                         L"FuzeVPN - VPN engine, Stealth transport");
}

// The prepared UI only calls the API: outbound HTTPS to the addresses the
// engine's own bootstrap resolver gave it (RecordNetworkProtectionApiAddresses),
// or to any address until one is known. It resolves nothing itself, accepts
// nothing and sends no UDP.
bool AddUiPermits(HANDLE engine, const GUID& sublayer, FWP_BYTE_BLOB* ui_app_id,
                  const std::vector<fuzevpn::IpPrefix>& hosts) {
  const auto app = AppCondition(ui_app_id);
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6}) {
    const bool ipv6_layer = IsIpv6Layer(layer);
    if (hosts.empty()) {
      FWPM_FILTER_CONDITION0 https[]{app, ProtocolCondition(IPPROTO_TCP),
          NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 443)};
      if (!AddPermitFilter(engine, layer, sublayer, https, static_cast<UINT32>(std::size(https)),
                           L"FuzeVPN - application preparation")) return false;
      continue;
    }
    for (const auto& host : hosts) {
      if (host.ipv6 != ipv6_layer) continue;
      AddressMask storage;
      FWPM_FILTER_CONDITION0 https[]{app, ProtocolCondition(IPPROTO_TCP),
          NumberCondition(FWPM_CONDITION_IP_REMOTE_PORT, 443),
          PrefixCondition(FWPM_CONDITION_IP_REMOTE_ADDRESS, host, &storage)};
      if (!AddPermitFilter(engine, layer, sublayer, https, static_cast<UINT32>(std::size(https)),
                           L"FuzeVPN - application preparation")) return false;
    }
  }
  return true;
}

// Traffic of the verified tunnel interface, local or forwarded. On the
// forwarding layers both the receiving and the sending interface are
// matched: a forwarded packet is permitted when either side is the tunnel.
bool AddTunnelPermits(HANDLE engine, const GUID& sublayer, UINT64* tunnel_luid,
                      bool ipv4_only) {
  for (const GUID& layer :
       {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    if (ipv4_only && IsIpv6Layer(layer)) continue;
    if (!AddPermitFilter(engine, layer, sublayer,
                         InterfaceCondition(FWPM_CONDITION_IP_LOCAL_INTERFACE, tunnel_luid),
                         L"FuzeVPN - VPN interface")) return false;
  }
  for (const GUID& layer : {FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6}) {
    if (ipv4_only && IsEqualGUID(layer, FWPM_LAYER_IPFORWARD_V6)) continue;
    for (const GUID* field : {&FWPM_CONDITION_IP_LOCAL_INTERFACE, &FWPM_CONDITION_IP_FORWARD_INTERFACE}) {
      if (!AddPermitFilter(engine, layer, sublayer, InterfaceCondition(*field, tunnel_luid),
                           L"FuzeVPN - forwarded traffic through the VPN")) return false;
    }
  }
  return true;
}

// ALE flows keep the authorization layer of their initiating packet. Both
// directions must be filtered: replies on accepted inbound sockets otherwise
// bypass AUTH_CONNECT, including flows established before VPN activation.
bool AddConfinementBlocks(HANDLE engine, const GUID& sublayer,
                          const fuzevpn::NetworkProtectionFilterPlan& plan,
                          const NetworkProtectionOptions& options,
                          const FWPM_FILTER_CONDITION0& not_loopback) {
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}) {
    auto condition = not_loopback;
    if (plan.block_ipv4 &&
        !AddBlockFilter(engine, layer, sublayer, &condition, 1,
                        options.kill_switch ? L"FuzeVPN - kill switch IPv4"
                                            : L"FuzeVPN - IPv4 kept in the tunnel")) return false;
  }
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    auto condition = not_loopback;
    if (plan.block_ipv6 &&
        !AddBlockFilter(engine, layer, sublayer, &condition, 1,
                        L"FuzeVPN - required IPv6 protection")) return false;
  }
  for (const GUID& layer : {FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6}) {
    auto routed = FlagsNoneSetCondition(kPassThroughFlags);
    if (plan.block_forwarding &&
        !AddBlockFilter(engine, layer, sublayer, &routed, 1,
                        L"FuzeVPN - forwarded traffic outside the VPN")) return false;
  }
  return true;
}

bool AddIpv6Blocks(HANDLE engine, const GUID& sublayer,
                   FWPM_FILTER_CONDITION0 not_loopback) {
  // The maximum explicit weight wins over all runtime and split-tunnel permits.
  UINT64 highest_weight = (std::numeric_limits<UINT64>::max)();
  FWPM_FILTER0 filter{};
  filter.subLayerKey = sublayer;
  filter.displayData.name = const_cast<wchar_t*>(L"FuzeVPN - IPv6 block");
  filter.action.type = FWP_ACTION_BLOCK;
  filter.weight.type = FWP_UINT64;
  filter.weight.uint64 = &highest_weight;

  // Dual-stack sockets can present IPv4 flows at ALE_V6, mapped into this
  // prefix. Preserve the existing IPv4 policy for those flows.
  FWP_BYTE_ARRAY16 first_mapped{};
  first_mapped.byteArray16[10] = first_mapped.byteArray16[11] = 0xff;
  FWP_BYTE_ARRAY16 last_mapped = first_mapped;
  std::fill_n(last_mapped.byteArray16 + 12, 4, static_cast<UINT8>(0xff));
  FWPM_FILTER_CONDITION0 ale_conditions[]{not_loopback, {}};
  auto& address = ale_conditions[1];
  address.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
  address.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
  filter.numFilterConditions = static_cast<UINT32>(std::size(ale_conditions));
  filter.filterCondition = ale_conditions;
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    filter.layerKey = layer;
    address.matchType = FWP_MATCH_LESS;
    address.conditionValue.byteArray16 = &first_mapped;
    if (!AddFilter(engine, filter)) return false;
    address.matchType = FWP_MATCH_GREATER;
    address.conditionValue.byteArray16 = &last_mapped;
    if (!AddFilter(engine, filter)) return false;
  }

  // Packet layers see native IPv6 packets, including control traffic that
  // does not originate from an application socket.
  filter.numFilterConditions = 1;
  filter.filterCondition = &not_loopback;
  for (const GUID& layer : {FWPM_LAYER_INBOUND_IPPACKET_V6, FWPM_LAYER_OUTBOUND_IPPACKET_V6}) {
    filter.layerKey = layer;
    if (!AddFilter(engine, filter)) return false;
  }

  filter.layerKey = FWPM_LAYER_IPFORWARD_V6;
  filter.numFilterConditions = 0;
  filter.filterCondition = nullptr;
  return AddFilter(engine, filter);
}

// Boot-time blocks of all forwarded traffic, so that the interval
// between TCP/IP start and BFE loading the persistent IPFORWARD blocks is
// covered as well (the boot-time IP packet blocks are not documented to see
// routed packets). WFP documents boot-time filters as enforced by tcpip.sys
// with no layer restriction, but their acceptance and enforcement at the
// forwarding layers has not been observed on a real system. They are
// therefore added after the policy committed, in a transaction of their own:
// a refusal only forgoes this extra coverage and never fails or weakens the
// policy. Removed with the provider like every other filter.
void AddBootTimeForwardingBlocks(HANDLE engine, const GUID& sublayer) {
  fuzevpn_network_persistence::SecurityDescriptor security;
  if (!security.value || FwpmTransactionBegin0(engine, 0) != ERROR_SUCCESS) return;
  std::vector<UINT64> added;
  for (const GUID& layer : {FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6}) {
    FWPM_FILTER0 boot{};
    boot.flags = FWPM_FILTER_FLAG_BOOTTIME;
    boot.providerKey = const_cast<GUID*>(&fuzevpn_network_persistence::kProvider);
    boot.layerKey = layer;
    boot.subLayerKey = sublayer;
    boot.displayData.name = const_cast<wchar_t*>(L"FuzeVPN - forwarded traffic blocked at startup");
    boot.action.type = FWP_ACTION_BLOCK;
    boot.weight.type = FWP_EMPTY;
    UINT64 id = 0;
    // Not Capture(): this optional step must never become the reported
    // failure of a later, real one.
    if (FwpmFilterAdd0(engine, &boot, security.value, &id) != ERROR_SUCCESS) {
      FwpmTransactionAbort0(engine);
      return;
    }
    added.push_back(id);
  }
  if (FwpmTransactionCommit0(engine) != ERROR_SUCCESS) {
    FwpmTransactionAbort0(engine);
    return;
  }
  auto& identifiers = installed_filter_ids[engine];
  identifiers.insert(identifiers.end(), added.begin(), added.end());
}

// One installation of the policy. Its persistent part and its dynamic session
// are both replaced unless a field says otherwise.
struct FilterInstall {
  // The setup phase or a retained block; otherwise the tunnel of `interface_luid`.
  bool prepared;
  NET_LUID interface_luid{};
  NetworkProtectionOwner owner;
  const NetworkProtectionOptions& options;
  bool established;
  bool enable_transient = true;
  bool reset_provider = false;
  // Rebuilds the dynamic session alone, against the persistent part already
  // published (which it leaves untouched).
  bool transient_only = false;
};

// The images the filters name. They must outlive every filter addition.
struct AppIds {
  AppId engine;
  AppId tunnel_host;  // null when no exception names it
  AppId ui;
  std::wstring ui_path;
  AppId service_host;
};

bool ReadAppId(const std::wstring& path, AppId* app_id) {
  FWP_BYTE_BLOB* raw = nullptr;
  if (Capture(Stage::app_id, FwpmGetAppIdFromFileName0(path.c_str(), &raw)) != ERROR_SUCCESS) return false;
  app_id->reset(raw);
  return true;
}

bool LoadAppIdsLocked(const FilterInstall& install, const fuzevpn::NetworkProtectionFilterPlan& plan,
                      AppIds* images) {
  const auto& options = install.options;
  std::wstring executable;
  if (!ExecutablePath(&executable) || !ReadAppId(executable, &images->engine)) return false;
  // Only the transport image beside this engine, never a path the caller
  // chooses. The same helper hosts either AmneziaWG or the stealth transport.
  if (install.enable_transient &&
      ((options.amneziawg && attempt_transport.Matches(install.owner, true)) ||
       (options.stealth && attempt_transport.IsStealthRelay(options.ipv4_only)))) {
    const auto helper = std::filesystem::path(executable).parent_path() / L"fuzevpn-amneziawg.exe";
    if (!ReadAppId(helper.wstring(), &images->tunnel_host)) return false;
  } else if (install.enable_transient && install.owner == NetworkProtectionOwner::wire_guard &&
             !options.amneziawg && !options.stealth) {
    if (!ReadAppId(fuzevpn_tunnel_host::ExecutableBeside(executable).wstring(), &images->tunnel_host))
      return false;
  }
  if (plan.permit_ui && install.enable_transient &&
      (!PreConnectUiPath(executable, &images->ui_path) || !ReadAppId(images->ui_path, &images->ui)))
    return false;
  std::wstring service_host;
  return SystemExecutablePath(L"svchost.exe", &service_host) &&
         ReadAppId(service_host, &images->service_host);
}

bool ValidInstallLocked(const FilterInstall& install, const fuzevpn::NetworkProtectionFilterPlan& plan) {
  const auto& options = install.options;
  // Without the kill switch all filters live in the dynamic session.
  // AmneziaWG and IPv4-only connections also protect the setup phase. Only a
  // tunnel that replaces a block installs its empty persistent part alone.
  if (!plan.persistent_baseline && install.prepared &&
      (!install.enable_transient || (!options.amneziawg && !options.ipv4_only)))
    return false;
  if (options.amneziawg &&
      (install.owner != NetworkProtectionOwner::wire_guard || options.split.active())) return false;
  if (options.amneziawg_ipv6 && !options.amneziawg) return false;
  if (options.stealth) {
    if (install.owner != NetworkProtectionOwner::wire_guard || options.amneziawg) return false;
    if ((!install.prepared || attempt_transport.declared) &&
        !attempt_transport.IsStealthRelay(options.ipv4_only)) return false;
  }
  return !install.transient_only || (install.enable_transient && !install.reset_provider);
}

fuzevpn_network_persistence::Intent InstallIntentLocked(const FilterInstall& install) {
  auto intent = protection_intent;
  intent.wireguard = install.owner == NetworkProtectionOwner::wire_guard;
  intent.amneziawg = install.options.amneziawg;
  intent.ipv4_only = install.options.ipv4_only;
  intent.kill_switch = install.options.kill_switch;
  intent.dns = install.options.dns_protection;
  intent.web_rtc = install.options.web_rtc_protection;
  // The owner becomes durable only with its tunnel (Encode).
  intent.established = install.established;
  return intent;
}

// Nothing of an uncommitted transaction remains. A null session has none.
bool AbandonInstall(HANDLE* engine) {
  if (*engine) FwpmTransactionAbort0(*engine);
  CloseEngine(engine);
  return false;
}

// Opens the session and the transaction of a new persistent part, without the
// previous persistent filters and with the provider and sublayer in place.
// Removal and replacement are one transaction. Failure or termination before
// commit leaves the complete previous policy and its intent in BFE intact.
bool BeginPersistentInstall(const fuzevpn_network_persistence::Intent& intent, bool reset_provider,
                            HANDLE* engine) {
  FWPM_SESSION0 session{};
  // Persistent objects outlive process crashes. Their BFE/boot enforcement is
  // an integration-test requirement (see network-protection-recovery.md). A
  // normal session is required: dynamic sessions cannot own persistent filters.
  session.displayData.name = const_cast<wchar_t*>(L"FuzeVPN");
  if (Capture(Stage::engine_open, FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session,
                      engine)) != ERROR_SUCCESS) return false;
  // An existing provider or sublayer keeps the descriptor it was created
  // with; strip a read-for-everyone grant left by 1.3.1 or earlier.
  // Outside the transaction, which WFP requires; a failure installs nothing.
  if (Capture(Stage::provider_add,
              fuzevpn_network_persistence::RefreshManagementDescriptors(*engine)) != ERROR_SUCCESS ||
      Capture(Stage::transaction_begin, FwpmTransactionBegin0(*engine, 0)) != ERROR_SUCCESS) {
    CloseEngine(engine);
    return false;
  }

  installing_intents[*engine] = intent;
  if (reset_provider &&
      fuzevpn_network_persistence::RemoveInTransaction(
          *engine, false,
          fuzevpn::SplitTunnelDriverForNetworkProtection().sublayer_in_use()) != ERROR_SUCCESS)
    return AbandonInstall(engine);
  if (Capture(Stage::provider_add, fuzevpn_network_persistence::EnsureProvider(*engine)) != ERROR_SUCCESS ||
      fuzevpn_network_persistence::RemoveInTransaction(*engine, true) != ERROR_SUCCESS)
    return AbandonInstall(engine);

  FWPM_SUBLAYER0 layer{};
  layer.subLayerKey = fuzevpn_network_persistence::kSublayer;
  layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
  layer.providerKey = const_cast<GUID*>(&fuzevpn_network_persistence::kProvider);
  layer.displayData.name = const_cast<wchar_t*>(L"FuzeVPN");
  layer.displayData.description =
      const_cast<wchar_t*>(L"Network leak protection");
  layer.weight = 0x100;
  fuzevpn_network_persistence::SecurityDescriptor security;
  if (!security.value) return AbandonInstall(engine);
  const DWORD layer_status = FwpmSubLayerAdd0(*engine, &layer, security.value);
  if (layer_status != ERROR_SUCCESS && layer_status != static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) {
    Capture(Stage::sublayer_add, layer_status);
    return AbandonInstall(engine);
  }
  return true;
}

// Opens the session and the transaction of a new dynamic part.
bool BeginTransientInstall(HANDLE* engine) {
  FWPM_SESSION0 session{};
  session.flags = FWPM_SESSION_FLAG_DYNAMIC;
  if (Capture(Stage::engine_open, FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session,
                      engine)) != ERROR_SUCCESS) return false;
  transient_engines.insert(*engine);
  if (Capture(Stage::transaction_begin, FwpmTransactionBegin0(*engine, 0)) == ERROR_SUCCESS) return true;
  CloseEngine(engine);
  return false;
}

bool TunnelInterfaceExists(const NET_LUID& interface_luid) {
  if (interface_luid.Value == 0) return false;
  NET_IFINDEX interface_index = 0;
  return ConvertInterfaceLuidToIndex(&interface_luid, &interface_index) == NO_ERROR && interface_index != 0;
}

// Persistent ALE filters are loaded when BFE initializes. Boot-time packet
// blocks request coverage of the earlier TCP/IP startup interval. Windows
// switches these to the persistent policy; that handoff requires VM packet
// validation. They carry no app or
// tunnel exception and are removed with the same provider on disconnect.
bool AddBootTimePacketBlocks(HANDLE engine, const GUID& sublayer, FWPM_FILTER_CONDITION0 not_loopback) {
  for (const GUID& packet_layer :
       {FWPM_LAYER_INBOUND_IPPACKET_V4, FWPM_LAYER_INBOUND_IPPACKET_V6,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_IPPACKET_V6}) {
    FWPM_FILTER0 boot{};
    boot.flags = FWPM_FILTER_FLAG_BOOTTIME;
    boot.layerKey = packet_layer;
    boot.subLayerKey = sublayer;
    boot.displayData.name = const_cast<wchar_t*>(L"FuzeVPN - startup protection");
    boot.action.type = FWP_ACTION_BLOCK;
    boot.weight.type = FWP_EMPTY;
    boot.numFilterConditions = 1;
    boot.filterCondition = &not_loopback;
    if (!AddFilter(engine, boot)) return false;
  }
  return true;
}

// The blocks and the exceptions they need. With the kill switch they are
// persistent; without it they belong to the dynamic session only.
bool AddBaseline(HANDLE engine, const FilterInstall& install,
                 const fuzevpn::NetworkProtectionFilterPlan& plan, const AppIds& images) {
  const GUID& sublayer = fuzevpn_network_persistence::kSublayer;
  const auto& options = install.options;
  const auto not_loopback = FlagsNoneSetCondition(FWP_CONDITION_FLAG_IS_LOOPBACK);
  // Address assignment and neighbour discovery must survive a closed policy.
  // DNS is deliberately absent: API bootstrap uses a bounded direct resolver
  // in the permitted engine, never the shared DNS Client process.
  return AddControlTrafficPermits(engine, sublayer, images.service_host.get(),
                                  options.amneziawg && !install.prepared) &&
         (!plan.boot_time_blocks || AddBootTimePacketBlocks(engine, sublayer, not_loopback)) &&
         (!plan.permit_engine ||
          AddEnginePermits(engine, sublayer, images.engine.get(), options.amneziawg)) &&
         AddConfinementBlocks(engine, sublayer, plan, options, not_loopback) &&
         (!plan.block_all_ipv6 || AddIpv6Blocks(engine, sublayer, not_loopback));
}

// The transport of the attempt, for the only images that carry it.
bool AddTransportExceptionLocked(HANDLE engine, const FilterInstall& install,
                                 const fuzevpn::NetworkProtectionFilterPlan& plan, const AppIds& images) {
  const GUID& sublayer = fuzevpn_network_persistence::kSublayer;
  auto* const tunnel_host = images.tunnel_host.get();
  // A stealth attempt never installs the direct WireGuard UDP exception.
  if (install.options.stealth)
    return !tunnel_host || AddStealthPermit(engine, sublayer, tunnel_host, attempt_transport.endpoints.front());
  if (install.options.amneziawg)
    return !tunnel_host || AddTransportPermits(engine, sublayer, tunnel_host, install.owner,
                                               L"FuzeVPN - VPN engine, AmneziaWG tunnel", true);
  return !plan.permit_engine ||
         (AddTransportPermits(engine, sublayer, images.engine.get(), install.owner,
                              L"FuzeVPN - VPN engine, transport") &&
          (!tunnel_host || AddTunnelHostPermits(engine, sublayer, tunnel_host)));
}

// Every exception of the runtime and, without the kill switch, the blocks too.
bool AddTransientFiltersLocked(HANDLE transient, const FilterInstall& install,
                               const fuzevpn::NetworkProtectionFilterPlan& plan, const AppIds& images) {
  const GUID& sublayer = fuzevpn_network_persistence::kSublayer;
  const auto& options = install.options;
  auto tunnel_luid = install.interface_luid.Value;
  bool success = plan.persistent_baseline || AddBaseline(transient, install, plan, images);
  if (plan.permit_ui)
    success = success && AddUiPermits(transient, sublayer, images.ui.get(), api_bootstrap_hosts);
  // An IPv4 AmneziaWG profile gives its interface no IPv6 route: IPv6 stays
  // blocked there too. A dual-stack profile opens that interface, and nothing
  // else, to IPv6.
  if (plan.permit_tunnel)
    success = success && AddTunnelPermits(transient, sublayer, &tunnel_luid,
                                          options.amneziawg && !options.amneziawg_ipv6);
  success = success && AddTransportExceptionLocked(transient, install, plan, images);
  success = success && AddSplitTunnelFilters(transient, sublayer, options, plan.block_ipv4,
                                             images.service_host.get(),
                                             FlagsNoneSetCondition(FWP_CONDITION_FLAG_IS_LOOPBACK));
  // Runtime-only: interface identifiers are never trusted across a restart,
  // so a crash or reboot falls back to blocking these services.
  if (plan.block_ipv4) {
    auto internal = HostInternalInterfaces(plan.permit_tunnel ? tunnel_luid : protected_tunnel_luid);
    success = success && AddHostServicePermits(transient, sublayer, images.service_host.get(), &internal);
  }
  return success;
}

// The persistent part is committed first. A failure after that commit leaves
// it in `*installed_engine`, for the caller to publish or close.
bool InstallFiltersLocked(const FilterInstall& install, HANDLE* installed_engine,
                          HANDLE* installed_transient) {
  const auto plan = fuzevpn::BuildNetworkProtectionFilterPlan(install.prepared, install.options);
  *installed_engine = nullptr;
  *installed_transient = nullptr;
  if (!ValidInstallLocked(install, plan)) return false;
  auto intent = InstallIntentLocked(install);
  HANDLE candidate_engine = nullptr;
  if (!install.transient_only && !BeginPersistentInstall(intent, install.reset_provider, &candidate_engine))
    return false;
  if (!install.prepared && !TunnelInterfaceExists(install.interface_luid))
    return AbandonInstall(&candidate_engine);
  AppIds images;
  if (!LoadAppIdsLocked(install, plan, &images)) return AbandonInstall(&candidate_engine);

  if (!install.transient_only) {
    if ((plan.persistent_baseline && !AddBaseline(candidate_engine, install, plan, images)) ||
        Capture(Stage::transaction_commit, FwpmTransactionCommit0(candidate_engine)) != ERROR_SUCCESS)
      return AbandonInstall(&candidate_engine);
    protection_intent = std::move(intent);
    *installed_engine = candidate_engine;
    if (plan.boot_time_blocks)
      AddBootTimeForwardingBlocks(candidate_engine, fuzevpn_network_persistence::kSublayer);
  }
  if (!install.enable_transient) return true;

  HANDLE transient = nullptr;
  if (!BeginTransientInstall(&transient)) return false;
  if (!AddTransientFiltersLocked(transient, install, plan, images) ||
      Capture(Stage::transaction_commit, FwpmTransactionCommit0(transient)) != ERROR_SUCCESS)
    return AbandonInstall(&transient);
  *installed_transient = transient;
  if (plan.permit_ui && !api_bootstrap_hosts.empty()) {
    ui_permit_session = transient;
    ui_permit_path = images.ui_path;
    ui_permit_hosts = api_bootstrap_hosts;
  }
  return true;
}

void SwapProtectionLocked(HANDLE candidate_engine, HANDLE candidate_transient,
                          NetworkProtectionOwner owner,
                          const NetworkProtectionOptions& options,
                          bool prepared,
                          std::uint64_t tunnel_luid) {
  // The WFP transaction replaced all persistent objects atomically. Publish
  // local metadata only after commit; closing a query handle removes no rule.
  HANDLE previous_engine = engine_handle;
  HANDLE previous_transient = transient_engine_handle;
  engine_handle = candidate_engine;
  transient_engine_handle = candidate_transient;
  ++protection_generation;
  // A newly installed policy belongs to the account bound for it; only
  // RestoreNetworkProtection publishes an unowned one.
  unowned_retained = false;
  attempt_under_block.reset();
  if (prepared) {
    protection_lifecycle.ActivatePrepared(owner, options);
  } else {
    protection_lifecycle.ActivateTunnel(owner, options);
    protected_tunnel_luid = tunnel_luid;
  }
  CloseEngine(&previous_engine);
  CloseEngine(&previous_transient);
  tunnel_down_checks = 0;
  UpdateTunnelWatchLocked();
}

// Publishes a rebuilt dynamic session in place of the current one; the
// persistent part, the phase and the owner stay as they are.
void SwapTransientLocked(HANDLE candidate_transient) {
  HANDLE previous_transient = transient_engine_handle;
  transient_engine_handle = candidate_transient;
  ++protection_generation;
  CloseEngine(&previous_transient);
}

void SwapPersistentLocked(HANDLE candidate_engine) {
  HANDLE previous_engine = engine_handle;
  engine_handle = candidate_engine;
  ++protection_generation;
  CloseEngine(&previous_engine);
}

bool KeepIpv4OnlySessionLocked(HANDLE candidate_engine, NetworkProtectionOwner owner,
                               const NetworkProtectionOptions& options,
                               const fuzevpn_network_persistence::Intent& previous_intent) {
  if (!candidate_engine || !engine_handle || !transient_engine_handle ||
      !protection_lifecycle.options().ipv4_only || !options.ipv4_only) return false;
  if (!options.kill_switch && !previous_intent.kill_switch) {
    // Both persistent baselines are empty. Keep the previous attempt's live
    // dynamic policy and owner, including across protocol fallback.
    CloseEngine(&candidate_engine);
    protection_intent = previous_intent;
    return true;
  }
  if (options.kill_switch && previous_intent.kill_switch &&
      protection_lifecycle.IsActive(owner) &&
      fuzevpn::SameNetworkProtectionOptions(protection_lifecycle.options(), options)) {
    // The failed dynamic candidate never replaced the previous guard. Its
    // persistent baseline was committed already, so update the tracked IDs.
    SwapPersistentLocked(candidate_engine);
    return true;
  }
  return false;
}

void ArmSplitAddressWatch(DWORD delay_ms) {
  if (!split_address_watch.timer) return;
  ULARGE_INTEGER relative{};
  relative.QuadPart = static_cast<ULONGLONG>(-static_cast<LONGLONG>(delay_ms) * 10000);
  FILETIME due{relative.LowPart, relative.HighPart};
  SetThreadpoolTimer(split_address_watch.timer, &due, 0, 50);
}

VOID CALLBACK SplitAddressTick(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) {
  std::unique_lock<std::mutex> lock(protection_mutex, std::try_to_lock);
  if (!lock.owns_lock()) {
    ArmSplitAddressWatch(kSplitAddressRetryMs);
    return;
  }
  if (!split_addresses_changed.exchange(false)) return;
  auto& driver = fuzevpn::SplitTunnelDriverForNetworkProtection();
  if (driver.held()) driver.Refresh();
}

fuzevpn::SplitAppsState SplitAppsStateLocked() {
  using State = fuzevpn::SplitAppsState;
  const auto& split = protection_lifecycle.options().split;
  if (split.mode != fuzevpn::SplitTunnelMode::exclude || split.apps.empty()) return State::none;
  const auto& driver = fuzevpn::SplitTunnelDriverForNetworkProtection();
  if (driver.restart_required() || (!driver.held() && driver.sublayer_in_use())) return State::unknown;
  if (!driver.engaged()) return State::unavailable;
  return split.apps_incomplete ? State::partial : State::applied;
}

NetworkProtectionStatus ProtectionStatusLocked(NetworkProtectionOwner owner) {
  auto status = protection_lifecycle.Status(owner);
  if (status.active) status.apps = SplitAppsStateLocked();
  if (status.phase == NetworkProtectionStatus::Phase::tunnel && unrouted_ranges && unrouted_ranges->owner == owner)
    status.unrouted = unrouted_ranges->ranges;
  return status;
}

// Excluded applications follow the published policy. The driver engages
// once FuzeVPN's sublayer holds the policy: with the tunnel's addresses, or,
// while a kill-switch connection is prepared, a stand-in so that the excluded
// applications already bypass the block. Any other policy releases it. Never
// inside a FuzeVPN transaction: the driver opens its own WFP session.
void ApplySplitAppsLocked(const NetworkProtectionOptions& options, bool prepared,
                          std::uint64_t tunnel_luid) {
  auto& driver = fuzevpn::SplitTunnelDriverForNetworkProtection();
  const auto& split = options.split;
  const bool wanted = split.mode == fuzevpn::SplitTunnelMode::exclude && !split.app_devices.empty() &&
                      (prepared ? options.kill_switch : tunnel_luid != 0);
  if (!wanted) {
    driver.Release();
    return;
  }
  if (!split_address_watch.timer) {
    for (int attempt = 0; attempt < 2 && !split_address_watch.timer; ++attempt)
      split_address_watch.timer = CreateThreadpoolTimer(SplitAddressTick, nullptr, nullptr);
    if (!split_address_watch.timer) {
      driver.Release();
      return;
    }
    driver.SetAddressChangeHandler([] {
      split_addresses_changed = true;
      ArmSplitAddressWatch(kSplitAddressSettleMs);
    });
  }
  driver.Engage(split.app_devices, prepared ? 0 : tunnel_luid, !options.ipv4_only);
}

bool PrepareAfterTunnelLossLocked(NetworkProtectionOwner owner) {
  // Revoke the vanished adapter's exceptions without a gap in IPv6 blocking.
  // A failed transaction leaves the previous filters in place for the retry.
  const auto options = protection_lifecycle.options();
  HANDLE unused = nullptr;
  HANDLE prepared = nullptr;
  const auto previous = attempt_transport;
  if (options.stealth) attempt_transport = {};
  if (!InstallFiltersLocked({.prepared = true, .owner = owner, .options = options, .established = false,
                             .transient_only = true}, &unused, &prepared)) {
    attempt_transport = previous;
    return false;
  }
  SwapTransientLocked(prepared);
  protection_lifecycle.ActivatePrepared(owner, options);
  protected_tunnel_luid = 0;
  UpdateTunnelWatchLocked();
  ApplySplitAppsLocked(options, true, 0);
  return true;
}

// Rewrites the persistent part of a live tunnel policy so that its
// record names the owner as established, keeping the committed dynamic
// session (the tunnel's exceptions) as it is. Only called once those
// exceptions are committed: a promotion that fails before leaves the record
// pending. A failure here keeps the pending record (and the working tunnel):
// a restart then restores the block without an owner, never a lock.
bool RecordEstablishedLocked(NetworkProtectionOwner owner, const NetworkProtectionOptions& options,
                             NET_LUID interface_luid) {
  HANDLE candidate_engine = nullptr;
  HANDLE unused = nullptr;
  if (!InstallFiltersLocked({.prepared = false, .interface_luid = interface_luid, .owner = owner,
                             .options = options, .established = true, .enable_transient = false},
                            &candidate_engine, &unused)) return false;
  SwapPersistentLocked(candidate_engine);
  return true;
}

// The start of an attempt of `owner` (PrepareNetworkProtection): the
// endpoints the broker declared for this request, or else those of the last
// attempt of this owner that reached its tunnel (a cached reconnect, or the
// UI's prepareConnection ahead of its connect request).
bool BeginTransportAttemptLocked(NetworkProtectionOwner owner, const NetworkProtectionOptions& options) {
  unrouted_ranges.reset();
  // The initial stealth preparation has no transport exception. Even on
  // reconnect, only a new declaration can authorize a helper destination.
  if (options.stealth) {
    const bool valid = owner == NetworkProtectionOwner::wire_guard && !options.amneziawg &&
        (!pending_transport.declared || pending_transport.IsStealthRelay(options.ipv4_only));
    if (valid) attempt_transport = pending_transport;
    pending_transport = {};
    return valid;
  }
  if (pending_transport.Matches(owner, options.amneziawg)) {
    attempt_transport = pending_transport;
  } else if (established_transport.Matches(owner, options.amneziawg)) {
    attempt_transport = established_transport;
  } else if (!attempt_transport.Matches(owner, options.amneziawg)) {
    attempt_transport = {};
  }
  pending_transport = {};
  return true;
}

// Installs the prepared policy of an attempt whose transport is bound. It is
// rebuilt even when the owner/options are unchanged: candidate-first
// replacement preserves the active policy through each reconnect attempt.
bool InstallAttemptLocked(NetworkProtectionOwner owner, const NetworkProtectionOptions& options,
                          const TransportDeclaration& previous_transport, bool established) {
  HANDLE candidate_engine = nullptr;
  HANDLE candidate_transient = nullptr;
  const auto previous_intent = protection_intent;
  if (!InstallFiltersLocked({.prepared = true, .owner = owner, .options = options, .established = established},
                            &candidate_engine, &candidate_transient)) {
    if (KeepIpv4OnlySessionLocked(candidate_engine, owner, options, previous_intent) || !candidate_engine) {
      attempt_transport = previous_transport;
      return false;
    }
    SwapProtectionLocked(candidate_engine, nullptr, owner, options, true, 0);
    if (!options.kill_switch) CloseEngineLocked();
    else ApplySplitAppsLocked(options, true, 0);
    return false;
  }
  SwapProtectionLocked(candidate_engine, candidate_transient, owner, options, true, 0);
  ApplySplitAppsLocked(options, true, 0);
  return true;
}

// An attempt without the kill switch that finds a kill-switch block in place
// does not lift it, whatever its other settings: the block admits this attempt
// until its tunnel replaces it. Once restored, it has no transport or UI
// exception of its own. It keeps its owner, or stays unowned: this account armed
// no kill switch.
bool PrepareUnderBlockLocked(NetworkProtectionOwner owner, const NetworkProtectionOptions& options,
                             const TransportDeclaration& previous_transport) {
  auto retained = options;
  retained.kill_switch = true;
  retained.dns_protection = protection_intent.dns;
  retained.web_rtc_protection = protection_intent.web_rtc;
  retained.split = {};
  const bool unowned = unowned_retained;
  const bool installed = InstallAttemptLocked(owner, retained, previous_transport,
                                              protection_intent.established);
  unowned_retained = unowned;
  if (installed) attempt_under_block = options;
  return installed;
}

// Promotes the tunnel of `attempt_under_block`. An unverified one only joins
// the exceptions of the block. An established one replaces it: its dynamic
// policy is committed first and the block removed last, so that nothing passes
// in between and a failure at either step leaves the block to its attempt.
bool PromoteUnderBlockLocked(NetworkProtectionOwner owner, std::uint64_t tunnel_luid, bool establish) {
  const auto options = establish ? *attempt_under_block : protection_lifecycle.options();
  NET_LUID interface_luid{};
  interface_luid.Value = tunnel_luid;
  HANDLE candidate_engine = nullptr;
  HANDLE candidate_transient = nullptr;
  HANDLE unused = nullptr;
  if (!InstallFiltersLocked({.prepared = false, .interface_luid = interface_luid, .owner = owner,
                             .options = options, .established = true, .transient_only = true},
                            &unused, &candidate_transient)) return false;
  if (!establish) {
    SwapTransientLocked(candidate_transient);
    protection_lifecycle.ActivateTunnel(owner, options);
    protected_tunnel_luid = tunnel_luid;
    return true;
  }
  if (!InstallFiltersLocked({.prepared = false, .interface_luid = interface_luid, .owner = owner,
                             .options = options, .established = true, .enable_transient = false},
                            &candidate_engine, &unused)) {
    CloseEngine(&candidate_transient);
    return false;
  }
  SwapProtectionLocked(candidate_engine, candidate_transient, owner, options, false, tunnel_luid);
  ApplySplitAppsLocked(options, false, tunnel_luid);
  established_transport = attempt_transport.Matches(owner, options.amneziawg)
                              ? attempt_transport : TransportDeclaration{};
  return true;
}

}  // namespace

bool SetNetworkProtectionUser(const std::string& user, const std::string& session_user) {
  if (!CanManageNetworkProtection() || !fuzevpn_network_persistence::ValidUser(user)) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  // A live owner keeps its policy; an unowned retained block is anybody's.
  if (engine_handle && !unowned_retained && !protection_intent.user.empty() &&
      protection_intent.user != user) return false;
  protection_intent.user = user;
  protection_intent.session_user = session_user;
  return true;
}

bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                             const std::vector<std::string>& endpoints) {
  return DeclareNetworkProtectionEngineEndpoints(owner, endpoints, false);
}

bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                             const std::vector<std::string>& endpoints,
                                             bool amneziawg) {
  if (!CanManageNetworkProtection()) return false;
  std::vector<TransportEndpoint> parsed;
  const bool valid = ParseTransportEndpoints(endpoints, &parsed) &&
      (!amneziawg || IsAmneziaWgTransport(owner, parsed));
  std::lock_guard<std::mutex> lock(protection_mutex);
  // A refused list leaves nothing pending: the request's Prepare then binds
  // the last established endpoints, never an older declaration.
  pending_transport = valid ? TransportDeclaration{true, owner, amneziawg, std::move(parsed)}
                            : TransportDeclaration{};
  return valid;
}

bool DeclareStealthTransport(const std::string& address, std::uint16_t port) {
  if (!CanManageNetworkProtection()) return false;
  fuzevpn::IpPrefix host;
  const bool valid = port != 0 && address.find('/') == std::string::npos &&
      fuzevpn::ParseIpPrefix(address, &host) && fuzevpn::IsAllowedSplitTunnelPrefix(host) &&
      !fuzevpn::IpPrefixContains(fuzevpn::MakeIpPrefix("169.254.0.0/16"), host) &&
      !fuzevpn::IpPrefixContains(fuzevpn::MakeIpPrefix("fe80::/10"), host);
  std::lock_guard<std::mutex> lock(protection_mutex);
  pending_transport = {};
  if (valid)
    pending_transport = {true, NetworkProtectionOwner::wire_guard, false, {{false, host, port}}, true};
  return valid;
}

void WithdrawNetworkProtectionEngineEndpoints() {
  if (!CanManageNetworkProtection()) return;
  std::lock_guard<std::mutex> lock(protection_mutex);
  pending_transport = {};
  // A failed or cancelled attempt leaves the prepared protections in place
  // but no longer needs its relay. Rebuild only the dynamic session. During
  // a successful connection the tunnel still needs the exact same permit.
  constexpr auto owner = NetworkProtectionOwner::wire_guard;
  if (attempt_transport.stealth && !protection_lifecycle.IsTunnel(owner)) {
    if (transient_engine_handle && protection_lifecycle.options().stealth)
      PrepareAfterTunnelLossLocked(owner);
    else
      attempt_transport = {};
  }
}

bool ApplyNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                           const std::vector<std::string>& endpoints) {
  return ApplyNetworkProtectionEngineEndpoints(owner, endpoints, false);
}

bool ApplyNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                           const std::vector<std::string>& endpoints,
                                           bool amneziawg) {
  if (!CanManageNetworkProtection()) return false;
  std::vector<TransportEndpoint> parsed;
  if (!ParseTransportEndpoints(endpoints, &parsed) ||
      (amneziawg && !IsAmneziaWgTransport(owner, parsed))) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (engine_handle && protection_lifecycle.IsActive(owner) &&
      (protection_lifecycle.options().amneziawg != amneziawg ||
       protection_lifecycle.options().stealth)) return false;
  const auto previous = attempt_transport;
  attempt_transport = {true, owner, amneziawg, std::move(parsed)};
  // Nothing of this owner is live: the next installation of this attempt
  // (its promotion) uses the new set.
  if (!engine_handle || !transient_engine_handle || !protection_lifecycle.IsActive(owner)) return true;
  fuzevpn_network_failure::Clear();
  // Rebuild only the dynamic session of the active phase, unchanged but for
  // the transport. The persistent part is not touched, and the previous
  // session, with every exception it holds, stays published until the new one
  // is committed: a failure keeps both the previous endpoints and exceptions.
  const bool tunnel = protection_lifecycle.IsTunnel(owner);
  const auto options = protection_lifecycle.options();
  NET_LUID interface_luid{};
  interface_luid.Value = tunnel ? protected_tunnel_luid : 0;
  HANDLE unused = nullptr;
  HANDLE candidate_transient = nullptr;
  if (!InstallFiltersLocked({.prepared = !tunnel, .interface_luid = interface_luid, .owner = owner,
                             .options = options, .established = protection_intent.established,
                             .transient_only = true}, &unused, &candidate_transient)) {
    attempt_transport = previous;
    return false;
  }
  SwapTransientLocked(candidate_transient);
  // The tunnel of this attempt is up: a cached reconnect goes to the same set.
  if (tunnel) established_transport = attempt_transport;
  return true;
}

bool IsRetainedNetworkProtectionUnowned() {
  if (!CanManageNetworkProtection()) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  return engine_handle != nullptr && unowned_retained && VerifyFiltersLocked();
}

bool IsNetworkProtectionUser(const std::string& user) {
  if (!CanManageNetworkProtection() || !fuzevpn_network_persistence::ValidUser(user)) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  return engine_handle != nullptr && !unowned_retained && protection_intent.user == user;
}

bool RestoreNetworkProtection(std::string* recovered_user, std::string* recovered_session_user) {
  if (!recovered_user || !CanManageNetworkProtection()) return false;
  recovered_user->clear();
  if (recovered_session_user) recovered_session_user->clear();
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (engine_handle || transient_engine_handle) return false;
  // A driver an earlier FuzeVPN process engaged still holds filters in the
  // sublayer: reset it before the policy is rebuilt. One that cannot be
  // reset, or that another process still holds, leaves the sublayer in use:
  // the policy is rebuilt around it rather than failing the service start.
  auto& split_driver = fuzevpn::SplitTunnelDriverForNetworkProtection();
  split_driver.ReleaseOrphan();
  HANDLE query = nullptr;
  if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &query) != ERROR_SUCCESS) return false;
  fuzevpn_network_persistence::Intent intent;
  bool present = false;
  const DWORD status = fuzevpn_network_persistence::Read(query, &intent, &present);
  CloseEngine(&query);
  if (status != ERROR_SUCCESS) return false;
  if (!present) return true;
  if (!intent.kill_switch) {
    // Only builds up to 1.3.1 persisted a policy without the kill switch: its
    // DNS, UDP and IPv6 blocks outlived the dynamic tunnel exception and cut
    // the network after a reboot or a crash. No tunnel of this process exists
    // yet and the user declined fail-closed protection, so nothing is kept.
    // Called under the machine runtime lock, before any request is accepted;
    // a failed removal keeps the policy and fails startup as before.
    return fuzevpn_network_persistence::RemoveForMaintenance(split_driver.sublayer_in_use()) ==
           ERROR_SUCCESS;
  }
  protection_intent = intent;
  const auto options = IntentOptions(intent);
  const auto owner = IntentOwner(intent);
  HANDLE restored = nullptr;
  // Never trust a tunnel LUID left by an earlier process or boot. Revoke its
  // exception before stopping orphaned tunnels or accepting frontend requests.
  HANDLE transient = nullptr;
  if (!InstallFiltersLocked({.prepared = true, .owner = owner, .options = options,
                             .established = intent.established, .enable_transient = false,
                             .reset_provider = true}, &restored, &transient)) return false;
  SwapProtectionLocked(restored, transient, owner, options, true, 0);
  protected_tunnel_luid = 0;
  // An attempt that never reached its tunnel left no owner. Its
  // fail-closed block stays (kill switch), but locks no account out: any
  // account may stop or replace it. Only an established policy brings its
  // owner back.
  unowned_retained = !intent.established;
  *recovered_user = intent.established ? intent.user : std::string();
  if (recovered_session_user) *recovered_session_user = intent.session_user;
  return true;
}

bool PrepareNetworkProtectionForInternalStop() {
  std::lock_guard<std::mutex> lock(protection_mutex);
  // The tunnels stop: their excluded applications go with them. A retained
  // kill switch blocks them like any other application until a tunnel is up.
  fuzevpn::SplitTunnelDriverForNetworkProtection().Release();
  if (!engine_handle) return true;
  // Without the kill switch nothing is retained: the confinement stays while
  // the tunnels are stopped and vanishes with this process's dynamic session.
  if (!protection_intent.kill_switch) return true;
  const auto owner = IntentOwner(protection_intent);
  const bool retained = !transient_engine_handle &&
      protection_lifecycle.Status(owner).phase == NetworkProtectionStatus::Phase::prepared;
  if (retained && VerifyFiltersLocked()) return true;
  // A retained block that no longer verifies (BFE restarted, a filter removed
  // by another tool) is installed again, provider included as after a restart:
  // it could never verify by waiting, and the service would never stop.
  const auto options = IntentOptions(protection_intent);
  HANDLE prepared = nullptr;
  HANDLE transient = nullptr;
  // A retention, not a new attempt: the policy keeps its established state
  // and, for a restored pending block, its absence of owner.
  const bool unowned = unowned_retained;
  if (!InstallFiltersLocked({.prepared = true, .owner = owner, .options = options,
                             .established = protection_intent.established, .enable_transient = false,
                             .reset_provider = retained}, &prepared, &transient)) return false;
  SwapProtectionLocked(prepared, transient, owner, options, true, 0);
  protected_tunnel_luid = 0;
  unowned_retained = unowned;
  return true;
}

ScopedNetworkProtectionRetention::ScopedNetworkProtectionRetention() { ++internal_stop_depth; }
ScopedNetworkProtectionRetention::~ScopedNetworkProtectionRetention() { --internal_stop_depth; }

bool SetAuthenticatedBrokerUiPath(std::wstring path) {
  if (!CanManageNetworkProtection() || IsVpnServiceRuntime() ||
      !fuzevpn_installation::IsCanonicalLocalAbsolutePath(path) ||
      !fuzevpn_installation::SamePath(std::filesystem::path(path).filename().wstring(),
                                     kUiExecutableName)) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (engine_handle != nullptr) return false;
  authenticated_broker_ui_path = std::move(path);
  return true;
}

void ClearAuthenticatedBrokerUiPath() {
  std::lock_guard<std::mutex> lock(protection_mutex);
  // Do not invalidate the pinning contract while its path is still permitted.
  if (engine_handle == nullptr) authenticated_broker_ui_path.clear();
}

bool PrepareNetworkProtection(NetworkProtectionOwner owner,
                              const NetworkProtectionOptions& options) {
  fuzevpn_network_failure::Clear();
  if (!options.kill_switch && !options.amneziawg && !options.ipv4_only) {
    // Nothing protects a connection attempt without the kill switch. The
    // attempt replaces the tunnel a previous kill-switch-off policy of this
    // owner confined; release that policy rather than leave its confinement
    // blocking every connection while no tunnel carries it.
    if (!CanManageNetworkProtection()) return !options.stealth;
    std::lock_guard<std::mutex> lock(protection_mutex);
    // Its promotion installs the transport of this attempt.
    const auto previous_transport = attempt_transport;
    if (!BeginTransportAttemptLocked(owner, options)) return false;
    if (engine_handle && protection_intent.kill_switch)
      return PrepareUnderBlockLocked(owner, options, previous_transport);
    if (engine_handle && protection_lifecycle.IsActive(owner)) return CloseEngineLocked();
    return true;
  }
  // The Flutter process is never allowed to own WFP state. In production the
  // persistent VPN service owns the policy, so UI termination cannot
  // remove the kill switch. The elevated broker is retained only for unsigned
  // local development builds.
  if (!CanManageNetworkProtection()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(protection_mutex);
  // This attempt admits the transport its request declared.
  const auto previous_transport = attempt_transport;
  // The attempt belongs to the account the broker bound for this request,
  // even though that account is persisted only once the tunnel is up.
  if (!fuzevpn_network_persistence::ValidUser(protection_intent.user)) return false;
  if (!BeginTransportAttemptLocked(owner, options)) return false;
  if (!options.kill_switch && engine_handle && protection_intent.kill_switch)
    return PrepareUnderBlockLocked(owner, options, previous_transport);

  // A connection attempt never makes its owner durable; its
  // persisted record names no account until PromoteNetworkProtection.
  return InstallAttemptLocked(owner, options, previous_transport, false);
}

bool PromoteNetworkProtection(NetworkProtectionOwner owner,
                              std::uint64_t tunnel_interface_luid,
                              const NetworkProtectionOptions& options) {
  return PromoteNetworkProtection(owner, tunnel_interface_luid, options, true);
}

bool PromoteNetworkProtection(NetworkProtectionOwner owner,
                              std::uint64_t tunnel_interface_luid,
                              const NetworkProtectionOptions& options,
                              bool establish) {
  fuzevpn_network_failure::Clear();
  if (!CanManageNetworkProtection()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (options.stealth != attempt_transport.stealth ||
      (options.stealth && !attempt_transport.IsStealthRelay(options.ipv4_only))) return false;
  if (options.amneziawg && (!attempt_transport.Matches(owner, true) ||
      !IsAmneziaWgTransport(owner, attempt_transport.endpoints))) return false;
  if ((engine_handle == nullptr || !VerifyFiltersLocked()) &&
      (options.kill_switch || options.amneziawg || options.ipv4_only)) {
    return false;
  }
  if (options.ipv4_only && !transient_engine_handle) return false;
  if (attempt_under_block && protection_lifecycle.IsActive(owner) &&
      fuzevpn::SameNetworkProtectionOptions(*attempt_under_block, options))
    return PromoteUnderBlockLocked(owner, tunnel_interface_luid, establish);
  if (!protection_lifecycle.CanPromote(owner, options)) {
    return false;
  }

  NET_LUID interface_luid{};
  interface_luid.Value = tunnel_interface_luid;
  HANDLE candidate_engine = nullptr;
  HANDLE candidate_transient = nullptr;
  // The record keeps its current state through this installation.
  // A pending attempt names its owner as established only once the tunnel's
  // exceptions are committed (RecordEstablishedLocked below), so a promotion
  // that fails half-way never leaves a durable owner without a tunnel.
  const auto previous_intent = protection_intent;
  const bool was_established = previous_intent.established;
  if (!InstallFiltersLocked({.prepared = false, .interface_luid = interface_luid, .owner = owner,
                             .options = options, .established = was_established},
                            &candidate_engine, &candidate_transient)) {
    if (KeepIpv4OnlySessionLocked(candidate_engine, owner, options, previous_intent)) return false;
    if (candidate_engine && options.amneziawg && !options.kill_switch) {
      // The old dynamic preparation is still enforcing confinement. Keep it
      // until the unverified adapter has stopped, then let its owner release it.
      CloseEngine(&candidate_engine);
    } else if (candidate_engine) {
      SwapProtectionLocked(candidate_engine, nullptr, owner, options, true, 0);
      // Without the kill switch the committed persistent part is empty and
      // enforces nothing; do not publish it as a retained policy.
      if (!options.kill_switch) CloseEngineLocked();
      else ApplySplitAppsLocked(options, true, 0);
    }
    return false;
  }

  SwapProtectionLocked(candidate_engine, candidate_transient, owner, options, false,
                       tunnel_interface_luid);
  ApplySplitAppsLocked(options, false, tunnel_interface_luid);
  if (!establish) return true;
  // A cached reconnect of this owner goes back to this attempt's endpoints.
  established_transport = attempt_transport.Matches(owner, options.amneziawg)
                              ? attempt_transport : TransportDeclaration{};
  // Tunnel-up: from here on the owner survives a restart. Without the kill
  // switch nothing is persisted. A failed rewrite keeps the pending record
  // and the working tunnel; it is not this promotion's failure.
  if (was_established) return true;
  if (!options.kill_switch || !RecordEstablishedLocked(owner, options, interface_luid)) {
    protection_intent.established = !options.kill_switch;
    fuzevpn_network_failure::Clear();
  }
  return true;
}

bool ConfirmAmneziaWgNetworkProtection(std::uint64_t tunnel_interface_luid) {
  if (!CanManageNetworkProtection()) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  const auto owner = NetworkProtectionOwner::wire_guard;
  if (tunnel_interface_luid == 0 || tunnel_interface_luid != protected_tunnel_luid ||
      !protection_intent.amneziawg || !protection_lifecycle.IsTunnel(owner) ||
      !engine_handle || !transient_engine_handle || !VerifyFiltersLocked() ||
      !attempt_transport.Matches(owner, true)) return false;
  if (attempt_under_block) return PromoteUnderBlockLocked(owner, tunnel_interface_luid, true);
  established_transport = attempt_transport;
  if (protection_intent.kill_switch && !protection_intent.established) {
    NET_LUID luid{};
    luid.Value = tunnel_interface_luid;
    if (!RecordEstablishedLocked(owner, protection_lifecycle.options(), luid))
      fuzevpn_network_failure::Clear();
  }
  if (!protection_intent.kill_switch) protection_intent.established = true;
  return true;
}

void SetSplitTunnelUnroutedRanges(NetworkProtectionOwner owner, std::vector<fuzevpn::IpPrefix> ranges) {
  std::lock_guard<std::mutex> lock(protection_mutex);
  unrouted_ranges = UnroutedRanges{owner, std::move(ranges)};
}

bool DisableNetworkProtection(NetworkProtectionOwner owner) {
  if (!CanManageNetworkProtection()) {
    return false;
  }
  if (internal_stop_depth != 0) return true;
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (protection_lifecycle.IsActive(owner)) {
    if (!CloseEngineLocked()) return false;
    if (owner == NetworkProtectionOwner::wire_guard && attempt_transport.stealth)
      attempt_transport = {};
  }
  return true;
}

bool AddSplitTunnelDomainAddresses(const fuzevpn::SplitTunnelPolicy& policy,
                                   const std::vector<fuzevpn::IpPrefix>& addresses) {
  if (!CanManageNetworkProtection() || policy.domains.empty()) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (!fuzevpn::SameSplitTunnelPolicy(split_domain_policy, policy)) {
    split_domain_policy = policy;
    split_domain_addresses.clear();
  }
  std::vector<fuzevpn::IpPrefix> added;
  for (const auto& address : addresses) {
    const auto known = [&](const fuzevpn::IpPrefix& kept) {
      return fuzevpn::SameIpPrefix(kept, address);
    };
    if (std::none_of(split_domain_addresses.begin(), split_domain_addresses.end(), known) &&
        std::none_of(added.begin(), added.end(), known))
      added.push_back(address);
  }
  if (added.empty()) return true;
  // Only a live dynamic session built for this very policy takes them now;
  // otherwise the next one built for it does.
  const auto& active = protection_lifecycle.options();
  if (transient_engine_handle && protection_lifecycle.Status(IntentOwner(protection_intent)).active &&
      fuzevpn::SameSplitTunnelPolicy(active.split, policy)) {
    auto& ids = installed_filter_ids[transient_engine_handle];
    const std::size_t previous = ids.size();
    const std::size_t previous_addresses = split_domain_filters[transient_engine_handle].size();
    if (Capture(Stage::transaction_begin, FwpmTransactionBegin0(transient_engine_handle, 0)) !=
        ERROR_SUCCESS) return false;
    const auto not_loopback = FlagsNoneSetCondition(FWP_CONDITION_FLAG_IS_LOOPBACK);
    if (!AddSplitTunnelDomainFilters(transient_engine_handle, fuzevpn_network_persistence::kSublayer,
                                     active, added, not_loopback) ||
        Capture(Stage::transaction_commit, FwpmTransactionCommit0(transient_engine_handle)) !=
            ERROR_SUCCESS) {
      FwpmTransactionAbort0(transient_engine_handle);
      // Aborted filters never existed: keep verification to committed ones.
      installed_filter_ids[transient_engine_handle].resize(previous);
      split_domain_filters[transient_engine_handle].resize(previous_addresses);
      return false;
    }
    ++protection_generation;
  }
  split_domain_addresses.insert(split_domain_addresses.end(), added.begin(), added.end());
  return true;
}

bool RemoveSplitTunnelDomainAddresses(const fuzevpn::SplitTunnelPolicy& policy,
                                      const std::vector<fuzevpn::IpPrefix>& addresses) {
  if (!CanManageNetworkProtection()) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (!fuzevpn::SameSplitTunnelPolicy(split_domain_policy, policy)) return true;
  const auto forgotten = [&](const fuzevpn::IpPrefix& kept) {
    return std::any_of(addresses.begin(), addresses.end(), [&](const fuzevpn::IpPrefix& address) {
      return fuzevpn::SameIpPrefix(kept, address);
    });
  };
  const auto session = split_domain_filters.find(transient_engine_handle);
  if (transient_engine_handle && session != split_domain_filters.end()) {
    std::set<UINT64> removed;
    for (const auto& filters : session->second)
      if (forgotten(filters.address)) removed.insert(filters.ids.begin(), filters.ids.end());
    if (!removed.empty()) {
      if (FwpmTransactionBegin0(transient_engine_handle, 0) != ERROR_SUCCESS) return false;
      const bool deleted = std::all_of(removed.begin(), removed.end(), [](UINT64 id) {
        return FwpmFilterDeleteById0(transient_engine_handle, id) == ERROR_SUCCESS;
      });
      if (!deleted || FwpmTransactionCommit0(transient_engine_handle) != ERROR_SUCCESS) {
        FwpmTransactionAbort0(transient_engine_handle);
        return false;
      }
      auto& ids = installed_filter_ids[transient_engine_handle];
      ids.erase(std::remove_if(ids.begin(), ids.end(),
                               [&](UINT64 id) { return removed.count(id) != 0; }), ids.end());
      auto& kept = session->second;
      kept.erase(std::remove_if(kept.begin(), kept.end(), [&](const SplitDomainFilters& filters) {
        return forgotten(filters.address);
      }), kept.end());
      ++protection_generation;
    }
  }
  split_domain_addresses.erase(
      std::remove_if(split_domain_addresses.begin(), split_domain_addresses.end(), forgotten),
      split_domain_addresses.end());
  return true;
}

void ClearSplitTunnelDomainAddresses() {
  std::lock_guard<std::mutex> lock(protection_mutex);
  split_domain_policy = {};
  split_domain_addresses.clear();
}

fuzevpn::SplitAppsState GetSplitTunnelAppsState() {
  std::lock_guard<std::mutex> lock(protection_mutex);
  return SplitAppsStateLocked();
}

bool IsNetworkProtectionActive(NetworkProtectionOwner owner) {
  if (!CanManageNetworkProtection()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(protection_mutex);
  ReleaseVanishedTunnelLocked(false);
  return engine_handle != nullptr &&
         protection_lifecycle.IsActive(owner) && VerifyFiltersLocked();
}

bool IsTunnelNetworkProtectionActive(NetworkProtectionOwner owner) {
  if (!CanManageNetworkProtection()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(protection_mutex);
  ReleaseVanishedTunnelLocked(false);
  return engine_handle != nullptr &&
         protection_lifecycle.IsTunnel(owner) && VerifyFiltersLocked();
}

NetworkProtectionStatus GetNetworkProtectionStatus(NetworkProtectionOwner owner) {
  if (!CanManageNetworkProtection()) return {};
  std::lock_guard<std::mutex> lock(protection_mutex);
  ReleaseVanishedTunnelLocked(false);
  return engine_handle && VerifyFiltersLocked() ? ProtectionStatusLocked(owner)
                        : NetworkProtectionStatus{};
}

bool IsNetworkProtectionStateKnown() {
  std::lock_guard<std::mutex> lock(protection_mutex);
  ReleaseVanishedTunnelLocked(false);
  return VerifyFiltersLocked();
}

bool IsAmneziaWgNetworkProtection() {
  if (!CanManageNetworkProtection()) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  ReleaseVanishedTunnelLocked(false);
  return engine_handle && protection_intent.amneziawg && VerifyFiltersLocked();
}

bool IsStealthNetworkProtection() {
  if (!CanManageNetworkProtection()) return false;
  std::lock_guard<std::mutex> lock(protection_mutex);
  ReleaseVanishedTunnelLocked(false);
  return engine_handle && protection_lifecycle.options().stealth && VerifyFiltersLocked();
}

bool IsNetworkProtectionObservationCurrent(const NetworkProtectionObservation& observation) {
  std::unique_lock<std::mutex> lock(protection_mutex, std::try_to_lock);
  return lock.owns_lock() && observation.generation != 0 &&
         observation.generation == protection_generation;
}

NetworkProtectionObservation ObserveNetworkProtection() {
  NetworkProtectionObservation observation;
  if (!CanManageNetworkProtection()) return observation;
  std::vector<UINT64> identifiers;
  {
    std::unique_lock<std::mutex> lock(protection_mutex, std::try_to_lock);
    if (!lock.owns_lock()) return observation;
    observation.generation = protection_generation;
    if (engine_handle == nullptr) {
      observation.known = true;
      return observation;
    }
    if (!PolicyFiltersPresentLocked()) return observation;
    const auto found = installed_filter_ids.find(engine_handle);
    if (found != installed_filter_ids.end()) identifiers = found->second;
    if (transient_engine_handle) {
      const auto transient = installed_filter_ids.find(transient_engine_handle);
      if (transient == installed_filter_ids.end()) return observation;
      identifiers.insert(identifiers.end(), transient->second.begin(), transient->second.end());
    }
    observation.wireguard = ProtectionStatusLocked(NetworkProtectionOwner::wire_guard);
    observation.openvpn = ProtectionStatusLocked(NetworkProtectionOwner::open_vpn);
  }
  // Never borrow engine_handle: disconnect can close the owning dynamic
  // session concurrently. This session performs only read operations.
  struct QuerySession {
    HANDLE handle = nullptr;
    ~QuerySession() { if (handle) FwpmEngineClose0(handle); }
  } query;
  if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &query.handle) != ERROR_SUCCESS)
    return observation;
  if (!fuzevpn_network_persistence::ProviderEnforced(query.handle)) return observation;
  for (const UINT64 id : identifiers) {
    if (!IsNetworkProtectionObservationCurrent(observation) || !FilterEnforced(query.handle, id, true))
      return observation;
  }
  observation.known = IsNetworkProtectionObservationCurrent(observation);
  return observation;
}

std::uint64_t NetworkProtectionBootstrapTunnelLuid(bool* ipv4_only) {
  std::lock_guard<std::mutex> lock(protection_mutex);
  if (ipv4_only) *ipv4_only = engine_handle && protection_lifecycle.options().ipv4_only;
  return VerifyFiltersLocked() ? protected_tunnel_luid : 0;
}

PersistedNetworkProtection ReadPersistedNetworkProtection(
    NetworkProtectionOwner* owner, bool* kill_switch, std::string* user) {
  return ReadPersistedNetworkProtection(owner, kill_switch, user, nullptr);
}

PersistedNetworkProtection ReadPersistedNetworkProtection(
    NetworkProtectionOwner* owner, bool* kill_switch, std::string* user,
    bool* amneziawg) {
  // Deliberately independent of CanManageNetworkProtection(), protection_mutex
  // and this process's own sessions: the caller is the unprivileged UI with no
  // runtime to ask. The intent filter's descriptor grants read access to every
  // account (network_protection_persistence.h); nothing here can write.
  // The UI calls this on its platform thread, several times per status poll:
  // bound the wait for BFE's transaction lock instead of inheriting the engine
  // default. A timeout is reported as unknown and the next poll reads again.
  constexpr UINT32 kLockWaitMs = 1000;
  FWPM_SESSION0 session{};
  session.txnWaitTimeoutInMSec = kLockWaitMs;
  HANDLE query = nullptr;
  DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &query);
  fuzevpn_network_persistence::Intent intent;
  bool present = false;
  if (status == ERROR_SUCCESS) {
    status = fuzevpn_network_persistence::Read(query, &intent, &present);
    // Not CloseEngine(): this session never entered the policy bookkeeping.
    FwpmEngineClose0(query);
  }
  if (status != ERROR_SUCCESS) {
    // Engine unavailable, access denied, lock timeout, or an intent this build
    // cannot decode. Something may be enforced: never answer absent.
    SetLastError(status);
    return PersistedNetworkProtection::unknown;
  }
  if (!present) return PersistedNetworkProtection::absent;
  std::string releasing_account = intent.user;
  if (user && !intent.established) {
    // A block left by an attempt that never reached its tunnel has
    // no owner; the restored runtime lets any account release it, so the
    // calling account is the one allowed to.
    status = CurrentProcessAccount(&releasing_account);
    if (status != ERROR_SUCCESS) {
      SetLastError(status);
      return PersistedNetworkProtection::unknown;
    }
  }
  if (owner) *owner = IntentOwner(intent);
  if (kill_switch) *kill_switch = intent.kill_switch;
  if (amneziawg) *amneziawg = intent.amneziawg;
  if (user) *user = std::move(releasing_account);
  return PersistedNetworkProtection::present;
}

bool RecordNetworkProtectionApiAddresses(const std::vector<std::string>& addresses,
                                         std::vector<std::string>* permitted) {
  if (permitted) *permitted = addresses;
  if (!CanManageNetworkProtection()) return false;
  std::vector<fuzevpn::IpPrefix> resolved;
  for (const auto& host : fuzevpn::SplitTunnelHostPrefixes(addresses))
    if (fuzevpn::IsAllowedSplitTunnelPrefix(host)) resolved.push_back(host);
  std::lock_guard<std::mutex> lock(protection_mutex);
  for (const auto& host : resolved) {
    const auto known = std::find_if(api_bootstrap_hosts.begin(), api_bootstrap_hosts.end(),
        [&](const fuzevpn::IpPrefix& value) { return fuzevpn::SameIpPrefix(value, host); });
    if (known != api_bootstrap_hosts.end()) api_bootstrap_hosts.erase(known);
    api_bootstrap_hosts.push_back(host);
  }
  while (api_bootstrap_hosts.size() > kMaxApiBootstrapHosts)
    api_bootstrap_hosts.erase(api_bootstrap_hosts.begin());
  // A generic exception (installed before any address was known) is already
  // wider; a tunnel-phase policy has no UI exception at all. The next
  // preparation uses the recorded set.
  if (ui_permit_session == nullptr || ui_permit_session != transient_engine_handle) return true;
  const auto admitted = [](const fuzevpn::IpPrefix& host) {
    return std::any_of(ui_permit_hosts.begin(), ui_permit_hosts.end(),
                       [&](const fuzevpn::IpPrefix& value) { return fuzevpn::SameIpPrefix(value, host); });
  };
  std::vector<fuzevpn::IpPrefix> added;
  for (const auto& host : resolved) {
    if (admitted(host) || std::any_of(added.begin(), added.end(), [&](const fuzevpn::IpPrefix& value) {
          return fuzevpn::SameIpPrefix(value, host);
        })) continue;
    added.push_back(host);
  }
  // Extend, never narrow, the live exception: the UI may still connect to an
  // address it obtained a moment earlier. Failure leaves it unchanged.
  const auto extend = [&]() {
    if (added.empty()) return true;
    if (ui_permit_hosts.size() + added.size() > kMaxApiBootstrapHosts) return false;
    FWP_BYTE_BLOB* raw_ui_app_id = nullptr;
    if (FwpmGetAppIdFromFileName0(ui_permit_path.c_str(), &raw_ui_app_id) != ERROR_SUCCESS) return false;
    AppId ui_app_id(raw_ui_app_id);
    HANDLE session = transient_engine_handle;
    if (FwpmTransactionBegin0(session, 0) != ERROR_SUCCESS) return false;
    auto& identifiers = installed_filter_ids[session];
    const auto committed = identifiers.size();
    if (!AddUiPermits(session, fuzevpn_network_persistence::kSublayer, ui_app_id.get(), added) ||
        FwpmTransactionCommit0(session) != ERROR_SUCCESS) {
      FwpmTransactionAbort0(session);
      identifiers.resize(committed);
      return false;
    }
    ui_permit_hosts.insert(ui_permit_hosts.end(), added.begin(), added.end());
    return true;
  };
  const bool extended = extend();
  if (permitted) {
    // Only what the live exception admits: an address handed to the UI
    // beyond it would fail without a clear diagnostic.
    permitted->clear();
    for (const auto& address : addresses) {
      const auto host = fuzevpn::SplitTunnelHostPrefixes({address});
      if (!host.empty() && admitted(host.front())) permitted->push_back(address);
    }
  }
  return extended;
}
