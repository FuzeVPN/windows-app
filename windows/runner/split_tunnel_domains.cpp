// SPDX-License-Identifier: MPL-2.0
#include "split_tunnel_domains.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

// Crash recovery shares the OpenVPN runtime's volatile route journal and
// process-identity probe: a later runtime removes the routes of a dead owner.
// The journal judges that owner through the same hook as the OpenVPN engine
// (openvpn_dco_reclaim.h), and refuses to compile without it.
#include "openvpn_dco_reclaim.h"
#define FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE(pid, created) \
  ::fuzevpn::OpenVpnJournalOwnerGone(pid, created)
#include <openvpn/win/fuze_network_journal.hpp>
#undef FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE

#include "network_protection.h"
#include "privileged_broker.h"
#include "split_tunnel_dns.h"
#include "split_tunnel_domain_diagnostics.h"
#include "split_tunnel_domain_state.h"
#include "split_tunnel_sockets.h"

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

namespace fuzevpn {
namespace {

// Dedicated loopback address: no other resolver listens there, and a port
// already held by another process fails the exclusive bind instead of
// receiving these names.
constexpr wchar_t kRulePrefix[] = L"FuzeVPNSplitDomainV1-";
constexpr wchar_t kPolicyNrptKey[] =
    L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
constexpr wchar_t kLocalNrptKey[] =
    L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";

constexpr std::size_t kMaxLearnedAddresses = 1024;
constexpr DWORD kUpstreamUdpTimeoutMs = 2000;
constexpr DWORD kUpstreamTcpTimeoutMs = 4000;
constexpr DWORD kUpstreamTotalTimeoutMs = 8000;
constexpr DWORD kClientTcpTimeoutMs = 10000;
constexpr int kMaxWorkers = 64;
constexpr std::size_t kMaxTcpClients = 16;
constexpr DWORD kResyncDelayMs = 1500;

using split_dns::Read16;
using split_dns::Write16;

const char* ModeName(SplitTunnelMode mode) {
  switch (mode) {
    case SplitTunnelMode::exclude: return "exclude";
    case SplitTunnelMode::include: return "include";
    case SplitTunnelMode::off: return "off";
  }
  return "unknown";
}

class ResolverDiagnostic {
 public:
  explicit ResolverDiagnostic(NetworkProtectionOwner owner) : owner_(owner) {}

  explicit ResolverDiagnostic(const SplitTunnelDomainSession& session)
      : owner_(session.owner), mode_(session.policy.mode),
        domain_count_(session.policy.domains.size()) {}

  void Record(const char* event, const char* reason = nullptr) const noexcept {
    try {
      SYSTEMTIME now{};
      GetSystemTime(&now);
      std::string line = FormatNativeDiagnosticTimestamp(now) +
                         " area=split_tunnel_domains event=" + event;
      line += owner_ == NetworkProtectionOwner::open_vpn ? " owner=openvpn" : " owner=wireguard";
      if (mode_)
        line += std::string(" mode=") + ModeName(*mode_) + " domain_count=" + std::to_string(domain_count_);
      if (reason) line += std::string(" reason=") + reason;
      SplitTunnelDomainDiagnostics::Record(line + "\r\n");
    } catch (...) {
      // Logging is best effort. Never interrupt the resolver lifecycle.
    }
  }

 private:
  NetworkProtectionOwner owner_;
  std::optional<SplitTunnelMode> mode_;
  std::size_t domain_count_ = 0;
};

struct SocketCloser {
  SOCKET socket;
  ~SocketCloser() {
    if (socket != INVALID_SOCKET) closesocket(socket);
  }
};

int SockaddrSize(const SOCKADDR_INET& address) {
  return address.si_family == AF_INET6 ? static_cast<int>(sizeof(SOCKADDR_IN6))
                                       : static_cast<int>(sizeof(SOCKADDR_IN));
}

void SetPrefixAddress(const IpPrefix& prefix, SOCKADDR_INET* address) {
  *address = {};
  if (prefix.ipv6) {
    address->Ipv6.sin6_family = AF_INET6;
    std::memcpy(&address->Ipv6.sin6_addr, prefix.bytes.data(), 16);
  } else {
    address->Ipv4.sin_family = AF_INET;
    std::memcpy(&address->Ipv4.sin_addr, prefix.bytes.data(), 4);
  }
}

std::optional<IpPrefix> PrefixFromRow(const IP_ADDRESS_PREFIX& value) {
  IpPrefix prefix;
  if (value.Prefix.si_family == AF_INET) {
    if (value.PrefixLength > 32) return std::nullopt;
    std::memcpy(prefix.bytes.data(), &value.Prefix.Ipv4.sin_addr, 4);
  } else if (value.Prefix.si_family == AF_INET6) {
    if (value.PrefixLength > 128) return std::nullopt;
    prefix.ipv6 = true;
    std::memcpy(prefix.bytes.data(), &value.Prefix.Ipv6.sin6_addr, 16);
  } else {
    return std::nullopt;
  }
  prefix.length = value.PrefixLength;
  return prefix;
}

bool SameAddress(const SOCKADDR_INET& left, const SOCKADDR_INET& right) {
  if (left.si_family != right.si_family) return false;
  if (left.si_family == AF_INET)
    return std::memcmp(&left.Ipv4.sin_addr, &right.Ipv4.sin_addr, 4) == 0;
  return std::memcmp(&left.Ipv6.sin6_addr, &right.Ipv6.sin6_addr, 16) == 0;
}

bool SameRoute(const MIB_IPFORWARD_ROW2& left, const MIB_IPFORWARD_ROW2& right) {
  return left.InterfaceLuid.Value == right.InterfaceLuid.Value &&
         left.DestinationPrefix.PrefixLength == right.DestinationPrefix.PrefixLength &&
         SameAddress(left.DestinationPrefix.Prefix, right.DestinationPrefix.Prefix) &&
         SameAddress(left.NextHop, right.NextHop);
}

MIB_IPFORWARD_ROW2 HostRoute(const IpPrefix& address, NET_LUID interface_luid,
                             const SOCKADDR_INET* next_hop) {
  MIB_IPFORWARD_ROW2 row;
  InitializeIpForwardEntry(&row);
  row.InterfaceLuid = interface_luid;
  SetPrefixAddress(address, &row.DestinationPrefix.Prefix);
  row.DestinationPrefix.PrefixLength = static_cast<UINT8>(address.ipv6 ? 128 : 32);
  if (next_hop) row.NextHop = *next_hop;
  else row.NextHop.si_family = address.ipv6 ? AF_INET6 : AF_INET;
  row.Metric = 0;
  row.Protocol = MIB_IPPROTO_NETMGMT;
  return row;
}

bool RandomId(std::uint16_t* id) {
  return BCRYPT_SUCCESS(BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(id), sizeof(*id),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

bool WaitSocket(SOCKET socket, SHORT events, std::uint64_t deadline) {
  const auto now = GetTickCount64();
  if (now >= deadline) return false;
  WSAPOLLFD poll{};
  poll.fd = socket;
  poll.events = events;
  return WSAPoll(&poll, 1, static_cast<INT>(deadline - now)) == 1 && (poll.revents & events) != 0;
}

// Upstream TCP is nonblocking, with one budget for the entire framed exchange.
// Local clients keep their blocking sockets and separate per-call timeouts.
bool SendAll(SOCKET socket, const std::uint8_t* bytes, std::size_t size, std::uint64_t deadline = 0) {
  while (size > 0) {
    if (deadline && !WaitSocket(socket, POLLWRNORM, deadline)) return false;
    const int sent = send(socket, reinterpret_cast<const char*>(bytes),
                          static_cast<int>(std::min<std::size_t>(size, 65535)), 0);
    if (deadline && sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
    if (sent <= 0) return false;
    bytes += sent;
    size -= static_cast<std::size_t>(sent);
  }
  return true;
}

bool ReceiveAll(SOCKET socket, std::uint8_t* bytes, std::size_t size, std::uint64_t deadline = 0) {
  while (size > 0) {
    if (deadline && !WaitSocket(socket, POLLRDNORM, deadline)) return false;
    const int received = recv(socket, reinterpret_cast<char*>(bytes),
                              static_cast<int>(std::min<std::size_t>(size, 65535)), 0);
    if (deadline && received == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
    if (received <= 0) return false;
    bytes += received;
    size -= static_cast<std::size_t>(received);
  }
  return true;
}

// 0 once the tunnel's interface is gone.
NET_IFINDEX TunnelInterface(std::uint64_t tunnel_luid) {
  NET_LUID luid{};
  luid.Value = tunnel_luid;
  NET_IFINDEX index = 0;
  return tunnel_luid != 0 && ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR ? index : 0;
}

// One question to one VPN DNS server over a connected UDP socket held to the
// tunnel: only replies from that server, carrying the fresh random ID, are
// considered.
bool ExchangeUdp(const SOCKADDR_INET& server, NET_IFINDEX tunnel, const std::vector<std::uint8_t>& query,
                 std::uint16_t id, std::uint64_t deadline, std::vector<std::uint8_t>* reply) {
  deadline = std::min<std::uint64_t>(deadline, GetTickCount64() + kUpstreamUdpTimeoutMs);
  SOCKET socket = OpenSplitTunnelSocket(server.si_family, SOCK_DGRAM, IPPROTO_UDP);
  if (socket == INVALID_SOCKET) return false;
  SocketCloser closer{socket};
  u_long nonblocking = 1;
  if (!HoldSplitTunnelSocket(socket, server.si_family, tunnel) ||
      ioctlsocket(socket, FIONBIO, &nonblocking) != 0 ||
      connect(socket, reinterpret_cast<const sockaddr*>(&server), SockaddrSize(server)) != 0 ||
      send(socket, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()),
           0) != static_cast<int>(query.size())) return false;
  std::vector<std::uint8_t> buffer(split_dns::kMaxMessageSize);
  while (true) {
    if (!WaitSocket(socket, POLLRDNORM, deadline)) return false;
    const int received = recv(socket, reinterpret_cast<char*>(buffer.data()),
                              static_cast<int>(buffer.size()), 0);
    if (received == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
    // A connected UDP socket reports an ICMP unreachable as a reset.
    if (received == SOCKET_ERROR) return false;
    if (received >= 2 && Read16(buffer.data()) == id) {
      buffer.resize(static_cast<std::size_t>(received));
      *reply = std::move(buffer);
      return true;
    }
  }
}

// The same question over TCP, after a truncated UDP reply.
bool ExchangeTcp(const SOCKADDR_INET& server, NET_IFINDEX tunnel, const std::vector<std::uint8_t>& query,
                 std::uint16_t id, std::uint64_t deadline, std::vector<std::uint8_t>* reply) {
  deadline = std::min<std::uint64_t>(deadline, GetTickCount64() + kUpstreamTcpTimeoutMs);
  SOCKET socket = OpenSplitTunnelSocket(server.si_family, SOCK_STREAM, IPPROTO_TCP);
  if (socket == INVALID_SOCKET) return false;
  SocketCloser closer{socket};
  u_long nonblocking = 1;
  if (!HoldSplitTunnelSocket(socket, server.si_family, tunnel) ||
      ioctlsocket(socket, FIONBIO, &nonblocking) != 0) return false;
  if (connect(socket, reinterpret_cast<const sockaddr*>(&server), SockaddrSize(server)) != 0 &&
      WSAGetLastError() != WSAEWOULDBLOCK) return false;
  if (!WaitSocket(socket, POLLWRNORM, deadline)) return false;
  int error = 0;
  int length = sizeof(error);
  if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) != 0 ||
      error != 0) return false;
  std::array<std::uint8_t, 2> prefix{};
  Write16(prefix.data(), static_cast<std::uint16_t>(query.size()));
  if (!SendAll(socket, prefix.data(), prefix.size(), deadline) ||
      !SendAll(socket, query.data(), query.size(), deadline) ||
      !ReceiveAll(socket, prefix.data(), prefix.size(), deadline)) return false;
  const std::size_t size = Read16(prefix.data());
  if (size < split_dns::kHeaderSize) return false;
  std::vector<std::uint8_t> buffer(size);
  if (!ReceiveAll(socket, buffer.data(), buffer.size(), deadline) || Read16(buffer.data()) != id)
    return false;
  *reply = std::move(buffer);
  return true;
}

void FlushResolverCache() {
  HMODULE dnsapi = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!dnsapi) return;
  using Flush = BOOL(WINAPI*)();
  if (const auto flush = reinterpret_cast<Flush>(GetProcAddress(dnsapi, "DnsFlushResolverCache")))
    flush();
  FreeLibrary(dnsapi);
}

// Same notifications as the OpenVPN runtime's NRPT writer: the DNS client
// reloads its policy table, and Group Policy listeners hear about a policy
// key change.
bool NotifyNameResolutionPolicy(bool group_policy) {
  bool success = true;
  if (group_policy) {
    using Publish = NTSTATUS(NTAPI*)(__int64, __int64, __int64, unsigned int, __int64);
    constexpr __int64 kGroupPolicySystemChanges = 0x0D891E2AA3BC0875;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto publish = ntdll ? reinterpret_cast<Publish>(GetProcAddress(ntdll, "RtlPublishWnfStateData"))
                               : nullptr;
    success = publish && publish(kGroupPolicySystemChanges, 0, 0, 0, 0) == 0;
  }
  SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  SC_HANDLE service = manager ? OpenServiceW(manager, L"Dnscache", SERVICE_PAUSE_CONTINUE) : nullptr;
  SERVICE_STATUS status{};
  if (!service || !ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &status)) success = false;
  if (service) CloseServiceHandle(service);
  if (manager) CloseServiceHandle(manager);
  FlushResolverCache();
  return success;
}

std::wstring RuleName() {
  return std::wstring(kRulePrefix) + std::to_wstring(GetCurrentProcessId()) + L"-" +
         std::to_wstring(openvpn::Win::ProcessCreationValue(GetCurrentProcess()));
}

bool ParseRuleOwner(std::wstring_view name, openvpn::Win::JournalOwner* owner) {
  if (!name.starts_with(kRulePrefix)) return false;
  name.remove_prefix(std::size(kRulePrefix) - 1);
  return openvpn::Win::ParseJournalOwnerName(name, owner);
}

// Group Policy rules take precedence: when that key exists the DNS client
// ignores local rules, so the rule joins them, as OpenVPN's rules do.
std::optional<bool> GroupPolicyRulesPresent() {
  HKEY key = nullptr;
  const LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPolicyNrptKey, 0, KEY_READ, &key);
  if (key) RegCloseKey(key);
  if (status == ERROR_SUCCESS) return true;
  if (status == ERROR_FILE_NOT_FOUND) return false;
  return std::nullopt;
}

// One volatile rule for every domain, in both the exact and the subdomain
// forms. A Windows restart clears it with the rest of the runtime state.
bool WriteRule(const std::wstring& name, const std::vector<std::string>& domains) {
  const auto group_policy = GroupPolicyRulesPresent();
  if (!group_policy) return false;
  HKEY base = nullptr;
  if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, *group_policy ? kPolicyNrptKey : kLocalNrptKey, 0,
                      nullptr, 0, KEY_CREATE_SUB_KEY, nullptr, &base, nullptr) != ERROR_SUCCESS)
    return false;
  HKEY rule = nullptr;
  const LSTATUS created = RegCreateKeyExW(base, name.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                                          KEY_SET_VALUE, nullptr, &rule, nullptr);
  RegCloseKey(base);
  if (created != ERROR_SUCCESS) return false;
  std::wstring names;
  for (const auto& domain : domains) {
    const std::wstring wide(domain.begin(), domain.end());  // canonical ASCII
    names += L"." + wide;
    names.push_back(L'\0');
    names += wide;
    names.push_back(L'\0');
  }
  names.push_back(L'\0');
  const auto set_dword = [&](const wchar_t* value, DWORD data) {
    return RegSetValueExW(rule, value, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&data),
                          sizeof(data)) == ERROR_SUCCESS;
  };
  const bool written =
      RegSetValueExW(rule, L"Name", 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(names.data()),
                     static_cast<DWORD>(names.size() * sizeof(wchar_t))) == ERROR_SUCCESS &&
      RegSetValueExW(rule, L"GenericDNSServers", 0, REG_SZ,
                     reinterpret_cast<const BYTE*>(kSplitTunnelResolverAddress),
                     static_cast<DWORD>(sizeof(kSplitTunnelResolverAddress))) == ERROR_SUCCESS &&
      set_dword(L"ConfigOptions", 0x8) && set_dword(L"Version", 2);
  RegCloseKey(rule);
  if (!written) return false;
  return NotifyNameResolutionPolicy(*group_policy);
}

// Removes the named rules (or, with `orphaned`, every rule whose owner
// process is gone) from both policy locations.
bool DeleteRules(const std::wstring* only, bool orphaned, split_dns::RuleNotification& notification) {
  bool success = true;
  for (const wchar_t* path : {kPolicyNrptKey, kLocalNrptKey}) {
    HKEY key = nullptr;
    const LSTATUS opened =
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WRITE | DELETE, &key);
    if (opened == ERROR_FILE_NOT_FOUND) continue;
    if (opened != ERROR_SUCCESS) {
      success = false;
      continue;
    }
    std::vector<std::wstring> names;
    for (DWORD index = 0;; ++index) {
      wchar_t name[256]{};
      DWORD length = static_cast<DWORD>(std::size(name));
      const LSTATUS status =
          RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
      if (status == ERROR_NO_MORE_ITEMS) break;
      if (status != ERROR_SUCCESS) {
        success = false;
        break;
      }
      const std::wstring_view view(name, length);
      openvpn::Win::JournalOwner owner;
      if (!ParseRuleOwner(view, &owner)) continue;
      if (only) {
        if (view == *only) names.emplace_back(view);
        continue;
      }
      if (orphaned) {
        const auto state = openvpn::Win::ProbeJournalOwner(owner);
        if (state == openvpn::Win::NrptProcessState::orphaned) names.emplace_back(view);
        else if (state == openvpn::Win::NrptProcessState::unavailable) success = false;
      }
    }
    for (const auto& name : names) {
      const LSTATUS status = RegDeleteTreeW(key, name.c_str());
      if (status == ERROR_SUCCESS) {
        notification.Changed(path == kPolicyNrptKey);
      } else if (status != ERROR_FILE_NOT_FOUND) {
        success = false;
      }
    }
    RegCloseKey(key);
  }
  return notification.Submit(NotifyNameResolutionPolicy) && success;
}

struct ForwardingTable {
  std::vector<MIB_IPFORWARD_ROW2> rows;
  bool valid = false;
};

ForwardingTable ReadForwardingTable() {
  ForwardingTable result;
  MIB_IPFORWARD_TABLE2* table = nullptr;
  if (GetIpForwardTable2(AF_UNSPEC, &table) != NO_ERROR) return result;
  result.rows.assign(table->Table, table->Table + table->NumEntries);
  FreeMibTable(table);
  result.valid = true;
  return result;
}

// The interface excluded traffic leaves through: the best connected default
// route that is not the tunnel's.
std::optional<NET_LUID> PhysicalInterface(const ForwardingTable& table, bool ipv6,
                                          std::uint64_t tunnel_luid) {
  const ADDRESS_FAMILY family = ipv6 ? AF_INET6 : AF_INET;
  std::optional<NET_LUID> best;
  ULONG best_metric = (std::numeric_limits<ULONG>::max)();
  for (const auto& row : table.rows) {
    if (row.DestinationPrefix.Prefix.si_family != family ||
        row.DestinationPrefix.PrefixLength != 0 || row.InterfaceLuid.Value == 0 ||
        row.InterfaceLuid.Value == tunnel_luid) continue;
    MIB_IPINTERFACE_ROW interface_row;
    InitializeIpInterfaceEntry(&interface_row);
    interface_row.Family = family;
    interface_row.InterfaceLuid = row.InterfaceLuid;
    if (GetIpInterfaceEntry(&interface_row) != NO_ERROR || !interface_row.Connected) continue;
    MIB_IF_ROW2 entry{};
    entry.InterfaceLuid = row.InterfaceLuid;
    if (GetIfEntry2(&entry) != NO_ERROR || entry.OperStatus != IfOperStatusUp ||
        entry.Type == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    const ULONG metric = row.Metric + interface_row.Metric;
    if (metric < best_metric) {
      best_metric = metric;
      best = row.InterfaceLuid;
    }
  }
  return best;
}

// The route an excluded address takes on the physical interface: its
// longest matching prefix there (an on-link subnet or the default gateway).
// Host routes to the address itself are ignored, ours included, so a stale
// gateway is never chosen again.
std::optional<MIB_IPFORWARD_ROW2> ExclusionRoute(const ForwardingTable& table, NET_LUID luid,
                                                 const IpPrefix& address) {
  const MIB_IPFORWARD_ROW2* best = nullptr;
  std::optional<IpPrefix> best_prefix;
  for (const auto& row : table.rows) {
    if (row.InterfaceLuid.Value != luid.Value) continue;
    const auto prefix = PrefixFromRow(row.DestinationPrefix);
    if (!prefix || prefix->ipv6 != address.ipv6 ||
        prefix->length == IpPrefixBits(address.ipv6) || !IpPrefixContains(*prefix, address))
      continue;
    if (!best || prefix->length > best_prefix->length ||
        (prefix->length == best_prefix->length && row.Metric < best->Metric)) {
      best = &row;
      best_prefix = prefix;
    }
  }
  if (!best) return std::nullopt;
  return HostRoute(address, luid, &best->NextHop);
}

class Router {
 public:
  bool Attach(const SplitTunnelDomainSession& session);
  void Detach(NetworkProtectionOwner owner);
  bool Stop(NetworkProtectionOwner owner);

 private:
  struct Route {
    MIB_IPFORWARD_ROW2 row{};
    bool present = false;
    bool owned = false;
  };
  struct Learned {
    IpPrefix prefix;
    Route route;
  };
  struct Snapshot {
    std::uint64_t generation = 0;
    SplitTunnelMode mode = SplitTunnelMode::off;
    std::vector<std::string> domains;
    std::vector<SOCKADDR_INET> servers;
    std::vector<IpPrefix> vpn_dns;
    std::vector<IpPrefix> endpoints;
    std::uint64_t tunnel_luid = 0;
    bool tunnel_ipv6 = false;
    bool attached = false;
  };

  bool StopLocked(const char* reason);
  bool StartListeners();
  void StopThreads();
  bool BeginWorker();
  void EndWorker();
  void UdpLoop(SOCKET socket);
  void TcpLoop(SOCKET socket);
  void ServeTcpClient(SOCKET client);
  void ResyncLoop();
  void SendUdp(const std::vector<std::uint8_t>& reply, const SOCKADDR_INET& client);
  bool Serves(std::uint64_t generation);
  std::vector<std::uint8_t> Resolve(const std::uint8_t* bytes, std::size_t size, bool tcp);
  bool Apply(std::uint64_t generation, const std::vector<IpPrefix>& addresses);
  bool EnsureRouteLocked(Learned* entry, const ForwardingTable& table);
  bool RemoveRouteLocked(Route* route);
  void ReapplyLocked();

  static void CALLBACK OnRouteChange(PVOID context, PMIB_IPFORWARD_ROW2 row,
                                     MIB_NOTIFICATION_TYPE type);
  static void CALLBACK OnInterfaceChange(PVOID context, PMIB_IPINTERFACE_ROW row,
                                         MIB_NOTIFICATION_TYPE type);

  // Serializes Attach, Detach and Stop. Never taken by resolver threads.
  std::mutex control_mutex_;
  // Session state; resolver threads take it briefly, never while waiting.
  std::mutex mutex_;
  split_dns::DomainState<Learned> state_;
  std::vector<SOCKADDR_INET> servers_;
  std::vector<IpPrefix> vpn_dns_;
  std::vector<IpPrefix> endpoints_;
  std::uint64_t generation_ = 1;
  bool attached_ = false;
  std::vector<std::string> rule_domains_;
  std::wstring rule_name_;

  std::shared_mutex socket_mutex_;
  SOCKET udp_ = INVALID_SOCKET;
  SOCKET tcp_ = INVALID_SOCKET;
  std::set<SOCKET> tcp_clients_;
  std::thread udp_thread_;
  std::thread tcp_thread_;
  std::thread resync_thread_;
  std::atomic<bool> stopping_{false};
  std::atomic<std::uint64_t> watched_tunnel_{0};
  std::mutex workers_mutex_;
  std::condition_variable workers_done_;
  int workers_ = 0;
  HANDLE resync_event_ = nullptr;
  HANDLE route_notification_ = nullptr;
  HANDLE interface_notification_ = nullptr;
  bool winsock_ = false;
};

Router& TheRouter() {
  // Detached resolver threads may outlive a stop; the router never dies.
  static Router* router = new Router();
  return *router;
}

bool Router::BeginWorker() {
  std::lock_guard<std::mutex> lock(workers_mutex_);
  if (stopping_ || workers_ >= kMaxWorkers) return false;
  ++workers_;
  return true;
}

void Router::EndWorker() {
  std::lock_guard<std::mutex> lock(workers_mutex_);
  if (--workers_ == 0) workers_done_.notify_all();
}

void CALLBACK Router::OnRouteChange(PVOID context, PMIB_IPFORWARD_ROW2 row,
                                    MIB_NOTIFICATION_TYPE) {
  // Only a default route change can move the physical gateway. Host routes,
  // including those this router adds, are ignored.
  if (row && row->DestinationPrefix.PrefixLength != 0) return;
  SetEvent(static_cast<Router*>(context)->resync_event_);
}

void CALLBACK Router::OnInterfaceChange(PVOID context, PMIB_IPINTERFACE_ROW row,
                                        MIB_NOTIFICATION_TYPE type) {
  auto* router = static_cast<Router*>(context);
  // A tunnel interface coming back is reconfigured by its engine, which may
  // replace the routes and allowed addresses this router added.
  if (type != MibAddInstance || !row || row->InterfaceLuid.Value != router->watched_tunnel_)
    return;
  SetEvent(router->resync_event_);
}

bool Router::StartListeners() {
  WSADATA data{};
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return false;
  winsock_ = true;
  SOCKADDR_IN address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(53);
  if (InetPtonW(AF_INET, kSplitTunnelResolverAddress, &address.sin_addr) != 1) return false;
  const auto open = [&](int type, int protocol) {
    // Shared with the worker threads and closed from the stopping thread.
    SOCKET socket = OpenSplitTunnelSocket(AF_INET, type, protocol);
    if (socket == INVALID_SOCKET) return socket;
    BOOL exclusive = TRUE;
    if (setsockopt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive),
                   sizeof(exclusive)) != 0 ||
        bind(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
      closesocket(socket);
      return INVALID_SOCKET;
    }
    return socket;
  };
  SOCKET udp = open(SOCK_DGRAM, IPPROTO_UDP);
  SOCKET tcp = udp == INVALID_SOCKET ? INVALID_SOCKET : open(SOCK_STREAM, IPPROTO_TCP);
  if (tcp != INVALID_SOCKET && listen(tcp, static_cast<int>(kMaxTcpClients)) != 0) {
    closesocket(tcp);
    tcp = INVALID_SOCKET;
  }
  if (udp == INVALID_SOCKET || tcp == INVALID_SOCKET) {
    if (udp != INVALID_SOCKET) closesocket(udp);
    return false;
  }
  // Windows otherwise reports an earlier unreachable client as an error on
  // the next receive.
  BOOL report = FALSE;
  DWORD returned = 0;
  WSAIoctl(udp, SIO_UDP_CONNRESET, &report, sizeof(report), nullptr, 0, &returned, nullptr,
           nullptr);
  resync_event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  if (!resync_event_) {
    closesocket(udp);
    closesocket(tcp);
    return false;
  }
  stopping_ = false;
  {
    std::unique_lock<std::shared_mutex> lock(socket_mutex_);
    udp_ = udp;
    tcp_ = tcp;
  }
  try {
    udp_thread_ = std::thread(&Router::UdpLoop, this, udp);
    tcp_thread_ = std::thread(&Router::TcpLoop, this, tcp);
    resync_thread_ = std::thread(&Router::ResyncLoop, this);
  } catch (...) {
    return false;
  }
  if (NotifyRouteChange2(AF_UNSPEC, &Router::OnRouteChange, this, FALSE, &route_notification_) !=
          NO_ERROR ||
      NotifyIpInterfaceChange(AF_UNSPEC, &Router::OnInterfaceChange, this, FALSE,
                              &interface_notification_) != NO_ERROR) return false;
  return true;
}

void Router::StopThreads() {
  stopping_ = true;
  if (route_notification_) {
    CancelMibChangeNotify2(route_notification_);
    route_notification_ = nullptr;
  }
  if (interface_notification_) {
    CancelMibChangeNotify2(interface_notification_);
    interface_notification_ = nullptr;
  }
  {
    std::unique_lock<std::shared_mutex> lock(socket_mutex_);
    if (udp_ != INVALID_SOCKET) closesocket(udp_);
    if (tcp_ != INVALID_SOCKET) closesocket(tcp_);
    udp_ = tcp_ = INVALID_SOCKET;
    // Their threads close them; this only ends a blocked receive.
    for (const SOCKET client : tcp_clients_) EndSplitTunnelClient(client);
  }
  if (resync_event_) SetEvent(resync_event_);
  for (auto* thread : {&udp_thread_, &tcp_thread_, &resync_thread_})
    if (thread->joinable()) thread->join();
  {
    // Upstream exchanges are bounded; a worker that still runs afterwards
    // finds a new generation and changes nothing.
    std::unique_lock<std::mutex> lock(workers_mutex_);
    workers_done_.wait_for(lock, std::chrono::seconds(15), [&] { return workers_ == 0; });
  }
  if (resync_event_) {
    CloseHandle(resync_event_);
    resync_event_ = nullptr;
  }
  if (winsock_) {
    WSACleanup();
    winsock_ = false;
  }
  watched_tunnel_ = 0;
}

void Router::SendUdp(const std::vector<std::uint8_t>& reply, const SOCKADDR_INET& client) {
  std::shared_lock<std::shared_mutex> lock(socket_mutex_);
  if (udp_ == INVALID_SOCKET || stopping_) return;
  sendto(udp_, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()), 0,
         reinterpret_cast<const sockaddr*>(&client), SockaddrSize(client));
}

bool IsLoopbackClient(const SOCKADDR_INET& client) {
  return client.si_family == AF_INET && (ntohl(client.Ipv4.sin_addr.s_addr) >> 24) == 127;
}

void Router::UdpLoop(SOCKET socket) {
  std::vector<std::uint8_t> buffer(split_dns::kMaxQuerySize);
  while (!stopping_) {
    SOCKADDR_INET client{};
    int client_size = sizeof(client);
    const int received = recvfrom(socket, reinterpret_cast<char*>(buffer.data()),
                                  static_cast<int>(buffer.size()), 0,
                                  reinterpret_cast<sockaddr*>(&client), &client_size);
    if (received == SOCKET_ERROR) {
      const int error = WSAGetLastError();
      if (stopping_ || error == WSAENOTSOCK || error == WSAEINTR || error == WSAESHUTDOWN ||
          error == WSAEINVAL) break;
      continue;
    }
    if (!IsLoopbackClient(client) || !BeginWorker()) continue;
    try {
      std::vector<std::uint8_t> query(buffer.begin(), buffer.begin() + received);
      std::thread([this, query = std::move(query), client]() {
        const auto reply = Resolve(query.data(), query.size(), false);
        if (!reply.empty()) SendUdp(reply, client);
        EndWorker();
      }).detach();
    } catch (...) {
      EndWorker();
    }
  }
}

void Router::TcpLoop(SOCKET socket) {
  while (!stopping_) {
    SOCKADDR_INET client_address{};
    int size = sizeof(client_address);
    SOCKET client = accept(socket, reinterpret_cast<sockaddr*>(&client_address), &size);
    if (client == INVALID_SOCKET) {
      const int error = WSAGetLastError();
      if (stopping_ || error == WSAENOTSOCK || error == WSAEINTR || error == WSAEINVAL) break;
      continue;
    }
    {
      std::unique_lock<std::shared_mutex> lock(socket_mutex_);
      if (stopping_ || !IsLoopbackClient(client_address) ||
          tcp_clients_.size() >= kMaxTcpClients || !BeginWorker()) {
        closesocket(client);
        continue;
      }
      tcp_clients_.insert(client);
    }
    try {
      std::thread([this, client]() {
        ServeTcpClient(client);
        {
          std::unique_lock<std::shared_mutex> lock(socket_mutex_);
          tcp_clients_.erase(client);
          closesocket(client);
        }
        EndWorker();
      }).detach();
    } catch (...) {
      std::unique_lock<std::shared_mutex> lock(socket_mutex_);
      tcp_clients_.erase(client);
      closesocket(client);
      EndWorker();
    }
  }
}

void Router::ServeTcpClient(SOCKET client) {
  DWORD timeout = kClientTcpTimeoutMs;
  setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
             sizeof(timeout));
  setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
             sizeof(timeout));
  for (unsigned exchange = 0; exchange < 64 && !stopping_; ++exchange) {
    std::array<std::uint8_t, 2> prefix{};
    if (!ReceiveAll(client, prefix.data(), prefix.size())) return;
    const std::size_t length = Read16(prefix.data());
    if (length < split_dns::kHeaderSize || length > split_dns::kMaxQuerySize) return;
    std::vector<std::uint8_t> query(length);
    if (!ReceiveAll(client, query.data(), query.size())) return;
    const auto reply = Resolve(query.data(), query.size(), true);
    if (reply.empty() || reply.size() > split_dns::kMaxMessageSize) return;
    Write16(prefix.data(), static_cast<std::uint16_t>(reply.size()));
    if (!SendAll(client, prefix.data(), prefix.size()) ||
        !SendAll(client, reply.data(), reply.size())) return;
  }
}

void Router::ResyncLoop() {
  while (true) {
    WaitForSingleObject(resync_event_, INFINITE);
    if (stopping_) return;
    // Let the engine or Windows finish reconfiguring before re-applying.
    for (DWORD waited = 0; waited < kResyncDelayMs && !stopping_; waited += 100) Sleep(100);
    if (stopping_) return;
    std::lock_guard<std::mutex> lock(mutex_);
    ReapplyLocked();
  }
}

// The tunnel this question was accepted for is still attached.
bool Router::Serves(std::uint64_t generation) {
  std::lock_guard<std::mutex> lock(mutex_);
  return generation == generation_ && state_.running && attached_;
}

std::vector<std::uint8_t> Router::Resolve(const std::uint8_t* bytes, std::size_t size, bool tcp) {
  split_dns::Query query;
  if (!split_dns::ParseQuery(bytes, size, &query)) return {};
  Snapshot snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot.generation = generation_;
    snapshot.mode = state_.session.policy.mode;
    snapshot.domains = state_.session.policy.domains;
    snapshot.servers = servers_;
    snapshot.vpn_dns = vpn_dns_;
    snapshot.endpoints = endpoints_;
    snapshot.tunnel_luid = state_.session.tunnel_luid;
    snapshot.tunnel_ipv6 = state_.session.tunnel_ipv6;
    snapshot.attached = state_.running && attached_;
  }
  const auto reply_with = [&](std::uint8_t rcode) {
    return split_dns::BuildReply(bytes, query, rcode);
  };
  // The rule only sends listed names here; anything else is refused rather
  // than resolved through the VPN on someone else's behalf.
  if (query.question.klass != split_dns::kClassIn ||
      !split_dns::MatchesSplitTunnelDomain(snapshot.domains, query.question.name))
    return reply_with(split_dns::kRcodeRefused);
  if (!snapshot.attached || snapshot.servers.empty())
    return reply_with(split_dns::kRcodeServerFailure);
  const bool include = snapshot.mode == SplitTunnelMode::include;
  // Without IPv6 in the tunnel, an included name gets no IPv6 address: one
  // would be reached outside the VPN.
  if (include && !snapshot.tunnel_ipv6 && query.question.type == split_dns::kTypeAaaa)
    return reply_with(split_dns::kRcodeNoError);

  std::vector<std::uint8_t> reply;
  split_dns::Answer answer;
  const bool answered = split_dns::ForwardQuestion(
      snapshot.servers, std::vector<std::uint8_t>(bytes, bytes + size), query.question,
      GetTickCount64() + kUpstreamTotalTimeoutMs, [] { return GetTickCount64(); }, RandomId,
      [&](const SOCKADDR_INET& server, const std::vector<std::uint8_t>& forwarded,
          std::uint16_t id, bool use_tcp, std::uint64_t deadline, std::vector<std::uint8_t>* out) {
        // Checked before every server: a question outlives a detach.
        return !stopping_ && Serves(snapshot.generation) &&
               (use_tcp ? ExchangeTcp : ExchangeUdp)(server, TunnelInterface(snapshot.tunnel_luid),
                                                     forwarded, id, deadline, out);
      }, &reply, &answer);
  if (!answered || !Serves(snapshot.generation)) return reply_with(split_dns::kRcodeServerFailure);

  if (answer.rcode == split_dns::kRcodeNoError && !answer.addresses.empty()) {
    const bool service_hints = query.question.type == split_dns::kTypeHttps ||
                               query.question.type == split_dns::kTypeSvcb;
    if (include && !snapshot.tunnel_ipv6 && answer.has_ipv6 && !service_hints)
      return reply_with(split_dns::kRcodeServerFailure);
    const auto steerable = split_dns::SteerableSplitTunnelAddresses(
        answer.addresses, snapshot.mode, !include || snapshot.tunnel_ipv6, snapshot.vpn_dns,
        snapshot.endpoints);
    // Inclusion fails closed: an address left outside the tunnel must not
    // reach the application. A failed exclusion only keeps it in the VPN.
    if (!steerable.empty() && !Apply(snapshot.generation, steerable) && include)
      return reply_with(split_dns::kRcodeServerFailure);
  }
  Write16(reply.data(), query.id);
  if (!tcp && reply.size() > query.udp_limit)
    return split_dns::BuildReply(bytes, query, static_cast<std::uint8_t>(Read16(reply.data() + 2) & 0xf),
                                 true);
  return reply;
}

bool Router::RemoveRouteLocked(Route* route) {
  if (!route->present) return true;
  if (route->owned) {
    const DWORD status = DeleteIpForwardEntry2(&route->row);
    if (status != NO_ERROR && status != ERROR_NOT_FOUND && status != ERROR_FILE_NOT_FOUND)
      return false;
    openvpn::Win::JournalOwnedRoute(route->row, false);
  }
  *route = {};
  return true;
}

bool Router::EnsureRouteLocked(Learned* entry, const ForwardingTable& table) {
  const bool include = state_.session.policy.mode == SplitTunnelMode::include;
  std::optional<MIB_IPFORWARD_ROW2> desired;
  if (include) {
    if (state_.session.tunnel_luid == 0) return false;
    NET_LUID tunnel{};
    tunnel.Value = state_.session.tunnel_luid;
    desired = HostRoute(entry->prefix, tunnel, nullptr);
  } else if (table.valid) {
    if (const auto physical = PhysicalInterface(table, entry->prefix.ipv6, state_.session.tunnel_luid))
      desired = ExclusionRoute(table, *physical, entry->prefix);
  }
  if (!desired) {
    // Offline, or no physical route for this family: the address stays in
    // the VPN until a gateway returns.
    if (!RemoveRouteLocked(&entry->route)) return false;
    return !include;
  }
  if (entry->route.present && SameRoute(entry->route.row, *desired)) {
    MIB_IPFORWARD_ROW2 current = entry->route.row;
    if (GetIpForwardEntry2(&current) == NO_ERROR) return true;
  } else if (!RemoveRouteLocked(&entry->route)) {
    return false;
  }
  const bool previously_owned = entry->route.present && entry->route.owned;
  const DWORD status = CreateIpForwardEntry2(&*desired);
  if (status == NO_ERROR) {
    entry->route = {*desired, true, true};
    openvpn::Win::JournalOwnedRoute(*desired, true);
    return true;
  }
  if (status == ERROR_OBJECT_ALREADY_EXISTS) {
    // An identical route of another owner is used, never deleted.
    entry->route = {*desired, true, previously_owned};
    return true;
  }
  return false;
}

void Router::ReapplyLocked() {
  if (!state_.running || !attached_ || state_.learned.empty()) return;
  const auto table = ReadForwardingTable();
  std::vector<IpPrefix> addresses;
  for (auto& [key, entry] : state_.learned) {
    EnsureRouteLocked(&entry, table);
    addresses.push_back(entry.prefix);
  }
  if (state_.session.policy.mode == SplitTunnelMode::include && state_.session.admit_in_tunnel)
    state_.session.admit_in_tunnel(addresses);
}

bool Router::Apply(std::uint64_t generation, const std::vector<IpPrefix>& addresses) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (generation != generation_ || !state_.running || !attached_) return false;
  std::vector<IpPrefix> fresh;
  for (const auto& address : addresses)
    if (state_.learned.find(FormatIpPrefix(address)) == state_.learned.end()) fresh.push_back(address);
  if (state_.learned.size() + fresh.size() > kMaxLearnedAddresses) return false;
  // Filters first: an excluded address is permitted, an included one is
  // blocked outside the tunnel, before any route sends it anywhere.
  if (!fresh.empty() && !AddSplitTunnelDomainAddresses(state_.session.policy, fresh)) return false;
  for (const auto& address : fresh) state_.learned.emplace(FormatIpPrefix(address), Learned{address, {}});
  bool success = true;
  const auto table = ReadForwardingTable();
  // Every answer re-checks its routes, so a route an engine replaced is
  // restored on the next lookup at the latest.
  for (const auto& address : addresses)
    success = EnsureRouteLocked(&state_.learned[FormatIpPrefix(address)], table) && success;
  if (state_.session.policy.mode == SplitTunnelMode::include && state_.session.admit_in_tunnel)
    success = state_.session.admit_in_tunnel(addresses) && success;
  return success;
}

bool Router::StopLocked(const char* reason) {
  bool was_active = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    was_active = state_.HasWork();
    ++generation_;
    state_.running = false;
    attached_ = false;
  }
  if (!was_active && !udp_thread_.joinable()) return true;
  // An administrator can release another user's runtime. Stop records only
  // need the protocol and the cleanup step, not the previous policy details.
  const ResolverDiagnostic diagnostic(state_.session.owner);
  diagnostic.Record("stop_started", reason);
  StopThreads();
  bool success = true;
  const char* rule_event = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    success = state_.FinishStop(
        [this](Route& route) { return RemoveRouteLocked(&route); },
        [&] {
          const bool removed = DeleteRules(&rule_name_, false, state_.notification);
          if (removed) rule_domains_.clear();
          rule_event = removed ? "nrpt_cleanup_succeeded" : "nrpt_cleanup_failed";
          return removed;
        });
    servers_.clear();
    vpn_dns_.clear();
    endpoints_.clear();
  }
  if (rule_event) diagnostic.Record(rule_event);
  ClearSplitTunnelDomainAddresses();
  FlushResolverCache();
  diagnostic.Record(success ? "stop_succeeded" : "stop_failed", reason);
  return success;
}

bool Router::Attach(const SplitTunnelDomainSession& session) {
  const ResolverDiagnostic diagnostic(session);
  diagnostic.Record("attach_started");
  std::lock_guard<std::mutex> control(control_mutex_);
  if (session.policy.domains.empty() || !session.policy.active()) {
    const char* reason = session.policy.domains.empty() ? "no_domains" : "inactive_policy";
    diagnostic.Record("attach_skipped", reason);
    return StopLocked(reason);
  }
  if (session.tunnel_luid == 0) {
    diagnostic.Record("attach_failed", "no_tunnel_interface");
    return false;
  }
  std::vector<SOCKADDR_INET> servers;
  for (const auto& prefix : SplitTunnelHostPrefixes(session.vpn_dns)) {
    SOCKADDR_INET server{};
    SetPrefixAddress(prefix, &server);
    if (prefix.ipv6) server.Ipv6.sin6_port = htons(53);
    else server.Ipv4.sin_port = htons(53);
    servers.push_back(server);
  }
  if (servers.empty()) {
    diagnostic.Record("attach_failed", "no_upstream_dns");
    return false;
  }
  bool restart = false;
  bool start = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    restart = state_.MustStopBeforeAttach(session);
  }
  // A new session must not inherit stale routes or overwrite a pending retry.
  if (restart && !StopLocked("policy_changed")) {
    diagnostic.Record("attach_failed", "policy_changed");
    return false;
  }
  {
    std::lock_guard<std::mutex> lock(mutex_);
    start = !state_.running;
  }
  if (start) {
    if (rule_name_.empty()) rule_name_ = RuleName();
    if (!StartListeners()) {
      diagnostic.Record("listeners_failed");
      diagnostic.Record("stop_started", "listener_start_failed");
      StopThreads();
      diagnostic.Record("stop_succeeded", "listener_start_failed");
      diagnostic.Record("attach_failed", "listener_start_failed");
      return false;
    }
    diagnostic.Record("listeners_started");
  }
  bool success = true;
  const char* rule_event = "nrpt_reused";
  {
    std::lock_guard<std::mutex> lock(mutex_);
    state_.session = session;
    servers_ = std::move(servers);
    vpn_dns_ = SplitTunnelHostPrefixes(session.vpn_dns);
    endpoints_ = SplitTunnelHostPrefixes(session.endpoints);
    watched_tunnel_ = session.tunnel_luid;
    // The listener is bound before the rule points the DNS client at it.
    if (!state_.rule_written || rule_domains_ != session.policy.domains) {
      if (WriteRule(rule_name_, session.policy.domains)) {
        state_.rule_written = true;
        rule_domains_ = session.policy.domains;
        rule_event = "nrpt_written";
      } else {
        // A partially written key may exist: it is removed with the stop.
        state_.rule_written = true;
        success = false;
        rule_event = "nrpt_write_failed";
      }
    }
    if (success) {
      state_.running = true;
      attached_ = true;
      ReapplyLocked();
    }
  }
  diagnostic.Record(rule_event);
  if (!success) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      state_.running = true;
    }
    StopLocked("nrpt_write_failed");
    diagnostic.Record("attach_failed", "nrpt_write_failed");
  } else {
    diagnostic.Record("attach_succeeded");
  }
  return success;
}

void Router::Detach(NetworkProtectionOwner owner) {
  std::lock_guard<std::mutex> control(control_mutex_);
  std::lock_guard<std::mutex> lock(mutex_);
  if (!state_.running || state_.session.owner != owner) return;
  attached_ = false;
  // A question still waiting for its answer belongs to the lost tunnel, even
  // if the next one is attached before it ends.
  ++generation_;
  // Routes into a tunnel that is going away are useless, and on a reused
  // OpenVPN DCO adapter they would read as foreign configuration.
  if (state_.session.policy.mode == SplitTunnelMode::include)
    for (auto& [key, entry] : state_.learned) RemoveRouteLocked(&entry.route);
}

bool Router::Stop(NetworkProtectionOwner owner) {
  std::lock_guard<std::mutex> control(control_mutex_);
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_.OwnedByOther(owner)) return true;
  }
  return StopLocked("requested");
}

}  // namespace

bool AttachSplitTunnelDomains(const SplitTunnelDomainSession& session) {
  try {
    return TheRouter().Attach(session);
  } catch (...) {
    ResolverDiagnostic(session).Record("attach_failed", "exception");
    return false;
  }
}

void DetachSplitTunnelDomains(NetworkProtectionOwner owner) {
  try {
    TheRouter().Detach(owner);
  } catch (...) {
  }
}

bool StopSplitTunnelDomains(NetworkProtectionOwner owner) {
  try {
    return TheRouter().Stop(owner);
  } catch (...) {
    return false;
  }
}

bool RecoverSplitTunnelDomainState() {
  try {
    // Routes share the OpenVPN runtime's journal and its recovery.
    openvpn::Win::RecoverOrphanedRoutes();
    split_dns::RuleNotification notification;
    return DeleteRules(nullptr, true, notification);
  } catch (...) {
    return false;
  }
}

}  // namespace fuzevpn
