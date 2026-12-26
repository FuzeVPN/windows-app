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
// The closest parent of the first one that always exists.
constexpr wchar_t kPoliciesKey[] = L"SOFTWARE\\Policies";

// A wide domain keeps returning new addresses. Past the usual number, the
// table forgets, a batch at a time, those whose last answer expired this long
// ago. Only when there are none does it grow, up to its limit.
constexpr std::size_t kUsualLearnedAddresses = 1024;
constexpr std::size_t kReplacedAddresses = 128;
constexpr std::uint64_t kUnusedAddressDelayMs = 600000;
constexpr std::uint32_t kMaxAnswerLifetimeS = 86400;  // the DNS client's own limit
constexpr DWORD kUpstreamUdpTimeoutMs = 2000;
constexpr DWORD kUpstreamTcpTimeoutMs = 4000;
constexpr DWORD kUpstreamTotalTimeoutMs = 8000;
constexpr DWORD kClientTcpTimeoutMs = 10000;
constexpr int kMaxWorkers = 64;
constexpr std::size_t kMaxTcpClients = 16;
constexpr DWORD kResyncDelayMs = 1500;
// Shorter: until the rule is back, the listed names are resolved without it.
constexpr DWORD kPolicyDelayMs = 200;
// How long the listed names stay unresolved after a loss without the kill
// switch. An inclusion waits for the slowest automatic reconnection, counted
// from the start of each attempt: its names are meant for the VPN only.
constexpr std::uint64_t kExclusionReleaseDelayMs = 5000;
constexpr std::uint64_t kInclusionReleaseDelayMs = 150000;
constexpr DWORD kReleaseRetryMs = 10000;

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

enum class PolicyReload { done, refused, no_dns_client };

// Same notifications as the OpenVPN runtime's NRPT writer: the DNS client
// reloads its policy table, and Group Policy listeners hear about a policy
// key change.
PolicyReload NotifyNameResolutionPolicy(bool group_policy) {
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
  bool running = true;
  if (!service || !ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &status)) {
    success = false;
    running = !service || GetLastError() != ERROR_SERVICE_NOT_ACTIVE;
  }
  if (service) CloseServiceHandle(service);
  if (manager) CloseServiceHandle(manager);
  FlushResolverCache();
  return !running ? PolicyReload::no_dns_client : success ? PolicyReload::done : PolicyReload::refused;
}

// After a removal. A DNS client that is not running holds no rule.
bool SubmitRuleRemoval(split_dns::RuleNotification& notification) {
  return notification.Submit([](bool group_policy) {
    return NotifyNameResolutionPolicy(group_policy) != PolicyReload::refused;
  });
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

// The rule is in the table the DNS client reads now.
bool RuleInForce(const std::wstring& name) {
  const auto group_policy = GroupPolicyRulesPresent();
  if (!group_policy) return false;
  HKEY rule = nullptr;
  const auto path = std::wstring(*group_policy ? kPolicyNrptKey : kLocalNrptKey) + L"\\" + name;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_QUERY_VALUE, &rule) != ERROR_SUCCESS) return false;
  RegCloseKey(rule);
  return true;
}

// Signals the keys that appear or go under the machine's policies, where
// Group Policy may write or refresh its rules at any time.
class PolicyWatch {
 public:
  // Without an event or a key, Arm fails and its caller polls instead.
  void Start() {
    event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPoliciesKey, 0, KEY_NOTIFY, &key_) != ERROR_SUCCESS) key_ = nullptr;
    Arm();
  }
  // A notification only serves once. It outlives the thread that asks for it.
  bool Arm() {
    if (!armed_)
      armed_ = event_ && key_ &&
               RegNotifyChangeKeyValue(key_, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC, event_,
                                       TRUE) == ERROR_SUCCESS;
    return armed_;
  }
  void Signaled() { armed_ = false; }
  void Stop() {
    // Closing the key signals a pending notification: the event goes last.
    if (key_) RegCloseKey(key_);
    if (event_) CloseHandle(event_);
    key_ = nullptr;
    event_ = nullptr;
    armed_ = false;
  }
  HANDLE event() const { return event_; }

 private:
  HANDLE event_ = nullptr;
  HKEY key_ = nullptr;
  bool armed_ = false;
};

// One volatile rule for every domain, in both the exact and the subdomain
// forms. A Windows restart clears it with the rest of the runtime state.
bool WriteRule(const std::wstring& name, const std::vector<std::string>& domains,
               SplitTunnelDomainFailure* failure = nullptr) {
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
  const auto reload = NotifyNameResolutionPolicy(*group_policy);
  if (failure && reload == PolicyReload::no_dns_client)
    *failure = SplitTunnelDomainFailure::dns_client_stopped;
  return reload == PolicyReload::done;
}

// Removes the named rules (or, with `orphaned`, every rule whose owner
// process is gone) from both policy locations. The caller then submits
// `notification`, even after a partial removal.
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
  return success;
}

template <typename Table>
ULONG ReadTcpTable(ULONG(WINAPI* load)(Table*, PULONG, BOOL), std::vector<BYTE>* buffer) {
  ULONG status = ERROR_INSUFFICIENT_BUFFER;
  for (int attempt = 0; attempt < 8 && status == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
    ULONG size = static_cast<ULONG>(buffer->size());
    status = load(buffer->empty() ? nullptr : reinterpret_cast<Table*>(buffer->data()), &size, FALSE);
    // Room for the connections opened in the meantime.
    if (status == ERROR_INSUFFICIENT_BUFFER) buffer->resize(static_cast<std::size_t>(size) + 4096);
  }
  return status;
}

// Remote addresses of this machine's open TCP connections, as keys of the
// learned table. Nothing if Windows cannot tell.
std::optional<std::set<std::string>> ConnectedAddresses() {
  std::set<std::string> result;
  const auto add = [&](DWORD state, const void* address, bool ipv6) {
    if (state != MIB_TCP_STATE_CLOSED && state != MIB_TCP_STATE_LISTEN &&
        state != MIB_TCP_STATE_TIME_WAIT && state != MIB_TCP_STATE_DELETE_TCB)
      result.insert(FormatIpPrefix(
          split_dns::detail::HostPrefix(static_cast<const std::uint8_t*>(address), ipv6)));
  };
  std::vector<BYTE> ipv4, ipv6;
  if (ReadTcpTable<MIB_TCPTABLE2>(GetTcpTable2, &ipv4) != NO_ERROR || ipv4.empty()) return std::nullopt;
  const auto* table = reinterpret_cast<const MIB_TCPTABLE2*>(ipv4.data());
  for (DWORD index = 0; index < table->dwNumEntries; ++index)
    add(table->table[index].dwState, &table->table[index].dwRemoteAddr, false);
  const ULONG status = ReadTcpTable<MIB_TCP6TABLE2>(GetTcp6Table2, &ipv6);
  if (status == ERROR_NOT_SUPPORTED) return result;  // no IPv6 on this machine
  if (status != NO_ERROR || ipv6.empty()) return std::nullopt;
  const auto* table6 = reinterpret_cast<const MIB_TCP6TABLE2*>(ipv6.data());
  for (DWORD index = 0; index < table6->dwNumEntries; ++index)
    add(table6->table[index].State, &table6->table[index].RemoteAddr, true);
  return result;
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

// The metric Windows gives this route. Nothing if its interface carries no
// traffic.
std::optional<ULONG> RouteMetric(const MIB_IPFORWARD_ROW2& row) {
  MIB_IPINTERFACE_ROW interface_row;
  InitializeIpInterfaceEntry(&interface_row);
  interface_row.Family = row.DestinationPrefix.Prefix.si_family;
  interface_row.InterfaceLuid = row.InterfaceLuid;
  if (GetIpInterfaceEntry(&interface_row) != NO_ERROR || !interface_row.Connected) return std::nullopt;
  MIB_IF_ROW2 entry{};
  entry.InterfaceLuid = row.InterfaceLuid;
  if (GetIfEntry2(&entry) != NO_ERROR || entry.OperStatus != IfOperStatusUp ||
      entry.Type == IF_TYPE_SOFTWARE_LOOPBACK) return std::nullopt;
  return row.Metric + interface_row.Metric;
}

// The route Windows would give an excluded address without the tunnel: the
// longest matching prefix on any other connected interface (an on-link subnet,
// another VPN's range, or else the default gateway), then the best metric.
// Host routes to the address itself are ignored, ours included, so a stale
// gateway is never chosen again.
std::optional<MIB_IPFORWARD_ROW2> ExclusionRoute(const ForwardingTable& table, std::uint64_t tunnel_luid,
                                                 const IpPrefix& address) {
  const MIB_IPFORWARD_ROW2* best = nullptr;
  std::uint8_t best_length = 0;
  ULONG best_metric = 0;
  for (const auto& row : table.rows) {
    if (row.InterfaceLuid.Value == 0 || row.InterfaceLuid.Value == tunnel_luid) continue;
    const auto prefix = PrefixFromRow(row.DestinationPrefix);
    if (!prefix || prefix->ipv6 != address.ipv6 ||
        prefix->length == IpPrefixBits(address.ipv6) || !IpPrefixContains(*prefix, address) ||
        (best && prefix->length < best_length)) continue;
    const auto metric = RouteMetric(row);
    if (!metric || (best && prefix->length == best_length && *metric >= best_metric)) continue;
    best = &row;
    best_length = prefix->length;
    best_metric = *metric;
  }
  if (!best) return std::nullopt;
  return HostRoute(address, best->InterfaceLuid, &best->NextHop);
}

class Router {
 public:
  bool Attach(const SplitTunnelDomainSession& session, SplitTunnelDomainFailure* failure);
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
    // Past this time, no application should still hold the address.
    std::uint64_t unused_after = 0;
  };
  struct Snapshot {
    std::uint64_t generation = 0;
    SplitTunnelMode mode = SplitTunnelMode::off;
    std::vector<std::string> domains;
    std::vector<SOCKADDR_INET> servers;
    std::vector<IpPrefix> vpn_dns;
    std::vector<IpPrefix> endpoints;
    std::vector<IpPrefix> blocked_local;
    std::uint64_t tunnel_luid = 0;
    bool tunnel_ipv6 = false;
    bool attached = false;
  };

  bool StopLocked(const char* reason);
  bool RuleMayServe() const;
  bool WorkRemains() const;
  bool CleanUpLocked();
  bool StartListeners(SplitTunnelDomainFailure* failure);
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
  bool Apply(std::uint64_t generation, const std::vector<IpPrefix>& addresses,
             std::uint32_t lifetime = 0, std::uint64_t now = GetTickCount64());
  bool MakeRoomLocked(std::size_t fresh, std::uint64_t now);
  bool ForgetLocked(const std::vector<std::string>& keys);
  bool EnsureRouteLocked(Learned* entry, const ForwardingTable& table);
  bool RemoveRouteLocked(Route* route);
  void ReapplyLocked();
  bool KeepRuleLocked();
  DWORD SettleLossLocked(std::uint64_t now);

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
  // When the attached tunnel was last seen lost, or an attempt to replace it
  // started.
  std::optional<std::uint64_t> lost_at_;
  std::vector<std::string> rule_domains_;
  std::wstring rule_name_;
  // Events of the resolver's own threads, which have no protected-store user:
  // the next control request writes them.
  SplitTunnelDomainDiagnostics deferred_events_;
  bool replacement_recorded_ = false;
  bool limit_recorded_ = false;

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
  PolicyWatch policy_watch_;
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
  auto* router = static_cast<Router*>(context);
  // Any gateway or subnet outside the tunnel can be an excluded address's way
  // out. Host routes, including those this router adds, are ignored.
  if (row && (row->InterfaceLuid.Value == router->watched_tunnel_ ||
              row->DestinationPrefix.PrefixLength ==
                  IpPrefixBits(row->DestinationPrefix.Prefix.si_family == AF_INET6))) return;
  SetEvent(router->resync_event_);
}

void CALLBACK Router::OnInterfaceChange(PVOID context, PMIB_IPINTERFACE_ROW row,
                                        MIB_NOTIFICATION_TYPE type) {
  auto* router = static_cast<Router*>(context);
  // A tunnel interface coming back is reconfigured by its engine, which may
  // replace the routes and allowed addresses this router added. One that goes
  // away may be lost for good.
  if ((type != MibAddInstance && type != MibDeleteInstance) || !row ||
      row->InterfaceLuid.Value != router->watched_tunnel_)
    return;
  SetEvent(router->resync_event_);
}

bool Router::StartListeners(SplitTunnelDomainFailure* failure) {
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
      // Access denied: the program holds the port of every local address. No
      // other address of ours would be free either.
      const int error = WSAGetLastError();
      if (error == WSAEADDRINUSE || error == WSAEACCES)
        *failure = SplitTunnelDomainFailure::port_in_use;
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
  // Before the rule is written: no later change of its place goes unseen.
  policy_watch_.Start();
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
  policy_watch_.Stop();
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
  // A watch Windows refused from the start never signals: look at intervals.
  DWORD timeout = policy_watch_.Arm() ? INFINITE : kReleaseRetryMs;
  while (true) {
    const HANDLE events[] = {resync_event_, policy_watch_.event()};
    const DWORD signaled = WaitForMultipleObjects(events[1] ? 2 : 1, events, FALSE, timeout);
    if (stopping_) return;
    const bool policy = signaled == WAIT_OBJECT_0 + 1;
    const bool changed = !policy && signaled != WAIT_TIMEOUT;
    if (policy) {
      policy_watch_.Signaled();
      Sleep(kPolicyDelayMs);  // a refresh changes many keys at once
    }
    // Let the engine or Windows finish reconfiguring before re-applying.
    for (DWORD waited = 0; changed && waited < kResyncDelayMs && !stopping_; waited += 100) Sleep(100);
    if (stopping_) return;
    // Armed again before the rule is checked, so that no change is missed.
    const bool watched = policy_watch_.Arm();
    std::lock_guard<std::mutex> lock(mutex_);
    timeout = SettleLossLocked(GetTickCount64());
    if (!watched) timeout = std::min(timeout, kReleaseRetryMs);
    if (changed) ReapplyLocked();
  }
}

// Writes the rule again if it is missing, partial, or no longer where the DNS
// client reads it: Group Policy can create, refresh or remove its own table
// during a connection. A copy left in the other table is not read, and goes
// with the stop. False if Windows refused.
bool Router::KeepRuleLocked() {
  const auto& domains = state_.session.policy.domains;
  if (state_.rule_written && rule_domains_ == domains && RuleInForce(rule_name_)) return true;
  // The stop removes the rule even if it is only partially written; until the
  // DNS client has loaded it, the next call writes it again.
  state_.rule_written = true;
  rule_domains_.clear();
  if (!WriteRule(rule_name_, domains)) return false;
  rule_domains_ = domains;
  return true;
}

// A tunnel lost for good, without a disconnect, must not leave the listed
// names unresolvable while the rest of the network works. Once a reconnection
// had its chance and no policy confines traffic, the rule and the routes are
// removed: these names then resolve as without the VPN. What was learned stays
// for the next tunnel. The kill switch keeps the rule: nothing would answer
// these names anyway. Returns how long to wait before the next call.
DWORD Router::SettleLossLocked(std::uint64_t now) {
  if (!state_.running) {
    // What the last stop left behind.
    if (!WorkRemains()) return INFINITE;
    const bool rule = RuleMayServe();
    const auto owner = state_.session.owner;
    CleanUpLocked();
    SplitTunnelDomainDiagnostics::Scope deferred(deferred_events_);
    if (rule && !RuleMayServe()) ResolverDiagnostic(owner).Record("nrpt_cleanup_succeeded", "retry");
    if (WorkRemains()) return kReleaseRetryMs;
    ResolverDiagnostic(owner).Record("stop_succeeded", "retry");
    return INFINITE;
  }
  if (attached_ && TunnelInterface(state_.session.tunnel_luid) != 0) {
    // The same interface may have come back before its engine attached it
    // again.
    lost_at_.reset();
    return KeepRuleLocked() ? INFINITE : kReleaseRetryMs;
  }
  if (!state_.rule_written) return INFINITE;
  if (!lost_at_) lost_at_ = now;
  const std::uint64_t due = *lost_at_ + (state_.session.policy.mode == SplitTunnelMode::include
                                             ? kInclusionReleaseDelayMs : kExclusionReleaseDelayMs);
  if (now < due) {
    const auto left = static_cast<DWORD>(due - now);
    return KeepRuleLocked() ? left : std::min(left, kReleaseRetryMs);
  }
  if (!IsNetworkProtectionStateKnown()) return kReleaseRetryMs;
  const auto protection = GetNetworkProtectionStatus(state_.session.owner);
  if (protection.active &&
      (protection.kill_switch || protection.phase == NetworkProtectionStatus::Phase::tunnel))
    return kReleaseRetryMs;
  ++generation_;
  bool routes = true;
  for (auto& [key, entry] : state_.learned) routes = RemoveRouteLocked(&entry.route) && routes;
  // Forgotten even if the removal fails: it may have been partial, and the
  // next tunnel must then write the rule again.
  rule_domains_.clear();
  const bool deleted = DeleteRules(&rule_name_, false, state_.notification);
  if (!SubmitRuleRemoval(state_.notification) || !deleted || !routes) return kReleaseRetryMs;
  state_.rule_written = false;
  SplitTunnelDomainDiagnostics::Scope deferred(deferred_events_);
  ResolverDiagnostic(state_.session).Record("nrpt_released", "tunnel_lost");
  return INFINITE;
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
    snapshot.blocked_local = BlockedLocalNetworkPrefixes(state_.session.policy);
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
  // would be reached outside the VPN. Nor does it get an SVCB or HTTPS record:
  // it may name another host, which the rule does not send here.
  if (include && ((!snapshot.tunnel_ipv6 && query.question.type == split_dns::kTypeAaaa) ||
                  query.question.type == split_dns::kTypeSvcb ||
                  query.question.type == split_dns::kTypeHttps))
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
  // The application would get addresses that nothing below steers.
  if (include && answer.incomplete) return reply_with(split_dns::kRcodeServerFailure);

  if (answer.rcode == split_dns::kRcodeNoError && !answer.addresses.empty()) {
    if (include && !snapshot.tunnel_ipv6 && answer.has_ipv6)
      return reply_with(split_dns::kRcodeServerFailure);
    const auto steerable = split_dns::SteerableSplitTunnelAddresses(
        answer.addresses, snapshot.mode, !include || snapshot.tunnel_ipv6, snapshot.vpn_dns,
        snapshot.endpoints, snapshot.blocked_local);
    // Inclusion fails closed: an address left outside the tunnel must not
    // reach the application. A failed exclusion only keeps it in the VPN.
    if (!steerable.empty() && !Apply(snapshot.generation, steerable, answer.lifetime) && include)
      return reply_with(split_dns::kRcodeServerFailure);
  }
  // An exclusion can hand them over: they only stay in the VPN.
  if (include) split_dns::KeepSteeredSections(&reply, answer);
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
    desired = ExclusionRoute(table, state_.session.tunnel_luid, entry->prefix);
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
  if (!state_.running || !attached_ || !state_.rule_written || state_.learned.empty()) return;
  const bool include = state_.session.policy.mode == SplitTunnelMode::include;
  std::vector<IpPrefix> addresses;
  for (const auto& [key, entry] : state_.learned) addresses.push_back(entry.prefix);
  // A reconnection can start from a policy that knows none of them. Filters
  // first, as in Apply: without its permit, an excluded address would be
  // routed outside the tunnel only to be blocked there.
  const bool filtered = AddSplitTunnelDomainAddresses(state_.session.policy, addresses);
  const auto table = ReadForwardingTable();
  for (auto& [key, entry] : state_.learned) {
    if (filtered || include) EnsureRouteLocked(&entry, table);
    else RemoveRouteLocked(&entry.route);
  }
  if (include && state_.session.admit_in_tunnel)
    state_.session.admit_in_tunnel(addresses);
}

// Forgets learned addresses, so that they follow the ordinary traffic again.
// False if nothing changed for them, or only until the next answer.
bool Router::ForgetLocked(const std::vector<std::string>& keys) {
  const auto& policy = state_.session.policy;
  std::vector<IpPrefix> addresses, admitted;
  for (const auto& key : keys) {
    const auto& address = state_.learned.at(key).prefix;
    addresses.push_back(address);
    // The peer keeps what its own configuration may name.
    const auto covers = [&](const IpPrefix& prefix) { return IpPrefixContains(prefix, address); };
    if (std::none_of(policy.prefixes.begin(), policy.prefixes.end(), covers) &&
        std::none_of(vpn_dns_.begin(), vpn_dns_.end(), covers)) admitted.push_back(address);
  }
  if (policy.mode == SplitTunnelMode::include && state_.session.release_from_tunnel &&
      !admitted.empty() && !state_.session.release_from_tunnel(admitted)) return false;
  if (!RemoveSplitTunnelDomainAddresses(policy, addresses)) return false;
  for (const auto& key : keys) {
    const auto entry = state_.learned.find(key);
    if (RemoveRouteLocked(&entry->second.route)) state_.learned.erase(entry);
  }
  return true;
}

// Whether `fresh` more addresses fit, once unused ones have made room.
bool Router::MakeRoomLocked(std::size_t fresh, std::uint64_t now) {
  if (fresh == 0) return true;
  const std::size_t wanted = state_.learned.size() + fresh;
  if (wanted <= kUsualLearnedAddresses) return true;
  SplitTunnelDomainDiagnostics::Scope deferred(deferred_events_);
  if (const auto connected = ConnectedAddresses()) {
    const auto unused = split_dns::UnusedAddresses(
        state_.learned, now, wanted - kUsualLearnedAddresses + kReplacedAddresses,
        [&](const std::string& key) { return connected->count(key) != 0; });
    if (!unused.empty() && ForgetLocked(unused) && !replacement_recorded_) {
      replacement_recorded_ = true;
      ResolverDiagnostic(state_.session).Record("addresses_replaced");
    }
  }
  if (state_.learned.size() + fresh <= kMaxSplitTunnelDomainAddresses) return true;
  if (!limit_recorded_) {
    limit_recorded_ = true;
    ResolverDiagnostic(state_.session).Record("address_limit_reached");
  }
  return false;
}

// `lifetime`: seconds the answer that carries these addresses may be cached.
bool Router::Apply(std::uint64_t generation, const std::vector<IpPrefix>& addresses,
                   std::uint32_t lifetime, std::uint64_t now) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (generation != generation_ || !state_.running || !attached_) return false;
  const std::uint64_t unused_after =
      now + std::uint64_t{std::min(lifetime, kMaxAnswerLifetimeS)} * 1000 + kUnusedAddressDelayMs;
  std::vector<IpPrefix> fresh;
  for (const auto& address : addresses) {
    const auto known = state_.learned.find(FormatIpPrefix(address));
    if (known == state_.learned.end()) fresh.push_back(address);
    else known->second.unused_after = std::max(known->second.unused_after, unused_after);
  }
  if (!MakeRoomLocked(fresh.size(), now)) return false;
  // Filters first: an excluded address is permitted, an included one is
  // blocked outside the tunnel, before any route sends it anywhere. Known
  // addresses are listed too: a policy rebuilt since then may lack them.
  if (!AddSplitTunnelDomainAddresses(state_.session.policy, addresses)) return false;
  for (const auto& address : fresh)
    state_.learned.emplace(FormatIpPrefix(address), Learned{address, {}, unused_after});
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

// Windows may still send the listed names to the resolver's address.
bool Router::RuleMayServe() const { return state_.rule_written || state_.notification.pending; }

// The resolver runs, or a stop left the rule, its reload or a route behind.
bool Router::WorkRemains() const { return state_.HasWork() || RuleMayServe(); }

// Removes the routes and the rule. False if Windows kept any of them. A DNS
// client that has yet to reload its rules is no failure: RuleMayServe tells.
bool Router::CleanUpLocked() {
  const bool success = state_.FinishStop(
      [this](Route& route) { return RemoveRouteLocked(&route); },
      [this] {
        if (!DeleteRules(&rule_name_, false, state_.notification)) return false;
        rule_domains_.clear();
        return true;
      });
  SubmitRuleRemoval(state_.notification);
  return success;
}

bool Router::StopLocked(const char* reason) {
  bool was_active = false;
  deferred_events_.Flush();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    was_active = WorkRemains();
    ++generation_;
    state_.running = false;
    attached_ = false;
    lost_at_.reset();
    replacement_recorded_ = limit_recorded_ = false;
  }
  if (!was_active && !udp_thread_.joinable()) return true;
  // An administrator can release another user's runtime. Stop records only
  // need the protocol and the cleanup step, not the previous policy details.
  const ResolverDiagnostic diagnostic(state_.session.owner);
  diagnostic.Record("stop_started", reason);
  bool success = true;
  bool retry = false;
  const char* rule_event = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const bool rule = RuleMayServe();
    success = CleanUpLocked();
    retry = WorkRemains();
    if (rule)
      rule_event = state_.rule_written ? "nrpt_cleanup_failed"
                   : RuleMayServe()    ? "nrpt_reload_pending"
                                       : "nrpt_cleanup_succeeded";
    servers_.clear();
    vpn_dns_.clear();
    endpoints_.clear();
  }
  if (rule_event) diagnostic.Record(rule_event);
  // The ports close last: until then, another program could take them and
  // answer these names. While they are held, every question is refused, and
  // the resynchronization thread retries the removal. A route left behind
  // needs that thread too: the next tunnel's filters block its address.
  ClearSplitTunnelDomainAddresses();
  if (!retry) StopThreads();
  else if (resync_event_) SetEvent(resync_event_);
  FlushResolverCache();
  diagnostic.Record(success ? "stop_succeeded" : "stop_failed", reason);
  return success;
}

bool Router::Attach(const SplitTunnelDomainSession& session, SplitTunnelDomainFailure* failure) {
  const ResolverDiagnostic diagnostic(session);
  diagnostic.Record("attach_started");
  std::lock_guard<std::mutex> control(control_mutex_);
  deferred_events_.Flush();
  if (session.policy.domains.empty() || !session.policy.active()) {
    const char* reason = session.policy.domains.empty() ? "no_domains" : "inactive_policy";
    diagnostic.Record("attach_skipped", reason);
    // Nothing to install. What the stop could not remove is retried, and only
    // concerns the names of the previous policy.
    StopLocked(reason);
    return true;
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
    // Still held for Windows since a stop, or opened now.
    if (!udp_thread_.joinable() && !StartListeners(failure)) {
      diagnostic.Record("listeners_failed",
                        *failure == SplitTunnelDomainFailure::port_in_use ? "port_in_use" : nullptr);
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
    if (!state_.rule_written || rule_domains_ != session.policy.domains || !RuleInForce(rule_name_)) {
      if (WriteRule(rule_name_, session.policy.domains, failure)) {
        state_.rule_written = true;
        rule_domains_ = session.policy.domains;
        rule_event = "nrpt_written";
      } else {
        // A partially written key may exist: it is removed with the stop.
        state_.rule_written = true;
        success = false;
        rule_event = *failure == SplitTunnelDomainFailure::dns_client_stopped ? "nrpt_dns_client_stopped"
                                                                              : "nrpt_write_failed";
      }
    }
    if (success) {
      state_.running = true;
      attached_ = true;
      lost_at_.reset();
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
  lost_at_ = GetTickCount64();
  // A question still waiting for its answer belongs to the lost tunnel, even
  // if the next one is attached before it ends.
  ++generation_;
  // Routes into a tunnel that is going away are useless, and on a reused
  // OpenVPN DCO adapter they would read as foreign configuration.
  if (state_.session.policy.mode == SplitTunnelMode::include)
    for (auto& [key, entry] : state_.learned) RemoveRouteLocked(&entry.route);
  // Without another attach, SettleLossLocked releases the names.
  if (resync_event_) SetEvent(resync_event_);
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

bool AttachSplitTunnelDomains(const SplitTunnelDomainSession& session, SplitTunnelDomainFailure* failure) {
  SplitTunnelDomainFailure ignored;
  if (!failure) failure = &ignored;
  *failure = SplitTunnelDomainFailure::other;
  try {
    return TheRouter().Attach(session, failure);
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
    const bool deleted = DeleteRules(nullptr, true, notification);
    return SubmitRuleRemoval(notification) && deleted;
  } catch (...) {
    return false;
  }
}

}  // namespace fuzevpn
