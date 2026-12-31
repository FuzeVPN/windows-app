// SPDX-License-Identifier: MPL-2.0
#include "api_bootstrap_resolver.h"
#include "api_bootstrap_dns.h"
#include "direct_dns_lookup.h"
#include "network_protection.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wincrypt.h>

#include <algorithm>
#include <cstring>
#include <deque>
#include <mutex>
#include <utility>

namespace {
class Socket {
 public:
  explicit Socket(SOCKET value) : value_(value) {}
  ~Socket() { if (value_ != INVALID_SOCKET) closesocket(value_); }
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  SOCKET get() const { return value_; }
 private:
  SOCKET value_;
};

struct Server {
  SOCKADDR_STORAGE address{};
  int length = 0;
  NET_IFINDEX interface_index = 0;  // 0 for a local resolver only.
};

// A resolver running on this PC (DNS filter, encrypted DNS proxy, company
// agent), configured as 127.0.0.0/8 or ::1 on a physical adapter.
bool IsLocalResolver(const Server& server) {
  if (server.address.ss_family == AF_INET)
    return (ntohl(reinterpret_cast<const SOCKADDR_IN*>(&server.address)->sin_addr.s_addr) >> 24) == 127;
  return IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const SOCKADDR_IN6*>(&server.address)->sin6_addr) != 0;
}

bool IsAutomaticIpv6DnsPlaceholder(const IN6_ADDR& address) {
  // Windows reports these obsolete defaults on virtual adapters which have
  // no configured IPv6 DNS. They must not consume the bounded server list
  // before a real adapter's configured DNS is examined.
  constexpr std::array<std::uint8_t, 16> prefix{
      0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0};
  return std::equal(prefix.begin(), prefix.end() - 1, address.u.Byte) &&
      address.u.Byte[15] >= 1 && address.u.Byte[15] <= 3;
}

std::vector<Server> Servers(bool* ipv4_only_out = nullptr, bool require_ipv4 = false) {
  bool ipv4_only = false;
  const auto preferred_luid = NetworkProtectionBootstrapTunnelLuid(&ipv4_only);
  ipv4_only = ipv4_only || require_ipv4;
  if (ipv4_only_out) *ipv4_only_out = ipv4_only;
  ULONG size = 15 * 1024;
  std::vector<BYTE> buffer;
  ULONG status = ERROR_BUFFER_OVERFLOW;
  for (unsigned attempt = 0; attempt < 3 && status == ERROR_BUFFER_OVERFLOW; ++attempt) {
    if (size > 1024 * 1024) return {};
    buffer.resize(size);
    status = GetAdaptersAddresses(AF_UNSPEC,
        GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
        nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  }
  if (status != NO_ERROR) return {};
  std::vector<Server> servers;
  const auto* const adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
  // While the protected tunnel adapter is up, its DNS servers are the only
  // ones queried. A slow or silent tunnel resolver must not send the lookup
  // in clear through another adapter's DNS: resolution fails closed instead.
  // (WireGuard /0 also installs its own service-SID firewall, so the main
  // runtime must use tunnel DNS while that firewall exists, even with the same
  // EXE.) Only when no such adapter is up, before a tunnel exists or after it
  // is gone, are the other adapters' configured DNS servers used.
  bool tunnel_up = false;
  for (auto* adapter = adapters; adapter && preferred_luid != 0; adapter = adapter->Next) {
    if (adapter->Luid.Value == preferred_luid && adapter->OperStatus == IfOperStatusUp &&
        adapter->IfType != IF_TYPE_SOFTWARE_LOOPBACK) {
      tunnel_up = true;
      break;
    }
  }
  for (auto* adapter = adapters; adapter && servers.size() < 8; adapter = adapter->Next) {
    if (adapter->OperStatus != IfOperStatusUp ||
        adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    if (tunnel_up && adapter->Luid.Value != preferred_luid) continue;
    for (auto* dns = adapter->FirstDnsServerAddress; dns && servers.size() < 8;
         dns = dns->Next) {
      const auto* source = dns->Address.lpSockaddr;
      if (!source) continue;
      Server server;
      if (source->sa_family == AF_INET &&
          dns->Address.iSockaddrLength >= static_cast<int>(sizeof(SOCKADDR_IN))) {
        auto* ipv4 = reinterpret_cast<SOCKADDR_IN*>(&server.address);
        *ipv4 = *reinterpret_cast<const SOCKADDR_IN*>(source);
        const auto address = ntohl(ipv4->sin_addr.s_addr);
        if (!address || address == 0xffffffffU || (address & 0xf0000000U) == 0xe0000000U)
          continue;
        ipv4->sin_port = htons(53);
        server.length = sizeof(*ipv4);
        server.interface_index = adapter->IfIndex;
      } else if (source->sa_family == AF_INET6 &&
                 dns->Address.iSockaddrLength >= static_cast<int>(sizeof(SOCKADDR_IN6)) &&
                 // ::1 sends nothing over IPv6: the IPv6 block leaves it alone.
                 (!ipv4_only || IN6_IS_ADDR_LOOPBACK(
                     &reinterpret_cast<const SOCKADDR_IN6*>(source)->sin6_addr))) {
        auto* ipv6 = reinterpret_cast<SOCKADDR_IN6*>(&server.address);
        *ipv6 = *reinterpret_cast<const SOCKADDR_IN6*>(source);
        if (IN6_IS_ADDR_UNSPECIFIED(&ipv6->sin6_addr) || IN6_IS_ADDR_MULTICAST(&ipv6->sin6_addr) ||
            IsAutomaticIpv6DnsPlaceholder(ipv6->sin6_addr))
          continue;
        ipv6->sin6_port = htons(53);
        if (IN6_IS_ADDR_LINKLOCAL(&ipv6->sin6_addr) && !ipv6->sin6_scope_id)
          ipv6->sin6_scope_id = adapter->Ipv6IfIndex;
        server.length = sizeof(*ipv6);
        server.interface_index = adapter->Ipv6IfIndex;
      } else continue;
      if (IsLocalResolver(server)) server.interface_index = 0;
      bool duplicate = false;
      for (const auto& previous : servers) {
        if (previous.length == server.length &&
            previous.interface_index == server.interface_index &&
            std::memcmp(&previous.address, &server.address, server.length) == 0)
          duplicate = true;
      }
      if (!duplicate) servers.push_back(server);
    }
  }
  return servers;
}

bool Ready(SOCKET socket, bool write, ULONGLONG deadline) {
  const auto now = GetTickCount64();
  if (now >= deadline) return false;
  const auto remaining = deadline - now;
  timeval timeout{static_cast<long>(remaining / 1000),
                  static_cast<long>((remaining % 1000) * 1000)};
  fd_set handles;
  FD_ZERO(&handles);
  FD_SET(socket, &handles);
  return select(0, write ? nullptr : &handles, write ? &handles : nullptr,
                nullptr, &timeout) > 0;
}

bool Connect(SOCKET socket, const Server& server, ULONGLONG deadline) {
  // Windows refuses a loopback destination to a socket held to a physical
  // adapter, and never routes that destination anywhere else.
  if (!IsLocalResolver(server)) {
    if (!server.interface_index) return false;
    const DWORD index = server.address.ss_family == AF_INET
        ? htonl(server.interface_index) : server.interface_index;
    if (setsockopt(socket, server.address.ss_family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
                   server.address.ss_family == AF_INET ? IP_UNICAST_IF : IPV6_UNICAST_IF,
                   reinterpret_cast<const char*>(&index), sizeof(index)) != 0) return false;
  }
  u_long nonblocking = 1;
  if (ioctlsocket(socket, FIONBIO, &nonblocking) != 0) return false;
  if (connect(socket, reinterpret_cast<const SOCKADDR*>(&server.address), server.length) == 0)
    return true;
  if (WSAGetLastError() != WSAEWOULDBLOCK || !Ready(socket, true, deadline)) return false;
  int error = 0;
  int size = sizeof(error);
  return getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) == 0 &&
         error == 0;
}

bool Transfer(SOCKET socket, std::uint8_t* bytes, std::size_t count,
              bool write, ULONGLONG deadline) {
  std::size_t transferred = 0;
  while (transferred < count) {
    if (!Ready(socket, write, deadline)) return false;
    const auto remaining = static_cast<int>(count - transferred);
    const int result = write
        ? send(socket, reinterpret_cast<const char*>(bytes + transferred), remaining, 0)
        : recv(socket, reinterpret_cast<char*>(bytes + transferred), remaining, 0);
    if (result == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
    if (result <= 0) return false;
    transferred += static_cast<std::size_t>(result);
  }
  return true;
}

bool Exchange(const Server& server, std::vector<std::uint8_t> query,
              bool tcp, ULONGLONG deadline, std::vector<std::uint8_t>* response) {
  Socket socket(WSASocketW(server.address.ss_family, tcp ? SOCK_STREAM : SOCK_DGRAM,
      tcp ? IPPROTO_TCP : IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
  if (socket.get() == INVALID_SOCKET || !Connect(socket.get(), server, deadline)) return false;
  if (tcp) {
    std::vector<std::uint8_t> frame;
    fuzevpn::bootstrap::Put16(&frame, static_cast<std::uint16_t>(query.size()));
    frame.insert(frame.end(), query.begin(), query.end());
    if (!Transfer(socket.get(), frame.data(), frame.size(), true, deadline)) return false;
    std::uint8_t prefix[2]{};
    if (!Transfer(socket.get(), prefix, sizeof(prefix), false, deadline)) return false;
    const auto length = static_cast<std::size_t>((prefix[0] << 8) | prefix[1]);
    if (length < 12 || length > fuzevpn::bootstrap::kMaximumResponse) return false;
    response->resize(length);
    return Transfer(socket.get(), response->data(), response->size(), false, deadline);
  }
  if (!Ready(socket.get(), true, deadline) ||
      send(socket.get(), reinterpret_cast<const char*>(query.data()),
           static_cast<int>(query.size()), 0) != static_cast<int>(query.size()) ||
      !Ready(socket.get(), false, deadline)) return false;
  response->resize(fuzevpn::bootstrap::kMaximumResponse);
  const int size = recv(socket.get(), reinterpret_cast<char*>(response->data()),
                        static_cast<int>(response->size()), 0);
  if (size <= 0) return false;
  response->resize(static_cast<std::size_t>(size));
  return true;
}

// The last answer obtained for each name. A kill switch armed without a tunnel
// also blocks the questions a local resolver forwards, so when the PC has no
// other DNS server that answer stands in for a new one. The API's certificate
// and the VPN server's key authenticate the peer, not its address.
struct KnownHost {
  std::string host;
  bool public_only = false;
  std::vector<fuzevpn::bootstrap::Address> addresses;
};
constexpr std::size_t kMaximumKnownHosts = 8;
std::mutex known_hosts_mutex;
std::deque<KnownHost> known_hosts;

void RememberHost(const std::string& host, bool public_only,
                  const std::vector<fuzevpn::bootstrap::Address>& addresses) {
  std::lock_guard<std::mutex> lock(known_hosts_mutex);
  std::erase_if(known_hosts, [&](const KnownHost& known) {
    return known.host == host && known.public_only == public_only;
  });
  known_hosts.push_back({host, public_only, addresses});
  if (known_hosts.size() > kMaximumKnownHosts) known_hosts.pop_front();
}

std::vector<fuzevpn::bootstrap::Address> RecallHost(const std::string& host, bool public_only,
                                                    bool ipv4_only) {
  std::lock_guard<std::mutex> lock(known_hosts_mutex);
  for (const auto& known : known_hosts) {
    if (known.host != host || known.public_only != public_only) continue;
    auto addresses = known.addresses;
    if (ipv4_only)
      std::erase_if(addresses, [](const fuzevpn::bootstrap::Address& address) { return address.ipv6; });
    return addresses;
  }
  return {};
}

bool OnlyLocalResolvers(const std::vector<Server>& servers) {
  return !servers.empty() && std::all_of(servers.begin(), servers.end(), IsLocalResolver);
}

bool ProtectionActive() {
  return IsNetworkProtectionActive(NetworkProtectionOwner::wire_guard) ||
         IsNetworkProtectionActive(NetworkProtectionOwner::open_vpn);
}

bool ResolveDirectAddresses(const std::string& host, bool public_only, bool require_ipv4,
                            std::uint64_t connection_deadline,
                            std::vector<std::string>* addresses) {
  if (!addresses) return false;
  addresses->clear();
  std::string canonical_host;
  if (!fuzevpn::bootstrap::CanonicalHost(host, &canonical_host)) return false;
  const std::uint64_t started = GetTickCount64();
  const auto deadline = connection_deadline
      ? std::min(started + 6000, connection_deadline) : started + 6000;
  if (started >= deadline) return false;
  WSADATA winsock{};
  if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return false;
  struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
  HCRYPTPROV provider = 0;
  if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
    return false;
  struct CryptoCleanup {
    HCRYPTPROV provider;
    ~CryptoCleanup() { CryptReleaseContext(provider, 0); }
  } crypto_cleanup{provider};
  std::vector<fuzevpn::bootstrap::Address> resolved;
  bool ipv4_only = false;
  // The API lookup runs beside the connect of another request: once the
  // tunnel changes, no question goes to the DNS servers listed before it.
  const auto tunnel = NetworkProtectionBootstrapTunnelLuid();
  const auto servers = Servers(&ipv4_only, require_ipv4);
  // The protection may be what keeps a local resolver silent: with an address
  // to fall back on, it is asked once only.
  const auto known = OnlyLocalResolvers(servers) && ProtectionActive()
      ? RecallHost(canonical_host, public_only, ipv4_only)
      : std::vector<fuzevpn::bootstrap::Address>();
  if (!fuzevpn::bootstrap::LookupServers(servers, canonical_host, public_only, ipv4_only, deadline,
      []() -> std::uint64_t { return GetTickCount64(); },
      [provider](std::uint16_t* id) {
        return CryptGenRandom(provider, sizeof(*id), reinterpret_cast<BYTE*>(id)) != FALSE;
      },
      [&](const Server& server, std::vector<std::uint8_t> query, bool tcp, std::uint64_t until,
          std::vector<std::uint8_t>* response) {
        if (public_only && NetworkProtectionBootstrapTunnelLuid() != tunnel) return false;
        return Exchange(server, std::move(query), tcp, until, response);
      },
      [](std::uint64_t until) {
        const auto now = GetTickCount64();
        if (now < until) Sleep(static_cast<DWORD>(until - now));
      }, &resolved,
      known.empty() ? fuzevpn::bootstrap::kMaximumLookupRounds : 1)) {
    if (known.empty()) return false;
    resolved = known;
  } else {
    RememberHost(canonical_host, public_only, resolved);
  }
  for (const auto& address : resolved) {
    char text[INET6_ADDRSTRLEN]{};
    if (InetNtopA(address.ipv6 ? AF_INET6 : AF_INET, address.bytes.data(), text,
                  static_cast<DWORD>(sizeof(text)))) addresses->emplace_back(text);
  }
  return !addresses->empty();
}
}  // namespace

bool ResolveApiBootstrapAddresses(std::vector<std::string>* addresses) {
  return ResolveDirectAddresses(fuzevpn::bootstrap::kHost, true, false, 0, addresses);
}

// The requests of every account wait meanwhile, and a local resolver that
// works answers much sooner.
constexpr std::uint64_t kLearningBudgetMs = 1500;

void LearnApiBootstrapAddresses() {
  if (ProtectionActive() || !RecallHost(fuzevpn::bootstrap::kHost, true, false).empty() ||
      !OnlyLocalResolvers(Servers())) return;
  std::vector<std::string> addresses;
  (void)ResolveDirectAddresses(fuzevpn::bootstrap::kHost, true, false,
                               GetTickCount64() + kLearningBudgetMs, &addresses);
}

bool ResolveWireGuardEndpointAddresses(const std::string& host,
                                      std::uint64_t connection_deadline,
                                      bool ipv4_only,
                                      std::vector<std::string>* addresses) {
  return ResolveDirectAddresses(host, false, ipv4_only, connection_deadline, addresses);
}
