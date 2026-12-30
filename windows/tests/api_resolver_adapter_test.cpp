// SPDX-License-Identifier: MPL-2.0
// Exercise the production adapter selection with synthetic adapter/DNS lists.
// No real adapter query, policy or service mutation is performed; the only
// sockets are a DNS server of this process on a loopback port and its client.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include "../runner/api_bootstrap_dns.h"
#include "../runner/network_protection.h"

namespace {
struct Fixture {
  IP_ADAPTER_ADDRESSES adapter{};
  std::vector<IP_ADAPTER_DNS_SERVER_ADDRESS> dns;
  std::vector<SOCKADDR_STORAGE> sockets;
};
std::vector<std::unique_ptr<Fixture>> fixtures;
std::atomic<std::uint64_t> fixture_preferred_luid{0};
bool fixture_ipv4_only = false;
bool fixture_protection_active = false;
ULONG adapter_error = NO_ERROR;
unsigned adapter_queries = 0;
Fixture& Add(NET_IFINDEX index, std::uint64_t luid,
    std::initializer_list<const char*> servers, bool up = true, bool loopback = false) {
  auto fixture = std::make_unique<Fixture>();
  auto& out = *fixture;
  out.adapter.Length = sizeof(out.adapter);
  out.adapter.IfIndex = out.adapter.Ipv6IfIndex = index;
  out.adapter.Luid.Value = luid;
  out.adapter.OperStatus = up ? IfOperStatusUp : IfOperStatusDown;
  out.adapter.IfType = loopback ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
  out.dns.resize(servers.size()); out.sockets.resize(servers.size());
  size_t slot = 0;
  for (const char* server : servers) {
    auto& dns = out.dns[slot];
    auto& storage = out.sockets[slot];
    if (std::strchr(server, ':')) {
      auto* address = reinterpret_cast<SOCKADDR_IN6*>(&storage);
      address->sin6_family = AF_INET6;
      if (InetPtonA(AF_INET6, server, &address->sin6_addr) != 1) std::terminate();
      dns.Address.iSockaddrLength = sizeof(*address);
    } else {
      auto* address = reinterpret_cast<SOCKADDR_IN*>(&storage);
      address->sin_family = AF_INET;
      if (InetPtonA(AF_INET, server, &address->sin_addr) != 1) std::terminate();
      dns.Address.iSockaddrLength = sizeof(*address);
    }
    dns.Address.lpSockaddr = reinterpret_cast<SOCKADDR*>(&storage);
    dns.Next = slot + 1 < out.dns.size() ? &out.dns[slot + 1] : nullptr;
    ++slot;
  }
  out.adapter.FirstDnsServerAddress = out.dns.empty() ? nullptr : out.dns.data();
  if (!fixtures.empty()) fixtures.back()->adapter.Next = &out.adapter;
  fixtures.push_back(std::move(fixture));
  return out;
}
void Reset() {
  fixtures.clear();
  fixture_preferred_luid = 0;
  fixture_ipv4_only = false;
  fixture_protection_active = false;
  adapter_error = NO_ERROR;
  adapter_queries = 0;
}
ULONG WINAPI FixtureAdapters(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES target, PULONG size) {
  ++adapter_queries;
  if (adapter_error != NO_ERROR) return adapter_error;
  if (fixtures.empty()) return ERROR_NO_DATA;
  if (*size < sizeof(IP_ADAPTER_ADDRESSES)) {
    *size = sizeof(IP_ADAPTER_ADDRESSES); return ERROR_BUFFER_OVERFLOW;
  }
  std::memcpy(target, &fixtures.front()->adapter, sizeof(*target));
  return NO_ERROR;
}
}
std::uint64_t NetworkProtectionBootstrapTunnelLuid(bool* ipv4_only) {
  if (ipv4_only) *ipv4_only = fixture_ipv4_only;
  return fixture_preferred_luid;
}
bool IsNetworkProtectionActive(NetworkProtectionOwner owner) {
  return owner == NetworkProtectionOwner::wire_guard && fixture_protection_active;
}
// The production port is fixed: a loopback server's traffic goes to the
// fixture server below instead.
u_short fixture_dns_port = 0;
bool fixture_refuse_remote = false;
int WSAAPI FixtureConnect(SOCKET socket, const sockaddr* address, int length) {
  if (fixture_refuse_remote) { WSASetLastError(WSAENETUNREACH); return SOCKET_ERROR; }
  SOCKADDR_STORAGE target{};
  std::memcpy(&target, address, length);
  if (fixture_dns_port != 0)
    reinterpret_cast<SOCKADDR_IN*>(&target)->sin_port = htons(fixture_dns_port);
  return connect(socket, reinterpret_cast<const sockaddr*>(&target), length);
}
#define GetAdaptersAddresses FixtureAdapters
#define connect FixtureConnect
#include "../runner/api_bootstrap_resolver.cpp"
#undef GetAdaptersAddresses
#undef connect

namespace {
unsigned failures = 0;
void Check(bool ok, const char* message) {
  if (!ok) { ++failures; std::cerr << "FAIL: " << message << '\n'; }
}
void VirtualDefaults() {
  for (NET_IFINDEX index : {29U, 20U, 25U})
    Add(index, index, {"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"});
}

// A local resolver of this process, on a loopback port chosen by Windows.
class LocalDnsServer {
 public:
  LocalDnsServer() {
    WSADATA data{};
    Check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "start Winsock");
    socket_ = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                         WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    SOCKADDR_IN address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int length = sizeof(address);
    Check(bind(socket_, reinterpret_cast<SOCKADDR*>(&address), length) == 0 &&
              getsockname(socket_, reinterpret_cast<SOCKADDR*>(&address), &length) == 0,
          "bind the local DNS server");
    fixture_dns_port = ntohs(address.sin_port);
    thread_ = std::thread([this] { Run(); });
  }
  ~LocalDnsServer() {
    closesocket(socket_);
    thread_.join();
    fixture_dns_port = 0;
    WSACleanup();
  }
  // Without upstream it answers SERVFAIL, as a proxy whose own queries the
  // kill switch blocks.
  std::atomic<bool> upstream{true};
  // How many questions it still answers so, as a router whose link comes back.
  std::atomic<unsigned> failing{0};
  std::atomic<unsigned> questions{0};
  std::atomic<bool> silent{false};
  // The protected tunnel that comes up while it is asked, 0 for none.
  std::atomic<std::uint64_t> tunnel_meanwhile{0};

 private:
  void Run() {
    std::vector<std::uint8_t> message(512);
    for (;;) {
      SOCKADDR_STORAGE client{};
      int length = sizeof(client);
      const int size = recvfrom(socket_, reinterpret_cast<char*>(message.data()),
          static_cast<int>(message.size()), 0, reinterpret_cast<SOCKADDR*>(&client), &length);
      if (size < 16) return;
      ++questions;
      if (tunnel_meanwhile != 0) fixture_preferred_luid = tunnel_meanwhile.load();
      if (silent) continue;
      std::vector<std::uint8_t> reply(message.begin(), message.begin() + size);
      bool answers = upstream;
      if (failing != 0) {
        --failing;
        answers = false;
      }
      reply[2] = 0x81;
      reply[3] = answers ? 0x80 : 0x82;
      if (answers && reply[size - 3] == 1) {
        reply[7] = 1;
        for (const int value : {0xc00c, 1, 1, 0, 60, 4})
          fuzevpn::bootstrap::Put16(&reply, static_cast<std::uint16_t>(value));
        reply.insert(reply.end(), {203, 0, 113, 9});
      }
      sendto(socket_, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()),
             0, reinterpret_cast<const SOCKADDR*>(&client), length);
    }
  }
  SOCKET socket_ = INVALID_SOCKET;
  std::thread thread_;
};

void LocalResolver() {
  Reset();
  Add(17, 17, {"127.0.0.1", "::1"});
  Add(18, 18, {"127.0.0.1", "127.0.2.1"});
  const auto servers = Servers();
  Check(servers.size() == 3 && std::all_of(servers.begin(), servers.end(),
            [](const Server& server) { return server.interface_index == 0; }),
        "AUDIT8516-109 a local resolver belongs to no adapter and is listed once");

  Reset();
  Add(17, 17, {"127.0.0.1"});
  LocalDnsServer dns;
  std::vector<std::string> addresses;
  Check(ResolveApiBootstrapAddresses(&addresses) &&
            addresses == std::vector<std::string>{"203.0.113.9"} && dns.questions == 2,
        "AUDIT8516-109 the API resolves through the local resolver of a physical adapter");
  Check(ResolveWireGuardEndpointAddresses("wg.example.test", 0, false, &addresses) &&
            addresses == std::vector<std::string>{"203.0.113.9"},
        "AUDIT8516-109 a WireGuard host name resolves through the local resolver");
  dns.failing = 2;
  Check(ResolveWireGuardEndpointAddresses("waking.example.test", 0, false, &addresses) &&
            addresses == std::vector<std::string>{"203.0.113.9"},
        "the only DNS server is asked again when it fails for a moment");
  dns.failing = 0;

  // A connect may run beside the API lookup.
  dns.questions = 0;
  dns.tunnel_meanwhile = 99;
  ResolveApiBootstrapAddresses(&addresses);
  Check(dns.questions == 1,
        "AUDIT8516-300 no question goes to the previous DNS servers once a tunnel is up");
  dns.tunnel_meanwhile = 0;
  fixture_preferred_luid = 0;

  // The prepared kill switch now blocks the local resolver's own questions.
  dns.upstream = false;
  Check(!ResolveApiBootstrapAddresses(&addresses) && addresses.empty(),
        "without a protection, a resolver that fails is reported as it is");
  fixture_protection_active = true;
  Check(ResolveApiBootstrapAddresses(&addresses) &&
            addresses == std::vector<std::string>{"203.0.113.9"},
        "AUDIT8516-109 the last known API address replaces a local resolver blocked by the protection");
  Check(ResolveWireGuardEndpointAddresses("WG.example.test.", 0, true, &addresses) &&
            addresses == std::vector<std::string>{"203.0.113.9"},
        "AUDIT8516-109 so does the last known address of a WireGuard host name");
  Check(!ResolveWireGuardEndpointAddresses("other.example.test", 0, false, &addresses) &&
            addresses.empty(), "a name that was never resolved stays unresolved");
  // An adapter with its own DNS server is asked, never answered from memory.
  Add(18, 18, {"192.0.2.53"});
  fixture_refuse_remote = true;
  Check(!ResolveApiBootstrapAddresses(&addresses) && addresses.empty(),
        "a reachable DNS server's failure is never hidden by a last known address");
  fixture_refuse_remote = false;

  // Learning: once, before the protection, and only behind a local resolver.
  known_hosts.clear();
  Reset();
  Add(17, 17, {"127.0.0.1"});
  dns.upstream = true;
  dns.questions = 0;
  fixture_protection_active = true;
  LearnApiBootstrapAddresses();
  Check(dns.questions == 0, "nothing is learnt once a protection is armed");
  fixture_protection_active = false;
  LearnApiBootstrapAddresses();
  LearnApiBootstrapAddresses();
  Check(dns.questions == 2, "AUDIT8516-109 the API address is learnt once before the protection");
  known_hosts.clear();
  Add(18, 18, {"192.0.2.53"});
  LearnApiBootstrapAddresses();
  Check(dns.questions == 2, "a PC with an ordinary DNS server is never asked in advance");
  // Every other request waits while a connection is prepared.
  Reset();
  Add(17, 17, {"127.0.0.1", "::1"});
  dns.silent = true;
  const ULONGLONG started = GetTickCount64();
  LearnApiBootstrapAddresses();
  Check(dns.questions > 2 && GetTickCount64() - started < 2000,
        "AUDIT8516-109 a silent local resolver holds a preparation for a moment only");
  dns.silent = false;
  LearnApiBootstrapAddresses();
  fixture_protection_active = true;
  dns.upstream = false;
  Check(ResolveApiBootstrapAddresses(&addresses) &&
            addresses == std::vector<std::string>{"203.0.113.9"},
        "a later preparation learns the address that was missed");
  known_hosts.clear();
  fixture_protection_active = false;
  dns.questions = 0;
  const ULONGLONG failing_since = GetTickCount64();
  LearnApiBootstrapAddresses();
  Check(dns.questions > 2 && GetTickCount64() - failing_since < 2000,
        "a local resolver that fails holds a preparation for a moment only");

  Reset();
  Add(17, 17, {"::1", "fd00::53"});
  fixture_ipv4_only = true;
  const auto ipv6_loopback = Servers();
  Check(ipv6_loopback.size() == 1 && IsLocalResolver(ipv6_loopback.front()),
        "the IPv4-only mode keeps a local resolver configured as ::1");
  known_hosts.clear();
  Reset();
}

void EndpointLookup() {
  using namespace fuzevpn::bootstrap;
  Reset();
  Add(1, 1, {"fd00::53", "10.0.0.1"});
  Add(2, 2, {"10.0.0.2"});
  bool ipv4_only = false;
  const auto servers = Servers(&ipv4_only, true);
  Check(ipv4_only && servers.size() == 2, "endpoint IPv4 preference limits DNS transport");
  std::uint64_t clock = 0;
  bool second_has_ipv4 = true;
  std::vector<unsigned> questions;
  std::vector<Address> result;
  const auto lookup = [&](bool api, bool v4, std::uint64_t limit) {
    questions.clear();
    clock = 0;
    return LookupServers(servers, api ? kHost : "wg.example.test", api, v4, limit,
        [&] { return clock; }, [](std::uint16_t* id) { *id = 42; return true; },
        [&](const Server& server, const std::vector<std::uint8_t>& query, bool tcp,
            std::uint64_t deadline, std::vector<std::uint8_t>* response) {
          Check(!tcp && deadline <= limit, "endpoint lookup exceeded budget");
          const auto type = query[query.size() - 3];
          questions.push_back(server.interface_index * 100 + type);
          if (type == 1 && (server.interface_index == 1 || !second_has_ipv4)) {
            clock = deadline;
            return false;
          }
          *response = query;
          (*response)[2] = 0x81;
          (*response)[3] = 0x80;
          (*response)[7] = 1;
          Put16(response, 0xc00c);
          Put16(response, type);
          Put16(response, 1);
          Put16(response, 0);
          Put16(response, 60);
          Put16(response, type == 1 ? 4 : 16);
          if (type == 1) response->insert(response->end(), {192, 0, 2, 4});
          else response->insert(response->end(), {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0,
                                                  0, 0, 0, 0, 0, 0, 0, 1});
          return true;
        }, [](std::uint64_t) { Check(false, "a lookup without a failed server never pauses"); }, &result);
  };
  Check(lookup(false, true, 6000) && questions == std::vector<unsigned>{101, 201} &&
            result.size() == 1 && !result[0].ipv6 && result[0].bytes[3] == 4,
        "an IPv6-only first resolver must not hide an IPv4 candidate on the second");
  Check(lookup(false, false, 6000) && questions == std::vector<unsigned>{101, 201, 228} &&
            result.size() == 2 && !result.front().ipv6 && result.back().ipv6,
        "AUDIT8516-299 a lost A question never leaves only the IPv6 address of the name");
  second_has_ipv4 = false;
  Check(lookup(false, true, 6000) && questions == std::vector<unsigned>{101, 201, 101, 201, 128} &&
            result.size() == 1 && result.front().ipv6,
        "AAAA-only diagnostic survives exhausting A queries");
  Check(!lookup(false, true, 750) && questions == std::vector<unsigned>{101} && result.empty(),
        "neither the next resolver nor a diagnostic may overrun the connection deadline");
  Check(!lookup(true, true, 6000) && questions == std::vector<unsigned>{101, 201, 101, 201} &&
            clock == 6000 && result.empty(),
        "IPv4-only API bootstrap never asks for AAAA records");
}

// What a scripted DNS server does with one question. The last three are the
// byte that carries the return code of the answer.
enum class Reply { lost, refused, empty, address, failed = 0x82, unknown_name = 0x83, denied = 0x85 };

void LostPackets() {
  using namespace fuzevpn::bootstrap;
  std::uint64_t clock = 0;
  std::vector<unsigned> questions;  // server * 100 + record type
  std::vector<Address> result;
  std::uint64_t limit = 6000;
  bool api = true;
  const auto lookup = [&](std::vector<unsigned> servers, bool v4, auto reply) {
    clock = 0;
    questions.clear();
    return LookupServers(servers, api ? kHost : "wg.example.test", api, v4, limit, [&] { return clock; },
        [](std::uint16_t* id) { *id = 42; return true; },
        [&](unsigned server, const std::vector<std::uint8_t>& query, bool,
            std::uint64_t deadline, std::vector<std::uint8_t>* response) {
          Check(deadline > clock && deadline <= limit, "a question exceeded the lookup budget");
          const unsigned type = query[query.size() - 3];
          questions.push_back(server * 100 + type);
          const auto answer = reply(server, type, deadline - clock);
          if (answer == Reply::lost) clock = deadline;
          if (answer == Reply::lost || answer == Reply::refused) return false;
          *response = query;
          (*response)[2] = 0x81;
          (*response)[3] = answer >= Reply::failed ? static_cast<std::uint8_t>(answer) : 0x80;
          if (answer == Reply::empty || answer >= Reply::failed) return true;
          (*response)[7] = 1;
          for (const int value : {0xc00c, static_cast<int>(type), 1, 0, 60, type == 1 ? 4 : 16})
            Put16(response, static_cast<std::uint16_t>(value));
          if (type == 1) response->insert(response->end(), {203, 0, 113, 9});
          else response->insert(response->end(), {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0,
                                                  0, 0, 0, 0, 0, 0, 0, 9});
          return true;
        },
        [&](std::uint64_t until) {
          Check(until < limit, "a pause leaves time for another question");
          clock = std::max(clock, until);
        }, &result);
  };
  const auto times = [&](unsigned question) {
    return std::count(questions.begin(), questions.end(), question);
  };

  Check(lookup({1}, true, [&](unsigned, unsigned, std::uint64_t) {
          return times(101) == 1 ? Reply::lost : Reply::address;
        }) && result.size() == 1 && clock == 1000,
        "AUDIT8516-299 the only DNS server is asked again after one lost packet");
  Check(lookup({1}, true, [&](unsigned, unsigned, std::uint64_t wait) {
          return wait < 1500 ? Reply::lost : Reply::address;
        }) && result.size() == 1,
        "AUDIT8516-299 a server that needs more than one second gets it when asked again");
  Check(lookup({1}, false, [&](unsigned, unsigned type, std::uint64_t) {
          return type == 1 && times(101) == 1 ? Reply::lost : Reply::address;
        }) && questions == std::vector<unsigned>{101, 101, 128} && !result.front().ipv6,
        "AUDIT8516-299 the A question is repeated before any AAAA answer is accepted");
  Check(lookup({1, 2, 3, 4}, false, [](unsigned server, unsigned, std::uint64_t) {
          return server < 4 ? Reply::lost : Reply::address;
        }) && questions == std::vector<unsigned>{101, 201, 301, 401, 428} && clock == 3000,
        "AUDIT8516-299 three silent servers no longer keep the fourth from being asked");
  Check(!lookup({1}, false, [](unsigned, unsigned, std::uint64_t) { return Reply::lost; }) &&
            clock == 6000 && result.empty(),
        "a server that never answers ends the lookup at its deadline");
  Check(!lookup({1, 2}, false, [](unsigned, unsigned, std::uint64_t) { return Reply::empty; }) &&
            questions == std::vector<unsigned>{101, 128, 201, 228} && clock == 0,
        "servers that all answered are not asked again");
  Check(!lookup({1}, false, [](unsigned, unsigned, std::uint64_t) { return Reply::refused; }) &&
            questions.size() <= 8 && clock == 0,
        "a server that refuses at once is asked a bounded number of times");

  // A server that answers SERVFAIL, here at once, may work a moment later.
  const auto fails = [](unsigned, unsigned, std::uint64_t) { return Reply::failed; };
  Check(lookup({1}, true, [&](unsigned, unsigned, std::uint64_t) {
          return times(101) <= 2 ? Reply::failed : Reply::address;
        }) && result.size() == 1 && clock == 1000,
        "the only DNS server is asked again half a second after each failure");
  Check(!lookup({1}, false, fails) && questions.size() == 8 && clock == 1500,
        "a server that always fails ends the lookup soon");
  Check(lookup({1, 2}, false, [](unsigned server, unsigned, std::uint64_t) {
          return server == 1 ? Reply::failed : Reply::address;
        }) && questions == std::vector<unsigned>{101, 128, 201, 228} && clock == 0,
        "the next server is asked at once after a failure");
  Check(lookup({1}, false, [](unsigned, unsigned type, std::uint64_t) {
          return type == 1 ? Reply::failed : Reply::address;
        }) && questions == std::vector<unsigned>{101, 128} && clock == 0 && result.front().ipv6,
        "a failed A question still lets the IPv6 address of the name be found at once");
  Check(!lookup({1, 2}, true, [](unsigned server, unsigned, std::uint64_t) {
          return server == 1 ? Reply::failed : Reply::lost;
        }) && times(201) == 4 && clock == 6000,
        "a failed server takes no time from the one that stays silent");
  Check(lookup({1, 2, 3}, false, [&](unsigned server, unsigned, std::uint64_t wait) {
          if (server == 3) return times(301) == 1 ? Reply::lost : Reply::address;
          if (wait < 900) return Reply::lost;
          clock += 900;
          return Reply::failed;
        }) && clock == 4600,
        "servers that are slow to fail take no time from one that lost a question");
  Check(lookup({1, 2}, false, [&](unsigned server, unsigned, std::uint64_t) {
          if (server == 1) return times(101) == 1 ? Reply::failed : Reply::address;
          return times(201) == 1 ? Reply::lost : Reply::unknown_name;
        }) && questions == std::vector<unsigned>{101, 128, 201, 201, 228, 101, 128} &&
            clock == 1500,
        "a failed server is asked again once no other stays silent");
  Check(lookup({1, 2}, true, [&](unsigned server, unsigned, std::uint64_t) {
          return server == 2 ? Reply::refused : times(101) == 1 ? Reply::failed : Reply::address;
        }) && clock == 500,
        "a server that refuses at once does not keep a failed one from being asked again");
  for (const auto negative : {Reply::unknown_name, Reply::denied}) {
    Check(!lookup({1, 2}, false, [&](unsigned, unsigned, std::uint64_t) { return negative; }) &&
              questions == std::vector<unsigned>{101, 128, 201, 228} && clock == 0,
          "a name that does not exist, or a refusal, is final");
  }
  limit = 400;
  Check(!lookup({1}, false, fails) && questions == std::vector<unsigned>{101, 128} && clock == 0,
        "no pause runs into the connection deadline");
  api = false;
  limit = 1400;
  Check(!lookup({1}, true, fails) && questions == std::vector<unsigned>{101, 128} && clock == 0,
        "no pause takes the time of the AAAA diagnostic");
  limit = 6000;
  Check(!lookup({1}, true, fails) && clock == 1500 &&
            questions == std::vector<unsigned>{101, 101, 101, 101, 128},
        "an IPv4-only endpoint lookup asks a failed server again, then for AAAA once");
}
}
int main() {
  LocalResolver();
  EndpointLookup();
  LostPackets();
  Reset(); VirtualDefaults(); Add(17, 17, {"192.168.1.1", "192.168.1.2"});
  auto servers = Servers();
  Check(servers.size() == 2 && servers[0].interface_index == 17 &&
      servers[1].interface_index == 17 && servers[0].address.ss_family == AF_INET,
      "nine automatic IPv6 placeholders ahead of Wi-Fi cannot consume its DNS quota");

  Reset(); VirtualDefaults(); Add(17, 17, {"192.168.1.1", "192.168.1.2"});
  Add(42, 4200, {"10.44.0.1"}); fixture_preferred_luid = 4200;
  servers = Servers();
  Check(servers.size() == 1 && servers[0].interface_index == 42,
      "an up tunnel adapter is the only DNS path: no clear-text retry through physical DNS");

  Reset(); Add(17, 17, {"192.168.1.1"}); Add(42, 4200, {"10.44.0.1", "10.44.0.2"});
  fixture_preferred_luid = 4200;
  servers = Servers();
  Check(servers.size() == 2 && servers[0].interface_index == 42 &&
      servers[1].interface_index == 42,
      "every tunnel DNS server is tried, wherever the tunnel adapter is listed");

  Reset(); Add(17, 17, {"192.168.1.1"}); Add(42, 4200, {});
  fixture_preferred_luid = 4200;
  Check(Servers().empty(), "an up tunnel without DNS fails closed instead of using physical DNS");

  Reset(); Add(17, 17, {"192.168.1.1"}); Add(42, 4200, {"10.44.0.1"}, false);
  fixture_preferred_luid = 4200;
  servers = Servers();
  Check(servers.size() == 1 && servers[0].interface_index == 17,
      "a tunnel adapter that is down no longer carries traffic: physical DNS is used");

  Reset(); Add(17, 17, {"192.168.1.1"}); fixture_preferred_luid = 4200;
  servers = Servers();
  Check(servers.size() == 1 && servers[0].interface_index == 17,
      "a recorded tunnel whose adapter is gone leaves the physical DNS usable");

  Reset(); Add(17, 17, {"fd00::53", "fe80::53", "2606:4700:4700::1111"});
  servers = Servers();
  Check(servers.size() == 3 && reinterpret_cast<const SOCKADDR_IN6*>(
      &servers[1].address)->sin6_scope_id == 17,
      "configured private, link-local and global IPv6 DNS remain valid with link-local scope");

  Reset(); Add(17, 17, {"fd00::53", "192.168.1.1"});
  fixture_ipv4_only = true;
  bool ipv4_only = false;
  servers = Servers(&ipv4_only);
  Check(ipv4_only && servers.size() == 1 && servers[0].address.ss_family == AF_INET,
      "IPv4-only bootstrap skips configured IPv6 DNS servers");
  Add(42, 4200, {"fd01::53"}); fixture_preferred_luid = 4200;
  Check(Servers().empty(), "IPv4-only bootstrap never falls back to physical DNS on a live tunnel");

  Reset(); Add(17, 17, {"fec0:0:0:ffff::4", "fec0::1"});
  Check(Servers().size() == 2, "filter is limited to the three Windows automatic defaults");

  Reset(); VirtualDefaults(); Add(17, 17, {"10.1.0.1", "10.1.0.2", "10.1.0.3", "10.1.0.4",
      "10.1.0.5", "10.1.0.6", "10.1.0.7", "10.1.0.8", "10.1.0.9", "10.1.0.10"});
  servers = Servers();
  Check(servers.size() == 8 && servers.front().interface_index == 17 &&
      servers.back().interface_index == 17,
      "eight-server bound still applies after automatic defaults are filtered");

  Reset(); Add(31, 31, {"10.0.0.1"}, false); Add(1, 1, {"127.0.0.1"}, true, true);
  Add(17, 17, {"192.168.1.1", "192.168.1.1"});
  servers = Servers();
  Check(servers.size() == 1 && servers[0].interface_index == 17,
      "down/loopback adapters remain excluded and duplicate DNS on one interface is collapsed");

  Reset(); Add(17, 17, {"192.168.1.1"}); Add(18, 18, {"192.168.1.1"});
  Check(Servers().size() == 2, "same configured DNS on different interfaces keeps distinct bindings");

  Reset(); Add(17, 17, {"::", "ff02::1", "0.0.0.0", "255.255.255.255", "224.0.0.1"});
  Check(Servers().empty(), "unspecified, broadcast and multicast DNS remain rejected");

  Reset(); adapter_error = ERROR_ACCESS_DENIED;
  Check(Servers().empty() && adapter_queries == 1,
      "unknown adapter query has no OS-resolver or public-DNS fallback");
  std::cout << (failures == 0 ? "PASS" : "FAIL") << ": API resolver adapter selection\n";
  return failures == 0 ? 0 : 1;
}
