// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_TUNNEL_TRAFFIC_H_
#define RUNNER_TUNNEL_TRAFFIC_H_

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "api_bootstrap_dns.h"

namespace fuzevpn {

// Makes a tunnel carry something, when nothing else does: only the counters of
// its driver, which must then move, tell whether its server still answers.
inline void SolicitTunnelTraffic(const std::vector<std::string>& resolvers,
                                 const std::vector<std::string>& addresses, std::uint64_t luid_value) {
  WSADATA winsock{};
  if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return;
  NET_LUID luid{};
  luid.Value = luid_value;
  NET_IFINDEX index = 0;
  if (ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR || !index) {
    WSACleanup();
    return;
  }
  // This fixed DNS question merely creates tunneled traffic. No DNS answer is
  // trusted. Only authenticated driver counters can qualify the data path.
  const auto query = bootstrap::Query(0x4655, false);
  for (const auto& dns : resolvers) {
    SOCKADDR_STORAGE destination{};
    auto* ipv4 = reinterpret_cast<SOCKADDR_IN*>(&destination);
    auto* ipv6 = reinterpret_cast<SOCKADDR_IN6*>(&destination);
    int length = 0;
    if (InetPtonA(AF_INET, dns.c_str(), &ipv4->sin_addr) == 1) {
      ipv4->sin_family = AF_INET;
      ipv4->sin_port = htons(53);
      length = sizeof(*ipv4);
    } else if (InetPtonA(AF_INET6, dns.c_str(), &ipv6->sin6_addr) == 1) {
      ipv6->sin6_family = AF_INET6;
      ipv6->sin6_port = htons(53);
      length = sizeof(*ipv6);
    } else continue;
    const auto family = destination.ss_family;
    // Bind both the interface and its assigned source. An unavailable family,
    // unconfigured address or vanished adapter cannot fall back to the LAN.
    SOCKADDR_STORAGE source{};
    source.ss_family = family;
    auto* source4 = reinterpret_cast<SOCKADDR_IN*>(&source);
    auto* source6 = reinterpret_cast<SOCKADDR_IN6*>(&source);
    const auto local = std::find_if(addresses.begin(), addresses.end(),
        [&](const std::string& value) {
          const auto address = value.substr(0, value.find('/'));
          return family == AF_INET ? InetPtonA(AF_INET, address.c_str(), &source4->sin_addr) == 1
                                   : InetPtonA(AF_INET6, address.c_str(), &source6->sin6_addr) == 1;
        });
    if (local == addresses.end()) continue;
    const SOCKET socket = WSASocketW(family, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                                     WSA_FLAG_NO_HANDLE_INHERIT);
    if (socket == INVALID_SOCKET) continue;
    const DWORD interface_index = family == AF_INET ? htonl(index) : index;
    u_long nonblocking = 1;
    if (ioctlsocket(socket, FIONBIO, &nonblocking) == 0 &&
        setsockopt(socket, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
                   family == AF_INET ? IP_UNICAST_IF : IPV6_UNICAST_IF,
                   reinterpret_cast<const char*>(&interface_index), sizeof(interface_index)) == 0 &&
        bind(socket, reinterpret_cast<const SOCKADDR*>(&source), length) == 0) {
      sendto(socket, reinterpret_cast<const char*>(query.data()),
             static_cast<int>(query.size()), 0,
             reinterpret_cast<const SOCKADDR*>(&destination), length);
    }
    closesocket(socket);
  }
  WSACleanup();
}

}  // namespace fuzevpn
#endif  // RUNNER_TUNNEL_TRAFFIC_H_
