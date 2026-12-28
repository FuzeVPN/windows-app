// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OTHER_VPN_ROUTE_H_
#define RUNNER_OTHER_VPN_ROUTE_H_

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <string>
#include <string_view>

namespace fuzevpn {

// Whether an interface is the tunnel of another VPN. Windows has no such
// attribute. Wintun, WireGuardNT and ovpn-dco declare a virtual interface and
// a few products a tunnel. TAP-Windows passes for an Ethernet card, as do the
// virtual switches of Hyper-V, which lead to the physical network: only its
// name tells it apart. Nothing else is guessed, because the answer only words
// the message of a connection that already failed.
inline bool IsOtherVpnInterface(const MIB_IF_ROW2& row) {
  const std::wstring_view alias(row.Alias), description(row.Description);
  if (row.InterfaceAndOperStatusFlags.HardwareInterface || alias == L"FuzeVPN" || alias == L"FuzeAWG")
    return false;
  switch (row.Type) {
    case IF_TYPE_PROP_VIRTUAL: return true;
    // Windows' own IPv6 transition tunnels are named.
    case IF_TYPE_TUNNEL: return row.TunnelType == TUNNEL_TYPE_NONE || row.TunnelType == TUNNEL_TYPE_OTHER;
    case IF_TYPE_ETHERNET_CSMACD: return description.starts_with(L"TAP-");
    default: return false;
  }
}

// Whether the route towards a numeric address enters the tunnel of another
// VPN. FuzeVPN confines the traffic to its own tunnel, the transport of that
// VPN included, so that a server reached through it stops answering. To be
// asked while no FuzeVPN tunnel has its routes.
inline bool OtherVpnCarries(const std::string& address) {
  SOCKADDR_INET destination{}, source{};
  if (InetPtonA(AF_INET, address.c_str(), &destination.Ipv4.sin_addr) == 1)
    destination.si_family = AF_INET;
  else if (InetPtonA(AF_INET6, address.c_str(), &destination.Ipv6.sin6_addr) == 1)
    destination.si_family = AF_INET6;
  else
    return false;
  MIB_IPFORWARD_ROW2 route{};
  if (GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &route, &source) != NO_ERROR) return false;
  MIB_IF_ROW2 row{};
  row.InterfaceLuid = route.InterfaceLuid;
  return GetIfEntry2(&row) == NO_ERROR && IsOtherVpnInterface(row);
}

}  // namespace fuzevpn
#endif  // RUNNER_OTHER_VPN_ROUTE_H_
