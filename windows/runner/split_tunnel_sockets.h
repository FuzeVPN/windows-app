// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_SOCKETS_H_
#define RUNNER_SPLIT_TUNNEL_SOCKETS_H_

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

namespace fuzevpn {

// Every socket of the split-tunnel domain resolver.
//
// WSA_FLAG_OVERLAPPED is required, not an optimization. Without it Windows
// opens the socket for synchronous I/O and runs its operations one at a time:
// a thread blocked in recvfrom() or accept() then holds up every other thread
// on the same socket. The resolver's sockets are shared between threads, so
// its answers stayed queued behind the listener's next receive, and its stop
// stayed in closesocket() behind a pending accept() — a disconnect that never
// returned, with the kill switch still in place. An accepted socket takes
// this attribute from its listener.
inline SOCKET OpenSplitTunnelSocket(int family, int type, int protocol) {
  return WSASocketW(family, type, protocol, nullptr, 0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}

// Holds an upstream socket to the tunnel's interface, before connect(). Once
// that interface has no route to the VPN DNS server, Windows refuses the
// socket instead of taking another interface's default route. The kill switch
// cannot stop that question: the engine's own DNS is permitted on every
// interface.
inline bool HoldSplitTunnelSocket(SOCKET socket, int family, DWORD interface_index) {
  if (interface_index == 0) return false;
  // IPv4 takes the index in network byte order, IPv6 in host byte order.
  const DWORD value = family == AF_INET ? htonl(interface_index) : interface_index;
  return setsockopt(socket, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
                    family == AF_INET ? IP_UNICAST_IF : IPV6_UNICAST_IF,
                    reinterpret_cast<const char*>(&value), sizeof(value)) == 0;
}

// Ends whatever another thread is doing on an accepted client, without
// closing it: that thread owns the socket and closes it. On Windows a
// shutdown alone leaves a receive that is already pending waiting for its
// timeout, so the pending call is cancelled as well.
inline void EndSplitTunnelClient(SOCKET client) {
  shutdown(client, SD_BOTH);
  CancelIoEx(reinterpret_cast<HANDLE>(client), nullptr);
}

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_SOCKETS_H_
