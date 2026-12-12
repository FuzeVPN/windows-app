// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_SOCKETS_H_
#define RUNNER_SPLIT_TUNNEL_SOCKETS_H_

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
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
