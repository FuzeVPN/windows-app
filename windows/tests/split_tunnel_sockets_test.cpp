// SPDX-License-Identifier: MPL-2.0
// The sockets of the split-tunnel domain resolver, on loopback and ephemeral
// ports: no registry, route or WFP access.
//
// The resolver shares each socket between threads. A socket opened for
// synchronous I/O runs its operations one at a time, so a thread waiting for
// the next question held up every answer, and a thread waiting for the next
// connection held up the stop (1.4.3, split tunneling by domain: the resolver
// answered nothing and Disconnect never returned). Each case below fails on
// such a socket; none can hang, a failed case releases its own threads.
#include "split_tunnel_sockets.h"

#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <thread>

namespace {
bool failed = false;

void Check(bool condition, const std::string& message) {
  if (condition) return;
  std::cerr << message << '\n';
  failed = true;
}

void Require(bool condition, const std::string& message) {
  if (condition) return;
  std::cerr << message << '\n';
  std::exit(EXIT_FAILURE);
}

constexpr int kPromptMs = 3000;

bool Reached(const std::atomic<bool>& flag, int milliseconds) {
  for (int waited = 0; waited < milliseconds && !flag; waited += 5) Sleep(5);
  return flag;
}

// Bound to an ephemeral loopback port; *address receives the port.
SOCKET Bound(int type, int protocol, sockaddr_in* address) {
  SOCKET socket = fuzevpn::OpenSplitTunnelSocket(AF_INET, type, protocol);
  Require(socket != INVALID_SOCKET, "resolver socket refused");
  *address = {};
  address->sin_family = AF_INET;
  address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int size = sizeof(*address);
  Require(bind(socket, reinterpret_cast<const sockaddr*>(address), size) == 0 &&
              getsockname(socket, reinterpret_cast<sockaddr*>(address), &size) == 0,
          "loopback bind refused");
  return socket;
}

// A plain peer, as a DNS client would open it.
SOCKET Peer(int type, int protocol) {
  SOCKET peer = socket(AF_INET, type, protocol);
  Require(peer != INVALID_SOCKET, "peer socket refused");
  return peer;
}

// UdpLoop waits in recvfrom() while a worker sends an answer on the socket.
void AnswerWhileListening() {
  sockaddr_in address{};
  SOCKET resolver = Bound(SOCK_DGRAM, IPPROTO_UDP, &address);
  sockaddr_in client_address{};
  SOCKET client = Bound(SOCK_DGRAM, IPPROTO_UDP, &client_address);
  std::atomic<bool> listening{false};
  std::thread listener([&] {
    char buffer[64];
    listening = true;
    recvfrom(resolver, buffer, sizeof(buffer), 0, nullptr, nullptr);
  });
  Require(Reached(listening, kPromptMs), "listener did not start");
  Sleep(200);  // now blocked in recvfrom
  std::atomic<bool> answered{false};
  std::atomic<int> sent{0};
  std::thread worker([&] {
    sent = sendto(resolver, "answer", 6, 0, reinterpret_cast<const sockaddr*>(&client_address),
                  sizeof(client_address));
    answered = true;
  });
  const bool prompt = Reached(answered, kPromptMs);
  Check(prompt, "an answer waited behind the listener's pending receive");
  if (prompt) {
    Check(sent == 6, "the answer was not sent");
    // It really reached the client.
    DWORD timeout = kPromptMs;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
    char buffer[64];
    Check(recv(client, buffer, sizeof(buffer), 0) == 6, "the answer did not reach the client");
  }
  // Ends the listener; on a synchronous socket this also frees the worker.
  sendto(client, "q", 1, 0, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
  listener.join();
  worker.join();
  closesocket(client);
  closesocket(resolver);
}

// StopThreads closes the UDP socket while UdpLoop waits in recvfrom().
void StopWhileListeningUdp() {
  sockaddr_in address{};
  SOCKET resolver = Bound(SOCK_DGRAM, IPPROTO_UDP, &address);
  std::atomic<bool> listening{false};
  std::atomic<bool> ended{false};
  std::thread listener([&] {
    char buffer[64];
    listening = true;
    recvfrom(resolver, buffer, sizeof(buffer), 0, nullptr, nullptr);
    ended = true;
  });
  Require(Reached(listening, kPromptMs), "listener did not start");
  Sleep(200);
  std::atomic<bool> closed{false};
  std::thread stopper([&] {
    closesocket(resolver);
    closed = true;
  });
  const bool prompt = Reached(closed, kPromptMs) && Reached(ended, kPromptMs);
  Check(prompt, "closing the UDP socket did not end its pending receive");
  if (!prompt) {
    SOCKET peer = Peer(SOCK_DGRAM, IPPROTO_UDP);
    sendto(peer, "q", 1, 0, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    closesocket(peer);
  }
  listener.join();
  stopper.join();
}

// StopThreads closes the TCP listener while TcpLoop waits in accept(): the
// case that kept Disconnect from ever returning.
void StopWhileAccepting() {
  sockaddr_in address{};
  SOCKET resolver = Bound(SOCK_STREAM, IPPROTO_TCP, &address);
  Require(listen(resolver, 4) == 0, "listen refused");
  std::atomic<bool> listening{false};
  std::atomic<bool> ended{false};
  std::atomic<bool> accepted{false};
  std::thread acceptor([&] {
    listening = true;
    SOCKET client = accept(resolver, nullptr, nullptr);
    if (client != INVALID_SOCKET) {
      accepted = true;
      closesocket(client);
    }
    ended = true;
  });
  Require(Reached(listening, kPromptMs), "acceptor did not start");
  Sleep(200);
  std::atomic<bool> closed{false};
  std::thread stopper([&] {
    closesocket(resolver);
    closed = true;
  });
  const bool prompt = Reached(closed, kPromptMs) && Reached(ended, kPromptMs);
  Check(prompt, "closing the TCP listener did not end its pending accept");
  Check(!accepted, "the pending accept returned a client instead of ending");
  if (!prompt) {
    // Only an incoming connection frees a synchronous listener.
    SOCKET peer = Peer(SOCK_STREAM, IPPROTO_TCP);
    connect(peer, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    closesocket(peer);
  }
  acceptor.join();
  stopper.join();
}

// StopThreads ends an accepted client while its worker waits in recv(): the
// accepted socket must have taken the listener's attribute, and the pending
// receive must end now rather than at its ten-second timeout.
void StopWhileServingClient() {
  sockaddr_in address{};
  SOCKET resolver = Bound(SOCK_STREAM, IPPROTO_TCP, &address);
  Require(listen(resolver, 4) == 0, "listen refused");
  SOCKET peer = Peer(SOCK_STREAM, IPPROTO_TCP);
  Require(connect(peer, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
          "loopback connect refused");
  SOCKET client = accept(resolver, nullptr, nullptr);
  Require(client != INVALID_SOCKET, "accept refused");
  std::atomic<bool> serving{false};
  std::atomic<bool> ended{false};
  std::thread worker([&] {
    char buffer[64];
    serving = true;
    recv(client, buffer, sizeof(buffer), 0);
    ended = true;
  });
  Require(Reached(serving, kPromptMs), "worker did not start");
  Sleep(200);
  std::atomic<bool> shut{false};
  std::thread stopper([&] {
    fuzevpn::EndSplitTunnelClient(client);
    shut = true;
  });
  const bool prompt = Reached(shut, kPromptMs) && Reached(ended, kPromptMs);
  Check(prompt, "ending an accepted client did not end its pending receive");
  if (!prompt) send(peer, "q", 1, 0);
  worker.join();
  stopper.join();
  closesocket(client);
  closesocket(peer);
  closesocket(resolver);
}

// The resolver opens every socket through the checked helper.
void ResolverUsesTheHelper(const std::filesystem::path& resolver_path) {
  std::ifstream source(resolver_path, std::ios::binary);
  Require(source.good(), "split_tunnel_domains.cpp not found");
  const std::string text((std::istreambuf_iterator<char>(source)),
                         std::istreambuf_iterator<char>());
  Check(text.find("WSASocket") == std::string::npos && text.find(" socket(") == std::string::npos,
        "the resolver opens a socket without OpenSplitTunnelSocket");
  std::size_t opened = 0;
  for (std::size_t at = text.find("OpenSplitTunnelSocket("); at != std::string::npos;
       at = text.find("OpenSplitTunnelSocket(", at + 1)) ++opened;
  Check(opened == 3, "expected the two upstream sockets and the listener to use the helper");
  Check(text.find("shutdown(") == std::string::npos &&
            text.find("EndSplitTunnelClient(client)") != std::string::npos,
        "the resolver ends a client without EndSplitTunnelClient");
}
// What keeps a listed name inside the VPN once its tunnel is gone: a held
// socket has no route but its interface's. Connecting a datagram socket sends
// nothing. The loopback interface stands for a tunnel without a route.
void HeldToOneInterface() {
  constexpr DWORD kLoopback = 1;
  sockaddr_in outside{};
  outside.sin_family = AF_INET;
  outside.sin_port = htons(53);
  outside.sin_addr.s_addr = htonl(0xC0000201);  // 192.0.2.1, documentation
  sockaddr_in6 outside6{};
  outside6.sin6_family = AF_INET6;
  outside6.sin6_port = htons(53);
  Require(inet_pton(AF_INET6, "2001:db8::1", &outside6.sin6_addr) == 1, "documentation address");
  for (const int family : {AF_INET, AF_INET6}) {
    for (const int type : {SOCK_DGRAM, SOCK_STREAM}) {
      const SOCKET socket =
          fuzevpn::OpenSplitTunnelSocket(family, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP);
      if (family == AF_INET6 && socket == INVALID_SOCKET) continue;  // no IPv6 on this machine
      Require(socket != INVALID_SOCKET, "resolver socket refused");
      const auto* address = family == AF_INET ? reinterpret_cast<const sockaddr*>(&outside)
                                              : reinterpret_cast<const sockaddr*>(&outside6);
      Check(!fuzevpn::HoldSplitTunnelSocket(socket, family, 0), "a missing tunnel holds no socket");
      const bool held = fuzevpn::HoldSplitTunnelSocket(socket, family, kLoopback);
      Check(held, "a socket is held to an interface");
      if (held) {  // nothing leaves this machine if it is not
        const int error = connect(socket, address, family == AF_INET ? sizeof(outside) : sizeof(outside6)) == 0
                              ? 0 : WSAGetLastError();
        // The refusals of a missing route: a connection that took one ends otherwise.
        Check(error == WSAENETUNREACH || error == WSAEADDRNOTAVAIL,
              "a held socket never takes another interface's route");
      }
      closesocket(socket);
    }
  }
  sockaddr_in address{};
  const SOCKET server = Bound(SOCK_DGRAM, IPPROTO_UDP, &address);
  const SOCKET socket = fuzevpn::OpenSplitTunnelSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  char buffer[4]{};
  Check(fuzevpn::HoldSplitTunnelSocket(socket, AF_INET, kLoopback) &&
            connect(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            send(socket, "dns", 3, 0) == 3 && recvfrom(server, buffer, sizeof(buffer), 0, nullptr, nullptr) == 3,
        "a held socket still uses its own interface");
  closesocket(socket);
  closesocket(server);
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  Require(argc == 2, "expected path to split_tunnel_domains.cpp");
  WSADATA data{};
  Require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Winsock unavailable");
  AnswerWhileListening();
  StopWhileListeningUdp();
  StopWhileAccepting();
  StopWhileServingClient();
  HeldToOneInterface();
  ResolverUsesTheHelper(argv[1]);
  WSACleanup();
  if (failed) return EXIT_FAILURE;
  std::cout << "split tunnel socket tests passed\n";
  return EXIT_SUCCESS;
}
