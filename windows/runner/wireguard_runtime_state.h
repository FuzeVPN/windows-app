// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_WIREGUARD_RUNTIME_STATE_H_
#define RUNNER_WIREGUARD_RUNTIME_STATE_H_

#include <cstdint>
#include <string>
#include <vector>

#include "split_tunnel_policy.h"

namespace fuzevpn {
inline std::vector<std::string> WireGuardRoutes(
    const std::vector<std::string>& allowed, bool kill_switch) {
  if (kill_switch) return allowed;
  std::vector<std::string> result;
  for (const auto& route : allowed) {
    if (route == "0.0.0.0/0") {
      result.emplace_back("0.0.0.0/1");
      result.emplace_back("128.0.0.0/1");
    } else if (route == "::/0") {
      result.emplace_back("::/1");
      result.emplace_back("8000::/1");
    } else result.push_back(route);
  }
  return result;
}

// A /0 arms wireguard-windows' own block-all, in a sublayer of its own. It is
// a second barrier for the kill switch, but it also blocks what the service
// policy permits: the TCP connection of Stealth, and the DHCP and DNS services
// of this PC for its virtual machines and hotspot. It is dropped once the
// permits of the service policy admit the engine's own account only.
inline bool WireGuardKeepsOwnFirewall(bool kill_switch, bool stealth, bool permits_bound_to_account) {
  return kill_switch && !stealth && !permits_bound_to_account;
}

// With an active split policy the engine never receives a /0: that would arm
// wireguard-windows' own block-all, which our exceptions cannot override.
// Every mode routes the VPN DNS servers by themselves: Windows follows the
// most specific route, and a local network that contains their address would
// otherwise take the queries, which are blocked outside the tunnel.
inline std::vector<std::string> WireGuardRoutes(
    const std::vector<std::string>& allowed, bool kill_switch,
    const SplitTunnelPolicy& split, const std::vector<std::string>& dns,
    const std::string& endpoint_host) {
  return SplitTunnelRoutes(WireGuardRoutes(allowed, kill_switch && !split.active()), split,
                           SplitTunnelHostPrefixes(dns),
                           SplitTunnelHostPrefixes({endpoint_host}));
}

struct WireGuardPeerStats {
  std::uint64_t tx = 0, rx = 0, handshake = 0;
  // The local UDP port of the driver, which it chooses itself.
  std::uint16_t listen_port = 0;
};

// A historical handshake is valid on an idle link. Only ongoing, unanswered
// outbound traffic with no new handshake is evidence of an unresponsive peer.
class WireGuardPeerHealth {
 public:
  bool Observe(const WireGuardPeerStats& current, std::uint64_t now_ms) {
    if (!current.handshake) return false;
    if (!initialized_ || current.handshake != previous_.handshake ||
        current.rx != previous_.rx || current.tx < previous_.tx) {
      pending_ = stalled_ = false;
    } else if (!stalled_) {
      // Allow two 25 s keepalive intervals plus sampling jitter. A longer
      // pause ends this run of traffic, even if the next sample has new TX.
      if (pending_ && now_ms - last_send_ > 60000) pending_ = false;
      if (current.tx > previous_.tx) {
        if (!pending_) pending_since_ = now_ms;
        pending_ = true;
        last_send_ = now_ms;
        // Only a new transmission can establish a stall. Keep reporting it
        // until there is evidence of recovery, even if traffic then stops.
        stalled_ = now_ms - pending_since_ >= 240000;
      }
    }
    previous_ = current;
    initialized_ = true;
    return !stalled_;
  }
  void Reset() { *this = {}; }
 private:
  WireGuardPeerStats previous_{};
  std::uint64_t pending_since_ = 0, last_send_ = 0;
  bool initialized_ = false, pending_ = false, stalled_ = false;
};

// Active observation identity is independent from permission/intention to
// reconnect. Cancelling reconnect must not hide a tunnel whose stop failed.
class WireGuardActivePeer {
 public:
  void Activate(const std::string& public_key, const WireGuardPeerStats& stats,
                 std::uint64_t now_ms) {
    public_key_ = public_key;
    health_.Reset();
    health_.Observe(stats, now_ms);
  }
  void StopResult(bool confirmed_stopped) {
    if (confirmed_stopped) {
      public_key_.clear();
      health_.Reset();
    }
  }
  const std::string& public_key() const { return public_key_; }
  bool Observe(const WireGuardPeerStats& stats, std::uint64_t now_ms) {
    return !public_key_.empty() && health_.Observe(stats, now_ms);
  }
 private:
  std::string public_key_;
  WireGuardPeerHealth health_;
};
}  // namespace fuzevpn
#endif
