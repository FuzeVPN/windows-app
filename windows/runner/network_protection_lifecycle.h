// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_NETWORK_PROTECTION_LIFECYCLE_H_
#define RUNNER_NETWORK_PROTECTION_LIFECYCLE_H_

#include "network_protection.h"

namespace fuzevpn {

enum class NetworkProtectionPhase { inactive, prepared, tunnel };

inline bool SameNetworkProtectionOptions(
    const NetworkProtectionOptions& left,
    const NetworkProtectionOptions& right) {
  return left.kill_switch == right.kill_switch &&
         left.dns_protection == right.dns_protection &&
         left.web_rtc_protection == right.web_rtc_protection &&
         left.amneziawg == right.amneziawg &&
         left.amneziawg_ipv6 == right.amneziawg_ipv6 &&
         left.ipv4_only == right.ipv4_only &&
         left.stealth == right.stealth &&
         fuzevpn::SameSplitTunnelPolicy(left.split, right.split);
}

// Where each part of the policy lives:
// - kill switch on: every block (and its bootstrap-DNS/DHCP/NDP permits) is
//   persistent and survives the runtime, reboots and crashes; only the UI,
//   VPN transport (declared endpoints), tunnel-interface, internal host
//   service and split-tunnel exceptions are dynamic;
// - kill switch off: nothing is persistent. The whole policy lives in the
//   dynamic session, normally starts once a tunnel is promoted and disappears
//   with that session (runtime exit or crash) or with the tunnel (Disconnect,
//   the next connection attempt, or the tunnel interface removed or its link
//   down: network_protection.cpp watches it). AmneziaWG and IPv4-only
//   connections start their dynamic policy during preparation. IPv4-only
//   connections return to a prepared policy if the interface disappears so
//   IPv6 stays blocked through retries, until the policy is released. That
//   guard can outlast the attempt: without the kill switch it blocks IPv6 and
//   the ranges reserved to the VPN, never IPv4, DNS or the local network.
//   This policy never cuts the network after a reboot or runtime crash.
// While a tunnel is up, IPv4, IPv6 and forwarded traffic are confined to the
// tunnel whatever the kill switch (TunnelVision, DHCP option 121, on-link
// routes, WSL2/Hyper-V/ICS forwarding); only split-tunnel exceptions the user
// configured, the engine and DHCP/NDP leave outside it. This supersedes the
// selective DNS/UDP blocks of the kill-switch-off mode, which were
// persistent and outlived their tunnel exception.
struct NetworkProtectionFilterPlan {
  bool persistent_baseline;
  bool permit_engine;
  bool permit_ui;
  bool permit_tunnel;
  bool block_ipv4;
  bool block_ipv6;
  bool block_all_ipv6;
  bool block_forwarding;
  bool boot_time_blocks;
};

inline NetworkProtectionFilterPlan BuildNetworkProtectionFilterPlan(
    bool prepared, const NetworkProtectionOptions& options) {
  const bool confine = options.kill_switch || !prepared ||
                       (options.amneziawg && !options.ipv4_only);
  return {
      options.kill_switch,
      !options.amneziawg || prepared,
      prepared,
      !prepared,
      confine,
      confine || !options.ipv4_only,
      options.ipv4_only,
      confine,
      options.kill_switch,
  };
}

// Owns the policy metadata independently from the WFP handle. Call Activate
// only after the candidate transaction commits; failed candidates therefore
// leave the previously active phase, owner and options unchanged.
class NetworkProtectionLifecycle {
 public:
  // A promotion can come from an engine that reconnects by itself, long after
  // its own preparation. It never replaces the policy of another protocol, nor
  // one a newer connection prepared with more protections. Only a policy that
  // is confined from its promotion on needs no preparation of its own.
  bool CanPromote(NetworkProtectionOwner owner,
                  const NetworkProtectionOptions& options) const {
    const auto unprepared = [](const NetworkProtectionOptions& value) {
      return !value.kill_switch && !value.amneziawg && !value.ipv4_only;
    };
    if (phase_ == NetworkProtectionPhase::inactive) return unprepared(options);
    return owner_ == owner &&
           (SameNetworkProtectionOptions(options_, options) ||
            (unprepared(options) && unprepared(options_)));
  }

  void ActivatePrepared(NetworkProtectionOwner owner,
                        const NetworkProtectionOptions& options) {
    owner_ = owner;
    options_ = options;
    phase_ = NetworkProtectionPhase::prepared;
  }

  void ActivateTunnel(NetworkProtectionOwner owner,
                      const NetworkProtectionOptions& options) {
    owner_ = owner;
    options_ = options;
    phase_ = NetworkProtectionPhase::tunnel;
  }

  bool IsActive(NetworkProtectionOwner owner) const {
    return phase_ != NetworkProtectionPhase::inactive && owner_ == owner;
  }

  bool IsTunnel(NetworkProtectionOwner owner) const {
    return phase_ == NetworkProtectionPhase::tunnel && owner_ == owner;
  }

  NetworkProtectionStatus Status(NetworkProtectionOwner owner) const {
    if (!IsActive(owner)) return {};
    return {true, options_.kill_switch,
            phase_ == NetworkProtectionPhase::tunnel
                ? NetworkProtectionStatus::Phase::tunnel
                : NetworkProtectionStatus::Phase::prepared};
  }

  // The options of the active phase, to rebuild it unchanged.
  const NetworkProtectionOptions& options() const { return options_; }

  void Clear() {
    options_ = NetworkProtectionOptions{};
    phase_ = NetworkProtectionPhase::inactive;
  }

 private:
  NetworkProtectionOwner owner_ = NetworkProtectionOwner::wire_guard;
  NetworkProtectionOptions options_;
  NetworkProtectionPhase phase_ = NetworkProtectionPhase::inactive;
};

}  // namespace fuzevpn

#endif  // RUNNER_NETWORK_PROTECTION_LIFECYCLE_H_
