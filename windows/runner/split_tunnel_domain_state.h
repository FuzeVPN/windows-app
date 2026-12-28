// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DOMAIN_STATE_H_
#define RUNNER_SPLIT_TUNNEL_DOMAIN_STATE_H_

#include "split_tunnel_domains.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace fuzevpn::split_dns {

// A policy reload can fail after Windows has already deleted the rule. A
// later scan finds no key, so remember which notification still has to run.
struct RuleNotification {
  bool pending = false;
  bool group_policy = false;

  void Changed(bool group) {
    pending = true;
    group_policy = group_policy || group;
  }

  template <typename Notify>
  bool Submit(Notify notify) {
    if (!pending) return true;
    if (!notify(group_policy)) return false;
    *this = {};
    return true;
  }
};

// Keys of up to `count` learned addresses that may make room for others, the
// longest unseen first. Never one that a cached answer can still hold
// (`unused_after`), nor one with an open connection: it would lose its path,
// and an included one would leave the VPN.
template <typename Learned, typename Connected>
std::vector<std::string> UnusedAddresses(const std::map<std::string, Learned>& learned,
                                         std::uint64_t now, std::size_t count, Connected connected) {
  std::vector<std::pair<std::uint64_t, std::string>> unused;
  for (const auto& [key, entry] : learned)
    if (entry.unused_after <= now && !connected(key)) unused.emplace_back(entry.unused_after, key);
  std::sort(unused.begin(), unused.end());
  std::vector<std::string> keys;
  for (std::size_t index = 0; index < unused.size() && index < count; ++index)
    keys.push_back(std::move(unused[index].second));
  return keys;
}

// Accessed under the router lock. The route and registry calls are supplied
// by the runtime, keeping the retry behavior testable without system changes.
template <typename Learned>
struct DomainState {
  SplitTunnelDomainSession session;
  std::map<std::string, Learned> learned;
  bool running = false;
  bool rule_written = false;
  RuleNotification notification;

  bool HasWork() const { return running || rule_written || !learned.empty(); }

  bool OwnedByOther(NetworkProtectionOwner owner) const {
    return HasWork() && session.owner != owner;
  }

  bool MustStopBeforeAttach(const SplitTunnelDomainSession& next) const {
    return HasWork() && (!running || session.owner != next.owner ||
                         !SameSplitTunnelPolicy(session.policy, next.policy));
  }

  // Called once questions are refused. Drop successful operations immediately
  // and release the old tunnel callback even if the next stop has more to do.
  template <typename RemoveRoute, typename RemoveRule>
  bool FinishStop(RemoveRoute remove_route, RemoveRule remove_rule) {
    for (auto it = learned.begin(); it != learned.end();) {
      if (remove_route(it->second.route)) it = learned.erase(it);
      else ++it;
    }
    if (rule_written && remove_rule()) rule_written = false;
    const auto owner = session.owner;
    session = {};
    if (!HasWork()) return true;
    session.owner = owner;
    return false;
  }
};

}  // namespace fuzevpn::split_dns
#endif  // RUNNER_SPLIT_TUNNEL_DOMAIN_STATE_H_
