// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DOMAIN_STATE_H_
#define RUNNER_SPLIT_TUNNEL_DOMAIN_STATE_H_

#include "split_tunnel_domains.h"

#include <map>
#include <string>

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

  // Called after the listeners stop. Drop successful operations immediately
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
