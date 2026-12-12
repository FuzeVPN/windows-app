// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DOMAINS_H_
#define RUNNER_SPLIT_TUNNEL_DOMAINS_H_

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "network_protection.h"
#include "split_tunnel_policy.h"

namespace fuzevpn {

inline constexpr wchar_t kSplitTunnelResolverAddress[] = L"127.65.43.21";

// Split tunneling by domain name, without a driver. While a policy with
// domains is attached, one Name Resolution Policy Table rule sends the DNS
// client's queries for those domains (and their subdomains) to a resolver of
// this privileged runtime on a dedicated loopback address. The resolver
// forwards them to the VPN DNS servers through the tunnel and, before it
// returns an answer, installs host routes and WFP filters for the addresses
// it carries: out through the physical gateway in exclusion, into the tunnel
// in inclusion. Learned addresses stay until the explicit disconnect, so
// connections opened from cached answers keep their path across reconnects.
struct SplitTunnelDomainSession {
  // Engine whose tunnel the resolver serves. Detach and stop requests from
  // the other engine leave it alone.
  NetworkProtectionOwner owner = NetworkProtectionOwner::wire_guard;
  // Active policy; without domains, attaching stops the resolver.
  SplitTunnelPolicy policy;
  // Numeric VPN DNS servers, tried in order through the tunnel.
  std::vector<std::string> vpn_dns;
  // Numeric VPN server addresses, which never enter the tunnel.
  std::vector<std::string> endpoints;
  // The tunnel carries IPv6. Otherwise inclusion never steers IPv6 and
  // answers no AAAA question, so that no included name leaves outside it.
  bool tunnel_ipv6 = false;
  // Verified tunnel interface after promotion.
  std::uint64_t tunnel_luid = 0;
  // Inclusion only: admits host prefixes into the engine's own routing
  // (WireGuard AllowedIPs). Empty when routes on the adapter suffice.
  std::function<bool(const std::vector<IpPrefix>&)> admit_in_tunnel;
};

// Called after the tunnel is promoted. Idempotent for the same policy, and
// re-applies learned addresses to a new tunnel; a different policy first
// drops everything learned for the previous one. False: the resolver or its
// rule could not be installed, and the caller fails the connection.
bool AttachSplitTunnelDomains(const SplitTunnelDomainSession& session);

// The tunnel is going away (reconnect, migration, failed attempt) while the
// intent stands: names keep their rule and get SERVFAIL until reattached.
void DetachSplitTunnelDomains(NetworkProtectionOwner owner);

// Explicit disconnect or identity removal: removes the rule, the routes and
// the learned addresses. False if the rule or a route could not be removed;
// a later stop or the next runtime retries.
bool StopSplitTunnelDomains(NetworkProtectionOwner owner);

// Runtime start: removes the rules and routes a terminated FuzeVPN runtime
// left behind. A live owner's state is never touched.
bool RecoverSplitTunnelDomainState();

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_DOMAINS_H_
