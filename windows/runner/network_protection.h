// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_NETWORK_PROTECTION_H_
#define RUNNER_NETWORK_PROTECTION_H_

#include <cstdint>
#include <string>
#include <vector>

#include "split_tunnel_policy.h"

struct NetworkProtectionOptions {
  bool kill_switch = true;
  bool dns_protection = true;
  bool web_rtc_protection = true;
  // Runtime-only exceptions. They live in the dynamic WFP session, so a crash
  // or reboot leaves the persistent fail-closed baseline without them.
  fuzevpn::SplitTunnelPolicy split;
  // The WireGuard-family channel shares ownership, but AmneziaWG uses its
  // own transport image and, unless its profile is dual stack, carries IPv4
  // only.
  bool amneziawg = false;
  // The AmneziaWG profile routes IPv6 through its interface as well. Only
  // that interface is opened to IPv6: the endpoint, the helper's transport
  // and every physical interface stay as for an IPv4 profile. Runtime-only,
  // like the tunnel exception it widens.
  bool amneziawg_ipv6 = false;
  // Blocks IPv6 on Windows from preparation through the active connection.
  // The setting does not change the authorized VPN profile.
  bool ipv4_only = false;
  // WireGuardNT sends only to loopback. Only the local transport helper
  // needs a physical exception, scoped to one TCP destination. As with the
  // endpoint, this never enters the persistent WireGuard intent.
  bool stealth = false;
};

enum class NetworkProtectionOwner { wire_guard, open_vpn };

struct NetworkProtectionStatus {
  bool active = false;
  bool kill_switch = false;
  enum class Phase { inactive, prepared, tunnel } phase = Phase::inactive;
};

// Only the elevated portable broker may supply this path, after authenticating
// and pinning the frontend image and its ancestors through the whole runtime.
// Set it before installing filters; clear it after all owned filters are gone.
bool SetAuthenticatedBrokerUiPath(std::wstring path);
void ClearAuthenticatedBrokerUiPath();

// The broker supplies the already-authorized Windows SID, never frontend data.
// Restore runs under the machine runtime lock before any status or request is
// published and returns the persisted owner so IPC ownership survives a crash.
// Audit M6: an account becomes the durable owner only once its tunnel is up
// (PromoteNetworkProtection, after the tunnel's exceptions are committed; a
// promotion that fails half-way keeps the record pending). A connection
// attempt's persisted record names
// no account, so Restore of a policy whose tunnel never came up keeps its
// fail-closed block but returns an empty owner: no ownership lock survives a
// restart without a tunnel.
bool SetNetworkProtectionUser(const std::string& user);
bool RestoreNetworkProtection(std::string* recovered_user);
// True while the published policy is such a restored block of an attempt
// that never reached its tunnel, and nothing has replaced it: no account owns
// it, any account may stop it (Disconnect) or replace it (a new attempt).
bool IsRetainedNetworkProtectionUnowned();
bool PrepareNetworkProtectionForInternalStop();
class ScopedNetworkProtectionRetention final {
 public:
  ScopedNetworkProtectionRetention();
  ~ScopedNetworkProtectionRetention();
  ScopedNetworkProtectionRetention(const ScopedNetworkProtectionRetention&) = delete;
  ScopedNetworkProtectionRetention& operator=(const ScopedNetworkProtectionRetention&) = delete;
};

// Installs the fail-closed policy before a tunnel engine starts. When the kill
// switch is enabled, only the privileged engine (VPN transport and bootstrap
// DNS) and the authenticated UI executable (HTTPS to the API) may use the
// physical network, besides narrowly scoped DHCP and IPv6 neighbour-discovery
// traffic; forwarded traffic (WSL2, Hyper-V, Docker, connection sharing) is
// blocked as well. The host's own DHCP server and DNS proxy stay reachable
// from its internal virtual networks only (network_protection_host_services.h).
// With the kill switch disabled, AmneziaWG prepares dynamic confinement before
// its routes take effect. For other engines preparation installs
// nothing and releases a dynamic policy this owner left for its previous tunnel.
bool PrepareNetworkProtection(NetworkProtectionOwner owner,
                              const NetworkProtectionOptions& options);

// Atomically replaces a prepared policy with the final service-owned policy.
// The final policy permits the privileged VPN engine, the verified tunnel
// interface and the same bounded network-configuration traffic. Local IPv4,
// IPv6 and forwarded traffic are confined to the tunnel whatever the kill
// switch, except the split-tunnel exceptions the user configured; without
// the kill switch this whole policy is dynamic, never outlives the runtime,
// and is released by the service itself once the tunnel interface is removed
// or its link stays down (a dropped tunnel, not only Disconnect). A failed
// candidate installation leaves the active policy untouched (without the
// kill switch, nothing is left).
bool PromoteNetworkProtection(NetworkProtectionOwner owner,
                              std::uint64_t tunnel_interface_luid,
                              const NetworkProtectionOptions& options);
bool PromoteNetworkProtection(NetworkProtectionOwner owner,
                              std::uint64_t tunnel_interface_luid,
                              const NetworkProtectionOptions& options,
                              bool establish);
// Commit a provisionally allowed AmneziaWG interface after the authenticated
// peer and routed HTTPS probe have succeeded.
bool ConfirmAmneziaWgNetworkProtection(std::uint64_t tunnel_interface_luid);

// W-EnginePermit: the VPN transport exception (the engine's UDP and, for
// WireGuard, the tunnel service host's) admits only the endpoints of the
// connection being established or kept. Each entry is "address:port",
// "[ipv6]:port" or "host.name:port"; a host name admits its port at any
// address until narrowed. At most 16 entries; a malformed list returns false.
// AmneziaWG takes one literal IPv4 address at its fixed UDP port and never
// installs a wildcard transport permit.
// Bootstrap DNS (port 53) stays permitted apart. While no endpoint of an
// owner is bound in this process, its transport keeps admitting any UDP.
// - Declare records the endpoints of the connect request being served. The
//   broker calls it for every authorized connect request, before the engine
//   runs, and Withdraw at the end of that request. The request's
//   PrepareNetworkProtection of that owner binds them to its attempt; a
//   request that never reaches it (refused, cancelled) changes nothing. A
//   Prepare with nothing declared (the UI's prepareConnection, a cached
//   reconnect) binds the endpoints of this owner's last attempt that reached
//   its tunnel. A malformed list leaves nothing declared.
// - Apply replaces the endpoints of the current attempt and rebuilds only
//   the dynamic session of a live policy of that owner, in the same phase:
//   for an engine that has just resolved a host name into its candidate
//   addresses. On failure the previous endpoints and the previous dynamic
//   session, with all its exceptions, are kept.
bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                             const std::vector<std::string>& endpoints);
bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                             const std::vector<std::string>& endpoints,
                                             bool amneziawg);
// A stealth attempt always declares its own literal address (no brackets)
// and TCP port before Prepare. A cached plain WireGuard reconnect cannot
// inherit the exception. No host name, address range or wildcard is valid.
bool DeclareStealthTransport(const std::string& address, std::uint16_t port);
void WithdrawNetworkProtectionEngineEndpoints();
bool ApplyNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                           const std::vector<std::string>& endpoints);
bool ApplyNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                           const std::vector<std::string>& endpoints,
                                           bool amneziawg);
// The fixed port of the generated OpenVPN profile ("proto udp4", one
// `remote`, openvpn_core_module.cpp): its endpoint is "address:1194".
inline constexpr std::uint16_t kOpenVpnTransportPort = 1194;
inline constexpr std::uint16_t kAmneziaWgTransportPort = 51821;

// Called by the engine with the API addresses its own bootstrap resolver has
// just returned to the UI, before that reply is sent. The prepared UI
// exception is then limited to HTTPS towards recorded addresses (at most 32,
// most recent kept); until one is recorded it admits HTTPS towards any
// address. A live address-limited exception is extended in place, never
// narrowed. False when this process may not manage the policy or the live
// extension failed (the previous exception then stays as it was).
// `permitted`, when given, receives the addresses (as passed) the UI can
// reach right now: all of them, unless a live address-limited exception
// exists, in which case only those it admits. Reply with that list, and fail
// the request when it is empty, rather than hand the UI an address its
// exception would silently block.
bool RecordNetworkProtectionApiAddresses(const std::vector<std::string>& addresses,
                                         std::vector<std::string>* permitted = nullptr);

// Host prefixes a split-tunnel domain resolved to, for `policy`. In exclusion
// they are permitted outside the tunnel beside the excluded ranges; in
// inclusion with the kill switch they are blocked outside it. They join the
// active dynamic session at once and every later one built for the same
// policy, so reconnects keep them; a different policy, an explicit clear or a
// released protection drops them. False leaves the active filters unchanged.
bool AddSplitTunnelDomainAddresses(const fuzevpn::SplitTunnelPolicy& policy,
                                   const std::vector<fuzevpn::IpPrefix>& addresses);
void ClearSplitTunnelDomainAddresses();

// Excluded applications (options.split.app_devices, exclusion mode): the
// split tunnel driver (split_tunnel_driver.h) exempts them from the tunnel
// and from the kill switch, from the prepared phase of a kill-switch
// connection until the policy is released. True when the current attempt
// lists some the driver could not exclude: they stay in the tunnel, or
// blocked by the kill switch, and the connection itself is unaffected.
// Reset by PrepareNetworkProtection.
bool AreSplitTunnelAppsUnavailable();

// Persistent WFP objects survive UI/runtime exit; startup restores their intent
// and verifies enforcement. Boot/BFE continuity requires supported-Windows VM
// validation. Only explicit disconnect or authorized maintenance removes intent.
// Failure retains the previous policy and must not be reported as success.
bool DisableNetworkProtection(NetworkProtectionOwner owner);
bool IsNetworkProtectionActive(NetworkProtectionOwner owner);
bool IsTunnelNetworkProtectionActive(NetworkProtectionOwner owner);
NetworkProtectionStatus GetNetworkProtectionStatus(NetworkProtectionOwner owner);
// A retained handle is not evidence that BFE still holds the committed filters.
// False means the runtime must report an unavailable status and retain ownership.
bool IsNetworkProtectionStateKnown();
// Reports which backend owns the verified WireGuard-family policy, including
// a fail-closed block restored after the runtime restarted.
bool IsAmneziaWgNetworkProtection();
// Runtime only. A persistent block restored after restart reports WireGuard.
bool IsStealthNetworkProtection();
// Passive diagnostics only. Captures local policy under try_lock, then queries
// BFE on an independent read session without holding the protection mutex.
// Contention, missing filters and concurrent policy changes yield unknown.
struct NetworkProtectionObservation {
  bool known = false;
  NetworkProtectionStatus wireguard, openvpn;
  std::uint64_t generation = 0;
};
NetworkProtectionObservation ObserveNetworkProtection();
// Cheap local-generation check for an asynchronously collected observation.
// It performs no WFP call and cannot prove BFE has not changed since sampling.
bool IsNetworkProtectionObservationCurrent(const NetworkProtectionObservation& observation);
// Last successfully promoted tunnel. It may still carry bootstrap traffic
// during a prepared migration; callers must verify the adapter is still up.
// Reports whether the active policy requires IPv4-only bootstrap, if requested.
std::uint64_t NetworkProtectionBootstrapTunnelLuid(bool* ipv4_only = nullptr);

// Read-only view of the durable intent a previous runtime left in BFE, for a
// process that owns no WFP state: the unprivileged UI when no privileged
// runtime exists (reboot before the delayed service starts, portable relaunch,
// stopped service). It opens its own bounded query session, takes no policy
// lock, and never adds, changes or removes a WFP object.
enum class PersistedNetworkProtection { absent, present, unknown };
// `absent` only when BFE positively reports that no intent filter exists.
// Every failure (engine unavailable, access denied, lock timeout, damaged or
// unsupported intent) is `unknown`: never guess present or absent. The outputs
// are written only for `present`. `user` receives the SID of the Windows
// account allowed to release the policy: compare it, never display or log it.
// That is the account that armed it once its tunnel came up; a block left by
// an attempt that never reached its tunnel has no owner (audit M6), and `user`
// then receives the calling process's own account (unknown if unreadable).
PersistedNetworkProtection ReadPersistedNetworkProtection(
    NetworkProtectionOwner* owner, bool* kill_switch,
    std::string* user = nullptr);
PersistedNetworkProtection ReadPersistedNetworkProtection(
    NetworkProtectionOwner* owner, bool* kill_switch,
    std::string* user, bool* amneziawg);

#endif  // RUNNER_NETWORK_PROTECTION_H_
