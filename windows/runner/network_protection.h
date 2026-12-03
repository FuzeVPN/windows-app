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
bool SetNetworkProtectionUser(const std::string& user);
bool RestoreNetworkProtection(std::string* recovered_user);
bool PrepareNetworkProtectionForInternalStop();
class ScopedNetworkProtectionRetention final {
 public:
  ScopedNetworkProtectionRetention();
  ~ScopedNetworkProtectionRetention();
  ScopedNetworkProtectionRetention(const ScopedNetworkProtectionRetention&) = delete;
  ScopedNetworkProtectionRetention& operator=(const ScopedNetworkProtectionRetention&) = delete;
};

// Installs the fail-closed policy before a tunnel engine starts. When the kill
// switch is enabled, only the privileged engine and the authenticated UI
// executable may use the physical network, besides narrowly scoped DHCP
// and IPv6 neighbour-discovery traffic. With the kill switch disabled this
// preparation is an intentional no-op.
bool PrepareNetworkProtection(NetworkProtectionOwner owner,
                              const NetworkProtectionOptions& options);

// Atomically replaces a prepared policy with the final service-owned policy.
// The final policy permits the privileged VPN engine, the verified tunnel
// interface and the same bounded network-configuration traffic. A failed
// candidate installation leaves the active policy untouched.
bool PromoteNetworkProtection(NetworkProtectionOwner owner,
                              std::uint64_t tunnel_interface_luid,
                              const NetworkProtectionOptions& options);

// Host prefixes a split-tunnel domain resolved to, for `policy`. In exclusion
// they are permitted outside the tunnel beside the excluded ranges; in
// inclusion with the kill switch they are blocked outside it. They join the
// active dynamic session at once and every later one built for the same
// policy, so reconnects keep them; a different policy, an explicit clear or a
// released protection drops them. False leaves the active filters unchanged.
bool AddSplitTunnelDomainAddresses(const fuzevpn::SplitTunnelPolicy& policy,
                                   const std::vector<fuzevpn::IpPrefix>& addresses);
void ClearSplitTunnelDomainAddresses();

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
std::uint64_t NetworkProtectionBootstrapTunnelLuid();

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
// account that armed the policy, the only one allowed to release it: compare
// it, never display or log it.
PersistedNetworkProtection ReadPersistedNetworkProtection(
    NetworkProtectionOwner* owner, bool* kill_switch,
    std::string* user = nullptr);

#endif  // RUNNER_NETWORK_PROTECTION_H_
