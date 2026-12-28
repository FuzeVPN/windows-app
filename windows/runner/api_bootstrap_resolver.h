// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_API_BOOTSTRAP_RESOLVER_H_
#define RUNNER_API_BOOTSTRAP_RESOLVER_H_
#include <cstdint>
#include <string>
#include <vector>

// Resolves only api.fuzevpn.com using bounded direct DNS from the caller
// process. No shared DNS Client exception, configurable host or arbitrary proxy.
// When the PC only has local resolvers (127.0.0.0/8, ::1) and the armed network
// protection keeps them from answering, the last known addresses are returned.
bool ResolveApiBootstrapAddresses(std::vector<std::string>* addresses);

// Called before a network protection is armed. If the lookup above will then
// depend on a last known address and none is known yet, obtains it now
// (within 1.5 s: requests wait meanwhile). Does nothing on any other PC.
void LearnApiBootstrapAddresses();

// Native-only connection helper, invoked after the Windows runtime owner is
// authorized and the old WireGuard service has stopped. Never exposed as IPC.
// The absolute monotonic deadline shares the enclosing connection's budget.
bool ResolveWireGuardEndpointAddresses(const std::string& host,
                                      std::uint64_t connection_deadline,
                                      bool ipv4_only,
                                      std::vector<std::string>* addresses);

#endif
