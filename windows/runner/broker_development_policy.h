// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_BROKER_DEVELOPMENT_POLICY_H_
#define RUNNER_BROKER_DEVELOPMENT_POLICY_H_

#include <windows.h>

// FUZEVPN_ALLOW_PORTABLE_DEV is the CMake option that separates development
// test builds (tools/build-windows-multiarch.ps1 -DevTest: ON) from the
// production policy of released builds (OFF, the default). Development-only
// code is enclosed in `#if FUZEVPN_DEVELOPMENT_BROKER`, so a production-policy
// binary does not contain it at all (audit 1.3.1, section 5): no unsigned
// elevated broker, no `--fuzevpn-privileged-broker` command line.
#if defined(FUZEVPN_ALLOW_PORTABLE_DEV) && FUZEVPN_ALLOW_PORTABLE_DEV
#define FUZEVPN_DEVELOPMENT_BROKER 1
#else
#define FUZEVPN_DEVELOPMENT_BROKER 0
#endif

namespace fuzevpn_broker {
inline constexpr bool kAllowPortableDevelopment = FUZEVPN_DEVELOPMENT_BROKER != 0;
// Whether the unsigned elevated development broker is compiled in.
inline constexpr bool kDevelopmentBrokerCompiled = FUZEVPN_DEVELOPMENT_BROKER != 0;

// The pair (UI, service) that the development broker accepts: both files
// carry no signature at all. A signed, invalidly signed, mixed or unreadable
// pair never qualifies, and a protected installation is still required
// (LaunchBroker validates it before elevating). Pure so that native tests
// execute both policies; production-policy builds have no caller.
template <bool AllowDevelopment = kDevelopmentBrokerCompiled>
constexpr bool IsDevelopmentBrokerPair(LONG ui_trust, LONG service_trust) {
  return AllowDevelopment && ui_trust == TRUST_E_NOSIGNATURE &&
      service_trust == TRUST_E_NOSIGNATURE;
}
}  // namespace fuzevpn_broker
#endif
