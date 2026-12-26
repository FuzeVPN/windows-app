// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_PRIVILEGED_RUNTIME_H_
#define RUNNER_PRIVILEGED_RUNTIME_H_

enum class PrivilegedRuntimeKind {
  user_interface,
  elevated_broker,
  vpn_service,
  // The elevated helper that only asks the service to release the runtime.
  release_helper,
};

void SetPrivilegedRuntimeKind(PrivilegedRuntimeKind kind);
bool CanManageNetworkProtection();
bool IsVpnServiceRuntime();
// A privileged process whose own token is not the interface user's: it must
// never open a file of that user's profile by path with it.
bool MustSelectProfileUser();

#endif  // RUNNER_PRIVILEGED_RUNTIME_H_
