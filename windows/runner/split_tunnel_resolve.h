// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_RESOLVE_H_
#define RUNNER_SPLIT_TUNNEL_RESOLVE_H_

#include <string>
#include <vector>

#include "split_tunnel_policy.h"

namespace fuzevpn {

// The NT device paths of the excluded applications that exist now, following
// links (split_tunnel_driver.cpp). Paths that cannot be resolved within a
// bounded wait, network files, FuzeVPN's own images and links to executables
// that may never be excluded are left out, one by one. Called by the service
// only, on the thread that serves the request: the files are opened as its
// account (protected_store.h). Outside every policy lock: it touches the file
// system. `*resolved` counts the entries of `apps` that resolved (two may lead
// to one device path).
std::vector<std::wstring> ResolveSplitTunnelAppDevices(const std::vector<std::wstring>& apps,
                                                       std::size_t* resolved = nullptr);

// Fills policy->app_devices from policy->apps, and policy->apps_incomplete.
bool ResolveSplitTunnelApps(SplitTunnelPolicy* policy);

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_RESOLVE_H_
