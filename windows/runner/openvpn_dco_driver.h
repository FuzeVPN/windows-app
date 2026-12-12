// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OPENVPN_DCO_DRIVER_H_
#define RUNNER_OPENVPN_DCO_DRIVER_H_
#include "diagnostics_state.h"

#include <string>

// Stages the signed, bundled OpenVPN DCO driver in the Windows driver store.
// It never downloads or executes an external OpenVPN installer.
bool EnsureBundledOpenVpnDcoDriver();

// Privileged service start: moves every present ovpn-dco device bound to a
// package older than the bundled one with the same major ABI (e.g. 2.8.7 left
// by FuzeVPN 1.0.6-1.0.8) to the bundled package right away, without waiting
// for an OpenVPN connection, then deletes unused vulnerable packages from the
// driver store when a safe one stays staged. It never creates an adapter and
// never replaces a newer package; when other bindings coexist, each outdated
// device is installed individually. Returns true when no device remains bound
// to an outdated package. On false, *error holds a stable ASCII code for the
// service log: openvpn_dco_bundle_missing, openvpn_dco_bundle_invalid,
// openvpn_dco_enumeration_failed, openvpn_dco_restart_required (the new
// driver is installed but loads only after a Windows restart; OpenVPN
// connections report openvpn_driver_restart_required until then),
// openvpn_dco_upgrade_failed, openvpn_dco_binding_unidentified (a started
// adapter whose bound version cannot be read was left alone) or
// openvpn_dco_foreign_abi_kept (an outdated adapter with another major ABI,
// owned by another OpenVPN product, was left alone), optionally followed by
// " (win32=<code>)".
// Synchronous SetupAPI work (typically well under a second, longer when a
// device must restart): call it from a worker thread, not the SCM handler.
bool UpgradeInstalledDcoDriverIfOutdated(std::wstring* error);

// Uninstall cleanup (elevated/SYSTEM): see fuzevpn::dco::RemoveForUninstall
// in openvpn_dco_package.h, which the installer can also include directly.
bool RemoveOpenVpnDcoDriverForUninstall(std::wstring* error, bool* restart_required);

// Read-only package presence check used by the unelevated UI. Installation is
// deferred until the privileged broker receives a real connect request.
bool BundledOpenVpnDcoDriverAvailable();
bool OpenVpnDcoDriverRestartRequired();
// Query-only SetupAPI/registry observation. Never invokes Ensure/Install.
fuzevpn_diagnostics::DriverObservation ObserveOpenVpnDcoDriver();

#endif  // RUNNER_OPENVPN_DCO_DRIVER_H_
