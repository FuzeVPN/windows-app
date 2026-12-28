// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OPENVPN_CORE_MODULE_H_
#define RUNNER_OPENVPN_CORE_MODULE_H_

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "network_protection.h"
#include "diagnostics_state.h"

struct OpenVpnActivationInput {
  std::string certificate_pem;
  std::string ca_certificate_pem;
  std::string tls_crypt_v2_client_key;
  std::string endpoint;
  std::string address;
  std::vector<std::string> addresses;
  std::vector<std::string> allowed_ips;
  std::string server_name;
  std::vector<std::string> dns;
  std::vector<std::string> ciphers;
  bool remote_cert_tls_server = false;
  bool ipv6_enabled = false;
  NetworkProtectionOptions protection;
};

// This module has no Flutter dependency. It owns the OpenVPN 3 Core client,
// the DPAPI-protected P-256 identity and all sensitive profile material.
// On failure, `unreadable` tells an identity lost for good, which only a
// renewal replaces, from a failure worth another try.
bool OpenVpnCoreGetCsr(const std::string& account_id, const std::string& device_id,
                       bool renew, std::string* csr, bool* unreadable = nullptr);
bool OpenVpnCoreAvailable();
// `unrouted` receives the listed ranges that this tunnel has no route for.
bool OpenVpnCoreConnect(const OpenVpnActivationInput& activation,
                        std::vector<fuzevpn::IpPrefix>* unrouted = nullptr);
// false with cache_available=false means there is no matching local session.
// Protections the caller omits keep their cached value.
bool OpenVpnCoreReconnect(bool* cache_available,
                         const ReconnectProtection& requested = {},
                         std::vector<fuzevpn::IpPrefix>* unrouted = nullptr);

// Returns only a bounded category. It never contains profile material, keys,
// certificates, endpoints, or server-provided error text.
std::string OpenVpnCoreFailureCode();
// What the last failure owes to this PC, or an empty string:
// "other_vpn_active" when the server did not answer and its route entered the
// tunnel of another VPN.
std::string OpenVpnCoreFailureStage();
bool OpenVpnCoreConnected();
// Transport bytes of the connected client. false when no verified tunnel is up.
bool OpenVpnCoreTrafficStatistics(std::uint64_t* received, std::uint64_t* sent);
bool OpenVpnCoreStopped();
fuzevpn_diagnostics::EngineObservation OpenVpnCoreDiagnostics(const std::string& user, bool observe_owned_network = false);
bool OpenVpnCoreDiagnosticsCurrent(const std::string& user, const fuzevpn_diagnostics::EngineObservation& observation);
bool OpenVpnCoreSuspendForMigration();
bool OpenVpnCoreDisconnect();
bool OpenVpnCoreDeleteIdentity();
// Startup recovery is limited to FuzeVPN NRPT sessions whose exact originating
// process generation is no longer alive. Never removes generic OpenVPN rules.
bool OpenVpnCoreRecoverNetworkState();

#endif  // RUNNER_OPENVPN_CORE_MODULE_H_
