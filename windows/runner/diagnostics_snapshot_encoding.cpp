// SPDX-License-Identifier: MPL-2.0
#include "diagnostics_snapshot.h"
#include "openvpn_diagnostic_state.h"
#include <string_view>

namespace fuzevpn_diagnostics {
using Value = flutter::EncodableValue;
using Map = flutter::EncodableMap;
using List = flutter::EncodableList;
namespace {
void Check(List& checks, const char* id, CheckResult result) {
  checks.emplace_back(Map{{Value("id"), Value(id)}, {Value("result"), Value(ResultName(result))}});
}
void Number(Map& map, const char* key, std::optional<std::uint64_t> value,
            std::uint64_t limit = kMaximumDurationMs) {
  if (value && *value <= limit) map[Value(key)] = Value(static_cast<std::int64_t>(*value));
}
// The diagnostic state can contain progress sentinels. Only real public error
// categories are eligible for the closed API registry.
const char* ErrorCode(std::string_view code) {
  code = fuzevpn::OpenVpnSnapshotCode(code);
  if (code.empty() || code == "none" || code == "openvpn_transport_started" || code == "openvpn_adapter_opened") return nullptr;
  for (const char* allowed : {"openvpn_connection_failed", "openvpn_adapter_failed",
      "openvpn_transport_failed", "openvpn_profile_crypto_failed", "openvpn_local_identity_mismatch",
      "openvpn_local_identity_failed", "openvpn_certificate_validation_failed", "openvpn_certificate_expired",
      "certificate_invalid", "openvpn_tls_handshake_failed",
      "openvpn_client_config_failed", "openvpn_dns_configuration_failed", "openvpn_network_configuration_failed",
      "openvpn_dco_profile_incompatible", "network_protection_failed", "openvpn_stop_timeout", "openvpn_cleanup_failed"})
    if (code == allowed) return allowed;
  return "unknown_error";
}
const char* Phase(std::string_view phase) {
  for (const char* value : {"unknown", "tunnel_start", "adapter_create", "handshake", "addresses_apply",
       "routes_apply", "completed", "cleanup"}) if (phase == value) return value;
  return "unknown";
}
const char* Cleanup(std::string_view state) {
  for (const char* value : {"not_requested", "pending", "completed", "failed"}) if (state == value) return value;
  return "unknown";
}
CheckResult ConfigurationResult(const NetworkObservation& value) {
  const CheckResult results[] = {value.adapter, value.ipv4, value.ipv6, value.routing, value.dns};
  for (const auto result : results) if (result == CheckResult::failed) return result;
  for (const auto result : results) if (result == CheckResult::unknown) return result;
  if (value.adapter == CheckResult::skipped) return CheckResult::skipped;
  if ((value.ipv4 == CheckResult::passed || value.ipv6 == CheckResult::passed) &&
      value.routing == CheckResult::passed && value.dns == CheckResult::passed) return CheckResult::passed;
  return CheckResult::unknown;
}
bool NumericVersion(const std::string& version) {
  if (version.empty() || version.size() > 23) return false;
  unsigned components = 1, digits = 0;
  for (const char c : version) {
    if (c == '.') { if (!digits || ++components > 4) return false; digits = 0; }
    else if (c < '0' || c > '9' || ++digits > 5) return false;
  }
  return digits != 0;
}
// The sections of the report being built.
struct Report {
  Map runtime, snapshot, windows;
  List checks;
};
const NetworkProtectionStatus* ActiveProtection(const RuntimeObservation& source) {
  return source.openvpn_protection.active ? &source.openvpn_protection :
      source.wireguard_protection.active ? &source.wireguard_protection : nullptr;
}
void ReportKillSwitch(const RuntimeObservation& source, Report* report) {
  const auto* protection = ActiveProtection(source);
  if (source.protection_known && protection) {
    // Requested UI preference is supplied by the controller, independently
    // from the verified installed policy reported here.
    report->snapshot[Value("kill_switch_verified")] = Value(protection->kill_switch);
    Check(report->checks, "kill_switch", protection->kill_switch ? CheckResult::passed : CheckResult::skipped);
  } else Check(report->checks, "kill_switch", source.protection_known ? CheckResult::skipped : CheckResult::unknown);
}
void ReportNetwork(const NetworkObservation& network, Report* report) {
  Check(report->checks, "tunnel_configuration", ConfigurationResult(network));
  Check(report->checks, "ipv4", network.ipv4);
  Check(report->checks, "ipv6", network.ipv6);
  Check(report->checks, "routing", network.routing);
  Check(report->checks, "dns", network.dns);
  List families;
  if (network.ipv4_count && *network.ipv4_count) families.emplace_back("ipv4");
  if (network.ipv6_count && *network.ipv6_count) families.emplace_back("ipv6");
  if (!families.empty()) report->snapshot[Value("ip_families")] = Value(families);
  Number(report->windows, "configured_ipv4_count", network.ipv4_count, 1000);
  Number(report->windows, "configured_ipv6_count", network.ipv6_count, 1000);
}
void ReportOpenVpnEngine(const EngineObservation& engine, Map& windows) {
  windows[Value("dco_enabled")] = Value(engine.dco);
  Number(windows, "engine_connect_ms", engine.engine_connect_ms);
  Number(windows, "configuration_ms", engine.configuration_ms);
  Number(windows, "validation_ms", engine.validation_ms);
  Number(windows, "dco_failures", engine.dco_failures, 1000000);
  Number(windows, "postconditions_mask", engine.postconditions_mask, 0xffffffffULL);
  if (const auto* code = ErrorCode(engine.first_error)) windows[Value("first_error")] = Value(code);
  if (const auto* code = ErrorCode(engine.last_error)) windows[Value("last_error")] = Value(code);
}
// `no_tunnel`: no tunnel runs, and none is expected since nobody owns the runtime.
void ReportEngine(const RuntimeObservation& source, bool openvpn, bool no_tunnel, Report* report) {
  const auto& engine = openvpn ? source.openvpn : source.wireguard;
  const auto* protection = ActiveProtection(source);
  auto& snapshot = report->snapshot;
  const bool cleanup_eligible = source.owned && (engine.cleanup_eligible ||
      (engine.attempt_failed && !engine.connected && source.protection_known && protection &&
       protection->phase == NetworkProtectionStatus::Phase::prepared));
  const bool cleanup_complete = std::string_view(Cleanup(engine.cleanup_state)) == "completed" &&
      source.protection_known && !source.wireguard_protection.active && !source.openvpn_protection.active;
  // The channel is shared. The version-1 report cannot name AmneziaWG.
  report->runtime[Value("protocol")] = Value(openvpn ? "openvpn" : engine.amneziawg ? "unknown" : "wireguard");
  report->runtime[Value("cleanup_eligible")] = Value(cleanup_eligible);
  snapshot[Value("phase")] = Value(Phase(engine.phase));
  const char* cleanup = Cleanup(engine.cleanup_state);
  if (std::string_view(cleanup) == "completed" && !cleanup_complete)
    cleanup = source.protection_known ? "pending" : "unknown";
  snapshot[Value("cleanup_state")] = Value(cleanup);
  Number(snapshot, "freshness_ms", engine.freshness_ms);
  Number(snapshot, "connection_duration_ms", engine.connection_duration_ms);
  Number(snapshot, "handshake_age_ms", engine.handshake_age_ms);
  Number(snapshot, "bytes_sent", engine.bytes_sent, kMaximumBytes);
  Number(snapshot, "bytes_received", engine.bytes_received, kMaximumBytes);
  Number(snapshot, "reconnect_count", engine.reconnect_count, 1000000);
  const bool protected_connection = source.protection_known && protection &&
      protection->phase == NetworkProtectionStatus::Phase::tunnel;
  Check(report->checks, "tunnel_connection", !source.protection_known ? CheckResult::unknown :
      engine.connected && protected_connection ? CheckResult::passed :
      no_tunnel ? CheckResult::skipped : CheckResult::failed);
  Check(report->checks, "cleanup", cleanup_complete ? CheckResult::passed : cleanup_eligible ? CheckResult::failed :
      std::string_view(cleanup) == "unknown" ? CheckResult::unknown : CheckResult::skipped);
  if (engine.handshake_age_ms) Check(report->checks, "handshake", CheckResult::passed);
  ReportNetwork(engine.network, report);
  if (openvpn) ReportOpenVpnEngine(engine, report->windows);
}
// Never called for the runtime of another account.
void ReportTunnel(const RuntimeObservation& source, Report* report) {
  const bool openvpn = source.openvpn_protection.active || (!source.wireguard_protection.active &&
      source.openvpn.available && (!source.wireguard.available || source.openvpn.observation_tick >= source.wireguard.observation_tick));
  const auto& engine = openvpn ? source.openvpn : source.wireguard;
  // Readable filters without FuzeVPN protection prove there is no tunnel.
  const bool no_tunnel = source.protection_known && !ActiveProtection(source) &&
      !engine.connected && !source.owned;
  if (engine.available) ReportEngine(source, openvpn, no_tunnel, report);
  else Check(report->checks, "tunnel_connection", no_tunnel ? CheckResult::skipped : CheckResult::unknown);
  // Without a tunnel, a driver that was not observed is not needed.
  Check(report->checks, "driver_availability", no_tunnel && source.driver.available == CheckResult::unknown ?
      CheckResult::skipped : source.driver.available);
}
}

Map EncodeSnapshot(const RuntimeObservation& source) {
  Report report;
  report.runtime[Value("presence")] = Value(!source.present ? "unknown" : *source.present ? "present" : "absent");
  report.runtime[Value("cleanup_eligible")] = Value(false);
  report.runtime[Value("protocol")] = Value("unknown");
  const bool present = source.present && *source.present;
  if (!present) {
    // A stopped/absent portable engine is normal. It proves no live observation
    // of its filters/adapter and is not a failing connectivity test.
    const auto result = source.present ? CheckResult::skipped : CheckResult::unknown;
    for (const char* id : {"service_availability", "tunnel_connection", "kill_switch"})
      Check(report.checks, id, result);
  } else {
    report.snapshot[Value("owned_by_another_user")] = Value(source.other_user);
    report.runtime[Value("owned_by_another_user")] = Value(source.other_user);
    Check(report.checks, "service_availability", CheckResult::passed);  // authenticated runtime responded
    ReportKillSwitch(source, &report);
    if (!source.other_user) {
      ReportTunnel(source, &report);
    } else {
      Check(report.checks, "tunnel_connection", CheckResult::skipped);
      Check(report.checks, "permissions", CheckResult::failed);
    }
  }
  Map result{{Value("runtime"), Value(report.runtime)}, {Value("snapshot"), Value(report.snapshot)},
             {Value("checks"), Value(report.checks)}, {Value("windows"), Value(report.windows)}};
  if (present && !source.other_user && NumericVersion(source.driver.version))
    result[Value("environment")] =
        Value(Map{{Value("driver_version"), Value(source.driver.version)}});
  return result;
}

}  // namespace fuzevpn_diagnostics
