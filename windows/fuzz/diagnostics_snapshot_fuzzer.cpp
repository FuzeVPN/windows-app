// SPDX-License-Identifier: MPL-2.0
// Diagnostics snapshot serialization (diagnostics_snapshot_encoding.cpp:
// EncodeSnapshot), built from fuzzed runtime observations, then encoded with
// the same Flutter codec as the broker reply and decoded by the UI's bounded
// response pre-validator (broker_protocol.h). Checks:
//  - the reply always passes ValidateResponseEnvelope (otherwise the UI
//    would drop every diagnostics snapshot for that state);
//  - free-form strings from logs/driver state never reach the report: every
//    string value is a closed identifier, or a numeric driver version;
//  - numbers stay within their documented limits.
#include <flutter/standard_method_codec.h>

#include "broker_protocol.h"
#include "diagnostics_snapshot.h"
#include "fuzz_support.h"

namespace {
using fuzevpn_diagnostics::CheckResult;
using flutter::EncodableList;
using flutter::EncodableMap;
using flutter::EncodableValue;

CheckResult Result(fuzevpn_fuzz::Input* input) { return static_cast<CheckResult>(input->Pick(4)); }

template <typename T>
std::optional<T> Optional(fuzevpn_fuzz::Input* input) {
  if (!input->Bool()) return std::nullopt;
  if constexpr (sizeof(T) == 8) {
    // Bias towards the documented limits.
    switch (input->Pick(4)) {
      case 0: return static_cast<T>(fuzevpn_diagnostics::kMaximumDurationMs + input->Pick(3) - 1);
      case 1: return static_cast<T>(fuzevpn_diagnostics::kMaximumBytes + input->Pick(3) - 1);
      default: return static_cast<T>(input->U64());
    }
  } else {
    return static_cast<T>(input->U32());
  }
}

// Strings from runtime state are free-form here; a few real values are mixed
// in so the allow-listed branches are reached too.
std::string StateString(fuzevpn_fuzz::Input* input) {
  static const char* const kKnown[] = {"none", "openvpn_connection_failed", "openvpn_client_certificate_rejected",
                                       "openvpn_transport_started", "tunnel_start", "handshake", "completed",
                                       "pending", "failed", "2.8.14.0", "65535.65535.65535.65535"};
  if (input->Bool()) return kKnown[input->Pick(std::size(kKnown))];
  return input->RandomLengthText(40);
}

void FillEngine(fuzevpn_fuzz::Input* input, fuzevpn_diagnostics::EngineObservation* engine,
                std::string* phase, std::string* cleanup) {
  engine->observation_tick = input->U64();
  engine->available = input->Bool();
  engine->connected = input->Bool();
  engine->attempt_failed = input->Bool();
  engine->cleanup_eligible = input->Bool();
  *phase = StateString(input);
  *cleanup = StateString(input);
  engine->phase = phase->c_str();
  engine->cleanup_state = cleanup->c_str();
  engine->freshness_ms = Optional<uint64_t>(input);
  engine->connection_duration_ms = Optional<uint64_t>(input);
  engine->bytes_sent = Optional<uint64_t>(input);
  engine->bytes_received = Optional<uint64_t>(input);
  engine->handshake_age_ms = Optional<uint64_t>(input);
  engine->engine_connect_ms = Optional<uint64_t>(input);
  engine->configuration_ms = Optional<uint64_t>(input);
  engine->validation_ms = Optional<uint64_t>(input);
  engine->reconnect_count = Optional<unsigned>(input);
  engine->dco_failures = Optional<unsigned>(input);
  engine->postconditions_mask = Optional<unsigned>(input);
  engine->dco = input->Bool();
  engine->first_error = StateString(input);
  engine->last_error = StateString(input);
  auto& network = engine->network;
  network.adapter = Result(input);
  network.ipv4 = Result(input);
  network.ipv6 = Result(input);
  network.routing = Result(input);
  network.dns = Result(input);
  network.ipv4_count = Optional<unsigned>(input);
  network.ipv6_count = Optional<unsigned>(input);
}

::NetworkProtectionStatus Protection(fuzevpn_fuzz::Input* input) {
  ::NetworkProtectionStatus status;
  status.active = input->Bool();
  status.kill_switch = input->Bool();
  status.phase = static_cast<::NetworkProtectionStatus::Phase>(input->Pick(3));
  return status;
}

bool Identifier(const std::string& value) {
  if (value.empty() || value.size() > 48) return false;
  for (char c : value)
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
  return true;
}

bool NumericVersion(const std::string& value) {
  if (value.empty() || value.size() > 23) return false;
  for (char c : value)
    if (!((c >= '0' && c <= '9') || c == '.')) return false;
  return true;
}

void CheckValue(const EncodableValue& value, const std::string& key, unsigned depth) {
  FUZEVPN_FUZZ_CHECK(depth <= 4, "snapshot nesting deeper than its schema");
  if (const auto* text = std::get_if<std::string>(&value)) {
    FUZEVPN_FUZZ_CHECK(Identifier(*text) || (key == "driver_version" && NumericVersion(*text)),
                       "free-form state text reached the diagnostics snapshot");
  } else if (const auto* number = std::get_if<int64_t>(&value)) {
    FUZEVPN_FUZZ_CHECK(*number >= 0 && static_cast<uint64_t>(*number) <= fuzevpn_diagnostics::kMaximumBytes,
                       "snapshot number outside the JSON-safe range");
  } else if (const auto* map = std::get_if<EncodableMap>(&value)) {
    for (const auto& [name, item] : *map) {
      const auto* field = std::get_if<std::string>(&name);
      FUZEVPN_FUZZ_CHECK(field != nullptr && Identifier(*field), "snapshot key is not a closed identifier");
      CheckValue(item, *field, depth + 1);
    }
  } else if (const auto* list = std::get_if<EncodableList>(&value)) {
    for (const auto& item : *list) CheckValue(item, key, depth + 1);
  } else {
    FUZEVPN_FUZZ_CHECK(std::holds_alternative<bool>(value) || value.IsNull(),
                       "snapshot contains a type outside its schema");
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzevpn_fuzz::Input input(data, size);
  fuzevpn_diagnostics::RuntimeObservation observation;
  switch (input.Pick(3)) {
    case 0: break;
    case 1: observation.present = false; break;
    default: observation.present = true; break;
  }
  observation.owned = input.Bool();
  observation.other_user = input.Bool();
  observation.protection_known = input.Bool();
  observation.wireguard_protection = Protection(&input);
  observation.openvpn_protection = Protection(&input);
  std::string strings[4];
  FillEngine(&input, &observation.wireguard, &strings[0], &strings[1]);
  FillEngine(&input, &observation.openvpn, &strings[2], &strings[3]);
  observation.driver.available = Result(&input);
  observation.driver.version = StateString(&input);

  const EncodableValue snapshot(fuzevpn_diagnostics::EncodeSnapshot(observation));
  CheckValue(snapshot, "", 0);
  const auto reply = flutter::StandardMethodCodec::GetInstance().EncodeSuccessEnvelope(&snapshot);
  FUZEVPN_FUZZ_CHECK(reply && fuzevpn_ipc::ValidateResponseEnvelope(reply->data(), reply->size()),
                     "the UI would reject this diagnostics snapshot reply");
  return 0;
}
