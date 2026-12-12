// SPDX-License-Identifier: MPL-2.0
// Binary records read back from storage that another principal may have
// written or corrupted:
//   0: OpenVPN identity record, DPAPI value (openvpn_identity_record.h)
//   1: kill-switch intent in WFP provider data, read by SYSTEM at boot and by
//      the installer recovery path (network_protection_persistence.h)
//   2: pending diagnostics queue (diagnostics_store.cpp: Decode)
//   3: ovpn-dco driver version string (openvpn_driver_version.h)
// The first input byte selects the decoder. Each accepted record must
// re-encode to exactly the same bytes: decoders may not accept two spellings
// of one value, nor values the encoder would refuse to write.
#include "diagnostics_store.h"
#include "network_protection_persistence.h"
#include "openvpn_driver_version.h"
#include "openvpn_identity_record.h"

#include "fuzz_support.h"

namespace {

void IdentityRecord(const std::vector<uint8_t>& bytes) {
  const std::string_view input(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  fuzevpn::OpenVpnIdentityRecord record;
  if (!fuzevpn::OpenVpnIdentityRecord::Decode(input, &record)) return;
  FUZEVPN_FUZZ_CHECK(!record.key.empty() && record.key.size() <= 65536 && !record.csr.empty() &&
                         record.csr.size() <= 65536 && !record.account.empty() && record.account.size() <= 128 &&
                         !record.device.empty() && record.device.size() <= 128,
                     "identity record field outside its budget");
  FUZEVPN_FUZZ_CHECK(record.Encode() == input, "identity record does not round-trip");
}

void ProtectionIntent(std::vector<uint8_t> bytes) {
  FWP_BYTE_BLOB blob{static_cast<UINT32>(bytes.size()), bytes.empty() ? nullptr : bytes.data()};
  fuzevpn_network_persistence::Intent intent;
  if (!fuzevpn_network_persistence::Decode(blob, &intent)) return;
  // Audit M6: an established record names its owner; a pending one (tunnel
  // never came up) names nobody.
  FUZEVPN_FUZZ_CHECK(intent.established ? fuzevpn_network_persistence::ValidUser(intent.user) : intent.user.empty(),
                     "intent owner does not match its established state");
  FUZEVPN_FUZZ_CHECK(fuzevpn_network_persistence::Encode(intent) == bytes, "protection intent does not round-trip");
}

void DiagnosticsQueue(const std::vector<uint8_t>& bytes) {
  fuzevpn_diagnostics::State state;
  if (!fuzevpn_diagnostics::Decode(bytes, &state)) {
    FUZEVPN_FUZZ_CHECK(state.reports.empty() && state.account.empty(), "rejected queue left partial state");
    return;
  }
  FUZEVPN_FUZZ_CHECK(state.reports.size() <= fuzevpn_diagnostics::kMaximumReports,
                     "diagnostics report budget exceeded");
  for (const auto& report : state.reports)
    FUZEVPN_FUZZ_CHECK(fuzevpn_diagnostics::ValidReportId(report.id) && !report.body.empty() &&
                           report.body.size() <= fuzevpn_diagnostics::kMaximumReportBytes,
                       "decoded diagnostics report violates the store contract");
  std::vector<uint8_t> encoded;
  FUZEVPN_FUZZ_CHECK(fuzevpn_diagnostics::Encode(state, &encoded), "decoded queue cannot be re-encoded");
  FUZEVPN_FUZZ_CHECK(encoded == bytes, "diagnostics queue does not round-trip");
  // Maintenance runs Purge on every load; it must keep the state encodable.
  fuzevpn_diagnostics::Purge(&state, 1767225600000ll);
  FUZEVPN_FUZZ_CHECK(fuzevpn_diagnostics::Encode(state, &encoded), "purged queue cannot be re-encoded");
  fuzevpn_diagnostics::Wipe(&state);
}

void DriverVersion(const std::vector<uint8_t>& bytes) {
  std::wstring text;
  for (size_t index = 0; index + 1 < bytes.size(); index += 2)
    text.push_back(static_cast<wchar_t>(bytes[index] | bytes[index + 1] << 8));
  uint64_t version = 0;
  if (!fuzevpn::ParseOpenVpnDriverVersion(text, &version)) return;
  const std::wstring formatted = std::to_wstring(version >> 48) + L"." + std::to_wstring((version >> 32) & 0xffff) +
                                 L"." + std::to_wstring((version >> 16) & 0xffff) + L"." +
                                 std::to_wstring(version & 0xffff);
  uint64_t reparsed = 0;
  FUZEVPN_FUZZ_CHECK(fuzevpn::ParseOpenVpnDriverVersion(formatted, &reparsed) && reparsed == version,
                     "driver version does not round-trip");
  // A version below the fixed safety floor is never compatible.
  if (version < fuzevpn::kMinimumSafeOpenVpnDriverVersion)
    FUZEVPN_FUZZ_CHECK(!fuzevpn::OpenVpnDriverVersionCompatible(version, version),
                       "vulnerable ovpn-dco driver version accepted");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  std::vector<uint8_t> bytes(data + 1, data + size);
  switch (data[0] % 4) {
    case 0: IdentityRecord(bytes); break;
    case 1: ProtectionIntent(std::move(bytes)); break;
    case 2: DiagnosticsQueue(bytes); break;
    default: DriverVersion(bytes); break;
  }
  return 0;
}
