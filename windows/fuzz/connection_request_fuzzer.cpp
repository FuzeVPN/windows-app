// SPDX-License-Identifier: MPL-2.0
// Texts that reach the privileged broker with a connection request, and the
// status lines of the VPN helper it starts:
//   0: server authorization (server_authorization.h)
//   1: Stealth relay profile (stealth_profile.h)
//   2: excluded applications (split_tunnel_apps.h)
//   3: status lines of the Go helper (amneziawg_process.h)
#include "stealth_profile.h"

#include "amneziawg_process.h"
#include "fuzz_support.h"
#include "server_authorization.h"
#include "split_tunnel_apps.h"

#include <iterator>

namespace {
using fuzevpn_fuzz::Input;

// The valid text most of the time, so that one bad field at a time is tried.
std::string Field(Input* input, const char* valid) {
  return (input->Byte() & 3) == 3 ? input->RandomLengthText(300) : std::string(valid);
}

std::vector<std::string> List(Input* input, std::vector<std::string> valid) {
  if ((input->Byte() & 3) != 3) return valid;
  std::vector<std::string> values(input->Pick(4));
  for (auto& value : values) value = input->RandomLengthText(60);
  return values;
}

void Authorization(Input* input) {
  static const fuzevpn_authz::PinnedApiKey kKeys[] = {{"key-1", {}}};
  fuzevpn_authz::Policy policy;
  policy.now_unix = 1767225600;
  if (input->Bool()) {
    policy.keys = kKeys;
    policy.key_count = std::size(kKeys);
    policy.require_attestation = true;
  }
  fuzevpn_authz::ServerAuthorizationRequest request;
  request.protocol = input->Bool() ? fuzevpn_authz::Protocol::openvpn : fuzevpn_authz::Protocol::wireguard;
  request.endpoint = Field(input, "203.0.113.7:51820");
  request.server_identity = Field(input, "key");
  request.server_name = Field(input, "vpn.example.net");
  request.client_binding = Field(input, "device-1");
  request.addresses = List(input, {"10.64.0.2/32", "fd00::2/128"});
  request.allowed_ips = List(input, {"0.0.0.0/0", "::/0"});
  request.dns = List(input, {"10.64.0.1"});
  request.attestation_key_id = Field(input, "key-1");
  request.attestation_expires = Field(input, "1767225700");
  request.attestation_signature = Field(input, "");
  std::vector<std::string> carried;
  const auto rejection = fuzevpn_authz::AuthorizeServer(request, policy, &carried);
  FUZEVPN_FUZZ_CHECK(!policy.require_attestation || rejection != fuzevpn_authz::Rejection::none,
                     "a request without a genuine attestation was authorized");
  if (rejection != fuzevpn_authz::Rejection::none) return;
  FUZEVPN_FUZZ_CHECK(!carried.empty() && carried.size() <= request.dns.size(), "no resolver inside the tunnel");
  for (const auto& server : carried) {
    fuzevpn::IpPrefix host;
    FUZEVPN_FUZZ_CHECK(fuzevpn::ParseIpPrefix(server, &host) && !fuzevpn_authz::detail::IsNonUnicastOrLocal(host),
                       "a local resolver was authorized");
  }
  for (const auto& range : request.allowed_ips) {
    fuzevpn::IpPrefix prefix;
    FUZEVPN_FUZZ_CHECK(fuzevpn::ParseIpPrefix(range, &prefix) && prefix.length == 0, "a partial tunnel was authorized");
  }
  std::string_view name;
  fuzevpn::IpPrefix host;
  FUZEVPN_FUZZ_CHECK(fuzevpn_authz::detail::EndpointHost(request.endpoint, &name) && !name.empty(),
                     "an endpoint without a host was authorized");
  FUZEVPN_FUZZ_CHECK(!fuzevpn_authz::detail::ParseHost(name, &host) || !fuzevpn_authz::detail::IsNonUnicastOrLocal(host),
                     "a local endpoint was authorized");
}

void Stealth(Input* input) {
  const bool xhttp = input->Bool();
  flutter::EncodableMap fields;
  const auto text = [&](const char* name, const char* valid) {
    fields[flutter::EncodableValue(name)] = flutter::EncodableValue(Field(input, valid));
  };
  const auto number = [&](const char* name, int32_t valid) {
    fields[flutter::EncodableValue(name)] =
        (input->Byte() & 3) == 3 ? flutter::EncodableValue(static_cast<int64_t>(input->U64())) : flutter::EncodableValue(valid);
  };
  text("type", xhttp ? "vless-reality-xhttp" : "vless-reality-raw");
  text("fingerprint", "chrome");
  text("address", "203.0.113.7");
  text("uuid", "0123abcd-0000-4000-8000-00000000abcd");
  text("serverName", "www.example.net");
  text("publicKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
  text("shortId", "0123abcd");
  number("port", 443);
  number("persistentKeepalive", 25);
  number("maxParallelConnections", 2);
  if (xhttp) {
    text("mode", "auto");
    text("path", "/relay");
  }
  const auto profile = fuzevpn_stealth::Decode(fields);
  if (!profile) return;
  FUZEVPN_FUZZ_CHECK(profile->port != 0 && profile->max_parallel_connections <= 3, "profile limits exceeded");
  const auto json = fuzevpn_stealth::Encode(*profile, "vpn.example.net:51820");
  FUZEVPN_FUZZ_CHECK(!json.empty() && json.size() <= 1200, "a decoded profile cannot be sent to the helper");
  // No field can close its JSON string and add another member.
  size_t quotes = 0;
  for (const char c : json) {
    FUZEVPN_FUZZ_CHECK(c >= 0x20 && c < 0x7f && c != '\\', "unexpected character sent to the helper");
    quotes += c == '"';
  }
  FUZEVPN_FUZZ_CHECK(quotes == (profile->path.empty() ? 36u : 44u), "a profile field changed the JSON structure");
}

void Applications(Input* input) {
  std::vector<std::string> entries(input->Pick(fuzevpn::kMaxSplitTunnelApps + 2));
  for (auto& entry : entries)
    entry = (input->Byte() & 3) == 3 ? input->RandomLengthText(200) : "C:\\Apps\\" + input->RandomLengthText(40) + ".exe";
  std::vector<std::wstring> apps{L"unchanged"};
  if (!fuzevpn::DecodeSplitTunnelApps(entries, &apps)) {
    FUZEVPN_FUZZ_CHECK(apps.size() == 1 && apps[0] == L"unchanged", "a refused list changed the result");
    return;
  }
  FUZEVPN_FUZZ_CHECK(apps.size() <= entries.size() && apps.size() <= fuzevpn::kMaxSplitTunnelApps, "too many applications");
  for (size_t index = 0; index < apps.size(); ++index) {
    FUZEVPN_FUZZ_CHECK(fuzevpn::IsCanonicalSplitTunnelAppPath(apps[index]), "a path Windows would rewrite was accepted");
    FUZEVPN_FUZZ_CHECK(!fuzevpn::IsForbiddenSplitTunnelApp(apps[index]), "a protected program was excluded from the tunnel");
    FUZEVPN_FUZZ_CHECK(index == 0 || fuzevpn::SplitTunnelAppPathLess(apps[index - 1], apps[index]),
                       "applications are not sorted and unique");
  }
}

void HelperStatus(Input* input) {
  const bool stealth = input->Bool();
  const auto output = input->Rest();
  fuzevpn_awg::State state;
  size_t start = 0;
  while (start < output.size()) {
    const auto newline = std::find(output.begin() + start, output.end(), static_cast<uint8_t>('\n'));
    const size_t end = newline - output.begin();
    // Exact-size copy: a read past the line is then reported.
    const std::vector<char> line(output.begin() + start, newline);
    const auto before = state;
    const bool accepted = (stealth ? fuzevpn_awg::ReadStealthRecord : fuzevpn_awg::ReadEngineRecord)(
        {line.data(), line.size()}, &state);
    FUZEVPN_FUZZ_CHECK(!before.failed || !accepted, "a line was accepted after a failure");
    FUZEVPN_FUZZ_CHECK(state.failed == (state.error != fuzevpn_awg::EngineError::none), "a failure has no cause");
    FUZEVPN_FUZZ_CHECK((!before.luid || state.luid == before.luid) &&
                           (!before.local_port || state.local_port == before.local_port),
                       "the helper changed its adapter or its port");
    FUZEVPN_FUZZ_CHECK(state.luid || (!state.probe && !state.observed_at), "a status was accepted before READY");
    if (!accepted) return;  // The broker stops reading here.
    start = end + 1;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Input input(data, size);
  switch (input.Byte() % 4) {
    case 0: Authorization(&input); break;
    case 1: Stealth(&input); break;
    case 2: Applications(&input); break;
    default: HelperStatus(&input); break;
  }
  return 0;
}
