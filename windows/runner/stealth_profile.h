// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_STEALTH_PROFILE_H_
#define RUNNER_STEALTH_PROFILE_H_

#include "wireguard_endpoint.h"
#include "server_authorization.h"

#include <flutter/encodable_value.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace fuzevpn_stealth {

// One transport and one address, valid only during this connect call.
// The broker never persists the relay credentials in a WireGuard profile.
struct Profile {
  std::string address;
  std::uint16_t port = 0;
  std::uint16_t persistent_keepalive = 0;
  std::uint16_t max_parallel_connections = 0;
  std::string type, uuid, server_name, public_key, short_id, path;

  ~Profile() {
    for (auto* field : {&uuid, &public_key, &short_id, &path})
      SecureZeroMemory(field->data(), field->size());
  }
};

namespace detail {

inline bool LowerHex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

inline bool ValidUuid(std::string_view uuid) {
  if (uuid.size() != 36 || uuid == "00000000-0000-0000-0000-000000000000") return false;
  for (std::size_t i = 0; i < uuid.size(); ++i) {
    const bool separator = i == 8 || i == 13 || i == 18 || i == 23;
    if (separator ? uuid[i] != '-' : !LowerHex(uuid[i])) return false;
  }
  return true;
}

inline bool ValidProfile(const Profile& profile) {
  fuzevpn::IpPrefix host;
  if (!fuzevpn_authz::detail::ParseHost(profile.address, &host) ||
      fuzevpn_authz::detail::IsNonUnicastOrLocal(host) ||
      !profile.port || !profile.persistent_keepalive ||
      !profile.max_parallel_connections || profile.max_parallel_connections > 3 ||
      !ValidUuid(profile.uuid) || profile.short_id.empty() || profile.short_id.size() > 16 ||
      profile.short_id.size() % 2 != 0 ||
      !std::all_of(profile.short_id.begin(), profile.short_id.end(), LowerHex)) return false;

  // Strict unpadded base64url for 32 bytes. The last two bits are unused.
  constexpr std::string_view alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  if (profile.public_key.size() != 43 ||
      profile.public_key.find_first_not_of(alphabet) != std::string::npos ||
      alphabet.find(profile.public_key.back()) % 4 != 0) return false;

  std::string canonical;
  const auto& name = profile.server_name;
  if (!fuzevpn::bootstrap::CanonicalHost(name, &canonical) || name != canonical ||
      name.size() < 4 || name.find('.') == std::string::npos ||
      name.find_first_not_of("0123456789.") == std::string::npos ||
      name == "fuzevpn.com" || name.ends_with(".fuzevpn.com")) return false;
  if (profile.type == "vless-reality-raw") return profile.path.empty();
  return profile.type == "vless-reality-xhttp" && profile.path.size() >= 2 &&
      profile.path.size() <= 65 && profile.path.front() == '/' &&
      profile.path.find_first_not_of(
          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_/") == std::string::npos;
}

}  // namespace detail

inline std::optional<Profile> Decode(const flutter::EncodableMap& fields) {
  const auto text = [&](const char* key) -> const std::string* {
    const auto it = fields.find(flutter::EncodableValue(key));
    return it == fields.end() ? nullptr : std::get_if<std::string>(&it->second);
  };
  const auto number = [&](const char* key) -> std::uint16_t {
    const auto it = fields.find(flutter::EncodableValue(key));
    if (it == fields.end()) return 0;
    const auto* int32 = std::get_if<std::int32_t>(&it->second);
    const auto* int64 = std::get_if<std::int64_t>(&it->second);
    const std::int64_t value = int32 ? *int32 : int64 ? *int64 : 0;
    return value > 0 && value <= 65535 ? static_cast<std::uint16_t>(value) : 0;
  };
  const auto* type = text("type");
  const auto* fingerprint = text("fingerprint");
  const auto* address = text("address");
  const auto* uuid = text("uuid");
  const auto* name = text("serverName");
  const auto* key = text("publicKey");
  const auto* id = text("shortId");
  if (!type || !fingerprint || *fingerprint != "chrome" || !address || !uuid ||
      !name || !key || !id) return std::nullopt;
  const bool xhttp = *type == "vless-reality-xhttp";
  const auto* mode = text("mode");
  const auto* path = text("path");
  if (fields.size() != (xhttp ? 12u : 10u) || (xhttp && (!mode || *mode != "auto" || !path)))
    return std::nullopt;

  std::optional<Profile> result(std::in_place);
  result->address = *address;
  result->port = number("port");
  result->persistent_keepalive = number("persistentKeepalive");
  result->max_parallel_connections = number("maxParallelConnections");
  result->type = *type;
  result->uuid = *uuid;
  result->server_name = *name;
  result->public_key = *key;
  result->short_id = *id;
  if (xhttp) result->path = *path;
  if (!detail::ValidProfile(*result)) return std::nullopt;
  return result;
}

// Only the broker supplies the enrolled target. Every interpolated value is
// restricted to an ASCII grammar excluding quotes, backslashes and controls.
// Reserve once to avoid reallocating buffers containing relay credentials.
inline std::string Encode(const Profile& profile, const std::string& endpoint) {
  fuzevpn::WireGuardEndpoint target;
  if (!detail::ValidProfile(profile) || !fuzevpn::ParseWireGuardEndpoint(endpoint, &target))
    return {};
  std::string json;
  json.reserve(1200);
  json.append(R"({"address":")").append(profile.address);
  json.append(R"(","port":)").append(std::to_string(profile.port));
  json.append(R"(,"type":")").append(profile.type);
  json.append(R"(","uuid":")").append(profile.uuid);
  json.append(R"(","serverName":")").append(profile.server_name);
  json.append(R"(","publicKey":")").append(profile.public_key);
  json.append(R"(","shortId":")").append(profile.short_id);
  json.append(R"(","fingerprint":"chrome")");
  if (!profile.path.empty())
    json.append(R"(,"path":")").append(profile.path).append(R"(","mode":"auto")");
  json.append(R"(,"maxParallelConnections":)").append(std::to_string(profile.max_parallel_connections));
  json.append(R"(,"endpoint":")").append(endpoint).append(R"("})");
  return json;
}

}  // namespace fuzevpn_stealth
#endif  // RUNNER_STEALTH_PROFILE_H_
