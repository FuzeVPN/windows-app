// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SERVER_AUTHORIZATION_H_
#define RUNNER_SERVER_AUTHORIZATION_H_

// Service-side gate in front of every tunnel connect request.
//
// The SYSTEM service cannot obtain an authoritative server list on its own:
// the public /v1/locations catalog carries no endpoint, WireGuard key or CA,
// and the per-device configuration is only returned to an authenticated
// account (the service never holds an API token, by design). Until the API
// signs the configuration it returns, the service therefore applies:
//
//  1. Policy checks that no legitimate FuzeVPN configuration can fail (the UI
//     model already refuses anything else): a full tunnel only, DNS servers
//     that are reached through the tunnel (out-of-family resolvers are
//     dropped before the engine), and an endpoint that is a real
//     remote unicast host, never loopback, link-local, multicast or the
//     tunnel's own address.
//  2. Verification of an API attestation (ECDSA P-256 / SHA-256 over the
//     canonical payload below) as soon as at least one API key is pinned in
//     kPinnedApiKeys. While the list is empty the feature is disabled and an
//     attestation, if present, is ignored. Once kRequireApiAttestation is true
//     a request without a valid attestation is refused: fail closed, and no
//     network fetch is ever made at connect time (no availability coupling).
//
// Backend contract (to ship before enabling enforcement), see
// docs/server-authorization.md: the API adds to the WireGuard device
// configuration and to the OpenVPN activation the fields
//   server_authorization_key_id, server_authorization_expires (Unix seconds),
//   server_authorization_signature (base64 of the raw 64-byte r||s ECDSA
//   P-256 signature of SHA-256(CanonicalAttestationPayload)),
// and the UI forwards them unchanged as serverAuthorizationKeyId,
// serverAuthorizationExpires and serverAuthorizationSignature.

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "split_tunnel_policy.h"

namespace fuzevpn_authz {

enum class Protocol { wireguard, openvpn };

struct ServerAuthorizationRequest {
  Protocol protocol = Protocol::wireguard;
  // WireGuard: "host:port" or "[v6]:port". OpenVPN: numeric host, optional port.
  std::string endpoint;
  // WireGuard: server public key. OpenVPN: CA certificate PEM as received.
  std::string server_identity;
  // OpenVPN verify-x509-name. Empty for WireGuard.
  std::string server_name;
  // WireGuard: device id (may be empty). OpenVPN: client certificate PEM.
  std::string client_binding;
  std::vector<std::string> addresses;
  std::vector<std::string> allowed_ips;
  std::vector<std::string> dns;
  // Optional API attestation; all three or none.
  std::string attestation_key_id;
  std::string attestation_expires;
  std::string attestation_signature;
};

enum class Rejection {
  none,
  invalid_tunnel,
  partial_tunnel,
  dns_outside_tunnel,
  hostile_dns,
  hostile_endpoint,
  attestation_required,
  attestation_malformed,
  attestation_unknown_key,
  attestation_expired,
  attestation_invalid,
};

// Stable identifiers for error details and diagnostics. Never contain input.
constexpr const char* RejectionReason(Rejection rejection) {
  switch (rejection) {
    case Rejection::none: return "none";
    case Rejection::invalid_tunnel: return "invalid_tunnel";
    case Rejection::partial_tunnel: return "partial_tunnel";
    case Rejection::dns_outside_tunnel: return "dns_outside_tunnel";
    case Rejection::hostile_dns: return "hostile_dns";
    case Rejection::hostile_endpoint: return "hostile_endpoint";
    case Rejection::attestation_required: return "attestation_required";
    case Rejection::attestation_malformed: return "attestation_malformed";
    case Rejection::attestation_unknown_key: return "attestation_unknown_key";
    case Rejection::attestation_expired: return "attestation_expired";
    case Rejection::attestation_invalid: return "attestation_invalid";
  }
  return "invalid_tunnel";
}

struct PinnedApiKey {
  const char* id;
  // Uncompressed P-256 point: X (32 bytes) followed by Y (32 bytes).
  std::array<std::uint8_t, 64> public_key;
};

// Placeholder: empty until the backend publishes its attestation key. Adding
// a key enables verification of every attestation that names it.
inline constexpr PinnedApiKey kPinnedApiKeys[] = {
    {"", {}},
};
inline constexpr bool kRequireApiAttestation = false;
// An attestation is a short-lived statement about one configuration.
inline constexpr std::int64_t kMaximumAttestationLifetimeSeconds = 30LL * 24 * 60 * 60;

struct Policy {
  const PinnedApiKey* keys = nullptr;
  std::size_t key_count = 0;
  bool require_attestation = false;
  std::int64_t now_unix = 0;
};

namespace detail {

using fuzevpn::IpPrefix;

inline bool ParseHost(std::string_view text, IpPrefix* host) {
  if (text.empty() || text.size() > 45) return false;
  IpPrefix parsed;
  parsed.ipv6 = text.find(':') != std::string_view::npos;
  if (parsed.ipv6 ? !fuzevpn::split_tunnel_detail::ParseIpv6(text, &parsed.bytes)
                  : !fuzevpn::split_tunnel_detail::ParseIpv4(text, &parsed.bytes))
    return false;
  parsed.length = static_cast<std::uint8_t>(parsed.ipv6 ? 128 : 32);
  *host = parsed;
  return true;
}

// Tunnel addresses are "host/length" whose host bits need not be zero.
inline bool ParseInterfaceAddress(std::string_view text, IpPrefix* host) {
  const auto slash = text.find('/');
  if (slash == std::string_view::npos) return false;
  if (!ParseHost(text.substr(0, slash), host)) return false;
  unsigned length = 0;
  return fuzevpn::split_tunnel_detail::ParseDecimal(
      text.substr(slash + 1), host->ipv6 ? 128u : 32u, &length);
}

inline bool InPrefix(const IpPrefix& host, const char* prefix_text) {
  IpPrefix prefix;
  return fuzevpn::ParseIpPrefix(prefix_text, &prefix) &&
         fuzevpn::IpPrefixContains(prefix, host);
}

// Addresses that can never be a VPN server or a resolver reached through it.
inline bool IsNonUnicastOrLocal(const IpPrefix& host) {
  if (!host.ipv6) {
    return InPrefix(host, "0.0.0.0/8") || InPrefix(host, "127.0.0.0/8") ||
           InPrefix(host, "169.254.0.0/16") || InPrefix(host, "224.0.0.0/4") ||
           InPrefix(host, "240.0.0.0/4");
  }
  return InPrefix(host, "::/128") || InPrefix(host, "::1/128") ||
         InPrefix(host, "fe80::/10") || InPrefix(host, "ff00::/8") ||
         InPrefix(host, "::ffff:0:0/96");
}

inline bool EndpointHost(std::string_view endpoint, std::string_view* host) {
  if (endpoint.empty() || endpoint.size() > 512) return false;
  if (endpoint.front() == '[') {
    const auto close = endpoint.find(']');
    if (close == std::string_view::npos) return false;
    *host = endpoint.substr(1, close - 1);
    return true;
  }
  const auto first = endpoint.find(':');
  if (first != std::string_view::npos && endpoint.find(':', first + 1) == std::string_view::npos) {
    *host = endpoint.substr(0, first);
    return true;
  }
  *host = endpoint;  // Bare host (OpenVPN) or bare IPv6.
  return true;
}

inline bool HasControlOrSeparator(std::string_view value, bool list_item) {
  for (const char character : value) {
    if (static_cast<unsigned char>(character) < 0x20 || character == 0x7f ||
        (list_item && character == ',')) return true;
  }
  return false;
}

inline std::string HexSha256(std::string_view data) {
  std::array<std::uint8_t, 32> digest{};
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
    return {};
  const NTSTATUS status = BCryptHash(algorithm, nullptr, 0,
      reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
      static_cast<ULONG>(data.size()), digest.data(), static_cast<ULONG>(digest.size()));
  BCryptCloseAlgorithmProvider(algorithm, 0);
  if (status < 0) return {};
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  result.reserve(64);
  for (const auto byte : digest) {
    result.push_back(hex[byte >> 4]);
    result.push_back(hex[byte & 15]);
  }
  return result;
}

inline bool DecodeBase64(std::string_view text, std::vector<std::uint8_t>* bytes) {
  bytes->clear();
  if (text.empty() || text.size() % 4 != 0 || text.size() > 256) return false;
  auto value = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  for (std::size_t index = 0; index < text.size(); index += 4) {
    const bool last = index + 4 == text.size();
    int v[4]{};
    int padding = 0;
    for (int part = 0; part < 4; ++part) {
      const char c = text[index + part];
      if (c == '=' && last && part >= 2) {
        ++padding;
        v[part] = 0;
        continue;
      }
      if (padding != 0) return false;
      v[part] = value(c);
      if (v[part] < 0) return false;
    }
    const std::uint32_t group = (static_cast<std::uint32_t>(v[0]) << 18) |
        (static_cast<std::uint32_t>(v[1]) << 12) | (static_cast<std::uint32_t>(v[2]) << 6) |
        static_cast<std::uint32_t>(v[3]);
    bytes->push_back(static_cast<std::uint8_t>(group >> 16));
    if (padding < 2) bytes->push_back(static_cast<std::uint8_t>((group >> 8) & 0xff));
    if (padding < 1) bytes->push_back(static_cast<std::uint8_t>(group & 0xff));
  }
  return true;
}

inline bool ParseUnixSeconds(std::string_view text, std::int64_t* value) {
  if (text.empty() || text.size() > 12 || (text.size() > 1 && text.front() == '0'))
    return false;
  std::int64_t result = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return false;
    result = result * 10 + (c - '0');
  }
  *value = result;
  return true;
}

inline std::string Join(const std::vector<std::string>& values) {
  std::string joined;
  for (std::size_t index = 0; index < values.size(); ++index) {
    if (index != 0) joined.push_back(',');
    joined += values[index];
  }
  return joined;
}

inline bool VerifyP256Sha256(const std::array<std::uint8_t, 64>& public_key,
                             std::string_view message,
                             const std::vector<std::uint8_t>& signature) {
  if (signature.size() != 64) return false;
  std::array<std::uint8_t, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
  auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
  header->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
  header->cbKey = 32;
  std::copy(public_key.begin(), public_key.end(), blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB));
  std::array<std::uint8_t, 32> digest{};
  BCRYPT_ALG_HANDLE hash = nullptr;
  if (BCryptOpenAlgorithmProvider(&hash, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
  const NTSTATUS hashed = BCryptHash(hash, nullptr, 0,
      reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
      static_cast<ULONG>(message.size()), digest.data(), static_cast<ULONG>(digest.size()));
  BCryptCloseAlgorithmProvider(hash, 0);
  if (hashed < 0) return false;
  BCRYPT_ALG_HANDLE ecdsa = nullptr;
  if (BCryptOpenAlgorithmProvider(&ecdsa, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0)
    return false;
  BCRYPT_KEY_HANDLE key = nullptr;
  bool verified = false;
  if (BCryptImportKeyPair(ecdsa, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(),
                          static_cast<ULONG>(blob.size()), 0) >= 0) {
    verified = BCryptVerifySignature(key, nullptr, digest.data(),
        static_cast<ULONG>(digest.size()), const_cast<PUCHAR>(signature.data()),
        static_cast<ULONG>(signature.size()), 0) >= 0;
    BCryptDestroyKey(key);
  }
  BCryptCloseAlgorithmProvider(ecdsa, 0);
  return verified;
}

}  // namespace detail

// Exactly the bytes the API signs. Every field is bound, including the
// expiry and key id, so a signed configuration cannot be altered or replayed
// with another endpoint, key, CA, route or resolver.
inline std::string CanonicalAttestationPayload(const ServerAuthorizationRequest& request) {
  std::string payload = "fuzevpn-server-authorization-v1\n";
  const bool wireguard = request.protocol == Protocol::wireguard;
  payload += wireguard ? "protocol=wireguard\n" : "protocol=openvpn\n";
  payload += "key_id=" + request.attestation_key_id + "\n";
  payload += "expires=" + request.attestation_expires + "\n";
  payload += "endpoint=" + request.endpoint + "\n";
  if (wireguard) {
    payload += "server_public_key=" + request.server_identity + "\n";
    payload += "device_id=" + request.client_binding + "\n";
  } else {
    payload += "ca_sha256=" + detail::HexSha256(request.server_identity) + "\n";
    payload += "server_name=" + request.server_name + "\n";
    payload += "client_certificate_sha256=" + detail::HexSha256(request.client_binding) + "\n";
  }
  payload += "addresses=" + detail::Join(request.addresses) + "\n";
  payload += "allowed_ips=" + detail::Join(request.allowed_ips) + "\n";
  payload += "dns=" + detail::Join(request.dns) + "\n";
  return payload;
}

namespace detail {

inline bool RemoteEndpoint(const std::string& value, const std::vector<IpPrefix>& tunnel_hosts) {
  std::string_view endpoint_host;
  if (!EndpointHost(value, &endpoint_host) || endpoint_host.empty())
    return false;
  IpPrefix endpoint;
  if (ParseHost(endpoint_host, &endpoint)) {
    if (IsNonUnicastOrLocal(endpoint) ||
        (!endpoint.ipv6 && InPrefix(endpoint, "255.255.255.255/32")))
      return false;
    for (const auto& host : tunnel_hosts) {
      if (fuzevpn::SameIpPrefix(host, endpoint)) return false;
    }
  } else {
    // A host name is resolved by the engine, which re-validates each address.
    const std::string_view name = endpoint_host;
    if (name == "localhost" || name.size() > 253 ||
        (name.size() >= 10 && name.substr(name.size() - 10) == ".localhost"))
      return false;
  }
  return true;
}

// The attestation covers the resolver list as the API sent it.
inline Rejection VerifyAttestation(const ServerAuthorizationRequest& request,
                                   const Policy& policy) {
  bool keys_pinned = false;
  for (std::size_t index = 0; index < policy.key_count; ++index)
    keys_pinned |= policy.keys[index].id != nullptr && policy.keys[index].id[0] != '\0';
  const bool present = !request.attestation_signature.empty() ||
                       !request.attestation_key_id.empty() ||
                       !request.attestation_expires.empty();
  if (!present) {
    return policy.require_attestation ? Rejection::attestation_required : Rejection::none;
  }
  if (!keys_pinned && !policy.require_attestation) return Rejection::none;
  std::int64_t expires = 0;
  std::vector<std::uint8_t> signature;
  if (request.attestation_key_id.empty() || request.attestation_key_id.size() > 64 ||
      HasControlOrSeparator(request.attestation_key_id, true) ||
      !ParseUnixSeconds(request.attestation_expires, &expires) ||
      !DecodeBase64(request.attestation_signature, &signature) ||
      signature.size() != 64 ||
      HasControlOrSeparator(request.endpoint, false) ||
      HasControlOrSeparator(request.server_name, false))
    return Rejection::attestation_malformed;
  // PEM values (OpenVPN) are bound through their SHA-256 and may hold line
  // breaks; every value written verbatim into the payload must not.
  if (request.protocol == Protocol::wireguard &&
      (HasControlOrSeparator(request.server_identity, false) ||
       HasControlOrSeparator(request.client_binding, false)))
    return Rejection::attestation_malformed;
  for (const auto* list : {&request.addresses, &request.allowed_ips, &request.dns}) {
    for (const auto& item : *list) {
      if (HasControlOrSeparator(item, true)) return Rejection::attestation_malformed;
    }
  }
  const PinnedApiKey* key = nullptr;
  for (std::size_t index = 0; index < policy.key_count; ++index) {
    const char* id = policy.keys[index].id;
    if (id != nullptr && id[0] != '\0' && request.attestation_key_id == id) {
      key = &policy.keys[index];
      break;
    }
  }
  if (key == nullptr) return Rejection::attestation_unknown_key;
  if (expires <= policy.now_unix) return Rejection::attestation_expired;
  if (expires - policy.now_unix > kMaximumAttestationLifetimeSeconds)
    return Rejection::attestation_malformed;
  if (!VerifyP256Sha256(key->public_key, CanonicalAttestationPayload(request), signature))
    return Rejection::attestation_invalid;
  return Rejection::none;
}

}  // namespace detail

// `carried_dns`, when given, receives the resolvers the engine may use: the
// listed resolvers of a family the tunnel carries. A resolver of a family the
// tunnel does not carry (an IPv6 resolver on an IPv4-only tunnel) would be
// queried outside the tunnel; it is tolerated in the list, for compatibility
// with dual-family API resolver lists, but never handed to the engine.
inline Rejection AuthorizeServer(const ServerAuthorizationRequest& request,
                                 const Policy& policy,
                                 std::vector<std::string>* carried_dns = nullptr) {
  using detail::IpPrefix;
  // Tunnel addresses: one IPv4 host, optionally one IPv6 host.
  std::vector<IpPrefix> tunnel_hosts;
  for (const auto& address : request.addresses) {
    IpPrefix host;
    if (!detail::ParseInterfaceAddress(address, &host)) return Rejection::invalid_tunnel;
    tunnel_hosts.push_back(host);
  }
  if (tunnel_hosts.empty() || tunnel_hosts.size() > 2 || tunnel_hosts.front().ipv6)
    return Rejection::invalid_tunnel;
  const bool dual_stack = tunnel_hosts.size() == 2;
  if (dual_stack && !tunnel_hosts[1].ipv6) return Rejection::invalid_tunnel;

  // A FuzeVPN tunnel is always a full tunnel. Split tunnelling is a separate
  // local option applied by the engines, never a narrower AllowedIPs.
  std::vector<IpPrefix> coverage;
  for (const auto& allowed : request.allowed_ips) {
    IpPrefix prefix;
    if (!fuzevpn::ParseIpPrefix(allowed, &prefix)) return Rejection::invalid_tunnel;
    if (prefix.length != 0) return Rejection::partial_tunnel;
    coverage.push_back(prefix);
  }
  bool ipv4_full = false, ipv6_full = false;
  for (const auto& prefix : coverage) (prefix.ipv6 ? ipv6_full : ipv4_full) = true;
  if (coverage.empty() && request.protocol == Protocol::openvpn) {
    // Historical OpenVPN activations carry no AllowedIPs: the engine routes
    // the whole family of each tunnel address through the tunnel.
    ipv4_full = true;
    ipv6_full = dual_stack;
  }
  if (!ipv4_full) return Rejection::partial_tunnel;

  // Resolvers must be reached through the tunnel, never on the local link.
  if (request.dns.empty()) return Rejection::invalid_tunnel;
  std::vector<std::string> carried;
  for (const auto& server : request.dns) {
    IpPrefix host;
    if (!detail::ParseHost(server, &host)) return Rejection::invalid_tunnel;
    if (detail::IsNonUnicastOrLocal(host) ||
        (!host.ipv6 && detail::InPrefix(host, "255.255.255.255/32")))
      return Rejection::hostile_dns;
    if (host.ipv6 ? ipv6_full : ipv4_full) carried.push_back(server);
  }
  if (carried.empty()) return Rejection::dns_outside_tunnel;

  // The endpoint is a remote unicast server outside the tunnel itself.
  if (!detail::RemoteEndpoint(request.endpoint, tunnel_hosts)) return Rejection::hostile_endpoint;

  if (carried_dns != nullptr) *carried_dns = std::move(carried);

  return detail::VerifyAttestation(request, policy);
}

inline std::int64_t CurrentUnixSeconds() {
  FILETIME now{};
  GetSystemTimeAsFileTime(&now);
  const std::uint64_t ticks = (static_cast<std::uint64_t>(now.dwHighDateTime) << 32) |
                              now.dwLowDateTime;
  constexpr std::uint64_t kEpochDifference = 116444736000000000ULL;
  return ticks <= kEpochDifference ? 0 :
      static_cast<std::int64_t>((ticks - kEpochDifference) / 10000000ULL);
}

inline Policy ProductionPolicy() {
  Policy policy;
  policy.keys = kPinnedApiKeys;
  policy.key_count = sizeof(kPinnedApiKeys) / sizeof(kPinnedApiKeys[0]);
  policy.require_attestation = kRequireApiAttestation;
  policy.now_unix = CurrentUnixSeconds();
  return policy;
}

}  // namespace fuzevpn_authz
#endif  // RUNNER_SERVER_AUTHORIZATION_H_
