// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_BROKER_PROTOCOL_H_
#define RUNNER_BROKER_PROTOCOL_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string_view>

namespace fuzevpn_ipc {

// Validate the small application protocol before invoking Flutter's general
// codec. This reader allocates nothing, uses only fixed schemas for requests, and rejects
// a length before any buffer or collection can be allocated from that length.
class ProtocolReader final {
 public:
  ProtocolReader(const uint8_t* bytes, size_t size) : bytes_(bytes), size_(size) {}

  bool Byte(uint8_t* value) {
    if (position_ >= size_) return false;
    *value = bytes_[position_++];
    return true;
  }
  bool Skip(size_t count) {
    if (count > size_ - position_) return false;
    position_ += count;
    return true;
  }
  bool Length(size_t* length) {
    uint8_t first = 0;
    if (!Byte(&first)) return false;
    if (first < 254) {
      *length = first;
      return true;
    }
    const size_t width = first == 254 ? 2 : 4;
    if (width > size_ - position_) return false;
    *length = 0;
    for (size_t index = 0; index < width; ++index)
      *length |= static_cast<size_t>(bytes_[position_++]) << (index * 8);
    return true;
  }
  bool String(size_t limit, std::string_view* value = nullptr) {
    uint8_t type = 0;
    size_t length = 0;
    if (!Byte(&type) || type != 7 || !Length(&length) || length > limit ||
        length > size_ - position_) return false;
    if (value != nullptr) {
      *value = std::string_view(
          reinterpret_cast<const char*>(bytes_ + position_), length);
    }
    position_ += length;
    return true;
  }
  bool Null() {
    uint8_t type = 0;
    return Byte(&type) && type == 0;
  }
  bool Boolean() {
    uint8_t type = 0;
    return Byte(&type) && (type == 1 || type == 2);
  }
  bool End() const { return position_ == size_; }

  enum class FieldKind { text, boolean, text_list, integer, amneziawg_parameters, stealth_parameters };
  struct Field {
    const char* name;
    FieldKind kind;
    bool required;
    size_t limit;
    size_t items = 0;
  };

  // Extend a common schema only for the method that accepts those fields.
  template <size_t N, size_t M>
  bool ArgumentsWith(const Field (&common)[N], const Field (&extra)[M]) {
    std::array<Field, N + M> fields{};
    for (size_t i = 0; i < N; ++i) fields[i] = common[i];
    for (size_t i = 0; i < M; ++i) fields[N + i] = extra[i];
    return Arguments(fields.data(), fields.size());
  }

  bool Arguments(const Field* fields, size_t field_count) {
    if (field_count > 32) return false;
    uint8_t type = 0;
    size_t length = 0;
    if (!Byte(&type) || type != 13 || !Length(&length) || length > field_count)
      return false;
    std::array<bool, 32> seen{};
    for (size_t entry = 0; entry < length; ++entry) {
      std::string_view key;
      if (!String(40, &key)) return false;
      size_t index = 0;
      for (; index < field_count && key != fields[index].name; ++index) {}
      if (index == field_count || seen[index]) return false;
      seen[index] = true;
      const Field& field = fields[index];
      if (field.kind == FieldKind::boolean) {
        if (!Boolean()) return false;
      } else if (field.kind == FieldKind::text) {
        if (!String(field.limit)) return false;
      } else if (field.kind == FieldKind::integer) {
        if (!Byte(&type) || (type != 3 && type != 4) || !Skip(type == 3 ? 4 : 8))
          return false;
      } else if (field.kind == FieldKind::amneziawg_parameters) {
        constexpr Field parameters[]{
            {"S1", FieldKind::integer, true, 0}, {"S2", FieldKind::integer, true, 0},
            {"S3", FieldKind::integer, true, 0}, {"S4", FieldKind::integer, true, 0},
            {"H1", FieldKind::text, true, 10}, {"H2", FieldKind::text, true, 10},
            {"H3", FieldKind::text, true, 10}, {"H4", FieldKind::text, true, 10},
            {"HeaderProtectionKey", FieldKind::text, true, 44},
            {"RandomTrailers", FieldKind::boolean, true, 0},
            {"DisableCookies", FieldKind::boolean, true, 0},
        };
        if (!Arguments(parameters, std::size(parameters))) return false;
      } else if (field.kind == FieldKind::stealth_parameters) {
        // Exactly one attempt per request. The engine validates the values
        // and the transport-specific path/mode pair before starting Xray.
        constexpr Field parameters[]{
            {"address", FieldKind::text, true, 45},
            {"port", FieldKind::integer, true, 0},
            {"type", FieldKind::text, true, 19},
            {"uuid", FieldKind::text, true, 36},
            {"serverName", FieldKind::text, true, 253},
            {"publicKey", FieldKind::text, true, 43},
            {"shortId", FieldKind::text, true, 16},
            {"fingerprint", FieldKind::text, true, 6},
            {"path", FieldKind::text, false, 65},
            {"mode", FieldKind::text, false, 4},
            {"maxParallelConnections", FieldKind::integer, true, 0},
            {"persistentKeepalive", FieldKind::integer, true, 0},
        };
        if (!Arguments(parameters, std::size(parameters))) return false;
      } else {
        size_t count = 0;
        if (!Byte(&type) || type != 12 || !Length(&count) || count > field.items)
          return false;
        for (size_t item = 0; item < count; ++item) {
          if (!String(field.limit)) return false;
        }
      }
    }
    for (size_t index = 0; index < field_count; ++index) {
      if (fields[index].required && !seen[index]) return false;
    }
    return true;
  }

  // Responses currently use null/bool/string and shallow string-keyed maps or
  // lists. Bound all of them too, before the GUI decodes a response envelope.
  bool Value(unsigned depth = 0) {
    if (depth > 8 || ++nodes_ > 2048) return false;
    uint8_t type = 0;
    if (!Byte(&type)) return false;
    if (type <= 2) return true;
    if (type == 3) return Skip(4);
    if (type == 4) return Skip(8);
    if (type == 6) {
      const size_t padding = (8 - position_ % 8) % 8;
      return Skip(padding) && Skip(8);
    }
    if (type == 7) {
      size_t length = 0;
      return Length(&length) && length <= 256 * 1024 && Skip(length);
    }
    if (type == 12 || type == 13) {
      size_t length = 0;
      if (!Length(&length) || length > (type == 12 ? 256u : 32u)) return false;
      for (size_t index = 0; index < length; ++index) {
        if (type == 13 && !String(80)) return false;
        if (!Value(depth + 1)) return false;
      }
      return true;
    }
    return false;
  }

 private:
  const uint8_t* bytes_;
  size_t size_;
  size_t position_ = 0;
  size_t nodes_ = 0;
};

inline bool ValidateMethodRequest(const uint8_t* bytes, size_t size) {
  if (bytes == nullptr || size == 0 || size > 1024 * 1024) return false;
  ProtocolReader reader(bytes, size);
  std::string_view method;
  if (!reader.String(80, &method)) return false;
  using Field = ProtocolReader::Field;
  using Kind = ProtocolReader::FieldKind;
  constexpr Field protection[] = {
      {"killSwitch", Kind::boolean, false, 0},
      {"ipv4Only", Kind::boolean, false, 0},
      {"dnsProtection", Kind::boolean, false, 0},
      {"webRtcProtection", Kind::boolean, false, 0},
      {"splitTunnelMode", Kind::text, false, 16},
      {"splitTunnelRoutes", Kind::text_list, false, 64, 16},
      {"splitTunnelDomains", Kind::text_list, false, 253, 16},
      {"splitTunnelLan", Kind::boolean, false, 0},
      // Excluded applications: up to 16 paths of at most 1024 UTF-16 units
      // (split_tunnel_apps.h), hence up to 4 UTF-8 bytes per unit.
      {"splitTunnelApps", Kind::text_list, false, 4096, 16},
  };
  constexpr Field account[] = {{"accountId", Kind::text, true, 128}};
  constexpr Field optional_account[] = {{"accountId", Kind::text, false, 128}};
  constexpr Field amneziawg_protection[] = {
      {"killSwitch", Kind::boolean, false, 0},
      {"ipv4Only", Kind::boolean, false, 0},
      {"dnsProtection", Kind::boolean, false, 0},
      {"webRtcProtection", Kind::boolean, false, 0},
  };
  constexpr Field amneziawg[] = {
      {"accountId", Kind::text, true, 128},
      {"deviceId", Kind::text, true, 128},
      // An IPv4 host, then for a dual-stack profile its IPv6 host ("/128").
      {"addresses", Kind::text_list, true, 43, 2},
      {"serverPublicKey", Kind::text, true, 44},
      {"endpoint", Kind::text, true, 21},
      {"dns", Kind::text_list, true, 15, 16},
      {"allowedIps", Kind::text_list, true, 9, 2},
      {"mtu", Kind::integer, true, 0},
      {"persistentKeepaliveSeconds", Kind::integer, true, 0},
      {"parameters", Kind::amneziawg_parameters, true, 0},
      {"killSwitch", Kind::boolean, false, 0},
      {"ipv4Only", Kind::boolean, false, 0},
      {"dnsProtection", Kind::boolean, false, 0},
      {"webRtcProtection", Kind::boolean, false, 0},
  };
  constexpr Field identity[] = {
      {"accountId", Kind::text, true, 128},
      {"deviceId", Kind::text, true, 128},
  };
  constexpr Field wireguard[] = {
      {"address", Kind::text, true, 128},
      {"addresses", Kind::text_list, false, 128, 16},
      {"serverPublicKey", Kind::text, true, 128},
      {"endpoint", Kind::text, true, 512},
      {"dns", Kind::text_list, true, 128, 16},
      {"allowedIps", Kind::text_list, true, 128, 256},
      {"killSwitch", Kind::boolean, false, 0},
      {"ipv4Only", Kind::boolean, false, 0},
      {"dnsProtection", Kind::boolean, false, 0},
      {"webRtcProtection", Kind::boolean, false, 0},
      {"splitTunnelMode", Kind::text, false, 16},
      {"splitTunnelRoutes", Kind::text_list, false, 64, 16},
      {"splitTunnelDomains", Kind::text_list, false, 253, 16},
      {"splitTunnelLan", Kind::boolean, false, 0},
      // Excluded applications: up to 16 paths of at most 1024 UTF-16 units
      // (split_tunnel_apps.h), hence up to 4 UTF-8 bytes per unit.
      {"splitTunnelApps", Kind::text_list, false, 4096, 16},
      // Optional API attestation of the configuration (server_authorization.h).
      {"serverAuthorizationKeyId", Kind::text, false, 64},
      {"serverAuthorizationExpires", Kind::text, false, 20},
      {"serverAuthorizationSignature", Kind::text, false, 128},
  };
  constexpr Field openvpn[] = {
      {"certificatePem", Kind::text, true, 128 * 1024},
      {"caCertificatePem", Kind::text, true, 256 * 1024},
      {"tlsCryptV2ClientKey", Kind::text, true, 64 * 1024},
      {"endpoint", Kind::text, true, 512},
      {"address", Kind::text, true, 128},
      {"addresses", Kind::text_list, false, 128, 16},
      {"allowedIps", Kind::text_list, false, 128, 256},
      {"dns", Kind::text_list, true, 128, 16},
      {"serverName", Kind::text, true, 512},
      {"remoteCertTlsServer", Kind::boolean, true, 0},
      {"ciphers", Kind::text_list, true, 128, 16},
      {"ipv6Enabled", Kind::boolean, false, 0},
      {"killSwitch", Kind::boolean, false, 0},
      {"ipv4Only", Kind::boolean, false, 0},
      {"dnsProtection", Kind::boolean, false, 0},
      {"webRtcProtection", Kind::boolean, false, 0},
      {"splitTunnelMode", Kind::text, false, 16},
      {"splitTunnelRoutes", Kind::text_list, false, 64, 16},
      {"splitTunnelDomains", Kind::text_list, false, 253, 16},
      {"splitTunnelLan", Kind::boolean, false, 0},
      // Excluded applications: up to 16 paths of at most 1024 UTF-16 units
      // (split_tunnel_apps.h), hence up to 4 UTF-8 bytes per unit.
      {"splitTunnelApps", Kind::text_list, false, 4096, 16},
      {"serverAuthorizationKeyId", Kind::text, false, 64},
      {"serverAuthorizationExpires", Kind::text, false, 20},
      {"serverAuthorizationSignature", Kind::text, false, 128},
  };
  bool valid = false;
  if (method == "wireguard.prepareConnection") {
    constexpr Field transport[] = {{"stealth", Kind::boolean, false, 0}};
    valid = reader.ArgumentsWith(protection, transport);
  } else if (method == "openvpn.prepareConnection") {
    valid = reader.Arguments(protection, std::size(protection));
  } else if (method == "wireguard.prepareAmneziaWgConnection") {
    valid = reader.Arguments(amneziawg_protection, std::size(amneziawg_protection));
  } else if (method == "wireguard.connectAmneziaWg") {
    valid = reader.Arguments(amneziawg, std::size(amneziawg));
  } else if (method == "wireguard.resetAmneziaWgIdentity") {
    auto without_arguments = reader;
    valid = without_arguments.Null();
    if (valid) reader = without_arguments;
    else valid = reader.Arguments(optional_account, std::size(optional_account));
  } else if (method == "wireguard.getOrCreatePublicKey" ||
             method == "wireguard.getOrCreateAmneziaWgPublicKey" ||
             method == "wireguard.prepareIdentityForAccount" ||
             method == "wireguard.recreateIdentityForAccount") {
    valid = reader.Arguments(account, std::size(account));
  } else if (method == "openvpn.getOrCreateCsr" || method == "openvpn.renewCsr") {
    valid = reader.Arguments(identity, std::size(identity));
  } else if (method == "wireguard.connect") {
    constexpr Field device[] = {{"deviceId", Kind::text, false, 128}};
    valid = reader.ArgumentsWith(wireguard, device);
  } else if (method == "wireguard.connectStealth") {
    constexpr Field transport[] = {
        {"deviceId", Kind::text, true, 128},
        {"accountId", Kind::text, true, 128},
        {"clientPublicKey", Kind::text, true, 44},
        {"stealth", Kind::stealth_parameters, true, 0},
    };
    valid = reader.ArgumentsWith(wireguard, transport);
  } else if (method == "openvpn.importAndConnect") {
    valid = reader.Arguments(openvpn, std::size(openvpn));
  } else if (method == "wireguard.reconnect" || method == "openvpn.reconnect") {
    auto without_arguments = reader;
    valid = without_arguments.Null();
    if (valid) reader = without_arguments;
    else valid = reader.Arguments(protection, std::size(protection));
  } else if (method == "broker.shutdown" || method == "diagnostics.collectSnapshot" ||
             // Stop-only: disconnects both protocols and releases ownership.
             method == "broker.releaseRuntime" ||
             // Out-of-band channel only; a no-op on the request pipe.
             method == "broker.cancelConnect" ||
             method == "wireguard.isConnected" || method == "openvpn.isConnected" ||
             method == "wireguard.activeProtocol" ||
             method == "wireguard.isNetworkProtectionActive" ||
             method == "openvpn.isNetworkProtectionActive" ||
             method == "wireguard.networkProtectionStatus" ||
             method == "openvpn.networkProtectionStatus" ||
             method == "wireguard.trafficStatistics" ||
             method == "openvpn.trafficStatistics" ||
             method == "wireguard.resolveApiAddresses" ||
             method == "wireguard.disconnect" || method == "openvpn.disconnect" ||
             method == "wireguard.suspendForMigration" ||
             method == "openvpn.suspendForMigration" ||
             method == "wireguard.resetIdentity" || method == "openvpn.deleteProfile") {
    valid = reader.Null();
  }
  return valid && reader.End();
}

// Read-only requests: they never reserve, change or release anything.
inline bool IsRuntimeStatusMethod(std::string_view method) {
  return method == "diagnostics.collectSnapshot" || method == "wireguard.isConnected" ||
         method == "openvpn.isConnected" || method == "wireguard.activeProtocol" ||
         method == "wireguard.isNetworkProtectionActive" ||
         method == "openvpn.isNetworkProtectionActive" ||
         method == "wireguard.networkProtectionStatus" ||
         method == "openvpn.networkProtectionStatus" ||
         method == "wireguard.trafficStatistics" ||
         method == "openvpn.trafficStatistics";
}

// The UI repeats these reads every few seconds. One that succeeds writes
// nothing to the disk and leaves no broker stage in the bounded diagnostic
// log, which would otherwise rotate away the connection history in minutes.
inline bool IsRuntimeStatusRequest(const uint8_t* bytes, size_t size) {
  if (!ValidateMethodRequest(bytes, size)) return false;
  ProtocolReader reader(bytes, size);
  std::string_view method;
  return reader.String(80, &method) && IsRuntimeStatusMethod(method);
}

inline bool ValidateResponseEnvelope(const uint8_t* bytes, size_t size) {
  if (bytes == nullptr || size == 0 || size > 1024 * 1024) return false;
  ProtocolReader reader(bytes, size);
  uint8_t flag = 0;
  if (!reader.Byte(&flag)) return false;
  if (flag == 0) return reader.Value() && reader.End();
  if (flag != 1 || !reader.String(80)) return false;
  // A Flutter error message is either a string or null. Do not let an
  // unexpected type reach the codec's std::get<std::string> operation.
  ProtocolReader with_message = reader;
  if (with_message.String(2048)) reader = with_message;
  else if (!reader.Null()) return false;
  return reader.Value() && reader.End();
}

}  // namespace fuzevpn_ipc
#endif  // RUNNER_BROKER_PROTOCOL_H_
