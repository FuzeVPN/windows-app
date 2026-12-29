// SPDX-License-Identifier: MPL-2.0
#include "wireguard_tunnel.h"

#include "network_protection.h"
#include "network_protection_channel.h"
#include "api_bootstrap_resolver.h"
#include "privileged_broker.h"
#include "privileged_runtime.h"
#include "secure_store_channel.h"
#include "vpn_reconnect_binding.h"
#include "wireguard_runtime_state.h"
#include "split_tunnel_arguments.h"
#include "split_tunnel_domains.h"
#include "split_tunnel_resolve.h"
#include "traffic_statistics.h"
#include "wireguard_endpoint.h"
#include "wireguard_address_validation.h"
#include "diagnostics_network.h"
#include "installation_security.h"
#include "wireguard_config_storage.h"
#include "wireguard_service_control.h"
#include "openvpn_tunnel.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <winsvc.h>
#include "connect_cancellation.h"
#include "broker_protocol.h"
#include "other_vpn_route.h"
#include "tunnel_traffic.h"
#include "wireguard_driver_status.h"
#include "wireguard_tunnel_host.h"
#include "amneziawg_firewall.h"
#include "amneziawg_process.h"
#include "server_authorization.h"
#include "stealth_profile.h"
// OpenSSL headers after every Windows header: they undefine wincrypt's
// X509_NAME-style macros, which must not be redefined afterwards.
#include "wireguard_keypair.h"

#include <flutter/standard_method_codec.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef FUZEVPN_SERVICE_PROCESS
#include <flutter/method_channel.h>
#include "runtime_absent_channel.h"
#endif

namespace {

constexpr wchar_t kServiceName[] = L"WireGuardTunnel$FuzeVPN";
// Shown in Windows Services. Nothing recognizes the service by this text.
constexpr wchar_t kServiceDisplayName[] = L"FuzeVPN Tunnel";
constexpr wchar_t kConfigFileName[] = L"FuzeVPN.conf";
constexpr char kPrivateKeyStoreKey[] = "wireguard_private_key";
constexpr char kPublicKeyStoreKey[] = "wireguard_public_key";
constexpr char kAccountBindingStoreKey[] = "wireguard_account_id";
constexpr char kAmneziaWgIdentityStoreKey[] = "amneziawg_native_identity";
constexpr char kAmneziaWgProfileStoreKey[] = "amneziawg_native_profile";
constexpr auto kWireGuardOwner = NetworkProtectionOwner::wire_guard;
constexpr std::string_view kAmneziaWgProfilePrefix = "FZAWG1\n";

std::mutex tunnel_mutex;

enum class TunnelFailure {
  kNone,
  kRuntimeUnavailable,
  kInvalidConfiguration,
  kKeyUnavailable,
  kStorageFailure,
  kPermissionDenied,
  kServiceFailure,
  kNetworkProtectionFailure,
  kHandshakeFailure,
  // The server did not answer, and the tunnel of another VPN leads to it.
  kOtherVpnActive,
  kStealthTransportFailure,
  kAwgConfiguration,
  kAwgAdapterCreate,
  // The engine or the tunnel service is alive and still waiting for Windows to
  // create the adapter, typically while the driver is being installed on a
  // slow machine.
  kAdapterPending,
  kAwgAdapterConfig,
  kAwgOuterRoute,
  kAwgProbe,
  kAwgCounters,
  kEndpointResolutionFailure,
  kIpv4Unavailable,
  // Another program registered the tunnel service name.
  kServiceNameInUse,
  // The tunnel service was deleted, but another program still holds it open.
  kServiceDeleting,
  // The tunnel was up, but the resolver of the split-tunnel domains did not
  // start: another program holds its port, the Windows DNS client is stopped,
  // or any other cause. The network protection itself is not at fault.
  kSplitDnsPortInUse,
  kSplitDnsClientStopped,
  kSplitDomainsFailure,
  // An identity reset was refused because a tunnel, a reconnectable session
  // or a WireGuard WFP policy is active (or its state cannot be read); or an
  // OpenVPN engine left running did not stop before a connection.
  kTunnelActive,
  // The connect was cancelled by its owner (connect_cancellation.h).
  kConnectionCancelled,
};

bool DisconnectTunnel(TunnelFailure* failure);
bool ResetIdentity(TunnelFailure* failure, bool release_network_protection);

struct TunnelConfiguration {
  std::string address;
  std::vector<std::string> addresses;
  std::vector<std::string> dns;
  std::string server_public_key;
  std::string endpoint;
  std::vector<std::string> allowed_ips;
  NetworkProtectionOptions protection;
  std::uint16_t persistent_keepalive = 25;
};

// Never retained in the generic reconnect cache. A new attempt, including a
// reconnect, must have a current grant and an activation for this identity.
struct StealthAttempt {
  std::string account;
  std::string client_public_key;
  fuzevpn_stealth::Profile transport;
};

struct ReconnectCache {
  TunnelConfiguration configuration;
  fuzevpn::VpnReconnectBinding binding;
};
std::optional<ReconnectCache> reconnect_cache;
struct AmneziaWgConfiguration {
  ~AmneziaWgConfiguration();
  std::string account;
  std::string endpoint;
  std::string address;
  // The private IPv6 host ("/128") of a dual-stack profile, else empty.
  std::string address_ipv6;
  std::string server_public_key;
  std::vector<std::string> dns;
  std::array<std::uint64_t, 4> headers{};
  std::string header_protection_key;
  std::uint64_t persistent_keepalive = 0;
  NetworkProtectionOptions protection;
};
struct AmneziaWgReconnectCache {
  std::unique_ptr<AmneziaWgConfiguration> configuration;
  fuzevpn::VpnReconnectBinding binding;
};
std::optional<AmneziaWgReconnectCache> amneziawg_cache;
std::unique_ptr<fuzevpn_awg::Process> amneziawg_process;
// An engine killed by a disconnection that Windows had not released yet. It
// forwards nothing; it only delays the next AmneziaWG adapter.
std::unique_ptr<fuzevpn_awg::Process> amneziawg_lingering;
std::unique_ptr<fuzevpn_awg::Process> stealth_process;
bool amneziawg_authenticated = false;
fuzevpn::WireGuardPeerHealth amneziawg_peer_health;
fuzevpn::WireGuardActivePeer active_peer;
std::optional<fuzevpn_diagnostics::NetworkExpectation> diagnostic_network;
std::string diagnostic_user;
std::uint64_t diagnostic_connected_at = 0;
std::uint64_t diagnostic_observed_at = 0;
bool diagnostic_stop_failed = false;
bool diagnostic_attempt_failed = false;
bool diagnostic_amneziawg = false;
std::uint64_t diagnostic_generation = 0;

// Plain WireGuard has no relay. A dead relay invalidates even a recent
// handshake, so the client can immediately start the next ordered attempt.
bool StealthTransportAlive(fuzevpn_awg::Process* process) {
  return !process || (process->Running() && !process->Snapshot().failed);
}

void RecordDiagnosticFailure(bool amneziawg) noexcept {
  try {
    diagnostic_user = ProtectedStoreUserId();
    diagnostic_amneziawg = amneziawg;
    diagnostic_attempt_failed = true;
    diagnostic_observed_at = GetTickCount64();
  } catch (...) {}
}

class ScopedServiceHandle {
 public:
  explicit ScopedServiceHandle(SC_HANDLE handle = nullptr) : handle_(handle) {}
  ~ScopedServiceHandle() {
    if (handle_ != nullptr) {
      CloseServiceHandle(handle_);
    }
  }
  ScopedServiceHandle(const ScopedServiceHandle&) = delete;
  ScopedServiceHandle& operator=(const ScopedServiceHandle&) = delete;
  ScopedServiceHandle(ScopedServiceHandle&& other) noexcept
      : handle_(other.handle_) {
    other.handle_ = nullptr;
  }
  ScopedServiceHandle& operator=(ScopedServiceHandle&& other) noexcept {
    if (this != &other) {
      reset();
      handle_ = other.handle_;
      other.handle_ = nullptr;
    }
    return *this;
  }
  SC_HANDLE get() const { return handle_; }
  explicit operator bool() const { return handle_ != nullptr; }
  void reset() {
    if (handle_ != nullptr) {
      CloseServiceHandle(handle_);
      handle_ = nullptr;
    }
  }

 private:
  SC_HANDLE handle_;
};

// tunnel.dll (Go) is never loaded here: it runs only in the tunnel service
// host, fuzevpn-tunnel.exe (wireguard_tunnel_host.h). These helpers use the
// WireGuardNT C library, wireguard.dll, and release it after each call.
class TunnelRuntime {
 public:
  static bool AdapterLuid(std::uint64_t* result, std::uint64_t connection_deadline = 0) {
    const auto deadline = fuzevpn::WireGuardWaitDeadline(GetTickCount64(), 5000, connection_deadline);
    HMODULE driver = LoadDriver();
    if (!driver) return false;
    using OpenAdapter = void*(WINAPI*)(LPCWSTR);
    using GetAdapterLuid = void(WINAPI*)(void*, NET_LUID*);
    using CloseAdapter = void(WINAPI*)(void*);
    const auto open = reinterpret_cast<OpenAdapter>(GetProcAddress(driver, "WireGuardOpenAdapter"));
    const auto luid = reinterpret_cast<GetAdapterLuid>(GetProcAddress(driver, "WireGuardGetAdapterLUID"));
    const auto close = reinterpret_cast<CloseAdapter>(GetProcAddress(driver, "WireGuardCloseAdapter"));
    NET_LUID adapter_luid{};
    if (open && luid && close) {
      // The driver verifies that this is a WireGuard adapter. A physical
      // interface with the same address or alias cannot satisfy this lookup.
      for (unsigned attempt = 0; attempt < 50 && GetTickCount64() < deadline; ++attempt) {
        void* adapter = open(L"FuzeVPN");
        if (adapter) {
          luid(adapter, &adapter_luid);
          close(adapter);
          break;
        }
        const auto now = GetTickCount64();
        if (now >= deadline) break;
        if (!fuzevpn_cancel::WaitUnlessConnectCancelled(
                static_cast<DWORD>(std::min<std::uint64_t>(100, deadline - now)))) break;
      }
    }
    FreeLibrary(driver);
    *result = adapter_luid.Value;
    return *result != 0;
  }

  static bool PeerStats(const std::string& expected_key,
                        fuzevpn::WireGuardPeerStats* result) {
    std::array<BYTE, 32> public_key{};
    if (!DecodePublicKey(expected_key, &public_key)) return false;
    HMODULE driver = LoadDriver();
    if (!driver) return false;
    using OpenAdapter = void*(WINAPI*)(LPCWSTR);
    using CloseAdapter = void(WINAPI*)(void*);
    using GetState = BOOL(WINAPI*)(void*, int*);
    using GetConfiguration = BOOL(WINAPI*)(void*, fuzevpn::wireguard_abi::Interface*, DWORD*);
    const auto open = reinterpret_cast<OpenAdapter>(GetProcAddress(driver, "WireGuardOpenAdapter"));
    const auto close = reinterpret_cast<CloseAdapter>(GetProcAddress(driver, "WireGuardCloseAdapter"));
    const auto state = reinterpret_cast<GetState>(GetProcAddress(driver, "WireGuardGetAdapterState"));
    const auto configuration = reinterpret_cast<GetConfiguration>(
        GetProcAddress(driver, "WireGuardGetConfiguration"));
    bool valid = false;
    if (open && close && state && configuration) {
      if (void* adapter = open(L"FuzeVPN")) {
        int adapter_state = 0;
        // Driver configuration contains secret key material. Allocate one
        // bounded buffer and wipe its entire allocation on every result path.
        std::vector<BYTE> buffer(64 * 1024);
        DWORD size = static_cast<DWORD>(buffer.size());
        auto* iface = reinterpret_cast<fuzevpn::wireguard_abi::Interface*>(buffer.data());
        const bool state_known = state(adapter, &adapter_state) != FALSE;
        if (state_known && adapter_state == 0) {
          *result = {};
          valid = true;
        } else if (state_known && adapter_state == 1 &&
            configuration(adapter, iface, &size) && size <= buffer.size() &&
            size >= sizeof(*iface) + sizeof(fuzevpn::wireguard_abi::Peer) &&
            iface->peers_count == 1) {
          const auto* peer = reinterpret_cast<const fuzevpn::wireguard_abi::Peer*>(
              buffer.data() + sizeof(*iface));
          if (std::memcmp(peer->public_key, public_key.data(), public_key.size()) == 0) {
            *result = {peer->tx_bytes, peer->rx_bytes, peer->last_handshake, iface->listen_port};
            valid = true;
          }
        }
        SecureZeroMemory(buffer.data(), buffer.size());
        close(adapter);
      }
    }
    FreeLibrary(driver);
    return valid;
  }

  // Domain-based inclusion: adds host prefixes to the expected peer's allowed
  // IPs, keeping the configured ones, or removes some it added. tunnel.dll
  // creates the routes only for its own configuration; the split-tunnel
  // resolver manages the matching routes.
  static bool UpdateAllowedIps(const std::string& expected_key,
                               const std::vector<fuzevpn::IpPrefix>& prefixes, bool admit) {
    if (prefixes.empty()) return true;
    if (prefixes.size() > fuzevpn::kMaxSplitTunnelDomainAddresses) return false;
    std::array<BYTE, 32> public_key{};
    if (!DecodePublicKey(expected_key, &public_key)) return false;
    HMODULE driver = LoadDriver();
    if (!driver) return false;
    using OpenAdapter = void*(WINAPI*)(LPCWSTR);
    using CloseAdapter = void(WINAPI*)(void*);
    using SetConfiguration = BOOL(WINAPI*)(void*, const fuzevpn::wireguard_abi::Interface*, DWORD);
    const auto open = reinterpret_cast<OpenAdapter>(GetProcAddress(driver, "WireGuardOpenAdapter"));
    const auto close = reinterpret_cast<CloseAdapter>(GetProcAddress(driver, "WireGuardCloseAdapter"));
    const auto set = reinterpret_cast<SetConfiguration>(
        GetProcAddress(driver, "WireGuardSetConfiguration"));
    bool admitted = false;
    if (open && close && set) {
      if (void* adapter = open(L"FuzeVPN")) {
        using fuzevpn::wireguard_abi::AllowedIp;
        using fuzevpn::wireguard_abi::Interface;
        using fuzevpn::wireguard_abi::Peer;
        std::vector<BYTE> buffer(sizeof(Interface) + sizeof(Peer) +
                                 prefixes.size() * sizeof(AllowedIp));
        auto* iface = reinterpret_cast<Interface*>(buffer.data());
        auto* peer = reinterpret_cast<Peer*>(buffer.data() + sizeof(Interface));
        auto* allowed = reinterpret_cast<AllowedIp*>(buffer.data() + sizeof(Interface) + sizeof(Peer));
        iface->peers_count = 1;
        peer->flags = fuzevpn::wireguard_abi::kPeerHasPublicKey |
                      fuzevpn::wireguard_abi::kPeerUpdateOnly;
        std::memcpy(peer->public_key, public_key.data(), public_key.size());
        peer->allowed_ips_count = static_cast<DWORD>(prefixes.size());
        for (std::size_t index = 0; index < prefixes.size(); ++index) {
          const auto& prefix = prefixes[index];
          std::memcpy(allowed[index].address, prefix.bytes.data(), prefix.ipv6 ? 16 : 4);
          allowed[index].family = prefix.ipv6 ? AF_INET6 : AF_INET;
          allowed[index].cidr = prefix.length;
          allowed[index].flags = admit ? 0 : fuzevpn::wireguard_abi::kAllowedIpRemove;
        }
        admitted = set(adapter, iface, static_cast<DWORD>(buffer.size())) != FALSE;
        close(adapter);
      }
    }
    FreeLibrary(driver);
    return admitted;
  }

 private:
  static bool DecodePublicKey(const std::string& text, std::array<BYTE, 32>* key) {
    DWORD size = static_cast<DWORD>(key->size());
    return CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()),
               CRYPT_STRING_BASE64, key->data(), &size, nullptr, nullptr) &&
        size == key->size();
  }

  static HMODULE LoadDriver() {
    const auto directory = ExecutableDirectory();
    if (!directory) return nullptr;
    return LoadLibraryExW((*directory / L"wireguard.dll").c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  }

  static std::optional<std::filesystem::path> ExecutableDirectory() {
    std::wstring path(MAX_PATH, L'\0');
    DWORD length = 0;
    while (true) {
      length = GetModuleFileNameW(nullptr, path.data(),
                                  static_cast<DWORD>(path.size()));
      if (length == 0) {
        return std::nullopt;
      }
      if (length < path.size() - 1) {
        path.resize(length);
        return std::filesystem::path(path).parent_path();
      }
      path.resize(path.size() * 2);
    }
  }
};

void SecureErase(std::string* value) {
  if (value != nullptr && !value->empty()) {
    SecureZeroMemory(value->data(), value->size());
    value->clear();
  }
}

AmneziaWgConfiguration::~AmneziaWgConfiguration() {
  SecureErase(&header_protection_key);
}

struct ScopedStringErase {
  std::string& value;
  ~ScopedStringErase() { SecureErase(&value); }
};

bool IsWireGuardKey(const std::string& value) {
  if (value.size() != 44 || value.back() != '=') return false;
  for (size_t index = 0; index + 1 < value.size(); ++index) {
    const char character = value[index];
    if (!((character >= 'A' && character <= 'Z') ||
          (character >= 'a' && character <= 'z') ||
          (character >= '0' && character <= '9') ||
          character == '+' || character == '/')) return false;
  }
  DWORD size = 0;
  if (!CryptStringToBinaryA(value.data(), static_cast<DWORD>(value.size()),
                            CRYPT_STRING_BASE64, nullptr, &size, nullptr,
                            nullptr)) {
    return false;
  }
  return size == 32;
}

// The account identifier is not secret, but validating it ensures that the
// native key store is never bound to an arbitrary MethodChannel payload.
bool IsAccountID(const std::string& value) {
  if (value.empty() || value.size() > 128) {
    return false;
  }
  for (const char character : value) {
    const bool allowed =
        (character >= 'a' && character <= 'z') ||
        (character >= 'A' && character <= 'Z') ||
        (character >= '0' && character <= '9') || character == '-' ||
        character == '_';
    if (!allowed) {
      return false;
    }
  }
  return true;
}

bool DeleteStoredIdentity(TunnelFailure* failure) {
  if (!DeleteProtectedValue(kPrivateKeyStoreKey) ||
      !DeleteProtectedValue(kPublicKeyStoreKey) ||
      !DeleteProtectedValue(kAccountBindingStoreKey)) {
    *failure = TunnelFailure::kStorageFailure;
    return false;
  }
  return true;
}

std::string EncodeKey(const std::array<BYTE, 32>& key) {
  DWORD length = 0;
  if (!CryptBinaryToStringA(key.data(), static_cast<DWORD>(key.size()),
                            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                            nullptr, &length)) {
    return {};
  }
  std::string encoded(length, '\0');
  if (!CryptBinaryToStringA(key.data(), static_cast<DWORD>(key.size()),
                            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                            encoded.data(), &length)) {
    SecureErase(&encoded);
    return {};
  }
  if (!encoded.empty() && encoded.back() == '\0') {
    encoded.pop_back();
  }
  return encoded;
}

// Store the account binding and private key in one atomic DPAPI write. The
// public key is always derived from the currently stored private key.
// [failure] tells an identity that can never be read again (kKeyUnavailable:
// the interface then offers to replace it) from a failure that may pass.
bool AmneziaWgIdentity(const std::string& account, bool create, std::string* public_key,
                       std::string* private_key, TunnelFailure* failure = nullptr) {
  const auto failed = [failure](TunnelFailure cause) {
    if (failure) *failure = cause;
    return false;
  };
  std::string record;
  ScopedStringErase erase_record{record};
  const auto status = ReadProtectedValueStatus(kAmneziaWgIdentityStoreKey, &record);
  const auto delimiter = record.find('\n');
  if (status == ProtectedValueReadStatus::access_denied || status == ProtectedValueReadStatus::io_error)
    return failed(TunnelFailure::kStorageFailure);
  if (status != ProtectedValueReadStatus::found && status != ProtectedValueReadStatus::not_found)
    return failed(TunnelFailure::kKeyUnavailable);
  if (status == ProtectedValueReadStatus::found &&
      (delimiter == std::string::npos || !IsAccountID(record.substr(0, delimiter))))
    return failed(TunnelFailure::kKeyUnavailable);

  fuzevpn::WireGuardKey private_bytes{}, public_bytes{};
  bool valid = false;
  auto cause = TunnelFailure::kKeyUnavailable;
  if (status == ProtectedValueReadStatus::found && record.compare(0, delimiter, account) == 0) {
    *private_key = record.substr(delimiter + 1);
    DWORD size = static_cast<DWORD>(private_bytes.size());
    valid = IsWireGuardKey(*private_key) &&
        CryptStringToBinaryA(private_key->data(), static_cast<DWORD>(private_key->size()),
                             CRYPT_STRING_BASE64, private_bytes.data(), &size, nullptr, nullptr) &&
        size == private_bytes.size() &&
        fuzevpn::DeriveWireGuardPublicKey(private_bytes, &public_bytes);
  } else if (create && amneziawg_process && amneziawg_process->Running()) {
    cause = TunnelFailure::kTunnelActive;
  } else if (create && !fuzevpn::GenerateWireGuardKeypair(&public_bytes, &private_bytes)) {
    cause = TunnelFailure::kRuntimeUnavailable;
  } else if (create) {
    cause = TunnelFailure::kStorageFailure;
    *private_key = EncodeKey(private_bytes);
    SecureErase(&record);
    record = account + "\n";
    record += *private_key;
    valid = !private_key->empty() && DeleteProtectedValue(kAmneziaWgProfileStoreKey) &&
        WriteProtectedValue(kAmneziaWgIdentityStoreKey, record);
  }
  SecureZeroMemory(private_bytes.data(), private_bytes.size());
  if (valid) *public_key = EncodeKey(public_bytes);
  return (valid && !public_key->empty()) || failed(cause);
}

// With an [account], the identity of another one is kept. A record that can
// never be read again belongs to nobody any more: keeping it would only make
// every replacement fail. One that may still be readable is not erased.
bool ResetAmneziaWgIdentity(const std::string* account) {
  if (account) {
    std::string record;
    ScopedStringErase erase_record{record};
    const auto status = ReadProtectedValueStatus(kAmneziaWgIdentityStoreKey, &record);
    if (status == ProtectedValueReadStatus::access_denied ||
        status == ProtectedValueReadStatus::io_error) return false;
    if (status == ProtectedValueReadStatus::found) {
      const auto delimiter = record.find('\n');
      if (delimiter != std::string::npos && IsAccountID(record.substr(0, delimiter)) &&
          record.compare(0, delimiter, *account) != 0) return true;
    }
  }
  if (!DeleteProtectedValue(kAmneziaWgProfileStoreKey) ||
      !DeleteProtectedValue(kAmneziaWgIdentityStoreKey)) return false;
  amneziawg_cache.reset();
  return true;
}

// [read_failure] tells an identity that can never be read again
// (kKeyUnavailable: the interface then offers to replace it) from a read that
// may succeed later (kStorageFailure). Neither ever erases anything here.
bool ReadStoredPublicKeyForAccount(const std::string& account_id,
                                   std::string* public_key,
                                   TunnelFailure* read_failure = nullptr) {
  if (read_failure != nullptr) *read_failure = TunnelFailure::kNone;
  std::string private_key;
  std::string stored_public_key;
  std::string stored_account_id;
  const auto private_status = ReadProtectedValueStatus(kPrivateKeyStoreKey, &private_key);
  const auto public_status = ReadProtectedValueStatus(kPublicKeyStoreKey, &stored_public_key);
  const auto account_status = ReadProtectedValueStatus(kAccountBindingStoreKey, &stored_account_id);
  const bool private_exists = private_status == ProtectedValueReadStatus::found;
  const bool public_exists = public_status == ProtectedValueReadStatus::found;
  const bool account_exists = account_status == ProtectedValueReadStatus::found;
  if (read_failure != nullptr) {
    bool retryable = false;
    bool lost = (private_exists && !IsWireGuardKey(private_key)) ||
        (public_exists && !IsWireGuardKey(stored_public_key)) ||
        (account_exists && !IsAccountID(stored_account_id));
    for (const auto status : {private_status, public_status, account_status}) {
      if (status == ProtectedValueReadStatus::corrupt ||
          status == ProtectedValueReadStatus::decryption_failed) {
        lost = true;
      } else if (status != ProtectedValueReadStatus::found &&
                 status != ProtectedValueReadStatus::not_found) {
        retryable = true;
      }
    }
    if (retryable) {
      *read_failure = TunnelFailure::kStorageFailure;
    } else if (lost) {
      *read_failure = TunnelFailure::kKeyUnavailable;
    }
  }
  const bool valid =
      private_exists && public_exists && IsWireGuardKey(private_key) &&
      IsWireGuardKey(stored_public_key) && account_exists &&
      IsAccountID(stored_account_id) && stored_account_id == account_id;
  if (valid) {
    *public_key = stored_public_key;
  }
  SecureErase(&private_key);
  SecureErase(&stored_public_key);
  SecureErase(&stored_account_id);
  return valid;
}

bool CreateIdentityForAccount(const std::string& account_id,
                              std::string* public_key,
                              TunnelFailure* failure) {
  // Never through tunnel.dll: this runs in the GUI, the service and the
  // portable engine, which must not host a Go runtime (see TunnelRuntime).
  std::array<BYTE, 32> public_bytes{};
  std::array<BYTE, 32> private_bytes{};
  if (!fuzevpn::GenerateWireGuardKeypair(&public_bytes, &private_bytes)) {
    *failure = TunnelFailure::kRuntimeUnavailable;
    return false;
  }
  std::string generated_public_key = EncodeKey(public_bytes);
  std::string generated_private_key = EncodeKey(private_bytes);
  SecureZeroMemory(public_bytes.data(), public_bytes.size());
  SecureZeroMemory(private_bytes.data(), private_bytes.size());
  if (!IsWireGuardKey(generated_public_key) ||
      !IsWireGuardKey(generated_private_key) ||
      !WriteProtectedValue(kPrivateKeyStoreKey, generated_private_key) ||
      !WriteProtectedValue(kPublicKeyStoreKey, generated_public_key) ||
      !WriteProtectedValue(kAccountBindingStoreKey, account_id)) {
    TunnelFailure cleanup_failure = TunnelFailure::kNone;
    DeleteStoredIdentity(&cleanup_failure);
    SecureErase(&generated_private_key);
    SecureErase(&generated_public_key);
    *failure = TunnelFailure::kStorageFailure;
    return false;
  }

  *public_key = generated_public_key;
  SecureErase(&generated_private_key);
  SecureErase(&generated_public_key);
  return true;
}

bool GetOrCreatePublicKey(const std::string& account_id,
                           std::string* public_key,
                           TunnelFailure* failure,
                           bool release_network_protection) {
  if (!IsAccountID(account_id)) {
    *failure = TunnelFailure::kKeyUnavailable;
    return false;
  }
  TunnelFailure read_failure = TunnelFailure::kNone;
  if (ReadStoredPublicKeyForAccount(account_id, public_key, &read_failure)) {
    return true;
  }
  if (read_failure != TunnelFailure::kNone) {
    *failure = read_failure;
    return false;
  }

  // This is either a migrated installation with no account binding or a
  // different VPN account. The old native-only identity is removed so a key
  // can never be reused across accounts. At sign-in (release_network_protection)
  // this is refused with kTunnelActive while a WireGuard session is active;
  // inside a connection attempt the tunnel is stopped but its prepared WFP
  // policy is always retained.
  if (!ResetIdentity(failure, release_network_protection)) {
    return false;
  }
  return CreateIdentityForAccount(account_id, public_key, failure);
}

// Creates or validates an account-bound key pair without returning even the
// public key to Dart. This is used as soon as a user signs in.
bool PrepareIdentityForAccount(const std::string& account_id,
                               TunnelFailure* failure) {
  std::string ignored_public_key;
  const bool success =
      GetOrCreatePublicKey(account_id, &ignored_public_key, failure, true);
  SecureErase(&ignored_public_key);
  return success;
}

bool IsAllowedAddressCharacter(char value, bool allow_slash) {
  if ((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
      (value >= 'A' && value <= 'F') || value == '.' || value == ':') {
    return true;
  }
  return allow_slash && value == '/';
}

bool IsAddressValue(const std::string& value, bool allow_slash) {
  if (value.empty() || value.size() > 96) {
    return false;
  }
  for (const char character : value) {
    if (!IsAllowedAddressCharacter(character, allow_slash)) {
      return false;
    }
  }
  return true;
}

bool IsIPv4Cidr(const std::string& value) {
  const size_t slash = value.find('/');
  if (slash == std::string::npos || slash == 0 ||
      value.find('/', slash + 1) != std::string::npos) {
    return false;
  }
  const std::string raw_address = value.substr(0, slash);
  const std::string raw_prefix = value.substr(slash + 1);
  if (raw_prefix.empty()) return false;
  for (const char character : raw_prefix) {
    if (character < '0' || character > '9') return false;
  }
  char* end = nullptr;
  const long prefix = std::strtol(raw_prefix.c_str(), &end, 10);
  if (end == raw_prefix.c_str() || *end != '\0' || prefix < 0 || prefix > 32) {
    return false;
  }
  size_t start = 0;
  for (int group = 0; group < 4; ++group) {
    const size_t dot = raw_address.find('.', start);
    const bool final_group = group == 3;
    if ((final_group && dot != std::string::npos) ||
        (!final_group && dot == std::string::npos)) {
      return false;
    }
    const size_t finish = final_group ? raw_address.size() : dot;
    const std::string part = raw_address.substr(start, finish - start);
    if (part.empty() || part.size() > 3 ||
        (part.size() > 1 && part.front() == '0')) {
      return false;
    }
    for (const char character : part) {
      if (character < '0' || character > '9') return false;
    }
    char* part_end = nullptr;
    const long octet = std::strtol(part.c_str(), &part_end, 10);
    if (part_end == part.c_str() || *part_end != '\0' || octet < 0 ||
        octet > 255) {
      return false;
    }
    start = finish + 1;
  }
  return true;
}

bool IsEndpointValue(const std::string& value) {
  fuzevpn::WireGuardEndpoint endpoint;
  return fuzevpn::ParseWireGuardEndpoint(value, &endpoint);
}

bool IsValidConfiguration(const TunnelConfiguration& configuration,
                          const std::string& private_key) {
  if (!IsWireGuardKey(private_key) ||
      !IsWireGuardKey(configuration.server_public_key) ||
      !IsIPv4Cidr(configuration.address) ||
      !IsEndpointValue(configuration.endpoint) || configuration.dns.empty() ||
      configuration.dns.size() > 8 || configuration.allowed_ips.empty() ||
      configuration.allowed_ips.size() > 16 ||
      configuration.addresses.empty() || configuration.addresses.size() > 2 ||
      configuration.addresses.front() != configuration.address ||
      (configuration.protection.split.active() &&
       !fuzevpn::IsSplitTunnelInterfaceAddress(configuration.address))) {
    return false;
  }
  for (const auto& dns : configuration.dns) {
    if (!fuzevpn::IsWireGuardDnsAddress(dns)) {
      return false;
    }
  }
  for (const auto& allowed_ip : configuration.allowed_ips) {
    if (!IsAddressValue(allowed_ip, true)) {
      return false;
    }
  }
  // AllowedIPs are never a server- or UI-chosen routing policy. A FuzeVPN
  // tunnel always carries every address family it is configured for; the
  // only exceptions are the client's own split-tunnel rules, which
  // TunnelRoutes applies on top of this full set. The historical API form
  // (no `addresses`) used to pass any list through: it must be exactly the
  // IPv4 full tunnel as well, otherwise the configuration is rejected.
  if (configuration.addresses.size() == 2) {
    if (!fuzevpn::IsWireGuardUlaHostCidr(configuration.addresses[1]) ||
        configuration.allowed_ips.size() != 2 ||
        configuration.allowed_ips[0] != "0.0.0.0/0" ||
        configuration.allowed_ips[1] != "::/0") {
      return false;
    }
  } else if (configuration.allowed_ips.size() != 1 ||
             configuration.allowed_ips[0] != "0.0.0.0/0") {
    return false;
  }
  return true;
}

std::vector<std::string> TunnelRoutes(const TunnelConfiguration& configuration) {
  fuzevpn::WireGuardEndpoint endpoint;
  const std::string endpoint_host =
      fuzevpn::ParseWireGuardEndpoint(configuration.endpoint, &endpoint) && endpoint.numeric
          ? endpoint.host : std::string();
  // WireGuard's /0 firewall would deny the TCP child. Route both halves
  // instead and keep FuzeVPN's WFP kill switch, including the relay permit.
  return fuzevpn::WireGuardRoutes(configuration.allowed_ips,
                                  fuzevpn::WireGuardKeepsOwnFirewall(
                                      configuration.protection.kill_switch,
                                      configuration.protection.stealth, kEngineDnsPermitsBoundToAccount),
                                  configuration.protection.split,
                                  configuration.dns, endpoint_host);
}

TunnelFailure ResolverFailure(fuzevpn::SplitTunnelDomainFailure failure) {
  switch (failure) {
    case fuzevpn::SplitTunnelDomainFailure::port_in_use:
      return TunnelFailure::kSplitDnsPortInUse;
    case fuzevpn::SplitTunnelDomainFailure::dns_client_stopped:
      return TunnelFailure::kSplitDnsClientStopped;
    default:
      return TunnelFailure::kSplitDomainsFailure;
  }
}

// The domain resolver's view of a promoted tunnel. `resolved` carries the
// numeric endpoint actually used, which never enters the tunnel.
fuzevpn::SplitTunnelDomainSession SplitDomainSession(const TunnelConfiguration& resolved,
                                                     std::uint64_t interface_luid) {
  fuzevpn::SplitTunnelDomainSession session;
  session.owner = NetworkProtectionOwner::wire_guard;
  session.policy = resolved.protection.split;
  session.vpn_dns = resolved.dns;
  fuzevpn::WireGuardEndpoint endpoint;
  if (fuzevpn::ParseWireGuardEndpoint(resolved.endpoint, &endpoint) && endpoint.numeric)
    session.endpoints.push_back(endpoint.host);
  session.tunnel_ipv6 = !resolved.protection.ipv4_only &&
      std::any_of(resolved.addresses.begin(), resolved.addresses.end(),
          [](const std::string& address) { return address.find(':') != std::string::npos; });
  session.tunnel_luid = interface_luid;
  session.admit_in_tunnel = [key = resolved.server_public_key](
      const std::vector<fuzevpn::IpPrefix>& prefixes) {
    return TunnelRuntime::UpdateAllowedIps(key, prefixes, true);
  };
  session.release_from_tunnel = [key = resolved.server_public_key](
      const std::vector<fuzevpn::IpPrefix>& prefixes) {
    return TunnelRuntime::UpdateAllowedIps(key, prefixes, false);
  };
  return session;
}

std::string ToWgQuickConfiguration(const TunnelConfiguration& configuration,
                                   const std::string& private_key) {
  // Everything but the private key is assembled first. The buffer that
  // receives the key is then allocated once at its final size and never
  // grows: a reallocation would free an unwiped copy of the key. The caller
  // wipes the returned string (moved, never copied) after writing it.
  std::string tail = "\nAddress = ";
  for (size_t index = 0; index < configuration.addresses.size(); ++index) {
    if (index != 0) {
      tail += ", ";
    }
    tail += configuration.addresses[index];
  }
  tail += "\nDNS = ";
  for (size_t index = 0; index < configuration.dns.size(); ++index) {
    if (index != 0) {
      tail += ", ";
    }
    tail += configuration.dns[index];
  }
  tail += "\n\n[Peer]\nPublicKey = ";
  tail += configuration.server_public_key;
  tail += "\nEndpoint = ";
  tail += configuration.endpoint;
  tail += "\nAllowedIPs = ";
  // /0 activates WireGuard's independent firewall. Kill-switch sessions retain
  // that second safety net only while WireGuardKeepsOwnFirewall asks for it;
  // the equivalent /1 routes do without it.
  // Split tunneling never uses /0: that firewall would block its exceptions.
  const auto routes = TunnelRoutes(configuration);
  for (size_t index = 0; index < routes.size(); ++index) {
    if (index != 0) {
      tail += ", ";
    }
    tail += routes[index];
  }
  tail += "\nPersistentKeepalive = " + std::to_string(configuration.persistent_keepalive) + "\n";
  constexpr std::string_view kHead = "[Interface]\nPrivateKey = ";
  std::string result;
  result.reserve(kHead.size() + private_key.size() + tail.size());
  result += kHead;
  result += private_key;
  result += tail;
  return result;
}

std::optional<std::filesystem::path> TunnelConfigPath() {
  fuzevpn_installation::ProtectedRuntimeDirectory directory;
  if (!directory.Open(false)) return std::nullopt;
  return directory.path() / kConfigFileName;
}

// The configuration holds the private key. It is overwritten before it is
// unlinked, and it is removed as soon as the tunnel service has loaded it.
// So are the temporary files of an interrupted write. Returns true once no
// configuration file remains.
bool RemoveRestrictedConfiguration(bool require_overwrite = false) {
  fuzevpn_installation::ProtectedRuntimeDirectory directory;
  if (!directory.Open(false)) return false;
  const bool abandoned_removed = fuzevpn_installation::RemoveAbandonedWireGuardConfigurations(
      directory.path(), require_overwrite);
  return fuzevpn_installation::ScrubAndDeleteWireGuardConfiguration(
      directory.path() / kConfigFileName, require_overwrite) && abandoned_removed;
}

// The tunnel service keeps a log of its own beside its configuration, with the
// address of the server and the time of each handshake. Nothing reads it, and a
// portable copy has no uninstaller to remove it: it goes with the tunnel.
void RemoveTunnelLog() {
  fuzevpn_installation::ProtectedRuntimeDirectory directory;
  if (!directory.Open(false)) return;
  const auto log = directory.path() / L"log.bin";
  // The process of the service ends shortly after it reports that it stopped.
  for (int attempt = 0; attempt < 10 && !DeleteFileW(log.c_str()); ++attempt) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
    Sleep(50);
  }
}

TunnelFailure FailureForLastError(DWORD error) {
  return error == ERROR_ACCESS_DENIED ? TunnelFailure::kPermissionDenied
      : error == ERROR_SERVICE_MARKED_FOR_DELETE ? TunnelFailure::kServiceDeleting
                                                 : TunnelFailure::kServiceFailure;
}

// Waits for a service that was just started, as long as it is still starting,
// and returns its last state. A cancelled connect stops waiting and its caller
// cleans up like a failed candidate.
DWORD WaitForServiceStart(SC_HANDLE service, std::uint64_t deadline) {
  SERVICE_STATUS status{};
  while (QueryServiceStatus(service, &status) && status.dwCurrentState == SERVICE_START_PENDING) {
    const auto now = GetTickCount64();
    if (now >= deadline || !fuzevpn_cancel::WaitUnlessConnectCancelled(
            static_cast<DWORD>(std::min<std::uint64_t>(100, deadline - now)))) break;
  }
  return status.dwCurrentState;
}

bool WaitForServiceDeletion(SC_HANDLE manager, DWORD timeout_ms,
                            std::uint64_t connection_deadline = 0) {
  const auto deadline = fuzevpn::WireGuardWaitDeadline(GetTickCount64(), timeout_ms, connection_deadline);
  do {
    SC_HANDLE service =
        OpenServiceW(manager, kServiceName, SERVICE_QUERY_STATUS);
    if (service == nullptr) {
      const DWORD error = GetLastError();
      if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
        return true;
      }
      if (error != ERROR_SERVICE_MARKED_FOR_DELETE) {
        return false;
      }
    } else {
      CloseServiceHandle(service);
    }
    const auto now = GetTickCount64();
    if (now >= deadline) return false;
    Sleep(static_cast<DWORD>(std::min<std::uint64_t>(50, deadline - now)));
  } while (GetTickCount64() < deadline);
  return false;
}

// Stops an opened tunnel service handle (SERVICE_QUERY_STATUS | SERVICE_STOP).
// A service still START_PENDING cannot accept the stop yet: it is waited for
// within the same bound instead of being left to come up as an orphan tunnel.
bool StopOpenedService(SC_HANDLE service, TunnelFailure* failure,
                       std::uint64_t connection_deadline = 0) {
  const auto deadline = fuzevpn::WireGuardWaitDeadline(
      GetTickCount64(), fuzevpn::kWireGuardServiceStopTimeoutMs, connection_deadline);
  DWORD error = ERROR_SUCCESS;
  const auto result = fuzevpn::StopWireGuardServiceWithin(
      deadline,
      [&](DWORD* state, DWORD* query_error) {
        SERVICE_STATUS status{};
        if (!QueryServiceStatus(service, &status)) {
          *query_error = GetLastError();
          return false;
        }
        *state = status.dwCurrentState;
        return true;
      },
      [&](DWORD* control_error) {
        SERVICE_STATUS status{};
        if (ControlService(service, SERVICE_CONTROL_STOP, &status)) return true;
        *control_error = GetLastError();
        return false;
      },
      [] { return GetTickCount64(); },
      [](std::uint64_t milliseconds) { Sleep(static_cast<DWORD>(milliseconds)); },
      &error);
  if (result == fuzevpn::WireGuardServiceStop::stopped) return true;
  *failure = result == fuzevpn::WireGuardServiceStop::failed
      ? FailureForLastError(error) : TunnelFailure::kServiceFailure;
  return false;
}

// Whether the tunnel service belongs to another program, such as WireGuard for
// Windows with a tunnel named "FuzeVPN". It is then never stopped, reused or
// deleted, and never taken for our tunnel.
bool IsForeignTunnelService(SC_HANDLE manager) {
  ScopedServiceHandle service(OpenServiceW(manager, kServiceName, SERVICE_QUERY_CONFIG));
  if (!service) return false;
  std::vector<BYTE> buffer(8 * 1024);  // The most Windows ever needs.
  auto* configuration = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
  DWORD needed = 0;
  return QueryServiceConfigW(service.get(), configuration, static_cast<DWORD>(buffer.size()), &needed) &&
      configuration->lpBinaryPathName != nullptr &&
      fuzevpn_tunnel_host::IsForeignServiceCommand(configuration->lpBinaryPathName);
}

bool StopTunnelService(TunnelFailure* failure, std::uint64_t connection_deadline) {
  ScopedServiceHandle manager(
      OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager) {
    *failure = FailureForLastError(GetLastError());
    return false;
  }
  if (IsForeignTunnelService(manager.get())) return true;
  ScopedServiceHandle service(OpenServiceW(
      manager.get(), kServiceName, SERVICE_QUERY_STATUS | SERVICE_STOP));
  if (!service) {
    const DWORD error = GetLastError();
    if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
      return true;
    }
    // Accept and finish cleaning a service left marked for deletion by an
    // older build. New builds keep the service registered for this session.
    if (error == ERROR_SERVICE_MARKED_FOR_DELETE &&
        WaitForServiceDeletion(manager.get(), 5000, connection_deadline)) {
      return true;
    }
    *failure = FailureForLastError(error);
    return false;
  }

  return StopOpenedService(service.get(), failure, connection_deadline);
}

bool StopStealthTransport(bool service_stopped, TunnelFailure* failure) {
  if (stealth_process && !stealth_process->Stop()) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  // A failed SCM stop must remain identifiable as a failed stealth session.
  if (service_stopped) stealth_process.reset();
  return true;
}

bool StopServiceForReuse(TunnelFailure* failure, std::uint64_t connection_deadline = 0) {
  const bool stopped = StopTunnelService(failure, connection_deadline);
  if (stopped) RemoveTunnelLog();
  return StopStealthTransport(stopped, failure) && stopped;
}

bool StopAndDeleteService(TunnelFailure* failure) {
  ScopedServiceHandle manager(
      OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager) {
    *failure = FailureForLastError(GetLastError());
    return false;
  }
  if (IsForeignTunnelService(manager.get())) return true;
  ScopedServiceHandle service(OpenServiceW(
      manager.get(), kServiceName,
      SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE));
  if (!service) {
    const DWORD error = GetLastError();
    if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
      return true;
    }
    if (error == ERROR_SERVICE_MARKED_FOR_DELETE) {
      if (WaitForServiceDeletion(manager.get(), 5000)) {
        return true;
      }
    }
    *failure = FailureForLastError(error);
    return false;
  }

  if (!StopOpenedService(service.get(), failure)) {
    return false;
  }
  bool deletion_requested = DeleteService(service.get()) != FALSE;
  if (!deletion_requested) {
    const DWORD error = GetLastError();
    if (error != ERROR_SERVICE_MARKED_FOR_DELETE) {
      *failure = FailureForLastError(error);
      return false;
    }
    deletion_requested = true;
  }
  // SCM keeps a deleted service record alive until every handle is closed.
  // Do not report completion until that record has actually disappeared: a
  // following Connect must be able to reuse the service name immediately.
  service.reset();
  if (!deletion_requested ||
      !WaitForServiceDeletion(manager.get(), 5000)) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  return true;
}

// False for a missing file and for a directory or a reparse point in its place.
bool IsInstalledFile(const std::filesystem::path& file) {
  const DWORD attributes = GetFileAttributesW(file.c_str());
  return attributes != INVALID_FILE_ATTRIBUTES &&
      !(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
}

// The service image is the sibling tunnel host, never this CET-compatible
// broker (wireguard_tunnel_host.h). It shares this protected directory; an
// absent or substituted host starts nothing and is reported as
// kRuntimeUnavailable. So is either of the two libraries it loads: without
// them the service only stops, which names no file. Checked before network
// protection is prepared too, because the WireGuard policy permits the host's
// app ID and would otherwise report a missing host as a filter failure.
std::optional<std::filesystem::path> TunnelHostBesideBroker(TunnelFailure* failure) {
  std::wstring executable(MAX_PATH, L'\0');
  const DWORD size = GetModuleFileNameW(
      nullptr, executable.data(), static_cast<DWORD>(executable.size()));
  if (size == 0 || size >= executable.size() - 1) {
    *failure = TunnelFailure::kServiceFailure;
    return std::nullopt;
  }
  executable.resize(size);
  auto host = fuzevpn_tunnel_host::ExecutableBeside(executable);
  if (!IsInstalledFile(host) ||
      !IsInstalledFile(host.parent_path() / fuzevpn_tunnel_host::kRuntimeDllName) ||
      !IsInstalledFile(host.parent_path() / fuzevpn_tunnel_host::kDriverDllName)) {
    *failure = TunnelFailure::kRuntimeUnavailable;
    return std::nullopt;
  }
  return host;
}

// The broker must never map the Go runtime (CET). A connect is refused, before
// any filter or service change, if something has loaded tunnel.dll here, or if
// the service name is taken.
bool BrokerReadyForTunnel(TunnelFailure* failure) {
  if (fuzevpn_tunnel_host::ProcessMapsGoTunnelRuntime()) {
    *failure = TunnelFailure::kRuntimeUnavailable;
    return false;
  }
  if (!TunnelHostBesideBroker(failure).has_value()) return false;
  ScopedServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager || !IsForeignTunnelService(manager.get())) return true;
  *failure = TunnelFailure::kServiceNameInUse;
  return false;
}

// Registers the tunnel service for this command, or updates its registration,
// then starts it. Returns the Windows error of the step that was refused.
DWORD RegisterAndStartService(SC_HANDLE manager, const std::wstring& command,
                              ScopedServiceHandle* started) {
  const wchar_t dependencies[] = L"Nsi\0TcpIp\0\0";
  ScopedServiceHandle service(OpenServiceW(
      manager, kServiceName,
      SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG));
  if (!service) {
    const DWORD open_error = GetLastError();
    if (open_error != ERROR_SERVICE_DOES_NOT_EXIST) return open_error;
    service = ScopedServiceHandle(CreateServiceW(
        manager, kServiceName, kServiceDisplayName, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        command.c_str(), nullptr, nullptr, dependencies, nullptr, nullptr));
    if (!service) return GetLastError();
  } else if (!ChangeServiceConfigW(
                 service.get(), SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
                 SERVICE_NO_CHANGE, command.c_str(), nullptr, nullptr,
                 dependencies, nullptr, nullptr, kServiceDisplayName)) {
    return GetLastError();
  }

  SERVICE_SID_INFO sid_info{};
  sid_info.dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED;
  if (!ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_SERVICE_SID_INFO, &sid_info))
    return GetLastError();
  SERVICE_STATUS status{};
  if (!QueryServiceStatus(service.get(), &status)) return GetLastError();
  // Every caller stops the service first. A running or starting instance at
  // this point was not started for this configuration and is never adopted.
  if (status.dwCurrentState != SERVICE_STOPPED) return ERROR_SERVICE_ALREADY_RUNNING;
  if (!StartServiceW(service.get(), 0, nullptr)) return GetLastError();
  *started = std::move(service);
  return ERROR_SUCCESS;
}

bool StartServiceForConfig(const std::filesystem::path& config_path,
                           TunnelFailure* failure, std::uint64_t connection_deadline) {
  if (GetTickCount64() >= connection_deadline) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  const auto host = TunnelHostBesideBroker(failure);
  if (!host.has_value()) return false;
  const std::wstring command = fuzevpn_tunnel_host::ServiceCommandLine(*host, config_path);
  if (command.empty()) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  ScopedServiceHandle manager(OpenSCManagerW(
      nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
  if (!manager) {
    *failure = FailureForLastError(GetLastError());
    return false;
  }
  if (IsForeignTunnelService(manager.get())) {
    *failure = TunnelFailure::kServiceNameInUse;
    return false;
  }
  ScopedServiceHandle service;
  DWORD error = RegisterAndStartService(manager.get(), command, &service);
  // A service marked for deletion still opens and answers, then refuses every
  // change. Windows drops it with its last handle, and the name is free again.
  if (error == ERROR_SERVICE_MARKED_FOR_DELETE &&
      WaitForServiceDeletion(manager.get(), 5000, connection_deadline))
    error = RegisterAndStartService(manager.get(), command, &service);
  if (error != ERROR_SUCCESS) {
    *failure = FailureForLastError(error);
    return false;
  }
  // The service runs once its adapter is configured. The very first time, it
  // also installs the driver, which can take a slow machine a while: leave it
  // the whole connection but the time of one handshake.
  const DWORD state = WaitForServiceStart(
      service.get(), connection_deadline - fuzevpn::kWireGuardHandshakeWaitMs);
  if (state == SERVICE_RUNNING) return true;
  *failure = state == SERVICE_START_PENDING ? TunnelFailure::kAdapterPending
                                            : TunnelFailure::kServiceFailure;
  return false;
}

std::optional<DWORD> QueryServiceState() {
  ScopedServiceHandle manager(
      OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!manager) {
    return std::nullopt;
  }
  ScopedServiceHandle service(
      OpenServiceW(manager.get(), kServiceName, SERVICE_QUERY_STATUS));
  if (!service) {
    return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST
        ? std::optional<DWORD>(SERVICE_STOPPED) : std::nullopt;
  }
  SERVICE_STATUS status{};
  if (!QueryServiceStatus(service.get(), &status)) return std::nullopt;
  return status.dwCurrentState != SERVICE_STOPPED && IsForeignTunnelService(manager.get())
      ? SERVICE_STOPPED : status.dwCurrentState;
}

enum class LocalIdentityPreparation { ready, runtime_required, runtime_unknown, failed };

LocalIdentityPreparation ObserveLocalIdentityRuntime() {
  const auto runtime = PrivilegedRuntimePresence();
  if (!runtime) return LocalIdentityPreparation::runtime_unknown;
  if (*runtime) return LocalIdentityPreparation::runtime_required;
  const auto tunnel = QueryServiceState();
  if (!tunnel) return LocalIdentityPreparation::runtime_unknown;
  return *tunnel == SERVICE_STOPPED ? LocalIdentityPreparation::ready
                                   : LocalIdentityPreparation::runtime_required;
}

LocalIdentityPreparation PrepareLocalIdentityForAccount(
    const std::string& account_id, TunnelFailure* failure) {
  if (!IsAccountID(account_id)) {
    *failure = TunnelFailure::kKeyUnavailable;
    return LocalIdentityPreparation::failed;
  }
  auto presence = ObserveLocalIdentityRuntime();
  if (presence != LocalIdentityPreparation::ready) return presence;

  TunnelFailure read_failure = TunnelFailure::kNone;
  std::string public_key;
  const bool existing = ReadStoredPublicKeyForAccount(account_id, &public_key,
                                                     &read_failure);
  SecureErase(&public_key);
  if (existing) return LocalIdentityPreparation::ready;
  if (read_failure != TunnelFailure::kNone) {
    *failure = read_failure;
    return LocalIdentityPreparation::failed;
  }
  // Account sign-in must not request elevation or mutate machine-wide tunnel
  // and WFP state. Recheck passive state immediately before replacing the
  // current user's DPAPI identity; uncertain/active state belongs to the runtime.
  presence = ObserveLocalIdentityRuntime();
  if (presence != LocalIdentityPreparation::ready) return presence;
  if (!DeleteStoredIdentity(failure) ||
      !CreateIdentityForAccount(account_id, &public_key, failure)) {
    SecureErase(&public_key);
    return LocalIdentityPreparation::failed;
  }
  SecureErase(&public_key);
  return LocalIdentityPreparation::ready;
}

LocalIdentityPreparation ResetLocalIdentity(TunnelFailure* failure) {
  const auto presence = ObserveLocalIdentityRuntime();
  if (presence != LocalIdentityPreparation::ready) return presence;
  // Explicitly deleting the user's identity needs no machine-wide cleanup
  // once both runtime and tunnel are confirmed inactive.
  return DeleteStoredIdentity(failure) ? LocalIdentityPreparation::ready
                                       : LocalIdentityPreparation::failed;
}

std::optional<bool> QueryServiceRunning() {
  const auto state = QueryServiceState();
  return state ? std::optional<bool>(*state == SERVICE_RUNNING) : std::nullopt;
}

bool IsServiceRunning() { return QueryServiceRunning().value_or(false); }

// `observed_stats` keeps the last driver reading, which holds the
// authenticated traffic on success and the unanswered counters otherwise;
// `stats_reads` counts the successful readings behind it.
bool WaitForAuthenticatedPeer(const TunnelConfiguration& configuration,
                              std::uint64_t interface_luid,
                              fuzevpn::WireGuardPeerStats* observed_stats,
                              std::uint64_t* stats_reads,
                              std::uint64_t connection_deadline,
                              fuzevpn_awg::Process* relay) {
  bool source_admitted = relay == nullptr;
  return fuzevpn::WaitForWireGuardTraffic(connection_deadline,
      [] { return GetTickCount64(); },
      [&] { fuzevpn::SolicitTunnelTraffic(configuration.dns, configuration.addresses, interface_luid); },
      [&](fuzevpn::WireGuardPeerStats* stats) {
        if (!TunnelRuntime::PeerStats(configuration.server_public_key, stats)) return false;
        // The relay holds every datagram until it knows WireGuard's port.
        if (!source_admitted && stats->listen_port)
          source_admitted = relay->AdmitSource(stats->listen_port);
        return true;
      },
      // A cancelled connect ends the wait like a stopped service.
      [relay] { return !fuzevpn_cancel::ConnectCancellationRequested() &&
          StealthTransportAlive(relay) && IsServiceRunning(); },
      [](std::uint64_t milliseconds) {
        fuzevpn_cancel::WaitUnlessConnectCancelled(static_cast<DWORD>(milliseconds));
      }, observed_stats, stats_reads);
}

// Written on the broker request thread, which carries the user's protected
// store context. Diagnostics can never alter a connection or its cleanup.
void WriteAttemptSnapshot(const fuzevpn::WireGuardAttemptSnapshot& snapshot) noexcept {
  try {
    SYSTEMTIME now{};
    GetSystemTime(&now);
    WriteUserDiagnostic("native_diagnostic.log", FormatNativeDiagnosticTimestamp(now) +
        " area=wireguard event=connection_attempt_snapshot " +
        fuzevpn::FormatWireGuardAttemptSnapshot(snapshot) + "\r\n", true);
  } catch (...) {
  }
}

// Removes the configuration the tunnel service has just loaded. A scanner or
// indexer may briefly hold the new file open: the overwrite is retried a few
// times, then the file is at least unlinked. A file that still remains is
// recorded; it never fails the connection, and the next Connect, Disconnect
// or configuration write replaces or removes it.
void RemoveLoadedConfiguration() noexcept {
  for (int attempt = 0; attempt < 3; ++attempt) {
    if (RemoveRestrictedConfiguration(true)) return;
    Sleep(100);
  }
  if (RemoveRestrictedConfiguration(false)) return;
  try {
    SYSTEMTIME now{};
    GetSystemTime(&now);
    WriteUserDiagnostic("native_diagnostic.log", FormatNativeDiagnosticTimestamp(now) +
        " area=wireguard event=config_removal_failed\r\n", true);
  } catch (...) {
  }
}

std::optional<bool> ConnectedPeerState() {
  if (!StealthTransportAlive(stealth_process.get())) return false;
  if (amneziawg_process) {
    if (!amneziawg_authenticated || !amneziawg_process->Running() ||
        !IsTunnelNetworkProtectionActive(kWireGuardOwner)) return false;
    const auto state = amneziawg_process->Snapshot();
    return !state.failed && GetTickCount64() - state.observed_at <= 5000 &&
        amneziawg_peer_health.Observe(state.stats, GetTickCount64());
  }
  const auto running = QueryServiceRunning();
  if (!running) return std::nullopt;
  if (!*running || active_peer.public_key().empty() || !IsTunnelNetworkProtectionActive(
          NetworkProtectionOwner::wire_guard)) return false;
  fuzevpn::WireGuardPeerStats stats;
  if (!TunnelRuntime::PeerStats(active_peer.public_key(), &stats))
    return std::nullopt;
  return active_peer.Observe(stats, GetTickCount64());
}

// Counters of the authenticated peer of the current tunnel only. Reading them
// never feeds the peer health observation.
flutter::EncodableValue ActivePeerTrafficStatistics() {
  if (!StealthTransportAlive(stealth_process.get())) return {};
  if (amneziawg_process) {
    if (!amneziawg_authenticated || !amneziawg_process->Running() ||
        !IsTunnelNetworkProtectionActive(kWireGuardOwner)) return {};
    const auto state = amneziawg_process->Snapshot();
    if (state.failed || GetTickCount64() - state.observed_at > 5000) return {};
    return fuzevpn::TrafficStatisticsValue(state.stats.rx, state.stats.tx);
  }
  const auto running = QueryServiceRunning();
  if (!running || !*running || active_peer.public_key().empty() ||
      !IsTunnelNetworkProtectionActive(NetworkProtectionOwner::wire_guard))
    return flutter::EncodableValue();
  fuzevpn::WireGuardPeerStats stats;
  if (!TunnelRuntime::PeerStats(active_peer.public_key(), &stats))
    return flutter::EncodableValue();
  return fuzevpn::TrafficStatisticsValue(stats.rx, stats.tx);
}

// A connection needs the previous engine gone, adapter included. A
// disconnection and the end of a failed attempt only need it unable to
// forward: with `abandon_killed`, an engine that was killed but is still held
// by Windows no longer keeps the network protection in place, and is collected
// later. The next connection leaves it one more moment.
bool StopAmneziaWgTunnel(bool abandon_killed = false) {
  if (amneziawg_lingering && amneziawg_lingering->Reap(abandon_killed ? 0 : 3000))
    amneziawg_lingering.reset();
  if (amneziawg_lingering && !abandon_killed) return false;
  if (amneziawg_process) {
    const auto result = amneziawg_process->StopOrAbandon();
    using Result = fuzevpn_awg::Process::StopResult;
    if (result == Result::failed) return false;
    // The firewall rule lives as long as the engine it names.
    (void)fuzevpn_awg::RemoveInboundBlockRule();
    if (result == Result::lingering) amneziawg_lingering = std::move(amneziawg_process);
  }
  amneziawg_process.reset();
  amneziawg_authenticated = false;
  amneziawg_peer_health.Reset();
  return !amneziawg_lingering || abandon_killed;
}

// Why StopAmneziaWgTunnel refused a connection. An engine that Windows only
// has to release leaves nothing to do but wait and try again.
TunnelFailure AmneziaWgStopFailure() {
  return amneziawg_lingering ? TunnelFailure::kAdapterPending : TunnelFailure::kServiceFailure;
}

std::optional<std::filesystem::path> EngineExecutable(fuzevpn_awg::Mode mode) {
  std::wstring executable(32768, L'\0');
  const DWORD size = GetModuleFileNameW(nullptr, executable.data(),
                                       static_cast<DWORD>(executable.size()));
  if (size == 0 || size >= executable.size()) return std::nullopt;
  executable.resize(size);
  const auto directory = std::filesystem::path(executable).parent_path();
  const auto helper = directory / fuzevpn_awg::kExecutable;
  if (!IsInstalledFile(helper) ||
      (mode == fuzevpn_awg::Mode::amneziawg && !IsInstalledFile(directory / L"wintun.dll")))
    return std::nullopt;
  return helper;
}

// The helper starts its tunnel-bound HTTPS probe once the adapter is ready.
// The first fresh handshake starts one traffic window. Subsequent status
// samples cannot keep extending it when only outbound traffic progresses.
struct AmneziaWgStartupWindow {
  std::uint64_t deadline = 0;
  bool authenticated = false;

  bool Expired(std::uint64_t tick, bool fresh_handshake) {
    if (!deadline) deadline = tick + fuzevpn::kWireGuardHandshakeWaitMs;
    if (tick >= deadline) return true;
    if (!authenticated && fresh_handshake) {
      authenticated = true;
      deadline = tick + fuzevpn::kWireGuardInitialTrafficWaitMs;
    }
    return false;
  }
};

TunnelFailure AmneziaWgFailure(const fuzevpn_awg::State& state, bool cancelled,
                              bool engine_running = false) {
  if (cancelled) return TunnelFailure::kConnectionCancelled;
  using Error = fuzevpn_awg::EngineError;
  switch (state.error) {
    case Error::configuration: return TunnelFailure::kAwgConfiguration;
    case Error::adapter_create: return TunnelFailure::kAwgAdapterCreate;
    case Error::adapter_config: return TunnelFailure::kAwgAdapterConfig;
    case Error::outer_route: return TunnelFailure::kAwgOuterRoute;
    case Error::engine: return TunnelFailure::kServiceFailure;
    case Error::none: break;
  }
  if (engine_running && !state.failed && !state.luid) return TunnelFailure::kAdapterPending;
  if (state.failed || !state.luid || !state.observed_at) return TunnelFailure::kServiceFailure;
  if (!state.stats.handshake) return TunnelFailure::kHandshakeFailure;
  return state.probe ? TunnelFailure::kAwgCounters : TunnelFailure::kAwgProbe;
}

const char* AmneziaWgFailureStage(TunnelFailure failure) {
  switch (failure) {
    case TunnelFailure::kAwgConfiguration: return "profile_create";
    case TunnelFailure::kAwgAdapterCreate: return "adapter_create";
    case TunnelFailure::kAdapterPending: return "adapter_pending";
    case TunnelFailure::kAwgAdapterConfig: return "addresses_apply";
    case TunnelFailure::kAwgOuterRoute: return "routes_apply";
    case TunnelFailure::kServiceFailure: return "tunnel_start";
    case TunnelFailure::kHandshakeFailure: return "handshake";
    case TunnelFailure::kOtherVpnActive: return "other_vpn_active";
    case TunnelFailure::kAwgProbe: return "network_check";
    case TunnelFailure::kAwgCounters: return "postconditions";
    default: return nullptr;
  }
}

// The causes of a failed connection for which the interface has more to say
// than for their public code.
const char* TunnelServiceFailureStage(TunnelFailure failure) {
  switch (failure) {
    case TunnelFailure::kAdapterPending: return "adapter_pending";
    case TunnelFailure::kServiceNameInUse: return "service_name_in_use";
    case TunnelFailure::kServiceDeleting: return "service_deleting";
    case TunnelFailure::kOtherVpnActive: return "other_vpn_active";
    default: return nullptr;
  }
}

// The text holds the private key: the caller owns the buffer and erases it. It
// is reserved before the key enters it, so that growing leaves no copy behind.
void WriteAmneziaWgConfiguration(const AmneziaWgConfiguration& configuration,
                                 const std::string& private_key, std::string* text) {
  *text = "[Interface]\nPrivateKey = ";
  text->reserve(2048);
  *text += private_key;
  const bool dual_stack = !configuration.address_ipv6.empty();
  *text += "\nAddress = " + configuration.address;
  if (dual_stack) *text += ", " + configuration.address_ipv6;
  *text += "\nDNS = ";
  for (size_t i = 0; i < configuration.dns.size(); ++i) {
    if (i != 0) *text += ", ";
    *text += configuration.dns[i];
  }
  *text += "\nMTU = 1280\nS1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\n";
  for (size_t i = 0; i < configuration.headers.size(); ++i)
    *text += "H" + std::to_string(i + 1) + " = " + std::to_string(configuration.headers[i]) + "\n";
  *text += "HeaderProtectionKey = ";
  *text += configuration.header_protection_key;
  *text += "\nRandomTrailers = on\n\n[Peer]\nPublicKey = " + configuration.server_public_key +
      "\nEndpoint = " + configuration.endpoint + "\nAllowedIPs = 0.0.0.0/0" +
      (dual_stack ? ", ::/0" : "") + "\nPersistentKeepalive = " +
      std::to_string(configuration.persistent_keepalive) + "\n";
}

// Ends a failed attempt under `protection` and tells which failure to report.
TunnelFailure CleanUpAmneziaWgAttempt(const NetworkProtectionOptions& protection,
                                      TunnelFailure primary) {
  // Narrow the provisional tunnel exception before tearing down the adapter.
  // Keep an explicit IPv6 block across retries until Disconnect releases it,
  // and a kill-switch block this attempt found in place.
  const bool retain_protection = protection.kill_switch || protection.ipv4_only ||
      GetNetworkProtectionStatus(kWireGuardOwner).kill_switch;
  bool protected_again = true;
  if (retain_protection)
    protected_again = PrepareNetworkProtection(kWireGuardOwner, protection);
  // As for a disconnection: once killed, the engine forwards nothing more.
  const bool stopped = StopAmneziaWgTunnel(true);
  if (stopped && !retain_protection)
    protected_again = DisableNetworkProtection(kWireGuardOwner);
  // An engine that waits for its adapter is also slow to end: the advice to
  // wait still holds.
  return !protected_again ? TunnelFailure::kNetworkProtectionFailure :
      !stopped && primary != TunnelFailure::kAdapterPending ? TunnelFailure::kServiceFailure : primary;
}

bool StopTunnelsBeforeAmneziaWg(std::uint64_t deadline, TunnelFailure* failure) {
  // An OpenVPN engine left running by a lost tunnel would cut this one.
  if (!StopOpenVpnEngine()) {
    *failure = TunnelFailure::kTunnelActive;
    return false;
  }
  // The confinement is already in place. As for a WireGuard connection, a
  // service that does not stop is no reason to keep it without kill switch.
  if (!StopServiceForReuse(failure, deadline)) return false;
  // AmneziaWG has no split tunnel and never attaches the domain resolver:
  // whatever a previous WireGuard tunnel left is removed, not kept waiting.
  (void)fuzevpn::StopSplitTunnelDomains(kWireGuardOwner);
  active_peer.StopResult(true);
  reconnect_cache.reset();
  RemoveRestrictedConfiguration();
  if (StopAmneziaWgTunnel()) return true;
  *failure = AmneziaWgStopFailure();
  return false;
}

void RecordAmneziaWgConnected(const AmneziaWgConfiguration& configuration,
                              std::uint64_t interface_luid) {
  // This engine reports its own counters and uses FuzeAWG, not the
  // classic WireGuard service or the peer from a previous connection.
  diagnostic_network.reset();
  diagnostic_user.clear();
  diagnostic_amneziawg = true;
  diagnostic_connected_at = diagnostic_observed_at = GetTickCount64();
  diagnostic_stop_failed = diagnostic_attempt_failed = false;
  try {
    diagnostic_user = ProtectedStoreUserId();
    NET_LUID luid{}; luid.Value = interface_luid;
    NET_IFINDEX index = 0;
    if (ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR) {
      fuzevpn_diagnostics::NetworkExpectation expected{
          interface_luid, index, {configuration.address}, {"0.0.0.0/0"}, configuration.dns, {}};
      if (!configuration.address_ipv6.empty()) {
        expected.addresses.push_back(configuration.address_ipv6);
        expected.routes.emplace_back("::/0");
      }
      for (const auto& dns : fuzevpn::SplitTunnelHostPrefixes(configuration.dns))
        expected.routes.push_back(fuzevpn::FormatIpPrefix(dns));
      diagnostic_network = std::move(expected);
    }
  } catch (...) { diagnostic_network.reset(); }
}

bool ConnectAmneziaWg(const AmneziaWgConfiguration& configuration,
                      const NetworkProtectionOptions& protection,
                      const std::string& private_key,
                      const std::function<bool()>& remember_profile, TunnelFailure* failure) {
  const auto executable = EngineExecutable(fuzevpn_awg::Mode::amneziawg);
  if (!executable) {
    *failure = TunnelFailure::kRuntimeUnavailable;
    return false;
  }
  if (!DeclareNetworkProtectionEngineEndpoints(kWireGuardOwner, {configuration.endpoint}, true)) {
    *failure = TunnelFailure::kInvalidConfiguration;
    return false;
  }
  struct EndpointScope {
    ~EndpointScope() { WithdrawNetworkProtectionEngineEndpoints(); }
  } endpoint_scope;
  if (!PrepareNetworkProtection(kWireGuardOwner, protection)) {
    *failure = TunnelFailure::kNetworkProtectionFailure;
    return false;
  }

  const auto fail = [&](TunnelFailure primary) {
    *failure = CleanUpAmneziaWgAttempt(protection, primary);
    return false;
  };

  const std::uint64_t deadline = GetTickCount64() + 60000;
  if (!StopTunnelsBeforeAmneziaWg(deadline, failure)) return fail(*failure);
  if (fuzevpn_cancel::ConnectCancellationRequested())
    return fail(TunnelFailure::kConnectionCancelled);
  const bool other_vpn = fuzevpn::OtherVpnCarries(
      configuration.endpoint.substr(0, configuration.endpoint.find(':')));

  std::string text;
  ScopedStringErase erase_text{text};
  WriteAmneziaWgConfiguration(configuration, private_key, &text);

  amneziawg_process = std::make_unique<fuzevpn_awg::Process>();
  // Best effort. Without the rule the tunnel still connects, and Windows asks
  // the user about inbound connections to the engine.
  (void)fuzevpn_awg::AddInboundBlockRule(*executable);
  bool started = false;
  try {
    started = amneziawg_process->Start(*executable, text);
  } catch (...) {
    // Thread initialization and the helper have one common bounded cleanup.
  }
  SecureErase(&text);
  if (!started) return fail(TunnelFailure::kServiceFailure);

  std::uint64_t promoted_luid = 0;
  AmneziaWgStartupWindow window;
  while (GetTickCount64() < deadline && !fuzevpn_cancel::ConnectCancellationRequested()) {
    if (!amneziawg_process->Running()) break;
    const auto state = amneziawg_process->Snapshot();
    if (state.failed) break;
    if (state.luid && !promoted_luid) {
      NET_LUID actual{};
      if (ConvertInterfaceAliasToLuid(fuzevpn_awg::kAdapter, &actual) != NO_ERROR ||
          actual.Value != state.luid) return fail(TunnelFailure::kServiceFailure);
      if (!PromoteNetworkProtection(kWireGuardOwner, actual.Value, protection, false))
        return fail(TunnelFailure::kNetworkProtectionFailure);
      promoted_luid = actual.Value;
    }
    // The engine is new: any handshake is a fresh one. Its date follows the
    // Windows clock, which can be set back or forward in the meantime.
    const bool handshake = state.stats.handshake != 0;
    if (promoted_luid && window.Expired(GetTickCount64(), handshake)) break;
    if (promoted_luid && handshake && state.probe &&
        state.stats.rx > state.initial_stats.rx && state.stats.tx > state.initial_stats.tx) {
      if (!remember_profile()) return fail(TunnelFailure::kStorageFailure);
      if (!ConfirmAmneziaWgNetworkProtection(promoted_luid))
        return fail(TunnelFailure::kNetworkProtectionFailure);
      amneziawg_authenticated = true;
      amneziawg_peer_health.Observe(state.stats, GetTickCount64());
      RecordAmneziaWgConnected(configuration, promoted_luid);
      return true;
    }
    fuzevpn_cancel::WaitUnlessConnectCancelled(100);
  }
  // Read before the cleanup stops the engine: an engine that is still alive
  // without an adapter is waiting for Windows, not broken.
  const bool engine_running = amneziawg_process->Running();
  const auto final_state = amneziawg_process->FailureSnapshot();
  const auto primary = AmneziaWgFailure(final_state, fuzevpn_cancel::ConnectCancellationRequested(), engine_running);
  return fail(other_vpn && primary == TunnelFailure::kHandshakeFailure ? TunnelFailure::kOtherVpnActive : primary);
}

// The signed Go helper binds its TCP socket to a physical interface and
// opens loopback before the WireGuard adapter (and its routes) exist.
// The configuration is framed on a private inherited pipe, never in argv.
bool StartStealthTransport(const fuzevpn_stealth::Profile& transport,
                           const std::string& endpoint, std::uint64_t deadline,
                           fuzevpn_awg::Process* relay, std::string* loopback,
                           TunnelFailure* failure) {
  if (fuzevpn_cancel::ConnectCancellationRequested()) {
    *failure = TunnelFailure::kConnectionCancelled;
    return false;
  }
  const auto executable = EngineExecutable(fuzevpn_awg::Mode::stealth);
  if (!executable) {
    *failure = TunnelFailure::kRuntimeUnavailable;
    return false;
  }
  auto json = fuzevpn_stealth::Encode(transport, endpoint);
  ScopedStringErase erase_json{json};
  if (json.empty()) {
    *failure = TunnelFailure::kInvalidConfiguration;
    return false;
  }
  bool started = false;
  try {
    started = relay->Start(*executable, json, fuzevpn_awg::Mode::stealth);
  } catch (...) {
    // The local Process owns the child and job through every failure path.
  }
  SecureErase(&json);
  if (!started) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  const auto ready_deadline = fuzevpn::WireGuardWaitDeadline(GetTickCount64(), 5000, deadline);
  while (GetTickCount64() < ready_deadline && !fuzevpn_cancel::ConnectCancellationRequested()) {
    const auto state = relay->Snapshot();
    if (state.failed || !relay->Running()) break;
    if (state.local_port) {
      *loopback = "127.0.0.1:" + std::to_string(state.local_port);
      return true;
    }
    fuzevpn_cancel::WaitUnlessConnectCancelled(25);
  }
  *failure = fuzevpn_cancel::ConnectCancellationRequested() ? TunnelFailure::kConnectionCancelled :
      relay->FailureSnapshot().error == fuzevpn_awg::EngineError::configuration
          ? TunnelFailure::kInvalidConfiguration : TunnelFailure::kStealthTransportFailure;
  return false;
}

// Included ranges of a family the tunnel does not carry.
std::vector<fuzevpn::IpPrefix> UnroutedRanges(const TunnelConfiguration& configuration) {
  return fuzevpn::SplitTunnelUnroutedPrefixes(fuzevpn::WireGuardRoutes(configuration.allowed_ips, false),
                                              configuration.protection.split);
}

// An OpenVPN engine left running, then what confined its tunnel. Prepare only
// removes a policy of its own protocol: that one would block the new tunnel. A
// kill switch stays until it is replaced.
bool StopOpenVpnTunnel(TunnelFailure* failure) {
  if (!StopOpenVpnEngine()) {
    *failure = TunnelFailure::kTunnelActive;
    return false;
  }
  const auto left = GetNetworkProtectionStatus(NetworkProtectionOwner::open_vpn);
  if (left.active && !left.kill_switch && !DisableNetworkProtection(NetworkProtectionOwner::open_vpn)) {
    *failure = TunnelFailure::kNetworkProtectionFailure;
    return false;
  }
  return true;
}

// The identity of this PC for its bound account. The caller owns the private
// key and erases it.
bool LoadTunnelIdentity(const std::optional<StealthAttempt>& stealth,
                        fuzevpn::VpnReconnectBinding* identity, std::string* private_key) {
  identity->user = ProtectedStoreUserId();
  if (identity->user.empty() || !ReadProtectedValue(kAccountBindingStoreKey, &identity->account) ||
      !IsAccountID(identity->account) ||
      !ReadStoredPublicKeyForAccount(identity->account, &identity->credential) ||
      (stealth && (stealth->account != identity->account ||
                   stealth->client_public_key != identity->credential))) return false;
  return ReadProtectedValue(kPrivateKeyStoreKey, private_key) && IsWireGuardKey(*private_key);
}

bool SelectTunnelDns(const TunnelConfiguration& configuration,
                     const std::optional<StealthAttempt>& stealth,
                     std::vector<std::string>* dns, TunnelFailure* failure) {
  *dns = configuration.dns;
  if (!configuration.protection.ipv4_only) return true;
  std::erase_if(*dns, [](const std::string& address) {
    return address.find(':') != std::string::npos;
  });
  if (dns->empty()) {
    *failure = TunnelFailure::kIpv4Unavailable;
    return false;
  }
  if (stealth && stealth->transport.address.find(':') != std::string::npos) {
    *failure = TunnelFailure::kStealthTransportFailure;
    return false;
  }
  return true;
}

// With both protections disabled, Prepare removes the previous dynamic
// policy. Keep AWG's confinement until its adapter has stopped.
bool StopTunnelsLeftUnprotected(const NetworkProtectionOptions& protection, TunnelFailure* failure) {
  if (protection.kill_switch || protection.ipv4_only) return true;
  if (!StopAmneziaWgTunnel()) {
    *failure = AmneziaWgStopFailure();
    // Once killed, the engine needs its confinement no more.
    if (amneziawg_lingering && !PrepareNetworkProtection(kWireGuardOwner, protection))
      *failure = TunnelFailure::kNetworkProtectionFailure;
    return false;
  }
  return StopOpenVpnTunnel(failure);
}

bool StopPreviousTunnels(std::uint64_t connection_deadline, TunnelFailure* failure) {
  if (!StopOpenVpnEngine()) {
    *failure = TunnelFailure::kTunnelActive;
    return false;
  }
  // Resolve or launch the transport only after stopping the old /0 tunnel.
  if (!StopAmneziaWgTunnel()) {
    *failure = AmneziaWgStopFailure();
    return false;
  }
  if (!StopServiceForReuse(failure, connection_deadline)) return false;
  active_peer.StopResult(true);
  RemoveRestrictedConfiguration();
  return true;
}

// The local relay of a Stealth connection. Its process ends before the permit
// that names it is withdrawn.
struct StealthRelay {
  struct Declaration {
    bool declared = false;
    ~Declaration() { if (declared) WithdrawNetworkProtectionEngineEndpoints(); }
  } declaration;
  std::unique_ptr<fuzevpn_awg::Process> process;
};

// Prepares the protection, stops the previous tunnel, then starts the relay.
// WireGuard only gets the loopback endpoint of that relay.
bool PrepareStealthEndpoint(const TunnelConfiguration& configuration,
                            const fuzevpn_stealth::Profile& transport,
                            std::uint64_t connection_deadline, StealthRelay* relay,
                            std::vector<std::string>* numeric_endpoints, TunnelFailure* failure) {
  // No resolution, UDP permit or native reconnect to the original target.
  // Only the child receives that address, as the destination inside VLESS.
  reconnect_cache.reset();
  relay->declaration.declared = DeclareStealthTransport(transport.address, transport.port);
  if (!relay->declaration.declared ||
      !PrepareNetworkProtection(kWireGuardOwner, configuration.protection)) {
    *failure = TunnelFailure::kNetworkProtectionFailure;
    return false;
  }
  if (!StopPreviousTunnels(connection_deadline, failure)) return false;
  relay->process = std::make_unique<fuzevpn_awg::Process>();
  std::string loopback;
  if (!StartStealthTransport(transport, configuration.endpoint, connection_deadline,
                             relay->process.get(), &loopback, failure)) {
    if (*failure == TunnelFailure::kStealthTransportFailure && fuzevpn::OtherVpnCarries(transport.address))
      *failure = TunnelFailure::kOtherVpnActive;
    return false;
  }
  numeric_endpoints->push_back(std::move(loopback));
  return true;
}

TunnelFailure EndpointFailure(fuzevpn::WireGuardEndpointResult result, TunnelFailure stop_failure) {
  if (result != fuzevpn::WireGuardEndpointResult::protection_failed &&
      result != fuzevpn::WireGuardEndpointResult::stop_failed &&
      fuzevpn_cancel::ConnectCancellationRequested())
    return TunnelFailure::kConnectionCancelled;
  switch (result) {
    case fuzevpn::WireGuardEndpointResult::invalid:
      return TunnelFailure::kInvalidConfiguration;
    case fuzevpn::WireGuardEndpointResult::protection_failed:
      return TunnelFailure::kNetworkProtectionFailure;
    case fuzevpn::WireGuardEndpointResult::stop_failed:
      return stop_failure;
    case fuzevpn::WireGuardEndpointResult::ipv4_unavailable:
      return TunnelFailure::kIpv4Unavailable;
    default:
      return TunnelFailure::kEndpointResolutionFailure;
  }
}

// Prepares the protection, stops the previous tunnel, then resolves the server
// and narrows the protection to its addresses.
bool PrepareDirectEndpoints(const TunnelConfiguration& configuration,
                            std::uint64_t connection_deadline,
                            std::vector<std::string>* numeric_endpoints, TunnelFailure* failure) {
  TunnelFailure stop_failure = TunnelFailure::kNone;
  const auto endpoint_result = fuzevpn::PrepareWireGuardEndpoints(configuration.endpoint,
      [&] { return PrepareNetworkProtection(kWireGuardOwner, configuration.protection); },
      [&] { return StopPreviousTunnels(connection_deadline, &stop_failure); },
      [&](const std::string& host, std::vector<std::string>* addresses) {
        // The bounded (6 s) lookup is not started for a cancelled connect.
        if (fuzevpn_cancel::ConnectCancellationRequested()) return false;
        return ResolveWireGuardEndpointAddresses(host, connection_deadline,
                                                 configuration.protection.ipv4_only, addresses) &&
               !fuzevpn_cancel::ConnectCancellationRequested();
      }, numeric_endpoints, configuration.protection.ipv4_only);
  if (endpoint_result != fuzevpn::WireGuardEndpointResult::ready) {
    *failure = EndpointFailure(endpoint_result, stop_failure);
    return false;
  }
  // The tunnel host's (and engine's) UDP permit admits only
  // the candidates resolved above, not the host name's port at any address.
  // A failure keeps the prepared policy and its previous endpoints
  // (network_protection.h); no candidate is started without the narrowing.
  if (!ApplyNetworkProtectionEngineEndpoints(kWireGuardOwner, *numeric_endpoints)) {
    *failure = TunnelFailure::kNetworkProtectionFailure;
    return false;
  }
  return true;
}

// What every candidate address of one connection shares.
struct TunnelConnection {
  const TunnelConfiguration& configuration;
  const std::optional<StealthAttempt>& stealth;
  const fuzevpn::VpnReconnectBinding& identity;
  const std::string& private_key;
  const std::vector<std::string>& dns;
  size_t candidates;
  // The waits end at attempts_deadline; the cleanup may use the rest.
  std::uint64_t attempts_deadline;
  std::uint64_t connection_deadline;
  std::unique_ptr<fuzevpn_awg::Process>& relay;
  TunnelFailure* failure;
  fuzevpn_installation::RuntimeStorageFailure* storage_failure;
};

// One attempt at one address of the server. Unless it ends connected, it stops
// what it started and goes back to the prepared policy.
class CandidateAttempt {
 public:
  using Outcome = fuzevpn::WireGuardAttemptResult;

  CandidateAttempt(const TunnelConnection& connection, const std::string& endpoint,
                   std::uint64_t attempt_deadline, size_t candidate_index)
      : connection_(connection), resolved_(connection.configuration) {
    snapshot_.candidates = connection.candidates;
    snapshot_.candidate_index = candidate_index;
    snapshot_.budget_ms = attempt_deadline > started_ ? attempt_deadline - started_ : 0;
    resolved_.endpoint = endpoint;
    resolved_.dns = connection.dns;
    if (connection.stealth)
      resolved_.persistent_keepalive = connection.stealth->transport.persistent_keepalive;
  }

  Outcome Run() {
    if (!WriteConfiguration()) return Finish(Outcome::failed);
    // Read before the tunnel adds its own routes.
    other_vpn_ = OtherVpnCarriesServer();
    if (!StartService()) return Finish(Outcome::failed);
    // The tunnel service reads its configuration once, before it reports
    // RUNNING, and never again (wireguard-windows tunnel/service.go). The
    // private key must not stay on disk for the session: every start,
    // reconnect and next candidate writes a fresh file first.
    RemoveLoadedConfiguration();
    if (!Authenticate() || fuzevpn_cancel::ConnectCancellationRequested())
      return Finish(AbandonUnanswered());
    if (!PromoteAndAttach()) return Finish(Outcome::failed);
    Commit();
    return Finish(Outcome::connected);
  }

 private:
  using Stage = fuzevpn::WireGuardAttemptStage;

  bool WriteConfiguration() {
    // No next candidate (and no key on disk) once the owner
    // cancelled the connect.
    const bool cancelled_before = fuzevpn_cancel::ConnectCancellationRequested();
    bool written = false;
    if (!cancelled_before) {
      std::string config_text = ToWgQuickConfiguration(resolved_, connection_.private_key);
      written = fuzevpn_installation::WriteWireGuardConfiguration(config_text, connection_.storage_failure);
      SecureErase(&config_text);
    }
    if (!written) {
      *connection_.failure = cancelled_before ? TunnelFailure::kConnectionCancelled
                                              : TunnelFailure::kStorageFailure;
    }
    return written;
  }

  bool OtherVpnCarriesServer() const {
    if (connection_.stealth) return fuzevpn::OtherVpnCarries(connection_.stealth->transport.address);
    fuzevpn::WireGuardEndpoint server;
    return fuzevpn::ParseWireGuardEndpoint(resolved_.endpoint, &server) && fuzevpn::OtherVpnCarries(server.host);
  }

  bool StartService() {
    const bool service_started = fuzevpn::TimeWireGuardServiceStart(
        [] { return GetTickCount64(); }, [&] {
          const auto path = TunnelConfigPath();
          // Not limited to the share of this address: a driver being
          // installed would be interrupted for each of them.
          return path && StartServiceForConfig(*path, connection_.failure, connection_.attempts_deadline);
        }, &snapshot_.service_start_ms);
    if (!service_started) {
      TunnelFailure cleanup = TunnelFailure::kNone;
      const bool stopped = CleanUp(&cleanup);
      if (stopped && fuzevpn_cancel::ConnectCancellationRequested())
        *connection_.failure = TunnelFailure::kConnectionCancelled;
    }
    return service_started;
  }

  bool Authenticate() {
    // An adapter that cannot be opened and an unanswered handshake share
    // the public failure; the snapshot stage keeps them apart.
    snapshot_.stage = Stage::adapter_open;
    if (!TunnelRuntime::AdapterLuid(&interface_luid_, connection_.attempts_deadline)) return false;
    snapshot_.stage = Stage::peer_ready;
    const auto wait_started = GetTickCount64();
    const bool authenticated = WaitForPeer(connection_.relay.get()) &&
        StealthTransportAlive(connection_.relay.get());
    snapshot_.handshake_wait_ms = GetTickCount64() - wait_started;
    return authenticated;
  }

  bool WaitForPeer(fuzevpn_awg::Process* relay) {
    return WaitForAuthenticatedPeer(resolved_, interface_luid_, &stats_, &snapshot_.stats_reads,
                                    connection_.attempts_deadline, relay);
  }

  // A cancelled candidate is cleaned up like a failed one; the
  // prepared protection is kept and no further candidate is tried.
  Outcome AbandonUnanswered() {
    const bool cancelled = fuzevpn_cancel::ConnectCancellationRequested();
    TunnelFailure cleanup = TunnelFailure::kNone;
    const bool stopped = CleanUp(&cleanup);
    *connection_.failure = !stopped ? cleanup
                           : cancelled ? TunnelFailure::kConnectionCancelled
                           : other_vpn_ ? TunnelFailure::kOtherVpnActive
                                        : TunnelFailure::kHandshakeFailure;
    return stopped && !cancelled ? Outcome::retry : Outcome::failed;
  }

  bool PromoteAndAttach() {
    const auto& protection = connection_.configuration.protection;
    const bool promoted = PromoteNetworkProtection(kWireGuardOwner, interface_luid_, protection);
    // Without kill switch, another VPN that leads to the server only loses
    // its transport now, unless the user excluded it. The tunnel must still
    // answer, or it would pass for connected without carrying anything.
    // The relay already knows WireGuard's port.
    const bool answers = promoted && (!other_vpn_ || protection.kill_switch || WaitForPeer(nullptr));
    auto resolver = fuzevpn::SplitTunnelDomainFailure::other;
    const bool attached = answers &&
        fuzevpn::AttachSplitTunnelDomains(SplitDomainSession(resolved_, interface_luid_), &resolver);
    const bool cancelled = fuzevpn_cancel::ConnectCancellationRequested();
    if (attached && !(connection_.stealth &&
                      (cancelled || !StealthTransportAlive(connection_.relay.get())))) return true;

    if (attached) fuzevpn::DetachSplitTunnelDomains(kWireGuardOwner);
    TunnelFailure cleanup = TunnelFailure::kNone;
    const bool stopped = CleanUp(&cleanup);
    // A promoted policy must not survive the failed connection: it
    // keeps the relay permit of Stealth, records an established owner
    // and gives the interface no access to the API. Prepare consumes no
    // declaration here, keeping only the baseline.
    const bool protected_again = !promoted || PrepareNetworkProtection(kWireGuardOwner, protection);
    *connection_.failure = !protected_again || !promoted ? TunnelFailure::kNetworkProtectionFailure
                           : !stopped ? cleanup
                           : cancelled ? TunnelFailure::kConnectionCancelled
                           : !answers ? TunnelFailure::kOtherVpnActive
                           : !attached ? ResolverFailure(resolver)
                                       : TunnelFailure::kStealthTransportFailure;
    return false;
  }

  void Commit() {
    const auto& configuration = connection_.configuration;
    active_peer.Activate(configuration.server_public_key, stats_, GetTickCount64());
    RecordDiagnostics();
    if (connection_.stealth)
      stealth_process = std::move(connection_.relay);
    else
      reconnect_cache = ReconnectCache{configuration, connection_.identity};
    SetSplitTunnelUnroutedRanges(kWireGuardOwner, UnroutedRanges(configuration));
    snapshot_.stage = Stage::connected;
  }

  // Keep only the native expectations needed for a later passive check.
  // Diagnostic allocations never alter whether the tunnel connected.
  void RecordDiagnostics() {
    diagnostic_amneziawg = false;
    try {
      NET_LUID luid{}; luid.Value = interface_luid_;
      NET_IFINDEX index = 0;
      if (ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR) {
        diagnostic_network = fuzevpn_diagnostics::NetworkExpectation{
            interface_luid_, index, connection_.configuration.addresses,
            TunnelRoutes(resolved_),
            resolved_.dns, {}};
      } else diagnostic_network.reset();
      diagnostic_user = connection_.identity.user;
      diagnostic_connected_at = GetTickCount64();
      diagnostic_observed_at = diagnostic_connected_at;
      diagnostic_stop_failed = false;
      diagnostic_attempt_failed = false;
    } catch (...) { diagnostic_network.reset(); }
  }

  bool CleanUp(TunnelFailure* cleanup_failure) {
    const auto stop_started = GetTickCount64();
    const bool stopped = StopServiceForReuse(cleanup_failure, connection_.connection_deadline);
    snapshot_.stop_ms = GetTickCount64() - stop_started;
    // A tunnel service that could not be stopped stays visible to
    // diagnostics; the next Connect or Disconnect stops it first.
    if (!stopped) diagnostic_stop_failed = true;
    RemoveRestrictedConfiguration();
    return stopped;
  }

  // One snapshot per candidate. tx/rx come from the last driver reading,
  // taken before the stop: bytes sent but none received point to the
  // server or path, nothing sent to a local send problem. Zero counters
  // with stats_reads=0 only mean the driver was never read; with
  // readings they can also mean the adapter was reported down.
  Outcome Finish(Outcome outcome) {
    snapshot_.handshake = stats_.handshake != 0;
    snapshot_.tx_bytes = stats_.tx;
    snapshot_.rx_bytes = stats_.rx;
    snapshot_.success = outcome == Outcome::connected;
    snapshot_.elapsed_ms = GetTickCount64() - started_;
    WriteAttemptSnapshot(snapshot_);
    return outcome;
  }

  const TunnelConnection& connection_;
  const std::uint64_t started_ = GetTickCount64();
  fuzevpn::WireGuardAttemptSnapshot snapshot_;
  fuzevpn::WireGuardPeerStats stats_;
  // The configuration of the connection, for this address.
  TunnelConfiguration resolved_;
  bool other_vpn_ = false;
  std::uint64_t interface_luid_ = 0;
};

bool ConnectTunnel(const TunnelConfiguration& configuration,
                    TunnelFailure* failure,
                    fuzevpn_installation::RuntimeStorageFailure* storage_failure,
                    const std::optional<StealthAttempt>& stealth = std::nullopt) {
  *storage_failure = {};
  if (configuration.protection.stealth != stealth.has_value()) {
    *failure = TunnelFailure::kInvalidConfiguration;
    return false;
  }
  // Leave 5 s of margin under the 75 s broker response deadline. Synchronous
  // Windows/driver calls cannot be forcibly interrupted, but all our waits,
  // including failure cleanup, consume this one monotonic budget.
  const auto connection_deadline = GetTickCount64() + 70000;
  fuzevpn::VpnReconnectBinding identity;
  std::string private_key;
  ScopedStringErase erase_private_key{private_key};
  if (!LoadTunnelIdentity(stealth, &identity, &private_key)) {
    *failure = TunnelFailure::kKeyUnavailable;
    return false;
  }
  if (!IsValidConfiguration(configuration, private_key)) {
    *failure = TunnelFailure::kInvalidConfiguration;
    return false;
  }
  // Select runtime resolvers only after the broker has authorized the profile.
  // Reconnect keeps the original list, so turning the option off restores it.
  std::vector<std::string> effective_dns;
  if (!SelectTunnelDns(configuration, stealth, &effective_dns, failure)) return false;
  if (!BrokerReadyForTunnel(failure)) return false;
  if (!StopTunnelsLeftUnprotected(configuration.protection, failure)) return false;
  amneziawg_cache.reset();
  // The previous tunnel, if any, is about to stop: names resolved for it
  // answer SERVFAIL until the new one is attached.
  fuzevpn::DetachSplitTunnelDomains(NetworkProtectionOwner::wire_guard);

  // Arm a service-owned fail-closed policy before touching the existing
  // tunnel service or its configuration. Flutter normally prepares this phase
  // before reporting `connecting`, but keeping this defensive call here also
  // protects reconnects and older callers. Every later failure deliberately
  // retains the prefilter until an explicit Disconnect.
  StealthRelay relay;
  std::vector<std::string> numeric_endpoints;
  const bool prepared = stealth
      ? PrepareStealthEndpoint(configuration, stealth->transport, connection_deadline, &relay,
                               &numeric_endpoints, failure)
      : PrepareDirectEndpoints(configuration, connection_deadline, &numeric_endpoints, failure);
  if (!prepared) return false;
  // Only ephemeral copies become numeric. Retry under the same prepared policy
  // and retain the original hostname for the next reconnection's DNS lookup.
  // Candidates end kWireGuardCleanupReserveMs early: the failure cleanup of
  // the last one must still be able to wait for a START_PENDING service and
  // stop it before the connection deadline.
  const auto attempts_deadline =
      connection_deadline - fuzevpn::kWireGuardCleanupReserveMs;
  const TunnelConnection connection{
      .configuration = configuration,
      .stealth = stealth,
      .identity = identity,
      .private_key = private_key,
      .dns = effective_dns,
      .candidates = numeric_endpoints.size(),
      .attempts_deadline = attempts_deadline,
      .connection_deadline = connection_deadline,
      .relay = relay.process,
      .failure = failure,
      .storage_failure = storage_failure};
  const bool connected = fuzevpn::TryWireGuardEndpoints(numeric_endpoints,
      attempts_deadline, []() { return GetTickCount64(); },
      [&](const std::string& endpoint, std::uint64_t attempt_deadline, size_t candidate_index) {
        return CandidateAttempt(connection, endpoint, attempt_deadline, candidate_index).Run();
      });
  if (!connected && *failure == TunnelFailure::kNone)
    *failure = TunnelFailure::kHandshakeFailure;
  return connected;
}

bool DisconnectTunnel(TunnelFailure* failure) {
  reconnect_cache.reset();
  amneziawg_cache.reset();
  // A killed engine that Windows is slow to release must not leave the
  // traffic blocked: the rest of the disconnection goes on without it.
  if (!StopAmneziaWgTunnel(true)) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  // Stopping the service fully tears down the WireGuard adapter. Keep only the
  // inert registration so the next Connect can call StartService immediately
  // instead of deleting and recreating an SCM object.
  const bool stopped = StopServiceForReuse(failure);
  diagnostic_stop_failed = !stopped;
  active_peer.StopResult(stopped);
  if (stopped) {
    // Best effort: a rule or route left behind is retried by the next stop
    // and removed by the next runtime; it never keeps the tunnel up.
    if (!fuzevpn::StopSplitTunnelDomains(NetworkProtectionOwner::wire_guard)) diagnostic_stop_failed = true;
    if (!DisableNetworkProtection(NetworkProtectionOwner::wire_guard)) {
      diagnostic_stop_failed = true;
      *failure = TunnelFailure::kNetworkProtectionFailure;
      return false;
    }
    RemoveRestrictedConfiguration();
    diagnostic_network.reset();
  }
  return stopped;
}

bool SuspendTunnelForMigration(TunnelFailure* failure) {
  reconnect_cache.reset();
  amneziawg_cache.reset();
  if (!StopAmneziaWgTunnel()) {
    *failure = TunnelFailure::kServiceFailure;
    return false;
  }
  fuzevpn::DetachSplitTunnelDomains(NetworkProtectionOwner::wire_guard);
  const bool stopped = StopServiceForReuse(failure);
  diagnostic_stop_failed = !stopped;
  active_peer.StopResult(stopped);
  if (!stopped) return false;
  // A migration is not an explicit request to release the fail-closed policy.
  // The next preparation/promotion replaces it only after a candidate commits.
  RemoveRestrictedConfiguration();
  return true;
}

// A reset that may release the WireGuard WFP policy (account change at sign-in,
// explicit identity removal) is refused while it would stop or release
// anything: a tunnel service in any state but STOPPED, a prepared or promoted
// WireGuard policy, or a state that cannot be read. Stopping the tunnel and
// lifting the kill switch there would send traffic in clear while the UI
// still reports the VPN as connected. The caller must disconnect first;
// nothing is stopped, released or erased here. A reconnect cache or peer left
// by a tunnel that has already stopped, with no policy, protects nothing:
// the reset clears them instead of locking sign-in until an explicit
// Disconnect. Every privileged call holds tunnel_mutex, so no connection can
// start between this check and the reset.
bool IsWireGuardSessionActive() {
  if (amneziawg_process && amneziawg_process->Running()) return true;
  if (stealth_process && stealth_process->Running()) return true;
  const auto state = QueryServiceState();
  if (!state || *state != SERVICE_STOPPED) return true;
  return CanManageNetworkProtection() &&
         (!IsNetworkProtectionStateKnown() ||
          IsNetworkProtectionActive(NetworkProtectionOwner::wire_guard));
}

// Revocation of the current device must also remove its local identity. This
// code executes entirely in the native runner: the private key is never read
// into Dart or returned through the MethodChannel.
bool ResetIdentity(TunnelFailure* failure,
                   bool release_network_protection = true) {
  if (release_network_protection && IsWireGuardSessionActive()) {
    *failure = TunnelFailure::kTunnelActive;
    return false;
  }
  reconnect_cache.reset();
  fuzevpn::DetachSplitTunnelDomains(NetworkProtectionOwner::wire_guard);
  const bool stopped = StopServiceForReuse(failure);
  active_peer.StopResult(stopped);
  if (!stopped) {
    return false;
  }
  if (release_network_protection) {
    fuzevpn::StopSplitTunnelDomains(NetworkProtectionOwner::wire_guard);
    if (!DisableNetworkProtection(NetworkProtectionOwner::wire_guard)) {
      *failure = TunnelFailure::kNetworkProtectionFailure;
      return false;
    }
  }
  RemoveRestrictedConfiguration();
  return DeleteStoredIdentity(failure);
}

// Replacing an identity is one privileged operation. Keeping the stop, erase
// and creation under the same native mutex prevents the UI from observing a
// half-reset identity or trying to load the WireGuard runtime itself.
bool RecreateIdentityForAccount(const std::string& account_id,
                                TunnelFailure* failure) {
  if (!IsAccountID(account_id)) {
    *failure = TunnelFailure::kKeyUnavailable;
    return false;
  }
  // This path is used while a connection attempt already owns a prepared WFP
  // policy. Replacing the local key must not release that policy between the
  // revocation response and the retrying control-plane request.
  if (!ResetIdentity(failure, false)) {
    return false;
  }
  std::string ignored_public_key;
  const bool success =
      CreateIdentityForAccount(account_id, &ignored_public_key, failure);
  SecureErase(&ignored_public_key);
  return success;
}

const std::string* StringArgument(const flutter::EncodableMap& arguments,
                                  const char* name) {
  const auto it = arguments.find(flutter::EncodableValue(name));
  return it == arguments.end() ? nullptr
                               : std::get_if<std::string>(&it->second);
}

// The valid account a call names, or null.
const std::string* AccountArgument(const flutter::MethodCall<flutter::EncodableValue>& call) {
  const auto* arguments = std::get_if<flutter::EncodableMap>(call.arguments());
  const auto* account = arguments ? StringArgument(*arguments, "accountId") : nullptr;
  return account && IsAccountID(*account) ? account : nullptr;
}

bool StringListArgument(const flutter::EncodableMap& arguments,
                        const char* name, std::vector<std::string>* values) {
  const auto it = arguments.find(flutter::EncodableValue(name));
  if (it == arguments.end()) {
    return false;
  }
  const auto* list = std::get_if<flutter::EncodableList>(&it->second);
  if (list == nullptr) {
    return false;
  }
  values->clear();
  values->reserve(list->size());
  for (const auto& item : *list) {
    const auto* value = std::get_if<std::string>(&item);
    if (value == nullptr) {
      return false;
    }
    values->push_back(*value);
  }
  return true;
}

bool BoolArgument(const flutter::EncodableMap& arguments, const char* name,
                  bool default_value) {
  const auto it = arguments.find(flutter::EncodableValue(name));
  if (it == arguments.end()) {
    return default_value;
  }
  const auto* value = std::get_if<bool>(&it->second);
  return value == nullptr ? default_value : *value;
}

bool DecodeProtectionOptions(const flutter::EncodableMap& arguments,
                             NetworkProtectionOptions* protection) {
  protection->kill_switch = BoolArgument(arguments, "killSwitch", true);
  protection->dns_protection = BoolArgument(arguments, "dnsProtection", true);
  protection->web_rtc_protection = BoolArgument(arguments, "webRtcProtection", true);
  protection->ipv4_only = BoolArgument(arguments, "ipv4Only", false);
  // Excluded applications are resolved here, in the service, outside every
  // policy lock: the driver matches device paths.
  return fuzevpn::DecodeSplitTunnelArguments(arguments, &protection->split) &&
         fuzevpn::ResolveSplitTunnelApps(&protection->split);
}

bool DecodeConfiguration(const flutter::EncodableValue& argument,
                          TunnelConfiguration* configuration) {
  const auto* arguments = std::get_if<flutter::EncodableMap>(&argument);
  if (arguments == nullptr) {
    return false;
  }
  const auto* address = StringArgument(*arguments, "address");
  const auto* server_public_key =
      StringArgument(*arguments, "serverPublicKey");
  const auto* endpoint = StringArgument(*arguments, "endpoint");
  if (address == nullptr || server_public_key == nullptr || endpoint == nullptr ||
      !StringListArgument(*arguments, "dns", &configuration->dns) ||
      !StringListArgument(*arguments, "allowedIps", &configuration->allowed_ips)) {
    return false;
  }
  configuration->address = *address;
  const auto addresses_it =
      arguments->find(flutter::EncodableValue("addresses"));
  if (addresses_it == arguments->end()) {
    configuration->addresses = {*address};
  } else if (!StringListArgument(*arguments, "addresses",
                                 &configuration->addresses)) {
    return false;
  }
  configuration->server_public_key = *server_public_key;
  configuration->endpoint = *endpoint;
  return DecodeProtectionOptions(*arguments, &configuration->protection);
}

std::optional<StealthAttempt> DecodeStealthAttempt(const flutter::EncodableValue& argument) {
  const auto* fields = std::get_if<flutter::EncodableMap>(&argument);
  if (!fields) return std::nullopt;
  const auto* account = StringArgument(*fields, "accountId");
  const auto* public_key = StringArgument(*fields, "clientPublicKey");
  const auto it = fields->find(flutter::EncodableValue("stealth"));
  if (!account || !IsAccountID(*account) || !public_key || !IsWireGuardKey(*public_key) ||
      it == fields->end()) return std::nullopt;
  const auto* transport = std::get_if<flutter::EncodableMap>(&it->second);
  if (!transport) return std::nullopt;
  const auto profile = fuzevpn_stealth::Decode(*transport);
  if (!profile) return std::nullopt;
  return StealthAttempt{*account, *public_key, *profile};
}

std::optional<std::int64_t> IntegerArgument(const flutter::EncodableMap& arguments,
                                           const char* name) {
  const auto it = arguments.find(flutter::EncodableValue(name));
  if (it == arguments.end()) return std::nullopt;
  if (const auto* value = std::get_if<std::int32_t>(&it->second)) return *value;
  if (const auto* value = std::get_if<std::int64_t>(&it->second)) return *value;
  return std::nullopt;
}

bool CanonicalAmneziaWgIpv4(std::string_view text) {
  fuzevpn::IpPrefix host;
  return fuzevpn_authz::detail::ParseHost(text, &host) && !host.ipv6 &&
      !fuzevpn_authz::detail::IsNonUnicastOrLocal(host) &&
      fuzevpn::FormatIpPrefix(host) == std::string(text) + "/32";
}

// The address a dual-stack profile adds: one private (fc00::/7) host. The
// tunnel receives the service's own rendering of it, never the given text.
bool PrivateAmneziaWgIpv6Host(std::string_view text, std::string* canonical) {
  constexpr std::string_view kHost = "/128";
  if (!text.ends_with(kHost)) return false;
  fuzevpn::IpPrefix host;
  if (!fuzevpn_authz::detail::ParseHost(text.substr(0, text.size() - kHost.size()), &host) ||
      !host.ipv6 || !fuzevpn_authz::detail::InPrefix(host, "fc00::/7")) return false;
  *canonical = fuzevpn::FormatIpPrefix(host);
  return true;
}

bool IsAmneziaWgKey(const std::string& value) {
  return IsWireGuardKey(value) && value != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
}

bool DecodeAmneziaWgConfiguration(const flutter::EncodableValue& argument,
                                   AmneziaWgConfiguration* configuration) {
  const auto* arguments = std::get_if<flutter::EncodableMap>(&argument);
  if (!arguments) return false;
  const auto* account = StringArgument(*arguments, "accountId");
  const auto* device_id = StringArgument(*arguments, "deviceId");
  const auto* server = StringArgument(*arguments, "serverPublicKey");
  const auto* endpoint = StringArgument(*arguments, "endpoint");
  const auto mtu = IntegerArgument(*arguments, "mtu");
  const auto keepalive = IntegerArgument(*arguments, "persistentKeepaliveSeconds");
  const auto entry = arguments->find(flutter::EncodableValue("parameters"));
  const auto* parameters = entry == arguments->end() ? nullptr :
      std::get_if<flutter::EncodableMap>(&entry->second);
  std::vector<std::string> addresses;
  std::vector<std::string> routes;
  if (!account || !IsAccountID(*account) || !device_id || !IsAccountID(*device_id) ||
      !server || !IsAmneziaWgKey(*server) || !endpoint ||
      !endpoint->ends_with(fuzevpn_awg::kEndpointPort) ||
      !CanonicalAmneziaWgIpv4(std::string_view(*endpoint).substr(0,
          endpoint->size() - std::string_view(fuzevpn_awg::kEndpointPort).size())) ||
      !StringListArgument(*arguments, "addresses", &addresses) ||
      addresses.empty() || addresses.size() > 2 ||
      !addresses[0].ends_with("/32") ||
      !CanonicalAmneziaWgIpv4(std::string_view(addresses[0]).substr(0, addresses[0].size() - 3)) ||
      !StringListArgument(*arguments, "dns", &configuration->dns) ||
      configuration->dns.empty() || configuration->dns.size() > 16 ||
      !StringListArgument(*arguments, "allowedIps", &routes) ||
      routes.size() != addresses.size() || routes[0] != "0.0.0.0/0" || mtu != 1280 ||
      !keepalive || *keepalive < 0 || *keepalive > 65535 ||
      !parameters || parameters->size() != 11) return false;
  // IPv4 alone, or IPv4 with one private IPv6 host and both default routes.
  // The endpoint and the resolvers are IPv4 in both shapes.
  const bool dual_stack = addresses.size() == 2;
  configuration->address_ipv6.clear();
  if (dual_stack && (routes[1] != "::/0" ||
      !PrivateAmneziaWgIpv6Host(addresses[1], &configuration->address_ipv6))) return false;
  for (const auto& dns : configuration->dns) {
    if (!CanonicalAmneziaWgIpv4(dns)) return false;
  }
  const auto* header_key = StringArgument(*parameters, "HeaderProtectionKey");
  if (!header_key || !IsAmneziaWgKey(*header_key) ||
      !BoolArgument(*parameters, "RandomTrailers", false) ||
      BoolArgument(*parameters, "DisableCookies", true)) return false;
  for (size_t i = 0; i < configuration->headers.size(); ++i) {
    const auto suffix = std::to_string(i + 1);
    const auto* header = StringArgument(*parameters, ("H" + suffix).c_str());
    auto& value = configuration->headers[i];
    if (IntegerArgument(*parameters, ("S" + suffix).c_str()) != 16 || !header ||
        !fuzevpn_awg::ParseNumber(*header, &value) || value > UINT32_MAX ||
        *header != std::to_string(value)) return false;
    for (size_t j = 0; j < i; ++j) {
      if (configuration->headers[j] == value) return false;
    }
  }
  configuration->account = *account;
  configuration->endpoint = *endpoint;
  configuration->address = std::move(addresses[0]);
  configuration->server_public_key = *server;
  configuration->header_protection_key = *header_key;
  configuration->persistent_keepalive = static_cast<std::uint64_t>(*keepalive);
  if (!DecodeProtectionOptions(*arguments, &configuration->protection) ||
      configuration->protection.split.active()) return false;
  configuration->protection.amneziawg = true;
  configuration->protection.amneziawg_ipv6 = dual_stack;
  return true;
}

bool RememberAmneziaWgProfile(const flutter::MethodCall<flutter::EncodableValue>& call,
                            const std::string& user, const std::string& public_key) {
  auto encoded = flutter::StandardMethodCodec::GetInstance().EncodeMethodCall(call);
  if (!encoded || encoded->empty()) return false;
  std::string record(kAmneziaWgProfilePrefix);
  ScopedStringErase erase_record{record};
  record.reserve(record.size() + user.size() + public_key.size() + encoded->size() + 2);
  record += user + '\n' + public_key + '\n';
  record.append(reinterpret_cast<const char*>(encoded->data()), encoded->size());
  SecureZeroMemory(encoded->data(), encoded->size());
  return WriteProtectedValue(kAmneziaWgProfileStoreKey, record);
}

std::optional<AmneziaWgReconnectCache> ReadAmneziaWgReconnectProfile() {
  const std::string user = ProtectedStoreUserId();
  if (user.empty() || !IsAmneziaWgNetworkProtection() || !IsNetworkProtectionUser(user))
    return std::nullopt;
  std::string record;
  ScopedStringErase erase_record{record};
  if (!ReadProtectedValue(kAmneziaWgProfileStoreKey, &record) || record.size() > 4096 ||
      !record.starts_with(kAmneziaWgProfilePrefix)) return std::nullopt;
  std::string_view remainder(record);
  remainder.remove_prefix(kAmneziaWgProfilePrefix.size());
  if (!remainder.starts_with(user + '\n')) return std::nullopt;
  remainder.remove_prefix(user.size() + 1);
  const auto separator = remainder.find('\n');
  if (separator != 44) return std::nullopt;
  const std::string public_key(remainder.substr(0, separator));
  if (!IsWireGuardKey(public_key)) return std::nullopt;
  remainder.remove_prefix(separator + 1);
  const auto* begin = reinterpret_cast<const std::uint8_t*>(remainder.data());
  if (!fuzevpn_ipc::ValidateMethodRequest(begin, remainder.size())) return std::nullopt;
  auto call = flutter::StandardMethodCodec::GetInstance().DecodeMethodCall(begin, remainder.size());
  if (!call || call->method_name() != "wireguard.connectAmneziaWg" || !call->arguments())
    return std::nullopt;
  auto configuration = std::make_unique<AmneziaWgConfiguration>();
  if (!DecodeAmneziaWgConfiguration(*call->arguments(), configuration.get())) return std::nullopt;
  fuzevpn_authz::ServerAuthorizationRequest request;
  request.endpoint = configuration->endpoint;
  request.server_identity = configuration->server_public_key;
  request.addresses = {configuration->address};
  request.allowed_ips = {"0.0.0.0/0"};
  if (!configuration->address_ipv6.empty()) {
    request.addresses.push_back(configuration->address_ipv6);
    request.allowed_ips.push_back("::/0");
  }
  request.dns = configuration->dns;
  if (fuzevpn_authz::AuthorizeServer(request, fuzevpn_authz::ProductionPolicy()) !=
      fuzevpn_authz::Rejection::none) return std::nullopt;
  const auto account = configuration->account;
  return AmneziaWgReconnectCache{std::move(configuration), {user, account, public_key, {}}};
}

std::pair<const char*, const char*> PublicFailure(TunnelFailure failure) {
  switch (failure) {
    case TunnelFailure::kRuntimeUnavailable:
      return {"runtime_unavailable",
              "L’installation de FuzeVPN est incomplète. Réinstallez l’application."};
    case TunnelFailure::kKeyUnavailable:
      return {"key_unavailable",
              "L’identité sécurisée de cet appareil ne peut pas être utilisée."};
    case TunnelFailure::kStorageFailure:
      return {"storage_failure",
              "FuzeVPN ne peut pas préparer la configuration sécurisée."};
    case TunnelFailure::kPermissionDenied:
      return {"permission_denied",
              "Windows doit autoriser FuzeVPN à configurer le tunnel VPN."};
    case TunnelFailure::kAwgConfiguration:
    case TunnelFailure::kInvalidConfiguration:
      return {"invalid_configuration",
              "La configuration reçue du service VPN est invalide."};
    case TunnelFailure::kAwgAdapterCreate:
    case TunnelFailure::kAdapterPending:
    case TunnelFailure::kAwgAdapterConfig:
    case TunnelFailure::kAwgOuterRoute:
    case TunnelFailure::kServiceNameInUse:
    case TunnelFailure::kServiceDeleting:
    case TunnelFailure::kServiceFailure:
      return {"tunnel_failure",
              "Le tunnel VPN n’a pas pu être démarré."};
    case TunnelFailure::kNetworkProtectionFailure:
      return {"network_protection_failed",
              "Windows n’a pas pu activer la protection contre les fuites réseau."};
    case TunnelFailure::kAwgProbe:
    case TunnelFailure::kAwgCounters:
    case TunnelFailure::kOtherVpnActive:
    case TunnelFailure::kHandshakeFailure:
      return {"tunnel_handshake_timeout",
              "Le serveur VPN n’a pas confirmé la connexion sécurisée."};
    case TunnelFailure::kStealthTransportFailure:
      return {"stealth_transport_failed", "La connexion en mode furtif a échoué."};
    case TunnelFailure::kEndpointResolutionFailure:
      return {"endpoint_resolution_failed",
              "Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible."};
    case TunnelFailure::kIpv4Unavailable:
      return {"wireguard_ipv4_unavailable",
              "Le serveur WireGuard nécessite IPv6 pour la connexion ou le DNS. Choisissez un autre serveur ou autorisez IPv6."};
    case TunnelFailure::kSplitDomainsFailure:
      return {"split_tunnel_domains_failed",
              "Les domaines du tunnel fractionné n’ont pas pu être appliqués."};
    case TunnelFailure::kTunnelActive:
      // Stable code mapped by Dart to its localized "disconnect first" text.
      return {"tunnel_active",
              "Déconnectez le VPN avant de changer de compte."};
    case TunnelFailure::kConnectionCancelled:
      // The user cancelled the connect; the prepared protection
      // stays until the explicit Disconnect that follows.
      return {"connection_cancelled", "La connexion VPN a été annulée."};
    case TunnelFailure::kSplitDnsPortInUse:
      return {"split_tunnel_dns_port_in_use",
              "Un autre programme utilise le port DNS de ce PC. Fermez-le ou retirez les domaines du tunnel fractionné, puis réessayez."};
    case TunnelFailure::kSplitDnsClientStopped:
      return {"split_tunnel_dns_client_stopped",
              "Le service Windows « Client DNS » est arrêté. Réactivez-le ou retirez les domaines du tunnel fractionné, puis réessayez."};
    case TunnelFailure::kNone:
      return {"tunnel_failure", "Le tunnel VPN n’a pas pu être démarré."};
  }
  return {"tunnel_failure", "Le tunnel VPN n’a pas pu être démarré."};
}

void ReportFailure(flutter::MethodResult<flutter::EncodableValue>* result,
                   TunnelFailure failure, const char* stage = nullptr) {
  const auto [code, message] = PublicFailure(failure);
  if (stage) {
    result->Error(code, message, flutter::EncodableValue(flutter::EncodableMap{
        {flutter::EncodableValue("stage"), flutter::EncodableValue(stage)}}));
  } else {
    result->Error(code, message);
  }
}

void ReportConnectFailure(flutter::MethodResult<flutter::EncodableValue>* result,
                          TunnelFailure failure,
                          const fuzevpn_installation::RuntimeStorageFailure& storage,
                          bool amneziawg = false) {
  RecordDiagnosticFailure(amneziawg);
  const auto [code, message] = PublicFailure(failure);
  if (const auto* stage = amneziawg ? AmneziaWgFailureStage(failure)
                                    : TunnelServiceFailureStage(failure)) {
    ReportFailure(result, failure, stage);
    return;
  }
  if (failure == TunnelFailure::kNetworkProtectionFailure) {
    result->Error(code, message, NetworkProtectionFailureDetails());
    return;
  }
  if (failure != TunnelFailure::kStorageFailure || storage.stage.empty()) {
    result->Error(code, message);
    return;
  }
  result->Error(code, message, flutter::EncodableValue(flutter::EncodableMap{
      {flutter::EncodableValue("stage"), flutter::EncodableValue(storage.stage)},
      {flutter::EncodableValue("win32_error"),
       flutter::EncodableValue(static_cast<int64_t>(storage.win32_error))}}));
}

}  // namespace

bool IsWireGuardTunnelConnected() {
  std::lock_guard<std::mutex> lock(tunnel_mutex);
  return ConnectedPeerState().value_or(false);
}

bool IsAmneziaWgTunnelRunning() {
  std::lock_guard<std::mutex> lock(tunnel_mutex);
  return amneziawg_process && amneziawg_process->Running();
}

std::optional<bool> IsWireGuardTunnelStopped() {
  std::lock_guard<std::mutex> lock(tunnel_mutex);
  if (amneziawg_process && amneziawg_process->Running()) return false;
  if (stealth_process && stealth_process->Running()) return false;
  const auto state = QueryServiceState();
  return state ? std::optional<bool>(*state == SERVICE_STOPPED) : std::nullopt;
}

namespace {

// `lock` holds tunnel_mutex, released only while the network is observed.
fuzevpn_diagnostics::EngineObservation AmneziaWgDiagnostics(
    std::unique_lock<std::mutex>* lock, fuzevpn_diagnostics::EngineObservation out,
    bool observe_owned_network) {
  using namespace fuzevpn_diagnostics;
  out.amneziawg = true;
  out.available = true;
  out.cleanup_eligible = diagnostic_stop_failed;
  out.cleanup_state = diagnostic_stop_failed ? "failed" : amneziawg_process ? "not_requested" : "completed";
  if (!amneziawg_authenticated || !amneziawg_process || !amneziawg_process->Running()) return out;
  const auto state = amneziawg_process->Snapshot();
  const auto tick = GetTickCount64();
  if (state.failed || !state.observed_at || tick - state.observed_at > 5000) return {};
  auto health = amneziawg_peer_health;
  out.connected = health.Observe(state.stats, tick);
  out.freshness_ms = tick - state.observed_at;
  out.bytes_sent = state.stats.tx;
  out.bytes_received = state.stats.rx;
  // The Go engine supplies Unix seconds, the classic driver FILETIME.
  const auto now = static_cast<std::uint64_t>(fuzevpn_authz::CurrentUnixSeconds());
  if (state.stats.handshake && now >= state.stats.handshake &&
      now - state.stats.handshake <= kMaximumDurationMs / 1000)
    out.handshake_age_ms = (now - state.stats.handshake) * 1000;
  if (out.connected) {
    out.phase = "completed";
    out.connection_duration_ms = BoundedAge(tick, diagnostic_connected_at);
  }
  const auto expected = diagnostic_network;
  lock->unlock();
  if (out.connected && observe_owned_network && expected)
    out.network = ReadNetworkObservation(*expected);
  if (!lock->try_lock() || diagnostic_generation != out.generation ||
      !amneziawg_process || !amneziawg_process->Running()) return {};
  return out;
}

}  // namespace

fuzevpn_diagnostics::EngineObservation WireGuardDiagnostics(const std::string& user, bool observe_owned_network) {
  using namespace fuzevpn_diagnostics;
  std::unique_lock<std::mutex> lock(tunnel_mutex, std::try_to_lock);
  if (!lock.owns_lock() || user.empty() || diagnostic_user != user) return {};
  const auto generation = diagnostic_generation;
  auto peer = active_peer;  // Diagnostic Observe must not advance the live health tracker.
  if (!StealthTransportAlive(stealth_process.get())) peer.StopResult(true);
  EngineObservation out;
  out.generation = generation;
  out.observation_tick = diagnostic_observed_at;
  out.attempt_failed = diagnostic_attempt_failed;
  if (amneziawg_process || (diagnostic_amneziawg && peer.public_key().empty()))
    return AmneziaWgDiagnostics(&lock, std::move(out), observe_owned_network);
  const auto expected = diagnostic_network;
  const auto connected_at = diagnostic_connected_at;
  const bool stop_failed = diagnostic_stop_failed;
  lock.unlock();
  const auto service = QueryServiceState();
  if (!service) return out;
  out.available = true;
  out.freshness_ms = 0;
  out.cleanup_state = stop_failed ? "failed" : *service == SERVICE_STOPPED ? "completed" : "not_requested";
  out.cleanup_eligible = stop_failed;
  if (*service != SERVICE_RUNNING || peer.public_key().empty()) {
    if (!lock.try_lock() || diagnostic_generation != generation) return {};
    return out;
  }
  fuzevpn::WireGuardPeerStats stats;
  if (!TunnelRuntime::PeerStats(peer.public_key(), &stats)) {
    out.available = false;
    return out;
  }
  out.connected = peer.Observe(stats, GetTickCount64());
  if (stats.tx <= kMaximumBytes) out.bytes_sent = stats.tx;
  if (stats.rx <= kMaximumBytes) out.bytes_received = stats.rx;
  if (stats.handshake) {
    FILETIME time{}; GetSystemTimeAsFileTime(&time);
    const auto now = (std::uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    if (now >= stats.handshake && (now - stats.handshake) / 10000 <= kMaximumDurationMs)
      out.handshake_age_ms = (now - stats.handshake) / 10000;
  }
  if (out.connected) {
    out.phase = "completed";
    out.connection_duration_ms = BoundedAge(GetTickCount64(), connected_at);
    if (observe_owned_network && expected) out.network = ReadNetworkObservation(*expected);
  }
  const auto service_after = QueryServiceState();
  if (!service_after || *service_after != *service || !lock.try_lock() || diagnostic_generation != generation) return {};
  return out;
}
bool WireGuardDiagnosticsCurrent(const std::string& user, const fuzevpn_diagnostics::EngineObservation& out) {
  if (!out.available) return true;
  std::unique_lock<std::mutex> lock(tunnel_mutex, std::try_to_lock);
  return lock.owns_lock() && diagnostic_user == user && diagnostic_generation == out.generation &&
      (!out.connected || StealthTransportAlive(stealth_process.get())) &&
      (!out.amneziawg || !out.connected ||
       (amneziawg_authenticated && amneziawg_process && amneziawg_process->Running()));
}

void AnswerApiAddressResolution(const std::vector<std::string>& addresses,
                                flutter::MethodResult<flutter::EncodableValue>* result) {
  // Narrow the prepared UI exception to these addresses and hand the UI
  // only those it can reach right now.
  std::vector<std::string> permitted;
  if (!addresses.empty()) RecordNetworkProtectionApiAddresses(addresses, &permitted);
  if (permitted.empty()) {
    result->Error("api_bootstrap_unavailable", "API bootstrap resolution failed.");
    return;
  }
  flutter::EncodableList values;
  for (const auto& address : permitted) values.emplace_back(address);
  result->Success(flutter::EncodableValue(values));
}

namespace {

using MethodCall = flutter::MethodCall<flutter::EncodableValue>;
using MethodResult = flutter::MethodResult<flutter::EncodableValue>;

void ServeActiveProtocol(MethodResult* result) {
  if ((amneziawg_process && amneziawg_process->Running()) || IsAmneziaWgNetworkProtection()) {
    result->Success(flutter::EncodableValue("amneziawg"));
  } else if (stealth_process || IsStealthNetworkProtection()) {
    result->Success(flutter::EncodableValue("stealth"));
  } else if (QueryServiceRunning().value_or(false) || IsNetworkProtectionActive(kWireGuardOwner)) {
    result->Success(flutter::EncodableValue("wireguard"));
  } else {
    result->Success();
  }
}

void ServePrepareConnection(const MethodCall& call, MethodResult* result) {
  NetworkProtectionOptions protection;
  protection.amneziawg = call.method_name() == "prepareAmneziaWgConnection";
  const auto* arguments = std::get_if<flutter::EncodableMap>(call.arguments());
  if (!arguments ||
      !DecodeProtectionOptions(*arguments, &protection) ||
      (protection.amneziawg && protection.split.active())) {
    ReportFailure(result, TunnelFailure::kInvalidConfiguration);
    return;
  }
  protection.stealth = !protection.amneziawg && BoolArgument(*arguments, "stealth", false);
  // A missing engine file (or a Go runtime in this broker) is an incomplete
  // installation, not a filter failure: report it before arming anything.
  TunnelFailure host_failure = TunnelFailure::kNone;
  if ((protection.amneziawg && !EngineExecutable(fuzevpn_awg::Mode::amneziawg)) ||
      (protection.stealth && !EngineExecutable(fuzevpn_awg::Mode::stealth)) ||
      (!protection.amneziawg && !BrokerReadyForTunnel(&host_failure))) {
    if (host_failure == TunnelFailure::kNone) host_failure = TunnelFailure::kRuntimeUnavailable;
    ReportFailure(result, host_failure, TunnelServiceFailureStage(host_failure));
    return;
  }
  if (PrepareNetworkProtection(NetworkProtectionOwner::wire_guard,
                               protection)) {
    result->Success();
  } else {
    const auto [code, message] =
        PublicFailure(TunnelFailure::kNetworkProtectionFailure);
    result->Error(code, message, NetworkProtectionFailureDetails());
  }
}

void ServeAmneziaWgIdentity(const MethodCall& call, MethodResult* result) {
  const auto* arguments = std::get_if<flutter::EncodableMap>(call.arguments());
  const auto* account = arguments ? StringArgument(*arguments, "accountId") : nullptr;
  const bool reset = call.method_name() == "resetAmneziaWgIdentity";
  if ((!account && (!reset || (arguments && !arguments->empty()))) ||
      (account && !IsAccountID(*account))) {
    ReportFailure(result, TunnelFailure::kKeyUnavailable);
    return;
  }
  if (reset) {
    if (amneziawg_process && amneziawg_process->Running()) {
      ReportFailure(result, TunnelFailure::kTunnelActive);
    } else if (ResetAmneziaWgIdentity(account)) {
      result->Success();
    } else {
      ReportFailure(result, TunnelFailure::kStorageFailure);
    }
    return;
  }
  std::string public_key;
  std::string private_key;
  ScopedStringErase erase_private_key{private_key};
  TunnelFailure failure = TunnelFailure::kNone;
  if (AmneziaWgIdentity(*account, true, &public_key, &private_key, &failure)) {
    result->Success(flutter::EncodableValue(public_key));
  } else {
    ReportFailure(result, failure);
  }
}

void ServeIdentity(const MethodCall& call, MethodResult* result) {
  const auto* account_id = AccountArgument(call);
  if (account_id == nullptr) {
    ReportFailure(result, TunnelFailure::kKeyUnavailable);
    return;
  }
  TunnelFailure failure = TunnelFailure::kNone;
  if (call.method_name() == "recreateIdentityForAccount") {
    if (RecreateIdentityForAccount(*account_id, &failure)) result->Success();
    else ReportFailure(result, failure);
    return;
  }
  if (call.method_name() == "prepareIdentityForAccount") {
    if (PrepareIdentityForAccount(*account_id, &failure)) result->Success();
    else ReportFailure(result, failure);
    return;
  }
  std::string public_key;
  // Flutter arms WFP before requesting the connection identity. A missing
  // identity is created without reopening the physical network between this
  // request and device enrollment. One that cannot be read is never replaced
  // here: the user decides (key_unavailable) or retries (storage_failure).
  if (GetOrCreatePublicKey(*account_id, &public_key, &failure, false)) {
    result->Success(flutter::EncodableValue(public_key));
    SecureErase(&public_key);
  } else {
    ReportFailure(result, failure);
  }
}

// `requested` changes the protections of a reconnection only.
void ServeConnectAmneziaWg(const MethodCall& call, bool reconnecting,
                           const ReconnectProtection& requested, MethodResult* result) {
  std::unique_ptr<AmneziaWgConfiguration> received;
  if (!reconnecting) {
    received = std::make_unique<AmneziaWgConfiguration>();
    const auto* argument = call.arguments();
    if (!argument || !DecodeAmneziaWgConfiguration(*argument, received.get())) {
      ReportFailure(result, TunnelFailure::kInvalidConfiguration);
      return;
    }
  }
  const auto& configuration = reconnecting ? *amneziawg_cache->configuration : *received;
  auto protection = configuration.protection;
  requested.ApplyTo(&protection);
  // AmneziaWG has no split tunnel. One turned on since the connection asks
  // for a full connection, which refuses it with its own message.
  if (reconnecting && protection.split.active()) {
    result->Success(flutter::EncodableValue(false));
    return;
  }
  const auto user = ProtectedStoreUserId();
  std::string public_key;
  std::string private_key;
  ScopedStringErase erase_private_key{private_key};
  TunnelFailure identity_failure = TunnelFailure::kKeyUnavailable;
  const bool identity_exists = !user.empty() &&
      AmneziaWgIdentity(configuration.account, false, &public_key, &private_key, &identity_failure);
  const fuzevpn::VpnReconnectBinding binding{user, configuration.account, public_key, {}};
  if (reconnecting && (!identity_exists || !amneziawg_cache->binding.Matches(binding))) {
    amneziawg_cache.reset();
    result->Success(flutter::EncodableValue(false));
    return;
  }
  if (!identity_exists) {
    ReportFailure(result, identity_failure);
    return;
  }
  TunnelFailure failure = TunnelFailure::kNone;
  const auto remember = [&] {
    if (reconnecting) return true;
    flutter::MethodCall<flutter::EncodableValue> saved_call("wireguard.connectAmneziaWg",
        std::make_unique<flutter::EncodableValue>(*call.arguments()));
    return RememberAmneziaWgProfile(saved_call, user, public_key);
  };
  if (ConnectAmneziaWg(configuration, protection, private_key, remember, &failure)) {
    if (reconnecting) {
      amneziawg_cache->configuration->protection = protection;
      result->Success(flutter::EncodableValue(true));
    } else {
      amneziawg_cache = AmneziaWgReconnectCache{std::move(received), binding};
      result->Success();
    }
  } else {
    ReportConnectFailure(result, failure, {}, true);
  }
}

flutter::EncodableValue SplitReply(const TunnelConfiguration& configuration, bool reconnecting) {
  return fuzevpn::SplitTunnelConnectReply(
      UnroutedRanges(configuration),
      configuration.protection.split.apps.empty() ? fuzevpn::SplitAppsState::none : GetSplitTunnelAppsState(),
      reconnecting);
}

void ServeConnect(const MethodCall& call, MethodResult* result) {
  TunnelConfiguration configuration;
  const auto* arguments = call.arguments();
  configuration.protection.stealth = call.method_name() == "connectStealth";
  const auto stealth = configuration.protection.stealth && arguments
      ? DecodeStealthAttempt(*arguments) : std::nullopt;
  if (arguments == nullptr ||
      (configuration.protection.stealth && !stealth) ||
      !DecodeConfiguration(*arguments, &configuration)) {
    ReportFailure(result, TunnelFailure::kInvalidConfiguration);
    return;
  }
  TunnelFailure failure = TunnelFailure::kNone;
  fuzevpn_installation::RuntimeStorageFailure storage_failure;
  if (ConnectTunnel(configuration, &failure, &storage_failure, stealth)) {
    // Included ranges of a family the tunnel does not carry get no
    // route; the service policy blocks them off-tunnel. Not a failure.
    result->Success(SplitReply(configuration, false));
  } else {
    ReportConnectFailure(result, failure, storage_failure);
  }
}

// `lock` holds tunnel_mutex, released only while the applications are resolved.
void ServeReconnect(const ReconnectProtection& requested, std::unique_lock<std::mutex>* lock,
                    MethodResult* result) {
  NetworkProtectionOptions protection;
  if (reconnect_cache) {
    const auto cached_split = reconnect_cache->configuration.protection.split;
    protection = reconnect_cache->configuration.protection;
    requested.ApplyTo(&protection);
    if (!protection.split.apps.empty()) {
      // A stalled volume must not hold up the engine. Only keep the
      // requested policy while unlocked and check the binding afterwards.
      const auto generation = diagnostic_generation;
      lock->unlock();
      fuzevpn::ResolveSplitTunnelApps(&protection.split);
      lock->lock();
      if (diagnostic_generation != generation || !reconnect_cache ||
          !fuzevpn::SameSplitTunnelPolicy(cached_split,
                                          reconnect_cache->configuration.protection.split)) {
        result->Success(flutter::EncodableValue(false));
        return;
      }
    }
  }
  const std::string user = ProtectedStoreUserId();
  std::string current_public_key;
  std::string current_account;
  if (!reconnect_cache ||
      !ReadProtectedValue(kAccountBindingStoreKey, &current_account) ||
      !ReadStoredPublicKeyForAccount(current_account, &current_public_key) ||
      !reconnect_cache->binding.Matches({user, current_account, current_public_key, {}})) {
    reconnect_cache.reset();
    result->Success(flutter::EncodableValue(false));
    return;
  }
  auto configuration = reconnect_cache->configuration;
  configuration.protection = std::move(protection);
  TunnelFailure failure = TunnelFailure::kNone;
  fuzevpn_installation::RuntimeStorageFailure storage_failure;
  if (ConnectTunnel(configuration, &failure, &storage_failure)) {
    result->Success(SplitReply(configuration, true));
  } else {
    ReportConnectFailure(result, failure, storage_failure);
  }
}

}  // namespace

void HandleWireGuardPrivilegedCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    flutter::MethodResult<flutter::EncodableValue>* result) {
  std::unique_lock<std::mutex> lock(tunnel_mutex);
  if (call.method_name() != "isConnected" && call.method_name() != "isNetworkProtectionActive" &&
      call.method_name() != "networkProtectionStatus" &&
      call.method_name() != "trafficStatistics" && call.method_name() != "activeProtocol")
    ++diagnostic_generation;
  if (call.method_name() == "activeProtocol") {
    ServeActiveProtocol(result);
    return;
  }
  if (call.method_name() == "prepareConnection" || call.method_name() == "prepareAmneziaWgConnection") {
    ServePrepareConnection(call, result);
    return;
  }
  if (call.method_name() == "getOrCreateAmneziaWgPublicKey" ||
      call.method_name() == "resetAmneziaWgIdentity") {
    ServeAmneziaWgIdentity(call, result);
    return;
  }
  if (call.method_name() == "getOrCreatePublicKey" ||
      call.method_name() == "prepareIdentityForAccount" ||
      call.method_name() == "recreateIdentityForAccount") {
    ServeIdentity(call, result);
    return;
  }
  const bool reconnecting = call.method_name() == "reconnect";
  const auto* reconnect_arguments = reconnecting
      ? std::get_if<flutter::EncodableMap>(call.arguments()) : nullptr;
  ReconnectProtection requested;
  if (reconnect_arguments && !fuzevpn::DecodeReconnectProtection(*reconnect_arguments, &requested)) {
    ReportFailure(result, TunnelFailure::kInvalidConfiguration);
    return;
  }
  if (reconnecting && !amneziawg_cache)
    amneziawg_cache = ReadAmneziaWgReconnectProfile();
  if (call.method_name() == "connectAmneziaWg" ||
      (reconnecting && amneziawg_cache)) {
    ServeConnectAmneziaWg(call, reconnecting, requested, result);
    return;
  }
  if (call.method_name() == "connect" || call.method_name() == "connectStealth") {
    ServeConnect(call, result);
    return;
  }
  if (reconnecting) {
    ServeReconnect(requested, &lock, result);
    return;
  }
  if (call.method_name() == "disconnect") {
    TunnelFailure failure = TunnelFailure::kNone;
    if (DisconnectTunnel(&failure)) result->Success();
    else ReportFailure(result, failure);
    return;
  }
  if (call.method_name() == "suspendForMigration") {
    TunnelFailure failure = TunnelFailure::kNone;
    if (SuspendTunnelForMigration(&failure)) result->Success();
    else ReportFailure(result, failure);
    return;
  }
  if (call.method_name() == "resetIdentity") {
    TunnelFailure failure = TunnelFailure::kNone;
    if (ResetIdentity(&failure)) result->Success();
    else ReportFailure(result, failure);
    return;
  }
  if (call.method_name() == "isConnected") {
    const auto connected = ConnectedPeerState();
    if (!connected) {
      CompleteRuntimeStatusFailure(std::move(result));
    } else {
      result->Success(flutter::EncodableValue(*connected));
    }
    return;
  }
  if (call.method_name() == "isNetworkProtectionActive") {
    result->Success(flutter::EncodableValue(IsNetworkProtectionActive(
        NetworkProtectionOwner::wire_guard)));
    return;
  }
  if (call.method_name() == "networkProtectionStatus") {
    result->Success(NetworkProtectionStatusValue(NetworkProtectionOwner::wire_guard));
    return;
  }
  if (call.method_name() == "trafficStatistics") {
    result->Success(ActivePeerTrafficStatistics());
    return;
  }
  result->NotImplemented();
}

std::optional<int> RunWireGuardServiceCommandIfRequested() {
  int argument_count = 0;
  LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argument_count);
  if (arguments == nullptr) {
    return std::nullopt;
  }
  const bool is_service = argument_count >= 2 &&
                          wcscmp(arguments[1], fuzevpn_tunnel_host::kServiceSwitch) == 0;
  LocalFree(arguments);
  if (!is_service) {
    return std::nullopt;
  }
  // Only a registration written before fuzevpn-tunnel.exe existed points the
  // tunnel service at this executable. Refuse it without mapping tunnel.dll:
  // the Go runtime must never run in this CET-compatible process. The next
  // Connect rewrites the service image (StartServiceForConfig).
  return ERROR_NOT_SUPPORTED;
}

#ifndef FUZEVPN_SERVICE_PROCESS
namespace {

using PendingResult = std::unique_ptr<MethodResult>;

// Whether no privileged runtime exists, so that the window answers the call
// itself. Otherwise the call was handed to the runtime, or failed because the
// presence of one could not be established.
bool RuntimeConfirmedAbsent(const MethodCall& call, PendingResult* result) {
  bool detection_failed = false;
  const auto presence = PrivilegedRuntimePresence(&detection_failed);
  if (!presence) {
    CompleteRuntimeStatusFailure(std::move(*result), detection_failed);
    return false;
  }
  if (*presence) {
    ForwardPrivilegedCall("wireguard", call, std::move(*result), false);
    return false;
  }
  return true;
}

void RouteActiveProtocol(const MethodCall& call, PendingResult result) {
  if (!RuntimeConfirmedAbsent(call, &result)) return;
  NetworkProtectionOwner owner = kWireGuardOwner;
  bool amneziawg = false;
  const auto persisted = ReadPersistedNetworkProtection(&owner, nullptr, nullptr, &amneziawg);
  if (persisted == PersistedNetworkProtection::unknown) {
    CompleteRuntimeStatusFailure(std::move(result));
  } else if (persisted == PersistedNetworkProtection::present && owner == kWireGuardOwner) {
    result->Success(flutter::EncodableValue(amneziawg ? "amneziawg" : "wireguard"));
  } else {
    result->Success();
  }
}

void RouteResetAmneziaWgIdentity(const MethodCall& call, PendingResult result) {
  if (!RuntimeConfirmedAbsent(call, &result)) return;
  const auto* arguments = std::get_if<flutter::EncodableMap>(call.arguments());
  const auto* account = AccountArgument(call);
  if (arguments && !arguments->empty() && !account) {
    result->Error("invalid_argument", "Invalid account identifier.");
    return;
  }
  std::lock_guard<std::mutex> lock(tunnel_mutex);
  if (ResetAmneziaWgIdentity(account)) result->Success();
  else result->Error("storage_failure", "The AmneziaWG identity could not be removed.");
}

void RouteResolveApiAddresses(const MethodCall& call, PendingResult result) {
  if (!RuntimeConfirmedAbsent(call, &result)) return;
  // No service-owned WFP exists. Ordinary UI DNS is allowed before VPN
  // use, without prompting for elevation merely to sign in.
  result->Success(flutter::EncodableValue(flutter::EncodableList{}));
}

void RouteGetOrCreatePublicKey(const MethodCall& call, PendingResult result) {
  const auto* account_id = AccountArgument(call);
  if (account_id == nullptr) {
    ReportFailure(result.get(), TunnelFailure::kKeyUnavailable);
    return;
  }
  {
    // Reading an existing identity remains local, user-scoped DPAPI work.
    // Missing or unreadable material is left to the privileged runtime:
    // creating an identity there also stops any old tunnel.
    std::lock_guard<std::mutex> lock(tunnel_mutex);
    std::string public_key;
    if (ReadStoredPublicKeyForAccount(*account_id, &public_key)) {
      result->Success(flutter::EncodableValue(public_key));
      SecureErase(&public_key);
      return;
    }
    SecureErase(&public_key);
  }
  ForwardPrivilegedCall("wireguard", call, std::move(result), true);
}

// Answers an identity change that the window may do itself, or hands it over.
void CompleteLocalIdentityChange(const MethodCall& call, LocalIdentityPreparation outcome,
                                 TunnelFailure failure, PendingResult result) {
  switch (outcome) {
    case LocalIdentityPreparation::runtime_required:
      ForwardPrivilegedCall("wireguard", call, std::move(result), true);
      return;
    case LocalIdentityPreparation::runtime_unknown:
      CompleteRuntimeStatusFailure(std::move(result));
      return;
    case LocalIdentityPreparation::ready:
      result->Success();
      return;
    case LocalIdentityPreparation::failed:
      ReportFailure(result.get(), failure);
      return;
  }
}

void RoutePrepareIdentity(const MethodCall& call, PendingResult result) {
  const auto* account_id = AccountArgument(call);
  if (account_id == nullptr) {
    ReportFailure(result.get(), TunnelFailure::kKeyUnavailable);
    return;
  }
  TunnelFailure failure = TunnelFailure::kNone;
  LocalIdentityPreparation prepared;
  {
    std::lock_guard<std::mutex> lock(tunnel_mutex);
    prepared = PrepareLocalIdentityForAccount(*account_id, &failure);
  }
  CompleteLocalIdentityChange(call, prepared, failure, std::move(result));
}

void RouteResetIdentity(const MethodCall& call, PendingResult result) {
  TunnelFailure failure = TunnelFailure::kNone;
  LocalIdentityPreparation reset;
  {
    std::lock_guard<std::mutex> lock(tunnel_mutex);
    reset = ResetLocalIdentity(&failure);
  }
  CompleteLocalIdentityChange(call, reset, failure, std::move(result));
}

void RouteStop(const MethodCall& call, PendingResult result) {
  bool detection_failed = false;
  const auto presence = PrivilegedRuntimePresence(&detection_failed);
  if (!presence) {
    CompleteRuntimeStatusFailure(std::move(result), detection_failed);
    return;
  }
  const auto tunnel = QueryServiceRunning();
  if (!tunnel) {
    CompleteRuntimeStatusFailure(std::move(result));
    return;
  }
  if (!*tunnel && !*presence) {
    // Neither a runtime nor a tunnel service exists. A kill switch that an
    // earlier runtime persisted may still block the network: an explicit
    // Disconnect then falls through and starts the runtime that restores
    // and removes it. With no durable policy there is nothing to stop.
    if (fuzevpn_runtime_absent::AnswerWithoutRuntime(
            NetworkProtectionOwner::wire_guard, call.method_name(), &result)) {
      return;
    }
  }
  ForwardPrivilegedCall("wireguard", call, std::move(result), true);
}

void RouteIsConnected(const MethodCall& call, PendingResult result) {
  if (!RuntimeConfirmedAbsent(call, &result)) return;
  const auto tunnel = QueryServiceRunning();
  if (!tunnel || *tunnel) {
    CompleteRuntimeStatusFailure(std::move(result));
    return;
  }
  result->Success(flutter::EncodableValue(false));
}

}  // namespace

void RegisterWireGuardChannel(flutter::FlutterEngine* engine) {
  auto channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          engine->messenger(), "com.fuzevpn/windows_wireguard",
          &flutter::StandardMethodCodec::GetInstance());
  channel->SetMethodCallHandler([](const auto& call, auto result) {
    if (call.method_name() == "isAmneziaWgAvailable") {
      result->Success(flutter::EncodableValue(EngineExecutable(fuzevpn_awg::Mode::amneziawg).has_value()));
      return;
    }
    if (call.method_name() == "stealthEngineVersion") {
      // Same signed and version-locked helper, separate engine entry point.
      if (EngineExecutable(fuzevpn_awg::Mode::stealth)) result->Success(flutter::EncodableValue("26.11.9"));
      else result->Success();
      return;
    }
    if (call.method_name() == "activeProtocol") {
      RouteActiveProtocol(call, std::move(result));
      return;
    }
    if (call.method_name() == "getOrCreateAmneziaWgPublicKey" ||
        call.method_name() == "prepareAmneziaWgConnection" || call.method_name() == "connectAmneziaWg") {
      ForwardPrivilegedCall("wireguard", call, std::move(result), true);
      return;
    }
    if (call.method_name() == "resetAmneziaWgIdentity") {
      RouteResetAmneziaWgIdentity(call, std::move(result));
      return;
    }
    if (call.method_name() == "trafficStatistics") {
      fuzevpn_runtime_absent::RoutePassiveReadOrNull("wireguard", call, std::move(result));
      return;
    }
    if (call.method_name() == "cancelConnect") {
      // Answered out of band, never queued behind the connect.
      RequestPrivilegedConnectCancellation(std::move(result));
      return;
    }
    if (call.method_name() == "releaseRuntimeAsAdministrator") {
      // Explicit elevated release of another account's runtime.
      RequestElevatedRuntimeRelease(std::move(result));
      return;
    }
    if (call.method_name() == "resolveApiAddresses") {
      RouteResolveApiAddresses(call, std::move(result));
      return;
    }
    if (call.method_name() == "getOrCreatePublicKey") {
      RouteGetOrCreatePublicKey(call, std::move(result));
      return;
    }
    if (call.method_name() == "prepareIdentityForAccount") {
      RoutePrepareIdentity(call, std::move(result));
      return;
    }
    if (call.method_name() == "prepareConnection" || call.method_name() == "connect" ||
        call.method_name() == "connectStealth") {
      ForwardPrivilegedCall("wireguard", call, std::move(result), true);
      return;
    }
    if (call.method_name() == "reconnect") {
      if (!IsPrivilegedBrokerRunning()) {
        result->Success(flutter::EncodableValue(false));
        return;
      }
      ForwardPrivilegedCall("wireguard", call, std::move(result), false);
      return;
    }
    if (call.method_name() == "disconnect" ||
        call.method_name() == "suspendForMigration") {
      RouteStop(call, std::move(result));
      return;
    }
    if (call.method_name() == "resetIdentity") {
      RouteResetIdentity(call, std::move(result));
      return;
    }
    if (call.method_name() == "recreateIdentityForAccount") {
      ForwardPrivilegedCall("wireguard", call, std::move(result), true);
      return;
    }
    if (call.method_name() == "isConnected") {
      RouteIsConnected(call, std::move(result));
      return;
    }
    if (call.method_name() == "isNetworkProtectionActive" ||
        call.method_name() == "networkProtectionStatus") {
      // With no runtime nothing holds a policy, but BFE may still enforce the
      // one an earlier runtime persisted: it is reported instead of
      // "inactive". A status read never starts a runtime, whatever the answer.
      fuzevpn_runtime_absent::RouteStatusOrStop(
          "wireguard", NetworkProtectionOwner::wire_guard, call, std::move(result));
      return;
    }
    result->NotImplemented();
  });
}
#endif

void RemoveWireGuardTunnelService() {
  std::lock_guard<std::mutex> lock(tunnel_mutex);
  reconnect_cache.reset();
  amneziawg_cache.reset();
  StopAmneziaWgTunnel();
  TunnelFailure failure = TunnelFailure::kNone;
  const bool stopped = StopAndDeleteService(&failure);
  active_peer.StopResult(stopped);
  StopStealthTransport(stopped, &failure);
  RemoveRestrictedConfiguration();
  // The engines of this process remove their firewall rule themselves. Only an
  // earlier runtime that ended abruptly leaves one, removed here as this one
  // starts, or as it ends if Windows Firewall was not ready.
  static bool stale_rule_removed = false;
  if (!stale_rule_removed) stale_rule_removed = fuzevpn_awg::RemoveInboundBlockRule();
}
