// SPDX-License-Identifier: MPL-2.0
// Includes the real identity implementation. All SCM, store, DLL, CSPRNG and
// known-folder operations below are strict in-memory doubles; no service, key
// file, driver or WFP object on the test machine is touched.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define FUZEVPN_SERVICE_PROCESS
#include <winsock2.h>
#include <windows.h>
#include <winsvc.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include "network_protection.h"
#include "protected_store.h"
#include "privileged_runtime.h"
#include "stealth_profile.h"

namespace fixture {
// RFC 7748 section 6.1: Alice's X25519 private scalar and public key.
constexpr std::array<BYTE, 32> kRandomPrivate{
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
constexpr std::array<BYTE, 32> kExpectedPublic{
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
const HMODULE kTunnelModule = reinterpret_cast<HMODULE>(static_cast<ULONG_PTR>(3));
const HMODULE kDriverModule = reinterpret_cast<HMODULE>(static_cast<ULONG_PTR>(4));
std::map<std::string, std::string> store;
std::set<std::string> failed_reads;
std::deque<std::optional<bool>> runtime;
std::deque<DWORD> tunnel_states;
bool service_present = false, manager_denied = false, query_denied = false;
bool delete_failed = false, load_failed = false, random_failed = false, export_missing = false;
int write_fail_at = 0, reads = 0, deletes = 0, writes = 0, loads = 0;
int privileged_scm = 0, wfp = 0, failures = 0;
int tunnel_loads = 0, tunnel_frees = 0, keypair_exports = 0, randoms = 0, pins = 0;
int events = 0, pin_event = 0, export_event = 0;
DWORD pin_flags = 0;
LPCWSTR pin_address = nullptr;
bool random_policy = true;
// Privileged runtime doubles: WFP state of the WireGuard owner and a scripted
// SCM that grants stop access. SERVICE_CONTROL_STOP is refused while the last
// observed state is START_PENDING, exactly as SCM does before AcceptStop.
bool privileged = false, protection_active = false, protection_known = true;
std::string amneziawg_protection_owner;
bool scm_full_access = false;
DWORD last_state = SERVICE_STOPPED;
int releases = 0, stop_requests = 0, refused_stops = 0;
DWORD stop_requested_in = 0;
// ConnectTunnel doubles (W-EnginePermit): a preparation that succeeds, a
// scripted host-name resolution and the engine endpoint narrowing. A
// successful narrowing cancels the connect, so no configuration is written
// and no service is started.
bool connect_flow = false, prepare_succeeds = false, apply_succeeds = true;
std::vector<std::string> resolved_addresses, applied_endpoints;
int resolutions = 0, applies = 0, diagnostics = 0, applies_after_prepare = 0;
int relay_declarations = 0, relay_withdrawals = 0;
void Reset() {
  store.clear(); failed_reads.clear(); runtime = {false};
  tunnel_states = {SERVICE_STOPPED};
  service_present = manager_denied = query_denied = delete_failed = load_failed = false;
  random_failed = export_missing = false;
  write_fail_at = reads = deletes = writes = loads = privileged_scm = wfp = 0;
  tunnel_loads = tunnel_frees = keypair_exports = randoms = pins = 0;
  events = pin_event = export_event = 0;
  pin_flags = 0; pin_address = nullptr; random_policy = true;
  privileged = protection_active = scm_full_access = false;
  protection_known = true;
  amneziawg_protection_owner.clear();
  last_state = SERVICE_STOPPED;
  releases = stop_requests = refused_stops = 0;
  stop_requested_in = 0;
  connect_flow = prepare_succeeds = false; apply_succeeds = true;
  resolved_addresses.clear(); applied_endpoints.clear();
  resolutions = applies = diagnostics = applies_after_prepare = 0;
  relay_declarations = relay_withdrawals = 0;
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}
void SetPrivileged() {
  privileged = true;
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::elevated_broker);
}
void Check(bool condition, const char* message) {
  if (!condition) { ++failures; std::cerr << "FAIL: " << message << '\n'; }
}
void CheckLocalOnly() {
  Check(privileged_scm == 0, "identity preparation requested privileged SCM access");
  Check(wfp == 0, "identity preparation attempted a WFP mutation");
  Check(!CanManageNetworkProtection(), "fixture accidentally runs as a privileged runtime");
}
}

SC_HANDLE WINAPI IdentityOpenSCManagerW(LPCWSTR, LPCWSTR, DWORD access) {
  if (access != SC_MANAGER_CONNECT) ++fixture::privileged_scm;
  if (fixture::manager_denied) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
  return reinterpret_cast<SC_HANDLE>(1);
}
SC_HANDLE WINAPI IdentityOpenServiceW(SC_HANDLE, LPCWSTR, DWORD access) {
  if (access != SERVICE_QUERY_STATUS) ++fixture::privileged_scm;
  if (!fixture::service_present) { SetLastError(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr; }
  if ((access != SERVICE_QUERY_STATUS && !fixture::scm_full_access) || fixture::query_denied) {
    SetLastError(ERROR_ACCESS_DENIED); return nullptr;
  }
  return reinterpret_cast<SC_HANDLE>(2);
}
BOOL WINAPI IdentityQueryServiceStatus(SC_HANDLE, LPSERVICE_STATUS status) {
  status->dwCurrentState = fixture::tunnel_states.front();
  fixture::last_state = status->dwCurrentState;
  if (fixture::tunnel_states.size() > 1) fixture::tunnel_states.pop_front();
  return TRUE;
}
BOOL WINAPI IdentityCloseServiceHandle(SC_HANDLE) { return TRUE; }
BOOL WINAPI IdentityControlService(SC_HANDLE, DWORD control, LPSERVICE_STATUS) {
  ++fixture::privileged_scm;
  if (!fixture::scm_full_access || control != SERVICE_CONTROL_STOP) {
    SetLastError(ERROR_ACCESS_DENIED); return FALSE;
  }
  if (fixture::last_state == SERVICE_START_PENDING) {
    ++fixture::refused_stops;
    SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL); return FALSE;
  }
  if (fixture::stop_requests++ == 0) fixture::stop_requested_in = fixture::last_state;
  return TRUE;
}
HMODULE WINAPI IdentityLoadLibraryExW(LPCWSTR path, HANDLE, DWORD) {
  ++fixture::loads;
  const bool tunnel = std::filesystem::path(path).filename() == L"tunnel.dll";
  if (tunnel) ++fixture::tunnel_loads;
  if (fixture::load_failed) return nullptr;
  return tunnel ? fixture::kTunnelModule : fixture::kDriverModule;
}
BOOL __cdecl IdentityTunnelService(LPCWSTR) { return FALSE; }
FARPROC WINAPI IdentityGetProcAddress(HMODULE, LPCSTR name) {
  // A Go-hosted key generator must never be requested again.
  if (std::strcmp(name, "WireGuardGenerateKeypair") == 0) ++fixture::keypair_exports;
  if (std::strcmp(name, "WireGuardTunnelService") == 0) {
    fixture::export_event = ++fixture::events;
    if (!fixture::export_missing) return reinterpret_cast<FARPROC>(IdentityTunnelService);
  }
  return nullptr;
}
BOOL WINAPI IdentityFreeLibrary(HMODULE library) {
  if (library == fixture::kTunnelModule) ++fixture::tunnel_frees;
  return TRUE;
}
BOOL WINAPI IdentitySetDllDirectoryW(LPCWSTR) { return TRUE; }
BOOL WINAPI IdentityGetModuleHandleExW(DWORD flags, LPCWSTR address, HMODULE* pinned) {
  ++fixture::pins;
  fixture::pin_event = ++fixture::events;
  fixture::pin_flags = flags;
  fixture::pin_address = address;
  *pinned = fixture::kTunnelModule;
  return TRUE;
}
NTSTATUS WINAPI IdentityBCryptGenRandom(BCRYPT_ALG_HANDLE algorithm, PUCHAR buffer,
                                        ULONG size, ULONG flags) {
  ++fixture::randoms;
  fixture::random_policy = fixture::random_policy && algorithm == nullptr &&
      flags == BCRYPT_USE_SYSTEM_PREFERRED_RNG && size == fixture::kRandomPrivate.size();
  if (fixture::random_failed || size != fixture::kRandomPrivate.size())
    return static_cast<NTSTATUS>(0xC0000001L);
  std::memcpy(buffer, fixture::kRandomPrivate.data(), fixture::kRandomPrivate.size());
  return 0;
}
// Keeps RemoveRestrictedConfiguration away from the machine's ProgramData.
HRESULT WINAPI IdentitySHGetKnownFolderPath(REFKNOWNFOLDERID, DWORD, HANDLE, PWSTR* path) {
  *path = nullptr;
  return E_ACCESSDENIED;
}

#include "../runner/split_tunnel_domains.h"
// Identity paths never reach a promoted tunnel: the domain resolver, which
// changes NRPT and routes, stays inert in this executable.
namespace fuzevpn {
bool AttachSplitTunnelDomains(const SplitTunnelDomainSession&) { return false; }
void DetachSplitTunnelDomains(NetworkProtectionOwner) {}
bool StopSplitTunnelDomains(NetworkProtectionOwner) { return true; }
std::vector<std::wstring> ResolveSplitTunnelAppDevices(const std::vector<std::wstring>& apps, std::size_t* resolved) {
  if (resolved) *resolved = apps.size();
  return apps;
}
bool ResolveSplitTunnelApps(SplitTunnelPolicy* policy) {
  policy->app_devices = policy->apps;
  return true;
}
}  // namespace fuzevpn

#define OpenSCManagerW IdentityOpenSCManagerW
#define OpenServiceW IdentityOpenServiceW
#define QueryServiceStatus IdentityQueryServiceStatus
#define CloseServiceHandle IdentityCloseServiceHandle
#define ControlService IdentityControlService
#define LoadLibraryExW IdentityLoadLibraryExW
#define GetProcAddress IdentityGetProcAddress
#define FreeLibrary IdentityFreeLibrary
#define SetDllDirectoryW IdentitySetDllDirectoryW
#define GetModuleHandleExW IdentityGetModuleHandleExW
#define BCryptGenRandom IdentityBCryptGenRandom
#define SHGetKnownFolderPath IdentitySHGetKnownFolderPath
#include "../runner/wireguard_tunnel.cpp"
#undef OpenSCManagerW
#undef OpenServiceW
#undef QueryServiceStatus
#undef CloseServiceHandle
#undef ControlService
#undef LoadLibraryExW
#undef GetProcAddress
#undef FreeLibrary
#undef SetDllDirectoryW
#undef GetModuleHandleExW
#undef BCryptGenRandom
#undef SHGetKnownFolderPath

std::optional<bool> PrivilegedRuntimePresence(bool* detection_failed) {
  if (detection_failed) *detection_failed = false;
  const auto current = fixture::runtime.front();
  if (fixture::runtime.size() > 1) fixture::runtime.pop_front();
  if (!current) SetLastError(ERROR_ACCESS_DENIED);
  return current;
}
ProtectedValueReadStatus ReadProtectedValueStatus(const std::string& key,
                                                 std::string* value) {
  ++fixture::reads; value->clear();
  if (fixture::failed_reads.count(key)) return ProtectedValueReadStatus::decryption_failed;
  const auto found = fixture::store.find(key);
  if (found == fixture::store.end()) return ProtectedValueReadStatus::not_found;
  *value = found->second; return ProtectedValueReadStatus::found;
}
bool WriteProtectedValue(const std::string& key, const std::string& value) {
  ++fixture::writes;
  if (fixture::write_fail_at == fixture::writes) return false;
  fixture::store[key] = value; return true;
}
bool DeleteProtectedValue(const std::string& key) {
  ++fixture::deletes;
  if (fixture::delete_failed) return false;
  fixture::store.erase(key); return true;
}
bool DisableNetworkProtection(NetworkProtectionOwner) {
  ++fixture::wfp; ++fixture::releases;
  if (fixture::privileged) { fixture::protection_active = false; return true; }
  fixture::Check(!CanManageNetworkProtection(), "regression proof must remain an ordinary UI runtime");
  return false;
}
bool PrepareNetworkProtection(NetworkProtectionOwner, const NetworkProtectionOptions& options) {
  ++fixture::wfp;
  if (options.stealth) {
    fixture::Check(fixture::relay_declarations == 1, "stealth must declare exactly one relay before preparation");
    // Cancel here: this fixture must never launch a real helper or start SCM.
    fuzevpn_cancel::ConnectCancellation::Instance().Request();
  }
  if (!fixture::prepare_succeeds) return false;
  fixture::protection_active = true;
  return true;
}
bool ApplyNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                           const std::vector<std::string>& endpoints) {
  ++fixture::wfp; ++fixture::applies;
  if (fixture::protection_active) ++fixture::applies_after_prepare;
  fixture::Check(fixture::connect_flow && owner == NetworkProtectionOwner::wire_guard,
                 "engine endpoints applied outside a WireGuard connect");
  fixture::applied_endpoints = endpoints;
  if (!fixture::apply_succeeds) return false;
  fuzevpn_cancel::ConnectCancellation::Instance().Request();
  return true;
}
// Referenced by the connected branch of ConnectTunnel. Release builds drop it
// (/OPT:REF), Debug builds must link it. Preparation fails above, or the
// connect is cancelled before any candidate starts, so a call is a fixture
// bug: refuse it, fail-closed.
bool PromoteNetworkProtection(NetworkProtectionOwner, std::uint64_t,
                              const NetworkProtectionOptions&) {
  ++fixture::wfp;
  fixture::Check(false, "promotion reached although protection was never prepared");
  return false;
}
bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner,
                                             const std::vector<std::string>&, bool) {
  fixture::Check(false, "legacy identity fixtures cannot declare an AmneziaWG endpoint");
  return false;
}
bool DeclareStealthTransport(const std::string& address, std::uint16_t port) {
  ++fixture::relay_declarations;
  fixture::Check(address == "192.0.2.11" && port == 443, "only the selected relay may be declared");
  return fixture::connect_flow;
}
void WithdrawNetworkProtectionEngineEndpoints() { ++fixture::relay_withdrawals; }
bool PromoteNetworkProtection(NetworkProtectionOwner owner, std::uint64_t luid,
                              const NetworkProtectionOptions& options, bool) {
  return PromoteNetworkProtection(owner, luid, options);
}
bool ConfirmAmneziaWgNetworkProtection(std::uint64_t) {
  fixture::Check(false, "legacy identity fixtures cannot qualify an AmneziaWG connection");
  return false;
}
bool IsAmneziaWgNetworkProtection() { return !fixture::amneziawg_protection_owner.empty(); }
bool IsStealthNetworkProtection() { return false; }
bool IsRetainedNetworkProtectionUnowned() { return false; }
fuzevpn::SplitAppsState GetSplitTunnelAppsState() { return fuzevpn::SplitAppsState::none; }
PersistedNetworkProtection ReadPersistedNetworkProtection(NetworkProtectionOwner*, bool*, std::string* user) {
  if (!IsAmneziaWgNetworkProtection()) return PersistedNetworkProtection::absent;
  if (user) *user = fixture::amneziawg_protection_owner;
  return PersistedNetworkProtection::present;
}
bool IsOpenVpnTunnelStopped() { return true; }
bool IsNetworkProtectionActive(NetworkProtectionOwner) {
  ++fixture::wfp; return fixture::privileged && fixture::protection_active;
}
bool IsNetworkProtectionStateKnown() {
  ++fixture::wfp; return !fixture::privileged || fixture::protection_known;
}
bool IsTunnelNetworkProtectionActive(NetworkProtectionOwner) { ++fixture::wfp; return false; }
NetworkProtectionStatus GetNetworkProtectionStatus(NetworkProtectionOwner) {
  ++fixture::wfp; return {};
}
bool ReadProtectedValue(const std::string& key, std::string* value) {
  return ReadProtectedValueStatus(key, value) == ProtectedValueReadStatus::found;
}
std::string ProtectedStoreUserId() { return "synthetic-user"; }
bool WriteUserDiagnostic(const std::string&, const std::string&, bool) {
  if (fixture::connect_flow) { ++fixture::diagnostics; return true; }
  fixture::Check(false, "identity preparation wrote a tunnel connection diagnostic"); return false;
}
bool ResolveApiBootstrapAddresses(std::vector<std::string>*) {
  fixture::Check(false, "identity preparation invoked API DNS"); return false;
}
bool RecordNetworkProtectionApiAddresses(const std::vector<std::string>& a, std::vector<std::string>* p) {
  if (p) *p = a;
  return true;
}
bool ResolveWireGuardEndpointAddresses(const std::string& host, std::uint64_t, bool,
                                      std::vector<std::string>* addresses) {
  if (fixture::connect_flow) {
    ++fixture::resolutions;
    fixture::Check(host == "vpn.example.net", "unexpected WireGuard endpoint host resolved");
    *addresses = fixture::resolved_addresses;
    return true;
  }
  fixture::Check(false, "identity preparation invoked tunnel DNS"); return false;
}
void CompleteRuntimeStatusFailure(flutter::MethodResult<flutter::EncodableValue>*, bool) {
  fixture::Check(false, "unexpected privileged channel dispatch");
}
namespace fuzevpn_diagnostics {
NetworkObservation ReadNetworkObservation(const NetworkExpectation&) {
  fixture::Check(false, "identity preparation invoked network diagnostics"); return {};
}
}

void SeedIdentity(const std::string& account) {
  std::array<BYTE, 32> bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<BYTE>(i + 1);
  fixture::store[kPrivateKeyStoreKey] = EncodeKey(bytes);
  fixture::store[kPublicKeyStoreKey] = EncodeKey(bytes);
  fixture::store[kAccountBindingStoreKey] = account;
}

std::array<BYTE, 32> StoredKey(const char* key) {
  std::array<BYTE, 32> bytes{};
  const auto& value = fixture::store[key];
  DWORD size = static_cast<DWORD>(bytes.size());
  if (!IsWireGuardKey(value) ||
      !CryptStringToBinaryA(value.data(), static_cast<DWORD>(value.size()), CRYPT_STRING_BASE64,
                            bytes.data(), &size, nullptr, nullptr) ||
      size != bytes.size()) {
    bytes.fill(0);
  }
  return bytes;
}

// The stored pair must be exactly WireGuardGenerateKeypair's: the CSPRNG
// scalar with WireGuard clamping and its X25519 public key, both base64.
void CheckGeneratedIdentity(const std::string& account, const char* message) {
  auto expected_private = fixture::kRandomPrivate;
  expected_private[0] = static_cast<BYTE>(expected_private[0] & 248);
  expected_private[31] = static_cast<BYTE>((expected_private[31] & 127) | 64);
  const auto private_key = StoredKey(kPrivateKeyStoreKey);
  fixture::Check(private_key == expected_private && (private_key[0] & 7) == 0 &&
      (private_key[31] & 0xc0) == 0x40 && StoredKey(kPublicKeyStoreKey) == fixture::kExpectedPublic &&
      fixture::store[kAccountBindingStoreKey] == account && fixture::randoms == 1 &&
      fixture::random_policy, message);
}

// A Go c-shared runtime cannot be unloaded: the GUI, FuzeVPNService and the
// portable engine must create identities without ever mapping tunnel.dll.
void CheckNoTunnelRuntime(const char* message) {
  fixture::Check(fixture::loads == 0 && fixture::tunnel_frees == 0 &&
      fixture::keypair_exports == 0 && fixture::pins == 0, message);
}

// Audit M2: signing in to another account while a WireGuard session exists
// must neither stop the tunnel nor release the kill switch.
void CheckSessionRefused(const char* message) {
  TunnelFailure failure = TunnelFailure::kNone;
  const auto before = fixture::store;
  fixture::Check(!PrepareIdentityForAccount("account-b", &failure) &&
      failure == TunnelFailure::kTunnelActive, message);
  fixture::Check(fixture::store == before && fixture::deletes == 0 && fixture::writes == 0,
      "refused account change must keep the active identity");
  fixture::Check(fixture::releases == 0 && fixture::stop_requests == 0 &&
      fixture::privileged_scm == 0, "refused account change must not stop or release anything");
}

void TestActiveSessionRefusesIdentityReset() {
  using fixture::Check;
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  fixture::protection_active = true;  // prepared connection or promoted tunnel
  CheckSessionRefused("prepared or promoted WireGuard policy must refuse an account change");
  for (const auto state : {SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING}) {
    fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
    fixture::service_present = true; fixture::tunnel_states = {static_cast<DWORD>(state)};
    CheckSessionRefused("tunnel service that is not stopped must refuse an account change");
  }
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  fixture::manager_denied = true;
  CheckSessionRefused("unknown tunnel service state must refuse an account change");
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  fixture::protection_known = false;
  CheckSessionRefused("unverifiable WFP state must refuse an account change");
  // A connected peer and its reconnect cache are refused while their tunnel
  // service runs or their kill switch holds.
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  active_peer.Activate(EncodeKey(fixture::kExpectedPublic), {}, 0);
  reconnect_cache = ReconnectCache{};
  fixture::service_present = true; fixture::tunnel_states = {SERVICE_RUNNING};
  CheckSessionRefused("running tunnel with a connected peer must refuse an account change");
  Check(reconnect_cache.has_value() && !active_peer.public_key().empty(),
      "refused account change must keep the reconnectable session");
  active_peer.StopResult(true);
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  reconnect_cache = ReconnectCache{};
  fixture::protection_active = true;
  CheckSessionRefused("retained kill switch after a failed reconnect must refuse an account change");
  Check(reconnect_cache.has_value(), "refused account change must keep the reconnect cache");

  // Stale state of a tunnel that already stopped, with no policy, protects
  // nothing: it must not lock sign-in until an explicit Disconnect.
  TunnelFailure failure = TunnelFailure::kNone;
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  reconnect_cache = ReconnectCache{};
  active_peer.Activate(EncodeKey(fixture::kExpectedPublic), {}, 0);
  Check(PrepareIdentityForAccount("account-b", &failure) && !reconnect_cache &&
      active_peer.public_key().empty() && fixture::store[kAccountBindingStoreKey] == "account-b",
      "stale reconnect cache and peer of a stopped tunnel must not block an account change");
  reconnect_cache.reset();
  active_peer.StopResult(true);

  // The same account keeps its identity even while connected.
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-b");
  fixture::protection_active = true;
  Check(PrepareIdentityForAccount("account-b", &failure) && fixture::deletes == 0 &&
      fixture::writes == 0 && fixture::releases == 0,
      "matching identity must be reused while a tunnel is active");

  // An explicit identity removal follows the same rule.
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-b");
  fixture::protection_active = true; failure = TunnelFailure::kNone;
  Check(!ResetIdentity(&failure) && failure == TunnelFailure::kTunnelActive &&
      fixture::store.size() == 3 && fixture::releases == 0,
      "explicit identity reset must not release an active WireGuard policy");

  // With no session left, the account change replaces the identity.
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  failure = TunnelFailure::kNone;
  Check(PrepareIdentityForAccount("account-b", &failure) && fixture::releases == 1 &&
      fixture::store[kAccountBindingStoreKey] == "account-b",
      "idle account change must still replace the identity");

  // Inside a connection attempt the prepared policy is kept, never released.
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  fixture::protection_active = true; failure = TunnelFailure::kNone;
  Check(RecreateIdentityForAccount("account-b", &failure) && fixture::releases == 0 &&
      fixture::protection_active && fixture::store[kAccountBindingStoreKey] == "account-b",
      "revocation recovery must keep the prepared WFP policy");
  fixture::Reset(); fixture::SetPrivileged(); failure = TunnelFailure::kNone;
  fixture::protection_active = true;
  std::string public_key;
  Check(GetOrCreatePublicKey("account-b", &public_key, &failure, false) &&
      fixture::releases == 0 && fixture::protection_active,
      "connection identity creation must keep the prepared WFP policy");
  Check(std::string(PublicFailure(TunnelFailure::kTunnelActive).first) == "tunnel_active",
      "refusal must carry the stable tunnel_active code");
  Check(std::string(PublicFailure(TunnelFailure::kConnectionCancelled).first) == "connection_cancelled",
      "a cancelled connect must carry the stable connection_cancelled code (L-Cancel)");
  fixture::Reset();
}

// Audit L-StartPending: SCM refuses a stop while the service starts. The stop
// must wait for that phase to end, within its deadline, and then stop it.
void TestStartPendingStop() {
  using fixture::Check;
  using fuzevpn::WireGuardServiceStop;
  struct Script {
    std::deque<DWORD> states;
    bool accepts_while_pending = false;
    DWORD control_error = ERROR_SUCCESS;
    bool query_fails = false;
    std::uint64_t now = 0;
    int controls = 0, refused = 0;
    DWORD current = SERVICE_STOPPED;
    WireGuardServiceStop Run(std::uint64_t deadline, DWORD* error) {
      return fuzevpn::StopWireGuardServiceWithin(deadline,
          [&](DWORD* state, DWORD* query_error) {
            if (query_fails) { *query_error = ERROR_ACCESS_DENIED; return false; }
            current = states.front();
            if (states.size() > 1) states.pop_front();
            *state = current;
            return true;
          },
          [&](DWORD* failure) {
            ++controls;
            if (control_error != ERROR_SUCCESS) { *failure = control_error; return false; }
            if (current == SERVICE_START_PENDING && !accepts_while_pending) {
              ++refused; *failure = ERROR_SERVICE_CANNOT_ACCEPT_CTRL; return false;
            }
            return true;
          },
          [&] { return now; }, [&](std::uint64_t ms) { now += ms; }, error);
    }
  };
  DWORD error = ERROR_SUCCESS;
  Script pending{{SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_RUNNING,
                  SERVICE_STOP_PENDING, SERVICE_STOPPED}};
  Check(pending.Run(20000, &error) == WireGuardServiceStop::stopped && pending.refused == 2 &&
      pending.controls == 3 && error == ERROR_SUCCESS,
      "START_PENDING service must be stopped once it can accept the request");
  Script accepting{{SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED}, true};
  Check(accepting.Run(20000, &error) == WireGuardServiceStop::stopped && accepting.controls == 1,
      "service accepting stop while still starting must be stopped immediately");
  Script hung{{SERVICE_START_PENDING}};
  Check(hung.Run(3000, &error) == WireGuardServiceStop::timed_out && error == ERROR_TIMEOUT &&
      hung.now == 3000, "a start that never ends must stay bounded by the deadline");
  Script denied{{SERVICE_RUNNING}};
  denied.control_error = ERROR_ACCESS_DENIED;
  Check(denied.Run(20000, &error) == WireGuardServiceStop::failed &&
      error == ERROR_ACCESS_DENIED && denied.now == 0, "a denied stop must fail at once");
  Script unreadable{{SERVICE_RUNNING}};
  unreadable.query_fails = true;
  Check(unreadable.Run(20000, &error) == WireGuardServiceStop::failed &&
      error == ERROR_ACCESS_DENIED, "an unreadable service state must fail");
  Script stopped{{SERVICE_STOPPED}};
  Check(stopped.Run(20000, &error) == WireGuardServiceStop::stopped && stopped.controls == 0,
      "a stopped service needs no control request");
  Script stopping{{SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_RUNNING,
                   SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_RUNNING,
                   SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_RUNNING,
                   SERVICE_STOPPED}};
  Check(stopping.Run(20000, &error) == WireGuardServiceStop::stopped && stopping.controls == 2,
      "an unacknowledged stop is repeated at a bounded pace");

  // The real tunnel code path, against the scripted SCM double.
  fixture::Reset(); fixture::SetPrivileged();
  fixture::service_present = true; fixture::scm_full_access = true;
  fixture::tunnel_states = {SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_RUNNING,
                            SERVICE_STOP_PENDING, SERVICE_STOPPED};
  TunnelFailure failure = TunnelFailure::kNone;
  Check(StopServiceForReuse(&failure) && failure == TunnelFailure::kNone &&
      fixture::refused_stops == 2 && fixture::stop_requests == 1 &&
      fixture::stop_requested_in == SERVICE_RUNNING,
      "tunnel stop must outlast START_PENDING instead of orphaning the tunnel");
  fixture::Reset(); fixture::SetPrivileged();
  fixture::service_present = true; fixture::scm_full_access = true;
  fixture::tunnel_states = {SERVICE_RUNNING};
  failure = TunnelFailure::kNone;
  const auto started = GetTickCount64();
  Check(!StopServiceForReuse(&failure, GetTickCount64() + 300) &&
      failure == TunnelFailure::kServiceFailure && GetTickCount64() - started < 5000,
      "a stop that is never confirmed fails within the connection deadline");
  fixture::Reset();
}

// Audit L-AllowedIPs: AllowedIPs always describe the full tunnel.
void TestAllowedIpsFullTunnel() {
  using fixture::Check;
  std::array<BYTE, 32> bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<BYTE>(0x40 + i);
  const std::string private_key = EncodeKey(bytes);
  TunnelConfiguration ipv4;
  ipv4.address = "10.66.0.2/32";
  ipv4.addresses = {"10.66.0.2/32"};
  ipv4.dns = {"10.66.0.1"};
  ipv4.server_public_key = EncodeKey(fixture::kExpectedPublic);
  ipv4.endpoint = "198.51.100.7:51820";
  ipv4.allowed_ips = {"0.0.0.0/0"};
  Check(IsValidConfiguration(ipv4, private_key), "IPv4 full tunnel must be accepted");
  for (const auto& allowed : std::vector<std::vector<std::string>>{
           {}, {"10.0.0.0/8"}, {"0.0.0.0/0", "10.0.0.0/8"}, {"0.0.0.0/1", "128.0.0.0/1"},
           {"0.0.0.0/0", "::/0"}, {"::/0"}, {"0.0.0.0/0", "0.0.0.0/0"}}) {
    auto partial = ipv4;
    partial.allowed_ips = allowed;
    Check(!IsValidConfiguration(partial, private_key),
        "historical IPv4 form must not accept a partial or foreign AllowedIPs list");
  }
  auto dual = ipv4;
  dual.addresses = {"10.66.0.2/32", "fd00:66::2/128"};
  dual.allowed_ips = {"0.0.0.0/0", "::/0"};
  Check(IsValidConfiguration(dual, private_key), "dual-stack full tunnel must be accepted");
  for (const auto& allowed : std::vector<std::vector<std::string>>{
           {"0.0.0.0/0"}, {"::/0", "0.0.0.0/0"}, {"0.0.0.0/0", "fd00::/8"}}) {
    auto partial = dual;
    partial.allowed_ips = allowed;
    Check(!IsValidConfiguration(partial, private_key),
        "dual-stack form must carry exactly both full-tunnel prefixes");
  }

  // L-Secrets: the private key is written once into a buffer that never grows.
  auto routed = ipv4;
  routed.dns = {"10.66.0.1", "10.66.0.53", "10.66.0.54", "10.66.0.55",
                "10.66.0.56", "10.66.0.57", "10.66.0.58", "10.66.0.59"};
  std::string config = ToWgQuickConfiguration(routed, private_key);
  const std::string head = "[Interface]\nPrivateKey = " + private_key + "\nAddress = 10.66.0.2/32\n";
  Check(config.rfind(head, 0) == 0 && config.find(private_key, head.size()) == std::string::npos &&
      config.find("\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n") != std::string::npos &&
      config.find("\nEndpoint = 198.51.100.7:51820\n") != std::string::npos,
      "generated configuration must keep its exact wg-quick form");
  SecureErase(&config);
  Check(config.empty(), "configuration text must be erased after use");

  auto stealth = dual;
  stealth.protection.stealth = true;
  stealth.endpoint = "127.0.0.1:51390";
  stealth.persistent_keepalive = 39;
  config = ToWgQuickConfiguration(stealth, private_key);
  Check(stealth.protection.kill_switch &&
        config.find("\nEndpoint = 127.0.0.1:51390\n") != std::string::npos &&
        config.find("198.51.100.7") == std::string::npos &&
        config.find("\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1\n") != std::string::npos &&
        config.ends_with("\nPersistentKeepalive = 39\n"),
        "stealth keeps the WFP kill switch, full routes, API keepalive and only a loopback peer");
  SecureErase(&config);
}

// L-Secrets: removed configurations are overwritten, then unlinked.
void TestConfigurationScrub() {
  using fixture::Check;
  wchar_t temp[MAX_PATH + 1]{};
  const DWORD length = GetTempPathW(MAX_PATH, temp);
  Check(length != 0 && length < MAX_PATH, "temporary directory unavailable");
  if (length == 0 || length >= MAX_PATH) return;
  const auto path = std::filesystem::path(temp) /
      (L"fuzevpn-wg-scrub-" + std::to_wstring(GetCurrentProcessId()) + L".conf");
  const char text[] = "[Interface]\nPrivateKey = synthetic\n";
  const auto create = [&] {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool complete = WriteFile(file, text, sizeof(text) - 1, &written, nullptr) &&
                          written == sizeof(text) - 1;
    CloseHandle(file);
    return complete;
  };
  Check(create(), "scrub fixture cannot be created");
  Check(fuzevpn_installation::ScrubAndDeleteWireGuardConfiguration(path) &&
      GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES,
      "configuration file must be removed");
  Check(fuzevpn_installation::ScrubAndDeleteWireGuardConfiguration(path),
      "an already removed configuration is not an error");

  // A scanner-like reader that shares write and delete access must not block
  // the overwrite: the bytes it still sees are zeros.
  Check(create(), "scrub fixture cannot be recreated");
  HANDLE reader = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  Check(reader != INVALID_HANDLE_VALUE, "shared reader cannot be opened");
  if (reader != INVALID_HANDLE_VALUE) {
    Check(fuzevpn_installation::ScrubAndDeleteWireGuardConfiguration(path, true),
        "a sharing reader must not prevent the overwrite and unlink");
    char seen[sizeof(text) - 1]{};
    DWORD read = 0;
    Check(ReadFile(reader, seen, sizeof(seen), &read, nullptr) && read == sizeof(seen) &&
        std::all_of(std::begin(seen), std::end(seen), [](char value) { return value == 0; }),
        "removed configuration must have been overwritten with zeros");
    CloseHandle(reader);
  }
  Check(GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES,
      "configuration must be gone once the last reader closes");

  // An exclusive handle prevents the overwrite: with require_overwrite the
  // file is kept for a retry instead of being unlinked unscrubbed.
  Check(create(), "scrub fixture cannot be recreated");
  HANDLE exclusive = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
  Check(exclusive != INVALID_HANDLE_VALUE, "exclusive handle cannot be opened");
  if (exclusive != INVALID_HANDLE_VALUE) {
    Check(!fuzevpn_installation::ScrubAndDeleteWireGuardConfiguration(path, true) &&
        GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES,
        "an overwrite that cannot happen must leave the file for a retry");
    CloseHandle(exclusive);
  }
  Check(fuzevpn_installation::ScrubAndDeleteWireGuardConfiguration(path, true) &&
      GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES,
      "the retried overwrite must remove the configuration");
}

// W-CET: the broker reports a missing or substituted tunnel host as an
// incomplete installation before any filter is prepared, and refuses to run a
// tunnel while the Go runtime is mapped into its own (CET) process. The probe
// host is created beside this test executable and removed again.
void TestTunnelHostPreflight() {
  using fixture::Check;
  std::wstring self(MAX_PATH, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
  Check(length != 0 && length < self.size() - 1, "test executable path unavailable");
  if (length == 0 || length >= self.size() - 1) return;
  self.resize(length);
  const auto host = fuzevpn_tunnel_host::ExecutableBeside(self);
  std::error_code ignored;
  std::filesystem::remove_all(host, ignored);

  Check(!fuzevpn_tunnel_host::ProcessMapsGoTunnelRuntime(),
        "the broker code under test never maps the Go tunnel runtime");
  TunnelFailure failure = TunnelFailure::kNone;
  Check(!TunnelHostBesideBroker(&failure).has_value() &&
            failure == TunnelFailure::kRuntimeUnavailable,
        "a missing tunnel host is an incomplete installation");
  failure = TunnelFailure::kNone;
  const auto wfp_before = fixture::wfp;
  Check(!BrokerReadyForTunnel(&failure) && failure == TunnelFailure::kRuntimeUnavailable &&
            fixture::wfp == wfp_before,
        "a missing tunnel host is refused before network protection is touched");
  Check(std::string(PublicFailure(failure).first) == "runtime_unavailable",
        "a missing tunnel host keeps the runtime_unavailable public code");

  Check(std::filesystem::create_directory(host, ignored), "probe directory could not be created");
  failure = TunnelFailure::kNone;
  Check(!BrokerReadyForTunnel(&failure) && failure == TunnelFailure::kRuntimeUnavailable,
        "a directory in place of the tunnel host is refused");
  std::filesystem::remove(host, ignored);

  HANDLE file = CreateFileW(host.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  Check(file != INVALID_HANDLE_VALUE, "probe tunnel host could not be created");
  if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
  failure = TunnelFailure::kNone;
  const auto found = TunnelHostBesideBroker(&failure);
  Check(found.has_value() && *found == host && failure == TunnelFailure::kNone,
        "the broker's sibling tunnel host is found");
  Check(BrokerReadyForTunnel(&failure) && failure == TunnelFailure::kNone,
        "a present host and a Go-free broker are ready for a tunnel");
  std::filesystem::remove(host, ignored);

  // The export scan itself: kernel32 has no Go entry point; a null module is
  // not a match.
  Check(!fuzevpn_tunnel_host::ModuleExportsGoTunnelEntry(GetModuleHandleW(L"kernel32.dll")) &&
            !fuzevpn_tunnel_host::ModuleExportsGoTunnelEntry(nullptr),
        "modules without the Go entry point are not reported");
}

flutter::EncodableMap StealthFieldsFixture();

// W-EnginePermit: once the endpoint is prepared, ConnectTunnel narrows the
// engine and tunnel-host UDP permit to the resolved candidates before any of
// them is started. A failed narrowing fails the connect fail-closed: the
// prepared policy is kept, nothing is released, no candidate is attempted.
void TestEngineEndpointsNarrowed() {
  using fixture::Check;
  std::wstring self(MAX_PATH, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
  Check(length != 0 && length < self.size() - 1, "test executable path unavailable");
  if (length == 0 || length >= self.size() - 1) return;
  self.resize(length);
  const auto host = fuzevpn_tunnel_host::ExecutableBeside(self);
  std::error_code ignored;
  std::filesystem::remove_all(host, ignored);
  HANDLE file = CreateFileW(host.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  Check(file != INVALID_HANDLE_VALUE, "probe tunnel host could not be created");
  if (file == INVALID_HANDLE_VALUE) return;
  CloseHandle(file);

  auto& cancellation = fuzevpn_cancel::ConnectCancellation::Instance();
  TunnelFailure failure = TunnelFailure::kNone;
  const auto connect = [&](const std::string& endpoint, bool apply_succeeds) {
    fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
    fixture::connect_flow = fixture::prepare_succeeds = true;
    fixture::apply_succeeds = apply_succeeds;
    fixture::resolved_addresses = {"198.51.100.20", "2001:db8::20", "198.51.100.20"};
    reconnect_cache.reset();
    TunnelConfiguration configuration;
    configuration.address = "10.66.0.2/32";
    configuration.addresses = {"10.66.0.2/32"};
    configuration.dns = {"10.66.0.1"};
    configuration.server_public_key = EncodeKey(fixture::kExpectedPublic);
    configuration.endpoint = endpoint;
    configuration.allowed_ips = {"0.0.0.0/0"};
    fuzevpn_installation::RuntimeStorageFailure storage{};
    failure = TunnelFailure::kNone;
    cancellation.Begin();
    const bool connected = ConnectTunnel(configuration, &failure, &storage);
    cancellation.End();
    return connected;
  };

  // A host name: the permit is narrowed to every distinct resolved address.
  const std::vector<std::string> resolved{"198.51.100.20:51820", "[2001:db8::20]:51820"};
  Check(!connect("vpn.example.net:51820", true) && failure == TunnelFailure::kConnectionCancelled,
        "the scripted connect must stop at the cancellation after the narrowing");
  Check(fixture::resolutions == 1 && fixture::applies == 1 && fixture::applies_after_prepare == 1 &&
            fixture::applied_endpoints == resolved,
        "a host-name endpoint must narrow the engine permit to its resolved addresses");
  Check(fixture::diagnostics == 1 && fixture::releases == 0 && fixture::protection_active,
        "the narrowed attempt must keep the prepared policy");

  // A numeric endpoint is applied as it is, without resolution.
  Check(!connect("198.51.100.7:51820", true) && failure == TunnelFailure::kConnectionCancelled &&
            fixture::resolutions == 0 && fixture::applies == 1 &&
            fixture::applied_endpoints == std::vector<std::string>{"198.51.100.7:51820"},
        "a numeric endpoint must be applied unchanged");

  // A failed narrowing: no candidate, nothing released, protection kept.
  Check(!connect("vpn.example.net:51820", false) &&
            failure == TunnelFailure::kNetworkProtectionFailure,
        "a failed engine narrowing must fail the connect as a protection failure");
  Check(fixture::applies == 1 && fixture::applied_endpoints == resolved && fixture::diagnostics == 0 &&
            fixture::releases == 0 && fixture::protection_active && !reconnect_cache &&
            active_peer.public_key().empty(),
        "a failed engine narrowing must start no candidate and keep the prepared policy");

  // With stealth, the original target is never resolved or passed to the
  // physical UDP permit. The fixture cancels before an engine is launched.
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  fixture::connect_flow = fixture::prepare_succeeds = true;
  using Value = flutter::EncodableValue;
  const Value arguments(flutter::EncodableMap{
      {Value("accountId"), Value("account-a")},
      {Value("clientPublicKey"), Value(fixture::store.at(kPublicKeyStoreKey))},
      {Value("stealth"), Value(StealthFieldsFixture())}});
  auto activation = DecodeStealthAttempt(arguments);
  Check(activation.has_value(), "valid stealth attempt refused");
  if (activation) {
    TunnelConfiguration configuration;
    configuration.address = "10.66.0.2/32";
    configuration.addresses = {configuration.address};
    configuration.dns = {"10.66.0.1"};
    configuration.server_public_key = EncodeKey(fixture::kExpectedPublic);
    configuration.endpoint = "vpn.example.net:51820";
    configuration.allowed_ips = {"0.0.0.0/0"};
    configuration.protection.stealth = true;
    fuzevpn_installation::RuntimeStorageFailure storage{};
    const auto attempt = [&] {
      failure = TunnelFailure::kNone;
      cancellation.Begin();
      const auto connected = ConnectTunnel(configuration, &failure, &storage, activation);
      cancellation.End();
      return connected;
    };
    activation->account = "account-b";
    Check(!attempt() && failure == TunnelFailure::kKeyUnavailable && fixture::wfp == 0,
          "stealth must not reuse a grant across accounts");
    activation->account = "account-a";
    activation->client_public_key = configuration.server_public_key;
    Check(!attempt() && failure == TunnelFailure::kKeyUnavailable && fixture::wfp == 0,
          "stealth must reject a grant after a local key change");
    activation->client_public_key = fixture::store.at(kPublicKeyStoreKey);
    activation->transport.address = "2001:db8::11";
    configuration.protection.ipv4_only = true;
    Check(!attempt() && failure == TunnelFailure::kStealthTransportFailure && fixture::wfp == 0,
          "stealth cannot start an IPv6 transport in IPv4-only mode");
    activation->transport.address = "192.0.2.11";
    reconnect_cache = ReconnectCache{};
    Check(!attempt() && failure == TunnelFailure::kConnectionCancelled &&
          fixture::relay_declarations == 1 && fixture::relay_withdrawals == 1 &&
          fixture::resolutions == 0 && fixture::applies == 0 && fixture::releases == 0 &&
          fixture::protection_active && !reconnect_cache && !stealth_process,
          "cancelled stealth attempt must retain protection without any direct WireGuard path");
  }
  std::filesystem::remove(host, ignored);
  fixture::Reset();
}

flutter::EncodableMap StealthFieldsFixture() {
  using Value = flutter::EncodableValue;
  return {
      {Value("address"), Value("192.0.2.11")}, {Value("port"), Value(int64_t{443})},
      {Value("type"), Value("vless-reality-raw")},
      {Value("uuid"), Value("12345678-9abc-def0-1234-56789abcdef0")},
      {Value("serverName"), Value("neighbor.example")},
      {Value("publicKey"), Value("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop0")},
      {Value("shortId"), Value("09ab")}, {Value("fingerprint"), Value("chrome")},
      {Value("persistentKeepalive"), Value(int32_t{25})},
      {Value("maxParallelConnections"), Value(int32_t{3})}};
}

void CheckStealthProfile() {
  using fixture::Check;
  using Value = flutter::EncodableValue;
  using fuzevpn_stealth::Decode;
  using fuzevpn_stealth::Encode;
  const auto raw = StealthFieldsFixture();
  const auto first = Decode(raw);
  Check(first && first->persistent_keepalive == 25 &&
      Encode(*first, "node.example:51820") ==
          R"({"address":"192.0.2.11","port":443,"type":"vless-reality-raw",)"
          R"("uuid":"12345678-9abc-def0-1234-56789abcdef0","serverName":"neighbor.example",)"
          R"("publicKey":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop0","shortId":"09ab",)"
          R"("fingerprint":"chrome","maxParallelConnections":3,"endpoint":"node.example:51820"})",
      "stealth sends the original WireGuard target and only the validated raw transport");
  Check(first && Encode(*first, R"(bad".example:51820)").empty() &&
        Encode(*first, "node.example:0").empty(),
      "stealth rejects a malformed WireGuard target before the helper receives it");
  auto xhttp = raw;
  xhttp[Value("type")] = Value("vless-reality-xhttp");
  xhttp[Value("address")] = Value("2001:db8::11");
  Check(!Decode(xhttp), "XHTTP requires the path and mode");
  xhttp[Value("path")] = Value("/case_A-42/suffix");
  xhttp[Value("mode")] = Value("auto");
  const auto second = Decode(xhttp);
  Check(second && second->address == "2001:db8::11" && second->port == 443 &&
      Encode(*second, "[2001:db8::12]:51820").ends_with(
          R"("path":"/case_A-42/suffix","mode":"auto","maxParallelConnections":3,)"
          R"("endpoint":"[2001:db8::12]:51820"})"),
      "stealth preserves XHTTP path case and the IPv6 WireGuard destination");

  for (const auto& [key, value] : std::vector<std::pair<const char*, Value>>{
           {"address", Value("::1")}, {"address", Value("169.254.1.1")},
           {"address", Value("127.0.0.1")}, {"address", Value("::ffff:c000:201")},
           {"address", Value("relay.example")}, {"port", Value("443")},
           {"port", Value(int64_t{65537})}, {"port", Value(int32_t{-1})},
           {"persistentKeepalive", Value(int32_t{0})},
           {"maxParallelConnections", Value(int32_t{4})},
           {"type", Value("vless-reality-raw")}, {"type", Value("wireguard")},
           {"uuid", Value("00000000-0000-0000-0000-000000000000")},
           {"serverName", Value("relay.fuzevpn.com")}, {"serverName", Value("10.2.3.4")},
           {"serverName", Value("bad\n.example")}, {"serverName", Value("Upper.example")},
           {"publicKey", Value("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop1")},
           {"shortId", Value("abc")}, {"shortId", Value("ABCD")},
           {"fingerprint", Value("other")}, {"mode", Value("other")},
           {"path", Value(R"(/a","endpoint":"other)")}, {"path", Value("/")},
           {"endpoint", Value("other.example:53")}}) {
    auto invalid = xhttp;
    invalid[Value(key)] = value;
    Check(!Decode(invalid), "stealth refuses a malformed or extended transport profile");
  }
  using fuzevpn_awg::ReadStealthRecord;
  fuzevpn_awg::State state;
  Check(!ReadStealthRecord("READY 0", &state) &&
        !ReadStealthRecord("READY 65536", &state) &&
        !ReadStealthRecord("READY 443 trailing", &state) &&
        !ReadStealthRecord("STATS 100 200 300", &state) &&
        ReadStealthRecord("READY 49151", &state) && state.local_port == 49151 &&
        state.stats.handshake == 0 && !ReadStealthRecord("READY 49152", &state) &&
        ReadStealthRecord("ERROR network", &state) && state.failed &&
        !ReadStealthRecord("READY 49151", &state),
        "stealth status parser only accepts a single UDP port and never an alleged handshake");
}

int main() {
  using fixture::Check;
  CheckStealthProfile();
  TunnelFailure failure = TunnelFailure::kNone;
  fixture::Reset();
  Check(!PrepareIdentityForAccount("account-b", &failure) &&
      failure == TunnelFailure::kNetworkProtectionFailure && fixture::wfp == 1,
      "previous privileged identity path must reproduce the ordinary UI failure");
  Check(fixture::store.empty(), "regression proof must not touch protected keys");

  fixture::Reset(); failure = TunnelFailure::kNone;
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::ready,
      "first sign-in cannot create its local identity");
  Check(fixture::store[kAccountBindingStoreKey] == "account-b" && fixture::writes == 3,
      "fresh identity must bind its generated pair to the account");
  CheckGeneratedIdentity("account-b", "first sign-in must store a clamped X25519 pair");
  CheckNoTunnelRuntime("first portable sign-in loaded the Go tunnel runtime in the GUI");
  fixture::CheckLocalOnly();

  fixture::Reset(); SeedIdentity("account-a");
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::ready &&
      fixture::store[kAccountBindingStoreKey] == "account-b" && fixture::writes == 3,
      "account change cannot replace its local identity");
  CheckGeneratedIdentity("account-b", "account change must store a clamped X25519 pair");
  CheckNoTunnelRuntime("account change loaded the Go tunnel runtime in the GUI");
  fixture::CheckLocalOnly();

  fixture::Reset(); SeedIdentity("account-b");
  fixture::service_present = true; // A stopped registration is queryable without SERVICE_STOP.
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::ready &&
      fixture::deletes == 0 && fixture::writes == 0 && fixture::loads == 0,
      "matching stored identity must be reused without mutation");
  fixture::CheckLocalOnly();

  for (const auto state : {SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING}) {
    fixture::Reset(); SeedIdentity("account-a"); fixture::service_present = true;
    fixture::tunnel_states = {static_cast<DWORD>(state)};
    Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::runtime_required &&
        fixture::reads == 0 && fixture::deletes == 0, "active tunnel must require the runtime");
    fixture::CheckLocalOnly();
  }
  fixture::Reset(); fixture::runtime = {true};
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::runtime_required &&
      fixture::reads == 0 && fixture::deletes == 0, "active runtime must authorize identity work");
  fixture::CheckLocalOnly();

  for (int unknown = 0; unknown != 3; ++unknown) {
    fixture::Reset(); SeedIdentity("account-a");
    if (unknown == 0) fixture::runtime = {std::nullopt};
    if (unknown == 1) fixture::manager_denied = true;
    if (unknown == 2) {fixture::service_present = true; fixture::query_denied = true;}
    Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::runtime_unknown &&
        fixture::deletes == 0 && fixture::writes == 0, "unknown runtime state must preserve identity");
    fixture::CheckLocalOnly();
  }
  fixture::Reset(); SeedIdentity("account-a"); fixture::runtime = {false, true};
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::runtime_required &&
      fixture::deletes == 0, "runtime appearing during reads must prevent identity replacement");
  fixture::CheckLocalOnly();
  fixture::Reset(); SeedIdentity("account-a"); fixture::service_present = true;
  fixture::tunnel_states = {SERVICE_STOPPED, SERVICE_RUNNING};
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::runtime_required &&
      fixture::deletes == 0, "tunnel starting during reads must prevent identity replacement");
  fixture::CheckLocalOnly();

  for (const auto* key : {kPrivateKeyStoreKey, kPublicKeyStoreKey, kAccountBindingStoreKey}) {
    fixture::Reset(); SeedIdentity("account-a"); fixture::failed_reads.insert(key);
    Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::failed &&
        failure == TunnelFailure::kStorageFailure && fixture::deletes == 0 && fixture::writes == 0,
        "failed protected read must not erase or recreate an identity");
    fixture::CheckLocalOnly();
  }
  fixture::Reset(); SeedIdentity("account-a"); fixture::store[kPrivateKeyStoreKey] = "corrupt";
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::failed &&
      fixture::deletes == 0, "malformed protected identity must be preserved for explicit recovery");
  fixture::CheckLocalOnly();
  fixture::Reset(); SeedIdentity("account-a"); fixture::delete_failed = true;
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::failed &&
      fixture::writes == 0, "failed delete must not create another identity");
  fixture::CheckLocalOnly();
  for (int write = 1; write != 4; ++write) {
    fixture::Reset(); fixture::write_fail_at = write;
    Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::failed &&
        failure == TunnelFailure::kStorageFailure && fixture::store.empty(),
        "failed protected write must clean only its incomplete synthetic identity");
    fixture::CheckLocalOnly();
  }
  fixture::Reset(); fixture::random_failed = true;
  Check(PrepareLocalIdentityForAccount("account-b", &failure) == LocalIdentityPreparation::failed &&
      failure == TunnelFailure::kRuntimeUnavailable && fixture::writes == 0 &&
      fixture::store.empty() && fixture::randoms == 1,
      "failed key generation must not report a successful identity");
  CheckNoTunnelRuntime("failed key generation fell back to the Go tunnel runtime");
  fixture::CheckLocalOnly();

  // FuzeVPNService and the portable engine create identities on these paths.
  std::string public_key;
  fixture::Reset(); failure = TunnelFailure::kNone;
  Check(GetOrCreatePublicKey("account-b", &public_key, &failure, false) &&
      public_key == EncodeKey(fixture::kExpectedPublic) && fixture::writes == 3 &&
      fixture::wfp == 0, "missing connection identity must be created without releasing protection");
  CheckGeneratedIdentity("account-b", "service connection identity must be a clamped X25519 pair");
  CheckNoTunnelRuntime("service key creation loaded the Go tunnel runtime");
  fixture::Reset(); SeedIdentity("account-a"); failure = TunnelFailure::kNone;
  Check(RecreateIdentityForAccount("account-b", &failure) && fixture::deletes == 3 &&
      fixture::writes == 3 && fixture::wfp == 0, "revoked identity must be recreated in one operation");
  CheckGeneratedIdentity("account-b", "recreated identity must be a clamped X25519 pair");
  CheckNoTunnelRuntime("identity recreation loaded the Go tunnel runtime");
  fixture::Reset(); failure = TunnelFailure::kNone; public_key.clear();
  Check(CreateIdentityForAccount("account-b", &public_key, &failure) &&
      public_key == EncodeKey(fixture::kExpectedPublic), "direct identity creation must succeed");
  CheckNoTunnelRuntime("direct identity creation loaded the Go tunnel runtime");
  fixture::Reset(); fixture::random_failed = true; failure = TunnelFailure::kNone; public_key.clear();
  Check(!GetOrCreatePublicKey("account-b", &public_key, &failure, false) &&
      failure == TunnelFailure::kRuntimeUnavailable && public_key.empty() &&
      fixture::writes == 0 && fixture::store.empty(),
      "service key generation failure keeps the public runtime_unavailable code");
  CheckNoTunnelRuntime("service key generation failure fell back to the Go tunnel runtime");
  fixture::Reset(); SeedIdentity("account-b"); fixture::service_present = true;
  Check(ResetLocalIdentity(&failure) == LocalIdentityPreparation::ready &&
      fixture::store.empty() && fixture::deletes == 3 && fixture::writes == 0,
      "explicit idle identity reset must delete only the current user's keys");
  fixture::CheckLocalOnly();
  for (int blocked = 0; blocked != 4; ++blocked) {
    fixture::Reset(); SeedIdentity("account-b");
    auto expected = LocalIdentityPreparation::runtime_required;
    if (blocked == 0) fixture::runtime = {true};
    if (blocked == 1) {fixture::service_present = true; fixture::tunnel_states = {SERVICE_RUNNING};}
    if (blocked == 2) {fixture::runtime = {std::nullopt}; expected = LocalIdentityPreparation::runtime_unknown;}
    if (blocked == 3) {fixture::manager_denied = true; expected = LocalIdentityPreparation::runtime_unknown;}
    Check(ResetLocalIdentity(&failure) == expected && fixture::store.size() == 3 &&
        fixture::deletes == 0 && fixture::writes == 0,
        "active or unknown identity reset must preserve the current user's keys");
    fixture::CheckLocalOnly();
  }
  fixture::Reset(); SeedIdentity("account-b"); fixture::delete_failed = true;
  Check(ResetLocalIdentity(&failure) == LocalIdentityPreparation::failed &&
      failure == TunnelFailure::kStorageFailure && fixture::store.size() == 3,
      "failed explicit reset must remain a storage failure");
  fixture::CheckLocalOnly();

  TestActiveSessionRefusesIdentityReset();
  TestStartPendingStop();
  TestAllowedIpsFullTunnel();
  TestConfigurationScrub();
  TestTunnelHostPreflight();
  TestEngineEndpointsNarrowed();

  fixture::Reset();
  SeedIdentity("account-a");
  const auto installed_wireguard = fixture::store;
  std::string awg_public, awg_private;
  Check(AmneziaWgIdentity("account-a", true, &awg_public, &awg_private) &&
      !awg_private.empty() && awg_public == EncodeKey(fixture::kExpectedPublic),
      "AmneziaWG uses its own native X25519 identity record");
  const auto writes_after_enrollment = fixture::writes;
  Check(AmneziaWgIdentity("account-a", false, &awg_public, &awg_private) &&
      fixture::writes == writes_after_enrollment,
      "reading AmneziaWG identity must preserve its key");
  using Value = flutter::EncodableValue;
  flutter::EncodableMap parameters{
      {Value("HeaderProtectionKey"), Value(awg_public)},
      {Value("RandomTrailers"), Value(true)}, {Value("DisableCookies"), Value(false)}};
  for (int32_t index = 1; index <= 4; ++index) {
    parameters.emplace(Value("S" + std::to_string(index)), Value(int32_t{16}));
    parameters.emplace(Value("H" + std::to_string(index)), Value(std::to_string(index)));
  }
  auto arguments = std::make_unique<Value>(flutter::EncodableMap{
      {Value("accountId"), Value("account-a")}, {Value("deviceId"), Value("device-a")},
      {Value("endpoint"), Value("192.0.2.10:51821")}, {Value("serverPublicKey"), Value(awg_public)},
      {Value("addresses"), Value(flutter::EncodableList{Value("10.240.0.2/32")})},
      {Value("allowedIps"), Value(flutter::EncodableList{Value("0.0.0.0/0")})},
      {Value("dns"), Value(flutter::EncodableList{Value("10.240.0.1")})},
      {Value("mtu"), Value(int32_t{1280})}, {Value("persistentKeepaliveSeconds"), Value(int32_t{25})},
      {Value("parameters"), Value(parameters)}});
  const flutter::MethodCall<Value> profile_call("wireguard.connectAmneziaWg", std::move(arguments));
  Check(RememberAmneziaWgProfile(profile_call, ProtectedStoreUserId(), awg_public),
      "AmneziaWG writes its profile to the protected store");
  Check(!ReadAmneziaWgReconnectProfile(), "AmneziaWG requires retained protection to restore a profile");
  fixture::amneziawg_protection_owner = "another-windows-user";
  Check(!ReadAmneziaWgReconnectProfile(), "AmneziaWG refuses another Windows user's retained profile");
  fixture::amneziawg_protection_owner = ProtectedStoreUserId();
  const auto restored_awg = ReadAmneziaWgReconnectProfile();
  Check(restored_awg && restored_awg->configuration->endpoint == "192.0.2.10:51821" &&
      restored_awg->binding.Matches({ProtectedStoreUserId(), "account-a", awg_public, {}}),
      "AmneziaWG restores a validated profile with the original identity binding");
  Check(restored_awg && restored_awg->configuration->address_ipv6.empty() &&
      !restored_awg->configuration->protection.amneziawg_ipv6,
      "an IPv4 AmneziaWG profile leaves IPv6 closed on its interface");
  {
    // A dual-stack profile: one private IPv6 host with both default routes.
    const auto shaped = [&](std::vector<std::string> addresses, std::vector<std::string> routes) {
      auto map = std::get<flutter::EncodableMap>(*profile_call.arguments());
      flutter::EncodableList address_list, route_list;
      for (auto& address : addresses) address_list.emplace_back(std::move(address));
      for (auto& route : routes) route_list.emplace_back(std::move(route));
      map[Value("addresses")] = Value(std::move(address_list));
      map[Value("allowedIps")] = Value(std::move(route_list));
      return Value(std::move(map));
    };
    const std::vector<std::string> both{"0.0.0.0/0", "::/0"};
    AmneziaWgConfiguration dual;
    Check(DecodeAmneziaWgConfiguration(
              shaped({"10.240.0.2/32", "FD0D:295D:995B:1234:0:0:0:2/128"}, both), &dual) &&
          dual.address == "10.240.0.2/32" && dual.address_ipv6 == "fd0d:295d:995b:1234::2/128" &&
          dual.protection.amneziawg && dual.protection.amneziawg_ipv6,
        "a dual-stack AmneziaWG profile carries its private IPv6 host in the service's own form");
    bool refused = true;
    for (const auto& [addresses, routes] :
         std::vector<std::pair<std::vector<std::string>, std::vector<std::string>>>{
             {{"10.240.0.2/32", "fd0d::2/128"}, {"0.0.0.0/0"}},
             {{"10.240.0.2/32"}, both},
             {{"10.240.0.2/32", "fd0d::2/128"}, {"0.0.0.0/0", "fc00::/7"}},
             {{"10.240.0.2/32", "fd0d::2/128"}, {"::/0", "0.0.0.0/0"}},
             {{"fd0d::2/128", "10.240.0.2/32"}, both},
             {{"10.240.0.2/32", "2001:db8::2/128"}, both},
             {{"10.240.0.2/32", "fe80::2/128"}, both},
             {{"10.240.0.2/32", "fd0d::2/64"}, both},
             {{"10.240.0.2/32", "fd0d::2"}, both},
             {{"10.240.0.2/32", "10.240.0.3/32"}, both},
             {{"10.240.0.2/32", "fd0d::2/128", "fd0d::3/128"}, {"0.0.0.0/0", "::/0", "::/0"}}}) {
      AmneziaWgConfiguration rejected;
      refused &= !DecodeAmneziaWgConfiguration(shaped(addresses, routes), &rejected);
    }
    Check(refused, "AmneziaWG refuses families whose addresses and routes do not match");
    const flutter::MethodCall<Value> dual_call("wireguard.connectAmneziaWg",
        std::make_unique<Value>(shaped({"10.240.0.2/32", "fd0d:295d:995b:1234::2/128"}, both)));
    Check(RememberAmneziaWgProfile(dual_call, ProtectedStoreUserId(), awg_public),
        "AmneziaWG writes its dual-stack profile to the protected store");
    const auto restored_dual = ReadAmneziaWgReconnectProfile();
    Check(restored_dual &&
          restored_dual->configuration->address_ipv6 == "fd0d:295d:995b:1234::2/128" &&
          restored_dual->configuration->protection.amneziawg_ipv6,
        "AmneziaWG restores a dual-stack profile with both families");
    fixture::amneziawg_protection_owner.clear();
    Check(fixture::store.count(kAmneziaWgProfileStoreKey) == 1 && !ReadAmneziaWgReconnectProfile(),
        "after protection is released a stored profile alone cannot resume AmneziaWG");
    fixture::amneziawg_protection_owner = ProtectedStoreUserId();
  }
  const std::string other_account = "account-b";
  Check(ResetAmneziaWgIdentity(&other_account) &&
      fixture::store.count(kAmneziaWgProfileStoreKey) == 1,
      "an unrelated account cannot remove the stored AmneziaWG profile");
  Check(ResetAmneziaWgIdentity(nullptr) && fixture::store == installed_wireguard,
      "AmneziaWG revocation removes its identity and profile only");
  Check(!ReadAmneziaWgReconnectProfile(),
      "AmneziaWG cannot restore a revoked profile even with its former owner present");
  SecureErase(&awg_private);
  fixture::CheckLocalOnly();

  fuzevpn_awg::State awg_state;
  Check(!fuzevpn_awg::ReadEngineRecord("PROBE", &awg_state) &&
      fuzevpn_awg::ReadEngineRecord("READY 42", &awg_state) &&
      !fuzevpn_awg::ReadEngineRecord("READY 43", &awg_state) &&
      fuzevpn_awg::ReadEngineRecord("STATS 123 10 5", &awg_state) &&
      fuzevpn_awg::ReadEngineRecord("STATS 123 41 16", &awg_state) &&
      !fuzevpn_awg::ReadEngineRecord("STATS 123 41 16 trailing", &awg_state) &&
      fuzevpn_awg::ReadEngineRecord("PROBE", &awg_state) && awg_state.probe &&
      awg_state.initial_stats.rx == 10 && awg_state.initial_stats.tx == 5 &&
      awg_state.stats.rx == 41 && awg_state.stats.tx == 16,
      "AmneziaWG accepts readiness, baseline peer counters, and a separate probe result");

  {
    using fuzevpn_awg::ReadEngineRecord;
    using fuzevpn_awg::State;
    using Failure = TunnelFailure;
    AmneziaWgStartupWindow silent;
    Check(!silent.Expired(21000, false) && !silent.Expired(28999, false) && silent.Expired(29000, false),
          "AmneziaWG allows eight seconds after adapter readiness for a handshake");
    AmneziaWgStartupWindow frozen;
    Check(!frozen.Expired(21000, false) && !frozen.Expired(26500, true) &&
          !frozen.Expired(41499, true) && frozen.Expired(41500, true),
          "AmneziaWG's first handshake opens one fifteen-second traffic window");
    Check(std::string_view(PublicFailure(Failure::kAwgProbe).first) == "tunnel_handshake_timeout" &&
          std::string_view(PublicFailure(Failure::kAwgCounters).first) == "tunnel_handshake_timeout",
          "a frozen AmneziaWG tunnel permits the next transport attempt");
    for (const auto& [record, expected] : std::vector<std::pair<std::string, Failure>>{
             {"ERROR invalid_config", Failure::kAwgConfiguration},
             {"ERROR engine_config", Failure::kAwgConfiguration},
             {"ERROR adapter_create", Failure::kAwgAdapterCreate},
             {"ERROR adapter_config", Failure::kAwgAdapterConfig},
             {"ERROR engine_start", Failure::kServiceFailure},
             {"ERROR engine_stopped", Failure::kServiceFailure},
             {"ERROR engine_stats", Failure::kServiceFailure},
             {"ERROR status_pipe", Failure::kServiceFailure},
             {"ERROR outer_route", Failure::kAwgOuterRoute}}) {
      State state;
      Check(ReadEngineRecord(record, &state) && state.failed &&
            AmneziaWgFailure(state, false, 120, 130) == expected &&
            AmneziaWgFailureStage(expected) &&
            AmneziaWgFailure(state, true, 120, 130) == Failure::kConnectionCancelled &&
            !ReadEngineRecord("READY 42", &state),
          "AmneziaWG terminal status retains its category and cancellation wins");
    }
    State state;
    Check(!ReadEngineRecord("ERROR unknown_text", &state) &&
          AmneziaWgFailure(state, false, 120, 130) == Failure::kServiceFailure,
        "missing startup records are not a handshake timeout");
    State waiting;
    State adapter_ready;
    Check(AmneziaWgFailure(waiting, false, 120, 130, true) == Failure::kAwgAdapterPending &&
          std::string_view(AmneziaWgFailureStage(Failure::kAwgAdapterPending)) == "adapter_pending" &&
          std::string_view(PublicFailure(Failure::kAwgAdapterPending).first) == "tunnel_failure" &&
          AmneziaWgFailure(waiting, false, 120, 130, false) == Failure::kServiceFailure &&
          AmneziaWgFailure(waiting, true, 120, 130, true) == Failure::kConnectionCancelled &&
          ReadEngineRecord("ERROR adapter_create", &waiting) &&
          AmneziaWgFailure(waiting, false, 120, 130, true) == Failure::kAwgAdapterCreate &&
          ReadEngineRecord("READY 42", &adapter_ready) &&
          AmneziaWgFailure(adapter_ready, false, 120, 130, true) != Failure::kAwgAdapterPending,
        "an engine still waiting for its adapter is reported as pending, not as broken");
    Check(ReadEngineRecord("READY 42", &state) && ReadEngineRecord("STATS 0 0 0", &state) &&
          AmneziaWgFailure(state, false, 120, 130) == Failure::kHandshakeFailure &&
          ReadEngineRecord("STATS 119 10 5", &state) &&
          AmneziaWgFailure(state, false, 120, 130) == Failure::kHandshakeFailure &&
          ReadEngineRecord("STATS 123 10 5", &state) &&
          AmneziaWgFailure(state, false, 120, 130) == Failure::kAwgProbe &&
          std::string_view(AmneziaWgFailureStage(Failure::kAwgProbe)) == "network_check",
        "a successful handshake separates the probe timeout from a handshake timeout");
    Check(ReadEngineRecord("ERROR outer_route", &state) &&
          AmneziaWgFailure(state, false, 120, 130) == Failure::kAwgOuterRoute,
        "a terminal route failure wins over the pending probe");
    State no_traffic;
    Check(ReadEngineRecord("READY 42", &no_traffic) &&
          ReadEngineRecord("STATS 123 10 5", &no_traffic) && ReadEngineRecord("PROBE", &no_traffic) &&
          AmneziaWgFailure(no_traffic, false, 120, 130) == Failure::kAwgCounters,
        "a probe without counter progress fails the final data-plane checks");
  }

  // Only the dedicated tunnel service host (fuzevpn-tunnel.exe) loads
  // tunnel.dll, through wireguard_tunnel_host.h. The loader keeps process-wide
  // state, so its policy is exercised last.
  fixture::Reset(); fixture::load_failed = true;
  Check(fuzevpn_tunnel_host::LoadTunnelService() == nullptr && fixture::tunnel_loads == 1 &&
      fixture::pins == 0, "failed tunnel runtime load must expose no entry point");
  fixture::load_failed = false; fixture::export_missing = true;
  Check(fuzevpn_tunnel_host::LoadTunnelService() == nullptr && fixture::tunnel_loads == 2 &&
      fixture::pins == 1, "failed tunnel runtime load must be retried, not cached");
  Check(fixture::pin_flags == static_cast<DWORD>(
          GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) &&
      fixture::pin_address == reinterpret_cast<LPCWSTR>(fixture::kTunnelModule) &&
      fixture::pin_event < fixture::export_event,
      "Go runtime must be pinned from its module base before any export lookup");
  fixture::export_missing = false;
  Check(fuzevpn_tunnel_host::LoadTunnelService() == IdentityTunnelService &&
      fixture::tunnel_loads == 2 && fixture::pins == 1,
      "pinned tunnel runtime must be reused, never loaded twice");
  // The broker's own service entry point never maps tunnel.dll (CET).
  Check(!RunWireGuardServiceCommandIfRequested().has_value() && fixture::tunnel_loads == 2,
      "the broker executable must not host the Go tunnel runtime");
  Check(fixture::tunnel_frees == 0 && fixture::keypair_exports == 0,
      "Go tunnel runtime must never be freed, even with a missing export");
  std::cout << "Real WireGuard local identity regression: " << fixture::failures << " failures\n";
  return fixture::failures == 0 ? 0 : 1;
}
