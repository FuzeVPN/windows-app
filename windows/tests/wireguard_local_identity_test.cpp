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
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include "network_protection.h"
#include "protected_store.h"
#include "privileged_runtime.h"
#include "stealth_profile.h"
#include "wireguard_driver_status.h"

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
// The status the protected store reports for one value, instead of reading it.
std::map<std::string, ProtectedValueReadStatus> read_status;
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
// A connection attempt persists no account: its record reads as the account
// of the reading process, the service's own once installed.
bool amneziawg_attempt_pending = false;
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
// Only the reconnect requests of this file may declare an AmneziaWG endpoint.
bool amneziawg_flow = false;
std::vector<NetworkProtectionOptions> prepared_options;
// The driver of a started Stealth attempt: it authenticates only once the
// relay admits its port. Null when no driver answers.
HANDLE relay_admitted = nullptr;
int driver_reads = 0;
// A whole connection against a scripted machine: an SCM that follows the
// calls it receives, and a clock that every reading of a starting service
// moves forward.
constexpr wchar_t kOwnCommand[] =
    L"\"C:\\FuzeVPN\\fuzevpn-tunnel.exe\" --fuzevpn-wireguard-service \"C:\\Runtime\\FuzeVPN.conf\"";
std::wstring service_command = kOwnCommand;  // empty: Windows refuses to read it
std::wstring service_display_name;
bool live_scm = false, apply_cancels = true, replace_succeeds = false;
bool promote_succeeds = false, attach_succeeds = false;
std::deque<DWORD> start_states;
std::atomic<std::uint64_t> clock_offset = 0;
std::uint64_t pending_step = 0;
// A service marked for deletion stays as long as a handle to it is open: ours,
// or that of another program, which notices after a while (or never, at 0).
bool deleted_record = false;
int other_holder_openings = 0, open_services = 0, deleted_refusals = 0;
int created = 0, configured = 0, started = 0, deleted = 0;
std::string protection_phase;
// An AmneziaWG engine that was killed but that Windows does not release, and
// waits cut short for a fixture that never answers them.
bool engine_held = false, short_waits = false;
// Why Windows refuses to kill the engine, and how much later each reading of
// the clock is.
DWORD kill_error = ERROR_SUCCESS;
std::uint64_t tick_step = 0;
bool confirm_succeeds = false;
int firewall_cleanups = 0;
bool firewall_ready = true;
// The interface of the route towards the server (none without a type), and
// whether the policy of an established tunnel cuts what carries it.
MIB_IF_ROW2 outer_interface{};
bool outer_cut = false;
std::uint64_t unanswered_step = 0;
// The preparation of an AmneziaWG attempt cancels it, so that no engine is
// started, and may find a kill-switch block already in place.
bool amneziawg_prepare_cancels = false, block_in_place = false;
int amneziawg_prepares = 0;
// An OpenVPN engine left running by a tunnel that was lost, and the policy it
// may still hold.
bool openvpn_runs = false, openvpn_stop_fails = false;
NetworkProtectionStatus openvpn_policy;
int openvpn_stops = 0, openvpn_releases = 0;
// What the state repeats of the ranges without a route.
std::optional<std::vector<fuzevpn::IpPrefix>> unrouted;
std::string openvpn_stopped_under;
void Reset() {
  store.clear(); failed_reads.clear(); read_status.clear(); runtime = {false};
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
  amneziawg_attempt_pending = false;
  last_state = SERVICE_STOPPED;
  releases = stop_requests = refused_stops = 0;
  stop_requested_in = 0;
  connect_flow = prepare_succeeds = false; apply_succeeds = true;
  resolved_addresses.clear(); applied_endpoints.clear();
  resolutions = applies = diagnostics = applies_after_prepare = 0;
  relay_declarations = relay_withdrawals = 0;
  amneziawg_flow = false;
  prepared_options.clear();
  relay_admitted = nullptr;
  driver_reads = 0;
  service_command = kOwnCommand;
  service_display_name.clear();
  live_scm = replace_succeeds = promote_succeeds = attach_succeeds = false;
  engine_held = short_waits = false;
  kill_error = ERROR_SUCCESS;
  tick_step = unanswered_step = 0;
  confirm_succeeds = outer_cut = false;
  firewall_cleanups = 0;
  firewall_ready = true;
  outer_interface = {};
  apply_cancels = true;
  start_states.clear();
  clock_offset = pending_step = 0;
  deleted_record = false;
  other_holder_openings = open_services = deleted_refusals = 0;
  created = configured = started = deleted = 0;
  protection_phase.clear();
  amneziawg_prepare_cancels = block_in_place = false;
  amneziawg_prepares = 0;
  openvpn_runs = openvpn_stop_fails = false;
  openvpn_policy = {};
  openvpn_stops = openvpn_releases = 0;
  openvpn_stopped_under.clear();
  unrouted.reset();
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
  // Windows lets every interactive user read the state and the configuration.
  const bool passive = (access & ~static_cast<DWORD>(SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)) == 0;
  if (!passive) ++fixture::privileged_scm;
  if (fixture::deleted_refusals != 0) {
    fixture::clock_offset += 1000;
    if (fixture::open_services == 0 && fixture::other_holder_openings > 0 &&
        --fixture::other_holder_openings == 0) fixture::deleted_record = fixture::service_present = false;
  }
  if (!fixture::service_present) { SetLastError(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr; }
  if ((!passive && !fixture::scm_full_access) || fixture::query_denied) {
    SetLastError(ERROR_ACCESS_DENIED); return nullptr;
  }
  ++fixture::open_services;
  return reinterpret_cast<SC_HANDLE>(2);
}
// Opening such a service succeeds; only the next command says so.
bool RefuseDeletedService() {
  if (!fixture::deleted_record) return false;
  ++fixture::deleted_refusals;
  SetLastError(ERROR_SERVICE_MARKED_FOR_DELETE);
  return true;
}
SC_HANDLE WINAPI IdentityCreateServiceW(SC_HANDLE, LPCWSTR, LPCWSTR display_name, DWORD, DWORD, DWORD, DWORD, LPCWSTR command,
                                        LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR) {
  fixture::Check(fixture::live_scm, "a service was created outside a scripted connection");
  if (fixture::service_present) {
    if (!RefuseDeletedService()) SetLastError(ERROR_SERVICE_EXISTS);
    return nullptr;
  }
  fixture::service_present = true;
  fixture::service_command = command;
  fixture::service_display_name = display_name;
  fixture::tunnel_states = {SERVICE_STOPPED};
  ++fixture::created;
  ++fixture::open_services;
  return reinterpret_cast<SC_HANDLE>(2);
}
BOOL WINAPI IdentityChangeServiceConfigW(SC_HANDLE, DWORD, DWORD, DWORD, LPCWSTR command, LPCWSTR, LPDWORD,
                                         LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR display_name) {
  fixture::Check(fixture::live_scm, "a service was configured outside a scripted connection");
  if (RefuseDeletedService()) return FALSE;
  fixture::service_command = command;
  fixture::service_display_name = display_name;
  ++fixture::configured;
  return TRUE;
}
BOOL WINAPI IdentityChangeServiceConfig2W(SC_HANDLE, DWORD, LPVOID) { return !RefuseDeletedService(); }
BOOL WINAPI IdentityStartServiceW(SC_HANDLE, DWORD, LPCWSTR*) {
  fixture::Check(fixture::live_scm, "a service was started outside a scripted connection");
  if (RefuseDeletedService()) return FALSE;
  ++fixture::started;
  fixture::tunnel_states = fixture::start_states;
  return TRUE;
}
BOOL WINAPI IdentityDeleteService(SC_HANDLE) {
  ++fixture::deleted;
  if (RefuseDeletedService()) return FALSE;
  fixture::service_present = false;
  return TRUE;
}
BOOL WINAPI IdentityQueryServiceConfigW(SC_HANDLE, LPQUERY_SERVICE_CONFIGW config, DWORD size, LPDWORD needed) {
  const auto& command = fixture::service_command;
  if (command.empty()) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  *needed = static_cast<DWORD>(sizeof(*config) + (command.size() + 1) * sizeof(wchar_t));
  if (size < *needed) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
  *config = {};
  config->lpBinaryPathName = reinterpret_cast<LPWSTR>(config + 1);
  std::memcpy(config->lpBinaryPathName, command.c_str(), (command.size() + 1) * sizeof(wchar_t));
  return TRUE;
}
ULONGLONG WINAPI IdentityGetTickCount64() {
  return GetTickCount64() + (fixture::clock_offset += fixture::tick_step);
}
constexpr std::uint64_t kEngineLuid = 77;
NETIO_STATUS WINAPI IdentityConvertInterfaceAliasToLuid(const WCHAR* alias, PNET_LUID luid) {
  if (!fixture::amneziawg_flow || std::wstring_view(alias) != L"FuzeAWG") return ERROR_INVALID_PARAMETER;
  luid->Value = kEngineLuid;
  return NO_ERROR;
}
NETIO_STATUS WINAPI IdentityGetBestRoute2(NET_LUID*, NET_IFINDEX, const SOCKADDR_INET*, const SOCKADDR_INET*, ULONG,
                                          PMIB_IPFORWARD_ROW2 route, SOCKADDR_INET*) {
  *route = {};
  route->InterfaceLuid.Value = 5;
  return fixture::outer_interface.Type ? NO_ERROR : ERROR_NOT_FOUND;
}
NETIO_STATUS WINAPI IdentityGetIfEntry2(PMIB_IF_ROW2 row) {
  if (row->InterfaceLuid.Value != 5) return ERROR_FILE_NOT_FOUND;
  *row = fixture::outer_interface;
  return NO_ERROR;
}
BOOL WINAPI IdentityQueryServiceStatus(SC_HANDLE, LPSERVICE_STATUS status) {
  status->dwCurrentState = fixture::tunnel_states.front();
  if (status->dwCurrentState == SERVICE_START_PENDING) fixture::clock_offset += fixture::pending_step;
  fixture::last_state = status->dwCurrentState;
  if (fixture::tunnel_states.size() > 1) fixture::tunnel_states.pop_front();
  return TRUE;
}
BOOL WINAPI IdentityCloseServiceHandle(SC_HANDLE handle) {
  if (handle == reinterpret_cast<SC_HANDLE>(2)) --fixture::open_services;
  return TRUE;
}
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
  if (fixture::live_scm) fixture::tunnel_states = {SERVICE_STOPPED};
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
constexpr WORD kDriverPort = 51234;
void* WINAPI IdentityOpenAdapter(LPCWSTR) { return &fixture::driver_reads; }
void WINAPI IdentityCloseAdapter(void*) {}
void WINAPI IdentityGetAdapterLuid(void*, std::uint64_t* luid) { *luid = 77; }
BOOL WINAPI IdentityGetAdapterState(void*, int* state) { *state = 1; return TRUE; }
BOOL WINAPI IdentityGetConfiguration(void*, fuzevpn::wireguard_abi::Interface* iface, DWORD* size) {
  using namespace fuzevpn::wireguard_abi;
  *size = sizeof(Interface) + sizeof(Peer);
  iface->peers_count = 1;
  iface->listen_port = kDriverPort;
  auto* peer = reinterpret_cast<Peer*>(iface + 1);
  std::memcpy(peer->public_key, fixture::kExpectedPublic.data(), fixture::kExpectedPublic.size());
  if (WaitForSingleObject(fixture::relay_admitted, 0) == WAIT_OBJECT_0) {
    peer->last_handshake = 1;
    if (fixture::outer_cut && fixture::protection_phase == "tunnel") fixture::clock_offset += 1000;
    else ++fixture::driver_reads;
    peer->rx_bytes = static_cast<DWORD64>(fixture::driver_reads);
  } else {
    fixture::clock_offset += fixture::unanswered_step;
  }
  return TRUE;
}
FARPROC WINAPI IdentityGetProcAddress(HMODULE, LPCSTR name) {
  // A Go-hosted key generator must never be requested again.
  if (std::strcmp(name, "WireGuardGenerateKeypair") == 0) ++fixture::keypair_exports;
  if (std::strcmp(name, "WireGuardTunnelService") == 0) {
    fixture::export_event = ++fixture::events;
    if (!fixture::export_missing) return reinterpret_cast<FARPROC>(IdentityTunnelService);
  }
  if (fixture::relay_admitted) {
    if (std::strcmp(name, "WireGuardOpenAdapter") == 0) return reinterpret_cast<FARPROC>(IdentityOpenAdapter);
    if (std::strcmp(name, "WireGuardCloseAdapter") == 0) return reinterpret_cast<FARPROC>(IdentityCloseAdapter);
    if (std::strcmp(name, "WireGuardGetAdapterLUID") == 0) return reinterpret_cast<FARPROC>(IdentityGetAdapterLuid);
    if (std::strcmp(name, "WireGuardGetAdapterState") == 0)
      return reinterpret_cast<FARPROC>(IdentityGetAdapterState);
    if (std::strcmp(name, "WireGuardGetConfiguration") == 0)
      return reinterpret_cast<FARPROC>(IdentityGetConfiguration);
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
// Keeps RemoveRestrictedConfiguration away from the machine's ProgramData. The
// interrupted write alone uses a private folder of the temporary directory.
std::filesystem::path sandbox_program_data;
HRESULT WINAPI IdentitySHGetKnownFolderPath(REFKNOWNFOLDERID, DWORD, HANDLE, PWSTR* path) {
  *path = nullptr;
  if (sandbox_program_data.empty()) return E_ACCESSDENIED;
  const std::wstring text = sandbox_program_data.wstring();
  *path = static_cast<PWSTR>(CoTaskMemAlloc((text.size() + 1) * sizeof(wchar_t)));
  if (*path == nullptr) return E_OUTOFMEMORY;
  wcscpy_s(*path, text.size() + 1, text.c_str());
  return S_OK;
}
// This unelevated test cannot create SYSTEM-owned folders: the objects of the
// sandbox report the production owner and protected DACL.
DWORD WINAPI IdentityGetSecurityInfo(HANDLE handle, SE_OBJECT_TYPE type, SECURITY_INFORMATION wanted,
                                     PSID* owner, PSID* group, PACL* dacl, PACL* sacl,
                                     PSECURITY_DESCRIPTOR* descriptor) {
  if (sandbox_program_data.empty())
    return GetSecurityInfo(handle, type, wanted, owner, group, dacl, sacl, descriptor);
  return ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, descriptor, nullptr)
      ? ERROR_SUCCESS : GetLastError();
}
// In the sandbox, the engine stops right before the rename.
std::filesystem::path interrupted_write;
std::uint64_t interrupted_size = 0;
BOOL WINAPI IdentityMoveFileExW(LPCWSTR from, LPCWSTR to, DWORD flags) {
  if (sandbox_program_data.empty()) return MoveFileExW(from, to, flags);
  if (fixture::replace_succeeds) return TRUE;
  interrupted_write = from;
  WIN32_FILE_ATTRIBUTE_DATA data{};
  if (GetFileAttributesExW(from, GetFileExInfoStandard, &data)) interrupted_size = data.nFileSizeLow;
  SetLastError(ERROR_ACCESS_DENIED);
  return FALSE;
}

#include "../runner/split_tunnel_domains.h"
// Identity paths never reach a promoted tunnel: the domain resolver, which
// changes NRPT and routes, stays inert in this executable.
namespace fuzevpn {
bool AttachSplitTunnelDomains(const SplitTunnelDomainSession&, SplitTunnelDomainFailure*) {
  return fixture::attach_succeeds;
}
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

// The engine of this test is a copy of itself, never announced to the
// firewall. It can outlive its kill, as on a slow machine.
#include "../runner/amneziawg_firewall.h"
namespace fuzevpn_awg {
bool IdentityAddInboundBlockRule(const std::filesystem::path&) { return true; }
bool IdentityRemoveInboundBlockRule() {
  ++fixture::firewall_cleanups;
  return fixture::firewall_ready;
}
}  // namespace fuzevpn_awg
BOOL WINAPI IdentityTerminateProcess(HANDLE process, UINT code) {
  if (fixture::kill_error != ERROR_SUCCESS) { SetLastError(fixture::kill_error); return FALSE; }
  return fixture::engine_held ? TRUE : TerminateProcess(process, code);
}
DWORD WINAPI IdentityWaitForSingleObject(HANDLE handle, DWORD milliseconds) {
  return WaitForSingleObject(handle, fixture::short_waits ? std::min<DWORD>(milliseconds, 200) : milliseconds);
}
// The broker's own path, or the one a test gives it. Windows cuts a path that
// does not fit, and returns the size it was given.
namespace fixture { std::wstring broker_image; }
DWORD WINAPI IdentityGetModuleFileNameW(HMODULE module, LPWSTR path, DWORD size) {
  const auto& image = fixture::broker_image;
  if (module || image.empty()) return GetModuleFileNameW(module, path, size);
  const auto length = std::min<size_t>(image.size(), size - 1);
  std::copy_n(image.c_str(), length, path);
  path[length] = L'\0';
  return static_cast<DWORD>(std::min<size_t>(image.size(), size));
}

#define AddInboundBlockRule IdentityAddInboundBlockRule
#define RemoveInboundBlockRule IdentityRemoveInboundBlockRule
#define TerminateProcess IdentityTerminateProcess
#define WaitForSingleObject IdentityWaitForSingleObject
#define GetTickCount64 IdentityGetTickCount64
#define ConvertInterfaceAliasToLuid IdentityConvertInterfaceAliasToLuid
#define GetBestRoute2 IdentityGetBestRoute2
#define GetIfEntry2 IdentityGetIfEntry2
#define OpenSCManagerW IdentityOpenSCManagerW
#define OpenServiceW IdentityOpenServiceW
#define CreateServiceW IdentityCreateServiceW
#define ChangeServiceConfigW IdentityChangeServiceConfigW
#define ChangeServiceConfig2W IdentityChangeServiceConfig2W
#define StartServiceW IdentityStartServiceW
#define DeleteService IdentityDeleteService
#define QueryServiceConfigW IdentityQueryServiceConfigW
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
#define GetSecurityInfo IdentityGetSecurityInfo
#define MoveFileExW IdentityMoveFileExW
#define GetModuleFileNameW IdentityGetModuleFileNameW
#include "../runner/wireguard_tunnel.cpp"
#undef GetSecurityInfo
#undef MoveFileExW
#undef GetModuleFileNameW
#undef AddInboundBlockRule
#undef RemoveInboundBlockRule
#undef TerminateProcess
#undef WaitForSingleObject
#undef GetTickCount64
#undef ConvertInterfaceAliasToLuid
#undef GetBestRoute2
#undef GetIfEntry2
#undef OpenSCManagerW
#undef OpenServiceW
#undef CreateServiceW
#undef ChangeServiceConfigW
#undef ChangeServiceConfig2W
#undef StartServiceW
#undef DeleteService
#undef QueryServiceConfigW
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
  if (const auto status = fixture::read_status.find(key); status != fixture::read_status.end())
    return status->second;
  const auto found = fixture::store.find(key);
  if (found == fixture::store.end()) return ProtectedValueReadStatus::not_found;
  *value = found->second; return ProtectedValueReadStatus::found;
}
bool WriteProtectedValue(const std::string& key, const std::string& value) {
  ++fixture::writes;
  if (fixture::write_fail_at == fixture::writes) return false;
  fixture::read_status.erase(key);  // a new file replaces the unreadable one
  fixture::store[key] = value; return true;
}
bool DeleteProtectedValue(const std::string& key) {
  ++fixture::deletes;
  if (fixture::delete_failed) return false;
  fixture::read_status.erase(key);
  fixture::store.erase(key); return true;
}
bool DisableNetworkProtection(NetworkProtectionOwner owner) {
  if (owner == NetworkProtectionOwner::open_vpn) {
    ++fixture::openvpn_releases;
    fixture::openvpn_policy = {};
    return true;
  }
  ++fixture::wfp; ++fixture::releases;
  fixture::protection_phase.clear();
  if (fixture::privileged) { fixture::protection_active = false; return true; }
  fixture::Check(!CanManageNetworkProtection(), "regression proof must remain an ordinary UI runtime");
  return false;
}
bool PrepareNetworkProtection(NetworkProtectionOwner, const NetworkProtectionOptions& options) {
  ++fixture::wfp;
  fixture::prepared_options.push_back(options);
  if (options.stealth) {
    fixture::Check(fixture::relay_declarations == 1, "stealth must declare exactly one relay before preparation");
    // Cancel here: this fixture must never launch a real helper or start SCM.
    fuzevpn_cancel::ConnectCancellation::Instance().Request();
  }
  if (options.amneziawg) {
    ++fixture::amneziawg_prepares;
    if (fixture::amneziawg_prepare_cancels) fuzevpn_cancel::ConnectCancellation::Instance().Request();
  }
  if (!fixture::prepare_succeeds) return false;
  fixture::protection_active = true;
  fixture::protection_phase = "prepared";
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
  if (fixture::apply_cancels) fuzevpn_cancel::ConnectCancellation::Instance().Request();
  return true;
}
// Outside a scripted connection, preparation fails above or the connect is
// cancelled before any candidate starts, so a call is a fixture bug: refuse
// it, fail-closed.
bool PromoteNetworkProtection(NetworkProtectionOwner, std::uint64_t,
                              const NetworkProtectionOptions&) {
  ++fixture::wfp;
  if (fixture::promote_succeeds) { fixture::protection_phase = "tunnel"; return true; }
  fixture::Check(false, "promotion reached although protection was never prepared");
  return false;
}
bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner,
                                             const std::vector<std::string>&, bool) {
  fixture::Check(fixture::amneziawg_flow, "legacy identity fixtures cannot declare an AmneziaWG endpoint");
  return fixture::amneziawg_flow;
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
bool ConfirmAmneziaWgNetworkProtection(std::uint64_t luid) {
  if (fixture::confirm_succeeds) return luid == kEngineLuid;
  fixture::Check(false, "legacy identity fixtures cannot qualify an AmneziaWG connection");
  return false;
}
bool IsAmneziaWgNetworkProtection() { return !fixture::amneziawg_protection_owner.empty(); }
bool IsStealthNetworkProtection() { return false; }
bool IsRetainedNetworkProtectionUnowned() { return false; }
fuzevpn::SplitAppsState GetSplitTunnelAppsState() { return fuzevpn::SplitAppsState::none; }
void SetSplitTunnelUnroutedRanges(NetworkProtectionOwner owner, std::vector<fuzevpn::IpPrefix> ranges) {
  fixture::Check(owner == NetworkProtectionOwner::wire_guard && fixture::protection_phase == "tunnel",
                 "ranges without a route recorded for no WireGuard tunnel");
  fixture::unrouted = std::move(ranges);
}
PersistedNetworkProtection ReadPersistedNetworkProtection(NetworkProtectionOwner*, bool*, std::string* user) {
  if (!IsAmneziaWgNetworkProtection()) return PersistedNetworkProtection::absent;
  if (user) *user = fixture::amneziawg_attempt_pending ? "service-account" : fixture::amneziawg_protection_owner;
  return PersistedNetworkProtection::present;
}
bool IsNetworkProtectionUser(const std::string& user) {
  return !user.empty() && user == fixture::amneziawg_protection_owner;
}
bool IsOpenVpnTunnelStopped() { return !fixture::openvpn_runs; }
bool StopOpenVpnEngine() {
  if (!fixture::openvpn_runs) return true;
  ++fixture::openvpn_stops;
  fixture::openvpn_stopped_under = fixture::protection_phase;
  fixture::Check(fixture::started == 0, "the OpenVPN engine must be stopped before the new tunnel starts");
  if (fixture::openvpn_stop_fails) return false;
  fixture::openvpn_runs = false;
  return true;
}
bool IsNetworkProtectionActive(NetworkProtectionOwner) {
  ++fixture::wfp; return fixture::privileged && fixture::protection_active;
}
bool IsNetworkProtectionStateKnown() {
  ++fixture::wfp; return !fixture::privileged || fixture::protection_known;
}
bool IsTunnelNetworkProtectionActive(NetworkProtectionOwner) { ++fixture::wfp; return false; }
NetworkProtectionStatus GetNetworkProtectionStatus(NetworkProtectionOwner owner) {
  if (owner == NetworkProtectionOwner::open_vpn) return fixture::openvpn_policy;
  ++fixture::wfp;
  if (fixture::block_in_place) return {true, true, NetworkProtectionStatus::Phase::prepared};
  return {};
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

// The reply of the service: "" on success, else its error code, followed by
// the stage it carries.
struct RecordedReply final : flutter::MethodResult<flutter::EncodableValue> {
  using Value = flutter::EncodableValue;
  std::string text;
  void SuccessInternal(const Value*) override {}
  void ErrorInternal(const std::string& code, const std::string&, const Value* details) override {
    text = code;
    const auto* map = details ? std::get_if<flutter::EncodableMap>(details) : nullptr;
    const auto stage = map ? map->find(Value("stage")) : flutter::EncodableMap::const_iterator{};
    if (map && stage != map->end()) text += "/" + std::get<std::string>(stage->second);
  }
  void NotImplementedInternal() override { text = "not_implemented"; }
};
std::string PrivilegedReply(const char* method, flutter::EncodableMap arguments) {
  RecordedReply reply;
  HandleWireGuardPrivilegedCall({method, std::make_unique<flutter::EncodableValue>(std::move(arguments))}, &reply);
  return reply.text;
}

// AUDIT8516-273: an AmneziaWG key that can never be read again must be told
// from a passing read failure, and the new identity then offered must replace
// it. A key that may still be readable is never erased.
void TestAmneziaWgUnreadableIdentity() {
  using fixture::Check;
  using Status = ProtectedValueReadStatus;
  using Value = flutter::EncodableValue;
  const flutter::EncodableMap account{{Value("accountId"), Value("account-a")}};
  struct Damage { Status status; const char* record; bool lost; };
  for (const auto& damage : {Damage{Status::corrupt, nullptr, true}, Damage{Status::decryption_failed, nullptr, true},
                             Damage{Status::found, "no delimiter", true}, Damage{Status::found, "\nkey", true},
                             Damage{Status::found, "account-a\nnot a key", true},
                             Damage{Status::access_denied, nullptr, false}, Damage{Status::io_error, nullptr, false}}) {
    fixture::Reset(); fixture::SetPrivileged();
    fixture::store[kAmneziaWgIdentityStoreKey] = damage.record ? damage.record : "unreadable";
    fixture::store[kAmneziaWgProfileStoreKey] = "profile";
    if (!damage.record) fixture::read_status[kAmneziaWgIdentityStoreKey] = damage.status;
    const auto before = fixture::store;
    Check(PrivilegedReply("getOrCreateAmneziaWgPublicKey", account) ==
              (damage.lost ? "key_unavailable" : "storage_failure") && fixture::store == before,
          "AUDIT8516-273 a lost AmneziaWG key must be told from a passing read failure, and neither erased");
    const auto reset = PrivilegedReply("resetAmneziaWgIdentity", account);
    if (!damage.lost) {
      Check(reset == "storage_failure" && fixture::store == before,
            "AUDIT8516-273 a key that may still be readable must not be erased");
      continue;
    }
    Check(reset.empty() && fixture::store.empty() &&
              PrivilegedReply("getOrCreateAmneziaWgPublicKey", account).empty() &&
              fixture::store.count(kAmneziaWgIdentityStoreKey) == 1,
          "AUDIT8516-273 a new AmneziaWG identity must replace a lost one");
  }
  fixture::Reset(); fixture::SetPrivileged(); fixture::write_fail_at = 1;
  Check(PrivilegedReply("getOrCreateAmneziaWgPublicKey", account) == "storage_failure",
        "AUDIT8516-273 a key that could not be stored is not a lost one");
  fixture::Reset();
}

// AUDIT151-77: an identity that can never be read again (damaged file, lost
// DPAPI key) reaches the interface as key_unavailable, the only code for which
// it offers a new identity. A passing failure keeps storage_failure. Neither
// erases anything by itself.
void TestUnreadableIdentity() {
  using fixture::Check;
  using Status = ProtectedValueReadStatus;
  struct Damage { Status status; bool lost; };
  for (const auto& damage : {Damage{Status::corrupt, true}, Damage{Status::decryption_failed, true},
                             Damage{Status::found, true},  // readable, but its content is invalid
                             Damage{Status::access_denied, false}, Damage{Status::io_error, false}}) {
    const std::string expected = damage.lost ? "key_unavailable" : "storage_failure";
    for (const auto* key : {kPrivateKeyStoreKey, kPublicKeyStoreKey, kAccountBindingStoreKey}) {
      const auto seed = [&] {
        fixture::Reset(); SeedIdentity("account-a");
        if (damage.status == Status::found) fixture::store[key] = "";
        else fixture::read_status[key] = damage.status;
      };
      // Account sign-in, in the ordinary UI process, no service running.
      seed();
      auto before = fixture::store;
      TunnelFailure failure = TunnelFailure::kNone;
      Check(PrepareLocalIdentityForAccount("account-a", &failure) == LocalIdentityPreparation::failed &&
            expected == PublicFailure(failure).first,
          "AUDIT151-77 sign-in must tell a lost identity from a passing read failure");
      Check(fixture::store == before && fixture::deletes == 0 && fixture::writes == 0,
          "AUDIT151-77 sign-in must keep the unreadable identity for an explicit replacement");
      fixture::CheckLocalOnly();
      // VPN connection, in the service, protection already prepared.
      seed(); fixture::SetPrivileged(); fixture::protection_active = true;
      before = fixture::store;
      failure = TunnelFailure::kNone;
      std::string public_key;
      Check(!GetOrCreatePublicKey("account-a", &public_key, &failure, false) &&
            expected == PublicFailure(failure).first,
          "AUDIT151-77 a connection must tell a lost identity from a passing read failure");
      Check(fixture::store == before && fixture::deletes == 0 && fixture::writes == 0 &&
            fixture::releases == 0,
          "AUDIT151-77 a connection must keep the unreadable identity and the protection");
      if (!damage.lost) continue;
      // The two replacements the interface then offers.
      failure = TunnelFailure::kNone;
      Check(RecreateIdentityForAccount("account-a", &failure) &&
            GetOrCreatePublicKey("account-a", &public_key, &failure, false) &&
            fixture::store[kAccountBindingStoreKey] == "account-a" && fixture::releases == 0,
          "AUDIT151-77 a new identity for the connection must repair a lost one");
      seed(); failure = TunnelFailure::kNone;
      Check(ResetLocalIdentity(&failure) == LocalIdentityPreparation::ready &&
            PrepareLocalIdentityForAccount("account-a", &failure) == LocalIdentityPreparation::ready &&
            fixture::store.size() == 3,
          "AUDIT151-77 a new identity at sign-in must repair a lost one");
      fixture::CheckLocalOnly();
    }
  }
  // One value lost while another cannot be read now: only a retry can tell.
  fixture::Reset(); SeedIdentity("account-a");
  fixture::read_status[kPrivateKeyStoreKey] = Status::corrupt;
  fixture::read_status[kPublicKeyStoreKey] = Status::io_error;
  TunnelFailure failure = TunnelFailure::kNone;
  Check(PrepareLocalIdentityForAccount("account-a", &failure) == LocalIdentityPreparation::failed &&
      failure == TunnelFailure::kStorageFailure, "AUDIT151-77 a passing read failure must be retried first");
  fixture::Reset();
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

  // AUDIT8516-272: with split tunneling, a wide tunnel address would pull
  // addresses into the tunnel that its AllowedIPs then drop.
  for (const char* mode : {"off", "exclude", "include"}) {
    auto split = ipv4;
    Check(fuzevpn::DecodeSplitTunnelPolicy(mode, {"203.0.113.0/24"}, false, &split.protection.split),
        "split policy fixture");
    for (const char* address : {"10.66.0.2/1", "10.66.0.2/0", "10.66.0.2/24", "10.66.0.2/32"}) {
      split.address = address;
      split.addresses = {address};
      const bool wide = std::string(address).size() < std::string("10.66.0.2/24").size();
      Check(IsValidConfiguration(split, private_key) == (!wide || !split.protection.split.active()),
          "AUDIT8516-272: only a split tunnel refuses a tunnel address wider than its private range");
    }
  }

  // L-Secrets: the private key is written once into a buffer that never grows.
  auto routed = ipv4;
  routed.dns = {"10.66.0.1", "10.66.0.53", "10.66.0.54", "10.66.0.55",
                "10.66.0.56", "10.66.0.57", "10.66.0.58", "10.66.0.59"};
  std::string config = ToWgQuickConfiguration(routed, private_key);
  const std::string head = "[Interface]\nPrivateKey = " + private_key + "\nAddress = 10.66.0.2/32\n";
  Check(config.rfind(head, 0) == 0 && config.find(private_key, head.size()) == std::string::npos &&
      config.find("\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1, 10.66.0.1/32, 10.66.0.53/32, 10.66.0.54/32, "
                  "10.66.0.55/32, 10.66.0.56/32, 10.66.0.57/32, 10.66.0.58/32, 10.66.0.59/32\n"
                  "PersistentKeepalive = 25\n") !=
          std::string::npos &&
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
        config.find("\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1, 10.66.0.1/32\n") != std::string::npos &&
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

// AUDIT151-22: a crash or a power cut between the write and the rename of
// FuzeVPN.conf leaves its temporary file, with the private key. The cleanups
// of the engine, the one at its start included, must remove it.
void TestInterruptedConfiguration() {
  using fixture::Check;
  namespace fs = std::filesystem;
  std::error_code ignored;
  wchar_t temp[MAX_PATH + 1]{}, full[MAX_PATH + 1]{};
  if (!GetTempPathW(MAX_PATH, temp) || !GetLongPathNameW(temp, full, MAX_PATH)) {
    Check(false, "temporary directory unavailable");
    return;
  }
  const fs::path sandbox = fs::path(full) /
      (L"fuzevpn-wg-interrupted-" + std::to_wstring(GetCurrentProcessId()));
  const auto folder = sandbox / L"FuzeVPN" / L"Runtime" / L"WireGuard";
  fs::remove_all(sandbox, ignored);
  Check(fs::create_directories(folder, ignored), "the sandbox cannot be created");
  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  sandbox_program_data = sandbox;

  const std::string secret = "[Interface]\nPrivateKey = synthetic\n";
  fuzevpn_installation::RuntimeStorageFailure storage;
  Check(!fuzevpn_installation::WriteWireGuardConfiguration(secret, &storage) &&
      storage.stage == "wg_storage_config_replace" && interrupted_write.parent_path() == folder &&
      interrupted_size == secret.size(), "the complete temporary file must exist before its rename");
  Check(fs::is_empty(folder, ignored), "a failed write must remove its own temporary file");

  // The same name with another writer. `age` moves its creation into the past.
  const auto name = interrupted_write.filename().wstring();
  const auto write = [&](const std::wstring& writer, bool age) {
    const auto path = folder / (L"FuzeVPN.conf.tmp." + writer + name.substr(name.rfind(L'.')));
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    FILETIME created{};
    // As precise as the creation time of a process, which this follows.
    GetSystemTimePreciseAsFileTime(&created);
    if (age) created.dwHighDateTime -= 200000;  // more than two years
    Check(file != INVALID_HANDLE_VALUE &&
        WriteFile(file, secret.data(), static_cast<DWORD>(secret.size()), &written, nullptr) &&
        written == secret.size() && SetFileTime(file, &created, nullptr, nullptr),
        "an abandoned file cannot be prepared");
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return path;
  };
  const std::wstring gone = L"2147483644";  // far above the identifiers Windows gives
  TunnelFailure failure = TunnelFailure::kNone;
  for (const auto& cleanup : std::initializer_list<std::function<bool()>>{
           [&] { return DisconnectTunnel(&failure); }, [&] { return SuspendTunnelForMigration(&failure); },
           [&] { return ResetIdentity(&failure); }, [] { return RemoveRestrictedConfiguration(true); }}) {
    const auto orphan = write(gone, false);
    Check(cleanup() && !fs::exists(orphan, ignored),
        "AUDIT151-22: a cleanup must remove the temporary configuration of a dead engine");
  }

  // Another engine that is still running keeps its file, unless Windows gave
  // its identifier to a process younger than that file.
  STARTUPINFOW startup{sizeof(startup)};
  PROCESS_INFORMATION other{};
  std::wstring self(32768, L'\0');
  self.resize(GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size())));
  std::wstring command = L"\"" + self + L"\"";
  Check(CreateProcessW(self.c_str(), command.data(), nullptr, nullptr, FALSE,
      CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &other) != FALSE,
      "a second process cannot be created");
  const auto current = write(std::to_wstring(other.dwProcessId), false);
  Check(RemoveRestrictedConfiguration() && fs::exists(current, ignored),
      "the temporary configuration of a running engine must be kept");
  fs::remove(current, ignored);
  const auto reused = write(std::to_wstring(other.dwProcessId), true);
  const auto own = write(std::to_wstring(GetCurrentProcessId()), true);
  Check(RemoveRestrictedConfiguration() && !fs::exists(reused, ignored) && !fs::exists(own, ignored),
      "AUDIT151-22: a reused process identifier must not protect an abandoned configuration");
  const auto ended = write(std::to_wstring(other.dwProcessId), false);
  TerminateProcess(other.hProcess, 0);
  WaitForSingleObject(other.hProcess, 5000);
  Check(RemoveRestrictedConfiguration() && !fs::exists(ended, ignored),
      "AUDIT151-22: an ended engine must not protect its configuration");
  CloseHandle(other.hThread);
  CloseHandle(other.hProcess);

  sandbox_program_data.clear();
  fs::remove_all(sandbox, ignored);
  Check(!fs::exists(sandbox, ignored), "the sandbox must be removed");
  fixture::Reset();
}

// Stands for the files installed beside this executable.
struct InstalledFiles {
  std::vector<std::filesystem::path> files;
  std::filesystem::path self;
  explicit InstalledFiles(std::initializer_list<const wchar_t*> names) {
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
    self = path;
    std::error_code ignored;
    for (const auto* name : names) {
      files.push_back(self.parent_path() / name);
      std::filesystem::remove_all(files.back(), ignored);
      std::ofstream file(files.back());
      fixture::Check(file.good(), "a probe file could not be created");
    }
  }
  ~InstalledFiles() {
    std::error_code ignored;
    // A program that has just ended keeps its file for an instant.
    for (const auto& file : files)
      for (int attempt = 0; attempt < 50 && !std::filesystem::remove(file, ignored) && ignored; ++attempt) Sleep(20);
  }
  InstalledFiles(const InstalledFiles&) = delete;
  InstalledFiles& operator=(const InstalledFiles&) = delete;
};

// W-CET: the broker reports a missing or substituted tunnel host as an
// incomplete installation before any filter is prepared, and refuses to run a
// tunnel while the Go runtime is mapped into its own (CET) process. The probe
// host is created beside this test executable and removed again.
void TestTunnelHostPreflight() {
  using fixture::Check;
  const InstalledFiles libraries{L"tunnel.dll", L"wireguard.dll"};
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

  // The longest path Windows gives a program without long paths: 259 characters.
  wchar_t temp[MAX_PATH + 1]{};
  Check(GetTempPathW(MAX_PATH, temp) != 0, "temporary directory unavailable");
  const auto sandbox = std::filesystem::path(temp) / (L"fuzevpn-long-" + std::to_wstring(GetCurrentProcessId()));
  const std::wstring broker_name = L"fuzevpn-service.exe";
  auto folder = sandbox.wstring();
  while (folder.size() + 1 + broker_name.size() < MAX_PATH - 1) {
    const auto missing = MAX_PATH - 1 - (folder.size() + 1 + broker_name.size());
    if (missing == 1) folder += L'x';
    else folder += L'\\' + std::wstring(std::min<size_t>(missing - 1, 60), L'x');
  }
  std::filesystem::create_directories(folder, ignored);
  for (const auto* name : {L"fuzevpn-tunnel.exe", L"tunnel.dll", L"wireguard.dll"})
    Check(std::ofstream(std::filesystem::path(folder) / name).good(), "a probe file could not be created");
  fixture::broker_image = folder + L'\\' + broker_name;
  failure = TunnelFailure::kNone;
  const auto distant = TunnelHostBesideBroker(&failure);
  Check(fixture::broker_image.size() == 259 && distant.has_value() && failure == TunnelFailure::kNone &&
            *distant == std::filesystem::path(folder) / L"fuzevpn-tunnel.exe",
        "the tunnel host is found beside a broker whose path has 259 characters");
  fixture::broker_image.clear();
  std::filesystem::remove_all(sandbox, ignored);

  // The export scan itself: kernel32 has no Go entry point; a null module is
  // not a match.
  Check(!fuzevpn_tunnel_host::ModuleExportsGoTunnelEntry(GetModuleHandleW(L"kernel32.dll")) &&
            !fuzevpn_tunnel_host::ModuleExportsGoTunnelEntry(nullptr),
        "modules without the Go entry point are not reported");
}

flutter::EncodableMap StealthFieldsFixture();

// One direct WireGuard connection, up to its peer, against the scripted
// machine. Reset() returns to a machine where it succeeds.
struct ScriptedConnection {
  InstalledFiles files{L"fuzevpn-tunnel.exe", L"tunnel.dll", L"wireguard.dll"};
  std::filesystem::path sandbox;
  HANDLE answered = CreateEventW(nullptr, TRUE, TRUE, nullptr);
  bool kill_switch = true;
  fuzevpn::SplitTunnelPolicy split;
  std::uint64_t elapsed = 0;

  ScriptedConnection() {
    wchar_t temp[MAX_PATH + 1]{}, full[MAX_PATH + 1]{};
    std::error_code ignored;
    fixture::Check(GetTempPathW(MAX_PATH, temp) && GetLongPathNameW(temp, full, MAX_PATH),
                   "temporary directory unavailable");
    sandbox = std::filesystem::path(full) / (L"fuzevpn-wg-connect-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::remove_all(sandbox, ignored);
    fixture::Check(std::filesystem::create_directories(sandbox / L"FuzeVPN" / L"Runtime" / L"WireGuard", ignored),
                   "the sandbox cannot be created");
    Reset();
  }
  ~ScriptedConnection() {
    std::error_code ignored;
    sandbox_program_data.clear();
    std::filesystem::remove_all(sandbox, ignored);
    if (answered) CloseHandle(answered);
    reconnect_cache.reset();
    active_peer.StopResult(true);
    fixture::Reset();
  }
  void Reset() {
    fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
    sandbox_program_data = sandbox;
    fixture::connect_flow = fixture::prepare_succeeds = fixture::live_scm = fixture::scm_full_access = true;
    fixture::replace_succeeds = fixture::promote_succeeds = fixture::attach_succeeds = true;
    fixture::apply_cancels = false;
    fixture::start_states = {SERVICE_START_PENDING, SERVICE_RUNNING};
    fixture::relay_admitted = answered;
    reconnect_cache.reset();
    active_peer.StopResult(true);
  }
  // Like PrivilegedReply, for a configuration the server has authorized.
  std::string Connect() {
    TunnelConfiguration configuration;
    configuration.address = "10.66.0.2/32";
    configuration.addresses = {configuration.address};
    configuration.dns = {"10.66.0.1"};
    configuration.server_public_key = EncodeKey(fixture::kExpectedPublic);
    configuration.endpoint = "198.51.100.7:51820";
    configuration.allowed_ips = {"0.0.0.0/0"};
    configuration.protection.kill_switch = kill_switch;
    configuration.protection.split = split;
    fuzevpn_installation::RuntimeStorageFailure storage;
    TunnelFailure failure = TunnelFailure::kNone;
    auto& cancellation = fuzevpn_cancel::ConnectCancellation::Instance();
    const auto began = IdentityGetTickCount64();
    cancellation.Begin();
    const bool connected = ConnectTunnel(configuration, &failure, &storage);
    cancellation.End();
    elapsed = IdentityGetTickCount64() - began;
    if (connected) return {};
    RecordedReply reply;
    ReportConnectFailure(&reply, failure, storage);
    return reply.text;
  }
};

const flutter::EncodableMap& ProtectionArguments() {
  using Value = flutter::EncodableValue;
  static const flutter::EncodableMap arguments{
      {Value("killSwitch"), Value(true)}, {Value("dnsProtection"), Value(true)},
      {Value("webRtcProtection"), Value(true)}, {Value("ipv4Only"), Value(false)}};
  return arguments;
}

// AUDIT8516-279: once the tunnel is established, a domain resolver that does
// not start ends the connection. The protection must go back to its prepared
// phase, and the failure must not be blamed on the network protection.
void TestFailedDomainResolver() {
  using fixture::Check;
  ScriptedConnection machine;
  Check(machine.Connect().empty() && fixture::protection_phase == "tunnel" && fixture::created == 1 &&
            fixture::started == 1 && fixture::prepared_options.size() == 1 && reconnect_cache.has_value(),
        "the scripted connection must succeed on a healthy machine");
  machine.Reset();
  fixture::attach_succeeds = false;
  const auto reply = machine.Connect();
  Check(reply == "split_tunnel_domains_failed",
        "AUDIT8516-279 a domain resolver that did not start must be named");
  Check(fixture::protection_phase == "prepared" && fixture::releases == 0 && fixture::stop_requests == 1,
        "AUDIT8516-279 the protection must return to its prepared phase with the tunnel stopped");
}

// AUDIT8516-237: a window that missed the connect reply reads the ranges
// without a route in the state of the tunnel.
void TestUnroutedRangesStayKnown() {
  using fixture::Check;
  ScriptedConnection machine;
  Check(machine.Connect().empty() && fixture::unrouted && fixture::unrouted->empty(),
        "AUDIT8516-237 a tunnel with a route for everything must say so");
  machine.split.mode = fuzevpn::SplitTunnelMode::include;
  machine.split.prefixes = {fuzevpn::MakeIpPrefix("2001:db8::/32"), fuzevpn::MakeIpPrefix("203.0.113.0/24")};
  machine.Reset();
  Check(machine.Connect().empty() && fixture::unrouted && fixture::unrouted->size() == 1 &&
            fixture::unrouted->front().ipv6,
        "AUDIT8516-237 an IPv4 tunnel must leave its included IPv6 ranges in the state");
  machine.Reset();
  fixture::attach_succeeds = false;
  Check(!machine.Connect().empty() && !fixture::unrouted, "AUDIT8516-237 a failed connection must record nothing");
}

// AUDIT8516-275: a tunnel named FuzeVPN in WireGuard for Windows has the same
// service name. It is not ours to stop, reuse or delete.
void TestForeignTunnelService() {
  using fixture::Check;
  ScriptedConnection machine;
  const std::wstring foreign =
      L"\"C:\\Program Files\\WireGuard\\wireguard.exe\" /tunnelservice \"C:\\Data\\FuzeVPN.conf.dpapi\"";
  for (const auto state : {SERVICE_RUNNING, SERVICE_STOPPED}) {
    const auto foreign_tunnel = [&] {
      machine.Reset();
      fixture::service_present = true;
      fixture::service_command = foreign;
      fixture::tunnel_states = {static_cast<DWORD>(state)};
    };
    const auto untouched = [&] {
      return fixture::stop_requests == 0 && fixture::deleted == 0 && fixture::configured == 0 &&
          fixture::started == 0 && fixture::service_present && fixture::service_command == foreign;
    };
    foreign_tunnel();
    Check(machine.Connect() == "tunnel_failure/service_name_in_use" && untouched() && fixture::wfp == 0,
          "AUDIT8516-275 a connection must refuse the service name of another program before any change");
    foreign_tunnel();
    Check(PrivilegedReply("prepareConnection", ProtectionArguments()) == "tunnel_failure/service_name_in_use" &&
              untouched() && fixture::wfp == 0,
          "AUDIT8516-275 the network must not be blocked for a connection that cannot start");
    foreign_tunnel();
    Check(PrivilegedReply("disconnect", {}).empty() && untouched(),
          "AUDIT8516-275 a disconnection must leave the tunnel of another program alone");
    foreign_tunnel();
    RemoveWireGuardTunnelService();
    Check(untouched(), "AUDIT8516-275 the end of the service must keep the tunnel of another program");
    foreign_tunnel();
    Check(IsWireGuardTunnelStopped() == true && !IsWireGuardSessionActive(),
          "AUDIT8516-275 the tunnel of another program is not ours");
  }
  // Unreadable: nothing is concluded, and our own service is still stopped.
  machine.Reset();
  fixture::service_present = true;
  fixture::service_command.clear();
  fixture::tunnel_states = {SERVICE_RUNNING};
  Check(PrivilegedReply("disconnect", {}).empty() && fixture::stop_requests == 1,
        "a service whose command cannot be read is stopped as ours");
}

// AUDIT8516-386: Windows shows this name in Services, in every language. The
// compiler misread the accents it had. A service that an earlier version left
// gets the new name as well; none is recognized by it.
void TestTunnelServiceDisplayName() {
  using fixture::Check;
  ScriptedConnection machine;
  Check(machine.Connect().empty() && fixture::created == 1 &&
            fixture::service_display_name == L"FuzeVPN Tunnel",
        "AUDIT8516-386 the tunnel service must have a readable name");
  machine.Reset();
  fixture::service_present = true;
  Check(machine.Connect().empty() && fixture::created == 0 && fixture::configured == 1 &&
            fixture::service_display_name == L"FuzeVPN Tunnel",
        "AUDIT8516-386 an existing tunnel service must get the readable name");
}

// AUDIT8516-276: a service marked for deletion still opens and stops, then
// refuses every change until the last program that holds it lets it go.
void TestServiceMarkedForDeletion() {
  using fixture::Check;
  ScriptedConnection machine;
  fixture::service_present = fixture::deleted_record = true;
  fixture::other_holder_openings = 3;
  Check(machine.Connect().empty() && fixture::deleted_refusals == 1 && fixture::created == 1 && fixture::started == 1,
        "AUDIT8516-276 the service must be created again once the deleted one is gone");
  machine.Reset();
  fixture::service_present = fixture::deleted_record = true;
  Check(machine.Connect() == "tunnel_failure/service_deleting" && fixture::created == 0 && fixture::started == 0,
        "AUDIT8516-276 a deleted service that another program holds must be named");
}

// AUDIT8516-278: installing the driver at the first connection can keep the
// service starting for longer than 20 seconds.
void TestSlowServiceStart() {
  using fixture::Check;
  ScriptedConnection machine;
  fixture::pending_step = 5000;
  fixture::start_states = {SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_START_PENDING,
                           SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_RUNNING};
  Check(machine.Connect().empty() && machine.elapsed >= 35000,
        "AUDIT8516-278 a service that is still starting must be given the time of the connection");
  machine.Reset();
  fixture::pending_step = 5000;
  fixture::start_states = {SERVICE_START_PENDING};
  const auto reply = machine.Connect();
  Check(reply == "tunnel_failure/adapter_pending" && machine.elapsed <= 75000,
        "AUDIT8516-278 a start that Windows has not finished must be told from a failed one");
  machine.Reset();
  fixture::start_states = {SERVICE_START_PENDING, SERVICE_STOPPED};
  Check(machine.Connect() == "tunnel_failure" && machine.elapsed < 20000,
        "a service that stopped while starting has failed, at once");
}

// AUDIT8516-277: the tunnel service needs its two libraries. A quarantined
// one is an incomplete installation, refused before any filter.
void TestMissingTunnelLibraries() {
  using fixture::Check;
  for (const auto* missing : {L"tunnel.dll", L"wireguard.dll"}) {
    ScriptedConnection machine;
    std::error_code ignored;
    const auto file = machine.files.self.parent_path() / missing;
    Check(PrivilegedReply("prepareConnection", ProtectionArguments()).empty() && fixture::prepared_options.size() == 1,
          "a complete installation must prepare its protection");
    for (const bool directory : {false, true}) {
      std::filesystem::remove(file, ignored);
      if (directory) std::filesystem::create_directory(file, ignored);
      machine.Reset();
      Check(PrivilegedReply("prepareConnection", ProtectionArguments()) == "runtime_unavailable" && fixture::wfp == 0,
            "AUDIT8516-277 a missing library must be refused before the protection is prepared");
      Check(machine.Connect() == "runtime_unavailable" && fixture::wfp == 0 && fixture::started == 0,
            "AUDIT8516-277 a missing library must be named instead of a failed service");
    }
  }
}

// This test, as an AmneziaWG engine that reports the given records. Like the
// real one inside a driver installation, it does not end with its input.
constexpr char kEngineRecords[] = "FUZEVPN_TEST_ENGINE_RECORDS";
int RunHeldEngineChild() {
  char records[256]{};
  const DWORD size = GetEnvironmentVariableA(kEngineRecords, records, sizeof(records));
  DWORD written = 0;
  if (size != 0) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), records, size, &written, nullptr);
  Sleep(60000);
  return 0;
}

// AmneziaWG connections whose engine is a copy of this test.
struct ScriptedEngine {
  InstalledFiles files{L"fuzevpn-amneziawg.exe", L"wintun.dll"};
  std::string records;

  ScriptedEngine() {
    std::error_code ignored;
    fixture::Check(std::filesystem::copy_file(files.self, files.files.front(),
                                              std::filesystem::copy_options::overwrite_existing, ignored),
                   "the engine fixture cannot be created");
    Reset();
  }
  ~ScriptedEngine() {
    Reset();
    SetEnvironmentVariableA(kEngineRecords, nullptr);
    fixture::Reset();
  }
  // Returns to a machine whose engine cannot create its adapter.
  void Reset() {
    fixture::Reset(); fixture::SetPrivileged();
    fixture::short_waits = true;
    // Ends the engine of the previous case for good.
    amneziawg_process.reset();
    amneziawg_lingering.reset();
    amneziawg_authenticated = false;
    fixture::amneziawg_flow = fixture::prepare_succeeds = true;
    records = "ERROR adapter_create\n";
  }
  std::string Connect(bool kill_switch) {
    SetEnvironmentVariableA(kEngineRecords, records.empty() ? nullptr : records.c_str());
    AmneziaWgConfiguration configuration;
    configuration.endpoint = "192.0.2.10:51821";
    NetworkProtectionOptions protection;
    protection.amneziawg = true;
    protection.kill_switch = kill_switch;
    TunnelFailure failure = TunnelFailure::kNone;
    if (ConnectAmneziaWg(configuration, protection, EncodeKey(fixture::kRandomPrivate), [] { return true; }, &failure))
      return {};
    RecordedReply reply;
    ReportConnectFailure(&reply, failure, {}, true);
    return reply.text;
  }
};

// AUDIT8516-274: an engine that was killed forwards nothing more. While
// Windows holds it, a failed attempt without kill switch must still give the
// network back, and say why it failed.
void TestHeldEngineAfterFailure() {
  using fixture::Check;
  ScriptedEngine engine;
  const auto connect = [&](bool kill_switch) { return engine.Connect(kill_switch); };
  const auto reset = [&] { engine.Reset(); };
  for (const bool held : {false, true}) {
    reset();
    fixture::engine_held = held;
    Check(connect(false) == "tunnel_failure/adapter_create",
          "AUDIT8516-274 an engine that Windows still holds must not hide why the attempt failed");
    Check(fixture::protection_phase.empty() && !fixture::protection_active,
          "AUDIT8516-274 a failed attempt without kill switch must give the network back");
  }
  // Windows still holds it: a new attempt waits, then says what to wait for.
  Check(connect(false) == "tunnel_failure/adapter_pending" && !fixture::protection_active,
        "AUDIT8516-274 a new attempt must name the engine it waits for");
  reset();
  fixture::engine_held = true;
  Check(connect(true) == "tunnel_failure/adapter_create" && fixture::protection_phase == "prepared" &&
            fixture::releases == 0,
        "AUDIT8516-274 the kill switch must stay, with the cause of the failure, whatever holds the engine");
  // Neither may a WireGuard attempt leave the confinement of the engine.
  reset();
  {
    ScriptedConnection machine;
    machine.kill_switch = false;
    fixture::amneziawg_flow = fixture::engine_held = fixture::short_waits = true;
    connect(false);
    Check(machine.Connect() == "tunnel_failure/adapter_pending" && fixture::started == 0 &&
              !fixture::prepared_options.back().amneziawg,
          "AUDIT8516-274 WireGuard must name the engine it waits for and drop its confinement");
  }
}

// AUDIT8516-140: an OpenVPN tunnel lost by itself leaves its engine retrying
// in the service. A window opened since knows nothing of it: the service stops
// it before the tunnel of another protocol.
void TestOpenVpnEngineLeftRunning() {
  using fixture::Check;
  using Phase = NetworkProtectionStatus::Phase;
  {
    ScriptedConnection machine;
    for (const bool kill_switch : {false, true}) {
      machine.kill_switch = kill_switch;
      machine.Reset();
      fixture::openvpn_runs = true;
      Check(machine.Connect().empty() && fixture::openvpn_stops == 1 && !fixture::openvpn_runs,
            "AUDIT8516-140 a WireGuard connection must stop the OpenVPN engine left running");
      Check(fixture::openvpn_stopped_under == (kill_switch ? "prepared" : ""),
            "AUDIT8516-140 the kill switch must be armed before the OpenVPN engine stops");
      machine.Reset();
      fixture::openvpn_runs = fixture::openvpn_stop_fails = true;
      Check(machine.Connect() == "tunnel_active" && fixture::started == 0,
            "AUDIT8516-140 WireGuard must not start beside an engine that does not stop");
      Check(fixture::releases == 0, "AUDIT8516-140 a refused WireGuard connection releases nothing");
    }
    // Without the kill switch, preparing WireGuard leaves the confinement of
    // the OpenVPN tunnel, which would block the new one. A kill-switch block
    // is only replaced by the new tunnel.
    machine.kill_switch = false;
    for (const bool block : {false, true}) {
      machine.Reset();
      fixture::openvpn_runs = true;
      fixture::openvpn_policy = {true, block, block ? Phase::prepared : Phase::tunnel};
      Check(machine.Connect().empty() && fixture::openvpn_releases == (block ? 0 : 1),
            "AUDIT8516-140 only the confinement of the stopped OpenVPN tunnel goes with it");
    }
  }
  ScriptedEngine engine;
  for (const bool kill_switch : {false, true}) {
    engine.Reset();
    fixture::promote_succeeds = fixture::confirm_succeeds = fixture::openvpn_runs = true;
    engine.records = "READY 77\nSTATS 0 0 0\nPROBE\nSTATS 119 10 5\n";
    Check(engine.Connect(kill_switch).empty() && fixture::openvpn_stops == 1 &&
              fixture::openvpn_stopped_under == "prepared",
          "AUDIT8516-140 an AmneziaWG connection must stop the OpenVPN engine under its own confinement");
    engine.Reset();
    fixture::openvpn_runs = fixture::openvpn_stop_fails = true;
    Check(engine.Connect(kill_switch) == "tunnel_active" && fixture::protection_active == kill_switch,
          "AUDIT8516-140 AmneziaWG must not start beside an engine that does not stop");
  }
}

// AUDIT8516-280: the engine is new at each connection, so any handshake it
// reports is recent, whatever Windows did to its clock in the meantime.
void TestHandshakeAcrossClockChange() {
  using fixture::Check;
  ScriptedEngine engine;
  for (const auto* handshake : {"119", "99999999999"}) {
    engine.Reset();
    fixture::promote_succeeds = fixture::confirm_succeeds = true;
    engine.records = std::string("READY 77\nSTATS 0 0 0\nPROBE\nSTATS ") + handshake + " 10 5\n";
    Check(engine.Connect(true).empty() && amneziawg_authenticated,
          "AUDIT8516-280 a clock set back or forward must not refuse a completed handshake");
  }
}

// AUDIT8516-281: the confinement of AmneziaWG precedes the stop of the
// WireGuard service. A refused stop must not leave it without kill switch.
void TestRefusedStopBeforeAmneziaWg() {
  using fixture::Check;
  ScriptedEngine engine;
  for (const bool kill_switch : {false, true}) {
    engine.Reset();
    fixture::service_present = true;
    fixture::tunnel_states = {SERVICE_RUNNING};
    Check(engine.Connect(kill_switch) == "permission_denied" &&
              fixture::protection_active == kill_switch && fixture::releases == (kill_switch ? 0 : 1),
          "AUDIT8516-281 a WireGuard service that does not stop must block the network for the kill switch alone");
  }
}

// AUDIT151-21: while Windows installs the adapter, the engine can take longer
// to end than it is given. The advice to wait must survive.
void TestPendingAdapterOutlivesStop() {
  using fixture::Check;
  ScriptedEngine engine;
  const auto connect = [&](DWORD kill_error) {
    engine.Reset();
    engine.records.clear();
    fixture::tick_step = 5000;
    fixture::kill_error = kill_error;
    return engine.Connect(false);
  };
  Check(connect(ERROR_GEN_FAILURE) == "tunnel_failure/adapter_pending" && fixture::protection_active,
        "AUDIT151-21 an engine that could not be stopped must not hide that Windows prepares its adapter");
  // Windows refuses to kill a process that is already ending.
  Check(connect(ERROR_ACCESS_DENIED) == "tunnel_failure/adapter_pending" && !fixture::protection_active,
        "AUDIT151-21 an engine that is already ending forwards nothing more: the network must be given back");
}

// AUDIT151-62: a service that ended abruptly leaves the firewall rule of its
// engine. The next start removes it, once: the engines of this process remove
// their own.
void TestStaleFirewallRule() {
  using fixture::Check;
  fixture::Reset(); fixture::SetPrivileged();
  fixture::firewall_ready = false;
  RemoveWireGuardTunnelService();
  Check(fixture::firewall_cleanups == 1, "AUDIT151-62 the start of the service must remove a rule left behind");
  fixture::firewall_ready = true;
  RemoveWireGuardTunnelService();
  RemoveWireGuardTunnelService();
  Check(fixture::firewall_cleanups == 2, "AUDIT151-62 the removal must be tried again only after a failure");
  fixture::Reset();
}

// AUDIT8516-284: the tunnel service keeps its own log beside its
// configuration, with the address of the server and the time of each
// handshake. It must not outlive the service.
void TestTunnelLogRemoved() {
  using fixture::Check;
  ScriptedConnection machine;
  std::error_code ignored;
  const auto log = machine.sandbox / L"FuzeVPN" / L"Runtime" / L"WireGuard" / L"log.bin";
  const auto write = [&] { std::ofstream(log) << "Sending handshake initiation to peer 1 (198.51.100.7:51820)"; };
  const auto disconnect = [] {
    TunnelFailure failure = TunnelFailure::kNone;
    return DisconnectTunnel(&failure);
  };
  write();
  Check(machine.Connect().empty() && !std::filesystem::exists(log, ignored),
        "AUDIT8516-284 the log of an earlier tunnel must be removed before a connection");
  write();
  fixture::scm_full_access = false;
  Check(!disconnect() && std::filesystem::exists(log, ignored), "a service that still runs keeps its log");
  fixture::scm_full_access = true;
  // The process of the service ends shortly after it reports that it stopped.
  const HANDLE writer = CreateFileW(log.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, 0, nullptr);
  Check(writer != INVALID_HANDLE_VALUE, "the log fixture cannot be held open");
  std::thread ending([writer] { Sleep(100); CloseHandle(writer); });
  const bool disconnected = disconnect();
  ending.join();
  Check(disconnected && !std::filesystem::exists(log, ignored),
        "AUDIT8516-284 a disconnection must remove the log of the tunnel");
}

// AUDIT8516-283: another VPN that carries the route towards the server loses
// its own transport to the confinement. The failure must name it.
void TestOtherVpnCarriesTheRoute() {
  using fixture::Check;
  const auto adapter = [](IFTYPE type, bool hardware, const wchar_t* description) {
    MIB_IF_ROW2 row{};
    row.Type = type;
    row.InterfaceAndOperStatusFlags.HardwareInterface = hardware;
    wcscpy_s(row.Description, description);
    return row;
  };
  const auto other = adapter(IF_TYPE_PROP_VIRTUAL, false, L"WireGuard Tunnel");
  const auto card = adapter(IF_TYPE_ETHERNET_CSMACD, true, L"Realtek PCIe GbE Family Controller");
  auto own = other;
  wcscpy_s(own.Alias, L"FuzeAWG");
  auto teredo = adapter(IF_TYPE_TUNNEL, false, L"Microsoft Teredo Tunneling Adapter");
  teredo.TunnelType = TUNNEL_TYPE_TEREDO;
  Check(fuzevpn::IsOtherVpnInterface(other) &&
            fuzevpn::IsOtherVpnInterface(adapter(IF_TYPE_ETHERNET_CSMACD, false, L"TAP-Windows Adapter V9")) &&
            fuzevpn::IsOtherVpnInterface(adapter(IF_TYPE_TUNNEL, false, L"Example VPN")),
        "AUDIT8516-283 the tunnel of another VPN must be recognized");
  Check(!fuzevpn::IsOtherVpnInterface(card) && !fuzevpn::IsOtherVpnInterface(own) &&
            !fuzevpn::IsOtherVpnInterface(teredo) &&
            !fuzevpn::IsOtherVpnInterface(adapter(IF_TYPE_ETHERNET_CSMACD, false, L"Hyper-V Virtual Ethernet Adapter")) &&
            !fuzevpn::IsOtherVpnInterface(adapter(IF_TYPE_IEEE80211, true, L"Wi-Fi")) &&
            !fuzevpn::IsOtherVpnInterface(adapter(IF_TYPE_PPP, false, L"PPPoE")),
        "AUDIT8516-283 a physical network, a Hyper-V switch or a FuzeVPN tunnel is no other VPN");
  {
    ScriptedConnection machine;
    const HANDLE silent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    for (const auto& [outer, reply] : {std::pair{other, "tunnel_handshake_timeout/other_vpn_active"},
                                      std::pair{card, "tunnel_handshake_timeout"}}) {
      machine.Reset();
      fixture::outer_interface = outer;
      fixture::relay_admitted = silent;
      fixture::unanswered_step = 1000;
      Check(machine.Connect() == reply, "AUDIT8516-283 a WireGuard failure must name the VPN that carries its route");
    }
    CloseHandle(silent);
    // Without kill switch, the other VPN answers until the promotion.
    machine.kill_switch = false;
    machine.Reset();
    fixture::outer_interface = other;
    fixture::outer_cut = true;
    Check(machine.Connect() == "tunnel_handshake_timeout/other_vpn_active" &&
              fixture::protection_phase == "prepared" && fixture::tunnel_states.front() == SERVICE_STOPPED,
          "AUDIT8516-283 a tunnel cut by its own confinement must not be reported as connected");
    machine.Reset();
    fixture::outer_interface = other;
    Check(machine.Connect().empty(), "AUDIT8516-283 a tunnel that still answers through the other VPN stays connected");
  }
  ScriptedEngine engine;
  for (const auto& [outer, reply] : {std::pair{other, "tunnel_handshake_timeout/other_vpn_active"},
                                    std::pair{card, "tunnel_handshake_timeout/handshake"}}) {
    engine.Reset();
    engine.records = "READY 77\nSTATS 0 0 0\n";
    fixture::promote_succeeds = true;
    fixture::tick_step = 500;
    fixture::outer_interface = outer;
    Check(engine.Connect(true) == reply, "AUDIT8516-283 an AmneziaWG failure must name the VPN that carries its route");
  }
}

// W-EnginePermit: once the endpoint is prepared, ConnectTunnel narrows the
// engine and tunnel-host UDP permit to the resolved candidates before any of
// them is started. A failed narrowing fails the connect fail-closed: the
// prepared policy is kept, nothing is released, no candidate is attempted.
void TestEngineEndpointsNarrowed() {
  using fixture::Check;
  const InstalledFiles libraries{L"tunnel.dll", L"wireguard.dll"};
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

// A reconnect request carries the settings of the moment, which may have
// changed since the connection it resumes. An older UI sends IPv4-only alone.
void TestReconnectAppliesCurrentProtections() {
  using fixture::Check;
  const InstalledFiles libraries{L"tunnel.dll", L"wireguard.dll"};
  using Value = flutter::EncodableValue;
  std::wstring self(MAX_PATH, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
  Check(length != 0 && length < self.size() - 1, "test executable path unavailable");
  if (length == 0 || length >= self.size() - 1) return;
  self.resize(length);
  const auto directory = std::filesystem::path(self).parent_path();
  const std::filesystem::path engines[] = {fuzevpn_tunnel_host::ExecutableBeside(self),
                                           directory / fuzevpn_awg::kExecutable, directory / L"wintun.dll"};
  std::error_code ignored;
  for (const auto& engine : engines) {
    std::filesystem::remove(engine, ignored);
    HANDLE file = CreateFileW(engine.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(file != INVALID_HANDLE_VALUE, "probe engine could not be created");
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
  }

  const flutter::EncodableMap current{
      {Value("killSwitch"), Value(true)}, {Value("dnsProtection"), Value(false)},
      {Value("webRtcProtection"), Value(false)}, {Value("ipv4Only"), Value(true)},
      {Value("splitTunnelMode"), Value("exclude")},
      {Value("splitTunnelRoutes"), Value(flutter::EncodableList{Value("198.51.100.0/24")})},
      {Value("splitTunnelLan"), Value(false)}};
  const flutter::EncodableMap split_off{{Value("killSwitch"), Value(true)}};
  const flutter::EncodableMap legacy{{Value("ipv4Only"), Value(true)}};
  // Stops at the first preparation, whose options are returned. `refused`:
  // the reply was false, which makes the UI start a full connection.
  bool refused = false;
  const auto reconnect = [&](const flutter::EncodableMap& arguments) -> std::optional<NetworkProtectionOptions> {
    struct Reply final : flutter::MethodResult<Value> {
      explicit Reply(bool* value) : refused(value) {}
      void SuccessInternal(const Value* value) override {
        const auto* resumed = value ? std::get_if<bool>(value) : nullptr;
        *refused = resumed && !*resumed;
      }
      void ErrorInternal(const std::string&, const std::string&, const Value*) override {}
      void NotImplementedInternal() override {}
      bool* refused;
    } result(&refused);
    refused = false;
    fixture::prepared_options.clear();
    auto& cancellation = fuzevpn_cancel::ConnectCancellation::Instance();
    cancellation.Begin();
    HandleWireGuardPrivilegedCall({"reconnect", std::make_unique<Value>(arguments)}, &result);
    cancellation.End();
    if (fixture::prepared_options.empty()) return std::nullopt;
    return fixture::prepared_options.front();
  };
  const auto excluded = fuzevpn::MakeIpPrefix("203.0.113.0/24");

  fixture::Reset(); fixture::SetPrivileged(); SeedIdentity("account-a");
  fixture::connect_flow = true;
  TunnelConfiguration configuration;
  configuration.address = "10.66.0.2/32";
  configuration.addresses = {configuration.address};
  configuration.dns = {"10.66.0.1"};
  configuration.server_public_key = EncodeKey(fixture::kExpectedPublic);
  configuration.endpoint = "198.51.100.7:51820";
  configuration.allowed_ips = {"0.0.0.0/0"};
  configuration.protection.kill_switch = false;
  configuration.protection.split.mode = fuzevpn::SplitTunnelMode::exclude;
  configuration.protection.split.prefixes = {excluded};
  reconnect_cache = ReconnectCache{
      configuration, {ProtectedStoreUserId(), "account-a", fixture::store.at(kPublicKeyStoreKey), {}}};
  auto applied = reconnect(current);
  Check(applied && applied->kill_switch && !applied->dns_protection && !applied->web_rtc_protection &&
            applied->ipv4_only && applied->split.prefixes.size() == 1 &&
            fuzevpn::FormatIpPrefix(applied->split.prefixes.front()) == "198.51.100.0/24",
        "AUDIT8516-103 a WireGuard reconnect applies the current protections, not the cached ones");
  applied = reconnect(split_off);
  Check(applied && applied->kill_switch && !applied->split.active(),
        "AUDIT8516-103 a WireGuard reconnect drops a split tunnel turned off since");
  applied = reconnect(legacy);
  Check(applied && !applied->kill_switch && applied->ipv4_only && applied->split.active(),
        "a legacy WireGuard reconnect keeps the cached protections it does not name");
  reconnect_cache.reset();

  std::string public_key, private_key;
  Check(AmneziaWgIdentity("account-a", true, &public_key, &private_key), "AmneziaWG identity unavailable");
  SecureErase(&private_key);
  fixture::amneziawg_flow = true;
  auto awg = std::make_unique<AmneziaWgConfiguration>();
  awg->account = "account-a";
  awg->endpoint = "192.0.2.10:51821";
  awg->protection.kill_switch = false;
  awg->protection.amneziawg = true;
  amneziawg_cache = AmneziaWgReconnectCache{
      std::move(awg), {ProtectedStoreUserId(), "account-a", public_key, {}}};
  const int released = fixture::releases;
  applied = reconnect(current);
  Check(!applied, "AUDIT8516-103 an AmneziaWG reconnect refuses a split tunnel turned on since");
  Check(refused && fixture::releases == released && amneziawg_cache,
        "AUDIT8516-103 a refused AmneziaWG reconnect keeps the protection and its profile");
  auto current_without_split = current;
  for (const char* key : {"splitTunnelMode", "splitTunnelRoutes", "splitTunnelLan"})
    current_without_split.erase(Value(key));
  applied = reconnect(current_without_split);
  Check(applied && applied->amneziawg && applied->kill_switch && !applied->dns_protection &&
            !applied->web_rtc_protection && applied->ipv4_only && !applied->split.active(),
        "AUDIT8516-103 an AmneziaWG reconnect applies the current protections");
  applied = reconnect(legacy);
  Check(applied && applied->amneziawg && !applied->kill_switch && applied->ipv4_only,
        "a legacy AmneziaWG reconnect keeps the cached protections it does not name");
  amneziawg_cache.reset();
  for (const auto& engine : engines) std::filesystem::remove(engine, ignored);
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

// AUDIT8516-261: a failed AmneziaWG attempt without the kill switch releases
// its own confinement, never a kill-switch block it found in place.
void TestFailedAmneziaWgKeepsTheBlock() {
  using fixture::Check;
  std::wstring self(MAX_PATH, L'\0');
  self.resize(GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size())));
  const auto directory = std::filesystem::path(self).parent_path();
  std::vector<std::filesystem::path> created;
  for (const wchar_t* name : {fuzevpn_awg::kExecutable, L"wintun.dll"}) {
    const HANDLE file = CreateFileW((directory / name).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) continue;  // already there: never started
    CloseHandle(file);
    created.push_back(directory / name);
  }
  AmneziaWgConfiguration configuration;
  configuration.endpoint = "198.51.100.7:51821";
  auto& cancellation = fuzevpn_cancel::ConnectCancellation::Instance();
  for (const bool ipv4_only : {false, true}) {
    for (const bool block : {false, true}) {
      fixture::Reset(); fixture::SetPrivileged();
      fixture::amneziawg_flow = fixture::prepare_succeeds = fixture::amneziawg_prepare_cancels = true;
      fixture::block_in_place = block;
      NetworkProtectionOptions protection{false, true, true};
      protection.amneziawg = true;
      protection.ipv4_only = ipv4_only;
      auto failure = TunnelFailure::kNone;
      cancellation.Begin();
      const bool connected = ConnectAmneziaWg(configuration, protection, "", [] { return true; }, &failure);
      cancellation.End();
      const bool retained = block || ipv4_only;
      Check(!connected && failure == TunnelFailure::kConnectionCancelled,
            "AUDIT8516-261: the scripted attempt stops before any engine");
      Check(fixture::releases == (retained ? 0 : 1) && fixture::amneziawg_prepares == (retained ? 2 : 1) &&
            fixture::protection_active == retained,
            "AUDIT8516-261: a failed attempt releases only the confinement it brought");
    }
  }
  std::error_code ignored;
  for (const auto& file : created) std::filesystem::remove(file, ignored);
  fixture::Reset();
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

// This test, as the relay: it signals the event named by its configuration
// when the next record admits exactly the driver's port, then waits for the
// end of its input, like the real helper.
int RunRelayChild() {
  const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
  const auto read = [input](std::string* text, size_t length) {
    char next = 0;
    for (DWORD count = 0; text->size() < length && ReadFile(input, &next, 1, &count, nullptr) && count;) {
      text->push_back(next);
      if (length == SIZE_MAX && next == '\n') return;
    }
  };
  std::string header, name, source, rest;
  read(&header, SIZE_MAX);
  if (!header.starts_with("CONFIG ")) return 2;
  read(&name, static_cast<size_t>(std::stoul(header.substr(7))));
  const std::string ready = "READY 40000\n";
  DWORD written = 0;
  WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), ready.data(), static_cast<DWORD>(ready.size()), &written, nullptr);
  read(&source, SIZE_MAX);
  const HANDLE admitted = OpenEventA(EVENT_MODIFY_STATE, FALSE, name.c_str());
  if (!admitted || source != "SOURCE " + std::to_string(kDriverPort) + "\n" || !SetEvent(admitted)) return 3;
  read(&rest, SIZE_MAX);
  return rest.empty() ? 0 : 4;
}

// AUDIT8516-285: the relay ignores any local program but WireGuard. The
// connection must give it the port of the driver, once, or it never completes.
void TestRelayAdmitsTheDriver() {
  using fixture::Check;
  fixture::Reset();
  const std::string name = "Local\\fuzevpn-relay-test-" + std::to_string(GetCurrentProcessId());
  const HANDLE admitted = CreateEventA(nullptr, TRUE, FALSE, name.c_str());
  std::wstring self(32768, L'\0');
  self.resize(GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size())));
  fuzevpn_awg::Process relay;
  Check(admitted && relay.Start(self, name, fuzevpn_awg::Mode::stealth), "the relay fixture must start");
  const auto deadline = GetTickCount64() + 5000;
  while (GetTickCount64() < deadline && !relay.Snapshot().local_port) Sleep(10);
  Check(relay.Snapshot().local_port == 40000, "the relay fixture must be ready");
  fixture::relay_admitted = admitted;
  fixture::service_present = true;
  fixture::tunnel_states = {SERVICE_RUNNING};
  TunnelConfiguration configuration;
  configuration.server_public_key = EncodeKey(fixture::kExpectedPublic);
  fuzevpn::WireGuardPeerStats stats;
  std::uint64_t reads = 0;
  Check(WaitForAuthenticatedPeer(configuration, 0, &stats, &reads, deadline, &relay) &&
      stats.listen_port == kDriverPort, "AUDIT8516-285: the relay must be given the driver's port");
  // A second record would end the relay.
  Sleep(100);
  Check(relay.Running() && !relay.Snapshot().failed, "AUDIT8516-285: the port must be given only once");
  Check(relay.Stop(), "the relay fixture must stop with its input");
  CloseHandle(admitted);
  fixture::Reset();
}

// AUDIT8516-271: the user learns what to do about the domain resolver. The
// connect itself needs the service and the adapter: only the codes are here.
void CheckResolverFailureCodes() {
  using Failure = fuzevpn::SplitTunnelDomainFailure;
  const auto code = [](Failure failure) { return std::string(PublicFailure(ResolverFailure(failure)).first); };
  fixture::Check(code(Failure::port_in_use) == "split_tunnel_dns_port_in_use" &&
      code(Failure::dns_client_stopped) == "split_tunnel_dns_client_stopped" &&
      code(Failure::other) == "split_tunnel_domains_failed",
      "AUDIT8516-271: each resolver failure keeps its own public code");
}

int main() {
  using fixture::Check;
  if (__argc == 2 && std::string_view(__argv[1]) == "--fuzevpn-stealth-tunnel") return RunRelayChild();
  if (__argc == 2 && std::string_view(__argv[1]) == "--fuzevpn-amneziawg-tunnel") return RunHeldEngineChild();
  TestFailedAmneziaWgKeepsTheBlock();
  CheckStealthProfile();
  TestRelayAdmitsTheDriver();
  CheckResolverFailureCodes();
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
        failure == TunnelFailure::kKeyUnavailable && fixture::deletes == 0 && fixture::writes == 0,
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

  TestAmneziaWgUnreadableIdentity();
  TestUnreadableIdentity();
  TestActiveSessionRefusesIdentityReset();
  TestStartPendingStop();
  TestAllowedIpsFullTunnel();
  TestConfigurationScrub();
  TestInterruptedConfiguration();
  TestTunnelHostPreflight();
  TestEngineEndpointsNarrowed();
  TestReconnectAppliesCurrentProtections();
  TestFailedDomainResolver();
  TestStaleFirewallRule();
  TestForeignTunnelService();
  TestTunnelServiceDisplayName();
  TestServiceMarkedForDeletion();
  TestSlowServiceStart();
  TestMissingTunnelLibraries();
  TestHeldEngineAfterFailure();
  TestHandshakeAcrossClockChange();
  TestRefusedStopBeforeAmneziaWg();
  TestOpenVpnEngineLeftRunning();
  TestUnroutedRangesStayKnown();
  TestPendingAdapterOutlivesStop();
  TestTunnelLogRemoved();
  TestOtherVpnCarriesTheRoute();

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
  fixture::amneziawg_attempt_pending = true;
  Check(!ReadAmneziaWgReconnectProfile(), "nor does a new attempt open another Windows user's profile");
  fixture::amneziawg_protection_owner = ProtectedStoreUserId();
  Check(ReadAmneziaWgReconnectProfile().has_value(),
      "AUDIT8516-108 the profile stays available once the reconnect prepared its protection");
  fixture::amneziawg_attempt_pending = false;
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
            AmneziaWgFailure(state, false) == expected &&
            AmneziaWgFailureStage(expected) &&
            AmneziaWgFailure(state, true) == Failure::kConnectionCancelled &&
            !ReadEngineRecord("READY 42", &state),
          "AmneziaWG terminal status retains its category and cancellation wins");
    }
    State state;
    Check(!ReadEngineRecord("ERROR unknown_text", &state) &&
          AmneziaWgFailure(state, false) == Failure::kServiceFailure,
        "missing startup records are not a handshake timeout");
    State waiting;
    State adapter_ready;
    Check(AmneziaWgFailure(waiting, false, true) == Failure::kAdapterPending &&
          std::string_view(AmneziaWgFailureStage(Failure::kAdapterPending)) == "adapter_pending" &&
          std::string_view(PublicFailure(Failure::kAdapterPending).first) == "tunnel_failure" &&
          AmneziaWgFailure(waiting, false, false) == Failure::kServiceFailure &&
          AmneziaWgFailure(waiting, true, true) == Failure::kConnectionCancelled &&
          ReadEngineRecord("ERROR adapter_create", &waiting) &&
          AmneziaWgFailure(waiting, false, true) == Failure::kAwgAdapterCreate &&
          ReadEngineRecord("READY 42", &adapter_ready) &&
          AmneziaWgFailure(adapter_ready, false, true) != Failure::kAdapterPending,
        "an engine still waiting for its adapter is reported as pending, not as broken");
    Check(ReadEngineRecord("READY 42", &state) && ReadEngineRecord("STATS 0 0 0", &state) &&
          AmneziaWgFailure(state, false) == Failure::kHandshakeFailure &&
          ReadEngineRecord("STATS 123 10 5", &state) &&
          AmneziaWgFailure(state, false) == Failure::kAwgProbe &&
          std::string_view(AmneziaWgFailureStage(Failure::kAwgProbe)) == "network_check",
        "a successful handshake separates the probe timeout from a handshake timeout");
    Check(ReadEngineRecord("ERROR outer_route", &state) &&
          AmneziaWgFailure(state, false) == Failure::kAwgOuterRoute,
        "a terminal route failure wins over the pending probe");
    State no_traffic;
    Check(ReadEngineRecord("READY 42", &no_traffic) &&
          ReadEngineRecord("STATS 123 10 5", &no_traffic) && ReadEngineRecord("PROBE", &no_traffic) &&
          AmneziaWgFailure(no_traffic, false) == Failure::kAwgCounters,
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
