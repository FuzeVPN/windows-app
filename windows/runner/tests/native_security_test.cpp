// Isolated Win32 regression tests: no VPN, SCM mutation, UAC or user store I/O.
// Including this translation unit exercises the actual private IPC boundary.
#include <windows.h>
#include <winioctl.h>
#include <winsvc.h>
#include <shellapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <wintrust.h>
#include <softpub.h>
#include "../distribution_mode.h"
#include "../portable_runtime_client.h"
#include "../service_pipe_endpoint.h"
// Before the observation macros below: the instance workers use the real APIs.
#include "../broker_pipe_server.h"

namespace fuzevpn_distribution {
Mode test_distribution_mode = Mode::installed;
unsigned test_distribution_queries = 0;
Mode TestCurrentMode() { ++test_distribution_queries; return test_distribution_mode; }
}

namespace {
enum class ScmScenario {
  real, manager_denied, service_denied, absent, query_failed, stopped,
  starting_without_pid, running
};
ScmScenario scm_scenario = ScmScenario::real;
unsigned scm_manager_queries = 0;
bool inspect_pipe_connections = false;
bool inspect_service_status = false;
unsigned inspected_service_status_updates = 0;
DWORD inspected_service_state = SERVICE_RUNNING;
DWORD inspected_service_error = NO_ERROR;
BOOL WINAPI ObserveSetServiceStatus(SERVICE_STATUS_HANDLE handle, LPSERVICE_STATUS status) {
  if (!inspect_service_status) return SetServiceStatus(handle, status);
  ++inspected_service_status_updates;
  inspected_service_state = status->dwCurrentState;
  inspected_service_error = status->dwWin32ExitCode;
  return TRUE;
}
SERVICE_STATUS_HANDLE WINAPI ObserveRegisterServiceHandler(LPCWSTR name, LPHANDLER_FUNCTION_EX handler,
                                                           LPVOID context) {
  if (!inspect_service_status) return RegisterServiceCtrlHandlerExW(name, handler, context);
  return reinterpret_cast<SERVICE_STATUS_HANDLE>(static_cast<ULONG_PTR>(108));
}
// Which of the next events this thread creates is refused: 1 is the first, 0 none.
thread_local unsigned refused_event = 0;
HANDLE WINAPI ObserveCreateEvent(LPSECURITY_ATTRIBUTES attributes, BOOL manual, BOOL initial, LPCWSTR name) {
  if (refused_event == 0 || --refused_event != 0) return CreateEventW(attributes, manual, initial, name);
  SetLastError(ERROR_NO_SYSTEM_RESOURCES);
  return nullptr;
}
DWORD transport_open_error = ERROR_PIPE_BUSY;
unsigned transport_open_attempts = 0;
unsigned transport_trust_queries = 0;
ULONGLONG transport_ticks = 0;
ULONGLONG transport_cancel_at = 0;
bool transport_cancelled = false;
bool test_diagnostic_changes_error = false;
bool decline_portable_elevation = false;
DWORD declined_portable_error = ERROR_CANCELLED;
// The error the elevated helper itself reported or ended with.
DWORD refused_portable_error = ERROR_SUCCESS;
HANDLE ObserveLaunchPortableRuntime(HANDLE cancelled,
                                   std::filesystem::path* engine_path,
                                   DWORD* elevation_error) {
  if (!decline_portable_elevation)
    return LaunchPortableRuntime(cancelled, engine_path, elevation_error);
  if (refused_portable_error != ERROR_SUCCESS) {
    SetLastError(refused_portable_error);
    return nullptr;
  }
  *elevation_error = declined_portable_error;
  // Simulate overlapping bootstrap I/O cleanup changing the thread error.
  SetLastError(ERROR_OPERATION_ABORTED);
  return nullptr;
}
bool inspect_presence_wait_failure = false;
HANDLE presence_process_handle = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(109));
HANDLE WINAPI ObserveOpenProcess(DWORD access, BOOL inherit, DWORD process) {
  if (!inspect_presence_wait_failure) return OpenProcess(access, inherit, process);
  return access == SYNCHRONIZE ? presence_process_handle : nullptr;
}
HANDLE transport_cancel_handle = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(107));
HANDLE WINAPI ObserveCreateFile(LPCWSTR name, DWORD access, DWORD sharing,
    LPSECURITY_ATTRIBUTES attributes, DWORD disposition, DWORD flags, HANDLE template_file) {
  if (!inspect_pipe_connections)
    return CreateFileW(name, access, sharing, attributes, disposition, flags, template_file);
  ++transport_open_attempts;
  SetLastError(transport_open_error);
  return INVALID_HANDLE_VALUE;
}
ULONGLONG WINAPI ObserveTicks() {
  return inspect_pipe_connections ? transport_ticks : GetTickCount64();
}
DWORD WINAPI ObserveTransportWait(HANDLE handle, DWORD milliseconds) {
  if (inspect_presence_wait_failure && handle == presence_process_handle) {
    SetLastError(ERROR_NOT_SUPPORTED); return WAIT_FAILED;
  }
  if (!inspect_pipe_connections || handle != transport_cancel_handle)
    return WaitForSingleObject(handle, milliseconds);
  transport_ticks += milliseconds;
  if (transport_cancelled || (transport_cancel_at != 0 && transport_ticks >= transport_cancel_at))
    return WAIT_OBJECT_0;
  // A wait may change the thread error; callers must retain the pipe error.
  SetLastError(ERROR_SUCCESS);
  return WAIT_TIMEOUT;
}
LONG WINAPI ObserveTransportTrust(HWND window, GUID* action, LPVOID data) {
  if (!inspect_pipe_connections) return WinVerifyTrust(window, action, data);
  ++transport_trust_queries;
  SetLastError(ERROR_SUCCESS);
  return ERROR_SUCCESS;
}
bool inspect_acl_writes = false;
DWORD inspected_interactive_mask = 0;
bool inspected_preserved_system_ace = false;
bool inspect_privilege_adjustments = false;
bool deny_inspection_token = false;
bool inspected_privilege_enabled = false;
bool inspected_privilege_restored = false;
bool inspected_privilege_handle_closed = false;
DWORD inspection_previous_attributes = 0;
bool inspect_service_repair = false;
bool deny_service_config = false;
unsigned repair_starts = 0;
const wchar_t* repair_binary = L"\"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe\" --fuzevpn-vpn-service";
const wchar_t* repair_account = L"LocalSystem";
BOOL WINAPI ObserveQueryServiceConfig(SC_HANDLE service, LPQUERY_SERVICE_CONFIGW config,
                                     DWORD size, LPDWORD needed) {
  if (!inspect_service_repair) return QueryServiceConfigW(service, config, size, needed);
  *needed = sizeof(QUERY_SERVICE_CONFIGW);
  if (deny_service_config) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  if (config == nullptr || size < *needed) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
  ZeroMemory(config, sizeof(*config));
  config->dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  config->lpBinaryPathName = const_cast<LPWSTR>(repair_binary);
  config->lpServiceStartName = const_cast<LPWSTR>(repair_account);
  return TRUE;
}
// Unelevated start of a registered, stopped service by the UI.
bool inspect_service_start = false;
unsigned service_start_calls = 0;
DWORD service_start_error = ERROR_SUCCESS;
bool service_runs_after_start = true;
unsigned installer_launches = 0;
BOOL WINAPI ObserveStartService(SC_HANDLE service, DWORD count, LPCWSTR* args) {
  if (inspect_service_start) {
    ++service_start_calls;
    if (service_start_error != ERROR_SUCCESS) {
      SetLastError(service_start_error);
      return FALSE;
    }
    if (service_runs_after_start) scm_scenario = ScmScenario::running;
    return TRUE;
  }
  if (!inspect_service_repair) return StartServiceW(service, count, args);
  ++repair_starts;
  return TRUE;
}
// ERROR_FILE_NOT_FOUND: no portable hand-off lease or elevated install.
DWORD handoff_mutex_error = ERROR_FILE_NOT_FOUND;
HANDLE WINAPI ObserveOpenMutex(DWORD access, BOOL inherit, LPCWSTR name) {
  if (!inspect_service_start) return OpenMutexW(access, inherit, name);
  SetLastError(handoff_mutex_error);
  return nullptr;
}
// Never shows a real elevation prompt while a start is inspected.
BOOL WINAPI ObserveShellExecute(SHELLEXECUTEINFOW* execution) {
  if (!inspect_service_start) return ShellExecuteExW(execution);
  ++installer_launches;
  SetLastError(ERROR_CANCELLED);
  return FALSE;
}
BOOL WINAPI ObserveOpenProcessToken(HANDLE process, DWORD access, PHANDLE token) {
  if (!inspect_privilege_adjustments) return OpenProcessToken(process, access, token);
  if (deny_inspection_token) {
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
  }
  if (access != (TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)) return FALSE;
  *token = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(104));
  return TRUE;
}
// The inspection privilege lives on a per-thread copy of the process token.
bool inspected_impersonating = false;
bool inspected_reverted = false;
bool inspected_thread_already_impersonating = false;
BOOL WINAPI ObserveImpersonateSelf(SECURITY_IMPERSONATION_LEVEL level) {
  if (!inspect_privilege_adjustments) return ImpersonateSelf(level);
  inspected_impersonating = level == SecurityImpersonation;
  return inspected_impersonating ? TRUE : FALSE;
}
BOOL WINAPI ObserveRevertToSelf() {
  if (!inspect_privilege_adjustments) return RevertToSelf();
  inspected_reverted = inspected_impersonating;
  inspected_impersonating = false;
  return TRUE;
}
BOOL WINAPI ObserveOpenThreadToken(HANDLE thread, DWORD access, BOOL as_self, PHANDLE token) {
  if (!inspect_privilege_adjustments) return OpenThreadToken(thread, access, as_self, token);
  if (access == TOKEN_QUERY) {
    // Probe for an existing impersonation.
    if (!inspected_thread_already_impersonating) {
      SetLastError(ERROR_NO_TOKEN);
      return FALSE;
    }
    *token = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(105));
    return TRUE;
  }
  if (deny_inspection_token || !inspected_impersonating) {
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
  }
  if (access != (TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)) return FALSE;
  *token = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(104));
  return TRUE;
}
BOOL WINAPI ObserveAdjustTokenPrivileges(HANDLE token, BOOL disable_all,
    PTOKEN_PRIVILEGES requested, DWORD size, PTOKEN_PRIVILEGES previous,
    PDWORD returned) {
  if (!inspect_privilege_adjustments) return AdjustTokenPrivileges(token,
      disable_all, requested, size, previous, returned);
  if (disable_all || requested == nullptr || requested->PrivilegeCount != 1)
    return FALSE;
  if (previous != nullptr) {
    inspected_privilege_enabled =
        requested->Privileges[0].Attributes == SE_PRIVILEGE_ENABLED;
    *previous = *requested;
    previous->Privileges[0].Attributes = inspection_previous_attributes;
    *returned = sizeof(*previous);
  } else {
    inspected_privilege_restored = requested->Privileges[0].Attributes ==
        inspection_previous_attributes;
  }
  SetLastError(ERROR_SUCCESS);
  return TRUE;
}
BOOL WINAPI ObserveCloseHandle(HANDLE handle) {
  if (inspect_presence_wait_failure && handle == presence_process_handle) {
    SetLastError(ERROR_INVALID_HANDLE); return TRUE;
  }
  if (!inspect_privilege_adjustments) return CloseHandle(handle);
  inspected_privilege_handle_closed = handle ==
      reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(104));
  return inspected_privilege_handle_closed;
}
DWORD WINAPI ObserveGetSecurityInfo(HANDLE object, SE_OBJECT_TYPE type,
    SECURITY_INFORMATION information, PSID* owner, PSID* group, PACL* dacl,
    PACL* sacl, PSECURITY_DESCRIPTOR* descriptor) {
  if (!inspect_acl_writes) return GetSecurityInfo(object, type, information,
      owner, group, dacl, sacl, descriptor);
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:P(A;;GA;;;SY)", SDDL_REVISION_1, descriptor, nullptr))
    return GetLastError();
  BOOL present = FALSE, defaulted = FALSE;
  return GetSecurityDescriptorDacl(*descriptor, &present, dacl, &defaulted) ?
      ERROR_SUCCESS : ERROR_INVALID_SECURITY_DESCR;
}
DWORD WINAPI ObserveSetSecurityInfo(HANDLE object, SE_OBJECT_TYPE type,
    SECURITY_INFORMATION information, PSID owner, PSID group, PACL dacl,
    PACL sacl) {
  if (!inspect_acl_writes) return SetSecurityInfo(object, type, information,
      owner, group, dacl, sacl);
  if (type != SE_KERNEL_OBJECT || information != DACL_SECURITY_INFORMATION ||
      dacl == nullptr) return ERROR_INVALID_PARAMETER;
  inspected_interactive_mask = 0;
  inspected_preserved_system_ace = false;
  for (DWORD i = 0; i < dacl->AceCount; ++i) {
    void* raw = nullptr;
    if (!GetAce(dacl, i, &raw)) continue;
    const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
    if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
    if (IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinInteractiveSid))
      inspected_interactive_mask |= ace->Mask;
    if (IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinLocalSystemSid) &&
        ace->Mask == GENERIC_ALL) inspected_preserved_system_ace = true;
  }
  return ERROR_SUCCESS;
}
SC_HANDLE WINAPI ObserveOpenManager(LPCWSTR machine, LPCWSTR database, DWORD access) {
  ++scm_manager_queries;
  if (scm_scenario == ScmScenario::real)
    return OpenSCManagerW(machine, database, access);
  if (scm_scenario == ScmScenario::manager_denied) {
    SetLastError(ERROR_ACCESS_DENIED);
    return nullptr;
  }
  return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(101));
}
SC_HANDLE WINAPI ObserveOpenService(SC_HANDLE manager, LPCWSTR name, DWORD access) {
  if (scm_scenario == ScmScenario::real) return OpenServiceW(manager, name, access);
  if (scm_scenario == ScmScenario::service_denied ||
      scm_scenario == ScmScenario::absent) {
    SetLastError(scm_scenario == ScmScenario::absent ?
                 ERROR_SERVICE_DOES_NOT_EXIST : ERROR_ACCESS_DENIED);
    return nullptr;
  }
  return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(102));
}
// The fake clock never advances during a real sleep: a wait that regressed
// into polling is cancelled after this many status reads instead of hanging.
unsigned service_status_queries = 0;
constexpr unsigned kServiceStatusQueryLimit = 50;
BOOL WINAPI ObserveQueryService(SC_HANDLE service, SC_STATUS_TYPE type,
                                LPBYTE buffer, DWORD size, LPDWORD needed) {
  if (scm_scenario == ScmScenario::real)
    return QueryServiceStatusEx(service, type, buffer, size, needed);
  if (inspect_service_start && ++service_status_queries > kServiceStatusQueryLimit)
    transport_cancelled = true;
  if (scm_scenario == ScmScenario::query_failed) {
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
  }
  if (size < sizeof(SERVICE_STATUS_PROCESS)) return FALSE;
  auto* status = reinterpret_cast<SERVICE_STATUS_PROCESS*>(buffer);
  ZeroMemory(status, sizeof(*status));
  *needed = sizeof(*status);
  status->dwCurrentState = scm_scenario == ScmScenario::stopped ? SERVICE_STOPPED :
      scm_scenario == ScmScenario::starting_without_pid ? SERVICE_START_PENDING :
                                                       SERVICE_RUNNING;
  status->dwProcessId = scm_scenario == ScmScenario::running ? 500 : 0;
  return TRUE;
}
BOOL WINAPI ObserveCloseService(SC_HANDLE handle) {
  return scm_scenario == ScmScenario::real ? CloseServiceHandle(handle) : TRUE;
}
}
namespace fuzevpn_ipc {
// The pipe a runtime of this test really serves; empty for a fixed name.
std::wstring test_broker_pipe;
bool ObserveReadServicePipeName(DWORD expected_process, std::wstring* name) {
  if (expected_process == 0) { SetLastError(ERROR_FILE_NOT_FOUND); return false; }
  if (!test_broker_pipe.empty()) { *name = test_broker_pipe; return true; }
  endpoint_detail::Record record;
  record.process_id = expected_process;
  record.nonce.fill(7);
  *name = endpoint_detail::PipeName(record);
  return true;
}
// The pipe a portable copy's engine published; empty for none.
std::wstring test_published_pipe;
bool ObserveReadPublishedServicePipe(DWORD* process, std::wstring* name) {
  if (test_published_pipe.empty()) { SetLastError(ERROR_FILE_NOT_FOUND); return false; }
  *process = 900;
  *name = test_published_pipe;
  return true;
}
}
// The maintenance gate of this PC, or the one a test closes.
#include "../maintenance_state.h"
bool test_maintenance_blocked = false;
namespace fuzevpn_maintenance {
bool TestIsBlocked() { return test_maintenance_blocked || IsBlocked(); }
}
// RunVpnServiceLoop with real private pipes and an in-memory endpoint registry
// (FixtureApi): nothing is published on this PC.
#include "service_pipe_endpoint_test.h"
namespace fuzevpn_ipc {
struct TestServicePipeApi : fuzevpn_service_endpoint_test::FixtureApi {
  using Real = endpoint_detail::Win32Api;
  static bool Random(std::array<BYTE, 32>* nonce) { return Real::Random(nonce); }
  static DWORD ProcessId() { return Real::ProcessId(); }
  // The service DACL lets only SYSTEM and administrators add instances: this
  // unelevated process uses its default descriptor instead.
  static HANDLE CreatePipe(const wchar_t* name, DWORD size, SECURITY_ATTRIBUTES*,
                           DWORD instances, bool first) {
    return Real::CreatePipe(name, size, nullptr, instances, first);
  }
  static void ClosePipe(HANDLE pipe) { Real::ClosePipe(pipe); }
};
using TestServicePipeEndpoint = endpoint_detail::PublishedPipe<TestServicePipeApi>;
}
#define ServicePipeEndpoint TestServicePipeEndpoint
#define ReadServicePipeName ObserveReadServicePipeName
#define ReadPublishedServicePipe ObserveReadPublishedServicePipe
#define OpenSCManagerW ObserveOpenManager
#define OpenServiceW ObserveOpenService
#define QueryServiceStatusEx ObserveQueryService
#define QueryServiceConfigW ObserveQueryServiceConfig
#define StartServiceW ObserveStartService
#define ShellExecuteExW ObserveShellExecute
#define LaunchPortableRuntime ObserveLaunchPortableRuntime
#define OpenMutexW ObserveOpenMutex
#define SetServiceStatus ObserveSetServiceStatus
#define RegisterServiceCtrlHandlerExW ObserveRegisterServiceHandler
#define CreateEventW ObserveCreateEvent
#define CloseServiceHandle ObserveCloseService
#define GetSecurityInfo ObserveGetSecurityInfo
#define SetSecurityInfo ObserveSetSecurityInfo
#define OpenProcessToken ObserveOpenProcessToken
#define AdjustTokenPrivileges ObserveAdjustTokenPrivileges
#define OpenThreadToken ObserveOpenThreadToken
#define ImpersonateSelf ObserveImpersonateSelf
#define RevertToSelf ObserveRevertToSelf
#define CloseHandle ObserveCloseHandle
#define OpenProcess ObserveOpenProcess
#define ProtectedStoreUserId TestProtectedStoreUserId
#define WriteUserDiagnostic TestWriteUserDiagnostic
#define CurrentMode TestCurrentMode
#define CreateFileW ObserveCreateFile
#define GetTickCount64 ObserveTicks
#define WaitForSingleObject ObserveTransportWait
#define WinVerifyTrust ObserveTransportTrust
#define IsBlocked TestIsBlocked
#include "../privileged_broker.cpp"
#undef IsBlocked
#undef OpenSCManagerW
#undef OpenServiceW
#undef QueryServiceStatusEx
#undef QueryServiceConfigW
#undef StartServiceW
#undef ShellExecuteExW
#undef LaunchPortableRuntime
#undef OpenMutexW
#undef SetServiceStatus
#undef RegisterServiceCtrlHandlerExW
#undef CreateEventW
#undef CloseServiceHandle
#undef GetSecurityInfo
#undef SetSecurityInfo
#undef OpenProcessToken
#undef AdjustTokenPrivileges
#undef OpenThreadToken
#undef ImpersonateSelf
#undef RevertToSelf
#undef CloseHandle
#undef OpenProcess
#undef ProtectedStoreUserId
#undef WriteUserDiagnostic
#undef CurrentMode
#undef CreateFileW
#undef GetTickCount64
#undef WaitForSingleObject
#undef WinVerifyTrust
#undef ReadServicePipeName
#undef ReadPublishedServicePipe
#undef ServicePipeEndpoint

#include <functional>
#include <iostream>
#include <stdexcept>
#include "../wireguard_endpoint.h"
#include "../traffic_statistics.h"
#include "installation_security_path_test.h"
#include "broker_passive_connect_test.h"
#include "runtime_namespace_test.h"
#include "service_pipe_endpoint_test.h"
#include "legacy_runtime_guard_test.h"
#include "../split_tunnel_arguments.h"
#include "../network_protection_channel.h"

bool IsWireGuardTunnelConnected() { return false; }
bool test_amneziawg_running = false;
bool IsAmneziaWgTunnelRunning() { return test_amneziawg_running; }
bool IsOpenVpnTunnelConnected() { return false; }
std::string test_runtime_user = "S-1-5-21-1-2-3-1001";
std::optional<bool> test_wireguard_stopped = true;
bool test_openvpn_stopped = true;
bool test_openvpn_disconnect_stops = false;
bool test_wireguard_protection = false;
bool test_openvpn_protection = false;
bool test_protection_known = true;
unsigned test_openvpn_exception = 0;
unsigned test_native_mutations = 0;
unsigned test_snapshot_queries = 0;
std::string TestProtectedStoreUserId() { return test_runtime_user; }
std::string test_written_diagnostic;
std::string test_written_last_error;
// Declared by protected_store.h under its test name above.
bool WriteUserDiagnostic(const std::string& filename, const std::string& text, bool append);
// Every diagnostic write, while a test records them. The broker serializes them.
std::vector<std::string>* test_diagnostic_writes = nullptr;
// Set while diagnostics go to real files (BeginRealStoreFiles).
std::atomic<bool> test_real_diagnostics{false};
// How long each diagnostic write takes, for a slow Windows profile.
std::atomic<DWORD> test_diagnostic_delay_ms{0};
bool TestWriteUserDiagnostic(const std::string& filename, const std::string& text, bool append) {
  if (test_real_diagnostics) return WriteUserDiagnostic(filename, text, append);
  if (const DWORD delay = test_diagnostic_delay_ms) Sleep(delay);
  if (test_diagnostic_writes != nullptr) test_diagnostic_writes->push_back(filename + ':' + text);
  test_written_diagnostic = text;
  if (filename == "native_last_error.txt") test_written_last_error = text;
  if (test_diagnostic_changes_error) SetLastError(ERROR_INVALID_DATA);
  return true;
}
std::optional<bool> IsWireGuardTunnelStopped() { return test_wireguard_stopped; }
bool IsOpenVpnTunnelStopped() { return test_openvpn_stopped; }
bool IsNetworkProtectionActive(NetworkProtectionOwner owner) {
  return owner == NetworkProtectionOwner::wire_guard ? test_wireguard_protection :
                                                     test_openvpn_protection;
}
bool IsNetworkProtectionStateKnown() { return test_protection_known; }
// AUDIT8516-109: requests that learnt the API address, and whether a
// protection was already armed then.
unsigned test_api_address_lookups = 0;
bool test_api_address_lookup_late = false;
void LearnApiBootstrapAddresses() {
  ++test_api_address_lookups;
  test_api_address_lookup_late |= test_wireguard_protection || test_openvpn_protection;
}
// AUDIT8516-300: the DNS lookup of wireguard.resolveApiAddresses.
std::function<void()> test_api_lookup_wait;
bool ResolveApiBootstrapAddresses(std::vector<std::string>* addresses) {
  if (test_api_lookup_wait) test_api_lookup_wait();
  *addresses = {"203.0.113.9"};
  return true;
}
void AnswerApiAddressResolution(const std::vector<std::string>& addresses,
                                flutter::MethodResult<flutter::EncodableValue>* result) {
  flutter::EncodableList values;
  for (const auto& address : addresses) values.emplace_back(address);
  result->Success(flutter::EncodableValue(values));
}
// Persistent filtering is exercised by network_filter_test's mocked WFP engine.
// The broker boundary test must never read or write the machine policy store.
std::string test_protection_session_user;
bool test_protection_user_ok = true;
bool SetNetworkProtectionUser(const std::string&, const std::string& session_user) {
  test_protection_session_user = session_user;
  return test_protection_user_ok;
}
// The durable owner a restored, established policy names, and the account
// whose session showed its window.
std::string test_restored_user;
std::string test_restored_session_user;
bool RestoreNetworkProtection(std::string* user, std::string* session_user) {
  *user = test_restored_user;
  if (session_user) *session_user = test_restored_session_user;
  return true;
}
// Audit M6: a restored block of an attempt that never reached its tunnel.
bool test_unowned_protection = false;
bool IsRetainedNetworkProtectionUnowned() {
  return test_unowned_protection && (test_wireguard_protection || test_openvpn_protection);
}
// The persistent filters of a restored block outlive an internal stop.
bool test_restored_block_survives_stop = false;
// W-EnginePermit: endpoints the broker declared for the engine's transport.
std::vector<std::pair<NetworkProtectionOwner, std::vector<std::string>>> test_declared_endpoints;
bool DeclareNetworkProtectionEngineEndpoints(NetworkProtectionOwner owner,
                                             const std::vector<std::string>& endpoints) {
  test_declared_endpoints.emplace_back(owner, endpoints);
  return true;
}
unsigned test_endpoint_withdrawals = 0;
void WithdrawNetworkProtectionEngineEndpoints() { ++test_endpoint_withdrawals; }
bool PrepareNetworkProtectionForInternalStop() { return true; }
ScopedNetworkProtectionRetention::ScopedNetworkProtectionRetention() = default;
ScopedNetworkProtectionRetention::~ScopedNetworkProtectionRetention() = default;
namespace fuzevpn_diagnostics {
// Keep this IPC test independent of live network/driver observations. The
// snapshot encoder and redaction rules have their own synthetic test suite.
flutter::EncodableMap RequestRuntimeSnapshot(const std::string& user, bool owned, bool other_user) {
  ++test_snapshot_queries;
  return {
      {flutter::EncodableValue("test_user"), flutter::EncodableValue(user)},
      {flutter::EncodableValue("test_owned"), flutter::EncodableValue(owned)},
      {flutter::EncodableValue("test_other_user"), flutter::EncodableValue(other_user)},
  };
}
void InvalidateRuntimeSnapshots() {}
void ShutdownRuntimeSnapshots() {}
}
// WFP path semantics are covered separately by network_filter_test's simulated
// production filters; this IPC executable must never create a WFP session.
bool SetAuthenticatedBrokerUiPath(std::wstring) { return true; }
void ClearAuthenticatedBrokerUiPath() {}
void RemoveWireGuardTunnelService() {}
// Runs inside the synthetic WireGuard handler, while the broker dispatches.
std::function<void(const std::string&)> test_wireguard_hook;
// Error of the synthetic WireGuard connects, none when empty.
std::string test_wireguard_connect_error;
// Arguments of the last synthetic WireGuard connect, as the engine sees them.
std::optional<flutter::EncodableValue> test_wireguard_connect_arguments;
// The split-tunnel domain resolver changes NRPT and routes; this IPC
// executable only checks that the broker asks for its recovery at start.
int split_domain_recoveries = 0;
namespace fuzevpn {
bool RecoverSplitTunnelDomainState() {
  ++split_domain_recoveries;
  return true;
}
}  // namespace fuzevpn
void HandleWireGuardPrivilegedCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    flutter::MethodResult<flutter::EncodableValue>* result) {
  if (test_wireguard_hook) test_wireguard_hook(call.method_name());
  if ((call.method_name() == "connect" || call.method_name() == "connectStealth") &&
      call.arguments() != nullptr)
    test_wireguard_connect_arguments = *call.arguments();
  if (call.method_name() == "networkProtectionStatus") {
    result->Success(flutter::EncodableValue(flutter::EncodableMap{
        {flutter::EncodableValue("active"), flutter::EncodableValue(test_wireguard_protection)},
        {flutter::EncodableValue("phase"), flutter::EncodableValue("prepared")},
        {flutter::EncodableValue("killSwitch"), flutter::EncodableValue(true)},
        {flutter::EncodableValue("splitTunnelUnroutedRanges"),
         flutter::EncodableValue(flutter::EncodableList{flutter::EncodableValue("2001:db8::/32")})},
    }));
    return;
  }
  ++test_native_mutations;
  if (call.method_name() == "prepareConnection") {
    // A new attempt replaces any restored block with its own policy.
    test_wireguard_protection = true;
    test_unowned_protection = false;
  }
  if (call.method_name() == "disconnect" && !test_restored_block_survives_stop)
    test_wireguard_protection = false;
  if (!test_wireguard_connect_error.empty() &&
      (call.method_name() == "connect" || call.method_name() == "reconnect")) {
    result->Error(test_wireguard_connect_error, "WireGuard operation failed.");
    return;
  }
  result->Success(flutter::EncodableValue(false));
}
void HandleOpenVpnPrivilegedCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    flutter::MethodResult<flutter::EncodableValue>* result) {
  ++test_native_mutations;
  if (test_openvpn_disconnect_stops && call.method_name() == "disconnect")
    test_openvpn_stopped = true;
  if (test_openvpn_exception == 1) throw std::runtime_error("private-openvpn-profile-detail");
  if (test_openvpn_exception == 2) throw 17;
  result->Success(flutter::EncodableValue(false));
}
bool BeginRealStoreFiles(std::filesystem::path* folder);
void EndRealStoreFiles();
bool TestProtectedStoreAllowedKeys();
bool TestProtectedStoreTokenRouting();
bool TestProtectedStoreUserForThreads();
bool TestProtectedDiagnosticRouting();
bool TestProtectedStoreReadFailures();
bool TestProtectedStoreWriteFailures();
bool TestMaintenanceRecovery();
bool TestMaintenanceNetworkRecovery();
bool TestPortableServiceLease();

namespace {
int failures = 0;
void Check(bool condition, const char* message) {
  if (!condition) {
    ++failures;
    std::cerr << "FAIL: " << message << " (Windows " << GetLastError() << ")\n";
  }
}

struct PipePair {
  HANDLE server = INVALID_HANDLE_VALUE;
  HANDLE client = INVALID_HANDLE_VALUE;
  explicit PipePair(unsigned index) {
    const auto name = L"\\\\.\\pipe\\FuzeAuditSecurityTest-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(index);
    server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX |
        FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
        256, 256, 0, nullptr);
    Check(server != INVALID_HANDLE_VALUE, "create isolated test pipe");
    client = CreateFileW(name.c_str(), fuzevpn_ipc::kPipeClientAccess,
        0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED |
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    Check(client != INVALID_HANDLE_VALUE, "connect using minimal client rights");
    OVERLAPPED connection{};
    connection.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const bool connected = ConnectNamedPipe(server, &connection) != FALSE ||
                           GetLastError() == ERROR_PIPE_CONNECTED;
    Check(connected, "connect isolated test pair");
    CloseHandle(connection.hEvent);
  }
  ~PipePair() {
    if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
    if (server != INVALID_HANDLE_VALUE) CloseHandle(server);
  }
};

void CheckInteractiveRights(const wchar_t* sddl, DWORD required,
                            DWORD forbidden) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,
      SDDL_REVISION_1, &descriptor, nullptr) != FALSE, "parse production DACL");
  if (descriptor == nullptr) return;
  PACL acl = nullptr;
  BOOL present = FALSE;
  BOOL defaulted = FALSE;
  Check(GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) &&
        present && acl != nullptr, "production DACL present");
  bool found = false;
  if (acl != nullptr) {
    for (DWORD i = 0; i < acl->AceCount; ++i) {
      void* raw = nullptr;
      if (!GetAce(acl, i, &raw)) continue;
      const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
      if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
          IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinInteractiveSid)) {
        found = true;
        Check((ace->Mask & required) == required,
              "interactive rights include required access");
        Check((ace->Mask & forbidden) == 0,
              "interactive rights exclude privileged access");
      }
    }
  }
  Check(found, "interactive ACE exists");
  LocalFree(descriptor);
}

void TestServiceStartFailure() {
  const auto previous_status_handle = service_status_handle;
  inspect_service_status = inspect_acl_writes = true;
  for (const unsigned refused : {1u, 2u}) {
    inspected_service_state = SERVICE_RUNNING;
    inspected_service_error = NO_ERROR;
    refused_event = refused;
    VpnServiceMain(0, nullptr);
    Check(refused_event == 0 && inspected_service_state == SERVICE_STOPPED &&
              service_stop_event == nullptr && service_yield_event == nullptr,
          "a service that cannot create its events stops");
    Check(inspected_service_error == ERROR_NO_SYSTEM_RESOURCES,
          refused == 1 ? "a service whose first event is refused stops with the error of Windows, which restarts it"
                       : "a service whose second event is refused stops with the error of Windows, which restarts it");
  }
  inspect_service_status = inspect_acl_writes = false;
  service_status_handle = previous_status_handle;
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

void TestInstallationPolicy() {
  TestInstallationPathSecurity();
  using fuzevpn_installation::IsCanonicalLocalAbsolutePath;
  Check(IsCanonicalLocalAbsolutePath(L"D:\\Applications\\FuzeVPN") &&
        IsCanonicalLocalAbsolutePath(L"c:\\Dossier avec espaces\\\u00c9quipe VPN"),
        "custom local paths preserve ordinary spaces, Unicode and drive case");
  for (const auto* path : {L"C:\\", L"C:FuzeVPN", L"FuzeVPN", L"\\\\server\\share\\FuzeVPN",
       L"\\\\?\\C:\\FuzeVPN", L"C:/Apps/FuzeVPN", L"C:\\Apps\\..\\FuzeVPN", L"C:\\Apps\\.\\FuzeVPN",
       L"C:\\Apps\\\\FuzeVPN", L"C:\\Apps\\FuzeVPN\\", L"C:\\Apps\\FuzeVPN.", L"C:\\Apps\\FuzeVPN ",
       L"C:\\Apps\\FuzeVPN:stream", L"C:\\Apps\\NUL.exe", L"C:\\Apps\\LPT1", L"C:\\Apps\\a*b"}) {
    Check(!IsCanonicalLocalAbsolutePath(path), "ambiguous or nonlocal install path is rejected");
  }
  Check(!IsCanonicalLocalAbsolutePath(std::wstring(L"C:\\Apps\\Fuze\0VPN", 16)),
        "embedded NUL cannot truncate a validated installation path");
  auto permitted = [](const wchar_t* sddl, bool ancestor = false) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &descriptor, nullptr)) return false;
    const bool result = fuzevpn_installation::IsProtectedDescriptor(
        descriptor, true, ancestor);
    LocalFree(descriptor);
    return result;
  };
  Check(permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)"),
        "protected installer ACL admits SYSTEM/admin writes and user read/execute");
  Check(!permitted(L"O:S-1-5-21-1-2-3-1001G:SYD:P(A;;FA;;;SY)(A;;GRGX;;;BU)"),
        "ordinary owner cannot regain writes through WRITE_DAC");
  Check(!permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;0x00000002;;;BU)"),
        "ordinary write-data grant is rejected");
  Check(!permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;0x00040000;;;AU)"),
        "ordinary WRITE_DAC grant is rejected");
  Check(!permitted(L"O:SYG:SYD:NO_ACCESS_CONTROL"), "null DACL is rejected");
  Check(permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;IO;FA;;;CO)(A;;GRGX;;;BU)"),
        "inherit-only creator grant does not affect the checked directory");
  Check(permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;0x00000004;;;AU)", true),
        "volume creation rights alone cannot replace the protected child");
  Check(!permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;0x00000040;;;AU)", true),
        "volume delete-child grant prevents secure installation");
  Check(!permitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;SD;;;AU)", true),
        "an ancestor cannot be renamed through its own ordinary DELETE grant");
  const std::filesystem::path root(L"C:\\Program Files");
  Check(fuzevpn_installation::IsDescendant(L"c:\\program files\\FuzeVPN", root),
        "installation containment uses case-insensitive directory boundary");
  Check(!fuzevpn_installation::IsDescendant(L"C:\\Program Files-other\\FuzeVPN", root) &&
        !fuzevpn_installation::IsDescendant(root, root),
        "sibling prefix and the Program Files root are not app directories");
  fuzevpn_installation::ProtectedInstallation untrusted;
  Check(!untrusted.Validate(L"C:\\Users\\Untrusted\\fuzevpn-service.exe"),
        "a user-profile bundle is refused before any elevation can be requested");
}

void TestExclusiveRuntime() {
  const auto name = L"Local\\FuzeVpnRuntimeLockTest-" + std::to_wstring(GetCurrentProcessId());
  {
    fuzevpn_ipc::ExclusiveRuntimeLock first;
    Check(first.Acquire(name.c_str(), nullptr), "first isolated runtime reserves its machine resource");
    bool second_owned = true;
    std::thread contender([&]() {
      fuzevpn_ipc::ExclusiveRuntimeLock second;
      second_owned = second.Acquire(name.c_str(), nullptr);
    });
    contender.join();
    Check(!second_owned, "another runtime cannot enter owner cleanup while the first is alive");
  }
  fuzevpn_ipc::ExclusiveRuntimeLock recovered;
  Check(recovered.Acquire(name.c_str(), nullptr), "runtime reservation releases after owner cleanup");
}

void TestPortableDevelopmentPolicy() {
  using fuzevpn_broker::IsDevelopmentBrokerPair;
  Check(!IsDevelopmentBrokerPair<false>(TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE),
        "the production policy never admits an unsigned pair to the elevated broker");
  Check(IsDevelopmentBrokerPair<true>(TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE),
        "a development test build admits only a paired unsigned bundle");
  for (const LONG other : {static_cast<LONG>(ERROR_SUCCESS), TRUST_E_BAD_DIGEST,
                          CERT_E_UNTRUSTEDROOT, CERT_E_EXPIRED,
                          static_cast<LONG>(ERROR_ACCESS_DENIED)}) {
    Check(!IsDevelopmentBrokerPair<true>(other, TRUST_E_NOSIGNATURE) &&
          !IsDevelopmentBrokerPair<true>(TRUST_E_NOSIGNATURE, other) &&
          !IsDevelopmentBrokerPair<true>(other, other),
          "signed, mixed, invalid or unreadable bundles never use the development broker");
  }
  static_assert(fuzevpn_broker::kDevelopmentBrokerCompiled ==
                    (FUZEVPN_ALLOW_PORTABLE_DEV != 0),
                "the development broker follows the explicit compile-time option");
  static_assert(fuzevpn_broker::kAllowPortableDevelopment ==
                    fuzevpn_broker::kDevelopmentBrokerCompiled,
                "one option governs every development exception");
  Check(IsDevelopmentBrokerPair(TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE) ==
        fuzevpn_broker::kDevelopmentBrokerCompiled,
        "actual broker policy follows the explicit compile-time option");
#if !FUZEVPN_DEVELOPMENT_BROKER
  // Production policy (audit 1.3.1, section 5): the development broker is
  // compiled out. Its pair check is a constant, and a non-portable broker
  // request ends before any privilege, lock or network state is touched.
  static_assert(!IsUnsignedDevelopmentPair(), "no unsigned pair in a production binary");
  const bool managed_before = CanManageNetworkProtection();
  Check(RunBroker(GetCurrentProcessId(), false) == EXIT_FAILURE &&
        CanManageNetworkProtection() == managed_before,
        "a production binary refuses the development broker before doing anything");
#endif
}

void TestServiceRepair() {
  inspect_service_repair = true;
  repair_starts = 0;
  const std::wstring expected(repair_binary);
  Check(StartExistingExpectedVpnService(nullptr, expected) && repair_starts == 1,
        "an existing stopped registration is reused without service deletion");
  Check(!StartExistingExpectedVpnService(nullptr, L"other.exe") && repair_starts == 1,
        "a different installation is preserved for an explicit installer migration");
  Check(GetLastError() == ERROR_BAD_CONFIGURATION,
        "configuration mismatch has an explicit installer result");
  repair_account = L"LocalService";
  Check(!StartExistingExpectedVpnService(nullptr, expected) && repair_starts == 1,
        "an unexpected service identity cannot be adopted");
  Check(GetLastError() == ERROR_BAD_CONFIGURATION,
        "unexpected service identity is distinguished from unavailable SCM");
  repair_account = L"LocalSystem";
  deny_service_config = true;
  Check(!StartExistingExpectedVpnService(nullptr, expected) && repair_starts == 1,
        "unreadable existing configuration is preserved");
  Check(GetLastError() == ERROR_ACCESS_DENIED,
        "SCM read refusal is not relabeled as a configuration mismatch");
  Check(ServiceInstallerFailureCode(ERROR_SUCCESS) == nullptr &&
        ServiceInstallerFailureCode(STILL_ACTIVE) == nullptr &&
        std::string(ServiceInstallerFailureCode(ERROR_BAD_CONFIGURATION)) ==
            "service_configuration_mismatch" &&
        std::string(ServiceInstallerFailureCode(ERROR_ACCESS_DENIED)) ==
            "service_install_failed",
        "installer process result maps to a precise non-sensitive parent diagnostic");
  deny_service_config = false;
  inspect_service_repair = false;
}

void TestWireGuardCandidates() {
  using namespace fuzevpn;
  std::vector<std::string> endpoints;
  Check(PrepareWireGuardEndpoints("vpn.example:51820", [] { return true; },
      [] { return true; }, [](const std::string&, std::vector<std::string>* addresses) {
        *addresses = {"192.0.2.1", "2001:db8::2", "192.0.2.1"}; return true;
      }, &endpoints) == WireGuardEndpointResult::ready &&
      endpoints == std::vector<std::string>{"192.0.2.1:51820", "[2001:db8::2]:51820"},
      "all validated DNS candidates are formatted and deduplicated");
  std::uint64_t now = 0;
  unsigned attempts = 0;
  Check(TryWireGuardEndpoints(endpoints, 70000, [&] { return now; },
      [&](const std::string&, std::uint64_t deadline, size_t index) {
        Check(index == attempts, "each attempt receives its candidate index");
        ++attempts;
        if (attempts == 1) { Check(deadline == 35000, "first address gets a bounded share"); now = deadline; return WireGuardAttemptResult::retry; }
        Check(deadline == 70000, "remaining address retains the rest of the shared budget");
        return WireGuardAttemptResult::connected;
      }) && attempts == 2, "a failed first handshake permits a reachable second address");
  attempts = 0;
  now = 70000;
  Check(!TryWireGuardEndpoints(endpoints, 70000, [&] { return now; },
      [&](const std::string&, std::uint64_t, size_t) { ++attempts; return WireGuardAttemptResult::connected; }) &&
      attempts == 0, "expired overall deadline never starts another tunnel attempt");
}

// Simulated clock: the real loop, with a scripted driver handshake and SCM.
struct HandshakeWait {
  std::uint64_t now = 0;
  std::uint64_t handshake_at = UINT64_MAX;
  std::uint64_t stopped_at = UINT64_MAX;
  std::vector<std::uint64_t> probes;
  bool Run(std::uint64_t window, std::uint64_t attempt_deadline) {
    return fuzevpn::WaitForWireGuardHandshake(window, attempt_deadline, [&] { return now; },
        [&] { probes.push_back(now); }, [&] { return now >= handshake_at; },
        [&] { return now < stopped_at; }, [&](std::uint64_t milliseconds) {
          Check(milliseconds >= 1 && milliseconds <= 100, "handshake polling stays bounded");
          now += milliseconds;
        });
  }
};

void TestWireGuardHandshakeWait() {
  using namespace fuzevpn;
  Check(kWireGuardHandshakeWaitMs == 8000 && kWireGuardInitialTrafficWaitMs == 15000,
        "every candidate has eight seconds to authenticate and fifteen more to receive traffic");
  HandshakeWait late;
  late.handshake_at = 7900;
  Check(late.Run(kWireGuardHandshakeWaitMs, 70000) && late.now == 7900,
        "a successful retransmission before the deadline is accepted");
  Check(!late.probes.empty() && late.probes.front() == 0 && late.probes.size() == 8,
        "tunneled traffic is solicited once per second while waiting");
  HandshakeWait failover;
  failover.handshake_at = 8000;
  Check(!failover.Run(kWireGuardHandshakeWaitMs, 35000) && failover.now == 8000,
        "a handshake arriving at the deadline is too late");
  HandshakeWait silent;
  Check(!silent.Run(kWireGuardHandshakeWaitMs, 70000) && silent.now == kWireGuardHandshakeWaitMs,
        "an unanswered candidate gives up exactly at its window");
  HandshakeWait bounded;
  bounded.now = 63250;
  Check(!bounded.Run(kWireGuardHandshakeWaitMs, 70000) && bounded.now == 70000,
        "the handshake wait never exceeds the attempt deadline");
  HandshakeWait expired;
  expired.now = 70000;
  Check(!expired.Run(kWireGuardHandshakeWaitMs, 70000) && expired.probes.empty(),
        "an expired attempt neither solicits nor waits");
  HandshakeWait stopped;
  stopped.stopped_at = 3000;
  Check(!stopped.Run(kWireGuardHandshakeWaitMs, 70000) && stopped.now == 3000,
        "a stopped tunnel service ends the wait at once");
  HandshakeWait immediate;
  immediate.handshake_at = 0;
  Check(immediate.Run(kWireGuardHandshakeWaitMs, 70000) && immediate.now == 0 &&
        immediate.probes.size() == 1, "an existing handshake succeeds without waiting");

  // The handshake itself adds 92 received bytes. Only a later increase
  // establishes that the newly authenticated tunnel carries return traffic.
  struct TrafficWait : HandshakeWait {
    std::uint64_t reply_at = UINT64_MAX;
    std::uint64_t rekey_at = UINT64_MAX;
    bool sending = false;
    WireGuardPeerStats stats;
    std::uint64_t samples = 0;
    bool RunTraffic(std::uint64_t deadline = 70000) {
      return WaitForWireGuardTraffic(deadline, [&] { return now; },
          [&] { probes.push_back(now); },
          [&](WireGuardPeerStats* sample) {
            sample->handshake = now >= handshake_at ? 1u : 0u;
            if (now >= rekey_at) sample->handshake = 2;
            sample->tx = sending ? 148 + now : 148;
            sample->rx = sample->handshake ? 92u : 0u;
            if (now >= reply_at) sample->rx += 64;
            return true;
          },
          [&] { return now < stopped_at; },
          [&](std::uint64_t milliseconds) { now += milliseconds; }, &stats, &samples);
    }
  };
  TrafficWait frozen;
  frozen.handshake_at = 2300;
  Check(!frozen.RunTraffic() && frozen.now == 17300 && frozen.stats.rx == 92 &&
        frozen.probes.size() == 18 && frozen.probes[3] == 2300,
        "a handshake starts a fresh probe and a separate fifteen-second reply deadline");
  TrafficWait receiving;
  receiving.handshake_at = 2300;
  receiving.reply_at = 2400;
  Check(receiving.RunTraffic() && receiving.now == 2400 && receiving.stats.rx == 156 &&
        receiving.samples == 26,
        "the first inbound progress completes the wait with readings from both phases");
  TrafficWait outbound;
  outbound.handshake_at = 0;
  outbound.sending = true;
  Check(!outbound.RunTraffic() && outbound.now == 15000 && outbound.stats.tx > 148,
        "outbound progress alone cannot establish return traffic");
  TrafficWait rekeyed;
  rekeyed.handshake_at = 0;
  rekeyed.reply_at = rekeyed.rekey_at = 100;
  Check(!rekeyed.RunTraffic() && rekeyed.stats.handshake == 2 && rekeyed.stats.rx == 156,
        "bytes from a different handshake cannot validate the original session");
  TrafficWait unauthenticated;
  unauthenticated.reply_at = 100;
  Check(!unauthenticated.RunTraffic() && unauthenticated.now == 8000 &&
        unauthenticated.stats.rx == 64 && unauthenticated.probes.size() == 8,
        "no traffic window starts without an authenticated handshake");
  TrafficWait interrupted;
  interrupted.handshake_at = 1000;
  interrupted.stopped_at = 1200;
  Check(!interrupted.RunTraffic() && interrupted.now == 1200,
        "a stopped service interrupts the return traffic wait immediately");
  TrafficWait truncated;
  truncated.handshake_at = 7900;
  truncated.reply_at = 8100;
  Check(!truncated.RunTraffic(8050) && truncated.now == 8050,
        "the attempt deadline also truncates the return traffic window");

  WireGuardAttemptSnapshot snapshot;
  snapshot.candidates = 2;
  snapshot.candidate_index = 1;
  snapshot.stage = WireGuardAttemptStage::peer_ready;
  snapshot.elapsed_ms = 9543;
  snapshot.budget_ms = 61200;
  snapshot.service_start_ms = 402;
  snapshot.handshake_wait_ms = 8000;
  snapshot.stop_ms = 1100;
  snapshot.tx_bytes = 592;
  snapshot.stats_reads = 77;
  Check(FormatWireGuardAttemptSnapshot(snapshot) ==
        "candidates=2 candidate_index=1 stage=peer_ready handshake=0 success=0 elapsed_ms=9543 "
        "budget_ms=61200 service_start_ms=402 handshake_wait_ms=8000 stop_ms=1100 "
        "tx_bytes=592 rx_bytes=0 stats_reads=77", "attempt snapshot is numeric with a closed stage");
  snapshot.stage = WireGuardAttemptStage::adapter_open;
  Check(FormatWireGuardAttemptSnapshot(snapshot).find("stage=adapter_open ") != std::string::npos,
        "adapter-open failure is distinguishable from the handshake wait");
  Check(FormatWireGuardAttemptSnapshot(WireGuardAttemptSnapshot{}).ends_with(
            " tx_bytes=0 rx_bytes=0 stats_reads=0"),
        "an attempt without a driver reading says so instead of claiming nothing was sent");

  // Only a successful driver reading replaces the counters and is counted.
  WireGuardPeerStats observed;
  std::uint64_t reads = 0;
  const auto unreadable = [](WireGuardPeerStats* stats) { stats->tx = 999; return false; };
  Check(!ObserveWireGuardPeer(unreadable, &observed, &reads) && reads == 0 && observed.tx == 0,
        "a failed driver reading is neither counted nor recorded");
  Check(!ObserveWireGuardPeer([](WireGuardPeerStats* stats) { stats->tx = 592; return true; },
                              &observed, &reads) && reads == 1 && observed.tx == 592,
        "an unanswered driver reading is counted with its counters");
  Check(!ObserveWireGuardPeer(unreadable, &observed, &reads) && reads == 1 && observed.tx == 592,
        "a later failed reading keeps the last driver counters");
  Check(ObserveWireGuardPeer([](WireGuardPeerStats* stats) {
          stats->tx = 740; stats->rx = 92; stats->handshake = 1; return true;
        }, &observed, &reads) && reads == 2 && observed.rx == 92,
        "an authenticated driver reading ends the wait");
  // Polled every 100 ms until the handshake at 7.4 s: 75 readings, of which
  // the 7 at x.5 s are refused by the driver and must not be counted.
  std::uint64_t wait_now = 0;
  std::uint64_t counted_reads = 0;
  WireGuardPeerStats last;
  Check(WaitForWireGuardHandshake(kWireGuardHandshakeWaitMs, 70000,
            [&] { return wait_now; }, [] {},
            [&] {
              return ObserveWireGuardPeer([&](WireGuardPeerStats* stats) {
                if (wait_now % 1000 == 500) return false;
                stats->tx = wait_now / 100;
                stats->handshake = wait_now >= 7400 ? 1u : 0u;
                return true;
              }, &last, &counted_reads);
            },
            [] { return true; }, [&](std::uint64_t milliseconds) { wait_now += milliseconds; }) &&
        wait_now == 7400 && counted_reads == 68 && last.handshake == 1 && last.tx == 74,
        "the wait counts exactly its successful driver readings");

  // service_start_ms covers the SCM start alone, not the configuration write.
  std::uint64_t fake_ticks = 700;
  std::uint64_t service_start_ms = 0;
  Check(TimeWireGuardServiceStart([&] { return fake_ticks; }, [&] { fake_ticks += 402; return true; },
                                  &service_start_ms) && service_start_ms == 402,
        "service start time excludes configuration generation and write");
  Check(!TimeWireGuardServiceStart([&] { return fake_ticks; }, [&] { fake_ticks += 35; return false; },
                                   &service_start_ms) && service_start_ms == 35,
        "a failed service start still reports its own duration");
}

// Breadcrumb operations are fixed camelCase identifiers; the writer must
// persist them for the local reader and still reject field separators.
void TestNativeDiagnosticIdentifiers() {
  test_written_diagnostic.clear();
  WriteSafeOperation("openvpn.importAndConnect", "started");
  Check(test_written_diagnostic.find(" area=openvpn event=importAndConnect_started\r\n") !=
        std::string::npos, "OpenVPN connect breadcrumb reaches the native log");
  WriteSafeOperation("openvpn.prepareConnection", "succeeded");
  Check(test_written_diagnostic.find(" area=openvpn event=prepareConnection_succeeded\r\n") !=
        std::string::npos, "OpenVPN preparation breadcrumb reaches the native log");
  WriteSafeOperation("wireguard.prepareIdentityForAccount", "failed");
  Check(test_written_diagnostic.find(" area=wireguard event=prepareIdentityForAccount_failed\r\n") !=
        std::string::npos, "WireGuard identity breadcrumb reaches the native log");
  for (const char* forged : {"importAndConnect_started code=other", "importAndConnect\r\nx",
                             "event=connect_started", "", "import/connect"}) {
    test_written_diagnostic.clear();
    AppendNativeDiagnostic("openvpn", forged);
    Check(test_written_diagnostic.empty(), "diagnostic identifiers cannot forge fields or lines");
  }
  test_written_diagnostic.clear();
  AppendNativeDiagnostic("openvpn", std::string(81, 'A'));
  Check(test_written_diagnostic.empty(), "diagnostic identifiers stay bounded");
  // Dart acts on openvpn_client_certificate_rejected, but one unknown value
  // makes the backend reject a whole support report.
  WriteSafeDiagnostic("openvpn.importAndConnect", "openvpn_client_certificate_rejected");
  Check(test_written_diagnostic.ends_with(" area=openvpn event=native_error code=certificate_invalid\r\n") &&
        test_written_last_error == "openvpn.importAndConnect=certificate_invalid",
        "a rejected client certificate is logged in its support spelling");
  WriteSafeDiagnostic("openvpn.importAndConnect", "openvpn_certificate_expired");
  Check(test_written_diagnostic.ends_with(" area=openvpn event=native_error code=openvpn_certificate_expired\r\n") &&
        test_written_last_error == "openvpn.importAndConnect=openvpn_certificate_expired",
        "other native error codes are logged unchanged");
  test_written_diagnostic.clear();
  WriteSafeDiagnostic("wireguard.connect", "wireguard_ipv4_unavailable");
  Check(test_written_diagnostic.ends_with(
            " area=wireguard event=native_error code=wireguard_ipv4_unavailable\r\n") &&
        test_written_last_error == "wireguard.connect=wireguard_ipv4_unavailable",
        "AUDIT8516-193 a cause whose code holds a digit is logged");
  // AmneziaWG and Stealth share the WireGuard channel; a reconnect has its own request.
  for (const char* operation : {"connectAmneziaWg", "prepareAmneziaWgConnection", "getOrCreateAmneziaWgPublicKey",
                                "resetAmneziaWgIdentity", "connectStealth", "reconnect",
                                "suspendForMigration"}) {
    const std::string method = std::string("wireguard.") + operation;
    test_written_diagnostic.clear(); test_written_last_error.clear();
    WriteSafeOperation(method, "started");
    Check(test_written_diagnostic.ends_with(" area=wireguard event=" + std::string(operation) + "_started\r\n"),
          "AUDIT151-4 AUDIT151-23 every WireGuard engine leaves its operations in the native log");
    WriteSafeDiagnostic(method, "tunnel_failure");
    Check(test_written_diagnostic.ends_with(" area=wireguard event=native_error code=tunnel_failure\r\n") &&
          test_written_last_error == method + "=tunnel_failure",
          "AUDIT151-4 AUDIT151-23 every WireGuard engine leaves the cause of its failure");
  }
  test_written_diagnostic.clear();
  WriteSafeOperation("openvpn.reconnect", "failed");
  Check(test_written_diagnostic.ends_with(" area=openvpn event=reconnect_failed\r\n"),
        "AUDIT151-23 an OpenVPN reconnect leaves its outcome");
  WriteSafeDiagnostic("openvpn.reconnect", "openvpn_no_server_response");
  Check(test_written_diagnostic.ends_with(" area=openvpn event=native_error code=openvpn_no_server_response\r\n"),
        "AUDIT151-23 an OpenVPN reconnect leaves its cause");
  for (const char* forged : {"4 code=other", "a4=b", "a4\r\nx", "A4", "4.4", ""}) {
    test_written_diagnostic.clear();
    WriteSafeDiagnostic("wireguard.connect", forged);
    Check(test_written_diagnostic.empty(), "a native error code cannot forge fields or lines");
  }
}

std::vector<uint8_t> EncodedCall(const std::string& method,
                               const flutter::EncodableValue* arguments = nullptr) {
  flutter::MethodCall<flutter::EncodableValue> call(method,
      arguments == nullptr ? nullptr : std::make_unique<flutter::EncodableValue>(*arguments));
  return *flutter::StandardMethodCodec::GetInstance().EncodeMethodCall(call);
}

void TestProtocolValidation() {
  auto accepted = [](const std::vector<uint8_t>& bytes) {
    return fuzevpn_ipc::ValidateMethodRequest(bytes.data(), bytes.size());
  };
  for (const char* method : {"wireguard.disconnect", "openvpn.disconnect",
       "wireguard.suspendForMigration", "openvpn.suspendForMigration",
       "wireguard.activeProtocol",
       "wireguard.networkProtectionStatus", "openvpn.networkProtectionStatus",
       "wireguard.resolveApiAddresses", "wireguard.reconnect", "openvpn.reconnect",
       "wireguard.trafficStatistics", "openvpn.trafficStatistics"}) {
    Check(accepted(EncodedCall(method)), "valid no-argument application method accepted");
  }
  const auto traffic = EncodedCall("wireguard.trafficStatistics");
  const auto mutation = EncodedCall("openvpn.disconnect");
  const flutter::EncodableValue traffic_arguments(flutter::EncodableMap{
      {flutter::EncodableValue("killSwitch"), flutter::EncodableValue(true)},
  });
  const auto traffic_with_arguments =
      EncodedCall("openvpn.trafficStatistics", &traffic_arguments);
  Check(fuzevpn_ipc::IsRuntimeStatusRequest(traffic.data(), traffic.size()) &&
        !fuzevpn_ipc::IsRuntimeStatusRequest(mutation.data(), mutation.size()) &&
        !accepted(traffic_with_arguments) &&
        !fuzevpn_ipc::IsRuntimeStatusRequest(traffic_with_arguments.data(),
                                             traffic_with_arguments.size()),
        "only a valid status read is served without broker stages");
  const auto counters = fuzevpn::TrafficStatisticsValue(
      564u * 1024u, std::numeric_limits<std::uint64_t>::max());
  const auto& counters_map = std::get<flutter::EncodableMap>(counters);
  Check(std::get<int64_t>(counters_map.at(flutter::EncodableValue("received"))) == 564 * 1024 &&
        std::get<int64_t>(counters_map.at(flutter::EncodableValue("sent"))) ==
            std::numeric_limits<int64_t>::max(),
        "traffic counters are 64-bit and bounded to the codec's signed range");
  const auto counters_response =
      flutter::StandardMethodCodec::GetInstance().EncodeSuccessEnvelope(&counters);
  Check(fuzevpn_ipc::ValidateResponseEnvelope(counters_response->data(),
                                              counters_response->size()),
        "traffic counter response accepted by the bounded envelope reader");
  test_written_diagnostic.clear();
  {
    const QuietBrokerStages quiet(true);
    WriteSafeStage("request_decoded");
  }
  Check(test_written_diagnostic.empty(), "a traffic counter read leaves no broker stage");
  WriteSafeStage("request_decoded");
  Check(test_written_diagnostic.find("event=request_decoded") != std::string::npos,
        "other requests keep their broker stages");
  const flutter::EncodableValue protection(flutter::EncodableMap{
      {flutter::EncodableValue("killSwitch"), flutter::EncodableValue(true)},
      {flutter::EncodableValue("dnsProtection"), flutter::EncodableValue(false)},
      {flutter::EncodableValue("ipv4Only"), flutter::EncodableValue(true)},
  });
  const auto valid = EncodedCall("wireguard.prepareConnection", &protection);
  Check(accepted(valid), "valid typed options accepted before decoding");
  const flutter::EncodableValue empty_map(flutter::EncodableMap{});
  Check(accepted(EncodedCall("wireguard.resetAmneziaWgIdentity", &empty_map)) &&
        accepted(EncodedCall("wireguard.resetAmneziaWgIdentity")) &&
        accepted(EncodedCall("wireguard.prepareAmneziaWgConnection", &protection)),
        "AmneziaWG profile reset permits no account, and preparation uses typed options");
  auto awg_parameters = flutter::EncodableMap{
      {flutter::EncodableValue("HeaderProtectionKey"), flutter::EncodableValue("fixture")},
      {flutter::EncodableValue("RandomTrailers"), flutter::EncodableValue(true)},
      {flutter::EncodableValue("DisableCookies"), flutter::EncodableValue(false)}};
  for (int32_t index = 1; index <= 4; ++index) {
    awg_parameters.emplace(flutter::EncodableValue("S" + std::to_string(index)),
                           flutter::EncodableValue(int32_t{16}));
    awg_parameters.emplace(flutter::EncodableValue("H" + std::to_string(index)),
                           flutter::EncodableValue(std::to_string(index)));
  }
  using Value = flutter::EncodableValue;
  const Value ipv4_only(flutter::EncodableMap{{Value("ipv4Only"), Value(true)}});
  const Value invalid_ipv4_only(flutter::EncodableMap{{Value("ipv4Only"), Value("true")}});
  for (const auto* method : {"wireguard.reconnect", "openvpn.reconnect"}) {
    Check(accepted(EncodedCall(method, &ipv4_only)) &&
          accepted(EncodedCall(method)) &&
          !accepted(EncodedCall(method, &invalid_ipv4_only)),
          "cached reconnect accepts a typed IPv4-only override or legacy null arguments");
    flutter::EncodableMap protections{
        {Value("killSwitch"), Value(true)}, {Value("dnsProtection"), Value(true)},
        {Value("webRtcProtection"), Value(true)}, {Value("ipv4Only"), Value(false)},
        {Value("splitTunnelMode"), Value("exclude")},
        {Value("splitTunnelRoutes"), Value(flutter::EncodableList{Value("198.51.100.0/24")})},
        {Value("splitTunnelLan"), Value(false)}};
    const Value complete(protections);
    protections[Value("killSwitch")] = Value("true");
    const Value mistyped(protections);
    protections[Value("killSwitch")] = Value(true);
    protections[Value("endpoint")] = Value("192.0.2.10:51820");
    const Value extended(protections);
    Check(accepted(EncodedCall(method, &complete)) && !accepted(EncodedCall(method, &mistyped)) &&
          !accepted(EncodedCall(method, &extended)),
          "AUDIT8516-103 cached reconnect accepts the current protections and nothing else");
  }
  auto awg = flutter::EncodableMap{
      {Value("accountId"), Value("account-a")}, {Value("deviceId"), Value("device-a")},
      {Value("addresses"), Value(flutter::EncodableList{Value("10.240.0.2/32")})},
      {Value("dns"), Value(flutter::EncodableList{Value("10.240.0.1")})},
      {Value("allowedIps"), Value(flutter::EncodableList{Value("0.0.0.0/0")})},
      {Value("serverPublicKey"), Value("fixture")}, {Value("endpoint"), Value("192.0.2.10:51821")},
      {Value("mtu"), Value(int32_t{1280})}, {Value("persistentKeepaliveSeconds"), Value(int32_t{25})},
      {Value("parameters"), Value(awg_parameters)},
      {Value("ipv4Only"), Value(true)},
  };
  const Value valid_awg(awg);
  Check(accepted(EncodedCall("wireguard.connectAmneziaWg", &valid_awg)),
        "the broker admits the typed AmneziaWG profile shape");
  {
    // A dual-stack profile adds one IPv6 host and the IPv6 default route.
    auto dual = awg;
    dual[Value("addresses")] = Value(flutter::EncodableList{
        Value("10.240.0.2/32"), Value("fd0d:295d:995b:1234:ffff:ffff:ffff:ffff/128")});
    dual[Value("allowedIps")] = Value(flutter::EncodableList{Value("0.0.0.0/0"), Value("::/0")});
    const Value dual_awg(dual);
    auto crowded = dual;
    crowded[Value("addresses")] = Value(flutter::EncodableList{
        Value("10.240.0.2/32"), Value("fd0d::2/128"), Value("fd0d::3/128")});
    const Value crowded_awg(crowded);
    auto routed = dual;
    routed[Value("allowedIps")] = Value(flutter::EncodableList{
        Value("0.0.0.0/0"), Value("::/0"), Value("fc00::/7")});
    const Value routed_awg(routed);
    Check(accepted(EncodedCall("wireguard.connectAmneziaWg", &dual_awg)) &&
          !accepted(EncodedCall("wireguard.connectAmneziaWg", &crowded_awg)) &&
          !accepted(EncodedCall("wireguard.connectAmneziaWg", &routed_awg)),
          "the broker admits at most one IPv6 host and route beside the IPv4 ones");
  }
  awg_parameters.emplace(Value("Jc"), Value(int32_t{1}));
  awg[Value("parameters")] = Value(awg_parameters);
  const Value invalid_awg(awg);
  Check(!accepted(EncodedCall("wireguard.connectAmneziaWg", &invalid_awg)),
        "the broker refuses extra AmneziaWG engine options");
  bool all_truncations_rejected = true;
  for (size_t length = 0; length < valid.size(); ++length)
    all_truncations_rejected &= !fuzevpn_ipc::ValidateMethodRequest(valid.data(), length);
  Check(all_truncations_rejected, "every truncation rejected before codec access");
  auto extra = valid;
  extra.push_back(0);
  Check(!accepted(extra), "trailing bytes rejected");
  const flutter::EncodableValue wrong_type(flutter::EncodableMap{
      {flutter::EncodableValue("killSwitch"), flutter::EncodableValue("true")},
  });
  Check(!accepted(EncodedCall("wireguard.prepareConnection", &wrong_type)),
        "wrong option type cannot silently select a default");
  const flutter::EncodableValue unknown_field(flutter::EncodableMap{
      {flutter::EncodableValue("unrecognized"), flutter::EncodableValue(true)},
  });
  Check(!accepted(EncodedCall("wireguard.prepareConnection", &unknown_field)),
        "unknown fields rejected");
  flutter::EncodableList ranges;
  for (int index = 0; index < 16; ++index) ranges.emplace_back(std::string("203.0.113.0/24"));
  const flutter::EncodableValue split(flutter::EncodableMap{
      {flutter::EncodableValue("killSwitch"), flutter::EncodableValue(true)},
      {flutter::EncodableValue("splitTunnelMode"), flutter::EncodableValue("exclude")},
      {flutter::EncodableValue("splitTunnelRoutes"), flutter::EncodableValue(ranges)},
      {flutter::EncodableValue("splitTunnelLan"), flutter::EncodableValue(true)},
  });
  Check(accepted(EncodedCall("wireguard.prepareConnection", &split)) &&
        accepted(EncodedCall("openvpn.prepareConnection", &split)),
        "bounded split-tunnel options accepted before decoding");
  ranges.emplace_back(std::string("198.51.100.0/24"));
  const flutter::EncodableValue too_many(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelRoutes"), flutter::EncodableValue(ranges)},
  });
  Check(!accepted(EncodedCall("wireguard.prepareConnection", &too_many)),
        "split-tunnel range count bounded at the IPC boundary");
  const flutter::EncodableValue long_range(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelRoutes"),
       flutter::EncodableValue(flutter::EncodableList{flutter::EncodableValue(std::string(65, '1'))})},
  });
  Check(!accepted(EncodedCall("openvpn.prepareConnection", &long_range)),
        "split-tunnel range length bounded at the IPC boundary");
  flutter::EncodableList domains;
  for (int index = 0; index < 16; ++index)
    domains.emplace_back(std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                         std::string(63, 'c') + "." + std::string(61, 'd'));
  const flutter::EncodableValue split_domains(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelMode"), flutter::EncodableValue("include")},
      {flutter::EncodableValue("splitTunnelDomains"), flutter::EncodableValue(domains)},
  });
  Check(accepted(EncodedCall("wireguard.prepareConnection", &split_domains)) &&
        accepted(EncodedCall("openvpn.prepareConnection", &split_domains)),
        "bounded split-tunnel domains accepted before decoding");
  domains.emplace_back(std::string("example.com"));
  const flutter::EncodableValue too_many_domains(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelDomains"), flutter::EncodableValue(domains)},
  });
  Check(!accepted(EncodedCall("wireguard.prepareConnection", &too_many_domains)),
        "split-tunnel domain count bounded at the IPC boundary");
  const flutter::EncodableValue long_domain(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelDomains"),
       flutter::EncodableValue(flutter::EncodableList{flutter::EncodableValue(std::string(254, 'a'))})},
  });
  Check(!accepted(EncodedCall("openvpn.prepareConnection", &long_domain)),
        "split-tunnel domain length bounded at the IPC boundary");
  // Excluded applications: 16 paths of 1024 UTF-16 units, each up to 4096
  // UTF-8 bytes, pass the IPC bounds of every connecting method.
  flutter::EncodableList apps;
  for (int index = 0; index < 16; ++index)
    apps.emplace_back(std::string("C:\\") + std::string(4089, 'a') + ".exe");
  const flutter::EncodableValue split_apps(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelMode"), flutter::EncodableValue("exclude")},
      {flutter::EncodableValue("splitTunnelApps"), flutter::EncodableValue(apps)},
  });
  Check(accepted(EncodedCall("wireguard.prepareConnection", &split_apps)) &&
        accepted(EncodedCall("openvpn.prepareConnection", &split_apps)),
        "bounded excluded applications accepted before decoding");
  apps.emplace_back(std::string("C:\\Tools\\tool.exe"));
  const flutter::EncodableValue too_many_apps(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelApps"), flutter::EncodableValue(apps)},
  });
  Check(!accepted(EncodedCall("wireguard.prepareConnection", &too_many_apps)),
        "excluded application count bounded at the IPC boundary");
  const flutter::EncodableValue long_app(flutter::EncodableMap{
      {flutter::EncodableValue("splitTunnelApps"),
       flutter::EncodableValue(flutter::EncodableList{
           flutter::EncodableValue(std::string("C:\\") + std::string(4090, 'a') + ".exe")})},
  });
  Check(!accepted(EncodedCall("openvpn.prepareConnection", &long_app)),
        "excluded application path length bounded at the IPC boundary");
  {
    fuzevpn::SplitTunnelPolicy policy;
    const flutter::EncodableMap decoded{
        {flutter::EncodableValue("splitTunnelMode"), flutter::EncodableValue("exclude")},
        {flutter::EncodableValue("splitTunnelDomains"),
         flutter::EncodableValue(flutter::EncodableList{
             flutter::EncodableValue("www.example.com"), flutter::EncodableValue("example.com")})},
    };
    Check(fuzevpn::DecodeSplitTunnelArguments(decoded, &policy) && policy.active() &&
              policy.domains == std::vector<std::string>{"example.com"},
          "split-tunnel domains decoded and normalized at the privileged boundary");
    const flutter::EncodableMap wrong_item{
        {flutter::EncodableValue("splitTunnelMode"), flutter::EncodableValue("exclude")},
        {flutter::EncodableValue("splitTunnelDomains"),
         flutter::EncodableValue(flutter::EncodableList{flutter::EncodableValue(true)})},
    };
    Check(!fuzevpn::DecodeSplitTunnelArguments(wrong_item, &policy),
          "a non-text split-tunnel domain rejects the whole request");
    const flutter::EncodableMap reserved{
        {flutter::EncodableValue("splitTunnelMode"), flutter::EncodableValue("include")},
        {flutter::EncodableValue("splitTunnelDomains"),
         flutter::EncodableValue(flutter::EncodableList{flutter::EncodableValue("nas.local")})},
    };
    Check(!fuzevpn::DecodeSplitTunnelArguments(reserved, &policy),
          "a reserved split-tunnel domain rejects the whole request");
  }
  Check(!accepted(EncodedCall("wireguard.unknown")), "unknown methods rejected");
  const flutter::EncodableValue too_long(flutter::EncodableMap{
      {flutter::EncodableValue("accountId"), flutter::EncodableValue(std::string(129, 'x'))},
  });
  Check(!accepted(EncodedCall("wireguard.prepareIdentityForAccount", &too_long)),
        "field length budget enforced");
  const auto& codec = flutter::StandardMethodCodec::GetInstance();
  for (const auto state : {fuzevpn::SplitAppsState::applied, fuzevpn::SplitAppsState::partial,
                           fuzevpn::SplitAppsState::unavailable, fuzevpn::SplitAppsState::unknown}) {
    const auto reply = fuzevpn::SplitTunnelConnectReply({}, state, true);
    const auto& fields = std::get<flutter::EncodableMap>(reply);
    const bool warn = state != fuzevpn::SplitAppsState::applied;
    Check(fields.size() == (warn ? 3u : 2u) &&
              std::get<bool>(fields.at(flutter::EncodableValue("connected"))) &&
              std::get<std::string>(fields.at(flutter::EncodableValue("splitTunnelAppsState"))) ==
                  fuzevpn::SplitAppsStateName(state) &&
              (fields.count(flutter::EncodableValue("splitTunnelAppsUnavailable")) != 0) == warn,
          "cached reconnect returns the applied state without application paths");
    const auto envelope = codec.EncodeSuccessEnvelope(&reply);
    Check(fuzevpn_ipc::ValidateResponseEnvelope(envelope->data(), envelope->size()),
          "the reconnect notice fits the IPC response contract");
  }
  // AUDIT8516-237: the state carries the ranges without a route, and says
  // "none" apart from "unknown".
  {
    NetworkProtectionStatus status;
    status.active = true;
    status.phase = NetworkProtectionStatus::Phase::tunnel;
    const flutter::EncodableValue key("splitTunnelUnroutedRanges");
    Check(NetworkProtectionStatusMap(status).count(key) == 0, "AUDIT8516-237 unknown ranges are left out");
    status.unrouted.emplace();
    auto map = NetworkProtectionStatusMap(status);
    Check(map.count(key) == 1 && std::get<flutter::EncodableList>(map.at(key)).empty(),
          "AUDIT8516-237 no range without a route is an empty list");
    status.unrouted->assign(16, fuzevpn::MakeIpPrefix("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"));
    map = NetworkProtectionStatusMap(status);
    const bool listed = map.count(key) == 1 && std::get<flutter::EncodableList>(map.at(key)).size() == 16;
    const flutter::EncodableValue reply(std::move(map));
    const auto envelope = codec.EncodeSuccessEnvelope(&reply);
    Check(listed && fuzevpn_ipc::ValidateResponseEnvelope(envelope->data(), envelope->size()),
          "AUDIT8516-237 the largest list fits the IPC response contract");
  }
  const auto response = codec.EncodeSuccessEnvelope(&protection);
  Check(fuzevpn_ipc::ValidateResponseEnvelope(response->data(), response->size()),
        "valid bounded status map response accepted");
  const auto error = codec.EncodeErrorEnvelope("storage_error", "Unavailable");
  Check(fuzevpn_ipc::ValidateResponseEnvelope(error->data(), error->size()),
        "valid error envelope accepted");
  // These fixed-size fixtures go only through the allocation-free validator.
  const uint8_t excessive_string[] = {0, 7, 255, 255, 255, 255, 255};
  Check(!fuzevpn_ipc::ValidateResponseEnvelope(excessive_string, sizeof(excessive_string)),
        "declared lengths cannot request allocation from the general codec");
  const uint8_t wrong_error_type[] = {1, 1, 0, 0};
  Check(!fuzevpn_ipc::ValidateResponseEnvelope(wrong_error_type, sizeof(wrong_error_type)),
        "typed error fields checked before std::get in response codec");
  std::vector<uint8_t> deep{0};
  for (int depth = 0; depth < 10; ++depth) { deep.push_back(12); deep.push_back(1); }
  deep.push_back(0);
  Check(!fuzevpn_ipc::ValidateResponseEnvelope(deep.data(), deep.size()),
        "nested response complexity bounded");
}

void TestRuntimePresence() {
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  for (auto scenario : {ScmScenario::manager_denied, ScmScenario::service_denied,
                        ScmScenario::query_failed,
                        ScmScenario::starting_without_pid}) {
    scm_scenario = scenario;
    Check(!PrivilegedRuntimePresence().has_value(),
          "SCM query error remains unknown, never disconnected");
    Check(IsPrivilegedBrokerRunning(),
          "legacy absence guard does not discard a command on SCM error");
    Check(IsPersistentVpnServiceRunning(),
          "GUI shutdown preserves service ownership when SCM is uncertain");
  }
  for (auto scenario : {ScmScenario::absent, ScmScenario::stopped}) {
    scm_scenario = scenario;
    Check(PrivilegedRuntimePresence() == std::optional<bool>(false),
          "missing or stopped service is confirmed absent");
  }
  scm_scenario = ScmScenario::running;
  Check(PrivilegedRuntimePresence() == std::optional<bool>(true),
        "running service is present");
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::portable;
  const unsigned prior_queries = scm_manager_queries;
  Check(PrivilegedRuntimePresence() == std::optional<bool>(false) &&
        !IsPersistentVpnServiceRunning() && scm_manager_queries == prior_queries,
        "portable runtime does not adopt or query an installed service");
  inspect_presence_wait_failure = true;
  launched_broker_pid.store(109);
  const auto failed_presence = PrivilegedRuntimePresence();
  const auto failed_presence_code = GetLastError();
  launched_broker_pid.store(0);
  inspect_presence_wait_failure = false;
  Check(!failed_presence.has_value() && failed_presence_code == ERROR_NOT_SUPPORTED,
        "runtime process wait retains Windows 50 before closing its handle");
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::unavailable;
  Check(!PrivilegedRuntimePresence().has_value() && scm_manager_queries == prior_queries,
        "unavailable distribution state remains unknown without querying SCM");
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  scm_scenario = ScmScenario::real;
}

void TestServerInspectionRights() {
  // Intercept the OS descriptor write. No real process, token, or application's
  // security descriptor is changed by this test.
  inspect_acl_writes = true;
  HANDLE fake = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(103));
  Check(GrantInteractiveInspection(fake,
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
        "server process descriptor permits minimal identity inspection");
  Check(inspected_preserved_system_ace && inspected_interactive_mask ==
        (PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
        "process ACL preserves SYSTEM and excludes write/injection access");
  Check(GrantInteractiveInspection(fake, TOKEN_QUERY),
        "server token descriptor permits query");
  Check(inspected_preserved_system_ace && inspected_interactive_mask == TOKEN_QUERY,
        "token ACL preserves SYSTEM and excludes duplication/impersonation");
  inspect_acl_writes = false;
}

void TestScopedInspectionPrivilege() {
  // Inject the token operations: this test never adjusts a real token.
  inspect_privilege_adjustments = true;
  for (DWORD initial : {DWORD(0), DWORD(SE_PRIVILEGE_ENABLED)}) {
    inspection_previous_attributes = initial;
    inspected_privilege_enabled = false;
    inspected_privilege_restored = false;
    inspected_privilege_handle_closed = false;
    inspected_reverted = false;
    {
      ScopedProcessInspectionPrivilege inspection;
      Check(inspected_privilege_enabled && !inspected_privilege_restored &&
            inspected_impersonating,
            "inspection privilege is enabled only inside its scope, on a thread token");
    }
    Check(inspected_privilege_restored && inspected_privilege_handle_closed &&
          inspected_reverted && !inspected_impersonating,
          "inspection restores original privilege, closes token and reverts the thread");
  }
  deny_inspection_token = true;
  inspected_privilege_enabled = false;
  inspected_privilege_restored = false;
  inspected_privilege_handle_closed = false;
  inspected_reverted = false;
  { ScopedProcessInspectionPrivilege inspection; }
  Check(!inspected_privilege_enabled && !inspected_privilege_restored &&
        !inspected_privilege_handle_closed && inspected_reverted && !inspected_impersonating,
        "failed token acquisition makes no privilege change and still reverts");
  deny_inspection_token = false;
  // A thread that already impersonates keeps that identity untouched.
  inspected_thread_already_impersonating = true;
  inspected_privilege_enabled = false;
  inspected_reverted = false;
  { ScopedProcessInspectionPrivilege inspection; }
  Check(!inspected_privilege_enabled && !inspected_reverted && !inspected_impersonating,
        "an existing impersonation is neither replaced nor reverted");
  inspected_thread_already_impersonating = false;
  inspect_privilege_adjustments = false;

  // Real tokens: the privilege never reaches the process token that every
  // other thread (engine code included) runs with.
  const auto process_privileges = [] {
    std::vector<BYTE> bytes;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return bytes;
    DWORD size = 0;
    GetTokenInformation(token, TokenPrivileges, nullptr, 0, &size);
    bytes.resize(size);
    if (size == 0 || !GetTokenInformation(token, TokenPrivileges, bytes.data(), size, &size))
      bytes.clear();
    CloseHandle(token);
    return bytes;
  };
  const auto has_thread_token = [] {
    HANDLE token = nullptr;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) return false;
    CloseHandle(token);
    return true;
  };
  const auto before = process_privileges();
  bool inside_thread_token = false;
  std::vector<BYTE> inside;
  {
    ScopedProcessInspectionPrivilege inspection;
    inside_thread_token = has_thread_token();
    inside = process_privileges();
  }
  Check(!before.empty() && before == inside && inside_thread_token && !has_thread_token() &&
        process_privileges() == before,
        "the real inspection privilege is confined to a temporary thread token");
}

void TestIoAndAuthentication() {
  PipePair pipes(1);
  const uint8_t sent[] = {7, 2, 9, 0};
  uint8_t received[sizeof(sent)]{};
  Check(WriteExactOverlapped(pipes.client, nullptr, sent, sizeof(sent)),
        "overlapped write with minimal rights");
  Check(ReadExactOverlapped(pipes.server, nullptr, received, sizeof(received)) &&
        std::memcmp(sent, received, sizeof(sent)) == 0, "exact bytes round trip");
  Check(!AuthenticatePipeServer(pipes.client, true, nullptr, {}),
        "an arbitrary local process cannot impersonate the SCM service");
  Check(!AuthenticatePipeServer(pipes.client, false, nullptr, {}),
        "an unlaunched peer cannot impersonate the elevated broker");

  const auto read_started = GetTickCount64();
  BYTE byte = 0;
  Check(!ReadExactOverlapped(pipes.server, nullptr, &byte, 1,
                             read_started + 40) &&
        GetLastError() == ERROR_TIMEOUT, "idle read has a deadline");
  Check(GetTickCount64() - read_started < 3000, "read cancellation is bounded");
  // Reuse the pipe immediately after the cancelled operation. Windows must
  // have finished writing the earlier OVERLAPPED and buffer before we return.
  Check(WriteExactOverlapped(pipes.client, nullptr, sent, sizeof(sent)),
        "pipe usable after cancellation drain");
  Check(ReadExactOverlapped(pipes.server, nullptr, received, sizeof(received)),
        "read usable after cancellation drain");

  std::vector<uint8_t> large(2 * 1024 * 1024, 0);
  const auto write_started = GetTickCount64();
  Check(!WriteExactOverlapped(pipes.client, nullptr, large.data(),
      static_cast<DWORD>(large.size()), write_started + 40) &&
      GetLastError() == ERROR_TIMEOUT, "blocked write has a deadline");
  Check(GetTickCount64() - write_started < 3000, "write cancellation is bounded");

  PipePair cancelled_pipes(2);
  HANDLE cancel = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  std::thread canceller([cancel] { Sleep(30); SetEvent(cancel); });
  Check(!ReadExactOverlapped(cancelled_pipes.server, cancel, &byte, 1) &&
        GetLastError() == ERROR_OPERATION_ABORTED,
        "shutdown signal cancels a pending I/O and drains completion");
  canceller.join();
  CloseHandle(cancel);
}

struct ReplyState {
  bool replied = false;
  DWORD callback_thread = 0;
  std::string code;
  std::optional<flutter::EncodableValue> value;
};
class RecordingResult final : public flutter::MethodResult<flutter::EncodableValue> {
 public:
  explicit RecordingResult(ReplyState* state) : state_(state) {}
 protected:
  void SuccessInternal(const flutter::EncodableValue* value) override {
    if (value != nullptr) state_->value = *value;
    Record("success");
  }
  void ErrorInternal(const std::string& code, const std::string&,
                     const flutter::EncodableValue* details) override {
    if (details != nullptr) state_->value = *details;
    Record(code);
  }
  void NotImplementedInternal() override { Record("not_implemented"); }
 private:
  void Record(const std::string& code) {
    state_->replied = true;
    state_->callback_thread = GetCurrentThreadId();
    state_->code = code;
  }
  ReplyState* state_;
};

void CheckBrokerFailureDetails(const ReplyState& reply, const char* expected_code,
                              const char* expected_stage, DWORD expected_error) {
  Check(reply.replied && reply.code == expected_code,
        "IPC failure keeps its existing public error code");
  const auto* details = reply.value
      ? std::get_if<flutter::EncodableMap>(&*reply.value) : nullptr;
  Check(details != nullptr &&
        details->size() == (expected_error == ERROR_SUCCESS ? 1u : 2u),
        "IPC failure details contain only stage and a nonzero Windows code");
  if (details == nullptr) return;
  const auto stage = details->find(flutter::EncodableValue("stage"));
  Check(stage != details->end() &&
        std::holds_alternative<std::string>(stage->second) &&
        std::get<std::string>(stage->second) == expected_stage,
        "IPC failure stage is the exact bounded transport phase");
  const auto error = details->find(flutter::EncodableValue("win32_error"));
  if (expected_error == ERROR_SUCCESS) {
    Check(error == details->end(), "zero Windows code is omitted");
  } else {
    Check(error != details->end() &&
          std::holds_alternative<int64_t>(error->second) &&
          std::get<int64_t>(error->second) == static_cast<int64_t>(expected_error),
          "DWORD keeps its full unsigned range in the codec's int64 field");
  }
}

void TestBrokerFailureDetails() {
  struct Case {
    ExchangeFailure failure;
    const char* code;
    const char* stage;
  };
  const Case cases[] = {
      {ExchangeFailure::kNone, "broker_unavailable", "broker_connection"},
      {ExchangeFailure::kBrokerUnavailable, "broker_unavailable", "broker_connection"},
      {ExchangeFailure::kInstallationRequired, "installation_required", "broker_connection"},
      {ExchangeFailure::kPortableBusy, "broker_busy", "broker_connection"},
      {ExchangeFailure::kPortableCopyActive, "runtime_owned_by_another_user", "broker_connection"},
      {PortableRefusal(ERROR_SERVICE_ALREADY_RUNNING), "installed_copy_active", "broker_connection"},
      {PortableRefusal(fuzevpn_handoff::kHeldByAnotherAccount), "runtime_owned_by_another_user",
       "broker_connection"},
      {ExchangeFailure::kPortableFolderUnsupported, "portable_folder_unsupported", "broker_connection"},
      {ExchangeFailure::kPortableFileUnavailable, "portable_file_unavailable", "broker_connection"},
      {ExchangeFailure::kPortableAccessDenied, "permission_denied", "broker_connection"},
      {ExchangeFailure::kRequestWriteFailed, "broker_write_failed", "broker_write"},
      {ExchangeFailure::kResponseUnavailable, "broker_response_timeout", "broker_response"}};
  for (const auto& item : cases) {
    for (const DWORD original_error : {DWORD{ERROR_SUCCESS}, DWORD{ERROR_NOT_SUPPORTED},
                                       DWORD{0xf1234567u}}) {
      ReplyState reply;
      std::vector<uint8_t> response{0x61, 0x62, 0x63};
      // Completion must use the snapshot, never this platform-thread errno.
      SetLastError(ERROR_ACCESS_DENIED);
      CompletePrivilegedCall(std::make_unique<RecordingResult>(&reply), false,
                            item.failure, &response, original_error);
      CheckBrokerFailureDetails(reply, item.code, item.stage, original_error);
      Check(response.empty(), "failed IPC response is wiped before delivery");
      if (!reply.value) continue;
      const auto& codec = flutter::StandardMethodCodec::GetInstance();
      const auto envelope = codec.EncodeErrorEnvelope(reply.code, "", &*reply.value);
      ReplyState decoded;
      RecordingResult receiver(&decoded);
      Check(envelope != nullptr && codec.DecodeAndProcessResponseEnvelope(
                envelope->data(), envelope->size(), &receiver),
            "actual StandardMethodCodec error envelope preserves structured details");
      CheckBrokerFailureDetails(decoded, item.code, item.stage, original_error);
    }
  }
  for (const DWORD closed_pipe : {DWORD{ERROR_BROKEN_PIPE},
                                  DWORD{ERROR_PIPE_NOT_CONNECTED}, DWORD{ERROR_NO_DATA}}) {
    ReplyState reply;
    std::vector<uint8_t> response;
    CompletePrivilegedCall(std::make_unique<RecordingResult>(&reply), false,
        ExchangeFailure::kResponseUnavailable, &response, closed_pipe);
    CheckBrokerFailureDetails(reply, "broker_unavailable", "broker_response", closed_pipe);
  }
  ReplyState refused_elevation;
  std::vector<uint8_t> response;
  CompletePrivilegedCall(std::make_unique<RecordingResult>(&refused_elevation), false,
      ExchangeFailure::kElevationCancelled, &response, ERROR_CANCELLED);
  CheckBrokerFailureDetails(refused_elevation, "connection_cancelled",
                            "broker_connection", ERROR_CANCELLED);
  ReplyState cancelled_transport;
  CompletePrivilegedCall(std::make_unique<RecordingResult>(&cancelled_transport), false,
      ExchangeFailure::kBrokerUnavailable, &response, ERROR_CANCELLED);
  CheckBrokerFailureDetails(cancelled_transport, "broker_unavailable",
                            "broker_connection", ERROR_CANCELLED);
  ReplyState timeout;
  CompletePrivilegedCall(std::make_unique<RecordingResult>(&timeout), false,
      ExchangeFailure::kResponseUnavailable, &response, ERROR_TIMEOUT);
  CheckBrokerFailureDetails(timeout, "broker_response_timeout", "broker_response", ERROR_TIMEOUT);
}

void TestBrokerFailureCapture() {
  const auto old_mode = fuzevpn_distribution::test_distribution_mode;
  const auto old_scm = scm_scenario;
  HANDLE old_cancel = client_cancel_event;
  inspect_pipe_connections = true;
  test_diagnostic_changes_error = true;
  client_cancel_event = nullptr;
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  scm_scenario = ScmScenario::running;
  scm_manager_queries = transport_open_attempts = transport_trust_queries = 0;
  transport_cancelled = false;
  transport_open_error = ERROR_NOT_SUPPORTED;
  std::vector<uint8_t> response;
  ExchangeFailure failure = ExchangeFailure::kNone;
  DWORD windows_error = 0xffffffffu;
  flutter::MethodCall<flutter::EncodableValue> call("wireguard.isConnected", nullptr);
  Check(!Exchange(call, false, &response, true, &failure, &windows_error) &&
        failure == ExchangeFailure::kBrokerUnavailable &&
        windows_error == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_INVALID_DATA,
        "actual Exchange snapshots the connection error before diagnostic changes errno");
  Check(scm_manager_queries == 1 && transport_open_attempts == 1,
        "failure capture queries only simulated SCM identity and never retries a terminal pipe error");
  flutter::MethodCall<flutter::EncodableValue> oversized("wireguard.isConnected",
      std::make_unique<flutter::EncodableValue>(std::string(2 * 1024 * 1024, 'x')));
  SetLastError(ERROR_NOT_SUPPORTED);
  windows_error = 0xffffffffu;
  Check(!Exchange(oversized, false, &response, true, &failure, &windows_error) &&
        failure == ExchangeFailure::kRequestWriteFailed &&
        windows_error == ERROR_SUCCESS && transport_open_attempts == 1,
        "local request rejection clears stale Windows state and never opens a pipe");

  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::portable;
  decline_portable_elevation = true;
  flutter::MethodCall<flutter::EncodableValue> prepare("wireguard.prepareConnection", nullptr);
  Check(!Exchange(prepare, true, &response, true, &failure, &windows_error) &&
        failure == ExchangeFailure::kElevationCancelled &&
        windows_error == ERROR_CANCELLED && GetLastError() == ERROR_INVALID_DATA,
        "an explicitly dismissed elevation survives bootstrap and diagnostic cleanup");
  declined_portable_error = ERROR_REPARSE_POINT_ENCOUNTERED;
  Check(!Exchange(prepare, true, &response, true, &failure, &windows_error) &&
        failure == ExchangeFailure::kPortableFolderUnsupported &&
        windows_error == ERROR_REPARSE_POINT_ENCOUNTERED,
        "AUDIT8516-304 a portable folder that cannot be used is named");
  // AUDIT8516-305: the person accepted, then the helper refused.
  const auto shown = [&] {
    ReplyState reply;
    const bool exchanged = Exchange(prepare, true, &response, true, &failure, &windows_error);
    CompletePrivilegedCall(std::make_unique<RecordingResult>(&reply), exchanged, failure, &response, windows_error);
    CheckBrokerFailureDetails(reply, reply.code.c_str(), "broker_connection",
        refused_portable_error ? refused_portable_error : declined_portable_error);
    return reply.code;
  };
  const struct { DWORD error; const char* code; } refusals[] = {
      {ERROR_FILE_NOT_FOUND, "portable_file_unavailable"},
      {ERROR_VIRUS_INFECTED, "portable_file_unavailable"},
      {ERROR_SHARING_VIOLATION, "portable_file_unavailable"},
      // A file of the folder that does not match the helper's own list.
      {ERROR_INVALID_DATA, "portable_file_unavailable"},
      {ERROR_INVALID_IMAGE_HASH, "portable_file_unavailable"},
      // The previous helper or the installed service is not done yet.
      {ERROR_BUSY, "broker_busy"},
      {ERROR_SINGLE_INSTANCE_APP, "runtime_owned_by_another_user"},
      // The journal of the installed service, not a file of this copy.
      {ERROR_INTERNAL_DB_CORRUPTION, "broker_unavailable"},
      {ERROR_SERVICE_ALREADY_RUNNING, "installed_copy_active"},
      {ERROR_ACCESS_DENIED, "permission_denied"},
      {ERROR_REPARSE_POINT_ENCOUNTERED, "portable_folder_unsupported"},
      {ERROR_DISK_FULL, "broker_unavailable"},
      {ERROR_CANCELLED, "broker_unavailable"}};
  for (const auto& refusal : refusals) {
    refused_portable_error = refusal.error;
    Check(shown() == refusal.code,
          ("AUDIT8516-305 the reason of the portable helper is lost, Windows error " +
           std::to_string(refusal.error)).c_str());
  }
  refused_portable_error = ERROR_SUCCESS;
  // Windows did not start the helper at all.
  declined_portable_error = ERROR_VIRUS_INFECTED;
  Check(shown() == "portable_file_unavailable",
        "AUDIT8516-305 a helper blocked by the antivirus is reported as an unavailable service");
  declined_portable_error = ERROR_CANCELLED;
  decline_portable_elevation = false;
  test_diagnostic_changes_error = false;
  inspect_pipe_connections = false;
  client_cancel_event = old_cancel;
  scm_scenario = old_scm;
  fuzevpn_distribution::test_distribution_mode = old_mode;
}

// AUDIT8516-298: the elevated helper of an administrator release fails to
// reach the service. A program of the account may have replaced the folder.
void TestReleaseHelperWritesNoProfile() {
  const auto old_mode = fuzevpn_distribution::test_distribution_mode;
  const auto old_scm = scm_scenario;
  HANDLE old_cancel = client_cancel_event;
  client_cancel_event = nullptr;
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  scm_scenario = ScmScenario::running;
  std::filesystem::path folder;
  Check(BeginRealStoreFiles(&folder), "use real diagnostic files in the test folder");
  const auto files = [&folder] {
    std::error_code ignored;
    size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(folder, ignored))
      count += entry.is_regular_file() ? 1 : 0;
    return count;
  };
  const size_t before = files();
  test_real_diagnostics = true;
  inspect_pipe_connections = true;
  transport_cancelled = false;
  transport_open_error = ERROR_ACCESS_DENIED;
  const int code = RequestRuntimeReleaseAsHelper();
  inspect_pipe_connections = false;
  Check(code == ERROR_SERVICE_NOT_ACTIVE, "a failed exchange is returned as an exit code");
  Check(files() == before,
        "AUDIT8516-298 the elevated release helper writes no file in the user's profile");
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_real_diagnostics = false;
  EndRealStoreFiles();
  // The unelevated interface keeps the trace of that failure.
  test_written_diagnostic.clear();
  RecordElevatedReleaseFailure(ERROR_SERVICE_NOT_ACTIVE);
  Check(test_written_diagnostic.ends_with(" area=broker event=connection_failed code=1062\r\n"),
        "AUDIT8516-298 the interface records why the release helper failed");
  test_written_diagnostic.clear();
  for (const DWORD answered : {DWORD{ERROR_SUCCESS}, DWORD{ERROR_CANCELLED},
                               DWORD{ERROR_ACCESS_DENIED}, DWORD{ERROR_GEN_FAILURE}})
    RecordElevatedReleaseFailure(answered);
  Check(test_written_diagnostic.empty(), "an answered or declined release is no failed connection");
  client_cancel_event = old_cancel;
  scm_scenario = old_scm;
  fuzevpn_distribution::test_distribution_mode = old_mode;
}

// AUDIT8516-305: the helper ends before it answers. cmd.exe stands for it.
void TestPortableHelperEnd() {
  const auto helper = [](DWORD exit_code) {
    std::wstring command = L"cmd.exe /d /c exit " + std::to_wstring(exit_code);
    wchar_t system[MAX_PATH]{};
    GetSystemDirectoryW(system, MAX_PATH);
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION process{};
    Check(CreateProcessW((std::wstring(system) + L"\\cmd.exe").c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, system, &startup, &process) != FALSE, "stand-in helper");
    CloseHandle(process.hThread);
    return process.hProcess;
  };
  const std::wstring name = L"\\\\.\\pipe\\FuzeVPN.HelperEnd.Test." + std::to_wstring(GetCurrentProcessId());
  const auto server = [&name] {
    return CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 1024, 1024, 0, nullptr);
  };
  // The error of a wait for a helper that never opens the pipe.
  const auto connect = [&server](HANDLE process, HANDLE cancelled) {
    const HANDLE pipe = server();
    OVERLAPPED io{};
    io.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    DWORD transferred = 0;
    Check(!ConnectNamedPipe(pipe, &io) && GetLastError() == ERROR_IO_PENDING, "stand-in pipe");
    const bool done = fuzevpn_portable::WaitForHelper(pipe, &io, process, cancelled, &transferred);
    const DWORD error = GetLastError();
    CloseHandle(io.hEvent);
    CloseHandle(pipe);
    return done ? ERROR_SUCCESS : error;
  };
  const struct { DWORD exit_code; DWORD expected; } ends[] = {
      {ERROR_FILE_NOT_FOUND, ERROR_FILE_NOT_FOUND}, {ERROR_ACCESS_DENIED, ERROR_ACCESS_DENIED},
      {ERROR_SUCCESS, ERROR_PROCESS_ABORTED}};
  for (const auto& [exit_code, expected] : ends) {
    const HANDLE process = helper(exit_code);
    const DWORD error = connect(process, nullptr);
    CloseHandle(process);
    Check(error == expected, ("AUDIT8516-305 the end of the helper is reported as Windows error " +
          std::to_string(error) + " instead of " + std::to_string(expected)).c_str());
  }
  const HANDLE running = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
  const HANDLE cancelled = CreateEventW(nullptr, TRUE, TRUE, nullptr);
  Check(connect(running, cancelled) == ERROR_CANCELLED, "a cancelled wait stays a cancellation");
  CloseHandle(cancelled);
  CloseHandle(running);

  // It opened the pipe, then ended without an answer.
  const HANDLE pipe = server();
  const HANDLE client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
  Check(client != INVALID_HANDLE_VALUE, "stand-in client");
  CloseHandle(client);
  const HANDLE process = helper(ERROR_BUSY);
  std::uint32_t answer = 0;
  const bool read = fuzevpn_portable::TransferWithHelper(pipe, &answer, sizeof(answer), false, process, nullptr);
  const DWORD error = GetLastError();
  CloseHandle(process);
  CloseHandle(pipe);
  Check(!read && error == ERROR_BUSY,
        ("AUDIT8516-305 a closed pipe hides the reason of the helper, Windows error " +
         std::to_string(error)).c_str());
}

void TestPassiveBrokerTransport() {
  const auto old_scm = scm_scenario;
  const auto old_mode = fuzevpn_distribution::test_distribution_mode;
  HANDLE old_cancel = client_cancel_event;
  inspect_pipe_connections = true;
  client_cancel_event = transport_cancel_handle;
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  const auto reset = [] {
    scm_scenario = ScmScenario::running;
    scm_manager_queries = transport_open_attempts = transport_trust_queries = 0;
    transport_ticks = transport_cancel_at = 0;
    transport_cancelled = false;
    transport_open_error = ERROR_PIPE_BUSY;
  };
  const auto connect = [](bool diagnostic = false) {
    bool installation = true;
    DWORD elevation_error = ERROR_SUCCESS;
    HANDLE pipe = ConnectToBroker(false, true, &installation, &elevation_error, diagnostic);
    const auto error = GetLastError();
    Check(!installation, "passive pipe connection never requests installation");
    SetLastError(error);
    return pipe;
  };
  reset();
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY &&
      transport_ticks == 2000 && transport_open_attempts > 1 && transport_trust_queries == 0,
      "actual passive ConnectToBroker retries a running service for exactly two virtual seconds");
  reset();
  Check(connect(true) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY &&
      transport_ticks == 0 && transport_open_attempts == 1 && scm_manager_queries == 1 &&
      transport_trust_queries == 0,
      "diagnostic single-attempt connection verifies identity without waiting or starting the service");
  reset(); transport_open_error = ERROR_ACCESS_DENIED;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED &&
      transport_open_attempts == 1 && transport_ticks == 0 && scm_manager_queries == 1,
      "actual pipe authentication/access denial is terminal before retries");
  reset(); transport_cancelled = true;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CANCELLED &&
      transport_open_attempts == 0 && scm_manager_queries == 0,
      "pre-cancelled passive transport performs no connection or service query");
  reset(); transport_cancel_at = 75;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CANCELLED &&
      transport_ticks == 75 && transport_open_attempts == 2,
      "passive transport cancellation interrupts its first wait without a new pipe request");
  reset(); scm_scenario = ScmScenario::query_failed;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED &&
      transport_open_attempts == 0 && transport_trust_queries == 0 && transport_ticks == 0,
      "unknown SCM status remains explicit and cannot launch an installed or portable fallback");
  reset(); scm_scenario = ScmScenario::absent;
  // The unsigned-development detection (signature queries) exists only in
  // development test builds; a production-policy binary never performs it.
  const bool development_detection = fuzevpn_broker::kDevelopmentBrokerCompiled;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND &&
      transport_open_attempts == 0 &&
      (transport_trust_queries > 0) == development_detection && transport_ticks == 0,
      "confirmed absent service never connects to a stale endpoint or static fallback");
  reset(); transport_open_error = ERROR_INVALID_PARAMETER;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER &&
      transport_open_attempts == 1 &&
      (transport_trust_queries > 0) == development_detection && scm_manager_queries == 1,
      "nonretryable pipe error is preserved across unsigned-development detection");
  inspect_pipe_connections = false;
  client_cancel_event = old_cancel;
  scm_scenario = old_scm;
  fuzevpn_distribution::test_distribution_mode = old_mode;
}

void TestStoppedServiceStartsWithoutElevation() {
  const auto old_scm = scm_scenario;
  const auto old_mode = fuzevpn_distribution::test_distribution_mode;
  HANDLE old_cancel = client_cancel_event;
  inspect_pipe_connections = true;
  inspect_service_start = true;
  client_cancel_event = transport_cancel_handle;
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  const auto reset = [](ScmScenario scenario) {
    scm_scenario = scenario;
    scm_manager_queries = transport_open_attempts = transport_trust_queries = 0;
    transport_ticks = transport_cancel_at = 0;
    transport_cancelled = false;
    // A terminal pipe answer ends each wait after its first attempt.
    transport_open_error = ERROR_ACCESS_DENIED;
    service_start_calls = installer_launches = service_status_queries = 0;
    service_start_error = ERROR_SUCCESS;
    service_runs_after_start = true;
    handoff_mutex_error = ERROR_FILE_NOT_FOUND;
  };
  bool installation = false;
  const auto connect = [&installation] {
    installation = false;
    DWORD elevation_error = ERROR_SUCCESS;
    return ConnectToBroker(true, true, &installation, &elevation_error);
  };

  reset(ScmScenario::stopped);
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED &&
        service_start_calls == 1 && installer_launches == 0 && !installation &&
        transport_open_attempts == 1,
        "a stopped registered service is started directly and its pipe is opened without elevation");

  reset(ScmScenario::stopped); service_runs_after_start = false;
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND &&
        service_start_calls == 1 && installer_launches == 0 && !installation &&
        !transport_cancelled,
        "a started service that stops again ends the wait at once, reporting the pipe error");

  reset(ScmScenario::stopped); handoff_mutex_error = ERROR_ACCESS_DENIED;
  Check(connect() == INVALID_HANDLE_VALUE && service_start_calls == 0 &&
        (installer_launches == 1 || installation),
        "a held portable hand-off lease is never raced by a direct start");

  // AUDIT8516-297: a portable copy runs its engine in another session.
  const std::wstring portable_pipe = L"\\\\.\\pipe\\FuzeAuditPortableEngine-" +
      std::to_wstring(GetCurrentProcessId());
  // As in production, this account has no access to that pipe.
  SECURITY_ATTRIBUTES engine_security{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
  Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)", SDDL_REVISION_1,
            &engine_security.lpSecurityDescriptor, nullptr) != FALSE, "protect the engine's pipe");
  HANDLE engine_pipe = CreateNamedPipeW(portable_pipe.c_str(),
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      1, 1024, 1024, 0, &engine_security);
  LocalFree(engine_security.lpSecurityDescriptor);
  Check(engine_pipe != INVALID_HANDLE_VALUE, "create the portable engine's pipe");
  fuzevpn_ipc::test_published_pipe = portable_pipe;
  const auto exchange = [](ReplyState* reply) {
    std::vector<uint8_t> response;
    ExchangeFailure failure = ExchangeFailure::kNone;
    DWORD windows_error = ERROR_SUCCESS;
    flutter::MethodCall<flutter::EncodableValue> call("wireguard.prepareConnection", nullptr);
    const bool exchanged = Exchange(call, true, &response, true, &failure, &windows_error);
    CompletePrivilegedCall(std::make_unique<RecordingResult>(reply), exchanged, failure,
                           &response, windows_error);
  };
  reset(ScmScenario::stopped); handoff_mutex_error = ERROR_ACCESS_DENIED;
  ReplyState reply;
  exchange(&reply);
  Check(installer_launches == 0 && service_start_calls == 0 &&
        reply.code == "runtime_owned_by_another_user",
        "AUDIT8516-297 no elevation is asked for while a portable copy holds the runtime");
  CheckBrokerFailureDetails(reply, "runtime_owned_by_another_user", "broker_connection",
                            ERROR_BUSY);
  // Without the marker nobody holds the runtime: the engine has just ended.
  reset(ScmScenario::stopped);
  Check(connect() == INVALID_HANDLE_VALUE && service_start_calls == 1,
        "the service starts as soon as the portable copy has ended");
  if (engine_pipe != INVALID_HANDLE_VALUE) CloseHandle(engine_pipe);
  // The record of an engine that crashed, and a marker any account can create.
  reset(ScmScenario::stopped); handoff_mutex_error = ERROR_ACCESS_DENIED;
  Check(connect() == INVALID_HANDLE_VALUE && service_start_calls == 0 &&
        (installer_launches == 1 || installation),
        "a stale record and a marker alone still leave the elevated installer");
  fuzevpn_ipc::test_published_pipe.clear();

  reset(ScmScenario::stopped); service_start_error = ERROR_ACCESS_DENIED;
  Check(connect() == INVALID_HANDLE_VALUE && service_start_calls == 1 &&
        (installer_launches == 1 || installation),
        "a start refused by an older service ACL falls back to the elevated installer");

  reset(ScmScenario::absent);
  Check(connect() == INVALID_HANDLE_VALUE && service_start_calls == 0 &&
        (installer_launches == 1 || installation),
        "a missing service still needs the elevated installer");

  reset(ScmScenario::running);
  Check(connect() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED &&
        service_start_calls == 0 && installer_launches == 0 && !installation,
        "a running service is neither started again nor installed");

  inspect_service_start = false;
  inspect_pipe_connections = false;
  client_cancel_event = old_cancel;
  scm_scenario = old_scm;
  fuzevpn_distribution::test_distribution_mode = old_mode;
}

void TestRuntimeStatusFailures() {
  for (const auto mode : {fuzevpn_distribution::Mode::unavailable,
                         fuzevpn_distribution::Mode::installed}) {
    fuzevpn_distribution::test_distribution_mode = mode;
    bool detection_failed = false;
    if (mode == fuzevpn_distribution::Mode::unavailable) {
      Check(!PrivilegedRuntimePresence(&detection_failed).has_value() && detection_failed,
          "presence captures an unavailable distribution before reporting it");
    }
    // A later successful discovery must never relabel the original failure.
    fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
    const auto discovery_queries = fuzevpn_distribution::test_distribution_queries;
    ReplyState reply;
    SetLastError(ERROR_ACCESS_DENIED);
    CompleteRuntimeStatusFailure(std::make_unique<RecordingResult>(&reply), detection_failed);
    Check(fuzevpn_distribution::test_distribution_queries == discovery_queries,
          "reporting a runtime failure never repeats discovery or masks its origin");
    Check(reply.replied && reply.code == (mode == fuzevpn_distribution::Mode::unavailable
        ? "runtime_detection_failed" : "runtime_status_unavailable"),
        "unknown distribution and runtime reads have distinct error codes");
    const auto* details = reply.value ? std::get_if<flutter::EncodableMap>(&*reply.value) : nullptr;
    const auto found = details ? details->find(flutter::EncodableValue("win32_error")) :
                                flutter::EncodableMap::const_iterator{};
    Check(details && details->size() == 1 && found != details->end() &&
        std::get<int64_t>(found->second) == ERROR_ACCESS_DENIED,
        "failure details retain the Windows code and disclose no paths or account data");
    Check(test_written_diagnostic.find("code=5") != std::string::npos,
        "diagnostic retains the original failure without writing the user's store");
  }
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
}

// AUDIT8516-296: the delayed start of the service, while a portable copy runs.
void TestServiceStartBesidePortableEngine() {
  using fuzevpn_handoff::RuntimeClaim;
  const auto claim = [](std::vector<bool> runtime_free, bool helper_promises) {
    size_t attempt = 0;
    return fuzevpn_handoff::ClaimRuntimeOrDefer(
        [&] { return attempt < runtime_free.size() && runtime_free[attempt++]; },
        [helper_promises] { return helper_promises; });
  };
  Check(claim({true}, false) == RuntimeClaim::acquired, "a free runtime is taken at once");
  Check(claim({false, false}, true) == RuntimeClaim::deferred,
        "AUDIT8516-296 the helper of a portable copy will start the service: no failure to report");
  Check(claim({false, false}, false) == RuntimeClaim::refused,
        "a runtime held without that promise stays a failure, which Windows retries");
  Check(claim({false, true}, true) == RuntimeClaim::acquired,
        "an engine that ends while the service asks leaves it the runtime");
}

void TestServiceIdleHandoff() {
  // No durable record of a real hand-off is read or erased here.
  const auto previous_decline = decline_idle_yield;
  decline_idle_yield = [](bool) {};
  const auto previous_status_handle = service_status_handle;
  service_status_handle = reinterpret_cast<SERVICE_STATUS_HANDLE>(static_cast<ULONG_PTR>(108));
  inspect_service_status = true;
  const auto confirm_yield = +[](DWORD*) { return true; };
  service_yield_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  const auto reset = [&]() {
    runtime_ownership = fuzevpn::RuntimeOwnership{};
    service_idle_request.Clear(); service_accepts_yield.store(true);
    test_protection_known = true; test_wireguard_stopped = true;
    test_openvpn_stopped = true; test_wireguard_protection = test_openvpn_protection = false;
    inspected_service_status_updates = 0; inspected_service_state = SERVICE_RUNNING;
    ResetEvent(service_yield_event); ResetEvent(service_stop_event);
  };
  reset();
  Check(VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr) == NO_ERROR &&
      WaitForSingleObject(service_yield_event, 0) == WAIT_OBJECT_0 &&
      WaitForSingleObject(service_stop_event, 0) == WAIT_TIMEOUT,
      "SCM idle command queues a distinct wake without requesting service STOP");
  Check(ConsumeServiceIdleHandoff(confirm_yield) && !service_accepts_yield.load(),
      "serialized worker accepts confirmed idle service and forbids further handoff requests");
  reset();
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  Check(!ConsumeServiceIdleHandoff(+[](DWORD* error) {
        if (error != nullptr) *error = ERROR_ACCESS_DENIED;
        return false;
      }) && service_accepts_yield.load() && inspected_service_status_updates == 0 &&
      inspected_service_state == SERVICE_RUNNING &&
      WaitForSingleObject(service_stop_event, 0) == WAIT_TIMEOUT,
      "failed durable confirmation preserves RUNNING service without publishing STOP_PENDING");
  reset();
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  runtime_ownership.AuthorizeMutation("another-user", true);
  Check(!ConsumeServiceIdleHandoff(confirm_yield) && service_accepts_yield.load(),
      "concurrent prepare reservation prevents yield even before a tunnel or filters exist");
  SetEvent(service_yield_event);
  Check(!ConsumeServiceIdleHandoff(confirm_yield) && WaitForSingleObject(service_yield_event, 0) == WAIT_TIMEOUT,
      "late wake after a consumed request is cleared without a busy loop");
  reset(); test_wireguard_stopped = false;
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  Check(!ConsumeServiceIdleHandoff(confirm_yield), "active tunnel cannot yield service");
  reset(); test_wireguard_protection = true;
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  Check(!ConsumeServiceIdleHandoff(confirm_yield), "retained protection cannot yield service");
  reset(); test_protection_known = false;
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  Check(!ConsumeServiceIdleHandoff(confirm_yield), "unknown filtering policy cannot yield service");
  reset(); service_accepts_yield.store(false);
  Check(VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr) == ERROR_SERVICE_CANNOT_ACCEPT_CTRL &&
      !service_idle_request.Pending(), "service not ready refuses control");
  reset();
  Check(service_idle_request.Queue(1) && !service_idle_request.Consume(1 + fuzevpn_handoff::kRequestLifetimeMs,
      false, true), "expired request cannot stop service after helper abandonment");
  reset();
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  Check(VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr) == ERROR_BUSY,
      "duplicate queued request is refused");
  reset(); service_accepts_yield.store(false);
  CloseHandle(service_yield_event); CloseHandle(service_stop_event);
  service_yield_event = service_stop_event = nullptr;
  service_status_handle = previous_status_handle;
  inspect_service_status = false;
  decline_idle_yield = previous_decline;
}

void TestRuntimeOwnership() {
  using Ownership = fuzevpn::RuntimeOwnership;
  using Authorization = Ownership::Authorization;
  Ownership owner;
  Check(owner.AuthorizeMutation("account-a", std::nullopt) ==
            Authorization::state_unavailable && !owner.HasOwner(),
        "unknown runtime cannot be adopted by a client");
  Check(owner.AuthorizeMutation("account-a", false) ==
            Authorization::state_unavailable && !owner.HasOwner(),
        "orphaned active runtime cannot be adopted by a client");
  Check(owner.AuthorizeMutation("account-a", true) == Authorization::allowed,
        "first account reserves confirmed idle runtime");
  Check(owner.AuthorizeMutation("account-b", true) == Authorization::another_user,
        "idle preparation reservation remains bound to its account");
  owner.ReleaseIfIdle(std::nullopt);
  owner.ReleaseIfIdle(false);
  Check(owner.OwnedByAnotherUser("account-b") &&
        owner.AuthorizeMutation("account-a", std::nullopt) == Authorization::allowed,
        "owner may recover while another account cannot mutate uncertain state");
  owner.ReleaseIfIdle(true);
  Check(!owner.HasOwner() &&
        owner.AuthorizeMutation("account-b", true) == Authorization::allowed,
        "confirmed explicit release allows a new account to reserve runtime");

  // Exercise the production dispatcher with tunnel stubs. No service, WFP,
  // real account token or diagnostic file is touched by this integration test.
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  runtime_ownership = Ownership();
  test_runtime_user = "account-a";
  test_wireguard_stopped = true;
  test_openvpn_stopped = true;
  test_wireguard_protection = false;
  test_openvpn_protection = false;
  test_native_mutations = 0;
  auto dispatch = [](const std::string& method,
                     const flutter::EncodableValue* arguments = nullptr) {
    bool shutdown = false;
    const auto response = Dispatch(EncodedCall(method, arguments), &shutdown,
                                   nullptr, nullptr, false);
    ReplyState state;
    RecordingResult result(&state);
    const bool decoded = flutter::StandardMethodCodec::GetInstance()
        .DecodeAndProcessResponseEnvelope(response.data(), response.size(), &result);
    Check(decoded, "production dispatcher response remains a valid envelope");
    return state;
  };
  auto diagnostic = [&](bool expected_owned, bool expected_other) {
    const auto queries = test_snapshot_queries;
    const auto mutations = test_native_mutations;
    const auto managers = scm_manager_queries;
    const auto response = dispatch("diagnostics.collectSnapshot");
    const flutter::EncodableValue expected(flutter::EncodableMap{
        {flutter::EncodableValue("test_user"), flutter::EncodableValue(test_runtime_user)},
        {flutter::EncodableValue("test_owned"), flutter::EncodableValue(expected_owned)},
        {flutter::EncodableValue("test_other_user"), flutter::EncodableValue(expected_other)},
    });
    Check(response.code == "success" && response.value && *response.value == expected &&
          test_snapshot_queries == queries + 1 && test_native_mutations == mutations &&
          scm_manager_queries == managers,
        "diagnostics dispatch performs only one synthetic observation with exact ownership flags");
  };
  diagnostic(false, false);
  Check(!runtime_ownership.HasOwner(), "diagnostics does not reserve an idle runtime");
  test_wireguard_stopped = std::nullopt;
  test_protection_known = false;
  diagnostic(false, false);
  Check(!runtime_ownership.HasOwner(), "diagnostics observes uncertain orphan state without mutation authorization or ownership");
  test_wireguard_stopped = true;
  test_protection_known = true;
  const flutter::EncodableValue options(flutter::EncodableMap{});
  Check(dispatch("wireguard.prepareConnection", &options).code == "success" &&
        test_wireguard_protection, "first account prepares mocked protected runtime");
  diagnostic(true, false);
  Check(runtime_ownership.HasOwner() && !runtime_ownership.OwnedByAnotherUser("account-a"),
        "diagnostics preserves the caller's existing reservation");
  test_runtime_user = "account-b";
  diagnostic(false, true);
  Check(runtime_ownership.HasOwner() && runtime_ownership.OwnedByAnotherUser("account-b") && test_wireguard_protection,
        "another account may obtain redacted diagnostics without taking or releasing ownership");
  const unsigned before = test_native_mutations;
  Check(dispatch("wireguard.disconnect").code == "runtime_owned_by_another_user" &&
        dispatch("openvpn.disconnect").code == "runtime_owned_by_another_user" &&
        dispatch("wireguard.reconnect").code == "runtime_owned_by_another_user" &&
        test_native_mutations == before && test_wireguard_protection,
        "other account rejected before either native handler or reconnect cache is touched");
  const auto status = dispatch("wireguard.networkProtectionStatus");
  const auto* map = status.value ? std::get_if<flutter::EncodableMap>(&*status.value) : nullptr;
  bool other_owner = false;
  if (map != nullptr) {
    const auto found = map->find(flutter::EncodableValue("ownedByAnotherUser"));
    const auto* flag = found == map->end() ? nullptr : std::get_if<bool>(&found->second);
    other_owner = flag != nullptr && *flag;
  }
  Check(status.code == "success" && other_owner,
        "status discloses only another-account ownership, without exposing its SID");
  const auto ranges_disclosed = [&] {
    const auto read = dispatch("wireguard.networkProtectionStatus");
    const auto* values = read.value ? std::get_if<flutter::EncodableMap>(&*read.value) : nullptr;
    Check(values != nullptr, "AUDIT8516-237 the state is readable");
    return values && values->count(flutter::EncodableValue("splitTunnelUnroutedRanges")) != 0;
  };
  Check(!ranges_disclosed(), "AUDIT8516-237 the ranges of another account are never disclosed");
  test_runtime_user = "account-a";
  Check(ranges_disclosed(), "AUDIT8516-237 the owner reads its own ranges");
  test_wireguard_stopped = std::nullopt;
  Check(dispatch("wireguard.disconnect").code == "success" && runtime_ownership.HasOwner(),
        "unknown stop confirmation cannot release account ownership");
  test_wireguard_stopped = true;
  Check(dispatch("wireguard.disconnect").code == "success" && !runtime_ownership.HasOwner(),
        "owner release requires confirmed absence of both tunnels and all protections");
  test_runtime_user = "account-b";
  Check(dispatch("wireguard.prepareConnection", &options).code == "success",
        "second account can reserve after explicit confirmed release");
  dispatch("wireguard.disconnect");

  test_runtime_user = "account-a";
  const flutter::EncodableValue account(flutter::EncodableMap{
      {flutter::EncodableValue("accountId"), flutter::EncodableValue("web-account-a")},
  });
  const flutter::EncodableValue identity(flutter::EncodableMap{
      {flutter::EncodableValue("accountId"), flutter::EncodableValue("web-account-a")},
      {flutter::EncodableValue("deviceId"), flutter::EncodableValue("device-a")},
  });
  Check(dispatch("wireguard.getOrCreatePublicKey", &account).code == "success" &&
        !runtime_ownership.HasOwner(),
        "standalone identity request releases its temporary idle reservation");
  Check(dispatch("wireguard.reconnect").code == "success" &&
        !runtime_ownership.HasOwner(),
        "standalone reconnect without a cached tunnel releases an idle reservation");
  dispatch("wireguard.prepareConnection", &options);
  // Model a preparation with every WFP option disabled. The enrolment still
  // owns its sequence while asynchronous API work follows key/CSR generation.
  test_wireguard_protection = false;
  Check(dispatch("wireguard.getOrCreatePublicKey", &account).code == "success" &&
        dispatch("openvpn.getOrCreateCsr", &identity).code == "success" &&
        dispatch("wireguard.reconnect").code == "success" &&
        runtime_ownership.HasOwner(),
        "identity work cannot release an existing idle enrolment reservation");
  test_runtime_user = "account-b";
  Check(dispatch("wireguard.disconnect").code == "runtime_owned_by_another_user" &&
        dispatch("wireguard.resolveApiAddresses").code == "runtime_owned_by_another_user",
        "another account cannot interrupt enrolment with all WFP options disabled");
  test_runtime_user = "account-a";
  Check(dispatch("wireguard.disconnect").code == "success" && !runtime_ownership.HasOwner(),
        "explicit cancellation releases the idle enrolment reservation");

  // The tunnel of account A dropped without a kill switch and its attempts to
  // come back fail, while its session stays open.
  const auto fail_from_owner = [&](std::optional<bool> stopped, bool protection) {
    test_wireguard_connect_error.clear();
    dispatch("wireguard.prepareConnection", &options);
    test_wireguard_stopped = stopped;
    test_wireguard_protection = protection;
    test_wireguard_connect_error = "wireguard_start_failed";
    const bool failed = dispatch("wireguard.reconnect").code == "wireguard_start_failed";
    const bool kept = runtime_ownership.HasOwner();
    test_wireguard_connect_error.clear();
    test_wireguard_stopped = true;
    return failed && kept;
  };
  Check(fail_from_owner(false, false) && fail_from_owner(std::nullopt, false) &&
        fail_from_owner(true, true),
        "a failed attempt keeps the owner of a tunnel, of a kill switch and of an unknown state");
  Check(!fail_from_owner(true, false) && !runtime_ownership.HasOwner(),
        "AUDIT8516-291 a failed attempt that leaves no tunnel and no block frees the runtime");
  test_runtime_user = "account-b";
  Check(dispatch("wireguard.prepareConnection", &options).code == "success",
        "AUDIT8516-291 another account can then connect");
  dispatch("wireguard.disconnect");
  test_runtime_user = "account-a";

  // Nothing is attempted any more (automatic reconnection off): the OpenVPN
  // engine is still there, with neither tunnel nor block.
  static ULONGLONG clock = 0;
  const auto previous_clock = lost_runtime_clock;
  lost_runtime_clock = [] { return clock; };
  const auto lose_tunnel = [&](ULONGLONG now) {
    clock = now;
    test_runtime_user = "account-a";
    dispatch("wireguard.prepareConnection", &options);
    test_wireguard_protection = false;
    test_openvpn_stopped = false;
    test_runtime_user = "account-b";
  };
  const auto owned_by_another = [&](ULONGLONG now) {
    clock = now;
    const auto status = dispatch("wireguard.networkProtectionStatus");
    const auto* values = status.value ? std::get_if<flutter::EncodableMap>(&*status.value) : nullptr;
    const auto found = values ? values->find(flutter::EncodableValue("ownedByAnotherUser"))
                              : flutter::EncodableMap::const_iterator{};
    return values && found != values->end() && found->second == flutter::EncodableValue(true);
  };
  const auto ranges_listed = [&](ULONGLONG now) {
    clock = now;
    const auto status = dispatch("wireguard.networkProtectionStatus");
    const auto* values = status.value ? std::get_if<flutter::EncodableMap>(&*status.value) : nullptr;
    return !values || values->count(flutter::EncodableValue("splitTunnelUnroutedRanges")) != 0;
  };
  // The other account's window reads the state every four seconds.
  const auto watch = [&](ULONGLONG from, ULONGLONG to) {
    bool owned = true;
    for (ULONGLONG now = from; now < to; now += 4000) owned = owned_by_another(now) && owned;
    return owned;
  };
  lose_tunnel(1000);
  Check(watch(1000, 61000) && dispatch("wireguard.prepareConnection", &options).code ==
            "runtime_owned_by_another_user" && !test_openvpn_stopped,
        "a tunnel that has just dropped stays reserved for its owner");
  test_openvpn_disconnect_stops = true;
  Check(!owned_by_another(61000) && !ranges_listed(61000),
        "AUDIT8516-237 nor are they with a runtime its owner lost");
  Check(!owned_by_another(61000) && runtime_ownership.OwnedByAnotherUser("account-b") &&
        !test_openvpn_stopped,
        "AUDIT8516-291 a runtime its owner lost for a minute is offered, not taken, by a reading");
  Check(dispatch("wireguard.disconnect").code == "runtime_owned_by_another_user" &&
        !test_openvpn_stopped, "another account still cannot stop it for nothing");
  Check(dispatch("wireguard.prepareConnection", &options).code == "success" &&
        test_openvpn_stopped && runtime_ownership.OwnedByAnotherUser("account-a"),
        "AUDIT8516-291 the attempt of another account stops what is left and takes the runtime");
  dispatch("wireguard.disconnect");
  // The window that read the offer no longer sees another owner: it stops
  // reading, and its account connects when it likes.
  for (const ULONGLONG later : {30000ULL, 600000ULL}) {
    const ULONGLONG dropped = clock + 1000;
    lose_tunnel(dropped);
    const bool offered = watch(dropped, dropped + 60000) && !owned_by_another(dropped + 60000);
    clock = dropped + 60000 + later;
    Check(offered && dispatch("wireguard.prepareConnection", &options).code == "success" &&
          runtime_ownership.OwnedByAnotherUser("account-a"),
          "AUDIT8516-291 an offered runtime stays offered while nobody reads it");
    dispatch("wireguard.disconnect");
  }
  const auto offer = [&](ULONGLONG dropped) {
    lose_tunnel(dropped);
    return watch(dropped, dropped + 60000) && !owned_by_another(dropped + 60000);
  };
  const bool offered_before_attempt = offer(2000000);
  lose_tunnel(2070000);  // The owner tries again, for nothing.
  Check(offered_before_attempt && dispatch("wireguard.prepareConnection", &options).code ==
            "runtime_owned_by_another_user" && runtime_ownership.OwnedByAnotherUser("account-b"),
        "a request of the owner withdraws the offer");
  const bool offered_before_block = offer(3000000);
  test_wireguard_protection = true;
  const bool withheld = owned_by_another(3070000);
  test_wireguard_protection = false;
  Check(offered_before_block && withheld && owned_by_another(3074000),
        "a block that comes back withdraws the offer for another minute");
  lose_tunnel(4000000);
  Check(watch(4000000, 4050000), "the owner's tunnel dropped again");
  lose_tunnel(4050000);
  Check(watch(4050000, 4100000), "an attempt of the owner restarts the delay");
  test_wireguard_protection = true;
  Check(watch(4100000, 4200000), "a block is never offered");
  test_wireguard_protection = false;
  Check(owned_by_another(4200000) && owned_by_another(4300000),
        "two distant readings do not prove that the tunnel stayed down");
  watch(4304000, 4360000);
  test_openvpn_disconnect_stops = false;
  Check(!owned_by_another(4360000) && dispatch("wireguard.prepareConnection", &options).code ==
            "runtime_owned_by_another_user" && runtime_ownership.OwnedByAnotherUser("account-b"),
        "an engine that cannot be stopped keeps its owner");
  lost_runtime_clock = previous_clock;
  lost_runtime_watch.Reset();
  test_openvpn_stopped = true;
  test_runtime_user = "account-a";
  runtime_ownership = Ownership();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

void TestOpenVpnExceptionDispatch() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  runtime_ownership = fuzevpn::RuntimeOwnership{};
  test_runtime_user = "account-openvpn-exception";
  test_wireguard_stopped = test_openvpn_stopped = true;
  test_wireguard_protection = false;
  test_openvpn_protection = false;
  test_protection_known = true;
  Check(runtime_ownership.AuthorizeMutation(test_runtime_user, true) ==
        fuzevpn::RuntimeOwnership::Authorization::allowed, "reserve synthetic OpenVPN owner");
  test_openvpn_protection = true;
  for (const auto mode : {1u, 2u}) {
    test_openvpn_exception = mode;
    bool shutdown = false;
    std::vector<uint8_t> response;
    try {
      response = Dispatch(EncodedCall("openvpn.reconnect"),
                          &shutdown, nullptr, nullptr, false);
    } catch (...) {
      Check(false, "OpenVPN exception escaped the dispatcher and would terminate the service");
      continue;
    }
    ReplyState reply;
    RecordingResult receiver(&reply);
    Check(flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
        response.data(), response.size(), &receiver), "exception produces a complete broker response");
    CheckBrokerFailureDetails(reply, "openvpn_connection_failed", "openvpn_native_exception", ERROR_SUCCESS);
    Check(std::string(response.begin(), response.end()).find("private-openvpn-profile-detail") == std::string::npos,
          "native exception text never leaves the service");
    Check(!shutdown && test_openvpn_protection && runtime_ownership.HasOwner(),
          "exception retains filtering and ownership instead of claiming successful cleanup");
  }
  test_openvpn_exception = 0;
  bool shutdown = false;
  const auto next = Dispatch(EncodedCall("openvpn.isConnected"), &shutdown, nullptr, nullptr, false);
  Check(fuzevpn_ipc::ValidateResponseEnvelope(next.data(), next.size()),
        "the broker remains able to answer the next request after an OpenVPN exception");
  test_openvpn_protection = false;
  runtime_ownership.ReleaseIfIdle(true);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}
ReplyState DispatchAs(const std::string& method, const flutter::EncodableValue* arguments,
                      bool administrator, std::vector<uint8_t>* raw = nullptr) {
  bool shutdown = false;
  const auto response = Dispatch(EncodedCall(method, arguments), &shutdown,
                                 nullptr, nullptr, false, administrator);
  if (raw != nullptr) *raw = response;
  ReplyState state;
  RecordingResult result(&state);
  Check(fuzevpn_ipc::ValidateResponseEnvelope(response.data(), response.size()) &&
        flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
            response.data(), response.size(), &result),
        "dispatcher response remains a valid bounded envelope");
  return state;
}

void ResetSyntheticRuntime() {
  runtime_ownership = fuzevpn::RuntimeOwnership{};
  test_wireguard_stopped = true;
  test_openvpn_stopped = true;
  test_wireguard_protection = test_openvpn_protection = false;
  test_protection_known = true;
  test_native_mutations = 0;
  test_wireguard_hook = nullptr;
}

std::string DetailText(const ReplyState& reply, const char* key) {
  const auto* map = reply.value ? std::get_if<flutter::EncodableMap>(&*reply.value) : nullptr;
  if (map == nullptr) return {};
  const auto found = map->find(flutter::EncodableValue(key));
  const auto* text = found == map->end() ? nullptr : std::get_if<std::string>(&found->second);
  return text == nullptr ? std::string() : *text;
}

bool ReplyFlag(const ReplyState& reply, const char* key) {
  const auto* map = reply.value ? std::get_if<flutter::EncodableMap>(&*reply.value) : nullptr;
  if (map == nullptr) return false;
  const auto found = map->find(flutter::EncodableValue(key));
  const auto* flag = found == map->end() ? nullptr : std::get_if<bool>(&found->second);
  return flag != nullptr && *flag;
}

// Audit section 6: caller authorization executed, not searched in the source.
void TestCallerAuthorization() {
  const std::wstring expected = L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe";
  unsigned trust_queries = 0;
  const auto trusted = [&](const std::wstring&) { ++trust_queries; return true; };
  const auto untrusted = [&](const std::wstring&) { ++trust_queries; return false; };
  Check(IsAuthorizedUiImage(L"c:\\program files\\fuzevpn\\FUZEVPN_WINDOWS.EXE", expected, trusted) &&
        trust_queries == 1,
        "the signed sibling UI is admitted whatever the path case");
  trust_queries = 0;
  for (const wchar_t* forged : {
           L"C:\\Users\\Public\\fuzevpn_windows.exe",
           L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe.evil",
           L"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe",
           L"C:\\Program Files\\FuzeVPN\\sub\\fuzevpn_windows.exe",
           L"\\\\?\\C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe", L""}) {
    Check(!IsAuthorizedUiImage(forged, expected, trusted),
          "a copy, a lookalike or another FuzeVPN binary is never an authorized caller");
  }
  Check(trust_queries == 0, "a mismatched path is refused before any signature query");
  // Exactly the literal's characters (path, NUL, 'x'): the former explicit
  // length 49 read past the end of the 47-element literal (AddressSanitizer).
  static constexpr wchar_t kEmbeddedNul[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe\0x";
  Check(!IsAuthorizedUiImage(std::wstring(kEmbeddedNul, std::size(kEmbeddedNul) - 1),
                             expected, trusted),
        "an embedded NUL cannot truncate the compared image path");
  Check(!IsAuthorizedUiImage(expected, expected, untrusted) && trust_queries == 1,
        "the exact sibling path is refused when its signature does not verify");
  Check(!IsAuthorizedUiImage(expected, L"", trusted), "an unknown installation admits nobody");

  // A real pipe whose client is this unsigned test executable.
  PipePair pipes(30);
  Check(ServiceClientToken(pipes.server) == nullptr,
        "the service refuses a pipe client that is not the signed sibling UI");

  // Administrator decision from real tokens only.
  HANDLE process_token = nullptr;
  Check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE |
                         TOKEN_ASSIGN_PRIMARY, &process_token) != FALSE, "open own token");
  HANDLE impersonation = nullptr;
  if (process_token != nullptr) {
    DuplicateTokenEx(process_token, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                     SecurityImpersonation, TokenImpersonation, &impersonation);
  }
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  BYTE administrators[SECURITY_MAX_SID_SIZE]{};
  DWORD sid_size = sizeof(administrators);
  BOOL member = FALSE;
  Check(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &sid_size) != FALSE,
        "build the Administrators SID");
  const bool expected_admin = impersonation != nullptr &&
      GetTokenInformation(impersonation, TokenElevation, &elevation, sizeof(elevation), &returned) &&
      elevation.TokenIsElevated != 0 &&
      CheckTokenMembership(impersonation, administrators, &member) && member;
  Check(impersonation != nullptr && IsElevatedAdministratorToken(impersonation) == expected_admin,
        "the administrator decision follows the caller token's elevation and group");
  Check(!IsElevatedAdministratorToken(nullptr), "no token is never an administrator");
  // Same account with BUILTIN\Administrators disabled (as in a filtered UAC
  // token): never an administrator, even when the test runs elevated.
  HANDLE restricted = nullptr;
  SID_AND_ATTRIBUTES disabled{administrators, 0};
  if (process_token != nullptr &&
      CreateRestrictedToken(process_token, 0, 1, &disabled, 0, nullptr, 0, nullptr, &restricted)) {
    HANDLE restricted_impersonation = nullptr;
    DuplicateTokenEx(restricted, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                     SecurityImpersonation, TokenImpersonation, &restricted_impersonation);
    Check(restricted_impersonation != nullptr &&
          !IsElevatedAdministratorToken(restricted_impersonation),
          "a token whose Administrators SID is deny-only cannot release another account's runtime");
    if (restricted_impersonation != nullptr) CloseHandle(restricted_impersonation);
    CloseHandle(restricted);
  } else {
    Check(false, "create a restricted token for the negative administrator check");
  }
  const std::string own_sid = TokenUserSidString(impersonation);
  Check(own_sid.rfind("S-1-", 0) == 0, "caller identity is the token's SID string");
  if (impersonation != nullptr) CloseHandle(impersonation);
  if (process_token != nullptr) CloseHandle(process_token);
}

// Audit M6: only an elevated administrator may stop another account's
// runtime, and only through the explicit broker.releaseRuntime request.
void TestAdministratorRelease() {
  using Ownership = fuzevpn::RuntimeOwnership;
  using Authorization = Ownership::Authorization;
  Ownership owner;
  Check(owner.AuthorizeMutation("account-a", true) == Authorization::allowed &&
        owner.AuthorizeRelease("account-b", false, true) == Authorization::another_user &&
        owner.AuthorizeRelease("account-b", true, true) == Authorization::administrator_release &&
        owner.AuthorizeMutation("account-b", true) == Authorization::another_user &&
        owner.owner() == "account-a",
        "an administrator release never transfers ownership; a standard account is refused");
  Check(owner.AuthorizeRelease("account-a", false, std::nullopt) == Authorization::allowed,
        "the owner keeps its ordinary release");
  Check(owner.AuthorizeRelease("account-a", true, true) == Authorization::administrator_release,
        "AUDIT8516-607 a release approved with the owner's own password is one too");
  Check(owner.AuthorizeRelease("", true, true) == Authorization::state_unavailable,
        "an unidentified caller is refused even with an administrator token");

  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  const flutter::EncodableValue options(flutter::EncodableMap{});
  test_runtime_user = "account-a";
  test_api_address_lookups = 0;
  test_api_address_lookup_late = false;
  Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success" &&
        test_wireguard_protection, "owner arms the synthetic persistent policy");
  Check(test_api_address_lookups == 1 && !test_api_address_lookup_late,
        "AUDIT8516-109 the API address is learnt before the protection is armed");
  test_amneziawg_running = true;
  Check(DispatchAs("openvpn.prepareConnection", &options, false).code == "tunnel_active" &&
        test_api_address_lookups == 1, "AUDIT8516-109 a refused preparation learns nothing");
  test_amneziawg_running = false;
  test_runtime_user = "account-b";
  unsigned mutations = test_native_mutations;
  Check(DispatchAs("wireguard.disconnect", nullptr, false).code == "runtime_owned_by_another_user" &&
        DispatchAs("broker.releaseRuntime", nullptr, false).code == "runtime_owned_by_another_user" &&
        test_native_mutations == mutations && test_wireguard_protection,
        "a standard account still cannot stop another account's runtime");
  Check(DispatchAs("wireguard.prepareConnection", &options, true).code ==
            "runtime_owned_by_another_user" &&
        DispatchAs("wireguard.reconnect", nullptr, true).code == "runtime_owned_by_another_user" &&
        test_native_mutations == mutations,
        "an administrator cannot connect over another account's runtime, only stop it");
  Check(DispatchAs("broker.releaseRuntime", nullptr, true).code == "success" &&
        !test_wireguard_protection && !runtime_ownership.HasOwner(),
        "an elevated administrator stops both protocols and releases the owner");
  Check(test_written_diagnostic.ends_with(" area=broker event=releaseRuntime_succeeded\r\n"),
        "AUDIT8516-193 the release ends with a line the local reader knows");
  Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success" &&
        runtime_ownership.owner() == "account-b",
        "the released runtime can be reserved by the next account");
  test_runtime_user = "account-a";
  mutations = test_native_mutations;
  Check(DispatchAs("wireguard.disconnect", nullptr, true).code == "runtime_owned_by_another_user" &&
        DispatchAs("openvpn.disconnect", nullptr, true).code == "runtime_owned_by_another_user" &&
        runtime_ownership.owner() == "account-b" && test_native_mutations == mutations &&
        test_wireguard_protection,
        "an elevated UI's ordinary Disconnect never stops another account's runtime");
  Check(DispatchAs("broker.releaseRuntime", nullptr, true).code == "success" &&
        !runtime_ownership.HasOwner(),
        "only the explicit administrator release does");
  test_runtime_user = "account-b";
  Check(DispatchAs("broker.releaseRuntime", nullptr, false).code == "success" &&
        !runtime_ownership.HasOwner(),
        "an explicit release of an idle runtime borrows and returns it");

  // The window of the account that lost its VPN this way may be in the middle
  // of an attempt: nothing it asks takes the VPN back before it has read so.
  ResetSyntheticRuntime();
  const auto release_told = [](const char* account) -> std::int64_t {
    test_runtime_user = account;
    const auto status = DispatchAs("wireguard.networkProtectionStatus", nullptr, false);
    const auto* values = status.value ? std::get_if<flutter::EncodableMap>(&*status.value) : nullptr;
    Check(values != nullptr, "AUDIT8516-519 the state is readable");
    if (values == nullptr) return -1;
    const auto found = values->find(flutter::EncodableValue("administratorRelease"));
    // Zero is said too: without it, the window takes the service for an older one.
    return found == values->end() ? -1 : found->second.LongValue();
  };
  const auto refused_until_read = [&](const char* method) {
    const unsigned before = test_native_mutations;
    return DispatchAs(method, &options, false).code == "connection_cancelled" &&
        test_native_mutations == before && !runtime_ownership.HasOwner();
  };
  test_runtime_user = "account-a";
  DispatchAs("wireguard.prepareConnection", &options, false);
  Check(release_told("account-a") == 0, "AUDIT8516-519 without a release nothing is told");
  DispatchAs("wireguard.disconnect", nullptr, false);
  DispatchAs("wireguard.prepareConnection", &options, false);
  Check(release_told("account-a") == 0, "AUDIT8516-519 the owner's own Disconnect is no such release");
  test_runtime_user = "account-b";
  test_wireguard_stopped = std::nullopt;
  DispatchAs("broker.releaseRuntime", nullptr, true);
  test_wireguard_stopped = true;
  Check(runtime_ownership.owner() == "account-a" && release_told("account-a") == 0,
        "AUDIT8516-519 a release that is not confirmed is not told");
  test_runtime_user = "account-b";
  DispatchAs("broker.releaseRuntime", nullptr, true);
  test_runtime_user = "account-a";
  Check(refused_until_read("wireguard.prepareConnection") &&
        refused_until_read("wireguard.prepareAmneziaWgConnection") &&
        refused_until_read("openvpn.prepareConnection") &&
        refused_until_read("wireguard.reconnect") && refused_until_read("openvpn.reconnect"),
        "AUDIT8516-519 an attempt from before the release takes nothing back");
  Check(DispatchAs("wireguard.disconnect", nullptr, false).code == "success" &&
        refused_until_read("wireguard.reconnect"),
        "AUDIT8516-519 a Disconnect is still accepted, and tells nothing");
  test_protection_known = false;
  DispatchAs("wireguard.networkProtectionStatus", nullptr, false);
  test_protection_known = true;
  Check(refused_until_read("wireguard.reconnect"),
        "AUDIT8516-519 a state that could not be read told nothing");
  Check(release_told("account-b") == 0 && release_told("account-c") == 0,
        "AUDIT8516-519 no other account learns of the release");
  test_runtime_user = "account-a";
  Check(refused_until_read("wireguard.reconnect"),
        "AUDIT8516-519 what another account reads does not count");
  const auto first = release_told("account-a");
  Check(first > 0 && release_told("account-a") == first,
        "AUDIT8516-519 the account is told which release it was");
  Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success" &&
        runtime_ownership.owner() == "account-a",
        "AUDIT8516-519 the account that knows of it can connect");
  Sleep(50);
  test_runtime_user = "account-b";
  DispatchAs("broker.releaseRuntime", nullptr, true);
  Check(release_told("account-a") > first, "AUDIT8516-519 a second release has another number");
  // Taken by another account meanwhile, that is what the window learns.
  test_runtime_user = "account-a";
  DispatchAs("wireguard.prepareConnection", &options, false);
  test_runtime_user = "account-b";
  DispatchAs("broker.releaseRuntime", nullptr, true);
  DispatchAs("wireguard.prepareConnection", &options, false);
  test_runtime_user = "account-a";
  Check(DispatchAs("wireguard.reconnect", nullptr, false).code == "runtime_owned_by_another_user",
        "AUDIT8516-519 the VPN of another account is still refused as such");

  // The administrator whose password approves the release may own that VPN: its
  // window, left open in the other session, is told like any other.
  ResetSyntheticRuntime();
  test_runtime_user = "account-a";
  Check(DispatchAs("broker.releaseRuntime", nullptr, true).code == "success" &&
        release_told("account-a") == 0,
        "AUDIT8516-607 without a VPN there is nothing to release");
  DispatchAs("wireguard.prepareConnection", &options, false);
  Check(DispatchAs("wireguard.disconnect", nullptr, true).code == "success" &&
        release_told("account-a") == 0,
        "AUDIT8516-607 the owner's own Disconnect is no such release, even elevated");
  DispatchAs("wireguard.prepareConnection", &options, false);
  test_wireguard_stopped = std::nullopt;
  DispatchAs("broker.releaseRuntime", nullptr, true);
  test_wireguard_stopped = true;
  Check(runtime_ownership.owner() == "account-a" && release_told("account-a") == 0,
        "AUDIT8516-607 a release that is not confirmed is not told");
  Check(DispatchAs("broker.releaseRuntime", nullptr, true).code == "success" &&
        !test_wireguard_protection && !runtime_ownership.HasOwner(),
        "AUDIT8516-607 the owner's password releases its VPN");
  Check(refused_until_read("wireguard.prepareConnection") &&
        refused_until_read("wireguard.prepareAmneziaWgConnection") &&
        refused_until_read("openvpn.prepareConnection") &&
        refused_until_read("wireguard.reconnect") && refused_until_read("openvpn.reconnect"),
        "AUDIT8516-607 its window takes nothing back");
  Check(release_told("account-b") == 0 && release_told("account-a") > 0,
        "AUDIT8516-607 its window alone is told");
  test_runtime_user = "account-a";
  Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success",
        "AUDIT8516-607 the next press connects");

  // Without a kill switch, an attempt that fails frees the VPN until the next
  // one: a release approved in between must stop that one as well.
  const auto fails = [&](const std::string& method) {
    test_runtime_user = "account-a";
    test_wireguard_connect_error = "wireguard_start_failed";
    test_openvpn_exception = method.rfind("openvpn.", 0) == 0 ? 1 : 0;
    const auto reply = DispatchAs(method, &options, false);
    test_wireguard_connect_error.clear();
    test_openvpn_exception = 0;
    Check(reply.code != "success" && !runtime_ownership.HasOwner(),
          "AUDIT8516-616 a failed attempt leaves no owner");
  };
  const auto release = [](const char* administrator) {
    test_runtime_user = administrator;
    return DispatchAs("broker.releaseRuntime", nullptr, true).code == "success" &&
        !runtime_ownership.HasOwner();
  };
  for (const char* method : {"wireguard.reconnect", "openvpn.reconnect", "openvpn.prepareConnection"}) {
    for (const char* administrator : {"account-b", "account-a"}) {
      ResetSyntheticRuntime();
      fails(method);
      Check(release(administrator), "AUDIT8516-616 the release that follows succeeds");
      test_runtime_user = "account-a";
      Check(refused_until_read("wireguard.prepareConnection") &&
            refused_until_read("wireguard.prepareAmneziaWgConnection") &&
            refused_until_read("openvpn.prepareConnection") &&
            refused_until_read("wireguard.reconnect") && refused_until_read("openvpn.reconnect"),
            "AUDIT8516-616 the next automatic attempt takes nothing back");
      const auto told = release_told("account-a");
      Check(told > 0 && release_told("account-b") == 0, "AUDIT8516-616 that window alone is told");
      Check(release("account-b") && release_told("account-a") == told,
            "AUDIT8516-616 a second release finds nothing more");
      test_runtime_user = "account-a";
      Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success" &&
            runtime_ownership.owner() == "account-a",
            "AUDIT8516-616 the next press connects");
    }
  }
  // What only borrows the VPN does not end that recovery.
  ResetSyntheticRuntime();
  fails("wireguard.reconnect");
  for (const char* account : {"account-a", "account-b"}) {
    test_runtime_user = account;
    DispatchAs("wireguard.getOrCreatePublicKey", nullptr, false);
  }
  DispatchAs("wireguard.disconnect", nullptr, false);
  test_wireguard_stopped = std::nullopt;
  Check(!release("account-a") && !release("account-b") && release_told("account-a") == 0,
        "AUDIT8516-616 a release that is not confirmed is not told");
  test_wireguard_stopped = true;
  Check(release("account-b") && release_told("account-a") > 0,
        "AUDIT8516-616 a request that takes nothing changes nothing");
  // An account that gave the VPN up itself has nothing to be told.
  ResetSyntheticRuntime();
  fails("wireguard.reconnect");
  test_runtime_user = "account-a";
  DispatchAs("wireguard.disconnect", nullptr, false);
  Check(release("account-b") && release_told("account-a") == 0,
        "AUDIT8516-616 a Disconnect ends the recovery");
  fails("wireguard.reconnect");
  test_runtime_user = "account-a";
  DispatchAs("wireguard.prepareConnection", &options, false);
  DispatchAs("wireguard.disconnect", nullptr, false);
  Check(release("account-b") && release_told("account-a") == 0,
        "AUDIT8516-616 a connection made since does too");
  // Taken by another account meanwhile, the VPN released is that one.
  fails("wireguard.reconnect");
  test_runtime_user = "account-b";
  DispatchAs("wireguard.prepareConnection", &options, false);
  Check(release("account-c") && release_told("account-a") == 0 && release_told("account-b") > 0,
        "AUDIT8516-616 the account that holds the VPN is told");
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

// Audit M6 (remedy 3): a block restored from a connection attempt that never
// reached its tunnel has no owner. Any account may stop or replace it; a
// borrowed request leaves it unowned; a live tunnel is never adopted.
void TestUnownedRetainedBlock() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  const flutter::EncodableValue options(flutter::EncodableMap{});
  const auto restore_unowned = [] {
    ResetSyntheticRuntime();
    test_wireguard_protection = true;
    test_unowned_protection = true;
  };
  restore_unowned();
  test_runtime_user = "account-b";
  Check(!runtime_ownership.HasOwner() &&
        DispatchAs("wireguard.disconnect", nullptr, false).code == "success" &&
        !test_wireguard_protection && !runtime_ownership.HasOwner(),
        "any standard account may Disconnect a restored block nobody owns");
  restore_unowned();
  const flutter::EncodableValue account(flutter::EncodableMap{
      {flutter::EncodableValue("accountId"), flutter::EncodableValue("web-account-b")},
  });
  Check(DispatchAs("wireguard.getOrCreatePublicKey", &account, false).code == "success" &&
        !runtime_ownership.HasOwner() && test_wireguard_protection,
        "a borrowed request leaves the restored block unowned");
  test_runtime_user = "account-a";
  Check(DispatchAs("broker.releaseRuntime", nullptr, false).code == "success" &&
        !test_wireguard_protection && !runtime_ownership.HasOwner(),
        "the account that armed it may release it without elevation, like any other");
  restore_unowned();
  test_runtime_user = "account-b";
  Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success" &&
        runtime_ownership.owner() == "account-b" && !test_unowned_protection,
        "a new attempt replaces the restored block and owns its policy while it runs");
  test_runtime_user = "account-a";
  Check(DispatchAs("wireguard.disconnect", nullptr, false).code == "runtime_owned_by_another_user" &&
        test_wireguard_protection, "that live attempt is then protected from other accounts");
  // Not adoptable: an orphaned policy that is not such a block, or a tunnel
  // still running beside it.
  ResetSyntheticRuntime();
  test_wireguard_protection = true;
  Check(DispatchAs("wireguard.disconnect", nullptr, false).code == "runtime_status_unavailable" &&
        test_wireguard_protection, "an owned policy whose owner is unknown is never adopted");
  restore_unowned();
  test_wireguard_stopped = false;
  Check(DispatchAs("wireguard.disconnect", nullptr, false).code == "runtime_status_unavailable" &&
        test_wireguard_protection, "a running tunnel is never adopted, even beside an unowned block");
  test_wireguard_stopped = std::nullopt;
  Check(DispatchAs("wireguard.disconnect", nullptr, false).code == "runtime_status_unavailable",
        "an unknown tunnel state is never adopted");
  test_unowned_protection = false;
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

// AUDIT8516-4: a request refused before it reaches an engine ends in the
// service's log like any other, with its cause.
void TestRefusedRequestsAreLogged() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  const flutter::EncodableValue options(flutter::EncodableMap{});
  test_runtime_user = "account-a";
  Check(DispatchAs("wireguard.prepareConnection", &options, false).code == "success", "account A takes the VPN");
  std::vector<std::string> writes;
  const auto refused = [&](const char* method, const std::string& code) {
    const std::string name(method), area = name.substr(0, name.find('.')), step = name.substr(area.size() + 1);
    writes.clear();
    test_diagnostic_writes = &writes;
    const auto reply = DispatchAs(name, &options, false);
    test_diagnostic_writes = nullptr;
    const auto at = [&](const std::string& ending) {
      return std::find_if(writes.begin(), writes.end(), [&](const std::string& line) {
        return line.ends_with(ending);
      }) - writes.begin();
    };
    const auto started = at(" event=" + step + "_started\r\n"), cause = at(" event=native_error code=" + code + "\r\n"),
        failed = at(" event=" + step + "_failed\r\n"), none = std::ssize(writes);
    return reply.code == code && started < cause && cause < failed && failed < none &&
        at("native_last_error.txt:" + name + '=' + code) < none &&
        at("native_last_operation.txt:" + name + "=failed") < none;
  };
  test_runtime_user = "account-b";
  Check(refused("openvpn.prepareConnection", "runtime_owned_by_another_user") &&
        refused("wireguard.prepareConnection", "runtime_owned_by_another_user"),
        "AUDIT8516-4 a request refused for another account's VPN is logged as failed, with its cause");
  test_maintenance_blocked = true;
  Check(refused("wireguard.prepareConnection", "maintenance_in_progress"),
        "AUDIT8516-4 a request refused during an update is logged as failed, with its cause");
  test_maintenance_blocked = false;
  test_runtime_user.clear();
  Check(refused("wireguard.prepareConnection", "runtime_status_unavailable"),
        "AUDIT8516-4 a request without a Windows account is logged as failed, with its cause");
  ResetSyntheticRuntime();
  test_runtime_user = "account-a";
  test_protection_user_ok = false;
  Check(refused("wireguard.prepareConnection", "runtime_status_unavailable"),
        "AUDIT8516-4 an owner Windows cannot bind is logged as failed, with its cause");
  test_protection_user_ok = true;
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

// Audit M6: the owner's last logoff, or another account's arrival while the
// owner has no session, releases its runtime once that other account is active;
// a restart (however long), Fast Startup or sleep, a remaining session or an
// unknown presence never does.
void TestOwnerLogoffRelease() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  const auto previous_query = owner_presence_query;
  static fuzevpn_session::OwnerPresence presence = fuzevpn_session::OwnerPresence::absent;
  static std::vector<DWORD> excluded;
  static unsigned queries = 0;
  static std::string session_account;
  owner_presence_query = [](const std::string& owner, const std::string& session,
                            const std::vector<DWORD>& logged_off) {
    ++queries;
    session_account = session;
    excluded = logged_off;
    return owner == "account-a" ? presence : fuzevpn_session::OwnerPresence::absent;
  };
  const flutter::EncodableValue options(flutter::EncodableMap{});
  const auto prepare = [&] {
    ResetSyntheticRuntime();
    service_logoff_queue.Clear();
    queries = 0;
    test_runtime_user = "account-a";
    DispatchAs("wireguard.prepareConnection", &options, false);
  };
  // AUDIT8516-294: the UI of "account-a" runs in the session of "account-h".
  const auto previous_session_account = client_session_account;
  static std::string hosting;
  client_session_account = [](HANDLE) { return hosting; };
  const auto prepare_from = [&](const std::string& session_user) {
    hosting = session_user;
    bool shutdown = false;
    Dispatch(EncodedCall("wireguard.prepareConnection", &options), &shutdown, nullptr, nullptr,
             false, false, GetCurrentProcess());
    return runtime_ownership.session_account();
  };
  prepare();
  Check(prepare_from("account-h") == "account-h" && test_protection_session_user == "account-h",
        "AUDIT8516-294 the account whose session shows the owner's window is remembered");
  Check(prepare_from("") == "account-h", "an unreadable session keeps the last known account");
  Check(DispatchAs("wireguard.isConnected", nullptr, false).code == "success" &&
        runtime_ownership.session_account() == "account-h",
        "a status request changes nothing");
  presence = fuzevpn_session::OwnerPresence::present;
  service_logoff_queue.Check(fuzevpn_session::UnbiasedMilliseconds() -
                             fuzevpn_session::kLogonCheckDelayMs - 1);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 1 && session_account == "account-h" &&
        runtime_ownership.HasOwner() && test_wireguard_protection,
        "AUDIT8516-294 the presence check knows which session the owner uses");
  Check(prepare_from("account-a").empty() && test_protection_session_user.empty(),
        "the owner back in its own session is looked for there only");
  Check(prepare_from("account-h") == "account-h" &&
        DispatchAs("wireguard.disconnect", nullptr, false).code == "success" &&
        !runtime_ownership.HasOwner() && runtime_ownership.session_account().empty(),
        "a disconnect forgets the session with the owner");
  client_session_account = previous_session_account;
  const auto previous_shutting_down = system_shutting_down;
  static bool shutting_down = false;
  system_shutting_down = [] { return shutting_down; };
  const auto now = [] { return fuzevpn_session::UnbiasedMilliseconds(); };
  const ULONGLONG overdue = now() - fuzevpn_session::kOwnerLogoffGraceMs - 1;

  prepare();
  service_logoff_queue.Logoff(7, now());
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 0 && runtime_ownership.HasOwner(),
        "nothing is released before the logoff grace has elapsed");
  prepare();
  presence = fuzevpn_session::OwnerPresence::replaced;
  service_logoff_queue.Logoff(7, overdue);
  Check(ProcessOwnerLogoffs(nullptr, nullptr) && queries == 1 &&
        excluded == std::vector<DWORD>{7} && !runtime_ownership.HasOwner() &&
        !test_wireguard_protection,
        "the owner's last logoff beside an active account stops the runtime and removes its persistent policy");
  prepare();
  presence = fuzevpn_session::OwnerPresence::absent;
  service_logoff_queue.Logoff(7, overdue);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 1 &&
        excluded == std::vector<DWORD>{7} && runtime_ownership.HasOwner() &&
        test_wireguard_protection &&
        service_logoff_queue.NextTimeout(now()) == INFINITE,
        "AUDIT8516-105 a logoff followed by a long shutdown phase keeps the persistent policy");
  const auto notify = [](DWORD event, DWORD session) {
    WTSSESSION_NOTIFICATION change{sizeof(WTSSESSION_NOTIFICATION), session};
    VpnServiceControlHandler(SERVICE_CONTROL_SESSIONCHANGE, event, &change, nullptr);
    return service_logoff_queue.NextTimeout(fuzevpn_session::UnbiasedMilliseconds());
  };
  for (const DWORD event : {WTS_CONSOLE_CONNECT, WTS_REMOTE_CONNECT, WTS_SESSION_UNLOCK,
                            WTS_SESSION_LOGON}) {
    service_logoff_queue.Clear();
    Check(notify(event, 8) <= fuzevpn_session::kLogonCheckDelayMs,
          "AUDIT8516-105 an account logging on, coming back or unlocking has the owner checked");
  }
  service_logoff_queue.Clear();
  Check(notify(WTS_SESSION_LOCK, 8) == INFINITE && notify(WTS_CONSOLE_DISCONNECT, 8) == INFINITE &&
        notify(WTS_REMOTE_DISCONNECT, 8) == INFINITE,
        "nobody arrives when a session is locked or left");
  presence = fuzevpn_session::OwnerPresence::replaced;
  service_logoff_queue.Check(now() - fuzevpn_session::kLogonCheckDelayMs - 1);
  Check(ProcessOwnerLogoffs(nullptr, nullptr) && !runtime_ownership.HasOwner() &&
        !test_wireguard_protection,
        "AUDIT8516-105 the retained runtime is released once another account is back");
  prepare();
  presence = fuzevpn_session::OwnerPresence::present;
  service_logoff_queue.Logoff(8, overdue);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && runtime_ownership.HasOwner() &&
        test_wireguard_protection,
        "another session of the owner keeps its runtime");
  prepare();
  presence = fuzevpn_session::OwnerPresence::unknown;
  service_logoff_queue.Logoff(9, overdue);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && runtime_ownership.HasOwner() &&
        test_wireguard_protection &&
        service_logoff_queue.NextTimeout(now()) != INFINITE,
        "an unknown presence keeps protection and schedules another check");
  prepare();
  presence = fuzevpn_session::OwnerPresence::absent;
  service_logoff_queue.Logoff(10, overdue);
  service_logoff_queue.Shutdown();
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 0 && runtime_ownership.HasOwner(),
        "a logoff that is part of a shutdown keeps the policy for the next boot");
  prepare();
  service_logoff_queue.Logoff(11, overdue);
  service_logoff_queue.Logon(11, now());
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 0 && runtime_ownership.HasOwner(),
        "a logon in that session replaces the pending release by a later check");
  prepare();
  presence = fuzevpn_session::OwnerPresence::present;
  service_logoff_queue.Logoff(11, overdue);
  service_logoff_queue.Logon(11, now() - fuzevpn_session::kLogonCheckDelayMs - 1);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 1 && excluded.empty() &&
        runtime_ownership.HasOwner() && test_wireguard_protection,
        "the owner logging on again keeps its runtime");
  prepare();
  presence = fuzevpn_session::OwnerPresence::replaced;
  service_logoff_queue.Logon(16, now() - fuzevpn_session::kLogonCheckDelayMs - 1);
  Check(ProcessOwnerLogoffs(nullptr, nullptr) && queries == 1 && !runtime_ownership.HasOwner() &&
        !test_wireguard_protection,
        "another account logging on while the restored owner has no session releases it");
  prepare();
  service_logoff_queue.Logoff(13, overdue);
  service_logoff_queue.Suspend();
  service_logoff_queue.Logoff(14, overdue);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 0 && runtime_ownership.HasOwner() &&
        service_logoff_queue.NextTimeout(now()) == INFINITE,
        "a suspend (Fast Startup, hibernation) cancels and refuses pending releases");
  VpnServiceControlHandler(SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMEAUTOMATIC, nullptr, nullptr);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 0 && runtime_ownership.HasOwner() &&
        test_wireguard_protection,
        "a resume never restores the releases cancelled by the suspend");
  Check(service_logoff_queue.NextTimeout(now()) <= fuzevpn_session::kLogonCheckDelayMs,
        "AUDIT8516-290 the owner whose release a sleep cancelled is checked after the wake");
  presence = fuzevpn_session::OwnerPresence::absent;
  service_logoff_queue.Resume(now() - fuzevpn_session::kLogonCheckDelayMs - 1);
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 1 && runtime_ownership.HasOwner() &&
        test_wireguard_protection && service_logoff_queue.NextTimeout(now()) == INFINITE,
        "a wake at the logon screen (Fast Startup) keeps the persistent policy");
  presence = fuzevpn_session::OwnerPresence::replaced;
  service_logoff_queue.Resume(now() - fuzevpn_session::kLogonCheckDelayMs - 1);
  Check(ProcessOwnerLogoffs(nullptr, nullptr) && !runtime_ownership.HasOwner() &&
        !test_wireguard_protection,
        "AUDIT8516-290 the account in front of the woken PC is freed from the absent owner's block");
  prepare();
  service_logoff_queue.Logoff(15, overdue);
  Check(ProcessOwnerLogoffs(nullptr, nullptr) && !runtime_ownership.HasOwner(),
        "logoffs after the resume are handled again");
  prepare();
  {
    // Queued before an hour of sleep the resume notification did not cancel.
    const ULONGLONG biased = GetTickCount64();
    service_logoff_queue.Logoff(17, overdue,
        biased - fuzevpn_session::kOwnerLogoffGraceMs - 1 - 3600000);
    Check(!service_logoff_queue.TakeDue(now(), nullptr, biased) &&
          service_logoff_queue.NextTimeout(now()) <= fuzevpn_session::kLogonCheckDelayMs,
          "AUDIT8516-290 a grace that spans a sleep is never decided: a new check follows");
  }
  service_logoff_queue.Logoff(17, overdue);
  shutting_down = true;
  Check(!ProcessOwnerLogoffs(nullptr, nullptr) && queries == 0 && runtime_ownership.HasOwner() &&
        service_logoff_queue.NextTimeout(now()) != INFINITE,
        "a shutdown that began during the grace keeps the policy");
  shutting_down = false;
  prepare();
  test_wireguard_stopped = std::nullopt;
  service_logoff_queue.Logoff(12, overdue);
  Check(ProcessOwnerLogoffs(nullptr, nullptr) && runtime_ownership.HasOwner() &&
        service_logoff_queue.NextTimeout(now()) != INFINITE,
        "an unconfirmed stop keeps ownership and retries later");
  owner_presence_query = previous_query;
  system_shutting_down = previous_shutting_down;
  service_logoff_queue.Clear();
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

// AUDIT8516-289 (AUDIT151-0): the service starts with the established policy
// of account A while account B already has the only session. The production
// loop runs here over the doubles above: no SCM, WFP, registry or WTS access.
void TestRestoredOwnerAtServiceStart() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  const auto previous_query = owner_presence_query;
  const auto previous_shutting_down = system_shutting_down;
  const auto previous_status_handle = service_status_handle;
  static std::atomic<unsigned> queries{0};
  static std::atomic<bool> other_account_active{false};
  static std::string session_account;
  owner_presence_query = [](const std::string& owner, const std::string& session,
                            const std::vector<DWORD>&) {
    session_account = session;
    ++queries;
    return owner != "account-a" ? fuzevpn_session::OwnerPresence::present
        : other_account_active.load() ? fuzevpn_session::OwnerPresence::replaced
                                      : fuzevpn_session::OwnerPresence::absent;
  };
  system_shutting_down = [] { return false; };
  service_status_handle = reinterpret_cast<SERVICE_STATUS_HANDLE>(static_cast<ULONG_PTR>(108));
  inspect_service_status = true;
  for (const bool restored : {false, true}) {
    ResetSyntheticRuntime();
    fuzevpn_service_endpoint_test::FixtureApi::Reset();
    static std::atomic<unsigned> disconnects{0};
    queries = disconnects = 0;
    other_account_active = restored;
    test_wireguard_hook = [](const std::string& method) {
      if (method == "disconnect") ++disconnects;
    };
    service_accepts_yield.store(false);
    service_yield_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    test_restored_user = restored ? "account-a" : "";
    test_restored_session_user = restored ? "account-h" : "";
    int result = -1;
    std::thread loop([&result] { result = RunVpnServiceLoop(); });
    for (int waited = 0; waited < 5000 && !service_accepts_yield.load(); waited += 10) Sleep(10);
    Sleep(200);  // The control thread has reached its wait.
    const bool serving = service_accepts_yield.load();
    Check(serving, "the service loop serves over its doubles");
    const DWORD next = service_logoff_queue.NextTimeout(fuzevpn_session::UnbiasedMilliseconds());
    if (!restored) {
      Check(next == INFINITE && queries.load() == 0,
            "a service start without a restored owner schedules no presence check");
    } else {
      test_wireguard_protection = true;  // Retained by the start-up cleanup.
      const unsigned before = disconnects.load();
      Check(next != INFINITE,
            "AUDIT8516-289 a service start checks whether the restored owner is present");
      for (DWORD waited = 0; serving && waited < fuzevpn_session::kLogonCheckDelayMs + 2000 &&
           disconnects.load() == before; waited += 50) Sleep(50);
      Check(disconnects.load() != before && queries.load() == 1,
            "AUDIT8516-289 an account already logged on is freed from the absent owner's block");
      Check(session_account == "account-h",
            "AUDIT8516-294 a restored owner is looked for in the session that showed its window");
    }
    SetEvent(service_stop_event);
    loop.join();
    Check(result == NO_ERROR && !runtime_ownership.HasOwner(),
          "the service loop stops cleanly without an owner");
    CloseHandle(service_yield_event);
    CloseHandle(service_stop_event);
    service_yield_event = service_stop_event = nullptr;
  }
  test_wireguard_hook = nullptr;
  test_restored_user.clear();
  test_restored_session_user.clear();
  service_status_handle = previous_status_handle;
  inspect_service_status = false;
  owner_presence_query = previous_query;
  system_shutting_down = previous_shutting_down;
  service_logoff_queue.Clear();
  fuzevpn_service_endpoint_test::FixtureApi::Reset();
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

// AUDIT8516-369: a portable engine was killed with its kill switch on. The
// installed service restored the block, then the same account's portable copy
// asks it to yield so that Disconnect can lift that block.
unsigned test_declined_yields = 0;
bool test_declined_for_another = false;
std::string test_yield_requester;
void TestRestoredBlockYieldsToItsAccount() {
  const auto previous_status_handle = service_status_handle;
  const auto previous_decline = decline_idle_yield;
  const auto previous_requester = yield_requester_account;
  const auto previous_confirm = confirm_idle_yield;
  service_status_handle = reinterpret_cast<SERVICE_STATUS_HANDLE>(static_cast<ULONG_PTR>(108));
  inspect_service_status = true;
  decline_idle_yield = [](bool another_account) {
    ++test_declined_yields;
    test_declined_for_another = another_account;
  };
  yield_requester_account = [] { return test_yield_requester; };
  confirm_idle_yield = [](DWORD*) { return true; };
  service_yield_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  const auto restored = [] {
    ResetSyntheticRuntime();
    service_idle_request.Clear(); service_accepts_yield.store(true);
    dco_upgrade_running = false; test_unowned_protection = false;
    ResetEvent(service_yield_event); ResetEvent(service_stop_event);
    runtime_ownership.AuthorizeMutation("account-a", true);
    test_wireguard_protection = true;
    restored_block_untouched = true;
    test_yield_requester = "account-a"; test_declined_yields = 0;
    VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  };
  restored();
  Check(ConsumeServiceIdleHandoff() && test_declined_yields == 0 && !service_accepts_yield.load(),
        "AUDIT8516-369 a restored block yields to the portable copy of its account");
  restored(); runtime_ownership = fuzevpn::RuntimeOwnership{}; test_unowned_protection = true;
  test_yield_requester = "account-b";
  Check(ConsumeServiceIdleHandoff() && test_declined_yields == 0,
        "a block that belongs to nobody yields to any account, as its Disconnect would lift it");
  const auto kept = [&](const char* message, unsigned declined = 1) {
    Check(!ConsumeServiceIdleHandoff() && service_accepts_yield.load() &&
          test_declined_yields == declined && test_wireguard_protection, message);
  };
  restored(); test_yield_requester = "account-b"; kept("a restored block never yields to another account");
  Check(test_declined_for_another, "AUDIT8516-369 the answer says that another account keeps its block");
  restored(); test_yield_requester.clear(); kept("nor to an account that is not established");
  Check(!test_declined_for_another, "an account that is not established is told nothing of the owner");
  restored(); test_wireguard_stopped = false; kept("nor with a WireGuard tunnel");
  Check(!test_declined_for_another, "the owner itself is sent to its installed copy");
  // Connected without a kill switch: no persistent block names the owner.
  restored(); test_wireguard_stopped = false; test_wireguard_protection = false;
  test_yield_requester = "account-b";
  Check(!ConsumeServiceIdleHandoff() && test_declined_yields == 1 && test_declined_for_another,
        "AUDIT8516-369 the answer says that the VPN belongs to another account");
  restored(); test_openvpn_stopped = false; kept("nor with an OpenVPN tunnel");
  restored(); restored_block_untouched = false; kept("nor once a request of the service used it");
  restored(); test_wireguard_stopped.reset(); kept("nor in an unknown tunnel state");
  restored(); runtime_ownership = fuzevpn::RuntimeOwnership{};
  kept("a block whose owner is unknown is kept");
  // Neither says that the service holds the VPN: the helper waits.
  const auto previous_defer = defer_idle_yield;
  defer_idle_yield = [] {};
  restored(); dco_upgrade_running = true; kept("nothing yields during a driver upgrade", 0);
  dco_upgrade_running = false;
  defer_idle_yield = previous_defer;
  restored(); test_protection_known = false; runtime_ownership = fuzevpn::RuntimeOwnership{};
  kept("an unknown filtering policy never yields", 0);
  // The requests the interface repeats do not touch the block; a command does.
  restored();
  test_runtime_user = "account-a";
  DispatchAs("wireguard.networkProtectionStatus", nullptr, false);
  Check(restored_block_untouched, "a status read leaves the restored block untouched");
  test_runtime_user = "account-b";
  DispatchAs("wireguard.disconnect", nullptr, false);
  Check(restored_block_untouched, "a refused request leaves the restored block untouched");
  test_runtime_user = "account-a";
  DispatchAs("wireguard.disconnect", nullptr, false);
  Check(!restored_block_untouched, "a command of its account ends the restored block");
  test_runtime_user = "S-1-5-21-1-2-3-1001";
  CloseHandle(service_yield_event); CloseHandle(service_stop_event);
  service_yield_event = service_stop_event = nullptr;

  // The whole loop: the service stops without an error and lets go of the
  // block as at any stop, which keeps the persistent filters.
  static std::atomic<unsigned> disconnects{0};
  static std::atomic<unsigned> confirmations{0};
  ResetSyntheticRuntime();
  fuzevpn_service_endpoint_test::FixtureApi::Reset();
  disconnects = confirmations = 0;
  confirm_idle_yield = [](DWORD*) { ++confirmations; return true; };
  const auto previous_query = owner_presence_query;
  owner_presence_query = [](const std::string&, const std::string&, const std::vector<DWORD>&) {
    return fuzevpn_session::OwnerPresence::present;
  };
  service_idle_request.Clear();
  service_accepts_yield.store(false);
  service_yield_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  test_restored_user = "account-a";
  test_yield_requester = "account-a";
  test_wireguard_protection = true;
  test_restored_block_survives_stop = true;
  int result = -1;
  std::thread loop([&result] { result = RunVpnServiceLoop(); });
  for (int waited = 0; waited < 5000 && !service_accepts_yield.load(); waited += 10) Sleep(10);
  const bool serving = service_accepts_yield.load();
  test_wireguard_hook = [](const std::string& method) { if (method == "disconnect") ++disconnects; };
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  for (int waited = 0; waited < 5000 && result == -1; waited += 10) Sleep(10);
  Check(serving && result == NO_ERROR && confirmations.load() == 1 && disconnects.load() == 1,
        "AUDIT8516-369 the service hands the block over and stops without an error");
  if (result == -1) SetEvent(service_stop_event);
  loop.join();
  test_wireguard_hook = nullptr;
  test_restored_block_survives_stop = false;
  test_restored_user.clear();
  owner_presence_query = previous_query;
  CloseHandle(service_yield_event); CloseHandle(service_stop_event);
  service_yield_event = service_stop_event = nullptr;
  service_status_handle = previous_status_handle;
  inspect_service_status = false;
  decline_idle_yield = previous_decline;
  yield_requester_account = previous_requester;
  confirm_idle_yield = previous_confirm;
  restored_block_untouched = false;
  service_logoff_queue.Clear();
  fuzevpn_service_endpoint_test::FixtureApi::Reset();
  ResetSyntheticRuntime();
}

// AUDIT8516-381: after a crash, the helper of a portable copy starts the
// installed service itself, then asks it to yield as soon as it runs. The
// service is still in the driver check of its start.
void TestIdleYieldDuringDriverCheck() {
  const auto previous_status_handle = service_status_handle;
  const auto previous_decline = decline_idle_yield;
  const auto previous_defer = defer_idle_yield;
  const auto previous_requester = yield_requester_account;
  const auto previous_confirm = confirm_idle_yield;
  const auto previous_query = owner_presence_query;
  static std::atomic<unsigned> confirmations{0}, declines{0}, deferrals{0};
  service_status_handle = reinterpret_cast<SERVICE_STATUS_HANDLE>(static_cast<ULONG_PTR>(381));
  inspect_service_status = true;
  confirm_idle_yield = [](DWORD*) { ++confirmations; return true; };
  decline_idle_yield = [](bool) { ++declines; };
  defer_idle_yield = [] { ++deferrals; };
  yield_requester_account = [] { return std::string("account-a"); };
  owner_presence_query = [](const std::string&, const std::string&, const std::vector<DWORD>&) {
    return fuzevpn_session::OwnerPresence::present;
  };
  service_yield_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  const auto restored = [] {
    ResetSyntheticRuntime();
    confirmations = declines = deferrals = 0;
    service_idle_request.Clear(); service_accepts_yield.store(true);
    ResetEvent(service_yield_event); ResetEvent(service_stop_event);
    test_unowned_protection = false;
    runtime_ownership.AuthorizeMutation("account-a", true);
    test_wireguard_protection = true;
    restored_block_untouched = true;
  };

  restored();
  dco_upgrade_running = true;
  VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
  Check(!ConsumeServiceIdleHandoff() && service_idle_request.Pending() && service_accepts_yield.load() &&
        confirmations == 0 && declines == 0,
        "AUDIT8516-381 a request received during the driver check waits for its end");
  Check(deferrals == 1, "AUDIT8516-381 the helper is told that the service cannot decide yet");
  Check(!ConsumeServiceIdleHandoff(confirm_idle_yield, false) && service_idle_request.Pending() && deferrals == 1,
        "a request of the interface served meanwhile leaves it waiting");
  EndDcoDriverUpgrade();
  Check(!dco_upgrade_running.load() && WaitForSingleObject(service_yield_event, 0) == WAIT_OBJECT_0,
        "AUDIT8516-381 the end of the driver check wakes the service for that request");
  Check(ConsumeServiceIdleHandoff() && confirmations == 1 && declines == 0,
        "AUDIT8516-381 the block is then handed over without a second request");
  restored();
  service_idle_request.Queue(GetTickCount64() - fuzevpn_handoff::kRequestLifetimeMs);
  dco_upgrade_running = true;
  Check(!ConsumeServiceIdleHandoff(), "nothing is handed over during a driver upgrade");
  EndDcoDriverUpgrade();
  Check(!ConsumeServiceIdleHandoff() && confirmations == 0 && !service_idle_request.Pending() &&
        test_wireguard_protection, "an upgrade that outlasts the request hands nothing over");

  // The whole loop, with a single request sent during the check.
  for (const bool tunnel_started : {false, true}) {
    restored();
    runtime_ownership = fuzevpn::RuntimeOwnership{};
    fuzevpn_service_endpoint_test::FixtureApi::Reset();
    service_accepts_yield.store(false);
    test_restored_user = "account-a";
    test_restored_block_survives_stop = true;
    dco_upgrade_running = true;
    std::atomic<int> result{-1};
    std::thread loop([&result] { result = RunVpnServiceLoop(); });
    for (int waited = 0; waited < 5000 && !service_accepts_yield.load(); waited += 10) Sleep(10);
    VpnServiceControlHandler(fuzevpn_handoff::kYieldIdleControl, 0, nullptr, nullptr);
    Sleep(200);
    Check(result == -1 && service_idle_request.Pending() && confirmations == 0 && declines == 0,
          "AUDIT8516-381 the service keeps the request until the end of its driver check");
    // A command of the installed interface, served meanwhile.
    if (tunnel_started) test_wireguard_stopped = restored_block_untouched = false;
    EndDcoDriverUpgrade();
    for (int waited = 0; waited < 1000 && result == -1 && declines == 0; waited += 10) Sleep(10);
    if (!tunnel_started) {
      Check(result == NO_ERROR && confirmations == 1 && declines == 0,
            "AUDIT8516-381 the service then stops for the helper that started it");
    } else {
      Sleep(100);
      Check(result == -1 && confirmations == 0 && declines == 1 && service_accepts_yield.load(),
            "AUDIT8516-381 a tunnel started during the check is kept, and the request refused once");
    }
    test_wireguard_stopped = true;
    if (result == -1) SetEvent(service_stop_event);
    loop.join();
  }
  test_restored_block_survives_stop = false;
  test_restored_user.clear();
  CloseHandle(service_yield_event); CloseHandle(service_stop_event);
  service_yield_event = service_stop_event = nullptr;
  service_status_handle = previous_status_handle;
  inspect_service_status = false;
  decline_idle_yield = previous_decline;
  defer_idle_yield = previous_defer;
  yield_requester_account = previous_requester;
  confirm_idle_yield = previous_confirm;
  owner_presence_query = previous_query;
  restored_block_untouched = false;
  service_idle_request.Clear();
  service_logoff_queue.Clear();
  fuzevpn_service_endpoint_test::FixtureApi::Reset();
  ResetSyntheticRuntime();
}

// AUDIT8516-293: a server that never answers does not hold the service, nor
// Windows, until the end of the attempt.
void TestServiceStopDuringConnect() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  test_runtime_user = "account-a";
  const auto previous_status_handle = service_status_handle;
  service_status_handle = reinterpret_cast<SERVICE_STATUS_HANDLE>(static_cast<ULONG_PTR>(293));
  inspect_service_status = true;
  service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  for (const DWORD control : {SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN}) {
    ResetEvent(service_stop_event);
    static bool interrupted;
    interrupted = false;
    test_wireguard_hook = [control](const std::string& method) {
      if (method != "reconnect") return;
      Check(!fuzevpn_cancel::ConnectCancellationRequested(), "a connect starts uninterrupted");
      VpnServiceControlHandler(control, 0, nullptr, nullptr);
      interrupted = fuzevpn_cancel::ConnectCancellationRequested();
    };
    DispatchAs("wireguard.reconnect", nullptr, false);
    Check(interrupted && WaitForSingleObject(service_stop_event, 0) == WAIT_OBJECT_0,
          "AUDIT8516-293 a stop of the service or of Windows interrupts the connect in flight");
    Check(!fuzevpn_cancel::ConnectCancellationRequested(), "the interruption ends with that connect");
  }
  test_wireguard_hook = nullptr;

  // A connect that begins once the stop is known is interrupted as well, and
  // Windows hears from the service meanwhile.
  static ServiceRequestGate gate;
  std::atomic<bool> held{false};
  std::atomic<bool> cancelled{false};
  std::thread worker([&] {
    std::lock_guard<std::timed_mutex> lock(gate.mutex);
    held = true;
    Sleep(100);
    const ScopedCancellableRequest request(true, "account-a");
    cancelled = !fuzevpn_cancel::WaitUnlessConnectCancelled(3000);
  });
  while (!held.load()) Sleep(1);
  const unsigned updates = inspected_service_status_updates;
  {
    const auto lock = LockGateForControl(&gate);
    Check(lock.owns_lock() && cancelled.load(),
          "AUDIT8516-293 a connect that begins during the stop is interrupted");
    Check(inspected_service_status_updates > updates &&
          inspected_service_state == SERVICE_STOP_PENDING,
          "AUDIT8516-293 the service reports its progress while it waits");
  }
  worker.join();

  // Without a stop, the control thread leaves the connect alone.
  ResetEvent(service_stop_event);
  held = cancelled = false;
  std::thread patient([&] {
    std::lock_guard<std::timed_mutex> lock(gate.mutex);
    const ScopedCancellableRequest request(true, "account-a");
    held = true;
    cancelled = !fuzevpn_cancel::WaitUnlessConnectCancelled(600);
  });
  while (!held.load()) Sleep(1);
  { const auto lock = LockGateForControl(&gate); }
  patient.join();
  Check(!cancelled.load(), "a pending control decision never interrupts a connect");

  CloseHandle(service_stop_event);
  service_stop_event = nullptr;
  service_status_handle = previous_status_handle;
  inspect_service_status = false;
  service_logoff_queue.Clear();
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

flutter::EncodableValue WireGuardConnectArguments(const flutter::EncodableList& allowed,
                                                  const flutter::EncodableList& dns,
                                                  const std::string& endpoint) {
  return flutter::EncodableValue(flutter::EncodableMap{
      {flutter::EncodableValue("address"), flutter::EncodableValue("10.10.0.2/32")},
      {flutter::EncodableValue("serverPublicKey"),
       flutter::EncodableValue(std::string(43, 'A') + "=")},
      {flutter::EncodableValue("endpoint"), flutter::EncodableValue(endpoint)},
      {flutter::EncodableValue("dns"), flutter::EncodableValue(dns)},
      {flutter::EncodableValue("allowedIps"), flutter::EncodableValue(allowed)},
  });
}

void TestStealthDispatch() {
  using Value = flutter::EncodableValue;
  using Map = flutter::EncodableMap;
  constexpr auto method = "wireguard.connectStealth";
  auto arguments = WireGuardConnectArguments({Value("0.0.0.0/0")},
      {Value("10.10.0.1"), Value("2001:db8::53")}, "198.51.100.10:51820");
  auto& config = std::get<Map>(arguments);
  config[Value("accountId")] = Value("account-a");
  config[Value("clientPublicKey")] = Value(std::string(43, 'B') + "=");
  config[Value("deviceId")] = Value("dev_test");
  config[Value("stealth")] = Value(Map{
      {Value("address"), Value("2001:db8::20")}, {Value("port"), Value(int32_t{443})},
      {Value("type"), Value("vless-reality-raw")},
      {Value("uuid"), Value("12345678-9abc-4023-8123-456789012345")},
      {Value("serverName"), Value("example.test")},
      {Value("publicKey"), Value(std::string(43, 'A'))}, {Value("shortId"), Value("abcd")},
      {Value("fingerprint"), Value("chrome")}, {Value("maxParallelConnections"), Value(int32_t{3})},
      {Value("persistentKeepalive"), Value(int32_t{25})}});
  const auto accepts = [](const char* name, const Value& value) {
    const auto request = EncodedCall(name, &value);
    return fuzevpn_ipc::ValidateMethodRequest(request.data(), request.size());
  };
  const Value prepare(Map{{Value("stealth"), Value(true)}, {Value("killSwitch"), Value(true)}});
  const Value malformed_prepare(Map{{Value("stealth"), Value("true")}});
  Check(accepts("wireguard.prepareConnection", prepare) &&
        !accepts("openvpn.prepareConnection", prepare) &&
        !accepts("wireguard.prepareAmneziaWgConnection", prepare) &&
        !accepts("wireguard.prepareConnection", malformed_prepare),
        "only WireGuard preparation accepts a typed stealth flag");
  Check(accepts(method, arguments) && !accepts("wireguard.connect", arguments),
        "a stealth attempt cannot be forwarded as a plain WireGuard connect");
  for (const char* key : {"deviceId", "accountId", "clientPublicKey", "stealth"}) {
    auto missing = config;
    missing.erase(Value(key));
    Check(!accepts(method, Value(missing)), "a stealth attempt requires its full device binding");
  }
  auto& attempt = std::get<Map>(config.at(Value("stealth")));
  attempt[Value("type")] = Value("vless-reality-xhttp");
  attempt[Value("path")] = Value("/private-path");
  attempt[Value("mode")] = Value("auto");
  Check(accepts(method, arguments), "XHTTP fields fit the bounded request schema");
  for (const auto& [key, value] : Map{{Value("path"), Value(std::string(66, '/'))},
                                      {Value("port"), Value("443")},
                                      {Value("outbounds"), Value(flutter::EncodableList{})}}) {
    auto malformed = config;
    std::get<Map>(malformed.at(Value("stealth")))[key] = value;
    Check(!accepts(method, Value(malformed)), "stealth rejects mistyped, oversized and extra options");
  }

  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  test_runtime_user = "account-a";
  test_declared_endpoints.clear();
  test_endpoint_withdrawals = 0;
  test_written_diagnostic.clear();
  auto refused = arguments;
  std::get<Map>(refused)[Value("endpoint")] = Value("127.0.0.1:51820");
  std::vector<uint8_t> raw;
  const auto reply = DispatchAs(method, &refused, false, &raw);
  Check(reply.code == "invalid_configuration" && DetailText(reply, "reason") == "hostile_endpoint" &&
        test_native_mutations == 0 && !runtime_ownership.HasOwner() &&
        std::string(raw.begin(), raw.end()).find("private-path") == std::string::npos,
        "stealth authorizes the inner WireGuard endpoint without echoing relay credentials");
  bool cancelled = false;
  test_wireguard_hook = [&](const std::string& dispatched) {
    cancelled = dispatched == "connectStealth" &&
        RequestConnectCancellation("account-b", false) == CancellationAnswer::another_user &&
        RequestConnectCancellation("account-a", false) == CancellationAnswer::cancelled;
  };
  test_wireguard_connect_arguments.reset();
  Check(DispatchAs(method, &arguments, false).code == "success" && cancelled &&
        test_declared_endpoints.empty() && test_endpoint_withdrawals == 0 &&
        !fuzevpn_cancel::ConnectCancellation::Instance().InFlight(),
        "stealth is cancellable and never declares a direct WireGuard transport");
  const auto* received = test_wireguard_connect_arguments
      ? std::get_if<Map>(&*test_wireguard_connect_arguments) : nullptr;
  Check(received && MapTextList(*received, "dns") == std::vector<std::string>{"10.10.0.1"} &&
        received->contains(Value("stealth")) && test_written_diagnostic.find("private-path") == std::string::npos,
        "stealth preserves the attempt while filtering unsupported resolvers and logging no path");
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

// Audit M4 and L-Cancel at the dispatcher boundary.
void TestServerAuthorizationAndCancellation() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  test_runtime_user = "account-a";
  const flutter::EncodableList full{flutter::EncodableValue("0.0.0.0/0")};
  const flutter::EncodableList resolver{flutter::EncodableValue("10.10.0.1")};
  struct Hostile { flutter::EncodableValue arguments; const char* reason; };
  const Hostile hostile[] = {
      {WireGuardConnectArguments({flutter::EncodableValue("203.0.113.0/24")}, resolver,
                                 "198.51.100.10:51820"), "partial_tunnel"},
      {WireGuardConnectArguments(full, {flutter::EncodableValue("2001:db8::53")},
                                 "198.51.100.10:51820"), "dns_outside_tunnel"},
      {WireGuardConnectArguments(full, {flutter::EncodableValue("169.254.1.1")},
                                 "198.51.100.10:51820"), "hostile_dns"},
      {WireGuardConnectArguments(full, resolver, "127.0.0.1:51820"), "hostile_endpoint"},
      {WireGuardConnectArguments(full, resolver, "10.10.0.2:51820"), "hostile_endpoint"},
  };
  test_declared_endpoints.clear();
  for (const auto& item : hostile) {
    const unsigned before = test_native_mutations;
    std::vector<uint8_t> raw;
    const auto reply = DispatchAs("wireguard.connect", &item.arguments, false, &raw);
    Check(reply.code == "invalid_configuration" &&
          DetailText(reply, "stage") == "server_authorization" &&
          DetailText(reply, "reason") == item.reason && test_native_mutations == before,
          "the service refuses a hostile server configuration before the engine runs");
    Check(std::string(raw.begin(), raw.end()).find("198.51.100") == std::string::npos,
          "a refusal never echoes the requested configuration");
    Check(!runtime_ownership.HasOwner(), "a refused first request returns its idle reservation");
  }

  // A legitimate request reaches the engine, and only its owner (or an
  // administrator) may cancel it while it is being dispatched.
  const auto legitimate = WireGuardConnectArguments(full, resolver, "198.51.100.10:51820");
  bool cancellation_checked = false;
  test_endpoint_withdrawals = 0;
  test_wireguard_hook = [&](const std::string& method) {
    if (method != "connect") return;
    cancellation_checked = true;
    Check(test_declared_endpoints.size() == 1 && test_endpoint_withdrawals == 0,
          "the endpoint stays declared while the engine runs the request (W-EnginePermit)");
    Check(fuzevpn_cancel::ConnectCancellation::Instance().InFlight() &&
          !fuzevpn_cancel::ConnectCancellationRequested(),
          "a dispatched connect is cancellable and not cancelled yet");
    Check(RequestConnectCancellation("account-b", false) == CancellationAnswer::another_user &&
          !fuzevpn_cancel::ConnectCancellationRequested(),
          "another standard account cannot cancel the owner's connect");
    Check(RequestConnectCancellation("", true) == CancellationAnswer::another_user,
          "an unidentified caller cannot cancel");
    Check(RequestConnectCancellation("account-a", false) == CancellationAnswer::cancelled &&
          fuzevpn_cancel::ConnectCancellationRequested() &&
          !fuzevpn_cancel::WaitUnlessConnectCancelled(5000),
          "the owner's cancellation interrupts an engine wait at once");
  };
  const unsigned before = test_native_mutations;
  const ULONGLONG started = GetTickCount64();
  Check(DispatchAs("wireguard.connect", &legitimate, false).code == "success" &&
        test_native_mutations == before + 1 && cancellation_checked &&
        GetTickCount64() - started < 4000,
        "a legitimate configuration reaches the engine");
  Check(test_declared_endpoints.size() == 1 &&
        test_declared_endpoints[0].first == NetworkProtectionOwner::wire_guard &&
        test_declared_endpoints[0].second == std::vector<std::string>{"198.51.100.10:51820"},
        "only an authorized connect declares its endpoint, before the engine arms its policy (W-EnginePermit)");
  Check(test_endpoint_withdrawals == 1, "the declaration is withdrawn once its request is over");
  {
    const flutter::EncodableValue openvpn(flutter::EncodableMap{
        {flutter::EncodableValue("endpoint"), flutter::EncodableValue("198.51.100.11")}});
    test_declared_endpoints.clear();
    test_endpoint_withdrawals = 0;
    Check(DeclareConnectEndpoint("openvpn.importAndConnect", &openvpn) &&
              !DeclareConnectEndpoint("wireguard.reconnect", &openvpn) &&
              !DeclareConnectEndpoint("wireguard.prepareConnection", &openvpn),
          "only connect requests declare an endpoint");
    Check(test_declared_endpoints.size() == 1 &&
          test_declared_endpoints[0].first == NetworkProtectionOwner::open_vpn &&
          test_declared_endpoints[0].second == std::vector<std::string>{"198.51.100.11:1194"} &&
          test_endpoint_withdrawals == 0,
          "the OpenVPN endpoint is declared with the generated profile's port; other requests declare nothing");
    const flutter::EncodableValue no_endpoint(flutter::EncodableMap{});
    Check(DeclareConnectEndpoint("wireguard.connect", &no_endpoint) && test_declared_endpoints.size() == 1 &&
              test_endpoint_withdrawals == 1,
          "a connect request without an endpoint leaves nothing declared");
    test_endpoint_withdrawals = 0;
    {
      const ScopedConnectEndpoint refused(false, "openvpn.importAndConnect", &openvpn);
    }
    Check(test_declared_endpoints.size() == 1 && test_endpoint_withdrawals == 0,
          "a refused request declares and withdraws nothing");
  }
  Check(!fuzevpn_cancel::ConnectCancellation::Instance().InFlight() &&
        !fuzevpn_cancel::ConnectCancellationRequested() &&
        RequestConnectCancellation("account-a", false) == CancellationAnswer::idle,
        "the token is disarmed after the request: a late cancel affects nothing");
  test_wireguard_hook = nullptr;
  const auto idle = DispatchAs("broker.cancelConnect", nullptr, false);
  // A dual-family resolver list on an IPv4-only tunnel is accepted, but the
  // engine only receives the resolver the tunnel carries.
  test_wireguard_connect_arguments.reset();
  const auto mixed = WireGuardConnectArguments(full,
      {flutter::EncodableValue("10.10.0.1"), flutter::EncodableValue("2001:db8::53")},
      "198.51.100.10:51820");
  const auto* engine_map = [&]() -> const flutter::EncodableMap* {
    if (DispatchAs("wireguard.connect", &mixed, false).code != "success" ||
        !test_wireguard_connect_arguments.has_value()) return nullptr;
    return std::get_if<flutter::EncodableMap>(&*test_wireguard_connect_arguments);
  }();
  const auto engine_dns = engine_map == nullptr ? std::vector<std::string>() :
      MapTextList(*engine_map, "dns");
  Check(engine_map != nullptr && engine_dns == std::vector<std::string>{"10.10.0.1"} &&
        MapText(*engine_map, "endpoint") != nullptr,
        "an out-of-family resolver is never handed to the engine");
  Check(idle.code == "success" && !ReplyFlag(idle, "cancelled"),
        "the request pipe answers a cancellation as having nothing in flight");
  DispatchAs("wireguard.disconnect", nullptr, false);
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
  test_runtime_user = "S-1-5-21-1-2-3-1001";
}

// L-PipeSingleThread: the service's request instances run the production
// per-client path (ServeServiceClient) concurrently. Only the caller
// authentication is replaced, because this test executable is not the signed
// UI: it returns this process's own token, so the account checks still run.
HANDLE OwnImpersonationToken(HANDLE) {
  HANDLE process_token = nullptr;
  HANDLE impersonation = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &process_token)) {
    DuplicateTokenEx(process_token, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                     SecurityImpersonation, TokenImpersonation, &impersonation);
    CloseHandle(process_token);
  }
  return impersonation;
}

// Counts the (normally expensive, WinVerifyTrust-based) caller authentications.
std::atomic<int> test_service_authentications{0};
HANDLE CountingImpersonationToken(HANDLE pipe) {
  ++test_service_authentications;
  return OwnImpersonationToken(pipe);
}
// An account that differs from the authenticated token's.
std::string MismatchedServiceAccount(HANDLE) { return "S-1-5-21-0-0-0-4242"; }

HANDLE OpenTestServiceInstance(const std::wstring& name) {
  const ULONGLONG deadline = GetTickCount64() + 2000;
  for (;;) {
    HANDLE client = CreateFileW(name.c_str(), fuzevpn_ipc::kPipeClientAccess, 0, nullptr,
        OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        nullptr);
    if (client != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY ||
        GetTickCount64() >= deadline) return client;
    Sleep(10);
  }
}

// One complete UI exchange: request frame, response frame, acknowledgement.
bool ExchangeWithTestService(HANDLE client, const std::string& method,
                             std::vector<uint8_t>* response) {
  const ULONGLONG deadline = GetTickCount64() + 3000;
  return WriteFrameOverlapped(client, nullptr, EncodedCall(method), deadline) &&
         ReadFrameOverlapped(client, nullptr, response, deadline) &&
         WriteExactOverlapped(client, nullptr, &kResponseAckMagic, sizeof(kResponseAckMagic),
                              deadline);
}

// A portable engine that serves its interface over real pipes, both played by
// this process. `interface_ended` stands for the end of the interface.
class PortableEngineFixture final {
 public:
  PortableEngineFixture() {
    using Endpoint = fuzevpn_service_endpoint_test::FixtureApi;
    ResetSyntheticRuntime();
    Endpoint::Reset();
    inspect_pipe_connections = false;
    SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::elevated_broker);
    fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::portable;
    launched_broker_elevated = [](HANDLE) { return true; };
    test_runtime_user = TokenUserSidString(token);
    engine_ = std::thread([this] {
      served = ServeParentRequests({interface_ended, GetCurrentProcessId(), token}, nullptr,
                                   nullptr, nullptr);
    });
    for (int waited = 0; waited < 3000 && Endpoint::writes == 0; waited += 10) Sleep(10);
    Sleep(50);
    Check(Endpoint::stored.has_value(), "the portable engine publishes its pipe");
    if (Endpoint::stored)
      fuzevpn_ipc::test_broker_pipe = fuzevpn_ipc::endpoint_detail::PipeName(*Endpoint::stored);
  }
  ~PortableEngineFixture() {
    End();
    RetainLaunchedBroker(nullptr, {});
    fuzevpn_ipc::test_broker_pipe.clear();
    test_wireguard_hook = nullptr;
    launched_broker_elevated = previous_elevated_;
    fuzevpn_distribution::test_distribution_mode = previous_mode_;
    inspect_pipe_connections = previous_inspection_;
    test_runtime_user = previous_user_;
    SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
    fuzevpn_service_endpoint_test::FixtureApi::Reset();
    ResetSyntheticRuntime();
    CloseHandle(interface_ended);
    if (token != nullptr) CloseHandle(token);
  }
  // The window knows the engine it launched.
  void Launch() {
    HANDLE self = nullptr;
    DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &self, 0,
                    FALSE, DUPLICATE_SAME_ACCESS);
    RetainLaunchedBroker(self, *CurrentExecutablePath());
  }
  void End() {
    SetEvent(interface_ended);
    if (engine_.joinable()) engine_.join();
  }

  HANDLE interface_ended = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE token = OwnImpersonationToken(nullptr);
  std::atomic<bool> served{false};

 private:
  const fuzevpn_distribution::Mode previous_mode_ = fuzevpn_distribution::test_distribution_mode;
  bool (*const previous_elevated_)(HANDLE) = launched_broker_elevated;
  const bool previous_inspection_ = inspect_pipe_connections;
  const std::string previous_user_ = test_runtime_user;
  std::thread engine_;
};

struct CancellationOutcome { bool answered = false; bool cancelled = false; };
CancellationOutcome CancelFromTheInterface() {
  std::vector<uint8_t> response;
  ExchangeFailure failure = ExchangeFailure::kNone;
  DWORD error = ERROR_SUCCESS;
  CancellationOutcome outcome;
  outcome.answered = ExchangeCancellation(&response, &failure, &error);
  if (!outcome.answered) return outcome;
  ReplyState reply;
  RecordingResult result(&reply);
  flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
      response.data(), response.size(), &result);
  outcome.cancelled = reply.code == "success" && ReplyFlag(reply, "cancelled");
  return outcome;
}

// AUDIT8516-295: Disconnect interrupts the connect of a portable copy as it
// does with the service, and so does the end of its interface.
void TestPortableConnectCancellation() {
  PortableEngineFixture engine;
  const flutter::MethodCall<flutter::EncodableValue> connect("wireguard.connect",
      std::make_unique<flutter::EncodableValue>(WireGuardConnectArguments(
          {flutter::EncodableValue("0.0.0.0/0")}, {flutter::EncodableValue("10.10.0.1")},
          "198.51.100.10:51820")));
  std::atomic<bool> connecting{false}, interrupted{false};
  test_wireguard_hook = [&](const std::string& method) {
    if (method != "connect") return;
    connecting = true;
    interrupted = !fuzevpn_cancel::WaitUnlessConnectCancelled(5000);
  };
  // The request worker of the window, which holds client_mutex meanwhile.
  const auto start_connect = [&] {
    connecting = interrupted = false;
    std::thread worker([&connect] {
      std::vector<uint8_t> response;
      Exchange(connect, false, &response);
    });
    for (int waited = 0; waited < 3000 && !connecting; waited += 10) Sleep(10);
    Check(connecting, "the portable engine runs the connect");
    return worker;
  };
  const auto without_engine = CancelFromTheInterface();
  Check(without_engine.answered && !without_engine.cancelled,
        "a window that launched no engine has nothing to cancel");
  engine.Launch();
  {
    // The window runs with the credentials of an account that has no session.
    const auto previous_session_account = client_session_account;
    client_session_account = [](HANDLE client) {
      return client != nullptr ? std::string("S-1-5-21-1-2-3-1002") : std::string();
    };
    const flutter::MethodCall<flutter::EncodableValue> prepare("wireguard.prepareConnection",
        std::make_unique<flutter::EncodableValue>(flutter::EncodableMap{}));
    std::vector<uint8_t> response;
    test_protection_session_user.clear();
    Check(Exchange(prepare, false, &response) && test_protection_session_user == "S-1-5-21-1-2-3-1002",
          "AUDIT8516-294 a portable engine remembers whose session shows its interface");
    client_session_account = previous_session_account;
  }
  const auto idle = CancelFromTheInterface();
  Check(idle.answered && !idle.cancelled, "an idle portable engine cancels nothing");
  {
    auto worker = start_connect();
    const auto outcome = CancelFromTheInterface();
    worker.join();
    Check(outcome.cancelled && interrupted,
          "AUDIT8516-295 the interface interrupts the connect of its portable engine");
  }
  {
    auto worker = start_connect();
    engine.End();
    worker.join();
    Check(interrupted && engine.served,
          "AUDIT8516-295 a portable engine abandons its connect when its interface ends");
  }

  // Another process of the same account is no client of that engine.
  HANDLE alive = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  {
    CancellationChannel channel({alive, GetCurrentProcessId() + 4, engine.token});
    fuzevpn_ipc::test_broker_pipe += L"-other";
    channel.Create(fuzevpn_ipc::test_broker_pipe + kCancellationPipeSuffix, nullptr);
    channel.Start();
    const ScopedCancellableRequest request(true, test_runtime_user);
    Check(!CancelFromTheInterface().answered && !fuzevpn_cancel::ConnectCancellationRequested(),
          "a portable engine takes no cancellation from another process");
  }
  CloseHandle(alive);
}

// Windows refuses its session query to everything but the service: the
// portable engine reads whose desktop it is on.
void TestDesktopAccountOfThePortableEngine() {
  HANDLE token = OwnImpersonationToken(nullptr);
  const std::string account = ClientSessionAccount(token);
  CloseHandle(token);
  LPWSTR logged_on = nullptr;
  DWORD bytes = 0;
  std::wstring expected;
  if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSUserName, &logged_on, &bytes)) {
    expected = logged_on;
    WTSFreeMemory(logged_on);
  }
  if (GetShellWindow() == nullptr) {
    Check(account.empty(), "without a desktop, the account of the session stays unknown");
    return;
  }
  if (expected.empty()) return;
  PSID sid = nullptr;
  wchar_t name[256]{}, domain[256]{};
  DWORD name_size = 256, domain_size = 256;
  SID_NAME_USE use = SidTypeUnknown;
  Check(ConvertStringSidToSidA(account.c_str(), &sid) &&
        LookupAccountSidW(nullptr, sid, name, &name_size, domain, &domain_size, &use) &&
        _wcsicmp(name, expected.c_str()) == 0,
        "AUDIT8516-294 without the service's rights, the account of the session is read from its desktop");
  if (sid != nullptr) LocalFree(sid);
}

// A DNS server that stays silent until `answer` is set.
struct SilentDns {
  std::atomic<bool> asked{false};
  std::atomic<bool> answer{false};
  SilentDns() {
    test_api_lookup_wait = [this] {
      asked = true;
      for (int waited = 0; waited < 4000 && !answer; waited += 10) Sleep(10);
    };
  }
  ~SilentDns() { test_api_lookup_wait = nullptr; }
  bool WaitUntilAsked() const {
    for (int waited = 0; waited < 3000 && !asked; waited += 10) Sleep(10);
    return asked;
  }
};

// AUDIT8516-300, service side: Disconnect is served during the lookup.
void TestDisconnectDuringApiLookup() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  const bool previous_inspection = inspect_pipe_connections;
  inspect_pipe_connections = false;
  const std::wstring name = L"\\\\.\\pipe\\FuzeAuditApiLookup-" +
      std::to_wstring(GetCurrentProcessId());
  const auto previous_token = service_client_token;
  service_client_token = OwnImpersonationToken;
  ServiceRequestGate gate;
  std::vector<HANDLE> instances;
  fuzevpn_ipc::PipeInstanceWorkers<> workers;
  bool armed = true;
  constexpr DWORD kInstances = fuzevpn_ipc::kServiceRequestPipeInstances;
  for (DWORD index = 0; index < kInstances; ++index) {
    instances.push_back(CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX |
        FILE_FLAG_OVERLAPPED | (index == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        kInstances, 64 * 1024, 64 * 1024, 0, nullptr));
    armed = armed && instances.back() != INVALID_HANDLE_VALUE && workers.Arm(instances.back());
  }
  Check(armed && workers.Start([&gate](HANDLE pipe, HANDLE stop) {
          ServeServiceClient(pipe, stop, &gate);
        }), "serve the service's instances");
  const auto request = [&name](const char* method) {
    ReplyState reply;
    RecordingResult result(&reply);
    std::vector<uint8_t> response;
    HANDLE client = OpenTestServiceInstance(name);
    if (client == INVALID_HANDLE_VALUE) return reply;
    const ULONGLONG deadline = GetTickCount64() + 8000;
    if (WriteFrameOverlapped(client, nullptr, EncodedCall(method), deadline) &&
        ReadFrameOverlapped(client, nullptr, &response, deadline) &&
        WriteExactOverlapped(client, nullptr, &kResponseAckMagic, sizeof(kResponseAckMagic),
                             deadline))
      flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
          response.data(), response.size(), &result);
    CloseHandle(client);
    return reply;
  };
  {
    SilentDns dns;
    ReplyState resolved;
    std::thread lookup([&] { resolved = request("wireguard.resolveApiAddresses"); });
    Check(dns.WaitUntilAsked(), "the service asks the DNS server");
    ReplyState disconnected;
    std::atomic<bool> done{false};
    std::thread stop([&] { disconnected = request("wireguard.disconnect"); done = true; });
    for (int waited = 0; waited < 2000 && !done; waited += 10) Sleep(10);
    Check(done, "AUDIT8516-300 the service disconnects while a DNS server stays silent");
    dns.answer = true;
    stop.join();
    lookup.join();
    Check(disconnected.code == "success", "the disconnect succeeds");
    const auto* addresses = resolved.value ?
        std::get_if<flutter::EncodableList>(&*resolved.value) : nullptr;
    Check(resolved.code == "success" && addresses != nullptr && addresses->size() == 1,
          "the lookup is answered once the DNS server is");
  }
  {
    SilentDns dns;
    ReplyState resolved;
    std::thread lookup([&] { resolved = request("wireguard.resolveApiAddresses"); });
    Check(dns.WaitUntilAsked(), "the service asks the DNS server again");
    {
      std::lock_guard<std::timed_mutex> lock(gate.mutex);
      test_wireguard_protection = true;
      runtime_ownership.AuthorizeMutation("account-b", true);
    }
    dns.answer = true;
    lookup.join();
    Check(resolved.code == "runtime_owned_by_another_user",
          "a lookup is refused once another account took the VPN meanwhile");
  }
  // A served request still writes its last stage in the account's profile when
  // its client, already answered, sends the next one.
  ResetSyntheticRuntime();
  {
    SilentDns dns;
    ReplyState resolved;
    std::thread lookup([&] { resolved = request("wireguard.resolveApiAddresses"); });
    Check(dns.WaitUntilAsked(), "the service asks the DNS server for a slow profile");
    test_diagnostic_delay_ms = 100;
    const auto wireguard = request("wireguard.disconnect");
    const auto openvpn = request("openvpn.disconnect");
    const auto status = request("wireguard.networkProtectionStatus");
    Check(wireguard.code == "success" && openvpn.code == "success" && status.code == "success",
          "AUDIT8516-300 a lookup leaves room for the commands of an account with a slow profile");
    dns.answer = true;
    lookup.join();
    Check(resolved.code == "success", "and that lookup is answered");
    test_diagnostic_delay_ms = 0;
  }
  workers.Detach();
  for (HANDLE instance : instances) CloseHandle(instance);
  service_client_token = previous_token;
  inspect_pipe_connections = previous_inspection;
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

void TestConcurrentServiceInstances() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  const bool previous_inspection = inspect_pipe_connections;
  inspect_pipe_connections = false;
  const std::wstring name = L"\\\\.\\pipe\\FuzeAuditConcurrentService-" +
      std::to_wstring(GetCurrentProcessId());
  constexpr unsigned kLimit = fuzevpn_ipc::kMaxConnectionsPerAccount;
  constexpr DWORD kInstances = kLimit + 1;
  std::vector<HANDLE> instances;
  for (DWORD index = 0; index < kInstances; ++index) {
    instances.push_back(CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX |
        FILE_FLAG_OVERLAPPED | (index == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        kInstances, 64 * 1024, 64 * 1024, 0, nullptr));
    Check(instances.back() != INVALID_HANDLE_VALUE, "create a test request instance");
  }
  ServiceRequestGate gate;
  gate.wireguard_status = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  gate.openvpn_status = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  gate.yielded = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_client_token = CountingImpersonationToken;
  HANDLE own_token = OwnImpersonationToken(nullptr);
  const std::string account = TokenUserSidString(own_token);
  if (own_token != nullptr) CloseHandle(own_token);
  Check(!account.empty(), "the test account is identified");
  auto dispatched = [&gate] {
    std::lock_guard<std::timed_mutex> lock(gate.mutex);
    return test_native_mutations;
  };
  {
    fuzevpn_ipc::PipeInstanceWorkers<> workers;
    bool armed = true;
    for (const HANDLE instance : instances) armed &= workers.Arm(instance);
    Check(armed && workers.Start([&gate](HANDLE pipe, HANDLE stop) {
            ServeServiceClient(pipe, stop, &gate);
          }), "arm and serve every request instance");

    // An admitted client that connects and stays silent holds one instance...
    HANDLE silent = OpenTestServiceInstance(name);
    Check(silent != INVALID_HANDLE_VALUE, "a silent client connects");
    Sleep(100);
    // ...while another client is served at once on another instance.
    const ULONGLONG started = GetTickCount64();
    HANDLE active = OpenTestServiceInstance(name);
    std::vector<uint8_t> response;
    ReplyState reply;
    RecordingResult result(&reply);
    Check(active != INVALID_HANDLE_VALUE &&
          ExchangeWithTestService(active, "wireguard.isConnected", &response) &&
          flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
              response.data(), response.size(), &result) && reply.code == "success",
          "another client is served while a silent client holds its instance");
    Check(GetTickCount64() - started < 2000 && dispatched() == 1,
          "the silent client delays nobody (its own deadline is 5 s)");
    if (active != INVALID_HANDLE_VALUE) CloseHandle(active);

    // One account never holds every instance: one more connection of the same
    // account than its limit is dropped before any read or dispatch.
    for (int waited = 0; waited < 100 && service_connection_quota.Held(account) > 1; ++waited)
      Sleep(10);
    const int authentications_before_others = test_service_authentications.load();
    std::vector<HANDLE> other_silent;
    for (unsigned index = 1; index < kLimit; ++index) {
      other_silent.push_back(OpenTestServiceInstance(name));
      Check(other_silent.back() != INVALID_HANDLE_VALUE, "the account's other clients connect");
    }
    // The lease is charged before the authentication: wait for both.
    for (int waited = 0; waited < 100 && (service_connection_quota.Held(account) < kLimit ||
         test_service_authentications.load() <
             authentications_before_others + static_cast<int>(kLimit) - 1); ++waited)
      Sleep(10);
    Check(service_connection_quota.Held(account) == kLimit,
          "every silent client holds an instance of this account");
    const int authentications_before_over_quota = test_service_authentications.load();
    HANDLE over_quota = OpenTestServiceInstance(name);
    const ULONGLONG refused_at = GetTickCount64();
    std::vector<uint8_t> refused;
    Check(over_quota != INVALID_HANDLE_VALUE &&
          !ExchangeWithTestService(over_quota, "wireguard.isConnected", &refused) &&
          GetTickCount64() - refused_at < 2000 && dispatched() == 1,
          "an account at its limit cannot take the last instance");
    Check(test_service_authentications.load() == authentications_before_over_quota,
          "an over-quota connection is dropped before the caller authentication runs");
    if (over_quota != INVALID_HANDLE_VALUE) CloseHandle(over_quota);
    for (const HANDLE client : other_silent)
      if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
    for (int waited = 0; waited < 100 && service_connection_quota.Held(account) > 1; ++waited)
      Sleep(10);

    // The authenticated caller must be the account its lease was charged to.
    service_client_account = MismatchedServiceAccount;
    HANDLE mismatched = OpenTestServiceInstance(name);
    std::vector<uint8_t> mismatched_response;
    Check(mismatched != INVALID_HANDLE_VALUE &&
          !ExchangeWithTestService(mismatched, "wireguard.isConnected", &mismatched_response) &&
          dispatched() == 1,
          "a caller whose authenticated account differs from its leased account is dropped");
    if (mismatched != INVALID_HANDLE_VALUE) CloseHandle(mismatched);
    service_client_account = ServiceClientAccount;
    for (int waited = 0; waited < 100 &&
         service_connection_quota.Held(MismatchedServiceAccount(nullptr)) != 0; ++waited)
      Sleep(10);
    Check(service_connection_quota.Held(MismatchedServiceAccount(nullptr)) == 0,
          "the mismatched connection's lease is returned");

    // Bytes after the request frame are a protocol violation: the request is
    // refused (PeekNamedPipe alone would also succeed for a client that sent
    // them and then closed).
    {
      HANDLE trailing = OpenTestServiceInstance(name);
      const auto call = EncodedCall("wireguard.isConnected");
      const FrameHeader header{kFrameMagic, kFrameVersion, static_cast<uint32_t>(call.size())};
      std::vector<uint8_t> frame(reinterpret_cast<const uint8_t*>(&header),
                                 reinterpret_cast<const uint8_t*>(&header) + sizeof(header));
      frame.insert(frame.end(), call.begin(), call.end());
      frame.push_back(0x5A);  // One trailing byte, written atomically with the frame.
      std::vector<uint8_t> trailing_response;
      Check(trailing != INVALID_HANDLE_VALUE &&
            WriteExactOverlapped(trailing, nullptr, frame.data(),
                                 static_cast<DWORD>(frame.size()), GetTickCount64() + 2000) &&
            !ReadFrameOverlapped(trailing, nullptr, &trailing_response, GetTickCount64() + 2000) &&
            dispatched() == 1,
            "a request followed by trailing bytes is not dispatched");
      if (trailing != INVALID_HANDLE_VALUE) CloseHandle(trailing);
    }

    // A request whose client gave up while it waited behind another dispatch
    // is never executed, and its worker returns the instance and the account
    // lease while that other dispatch is still running.
    {
      std::unique_lock<std::timed_mutex> busy(gate.mutex);
      for (int waited = 0; waited < 100 && service_connection_quota.Held(account) > 1; ++waited)
        Sleep(10);
      HANDLE abandoned = OpenTestServiceInstance(name);
      Check(abandoned != INVALID_HANDLE_VALUE &&
            WriteFrameOverlapped(abandoned, nullptr, EncodedCall("wireguard.isConnected"),
                                 GetTickCount64() + 2000),
            "a client queues a request behind a running dispatch");
      Sleep(200);
      Check(service_connection_quota.Held(account) == 2,
            "the queued request holds its account lease while it waits");
      if (abandoned != INVALID_HANDLE_VALUE) CloseHandle(abandoned);
      for (int waited = 0; waited < 100 && service_connection_quota.Held(account) > 1; ++waited)
        Sleep(10);
      Check(service_connection_quota.Held(account) == 1,
            "a client that gave up behind a long dispatch returns its lease at once");
      // The account can be served again as soon as that dispatch ends.
      HANDLE next = OpenTestServiceInstance(name);
      Check(next != INVALID_HANDLE_VALUE &&
            WriteFrameOverlapped(next, nullptr, EncodedCall("wireguard.isConnected"),
                                 GetTickCount64() + 2000),
            "the account's next request is admitted while the dispatch still runs");
      Sleep(100);
      busy.unlock();
      std::vector<uint8_t> next_response;
      Check(next != INVALID_HANDLE_VALUE &&
            ReadFrameOverlapped(next, nullptr, &next_response, GetTickCount64() + 3000) &&
            WriteExactOverlapped(next, nullptr, &kResponseAckMagic, sizeof(kResponseAckMagic),
                                 GetTickCount64() + 2000),
            "the account's next request is served once the gate is free");
      if (next != INVALID_HANDLE_VALUE) CloseHandle(next);
    }
    Sleep(200);
    Check(dispatched() == 2, "the abandoned request is not dispatched; the next one is");

    // Once the service stops accepting (stop or idle yield), nothing runs.
    { std::lock_guard<std::timed_mutex> lock(gate.mutex); gate.accepting = false; }
    HANDLE late = OpenTestServiceInstance(name);
    std::vector<uint8_t> late_response;
    Check(late != INVALID_HANDLE_VALUE &&
          !ExchangeWithTestService(late, "wireguard.isConnected", &late_response) &&
          dispatched() == 2, "no request is dispatched after the gate closed");
    if (late != INVALID_HANDLE_VALUE) CloseHandle(late);

    // Stopping cancels the silent client's pending read at once.
    const ULONGLONG stopping = GetTickCount64();
    workers.Detach();
    Check(GetTickCount64() - stopping < 2000, "stopping does not wait for a silent client");
    if (silent != INVALID_HANDLE_VALUE) CloseHandle(silent);
  }
  Check(service_connection_quota.Held(account) == 0, "every instance lease is returned");
  service_client_token = ServiceClientToken;
  for (const HANDLE instance : instances) {
    if (instance != INVALID_HANDLE_VALUE) CloseHandle(instance);
  }
  CloseHandle(gate.wireguard_status);
  CloseHandle(gate.openvpn_status);
  CloseHandle(gate.yielded);
  inspect_pipe_connections = previous_inspection;
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

// AUDIT151-57, AUDIT8516-302: the reads the interface repeats while connected
// go through the per-client path of the service, then of the portable broker.
void TestStatusReadsStaySilent() {
  const bool previous_inspection = inspect_pipe_connections;
  inspect_pipe_connections = false;
  ServiceRequestGate gate;
  gate.wireguard_status = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  gate.openvpn_status = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  gate.yielded = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_client_token = OwnImpersonationToken;
  for (const bool portable : {false, true}) {
    SetPrivilegedRuntimeKind(portable ? PrivilegedRuntimeKind::elevated_broker
                                      : PrivilegedRuntimeKind::vpn_service);
    ResetSyntheticRuntime();
    const std::string label = portable ? "AUDIT8516-302 portable: " : "AUDIT151-57 service: ";
    const std::wstring name = L"\\\\.\\pipe\\FuzeAuditStatusReads-" +
        std::to_wstring(GetCurrentProcessId()) + (portable ? L"-portable" : L"");
    HANDLE instance = CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 64 * 1024, 64 * 1024, 0, nullptr);
    Check(instance != INVALID_HANDLE_VALUE, "create the status read instance");
    HANDLE parent_token = OwnImpersonationToken(nullptr);
    // What one served request wrote, once its instance has been released.
    std::string code;
    const auto writes_of = [&](const std::string& method) {
      std::vector<std::string> writes;
      std::vector<uint8_t> response;
      ReplyState reply;
      RecordingResult result(&reply);
      {
        fuzevpn_ipc::PipeInstanceWorkers<> workers;
        std::atomic<bool> handled{false};
        test_diagnostic_writes = &writes;
        Check(workers.Arm(instance) && workers.Start([&](HANDLE pipe, HANDLE stop) {
                if (!portable) {
                  ServeServiceClient(pipe, stop, &gate);
                } else {
                  ServeParentClient(pipe, stop, GetCurrentProcessId(), parent_token, false,
                                    &gate, nullptr);
                }
                handled = true;
              }), "serve one status read");
        HANDLE client = OpenTestServiceInstance(name);
        Check(client != INVALID_HANDLE_VALUE &&
              ExchangeWithTestService(client, method, &response) &&
              flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
                  response.data(), response.size(), &result), "a status read is answered");
        for (int waited = 0; waited < 200 && !handled; ++waited) Sleep(10);
        if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
        workers.Detach();
        test_diagnostic_writes = nullptr;
      }
      code = reply.code;
      return writes;
    };
    for (const char* method : {"wireguard.isConnected", "openvpn.isConnected",
         "wireguard.activeProtocol", "wireguard.networkProtectionStatus",
         "openvpn.networkProtectionStatus", "wireguard.isNetworkProtectionActive",
         "wireguard.trafficStatistics", "openvpn.trafficStatistics"}) {
      const auto writes = writes_of(method);
      Check(code == "success" && writes.empty(),
            (label + method + " succeeds without writing to the disk").c_str());
    }
    // A failed read keeps one trace, however often the interface repeats it.
    test_protection_known = false;
    const auto failed = writes_of("wireguard.networkProtectionStatus");
    const std::string failure = code;
    Check(failure != "success" && failed.size() == 1 &&
          failed.front().starts_with("native_diagnostic.log:") &&
          failed.front().ends_with(" area=runtime event=runtime_status_unavailable code=" +
                                   failure + "\r\n"),
          (label + "a failed read is recorded").c_str());
    Check(writes_of("wireguard.networkProtectionStatus").empty() && code == failure,
          (label + "the same failure is recorded once").c_str());
    test_protection_known = true;
    Check(writes_of("wireguard.networkProtectionStatus").empty() && code == "success",
          (label + "the read that recovers writes nothing").c_str());
    test_protection_known = false;
    Check(writes_of("wireguard.networkProtectionStatus").size() == 1,
          (label + "a new failure is recorded again").c_str());
    test_protection_known = true;
    writes_of("wireguard.networkProtectionStatus");
    // A request that changes the runtime keeps all its stages.
    const auto mutation = writes_of("wireguard.disconnect");
    const auto wrote = [&mutation](const std::string& entry) {
      return std::find(mutation.begin(), mutation.end(), entry) != mutation.end();
    };
    Check(wrote("native_stage.txt:request_decoded") &&
          wrote("native_stage.txt:response_acknowledged") &&
          wrote("native_stage.txt:client_connected") == portable,
          (label + "a disconnection keeps its stages").c_str());
    if (instance != INVALID_HANDLE_VALUE) CloseHandle(instance);
    if (parent_token != nullptr) CloseHandle(parent_token);
  }
  service_client_token = ServiceClientToken;
  CloseHandle(gate.wireguard_status);
  CloseHandle(gate.openvpn_status);
  CloseHandle(gate.yielded);
  inspect_pipe_connections = previous_inspection;
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

// A program of the account that answers no request to share one file: every
// other open of it waits in Windows until this handle is closed.
class HeldFile final {
 public:
  explicit HeldFile(const std::filesystem::path& path) {
    { std::ofstream file(path, std::ios::binary | std::ios::app); }
    asked_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    overlapped_.hEvent = asked_;
    // A scanner may hold the new file for a moment and refuse the oplock.
    for (int attempt = 0; attempt < 50 && !held_; ++attempt) {
      if (attempt != 0) Sleep(40);
      file_ = CreateFileW(path.c_str(), GENERIC_READ,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
          FILE_FLAG_OVERLAPPED, nullptr);
      if (file_ == INVALID_HANDLE_VALUE) continue;
      held_ = !DeviceIoControl(file_, FSCTL_REQUEST_BATCH_OPLOCK, nullptr, 0, nullptr, 0, nullptr,
                               &overlapped_) && GetLastError() == ERROR_IO_PENDING;
      if (!held_) CloseHandle(file_);
    }
  }
  ~HeldFile() {
    if (held_) {
      CloseHandle(file_);
      WaitForSingleObject(asked_, 5000);
    }
    CloseHandle(asked_);
  }
  HeldFile(const HeldFile&) = delete;
  HeldFile& operator=(const HeldFile&) = delete;
  bool held() const { return held_; }
  bool asked() const { return held_ && WaitForSingleObject(asked_, 0) == WAIT_OBJECT_0; }

 private:
  HANDLE file_ = INVALID_HANDLE_VALUE;
  HANDLE asked_ = nullptr;
  OVERLAPPED overlapped_{};
  bool held_ = false;
};

bool WriteAsTestAccount(const std::function<bool()>& access) {
  HANDLE token = OwnImpersonationToken(nullptr);
  bool succeeded = false;
  {
    ScopedProtectedStoreUser user(token);
    succeeded = access();
  }
  if (token != nullptr) CloseHandle(token);
  return succeeded;
}

// AUDIT8516-122: an account that locks its own diagnostic file delays the
// machine-wide request gate for a bounded time only.
void TestLockedProfileDiagnostics() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  ResetSyntheticRuntime();
  std::filesystem::path folder;
  Check(BeginRealStoreFiles(&folder), "use real diagnostic files in the test folder");
  const std::wstring name = L"\\\\.\\pipe\\FuzeAuditLockedProfile-" +
      std::to_wstring(GetCurrentProcessId());
  HANDLE instances[2];
  for (DWORD index = 0; index < 2; ++index)
    instances[index] = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
        (index == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        2, 64 * 1024, 64 * 1024, 0, nullptr);
  ServiceRequestGate gate;
  gate.wireguard_status = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  gate.openvpn_status = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  gate.yielded = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_client_token = OwnImpersonationToken;
  {
    fuzevpn_ipc::PipeInstanceWorkers<> workers;
    Check(workers.Arm(instances[0]) && workers.Arm(instances[1]) &&
          workers.Start([&gate](HANDLE pipe, HANDLE stop) {
            ServeServiceClient(pipe, stop, &gate);
          }), "serve requests that write real diagnostics");
    // A disconnection writes its stages; a status read writes nothing.
    const auto served = [&name] {
      HANDLE client = OpenTestServiceInstance(name);
      std::vector<uint8_t> response;
      const bool answered = client != INVALID_HANDLE_VALUE &&
          ExchangeWithTestService(client, "wireguard.disconnect", &response);
      if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
      return answered;
    };
    test_real_diagnostics = true;
    Check(served() && std::filesystem::file_size(folder / L"native_stage.txt") != 0,
          "an ordinary request writes its stage in the account's folder");
    {
      HeldFile stage(folder / L"native_stage.txt");
      Check(stage.held(), "a program of the account locks its diagnostic file");
      Check(served() && stage.asked(),
            "AUDIT8516-122 a request is answered although its diagnostic file never opens");
      const ULONGLONG started = GetTickCount64();
      Check(served() && GetTickCount64() - started < 2000,
            "AUDIT8516-122 the next request hardly waits for that account's file");
      const bool available = gate.mutex.try_lock_for(std::chrono::seconds(2));
      if (available) gate.mutex.unlock();
      Check(available, "AUDIT8516-122 the service control loop can still take the request gate");
    }
    // The account's log answers again once the file is free and the thread
    // that was waiting for it has ended.
    bool written = false;
    for (int waited = 0; waited < 200 && !written; ++waited) {
      written = WriteAsTestAccount([] {
        return WriteUserDiagnostic("native_stage.txt", "free", false); });
      if (!written) Sleep(10);
    }
    Check(written, "a diagnostic file that is free again is written");
    workers.Detach();
    test_real_diagnostics = false;
  }
  {
    // The keys an engine reads and writes under the same gate.
    HeldFile key(folder / L"wireguard_account_id.bin");
    ULONGLONG started = GetTickCount64();
    std::string value = "previous";
    Check(key.held() && WriteAsTestAccount([&value] {
            return ReadProtectedValueStatus("wireguard_account_id", &value) ==
                ProtectedValueReadStatus::io_error;
          }) && key.asked() && value.empty() && GetTickCount64() - started < 7000,
          "AUDIT8516-122 a locked key is given up and never reported as missing");
    started = GetTickCount64();
    ProtectedStoreFailure failure;
    Check(WriteAsTestAccount([&failure] {
            return !WriteProtectedValueDetailed("wireguard_account_id", "account", &failure);
          }) && failure.stage != nullptr && GetTickCount64() - started < 2000,
          "AUDIT8516-122 replacing a locked key fails within the reduced budget");
  }
  service_client_token = ServiceClientToken;
  for (const HANDLE instance : instances) CloseHandle(instance);
  CloseHandle(gate.wireguard_status);
  CloseHandle(gate.openvpn_status);
  CloseHandle(gate.yielded);
  EndRealStoreFiles();
  ResetSyntheticRuntime();
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::user_interface);
}

// Pure building blocks of the request instances.
void TestRequestInstanceQuota() {
  fuzevpn_ipc::AccountConnectionQuota quota(2);
  Check(!quota.Acquire(""), "an unidentified caller never holds an instance");
  Check(quota.Acquire("a") && quota.Acquire("a") && !quota.Acquire("a") && quota.Acquire("b"),
        "each account holds at most its limit, independently of others");
  quota.Release("a");
  Check(quota.Held("a") == 1 && quota.Acquire("a"), "a released instance can be taken again");
  {
    const fuzevpn_ipc::AccountConnectionQuota::Lease lease(&quota, "b");
    Check(static_cast<bool>(lease) && quota.Held("b") == 2, "a lease holds one instance");
    const fuzevpn_ipc::AccountConnectionQuota::Lease refused(&quota, "b");
    Check(!refused && quota.Held("b") == 2, "a refused lease holds nothing");
  }
  Check(quota.Held("b") == 1, "a lease returns its instance");
}

LRESULT CALLBACK TestWindowProc(HWND window, UINT message, WPARAM wparam,
                                LPARAM lparam) {
  if (message == kPrivilegedCallCompletedMessage) {
    ProcessPrivilegedCallCompletions();
    return 0;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}
// AUDIT8516-300 from the window to a portable engine: neither the window's
// request queue nor the engine keeps Disconnect behind a DNS lookup.
void TestDisconnectBesideApiLookup() {
  WNDCLASSW window_class{};
  window_class.lpfnWndProc = TestWindowProc;
  window_class.hInstance = GetModuleHandleW(nullptr);
  window_class.lpszClassName = L"FuzeAuditLookupMessageWindow";
  Check(RegisterClassW(&window_class) != 0, "register the lookup message window");
  HWND window = CreateWindowExW(0, window_class.lpszClassName, L"", 0,
      0, 0, 0, 0, HWND_MESSAGE, nullptr, window_class.hInstance, nullptr);
  {
    PortableEngineFixture engine;
    engine.Launch();
    SilentDns dns;
    Check(window != nullptr && InitializePrivilegedCallDispatcher(window),
          "initialize the dispatcher of the window");
    const auto pump = [window](const ReplyState& reply, DWORD milliseconds) {
      const auto deadline = GetTickCount64() + milliseconds;
      while (!reply.replied && GetTickCount64() < deadline) {
        MSG message{};
        while (PeekMessageW(&message, window, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        Sleep(1);
      }
      return reply.replied;
    };
    ReplyState resolved, disconnected, stopped;
    const flutter::MethodCall<flutter::EncodableValue> resolve("resolveApiAddresses", nullptr);
    const flutter::MethodCall<flutter::EncodableValue> disconnect("disconnect", nullptr);
    ForwardPrivilegedCall("wireguard", resolve, std::make_unique<RecordingResult>(&resolved),
                          false);
    Check(dns.WaitUntilAsked(), "the engine asks the DNS server for the window");
    ForwardPrivilegedCall("wireguard", disconnect,
                          std::make_unique<RecordingResult>(&disconnected), false);
    Check(pump(disconnected, 2000) && disconnected.code == "success" && !resolved.replied,
          "AUDIT8516-300 Disconnect of a portable copy passes a lookup in progress");
    dns.answer = true;
    Check(pump(resolved, 3000) && resolved.code == "success", "the lookup is answered as well");
    pump(disconnected, 3000);
    // The window asks its engine to stop: it does, though its interface runs.
    ShutdownPrivilegedCallDispatcher();
    std::vector<uint8_t> response;
    const flutter::MethodCall<flutter::EncodableValue> shutdown("broker.shutdown", nullptr);
    Check(Exchange(shutdown, false, &response), "a stop request is answered");
    for (int waited = 0; waited < 3000 && !engine.served; waited += 10) Sleep(10);
    Check(engine.served, "a portable engine stops when its window asks for it");
  }
  DestroyWindow(window);
  UnregisterClassW(window_class.lpszClassName, window_class.hInstance);
}
void TestPlatformDelivery() {
  WNDCLASSW window_class{};
  window_class.lpfnWndProc = TestWindowProc;
  window_class.hInstance = GetModuleHandleW(nullptr);
  window_class.lpszClassName = L"FuzeAuditSecurityMessageWindow";
  Check(RegisterClassW(&window_class) != 0, "register test message window");
  HWND window = CreateWindowExW(0, window_class.lpszClassName, L"", 0,
      0, 0, 0, 0, HWND_MESSAGE, nullptr, window_class.hInstance, nullptr);
  Check(window != nullptr && InitializePrivilegedCallDispatcher(window),
        "initialize real platform dispatcher");
  ReplyState reply;
  // A locally rejected oversized request never opens the application's pipe,
  // contacts a service or requests elevation.
  flutter::MethodCall<flutter::EncodableValue> call("isConnected",
      std::make_unique<flutter::EncodableValue>(std::string(2 * 1024 * 1024, 'x')));
  const DWORD platform_thread = GetCurrentThreadId();
  ForwardPrivilegedCall("wireguard", call,
                        std::make_unique<RecordingResult>(&reply), false);
  Check(!reply.replied, "ForwardPrivilegedCall returns before the reply");
  const auto deadline = GetTickCount64() + 3000;
  while (!reply.replied && GetTickCount64() < deadline) {
    MSG message{};
    while (PeekMessageW(&message, window, 0, 0, PM_REMOVE)) {
      DispatchMessageW(&message);
    }
    Sleep(1);
  }
  Check(reply.replied && reply.code == "broker_write_failed",
        "worker reports locally rejected request");
  Check(reply.callback_thread == platform_thread,
        "Flutter reply delivered only on the platform thread");
  CheckBrokerFailureDetails(reply, "broker_write_failed", "broker_write", ERROR_SUCCESS);

  // Exercise the real dispatcher with a terminal, simulated connection failure.
  // No real pipe/service/UAC is accessed; the worker's errno differs from GUI.
  const auto old_mode = fuzevpn_distribution::test_distribution_mode;
  const auto old_scm = scm_scenario;
  inspect_pipe_connections = true;
  test_diagnostic_changes_error = true;
  fuzevpn_distribution::test_distribution_mode = fuzevpn_distribution::Mode::installed;
  scm_scenario = ScmScenario::running;
  transport_cancelled = false;
  transport_open_error = ERROR_NOT_SUPPORTED;
  transport_open_attempts = scm_manager_queries = 0;
  ReplyState failed_connection;
  flutter::MethodCall<flutter::EncodableValue> status_call("isConnected", nullptr);
  ForwardPrivilegedCall("wireguard", status_call,
      std::make_unique<RecordingResult>(&failed_connection), false);
  const auto failure_deadline = GetTickCount64() + 3000;
  while (!failed_connection.replied && GetTickCount64() < failure_deadline) {
    MSG message{};
    while (PeekMessageW(&message, window, 0, 0, PM_REMOVE)) {
      SetLastError(ERROR_ACCESS_DENIED);
      DispatchMessageW(&message);
    }
    Sleep(1);
  }
  CheckBrokerFailureDetails(failed_connection, "broker_unavailable",
                           "broker_connection", ERROR_NOT_SUPPORTED);
  Check(failed_connection.callback_thread == platform_thread &&
         transport_open_attempts == 1 && scm_manager_queries == 1,
        "worker Windows code crosses threads without reading GUI errno or real SCM");
  test_diagnostic_changes_error = false;
  inspect_pipe_connections = false;
  scm_scenario = old_scm;
  fuzevpn_distribution::test_distribution_mode = old_mode;
  ReplyState closing;
  ForwardPrivilegedCall("wireguard", call,
                        std::make_unique<RecordingResult>(&closing), false);
  ShutdownPrivilegedCallDispatcher();
  Check(closing.replied && closing.code == "operation_cancelled" &&
        closing.callback_thread == platform_thread,
        "shutdown drains worker and completes replies before engine destruction");
  DestroyWindow(window);
  UnregisterClassW(window_class.lpszClassName, window_class.hInstance);
}
}  // namespace

int main() {
  TestPortableDevelopmentPolicy();
  Check(TestMaintenanceRecovery(), "maintenance failures preserve protection and never overwrite another transaction");
  Check(TestMaintenanceNetworkRecovery(), "historical service errors require independent read-only network proof");
  Check(TestPortableServiceLease(), "portable service lease preserves active and unknown runtime state");
  Check(TestProtectedStoreReadFailures(), "missing values remain distinct from storage failures without real store I/O");
  Check(TestProtectedStoreWriteFailures(),
        "protected-store writes report a fixed stage and Win32 error and retry only transient replace/delete locks");
  TestExclusiveRuntime();
  Check(fuzevpn_runtime_namespace_test::TestRuntimeNamespace(),
        "private runtime namespace resists public-name squatting and preserves exclusion");
  Check(fuzevpn_service_endpoint_test::TestServicePipeEndpoint(),
        "random live endpoints are published after pipe creation through protected 64-bit registry fixtures");
  Check(fuzevpn_legacy_runtime_test::TestLegacyRuntimeGuard(),
        "legitimate legacy runtime detection never acquires an attacker-controlled public mutex");
  TestServiceRepair();
  TestWireGuardCandidates();
  TestWireGuardHandshakeWait();
  TestNativeDiagnosticIdentifiers();
  Check(TestProtectedStoreAllowedKeys(),
        "the protected-store channel accepts the renewable session record and no other new key");
  Check(TestProtectedStoreUserForThreads(),
        "AUDIT151-3: a thread opens files as the account of its request");
  Check(TestProtectedStoreTokenRouting(),
        "protected storage explicitly routes and restores the user's folder token");
  Check(TestProtectedDiagnosticRouting(),
        "diagnostics use selected short impersonation and never fall back on failure");
  CheckInteractiveRights(fuzevpn_ipc::kServiceEventSddl, SYNCHRONIZE,
                         EVENT_MODIFY_STATE | WRITE_DAC | WRITE_OWNER);
  CheckInteractiveRights(fuzevpn_ipc::kServicePipeSddl,
      fuzevpn_ipc::kPipeClientAccess,
      FILE_CREATE_PIPE_INSTANCE | WRITE_DAC | WRITE_OWNER);
  TestRuntimePresence();
  TestRuntimeStatusFailures();
  TestBrokerFailureDetails();
  TestBrokerFailureCapture();
  TestReleaseHelperWritesNoProfile();
  TestPortableHelperEnd();
  TestPassiveBrokerTransport();
  TestStoppedServiceStartsWithoutElevation();
  Check(TestPassiveServicePipeRetry(), "passive authenticated service retry handles bounded recovery and terminal failures");
  TestRestoredBlockYieldsToItsAccount();
  TestIdleYieldDuringDriverCheck();
  TestServiceStartBesidePortableEngine();
  TestServiceIdleHandoff();
  TestServiceStartFailure();
  TestInstallationPolicy();
  TestProtocolValidation();
  TestRuntimeOwnership();
  TestOpenVpnExceptionDispatch();
  TestCallerAuthorization();
  TestAdministratorRelease();
  TestUnownedRetainedBlock();
  TestRefusedRequestsAreLogged();
  TestOwnerLogoffRelease();
  TestRestoredOwnerAtServiceStart();
  TestServerAuthorizationAndCancellation();
  TestServiceStopDuringConnect();
  TestStealthDispatch();
  TestServerInspectionRights();
  TestScopedInspectionPrivilege();
  TestIoAndAuthentication();
  TestRequestInstanceQuota();
  TestPortableConnectCancellation();
  TestDesktopAccountOfThePortableEngine();
  TestDisconnectDuringApiLookup();
  TestConcurrentServiceInstances();
  TestStatusReadsStaySilent();
  TestLockedProfileDiagnostics();
  TestDisconnectBesideApiLookup();
  TestPlatformDelivery();
  std::cout << (failures == 0 ? "PASS" : "FAIL")
            << ": native security IPC, ACL, cancellation and platform delivery\n";
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
