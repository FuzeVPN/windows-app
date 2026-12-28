// Exercises the production maintenance finalizer with in-memory registry and
// SCM adapters. No service or machine registry operation is performed.
#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <shlobj.h>
#include <cstring>
#include <iostream>
#include <string>
#include "../broker_security.h"
#include "../maintenance_network_policy.h"
#include "../installation_security.h"
#include "../service_handoff_mutex.h"
#include "../network_protection_persistence.h"
// Included before the Windows APIs below are redirected: maintenance_state.cpp
// reaches the driver package only through the substitutes further down.
#include "../split_tunnel_driver_package.h"

namespace {
const std::wstring fixture_token = L"01234567-89ab-cdef-0123-456789abcdef";
const std::wstring other_token = L"11234567-89ab-cdef-0123-456789abcdef";
std::wstring fixture_directory;
std::wstring fixture_command;
// The program registered under the name of the WireGuard tunnel service.
std::wstring fixture_tunnel_command;
std::wstring gate_token;
std::wstring gate_directory;
std::wstring waiting_event;
bool gate_exists = true;
bool clear_denied = false;
bool create_denied = false;
bool disable_denied = false;
bool config_denied = false;
bool replace_gate_during_start = false;
bool protected_creation = false;
DWORD fixture_start_error = ERROR_SUCCESS;
DWORD fixture_filter_cleanup_error = ERROR_SUCCESS;
unsigned filter_cleanup_calls = 0;
bool fixture_split_restart = false;
unsigned split_driver_resets = 0;
unsigned split_resets_before_cleanup = 0;
bool filter_cleanup_shared = false;
DWORD start_type = SERVICE_DISABLED;
DWORD clean_stop = 1;
unsigned start_calls = 0;
unsigned disable_calls = 0;
unsigned writes = 0;
bool fixture_service_exists = true;
bool fixture_wireguard_running = false;
bool fixture_lock_available = true;
DWORD fixture_network_error = ERROR_SUCCESS;
DWORD fixture_state = SERVICE_STOPPED;
DWORD fixture_exit = ERROR_SUCCESS;
DWORD fixture_specific_exit = 0;
DWORD fixture_pid = 0;
DWORD fixture_status_error = ERROR_SUCCESS;
DWORD fixture_parent_create_error = ERROR_SUCCESS;
DWORD fixture_service_open_error = ERROR_SUCCESS;
DWORD fixture_process_open_error = ERROR_SUCCESS;
bool fixture_target_valid = true;
DWORD fixture_snapshot_error = ERROR_SUCCESS;
DWORD fixture_snapshot_first_error = ERROR_SUCCESS;
DWORD fixture_snapshot_next_error = ERROR_SUCCESS;
bool fixture_snapshot_initial_present = false;
bool fixture_snapshot_self_present = true;
ULONGLONG fixture_now = 10000;
unsigned stop_calls = 0;
unsigned network_checks = 0;
// A service that is starting or stopping refuses every command, then settles.
DWORD fixture_settled_state = SERVICE_RUNNING;
DWORD fixture_settled_exit = ERROR_SUCCESS;
ULONGLONG fixture_settle_ms = 0;
ULONGLONG fixture_linger_ms = 0;  // The process outlives the STOPPED state.
DWORD fixture_stop_error = ERROR_SUCCESS;
DWORD fixture_engine_status = ERROR_SUCCESS;  // Windows' filtering engine.
HKEY GateKey() { return reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(10)); }
HKEY ParentKey() { return reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(11)); }

LSTATUS WINAPI MaintenanceOpenKey(HKEY, LPCWSTR path, DWORD, REGSAM, PHKEY result) {
  if (std::wstring(path) == L"SOFTWARE\\FuzeVPN") { *result = ParentKey(); return ERROR_SUCCESS; }
  if (!gate_exists) return ERROR_FILE_NOT_FOUND;
  *result = GateKey(); return ERROR_SUCCESS;
}
LSTATUS WINAPI MaintenanceCreateKey(HKEY, LPCWSTR path, DWORD, LPWSTR, DWORD,
    REGSAM, const LPSECURITY_ATTRIBUTES attributes, PHKEY result, LPDWORD disposition) {
  if (std::wstring(path) == L"SOFTWARE\\FuzeVPN") {
    if (fixture_parent_create_error) return fixture_parent_create_error;
    *result = ParentKey(); return ERROR_SUCCESS;
  }
  if (create_denied) return ERROR_ACCESS_DENIED;
  LPWSTR sddl = nullptr;
  if (attributes && ConvertSecurityDescriptorToStringSecurityDescriptorW(
      attributes->lpSecurityDescriptor, SDDL_REVISION_1,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sddl, nullptr)) {
    const std::wstring value(sddl); LocalFree(sddl);
    protected_creation = value.find(L"O:BA") != std::wstring::npos &&
        value.find(L"D:P") != std::wstring::npos;
  }
  if (disposition) *disposition = gate_exists ? REG_OPENED_EXISTING_KEY : REG_CREATED_NEW_KEY;
  gate_exists = true; *result = GateKey(); return ERROR_SUCCESS;
}
LSTATUS WINAPI MaintenanceCloseKey(HKEY) { return ERROR_SUCCESS; }
LSTATUS WINAPI MaintenanceFlushKey(HKEY) { return ERROR_SUCCESS; }
LSTATUS WINAPI MaintenanceDeleteKey(HKEY, LPCWSTR, REGSAM, DWORD) {
  if (clear_denied) return ERROR_ACCESS_DENIED;
  gate_exists = false; gate_token.clear(); gate_directory.clear(); return ERROR_SUCCESS;
}
LSTATUS WINAPI MaintenanceReadValue(HKEY, LPCWSTR, LPCWSTR name, DWORD,
    LPDWORD, PVOID value, LPDWORD bytes) {
  const std::wstring* selected = nullptr;
  if (std::wstring(name) == L"Transaction") selected = &gate_token;
  if (std::wstring(name) == L"Directory") selected = &gate_directory;
  if (!gate_exists || !selected) return ERROR_FILE_NOT_FOUND;
  const DWORD required = static_cast<DWORD>((selected->size() + 1) * sizeof(wchar_t));
  if (*bytes < required) { *bytes = required; return ERROR_MORE_DATA; }
  std::memcpy(value, selected->c_str(), required); *bytes = required; return ERROR_SUCCESS;
}
LSTATUS WINAPI MaintenanceWriteValue(HKEY, LPCWSTR name, DWORD, DWORD type,
    const BYTE* value, DWORD bytes) {
  ++writes;
  if (type == REG_SZ) {
    const std::wstring text(reinterpret_cast<const wchar_t*>(value), bytes / sizeof(wchar_t) - 1);
    if (std::wstring(name) == L"Transaction") gate_token = text;
    if (std::wstring(name) == L"Directory") gate_directory = text;
  } else if (std::wstring(name) == L"CleanStopConfirmed" && bytes == sizeof(DWORD)) {
    std::memcpy(&clean_stop, value, sizeof(clean_stop));
  }
  return ERROR_SUCCESS;
}
LSTATUS WINAPI MaintenanceKeySecurity(HKEY, SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR output, LPDWORD bytes) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)", SDDL_REVISION_1,
      &descriptor, nullptr)) return ERROR_INVALID_SECURITY_DESCR;
  const DWORD required = GetSecurityDescriptorLength(descriptor);
  const bool enough = output && *bytes >= required;
  if (enough) std::memcpy(output, descriptor, required);
  *bytes = required; LocalFree(descriptor);
  return enough ? ERROR_SUCCESS : ERROR_INSUFFICIENT_BUFFER;
}
SC_HANDLE WINAPI MaintenanceOpenManager(LPCWSTR, LPCWSTR, DWORD) {
  return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(12));
}
SC_HANDLE WINAPI MaintenanceOpenService(SC_HANDLE, LPCWSTR name, DWORD) {
  if (std::wstring(name) == L"WireGuardTunnel$FuzeVPN") {
    if (fixture_wireguard_running) return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(14));
    SetLastError(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr;
  }
  if (!fixture_service_exists) { SetLastError(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr; }
  if (fixture_service_open_error) { SetLastError(fixture_service_open_error); return nullptr; }
  return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(13));
}
BOOL WINAPI MaintenanceCloseService(SC_HANDLE) { return TRUE; }
BOOL WINAPI MaintenanceQueryConfig(SC_HANDLE service, LPQUERY_SERVICE_CONFIGW output,
    DWORD bytes, LPDWORD required) {
  *required = sizeof(QUERY_SERVICE_CONFIGW);
  if (!output || bytes < *required) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
  *output = {};
  output->dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  output->lpBinaryPathName = service == reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(14))
      ? fixture_tunnel_command.data() : fixture_command.data();
  output->lpServiceStartName = const_cast<LPWSTR>(L"LocalSystem");
  return TRUE;
}
BOOL WINAPI MaintenanceConfig(SC_HANDLE, DWORD, DWORD type, DWORD, LPCWSTR,
    LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR) {
  if (type == SERVICE_DISABLED) {
    ++disable_calls;
    if (disable_denied) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  }
  start_type = type; return TRUE;
}
BOOL WINAPI MaintenanceConfig2(SC_HANDLE, DWORD, LPVOID) {
  if (config_denied) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  return TRUE;
}
unsigned security_calls = 0;
bool security_denied = false;
bool security_grants_user_start = false;
BOOL WINAPI MaintenanceSetSecurity(SC_HANDLE, SECURITY_INFORMATION information,
                                   PSECURITY_DESCRIPTOR descriptor) {
  ++security_calls;
  security_grants_user_start = false;
  BOOL present = FALSE, defaulted = FALSE;
  PACL dacl = nullptr;
  if (information == DACL_SECURITY_INFORMATION &&
      GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present && dacl) {
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
      void* raw = nullptr;
      if (!GetAce(dacl, i, &raw)) continue;
      const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
      if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
          IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinBuiltinUsersSid) &&
          (ace->Mask & SERVICE_START) != 0 && (ace->Mask & (SERVICE_STOP | WRITE_DAC)) == 0)
        security_grants_user_start = true;
    }
  }
  if (security_denied) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  return TRUE;
}
BOOL WINAPI MaintenanceStart(SC_HANDLE, DWORD, LPCWSTR*) {
  ++start_calls;
  if (replace_gate_during_start) { gate_exists = true; gate_token = other_token; }
  if (fixture_start_error != ERROR_SUCCESS) { SetLastError(fixture_start_error); return FALSE; }
  return TRUE;
}
BOOL WINAPI MaintenanceStatusEx(SC_HANDLE, SC_STATUS_TYPE, LPBYTE output, DWORD bytes, LPDWORD required) {
  *required = sizeof(SERVICE_STATUS_PROCESS);
  if (fixture_status_error != ERROR_SUCCESS) { SetLastError(fixture_status_error); return FALSE; }
  if (bytes < *required) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
  auto* state = reinterpret_cast<SERVICE_STATUS_PROCESS*>(output);
  *state = {};
  state->dwCurrentState = fixture_state;
  state->dwWin32ExitCode = fixture_exit;
  state->dwServiceSpecificExitCode = fixture_specific_exit;
  state->dwProcessId = fixture_pid;
  return TRUE;
}
BOOL WINAPI MaintenanceStatus(SC_HANDLE, LPSERVICE_STATUS state) {
  *state = {}; state->dwCurrentState = SERVICE_RUNNING; return TRUE;
}
BOOL WINAPI MaintenanceStop(SC_HANDLE, DWORD, LPSERVICE_STATUS) {
  ++stop_calls;
  if (fixture_stop_error) { SetLastError(fixture_stop_error); return FALSE; }
  if (fixture_settle_ms) { SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL); return FALSE; }
  if (fixture_state == SERVICE_STOPPED) { SetLastError(ERROR_SERVICE_NOT_ACTIVE); return FALSE; }
  fixture_state = SERVICE_STOPPED; fixture_pid = 0; return TRUE;
}
HANDLE WINAPI MaintenanceProcess(DWORD, BOOL, DWORD) {
  if (fixture_process_open_error) { SetLastError(fixture_process_open_error); return nullptr; }
  return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(15));
}
DWORD WINAPI MaintenanceWait(HANDLE, DWORD) { return WAIT_OBJECT_0; }
HANDLE WINAPI MaintenanceOpenEvent(DWORD access, BOOL inherit, LPCWSTR name) {
  if (access != SYNCHRONIZE || inherit || name != waiting_event) return nullptr;
  return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(18));
}
// Windows Installer's execution mutex: absent, held, or not readable.
DWORD fixture_installer_error = ERROR_FILE_NOT_FOUND;
HANDLE WINAPI MaintenanceOpenMutex(DWORD access, BOOL inherit, LPCWSTR name) {
  if (access != SYNCHRONIZE || inherit || std::wstring(name) != L"Global\\_MSIExecute") {
    SetLastError(ERROR_INVALID_PARAMETER); return nullptr;
  }
  if (fixture_installer_error) { SetLastError(fixture_installer_error); return nullptr; }
  return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(19));
}
BOOL WINAPI MaintenanceCloseHandle(HANDLE) { return TRUE; }
HANDLE WINAPI MaintenanceSnapshot(DWORD flags, DWORD pid) {
  if (flags != TH32CS_SNAPPROCESS || pid != 0) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
  if (fixture_snapshot_error) { SetLastError(fixture_snapshot_error); return INVALID_HANDLE_VALUE; }
  return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(17));
}
BOOL WINAPI MaintenanceFirst(HANDLE, LPPROCESSENTRY32W process) {
  if (fixture_snapshot_first_error) { SetLastError(fixture_snapshot_first_error); return FALSE; }
  process->th32ProcessID = fixture_snapshot_self_present ? 404 : 405; return TRUE;
}
BOOL WINAPI MaintenanceNext(HANDLE, LPPROCESSENTRY32W process) {
  if (fixture_snapshot_next_error) { SetLastError(fixture_snapshot_next_error); return FALSE; }
  if (fixture_snapshot_initial_present && process->th32ProcessID != 123) {
    process->th32ProcessID = 123; return TRUE;
  }
  SetLastError(ERROR_NO_MORE_FILES); return FALSE;
}
DWORD WINAPI MaintenanceSelfPid() { return 404; }
ULONGLONG WINAPI MaintenanceTick() { return fixture_now; }
void WINAPI MaintenanceSleep(DWORD value) {
  fixture_now += value;
  if (!fixture_settle_ms) {
    if (!fixture_linger_ms) return;
    fixture_linger_ms = fixture_linger_ms > value ? fixture_linger_ms - value : 0;
    if (!fixture_linger_ms) fixture_pid = 0;
    return;
  }
  fixture_settle_ms = fixture_settle_ms > value ? fixture_settle_ms - value : 0;
  if (fixture_settle_ms) return;
  fixture_state = fixture_settled_state; fixture_exit = fixture_settled_exit;
  fixture_pid = fixture_state == SERVICE_STOPPED && !fixture_linger_ms ? 0 : 123;
}
void ResetMaintenance() {
  gate_exists = true; gate_token = fixture_token; gate_directory = fixture_directory;
  waiting_event.clear();
  clear_denied = create_denied = disable_denied = config_denied = false;
  replace_gate_during_start = protected_creation = false;
  fixture_start_error = ERROR_SUCCESS; start_type = SERVICE_DISABLED; clean_stop = 1;
  start_calls = disable_calls = writes = 0;
  security_calls = 0; security_denied = security_grants_user_start = false;
  fixture_service_exists = fixture_lock_available = true;
  fixture_wireguard_running = false;
  fixture_tunnel_command = L"\"C:\\FuzeVPN\\fuzevpn-tunnel.exe\" --fuzevpn-wireguard-service \"C:\\Runtime\\FuzeVPN.conf\"";
  fixture_network_error = fixture_status_error = ERROR_SUCCESS;
  fixture_parent_create_error = fixture_service_open_error = fixture_process_open_error = ERROR_SUCCESS;
  fixture_target_valid = true;
  fixture_snapshot_error = fixture_snapshot_first_error = fixture_snapshot_next_error = ERROR_SUCCESS;
  fixture_snapshot_initial_present = false; fixture_snapshot_self_present = true; fixture_now = 10000;
  fixture_state = SERVICE_STOPPED; fixture_exit = fixture_specific_exit = fixture_pid = 0;
  stop_calls = network_checks = 0;
  fixture_settled_state = SERVICE_RUNNING; fixture_settled_exit = fixture_stop_error = ERROR_SUCCESS;
  fixture_settle_ms = fixture_linger_ms = 0;
  fixture_engine_status = ERROR_SUCCESS;
}
bool VerifyMaintenance(bool condition, const char* message) {
  if (!condition) std::cerr << "Maintenance regression: " << message << '\n';
  return condition;
}
}  // namespace

namespace fuzevpn_ipc_maintenance_test {
class ExclusiveRuntimeLock {
 public:
  bool AcquireMachineRuntime() {
    if (!fixture_lock_available) SetLastError(ERROR_BUSY);
    return fixture_lock_available;
  }
};
}
namespace fuzevpn_handoff_maintenance_test {
class Reservation {
 public:
  bool Acquire(const wchar_t* name) {
    if (std::wstring(name) != L"Global\\FuzeVPN-ExclusiveRuntime-v1") { SetLastError(ERROR_INVALID_PARAMETER); return false; }
    if (!fixture_lock_available) SetLastError(ERROR_BUSY);
    return fixture_lock_available;
  }
};
}

namespace fuzevpn_installation {
bool TestMaintenanceTarget(const std::filesystem::path& directory, bool uninstalling, std::wstring* rejected) {
  if (rejected) *rejected = fixture_target_valid ? std::wstring()
      : directory.wstring() + (uninstalling ? L"\\data" : L"\\notes.txt");
  return fixture_target_valid;
}
}

namespace fuzevpn_maintenance_test {
DWORD FilteringEngineStatus() { return fixture_engine_status; }
bool ConfirmStoppedNetworkState(const std::wstring&, DWORD* error) {
  ++network_checks;
  if (error) *error = fixture_network_error;
  return fixture_network_error == ERROR_SUCCESS;
}
}

namespace fuzevpn_network_persistence {
DWORD MaintenanceRemoveNetwork(bool shared_sublayer) {
  ++filter_cleanup_calls;
  split_resets_before_cleanup = split_driver_resets;
  filter_cleanup_shared = shared_sublayer;
  return fixture_filter_cleanup_error;
}
}

namespace fuzevpn::split_tunnel_package_maintenance_test {
using fuzevpn::split_tunnel_package::UnloadResult;
UnloadResult ResetAndUnloadOwnDriver() {
  ++split_driver_resets;
  return fixture_split_restart ? UnloadResult::restart_required : UnloadResult::not_loaded;
}
bool RestartPending() { return fixture_split_restart; }
}

#define fuzevpn_maintenance fuzevpn_maintenance_test
#define fuzevpn_ipc fuzevpn_ipc_maintenance_test
#define fuzevpn_handoff fuzevpn_handoff_maintenance_test
#define RegOpenKeyExW MaintenanceOpenKey
#define RegCreateKeyExW MaintenanceCreateKey
#define RegCloseKey MaintenanceCloseKey
#define RegFlushKey MaintenanceFlushKey
#define RegDeleteKeyExW MaintenanceDeleteKey
#define RegGetValueW MaintenanceReadValue
#define RegSetValueExW MaintenanceWriteValue
#define RegGetKeySecurity MaintenanceKeySecurity
#define OpenSCManagerW MaintenanceOpenManager
#define OpenServiceW MaintenanceOpenService
#define CloseServiceHandle MaintenanceCloseService
#define QueryServiceConfigW MaintenanceQueryConfig
#define ChangeServiceConfigW MaintenanceConfig
#define ChangeServiceConfig2W MaintenanceConfig2
#define StartServiceW MaintenanceStart
#define SetServiceObjectSecurity MaintenanceSetSecurity
#define QueryServiceStatusEx MaintenanceStatusEx
#define QueryServiceStatus MaintenanceStatus
#define ControlService MaintenanceStop
#define OpenProcess MaintenanceProcess
#define OpenEventW MaintenanceOpenEvent
#define OpenMutexW MaintenanceOpenMutex
#define WaitForSingleObject MaintenanceWait
#define CloseHandle MaintenanceCloseHandle
#define ValidateInstallationTarget TestMaintenanceTarget
#define CreateToolhelp32Snapshot MaintenanceSnapshot
#define Process32FirstW MaintenanceFirst
#define Process32NextW MaintenanceNext
#define GetCurrentProcessId MaintenanceSelfPid
#define GetTickCount64 MaintenanceTick
#define Sleep MaintenanceSleep
#define RemoveForMaintenance MaintenanceRemoveNetwork
#define split_tunnel_package split_tunnel_package_maintenance_test
#include "../maintenance_state.cpp"
#undef split_tunnel_package
#undef OpenEventW
#undef OpenMutexW
#undef RemoveForMaintenance
#undef ValidateInstallationTarget
#undef fuzevpn_maintenance
#undef fuzevpn_ipc
#undef fuzevpn_handoff

bool TestMaintenanceRecovery() {
  fixture_filter_cleanup_error = ERROR_SUCCESS;
  filter_cleanup_calls = 0;
  fixture_directory = L"D:\\Applications prot\u00e9g\u00e9es\\FuzeVPN";
  fixture_command = L"\"" + fixture_directory + L"\\fuzevpn-service.exe\" --fuzevpn-vpn-service";
  DWORD error = ERROR_SUCCESS; bool attempted = false;
  const auto finish = [&]() { return fuzevpn_maintenance_test::EndInstallerMaintenance(fixture_token, true, &error, &attempted); };
  {
    using fuzevpn_maintenance_test::UiMaintenance;
    ResetMaintenance();
    const auto image = fixture_directory + L"\\fuzevpn_windows.exe";
    UiMaintenance repair;
    if (!VerifyMaintenance(!repair.ShouldExit(image) && !repair.ShouldExit(image) &&
        fuzevpn_maintenance_test::IsBlocked(),
        "interrupted maintenance retains the runtime gate and leaves diagnostics available")) return false;
    gate_token = other_token;
    if (!VerifyMaintenance(repair.ShouldExit(image),
        "a new transaction replacing a stale gate requests application exit")) return false;
    waiting_event = fuzevpn_maintenance_test::ExitEvent(other_token);
    UiMaintenance launched_during_wait, portable;
    if (!VerifyMaintenance(launched_during_wait.ShouldExit(image) &&
        !portable.ShouldExit(L"D:\\Portable\\fuzevpn_windows.exe"),
        "setup releases only its own application when the UI starts during the exit wait")) return false;
    UiMaintenance interrupted, running;
    gate_token = fixture_token;
    if (!VerifyMaintenance(!interrupted.ShouldExit(image),
        "another transaction's exit signal cannot close this UI")) return false;
    gate_exists = false;
    if (!VerifyMaintenance(!running.ShouldExit(image), "an absent gate allows startup")) return false;
    gate_exists = true;
    if (!VerifyMaintenance(running.ShouldExit(image), "normal maintenance closes a running UI")) return false;
  }
  // AUDIT151-80: the gate of an interrupted installation is not a running one.
  ResetMaintenance();
  if (!VerifyMaintenance(fuzevpn_maintenance_test::IsBlocked() &&
      !fuzevpn_maintenance_test::InstallerRunning(),
      "an interrupted installation keeps the gate without a running installer")) return false;
  fixture_installer_error = ERROR_SUCCESS;
  if (!VerifyMaintenance(fuzevpn_maintenance_test::InstallerRunning(),
      "Windows Installer's execution mutex proves a running installer")) return false;
  fixture_installer_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(fuzevpn_maintenance_test::InstallerRunning(),
      "an unreadable execution mutex counts as a running installer")) return false;
  fixture_installer_error = ERROR_FILE_NOT_FOUND;
  ResetMaintenance();
  if (!VerifyMaintenance(finish() && attempted && start_calls == 1 &&
      !gate_exists && start_type == SERVICE_AUTO_START, "successful relaunch")) return false;
  if (!VerifyMaintenance(security_calls == 1 && security_grants_user_start,
      "commit rewrites the service ACL so users may start it, never stop or change it")) return false;
  ResetMaintenance(); security_denied = true;
  if (!VerifyMaintenance(finish() && attempted && start_calls == 1 && security_calls == 1 &&
      !gate_exists && start_type == SERVICE_AUTO_START,
      "a refused ACL rewrite never fails the commit")) return false;
  ResetMaintenance(); fixture_start_error = ERROR_SERVICE_REQUEST_TIMEOUT;
  if (!VerifyMaintenance(!finish() && attempted && error == ERROR_SERVICE_REQUEST_TIMEOUT &&
      gate_exists && gate_token == fixture_token && gate_directory == fixture_directory && clean_stop == 0 &&
      protected_creation && start_type == SERVICE_DISABLED, "ambiguous start restores protected gate and disables SCM")) return false;
  ResetMaintenance(); fixture_start_error = ERROR_SERVICE_REQUEST_TIMEOUT; replace_gate_during_start = true;
  if (!VerifyMaintenance(!finish() && attempted && error == ERROR_INSTALL_ALREADY_RUNNING &&
      gate_token == other_token && writes == 0 && start_type == SERVICE_DISABLED,
      "concurrent transaction must never be overwritten")) return false;
  ResetMaintenance(); fixture_start_error = ERROR_SERVICE_REQUEST_TIMEOUT; create_denied = true;
  if (!VerifyMaintenance(!finish() && attempted && error == ERROR_ACCESS_DENIED &&
      disable_calls == 1 && start_type == SERVICE_DISABLED,
      "SCM disable still runs when registry recovery fails")) return false;
  ResetMaintenance(); fixture_start_error = ERROR_SERVICE_REQUEST_TIMEOUT; disable_denied = true;
  if (!VerifyMaintenance(!finish() && attempted && error == ERROR_ACCESS_DENIED &&
      gate_exists && gate_token == fixture_token && protected_creation,
      "registry protection survives SCM disable failure")) return false;
  ResetMaintenance(); clear_denied = true;
  if (!VerifyMaintenance(!finish() && !attempted && start_calls == 0 && gate_exists &&
      start_type == SERVICE_DISABLED, "failed gate removal cannot leave AUTO_START enabled")) return false;
  ResetMaintenance(); config_denied = true;
  if (!VerifyMaintenance(!finish() && !attempted && start_calls == 0 && gate_exists &&
      start_type == SERVICE_DISABLED, "configuration failure does not enable startup")) return false;
  ResetMaintenance(); gate_directory = L"D:\\Applications\\..\\FuzeVPN";
  if (!VerifyMaintenance(!finish() && !attempted && error == ERROR_ACCESS_DENIED &&
      start_calls == 0 && gate_exists, "noncanonical maintenance directory remains blocked")) return false;
  ResetMaintenance(); fixture_command = L"\"D:\\Other\\fuzevpn-service.exe\" --fuzevpn-vpn-service";
  if (!VerifyMaintenance(!finish() && !attempted && error == ERROR_BAD_CONFIGURATION &&
      start_calls == 0 && gate_exists, "custom directory cannot authorize a different installed service")) return false;

  fixture_command = L"\"" + fixture_directory + L"\\fuzevpn-service.exe\" --fuzevpn-vpn-service";
  const auto stop = [&]() { error = ERROR_SUCCESS;
    return fuzevpn_maintenance_test::StopConfirmed(fixture_directory, false, &error); };
  const auto begin = [&]() { error = ERROR_SUCCESS;
    return fuzevpn_maintenance_test::BeginInstallerMaintenance(fixture_token, fixture_directory, &error); };
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; start_type = SERVICE_AUTO_START;
  if (!VerifyMaintenance(begin() && stop_calls == 1 && start_type == SERVICE_DISABLED && clean_stop == 1 &&
      std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"complete",
      "complete healthy running service upgrade disables and confirms stop before file replacement")) return false;
  if (!VerifyMaintenance(finish() && start_calls == 1 && start_type == SERVICE_AUTO_START && !gate_exists,
      "healthy service transaction restores automatic startup and clears gate")) return false;
  ResetMaintenance(); fixture_parent_create_error = ERROR_INVALID_OWNER;
  if (!VerifyMaintenance(!begin() && error == ERROR_INVALID_OWNER && stop_calls == 0 &&
      std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"parent_key_open",
      "parent registry API error is preserved with its exact diagnostic stage")) return false;
  ResetMaintenance(); fixture_target_valid = false;
  if (!VerifyMaintenance(!begin() && error == ERROR_ACCESS_DENIED && stop_calls == 0 &&
      std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"target_security",
      "target security refusal is diagnosed before service mutation")) return false;
  for (const bool uninstalling : {false, true}) {
    ResetMaintenance(); fixture_target_valid = false;
    std::wstring rejected;
    if (!VerifyMaintenance(!fuzevpn_maintenance_test::BeginInstallerMaintenance(
            fixture_token, fixture_directory, &error, uninstalling, &rejected) &&
        rejected == fixture_directory + (uninstalling ? L"\\data" : L"\\notes.txt"),
        "AUDIT8516-344 the refused object of an installation or an uninstallation reaches setup")) return false;
  }
  // With the Base Filtering Engine service disabled, the FuzeVPN service stops
  // with an error that says nothing about the cause. A first installation has
  // no service at all, and would install a VPN that cannot work.
  for (const bool installed : {true, false}) {
    ResetMaintenance(); fixture_engine_status = EPT_S_NOT_REGISTERED;
    fixture_exit = ERROR_BUSY; fixture_network_error = EPT_S_NOT_REGISTERED;
    fixture_service_exists = installed; gate_exists = false; gate_token.clear();
    if (!VerifyMaintenance(!begin() && error == EPT_S_NOT_REGISTERED &&
        std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"filtering_engine",
        "AUDIT8516-340 a missing filtering engine is named as the cause")) return false;
    if (!VerifyMaintenance(!gate_exists && writes == 0 && disable_calls == 0,
        "AUDIT8516-340 setup changes nothing without the filtering engine")) return false;
  }
  ResetMaintenance(); fixture_service_open_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!begin() && error == ERROR_ACCESS_DENIED && disable_calls == 0 && stop_calls == 0 &&
      std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"service_open",
      "SCM access refusal is distinct from target and registry security")) return false;
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123;
  fixture_process_open_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(begin() && stop_calls == 1 && network_checks == 1 && clean_stop == 1,
      "restricted MSI token upgrades a healthy service via complete process disappearance and network proof")) return false;
  if (!VerifyMaintenance(finish() && start_type == SERVICE_AUTO_START && !gate_exists,
      "successful restricted-token transaction restores service configuration")) return false;
  for (const DWORD open_error : {ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER}) {
    ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_process_open_error = open_error;
    fixture_snapshot_initial_present = true;
    if (!VerifyMaintenance(!begin() && error == ERROR_TIMEOUT && stop_calls == 1 && network_checks == 0 && writes == 2,
        "original or recycled PID still present after SCM STOPPED cannot authorize replacement")) return false;
  }
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_process_open_error = ERROR_ACCESS_DENIED;
  fixture_snapshot_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!begin() && error == ERROR_ACCESS_DENIED && network_checks == 0 &&
      std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"service_process_snapshot",
      "snapshot failure is explicit and cannot confirm cleanup")) return false;
  for (const bool first : {true, false}) {
    ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_process_open_error = ERROR_ACCESS_DENIED;
    if (first) fixture_snapshot_first_error = ERROR_ACCESS_DENIED;
    else fixture_snapshot_next_error = ERROR_ACCESS_DENIED;
    if (!VerifyMaintenance(!begin() && error == ERROR_ACCESS_DENIED && network_checks == 0,
        "incomplete process enumeration cannot prove absence")) return false;
  }
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_process_open_error = ERROR_ACCESS_DENIED;
  fixture_snapshot_self_present = false;
  if (!VerifyMaintenance(!begin() && error == ERROR_INVALID_DATA && network_checks == 0,
      "snapshot omitting the current live CA is not accepted as process proof")) return false;
  for (const DWORD proof_error : {ERROR_BUSY, ERROR_ACCESS_DENIED}) {
    ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_process_open_error = ERROR_ACCESS_DENIED;
    fixture_network_error = proof_error;
    if (!VerifyMaintenance(!begin() && error == proof_error && network_checks == 1,
        "process absence still requires independent clean network state")) return false;
  }
  ResetMaintenance(); fixture_exit = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(stop() && network_checks == 1 && stop_calls == 0 &&
      start_type == SERVICE_DISABLED && gate_exists,
      "cached startup error is accepted only after independent proof")) return false;
  for (const DWORD proof_error : {ERROR_BUSY, ERROR_ACCESS_DENIED, ERROR_GEN_FAILURE}) {
    ResetMaintenance(); fixture_exit = ERROR_ACCESS_DENIED; fixture_network_error = proof_error;
    if (!VerifyMaintenance(!stop() && error == proof_error && network_checks == 1 && gate_exists,
        "surviving or inaccessible network state remains blocking")) return false;
  }
  ResetMaintenance(); fixture_specific_exit = 1;
  if (!VerifyMaintenance(stop() && network_checks == 1,
      "historical service-specific error also requires proof")) return false;
  // Windows reports 1077 until the first start after a boot. Another VPN's
  // adapter or rules then say nothing about FuzeVPN.
  ResetMaintenance(); fixture_exit = ERROR_SERVICE_NEVER_STARTED; fixture_network_error = ERROR_BUSY;
  if (!VerifyMaintenance(begin() && network_checks == 0 && stop_calls == 0 && start_type == SERVICE_DISABLED,
      "AUDIT8516-341 a service not started since Windows did is a clean stop")) return false;
  ResetMaintenance(); fixture_exit = ERROR_SERVICE_NEVER_STARTED; fixture_lock_available = false;
  if (!VerifyMaintenance(!stop() && error == ERROR_BUSY,
      "AUDIT8516-341 a running portable copy still blocks maintenance")) return false;
  for (const DWORD pid : {123UL, 0UL}) {
    ResetMaintenance(); fixture_state = SERVICE_START_PENDING; fixture_pid = pid; fixture_settle_ms = 3000;
    if (!VerifyMaintenance(begin() && stop_calls > 1 && network_checks == 0 && clean_stop == 1,
        "AUDIT8516-342 maintenance waits for a starting service, then stops it")) return false;
  }
  for (const ULONGLONG linger : {0ULL, 500ULL}) {
    ResetMaintenance(); fixture_state = SERVICE_START_PENDING; fixture_pid = 123; fixture_settle_ms = 3000;
    fixture_settled_state = SERVICE_STOPPED; fixture_settled_exit = ERROR_BUSY; fixture_linger_ms = linger;
    if (!VerifyMaintenance(begin() && network_checks == 1,
        "AUDIT8516-342 a startup that fails meanwhile needs the proof of a cached startup error")) return false;
  }
  ResetMaintenance(); fixture_state = SERVICE_START_PENDING; fixture_pid = 123; fixture_settle_ms = 3000;
  fixture_settled_state = SERVICE_STOPPED; fixture_settled_exit = fixture_network_error = ERROR_BUSY;
  if (!VerifyMaintenance(!begin() && error == ERROR_BUSY && network_checks == 1,
      "AUDIT8516-342 a failed startup never hides surviving network state")) return false;
  ResetMaintenance(); fixture_state = SERVICE_START_PENDING; fixture_pid = 123; fixture_settle_ms = 600000;
  if (!VerifyMaintenance(!begin() && error == ERROR_TIMEOUT && fixture_now >= 130000,
      "AUDIT8516-342 the wait for a starting service is bounded")) return false;
  // The service began to stop between the state query and the command.
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_settle_ms = 3000;
  fixture_settled_state = SERVICE_STOPPED;
  if (!VerifyMaintenance(begin() && network_checks == 0,
      "AUDIT8516-342 a service already stopping is waited for")) return false;
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_settle_ms = 3000;
  fixture_settled_state = SERVICE_STOPPED; fixture_settled_exit = ERROR_BUSY;
  if (!VerifyMaintenance(!begin() && error == ERROR_SERVICE_SPECIFIC_ERROR && network_checks == 0,
      "AUDIT8516-342 a running service that stops with an error stays blocking")) return false;
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_stop_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!begin() && error == ERROR_ACCESS_DENIED && stop_calls == 1,
      "AUDIT8516-342 any other refusal of the stop command is still final")) return false;
  ResetMaintenance(); fixture_state = SERVICE_RUNNING; fixture_pid = 123; fixture_exit = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!stop() && error == ERROR_SERVICE_SPECIFIC_ERROR &&
      stop_calls == 1 && network_checks == 0,
      "new stop failure cannot use historical-error fallback")) return false;
  ResetMaintenance(); fixture_pid = 123; fixture_exit = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!stop() && error == ERROR_SERVICE_SPECIFIC_ERROR && network_checks == 0,
      "STOPPED with a process ID cannot use historical fallback")) return false;
  for (const DWORD open_error : {ERROR_SUCCESS, ERROR_ACCESS_DENIED}) {
    ResetMaintenance(); fixture_pid = 123; fixture_process_open_error = open_error;
    if (!VerifyMaintenance(!stop() && error == ERROR_TIMEOUT && network_checks == 0,
        "STOPPED with a nonzero SCM PID cannot authorize replacement even with zero exit codes")) return false;
  }
  ResetMaintenance(); fixture_exit = ERROR_ACCESS_DENIED; fixture_wireguard_running = true;
  if (!VerifyMaintenance(!stop() && error == ERROR_BUSY && network_checks == 0,
      "surviving WireGuard service remains blocking")) return false;
  if (!VerifyMaintenance(std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"wireguard_state",
      "AUDIT8516-349 a running tunnel names the stage setup explains")) return false;
  ResetMaintenance(); fixture_wireguard_running = true;
  fixture_tunnel_command = L"\"C:\\WireGuard\\wireguard.exe\" /tunnelservice \"C:\\Data\\FuzeVPN.conf.dpapi\"";
  if (!VerifyMaintenance(stop(),
      "AUDIT8516-275 the tunnel of another program with the same name does not block maintenance")) return false;
  ResetMaintenance(); fixture_exit = ERROR_ACCESS_DENIED; fixture_lock_available = false;
  if (!VerifyMaintenance(!stop() && error == ERROR_BUSY && network_checks == 0,
      "surviving broker blocks independent proof")) return false;
  if (!VerifyMaintenance(std::wstring(fuzevpn_maintenance_test::LastInstallerMaintenanceStage()) == L"runtime_mutex",
      "AUDIT8516-349 a held machine runtime names the stage setup explains")) return false;
  ResetMaintenance(); fixture_status_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!stop() && error == ERROR_ACCESS_DENIED && network_checks == 0,
      "unknown SCM state cannot authorize repair")) return false;
  ResetMaintenance();
  if (!VerifyMaintenance(stop() && network_checks == 0,
      "normal clean stop retains its established cleanup contract")) return false;
  ResetMaintenance();
  const auto uninstall = [&]() { return fuzevpn_maintenance_test::EndInstallerMaintenance(fixture_token, false, &error); };
  if (!VerifyMaintenance(uninstall() && !gate_exists && filter_cleanup_calls == 1,
      "explicit uninstall removes only owned persistent filters after clearing gate")) return false;
  ResetMaintenance(); clear_denied = true;
  if (!VerifyMaintenance(!uninstall() && gate_exists && filter_cleanup_calls == 1,
      "failed gate clear never removes persistent protection")) return false;
  ResetMaintenance(); fixture_filter_cleanup_error = ERROR_ACCESS_DENIED;
  if (!VerifyMaintenance(!uninstall() && gate_exists && error == ERROR_ACCESS_DENIED && filter_cleanup_calls == 2,
      "failed persistent removal restores protected gate for rollback")) return false;
  fixture_filter_cleanup_error = ERROR_SUCCESS;
  ResetMaintenance(); split_driver_resets = 0;
  if (!VerifyMaintenance(uninstall() && split_driver_resets == 1 && split_resets_before_cleanup == 1 &&
      !filter_cleanup_shared, "uninstall unloads FuzeVPN's split tunnel driver before removing its filters")) return false;
  ResetMaintenance(); fixture_split_restart = true;
  if (!VerifyMaintenance(uninstall() && split_driver_resets == 2 && filter_cleanup_shared,
      "a driver that cannot be reset leaves the sublayer it holds to the restart")) return false;
  fixture_split_restart = false;
  using namespace fuzevpn_maintenance_policy;
  if (!VerifyMaintenance(
      !ActiveVpnAdapter(L"OpenVPN Data Channel Offload", L"ovpn-dco", false, true, true) &&
      ActiveVpnAdapter(L"OpenVPN Data Channel Offload", L"ovpn-dco", true, true, true) &&
      ActiveVpnAdapter(L"FuzeVPN", L"WireGuard Tunnel", true, false, true) &&
      !ActiveVpnAdapter(L"vEthernet (FuzeVPN-Lab)", L"Hyper-V Virtual Ethernet Adapter", true, true, true) &&
      !ActiveVpnAdapter(L"FuzeVPN-Lab", L"Hyper-V Virtual Ethernet Adapter", true, true, true),
      "disconnected DCO and unrelated lab interfaces do not prevent repair")) return false;
  if (!VerifyMaintenance(FuzeName(L"FuzeVPN — DNS") && !FuzeName(L"FuzeVPN-Lab") &&
      VpnFilterName(L"OpenVPN") && VpnFilterName(L"OpenVPN DNS block") &&
      !VpnFilterName(L"Corporate firewall") &&
      FuzeExecutable(L"\\device\\harddiskvolume3\\program files\\FuzeVPN\\FUzeVPN-service.exe") &&
      FuzeExecutable(L"\\device\\harddiskvolume3\\program files\\FuzeVPN\\fuzevpn-TUNNEL.exe") &&
      !FuzeExecutable(L"\\device\\fuzevpn-service.exe.backup") &&
      !FuzeExecutable(L"\\device\\fuzevpn-tunnel.exe.old") &&
      VpnNrptRule(L"FuzeVPNDNSRoutingV1-123-456-0") &&
      VpnNrptRule(L"OpenVPNDNSRouting-123") && !VpnNrptRule(L"CorporateDNS"),
      "network ownership matching covers current and legacy rules")) return false;
  return true;
}
