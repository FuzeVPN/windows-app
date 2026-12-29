// SPDX-License-Identifier: MPL-2.0
#include "maintenance_state.h"

#include <sddl.h>
#include <shlobj.h>
#include <winsvc.h>
#include <filesystem>
#include <vector>

#include "broker_security.h"
#include "installation_security.h"
#include "maintenance_service_config.h"
#include "maintenance_network_state.h"
#include "maintenance_process_wait.h"
#include "service_handoff_mutex.h"
#include "wireguard_tunnel_host.h"
#include "network_protection_persistence.h"
#include "split_tunnel_driver_package.h"

namespace fuzevpn_maintenance {
namespace {
constexpr wchar_t kKey[] = L"SOFTWARE\\FuzeVPN\\Maintenance";
constexpr DWORD kDeadlineMs = 120000;
thread_local const wchar_t* maintenance_stage = L"not_started";
struct Key { HKEY value = nullptr; ~Key() { if (value) RegCloseKey(value); } };
struct Service { SC_HANDLE value = nullptr; ~Service() { if (value) CloseServiceHandle(value); } };
struct Handle { HANDLE value = nullptr; ~Handle() { if (value) CloseHandle(value); } };
bool Fail(DWORD value, DWORD* error) { if (error) *error = value; return false; }
bool ReadString(HKEY key, const wchar_t* name, std::wstring* result) {
  wchar_t value[32768]{};
  DWORD bytes = sizeof(value);
  if (RegGetValueW(key, nullptr, name, RRF_RT_REG_SZ, nullptr, value, &bytes) != ERROR_SUCCESS)
    return false;
  *result = value;
  return true;
}
bool WriteString(HKEY key, const wchar_t* name, const std::wstring& value) {
  return RegSetValueExW(key, name, 0, REG_SZ,
      reinterpret_cast<const BYTE*>(value.c_str()),
      static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}
bool ProtectedKey(HKEY key) {
  DWORD bytes = 0;
  RegGetKeySecurity(key, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr, &bytes);
  if (bytes == 0 || bytes > 65536) return false;
  std::vector<BYTE> storage(bytes);
  auto* descriptor = reinterpret_cast<PSECURITY_DESCRIPTOR>(storage.data());
  if (RegGetKeySecurity(key, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      descriptor, &bytes) != ERROR_SUCCESS) return false;
  PSID owner = nullptr; BOOL defaulted = FALSE, present = FALSE; PACL acl = nullptr;
  if (!GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) ||
      !fuzevpn_installation::IsTrustedOwner(owner) ||
      !GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl) return false;
  GENERIC_MAPPING mapping{KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS};
  for (DWORD i = 0; i < acl->AceCount; ++i) {
    void* raw = nullptr;
    if (!GetAce(acl, i, &raw)) return false;
    const auto* header = static_cast<ACE_HEADER*>(raw);
    if (header->AceFlags & INHERIT_ONLY_ACE) continue;
    if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
    DWORD rights = ace->Mask; MapGenericMask(&rights, &mapping);
    if ((rights & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER)) &&
        !fuzevpn_installation::IsTrustedOwner(&ace->SidStart)) return false;
  }
  return true;
}
bool RestoreGate(const std::wstring& transaction, const std::wstring& directory,
                 DWORD* error) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)", SDDL_REVISION_1,
      &descriptor, nullptr)) return Fail(GetLastError(), error);
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
  Key parent;
  LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\FuzeVPN", 0,
      KEY_READ | KEY_WOW64_64KEY, &parent.value);
  if (status != ERROR_SUCCESS || !ProtectedKey(parent.value)) {
    LocalFree(descriptor); return Fail(ERROR_ACCESS_DENIED, error);
  }
  Key key;
  DWORD disposition = 0;
  status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kKey, 0, nullptr, 0,
      KEY_ALL_ACCESS | KEY_WOW64_64KEY, &attributes, &key.value, &disposition);
  LocalFree(descriptor);
  if (status != ERROR_SUCCESS) return Fail(static_cast<DWORD>(status), error);
  if (!ProtectedKey(key.value)) return Fail(ERROR_ACCESS_DENIED, error);
  if (disposition != REG_CREATED_NEW_KEY) {
    std::wstring actual;
    // Never overwrite a gate acquired by another explicit installer attempt.
    if (!ReadString(key.value, L"Transaction", &actual) || actual != transaction)
      return Fail(ERROR_INSTALL_ALREADY_RUNNING, error);
  }
  const DWORD clean = 0;  // A failed/ambiguous start is not proof of clean stop.
  if (!WriteString(key.value, L"Transaction", transaction) ||
      !WriteString(key.value, L"Directory", directory) ||
      RegSetValueExW(key.value, L"CleanStopConfirmed", 0, REG_DWORD,
          reinterpret_cast<const BYTE*>(&clean), sizeof(clean)) != ERROR_SUCCESS ||
      RegFlushKey(key.value) != ERROR_SUCCESS) return Fail(ERROR_WRITE_FAULT, error);
  return true;
}
bool ValidToken(const std::wstring& token) {
  if (token.size() != 36) return false;
  for (size_t i = 0; i < token.size(); ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (token[i] != L'-') return false;
    } else if (!((token[i] >= L'0' && token[i] <= L'9') ||
                 (token[i] >= L'a' && token[i] <= L'f') ||
                 (token[i] >= L'A' && token[i] <= L'F'))) return false;
  }
  return true;
}
bool ValidDirectory(const std::wstring& directory) {
  return fuzevpn_installation::IsCanonicalLocalAbsolutePath(directory);
}
bool ProtectedInstallationPath(const std::wstring& directory, bool uninstalling, std::wstring* rejected) {
  return fuzevpn_installation::ValidateInstallationTarget(directory, uninstalling, rejected);
}
bool ExpectedService(SC_HANDLE service, const std::wstring& directory) {
  DWORD bytes = 0;
  QueryServiceConfigW(service, nullptr, 0, &bytes);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes > 65536) return false;
  std::vector<BYTE> storage(bytes);
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
  if (!QueryServiceConfigW(service, config, bytes, &bytes)) return false;
  const std::wstring command = L"\"" +
      (std::filesystem::path(directory) / L"fuzevpn-service.exe").wstring() +
      L"\" --fuzevpn-vpn-service";
  return config->dwServiceType == SERVICE_WIN32_OWN_PROCESS &&
      fuzevpn_installation::SamePath(config->lpBinaryPathName, command) &&
      fuzevpn_installation::SamePath(config->lpServiceStartName, L"LocalSystem");
}
// A tunnel named "FuzeVPN" of WireGuard for Windows has the same service name.
bool IsForeignTunnel(SC_HANDLE service) {
  std::vector<BYTE> storage(8 * 1024);  // The most Windows ever needs.
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
  DWORD bytes = 0;
  return QueryServiceConfigW(service, config, static_cast<DWORD>(storage.size()), &bytes) &&
      config->lpBinaryPathName != nullptr &&
      fuzevpn_tunnel_host::IsForeignServiceCommand(config->lpBinaryPathName);
}
// Nothing else of the configuration changes.
bool SetStartType(SC_HANDLE service, DWORD start_type) {
  return ChangeServiceConfigW(service, SERVICE_NO_CHANGE, start_type,
      SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
      nullptr) != FALSE;
}
bool QueryState(SC_HANDLE service, SERVICE_STATUS_PROCESS* state, DWORD* error) {
  DWORD size = 0;
  return QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
      reinterpret_cast<BYTE*>(state), sizeof(*state), &size) || Fail(GetLastError(), error);
}
// Opens the process whose end is waited for. One that cannot be opened is
// looked up in process snapshots instead: `snapshot_pid` receives it.
bool OpenServiceProcess(DWORD pid, Handle* process, DWORD* snapshot_pid, DWORD* error) {
  maintenance_stage = L"service_process_open";
  process->value = OpenProcess(SYNCHRONIZE, FALSE, pid);
  if (process->value) return true;
  const DWORD status = GetLastError();
  if (status != ERROR_ACCESS_DENIED && status != ERROR_INVALID_PARAMETER) return Fail(status, error);
  *snapshot_pid = pid;
  return true;
}
bool RequestStop(SC_HANDLE service, bool* stop_sent, DWORD* error) {
  maintenance_stage = L"service_stop_control";
  SERVICE_STATUS ignored{};
  *stop_sent = ControlService(service, SERVICE_CONTROL_STOP, &ignored) != FALSE;
  if (*stop_sent) return true;
  // A service accepts no command while it starts, nor once it began to
  // stop: ask again until the deadline.
  const DWORD status = GetLastError();
  return status == ERROR_SERVICE_NOT_ACTIVE || status == ERROR_SERVICE_CANNOT_ACCEPT_CTRL ||
      Fail(status, error);
}
// Whether a stopped service ended without cleaning up behind it.
bool FailedStop(const SERVICE_STATUS_PROCESS& state, bool initially_stopped, bool previously_clean) {
  // The current service reaches STOPPED with exit zero only after its
  // tunnel workers and network cleanup finish. Crash/error is not proof.
  // A service that has not run since Windows started has not failed.
  return (state.dwWin32ExitCode != NO_ERROR &&
       !(initially_stopped && state.dwWin32ExitCode == ERROR_SERVICE_NEVER_STARTED) &&
       !(previously_clean && state.dwWin32ExitCode == ERROR_INSTALL_ALREADY_RUNNING)) ||
      state.dwServiceSpecificExitCode != 0;
}
// Stops the service and waits for the end of its process.
// `needs_network_proof`: its status alone does not prove a clean stop.
bool StopService(SC_HANDLE service, bool previously_clean, bool* needs_network_proof, DWORD* error) {
  SERVICE_STATUS_PROCESS state{};
  maintenance_stage = L"service_state";
  if (!QueryState(service, &state, error)) return false;
  // SCM retains a failed startup's exit code indefinitely, even after its
  // process is gone. A legacy unsigned service can fail before tunnel workers
  // exist. Such an old error requires an independent read-only network proof.
  const bool initially_stopped = state.dwCurrentState == SERVICE_STOPPED && state.dwProcessId == 0;
  Handle process;
  DWORD snapshot_pid = 0;
  bool stop_sent = false, startup_failed = false;
  const ULONGLONG deadline = GetTickCount64() + kDeadlineMs;
  for (;;) {
    // A service that is starting may get its process only now.
    if (state.dwProcessId != 0 && !process.value && !snapshot_pid &&
        !OpenServiceProcess(state.dwProcessId, &process, &snapshot_pid, error)) return false;
    if (!stop_sent && state.dwCurrentState != SERVICE_STOPPED && state.dwCurrentState != SERVICE_STOP_PENDING &&
        !RequestStop(service, &stop_sent, error)) return false;
    // A startup that fails meanwhile leaves the same cached error as above.
    if (state.dwCurrentState != SERVICE_STOPPED)
      startup_failed = !stop_sent && state.dwCurrentState == SERVICE_START_PENDING;
    maintenance_stage = L"service_stop_confirmation";
    if (!QueryState(service, &state, error)) return false;
    if (state.dwCurrentState == SERVICE_STOPPED) {
      const bool failed_stop = FailedStop(state, initially_stopped, previously_clean);
      if (failed_stop && !initially_stopped && !startup_failed) return Fail(ERROR_SERVICE_SPECIFIC_ERROR, error);
      *needs_network_proof = failed_stop || snapshot_pid != 0;
      if (snapshot_pid && state.dwProcessId == 0) {
        maintenance_stage = L"service_process_snapshot";
        const auto exited = ServiceProcessExitedBySnapshot(snapshot_pid, error);
        if (!exited.has_value()) return false;
        if (*exited) return true;
      } else if (!snapshot_pid && state.dwProcessId == 0 &&
          (!process.value || WaitForSingleObject(process.value, 0) == WAIT_OBJECT_0)) return true;
    }
    if (GetTickCount64() >= deadline) return Fail(ERROR_TIMEOUT, error);
    Sleep(100);
  }
}
bool StopConfirmed(const std::wstring& directory, bool previously_clean, DWORD* error) {
  bool needs_network_proof = false;
  maintenance_stage = L"scm_manager_open";
  Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
  if (!manager.value) return Fail(GetLastError(), error);
  maintenance_stage = L"service_open";
  Service service{OpenServiceW(manager.value, kServiceName,
      SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_CHANGE_CONFIG)};
  if (!service.value) {
    const DWORD status = GetLastError();
    if (status != ERROR_SERVICE_DOES_NOT_EXIST) return Fail(status, error);
  } else {
    maintenance_stage = L"service_configuration";
    if (!ExpectedService(service.value, directory)) return Fail(ERROR_BAD_CONFIGURATION, error);
    // Gate checks happen after the executable/DLL loader. Temporarily disabling
    // SCM startup also prevents recovery timers from loading files while MSI
    // replaces them. Commit/rollback restores automatic startup explicitly.
    maintenance_stage = L"service_disable";
    if (!SetStartType(service.value, SERVICE_DISABLED)) return Fail(GetLastError(), error);
    if (!StopService(service.value, previously_clean, &needs_network_proof, error)) return false;
  }
  // A separately surviving WireGuard tunnel must never be treated as stopped.
  maintenance_stage = L"wireguard_state";
  Service wireguard{OpenServiceW(manager.value, L"WireGuardTunnel$FuzeVPN",
      SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)};
  if (wireguard.value) {
    SERVICE_STATUS state{};
    if (!QueryServiceStatus(wireguard.value, &state)) return Fail(GetLastError(), error);
    if (state.dwCurrentState != SERVICE_STOPPED && !IsForeignTunnel(wireguard.value))
      return Fail(ERROR_BUSY, error);
  } else if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) return Fail(GetLastError(), error);
  // This also detects a running broker. The registry gate prevents a new
  // runtime acquiring this mutex after the check; runtime checks it again
  // after acquisition to close the startup race.
  fuzevpn_ipc::ExclusiveRuntimeLock lock;
  maintenance_stage = L"runtime_mutex";
  if (!lock.AcquireMachineRuntime()) return Fail(GetLastError(), error);
  maintenance_stage = L"network_quiescence";
  if (needs_network_proof && !ConfirmStoppedNetworkState(directory, error)) return false;
  return true;
}
bool ClearGate(DWORD* error) {
  const LSTATUS deleted = RegDeleteKeyExW(HKEY_LOCAL_MACHINE, kKey, KEY_WOW64_64KEY, 0);
  return deleted == ERROR_SUCCESS || Fail(static_cast<DWORD>(deleted), error);
}
// Ends a maintenance that keeps the service: it is configured, let through
// again, then started.
bool ReopenService(const std::wstring& transaction, const std::wstring& directory,
                   DWORD* error, bool* restart_attempted) {
  Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
  if (!manager.value) return Fail(GetLastError(), error);
  Service service{OpenServiceW(manager.value, kServiceName,
      SERVICE_START | SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG)};
  if (!service.value) {
    if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) return Fail(GetLastError(), error);
    return ClearGate(error);
  }
  if (!ExpectedService(service.value, directory)) return Fail(ERROR_BAD_CONFIGURATION, error);
  if (!ConfigureServiceRuntime(service.value, ChangeServiceConfig2W)) return Fail(GetLastError(), error);
  // Best effort, through its own handle so the commit never depends on
  // WRITE_DAC: without this ACL the UI falls back to the elevated start.
  {
    Service secured{OpenServiceW(manager.value, kServiceName, WRITE_DAC)};
    if (secured.value) ApplyServiceSecurity(secured.value, SetServiceObjectSecurity);
  }
  if (!SetStartType(service.value, SERVICE_AUTO_START)) return Fail(GetLastError(), error);
  if (!ClearGate(error)) {
    const DWORD clear_error = error ? *error : ERROR_WRITE_FAULT;
    return Fail(SetStartType(service.value, SERVICE_DISABLED) ? clear_error : GetLastError(), error);
  }
  // A commit caller must not roll files back after this point: a timeout
  // does not prove SCM never created the service process. Report the
  // failure while preserving the installed files for an explicit repair.
  if (restart_attempted) *restart_attempted = true;
  if (!StartServiceW(service.value, 0, nullptr)) {
    const DWORD start_error = GetLastError();
    if (start_error != ERROR_SERVICE_ALREADY_RUNNING) {
      DWORD gate_error = ERROR_SUCCESS;
      const bool restored = RestoreGate(transaction, directory, &gate_error);
      const bool disabled = SetStartType(service.value, SERVICE_DISABLED);
      const DWORD disable_error = disabled ? ERROR_SUCCESS : GetLastError();
      return Fail(!restored ? gate_error : !disabled ? disable_error : start_error, error);
    }
  }
  return true;
}
// Only explicit full uninstall reaches this path. Keep the persistent
// guard throughout Begin/rollback/upgrade; erase it only at uninstall commit.
bool FinishUninstall(const std::wstring& transaction, const std::wstring& directory, DWORD* error) {
  fuzevpn_ipc::ExclusiveRuntimeLock lock;
  if (!lock.AcquireMachineRuntime()) return Fail(GetLastError(), error);
  if (!ClearGate(error)) return false;
  // A split tunnel driver the stopped service left loaded still holds
  // filters in FuzeVPN's sublayer. One that cannot be reset keeps them, and
  // the sublayer, until Windows restarts (its service is deleted by the
  // installer, custom_actions.cpp).
  // One still held elsewhere may keep them as well.
  const auto unloaded = fuzevpn::split_tunnel_package::ResetAndUnloadOwnDriver();
  const DWORD removed = fuzevpn_network_persistence::RemoveForMaintenance(
      fuzevpn::split_tunnel_package::RestartPending() ||
      unloaded == fuzevpn::split_tunnel_package::UnloadResult::failed);
  if (removed != ERROR_SUCCESS) {
    DWORD restored_error = ERROR_SUCCESS;
    return Fail(RestoreGate(transaction, directory, &restored_error) ? removed : restored_error, error);
  }
  return true;
}
}  // namespace

bool IsBlocked() {
  Key key;
  const LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKey, 0,
      KEY_READ | KEY_WOW64_64KEY, &key.value);
  return status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND;
}

bool InstallerRunning() {
  // Windows Installer holds this mutex for the whole execute sequence, from
  // before the gate is closed until after it is reopened.
  Handle sequence{OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\_MSIExecute")};
  return sequence.value || GetLastError() != ERROR_FILE_NOT_FOUND;
}

bool UiMaintenance::ShouldExit(const std::wstring& executable) noexcept {
  try {
    Key key;
    std::wstring transaction, directory;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKey, 0,
          KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key.value) == ERROR_SUCCESS &&
        ReadString(key.value, L"Transaction", &transaction) && ValidToken(transaction) &&
        ReadString(key.value, L"Directory", &directory) && ValidDirectory(directory) &&
        fuzevpn_installation::SamePath(directory + L"\\fuzevpn_windows.exe", executable)) {
      // A repair can replace a stale transaction without deleting the key.
      if (initialized_ && previous_ != transaction) return true;
      // An instance launched while the installer works already sees the new
      // transaction on its first read. A stale gate alone must leave the UI
      // available for diagnostics after an interrupted installation.
      Handle waiting{OpenEventW(SYNCHRONIZE, FALSE, ExitEvent(transaction).c_str())};
      if (waiting.value && WaitForSingleObject(waiting.value, 0) == WAIT_OBJECT_0)
        return true;
      previous_ = transaction;
    } else {
      previous_.clear();
    }
    initialized_ = true;
  } catch (...) {
    // Observation cannot grant runtime access. IsBlocked still fails closed.
  }
  return false;
}

bool BeginInstallerMaintenance(const std::wstring& transaction,
                               const std::wstring& directory, DWORD* error,
                               bool uninstalling, std::wstring* rejected) {
  maintenance_stage = L"request_validation";
  if (!ValidToken(transaction) || !ValidDirectory(directory)) return Fail(ERROR_INVALID_PARAMETER, error);
  maintenance_stage = L"target_security";
  if (!ProtectedInstallationPath(directory, uninstalling, rejected)) return Fail(ERROR_ACCESS_DENIED, error);
  // Without it the service cannot run, nor a full uninstall remove its filters:
  // name the cause before anything changes.
  maintenance_stage = L"filtering_engine";
  const DWORD engine = FilteringEngineStatus();
  if (engine != ERROR_SUCCESS) return Fail(engine, error);
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)", SDDL_REVISION_1,
      &descriptor, nullptr)) return Fail(GetLastError(), error);
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
  Key parent;
  maintenance_stage = L"parent_key_open";
  const LSTATUS parent_status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\FuzeVPN", 0, nullptr, 0,
      KEY_ALL_ACCESS | KEY_WOW64_64KEY, &attributes, &parent.value, nullptr);
  if (parent_status != ERROR_SUCCESS) {
    LocalFree(descriptor); return Fail(static_cast<DWORD>(parent_status), error);
  }
  maintenance_stage = L"parent_key_security";
  if (!ProtectedKey(parent.value)) {
    LocalFree(descriptor); return Fail(ERROR_ACCESS_DENIED, error);
  }
  Key key;
  maintenance_stage = L"gate_key_open";
  const LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kKey, 0, nullptr, 0,
      KEY_ALL_ACCESS | KEY_WOW64_64KEY, &attributes, &key.value, nullptr);
  LocalFree(descriptor);
  if (status != ERROR_SUCCESS) return Fail(static_cast<DWORD>(status), error);
  maintenance_stage = L"gate_key_security";
  if (!ProtectedKey(key.value)) return Fail(ERROR_ACCESS_DENIED, error);
  DWORD clean = 0, clean_size = sizeof(clean);
  const bool previously_clean = RegGetValueW(key.value, nullptr, L"CleanStopConfirmed",
      RRF_RT_REG_DWORD, nullptr, &clean, &clean_size) == ERROR_SUCCESS && clean == 1;
  // An interrupted earlier transaction intentionally leaves the gate in
  // place. The next explicit installer attempt retries the stop checks.
  maintenance_stage = L"gate_write";
  if (!WriteString(key.value, L"Transaction", transaction) ||
      !WriteString(key.value, L"Directory", directory)) return Fail(ERROR_WRITE_FAULT, error);
  maintenance_stage = L"gate_flush";
  if (RegFlushKey(key.value) != ERROR_SUCCESS) return Fail(ERROR_WRITE_FAULT, error);
  if (!StopConfirmed(directory, previously_clean, error)) return false;
  clean = 1;
  maintenance_stage = L"gate_clean_write";
  if (RegSetValueExW(key.value, L"CleanStopConfirmed", 0, REG_DWORD,
      reinterpret_cast<const BYTE*>(&clean), sizeof(clean)) != ERROR_SUCCESS ||
      RegFlushKey(key.value) != ERROR_SUCCESS) return Fail(ERROR_WRITE_FAULT, error);
  if (error) *error = ERROR_SUCCESS;
  maintenance_stage = L"complete";
  return true;
}

const wchar_t* LastInstallerMaintenanceStage() { return maintenance_stage; }

bool EndInstallerMaintenance(const std::wstring& transaction,
                             bool restart_service, DWORD* error,
                             bool* restart_attempted) {
  if (restart_attempted) *restart_attempted = false;
  if (!ValidToken(transaction)) return Fail(ERROR_INVALID_PARAMETER, error);
  Key key;
  LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKey, 0,
      KEY_READ | KEY_WOW64_64KEY, &key.value);
  if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
    if (error) *error = ERROR_SUCCESS;
    return true;
  }
  if (status != ERROR_SUCCESS) return Fail(static_cast<DWORD>(status), error);
  if (!ProtectedKey(key.value)) return Fail(ERROR_ACCESS_DENIED, error);
  std::wstring actual, directory;
  if (!ReadString(key.value, L"Transaction", &actual) || actual != transaction ||
      !ReadString(key.value, L"Directory", &directory) || !ValidDirectory(directory))
    return Fail(ERROR_ACCESS_DENIED, error);
  RegCloseKey(key.value); key.value = nullptr;
  if (!(restart_service ? ReopenService(transaction, directory, error, restart_attempted)
                        : FinishUninstall(transaction, directory, error))) return false;
  if (error) *error = ERROR_SUCCESS;
  return true;
}
}  // namespace fuzevpn_maintenance
