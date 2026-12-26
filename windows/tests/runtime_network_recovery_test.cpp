// SPDX-License-Identifier: MPL-2.0
// Production recovery authorization with in-memory adapters only. Never opens
// a real process token, file, mutex, WFP engine or service and sends no packets.
#include <windows.h>
#include <softpub.h>
#include <wintrust.h>
#include <winsvc.h>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>
#include "runtime_network_recovery.h"
#include "broker_security.h"
#include "maintenance_network_state.h"
#include "network_protection_persistence.h"
// The real owner probe: it only opens this process.
#include "openvpn_nrpt_owner.h"
#include "update_security.h"

namespace fixture {
bool token = true, elevated = true, pinned = true, locked = true;
LONG signature = ERROR_SUCCESS;
DWORD proof = ERROR_SUCCESS, removal = ERROR_SUCCESS;
unsigned signature_calls = 0, lock_calls = 0, proof_calls = 0, removal_calls = 0;
// Split tunnel driver: reset attempts, the restart marker and the order of
// the reset relative to the WFP removal.
bool restart_pending = false, removal_shared = false, driver_held = false;
unsigned driver_resets = 0, driver_reset_after_removal = 0;
// NRPT rules of the group policy key and of the DNS client's own key.
std::vector<std::wstring> policy_rules, local_rules;
bool delete_denied = false;
unsigned notifications = 0, deletions_unlocked = 0;
void Check(bool result, const char* message) {
  if (!result) { std::cerr << message << '\n'; std::exit(EXIT_FAILURE); }
}
void Reset() {
  token = elevated = pinned = locked = true;
  signature = ERROR_SUCCESS; proof = removal = ERROR_SUCCESS;
  signature_calls = lock_calls = proof_calls = removal_calls = 0;
  restart_pending = removal_shared = driver_held = false;
  driver_resets = driver_reset_after_removal = 0;
  policy_rules.clear(); local_rules.clear();
  delete_denied = false; notifications = deletions_unlocked = 0;
}
std::vector<std::wstring>& Rules(HKEY key) {
  return key == reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(31)) ? policy_rules : local_rules;
}
}
LSTATUS WINAPI RecoveryOpenKey(HKEY root, LPCWSTR path, DWORD, REGSAM, PHKEY key) {
  fixture::Check(root == HKEY_LOCAL_MACHINE && std::wstring(path).ends_with(L"\\DnsPolicyConfig"),
      "recovery only opens the two DNS policy tables");
  const bool policy = std::wstring(path).starts_with(L"SOFTWARE\\Policies\\");
  *key = reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(policy ? 31 : 32));
  if (!fixture::Rules(*key).empty()) return ERROR_SUCCESS;
  *key = nullptr;
  return ERROR_FILE_NOT_FOUND;
}
LSTATUS WINAPI RecoveryEnumKey(HKEY key, DWORD index, LPWSTR name, LPDWORD length, LPDWORD, LPWSTR, LPDWORD, PFILETIME) {
  const auto& rules = fixture::Rules(key);
  if (index >= rules.size()) return ERROR_NO_MORE_ITEMS;
  wcscpy_s(name, *length, rules[index].c_str());
  *length = static_cast<DWORD>(rules[index].size());
  return ERROR_SUCCESS;
}
LSTATUS WINAPI RecoveryDeleteTree(HKEY key, LPCWSTR name) {
  if (!fixture::lock_calls) ++fixture::deletions_unlocked;
  if (fixture::delete_denied) return ERROR_ACCESS_DENIED;
  return std::erase(fixture::Rules(key), std::wstring(name)) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
}
LSTATUS WINAPI RecoveryCloseKey(HKEY) { return ERROR_SUCCESS; }
SC_HANDLE WINAPI RecoveryManager(LPCWSTR, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(33)); }
SC_HANDLE WINAPI RecoveryService(SC_HANDLE, LPCWSTR name, DWORD access) {
  fixture::Check(std::wstring(name) == L"Dnscache" && access == SERVICE_PAUSE_CONTINUE, "only the DNS client is notified");
  return reinterpret_cast<SC_HANDLE>(static_cast<ULONG_PTR>(34));
}
BOOL WINAPI RecoveryControl(SC_HANDLE, DWORD control, LPSERVICE_STATUS) {
  fixture::Check(control == SERVICE_CONTROL_PARAMCHANGE, "the DNS client is never stopped");
  ++fixture::notifications; return TRUE;
}
BOOL WINAPI RecoveryCloseService(SC_HANDLE) { return TRUE; }
HMODULE WINAPI RecoveryModule(LPCWSTR) { return nullptr; }
HMODULE WINAPI RecoveryLibrary(LPCWSTR, HANDLE, DWORD) { return nullptr; }
// The real split_tunnel_driver_package.h talks to the service manager.
#define RUNNER_SPLIT_TUNNEL_DRIVER_PACKAGE_H_
namespace fuzevpn::split_tunnel_package {
enum class UnloadResult { not_loaded, unloaded, restart_required, failed };
inline UnloadResult ResetAndUnloadOwnDriver() {
  ++fixture::driver_resets;
  if (fixture::removal_calls) ++fixture::driver_reset_after_removal;
  if (fixture::driver_held) return UnloadResult::failed;
  return fixture::restart_pending ? UnloadResult::restart_required : UnloadResult::not_loaded;
}
inline bool RestartPending() { return fixture::restart_pending; }
}
BOOL WINAPI RecoveryOpenToken(HANDLE, DWORD access, PHANDLE result) {
  fixture::Check(access == TOKEN_QUERY, "recovery only queries current elevation");
  if (!fixture::token) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  *result = reinterpret_cast<HANDLE>(20); return TRUE;
}
BOOL WINAPI RecoveryTokenInfo(HANDLE, TOKEN_INFORMATION_CLASS type, LPVOID value, DWORD, PDWORD size) {
  fixture::Check(type == TokenElevation, "only token elevation read");
  static_cast<TOKEN_ELEVATION*>(value)->TokenIsElevated = fixture::elevated ? 1 : 0;
  *size = sizeof(TOKEN_ELEVATION); return TRUE;
}
BOOL WINAPI RecoveryClose(HANDLE) { return TRUE; }
LONG WINAPI RecoveryTrust(HWND, GUID*, LPVOID raw) {
  auto* trust = static_cast<WINTRUST_DATA*>(raw);
  fixture::Check(trust->dwUIChoice == WTD_UI_NONE &&
      (trust->dwProvFlags & WTD_CACHE_ONLY_URL_RETRIEVAL) && trust->pFile &&
      trust->pFile->hFile == reinterpret_cast<HANDLE>(21),
      "recovery verifies pinned helper offline without UI or network retrieval");
  ++fixture::signature_calls;
  return fixture::signature;
}
namespace recovery_update {
std::filesystem::path CurrentExecutable() { return L"D:\\Recovered copy\\fuzevpn-runtime.exe"; }
class PinnedFile {
 public:
  bool Open(const std::filesystem::path&, bool ancestors) {
    fixture::Check(ancestors, "recovery pins executable ancestors"); return fixture::pinned;
  }
  HANDLE get() const { return reinterpret_cast<HANDLE>(21); }
};
}
namespace recovery_ipc {
class ExclusiveRuntimeLock {
 public:
  bool AcquireMachineRuntime() {
    ++fixture::lock_calls;
    if (!fixture::locked) SetLastError(ERROR_BUSY);
    return fixture::locked;
  }
};
}
namespace recovery_maintenance {
bool ConfirmStoppedNetworkState(const std::wstring& directory, DWORD* error) {
  fixture::Check(directory == L"D:\\Recovered copy", "no old frontend path required");
  ++fixture::proof_calls; *error = fixture::proof;
  // The production proof (maintenance_network_state.cpp) takes any such rule
  // for a running engine.
  for (const auto* rules : {&fixture::policy_rules, &fixture::local_rules})
    for (const auto& name : *rules)
      if (name.starts_with(L"FuzeVPNDNSRoutingV1-") || name.starts_with(L"OpenVPNDNSRouting")) *error = ERROR_BUSY;
  return *error == ERROR_SUCCESS;
}
}
namespace recovery_persistence {
DWORD RemoveForMaintenance(bool shared_sublayer) {
  ++fixture::removal_calls;
  fixture::removal_shared = shared_sublayer;
  return fixture::removal;
}
}

#define OpenProcessToken RecoveryOpenToken
#define GetTokenInformation RecoveryTokenInfo
#define CloseHandle RecoveryClose
#define WinVerifyTrust RecoveryTrust
#define fuzevpn_update recovery_update
#define fuzevpn_ipc recovery_ipc
#define fuzevpn_maintenance recovery_maintenance
#define fuzevpn_network_persistence recovery_persistence
#define RegOpenKeyExW RecoveryOpenKey
#define RegEnumKeyExW RecoveryEnumKey
#define RegDeleteTreeW RecoveryDeleteTree
#define RegCloseKey RecoveryCloseKey
#define OpenSCManagerW RecoveryManager
#define OpenServiceW RecoveryService
#define ControlService RecoveryControl
#define CloseServiceHandle RecoveryCloseService
#define GetModuleHandleW RecoveryModule
#define LoadLibraryExW RecoveryLibrary
#include "../runner/runtime_network_recovery.cpp"

void OrphanedDnsRules() {
  using namespace fixture;
  const std::wstring pid = std::to_wstring(GetCurrentProcessId());
  const std::uint64_t created = fuzevpn::nrpt_owner_detail::HandleCreationTime(GetCurrentProcess());
  const std::wstring live = pid + L"-" + std::to_wstring(created);
  // Windows gave the PID of the dead engine to another process.
  const std::wstring dead = pid + L"-" + std::to_wstring(created - 1);
  const std::vector<std::wstring> foreign{L"CorporateDNS", L"{8f3b2c52-0c1e-4a36-9d8a-5f1c7f0e2b11}",
      L"FuzeVPNSplitDomainV1-" + dead + L"-X0", L"FuzeVPNSplitDomainV1-0" + dead, L"FuzeVPNSplitDomainV1-" + dead + L" ",
      L"FuzeVPNSplitDomainV1-" + pid, L"FuzeVPNSplitDomainV1-4294967296-5"};
  Reset();
  local_rules = foreign;
  policy_rules = foreign;
  for (const auto* name : {L"FuzeVPNDNSRoutingV1-", L"FuzeVPNSplitDomainV1-"}) {
    local_rules.push_back(name + dead);
    policy_rules.push_back(name + dead);
  }
  local_rules.push_back(L"FuzeVPNDNSRoutingV1-" + dead + L"-X0");
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_SUCCESS && proof_calls == 1 && removal_calls == 1,
        "AUDIT151-25 the DNS rule of a dead engine must not pass for a running one");
  Check(local_rules == foreign && policy_rules == foreign,
        "AUDIT151-17 only the rules of a dead FuzeVPN engine are removed, the split domains included");
  Check(notifications == 1 && !deletions_unlocked, "the DNS client is told once, under the machine runtime");
  Reset(); local_rules = {L"FuzeVPNDNSRoutingV1-" + live, L"FuzeVPNSplitDomainV1-" + live};
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_BUSY && local_rules.size() == 2 && !removal_calls && !notifications,
        "AUDIT151-25 the rules of a live engine stay, and still refuse recovery");
  Reset(); local_rules = {L"OpenVPNDNSRouting-" + pid};
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_BUSY && local_rules.size() == 1 && !removal_calls,
        "AUDIT151-25 a rule without the FuzeVPN mark is neither removed nor assumed harmless");
  Reset(); local_rules = {L"FuzeVPNSplitDomainV1-" + dead}; delete_denied = true;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_SUCCESS && removal_calls == 1,
        "AUDIT151-17 a split domain rule that cannot be removed does not fail recovery");
  Reset(); local_rules = {L"FuzeVPNDNSRoutingV1-" + dead}; locked = false;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_BUSY && local_rules.size() == 1,
        "no rule is touched while another FuzeVPN holds the machine runtime");
}

int main() {
  using namespace fixture;
  Reset(); token = false;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_ACCESS_DENIED && !signature_calls && !removal_calls,
        "token query failure cannot mutate network");
  Reset(); elevated = false;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_ACCESS_DENIED && !signature_calls && !removal_calls,
        "unelevated recovery is refused before file or WFP operations");
  Reset(); pinned = false;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_ACCESS_DENIED && !signature_calls && !removal_calls,
        "unverifiable helper path cannot recover");
  Reset(); signature = TRUST_E_NOSIGNATURE;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_ACCESS_DENIED && signature_calls == 2 && !lock_calls && !removal_calls,
        "unsigned helper never acquires runtime ownership or alters WFP");
  Reset(); locked = false;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_BUSY && lock_calls == 1 && !proof_calls && !removal_calls,
        "live runtime mutex prevents recovery");
  for (const DWORD error : {DWORD(ERROR_BUSY), DWORD(ERROR_ACCESS_DENIED), DWORD(ERROR_INVALID_DATA)}) {
    Reset(); proof = error;
    Check(RecoverStoppedNetworkFromRuntime() == error && proof_calls == 1 && !removal_calls &&
              !driver_resets,
          "active or unobservable network state cannot be erased");
  }
  Reset(); removal = ERROR_ACCESS_DENIED;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_ACCESS_DENIED && removal_calls == 1,
        "transaction failure reaches administrator without false success");
  Reset();
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_SUCCESS && signature_calls == 2 &&
        lock_calls == 1 && proof_calls == 1 && removal_calls == 1,
        "signed elevated standalone helper recovers only after complete idle proof");
  Check(driver_resets == 1 && !driver_reset_after_removal && !removal_shared,
        "an orphaned split tunnel driver is reset before FuzeVPN's sublayer is removed");
  Reset(); restart_pending = true;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_SUCCESS && removal_calls == 1 && removal_shared,
        "a driver that cannot be reset leaves the sublayer in use until Windows restarts");
  Reset(); driver_held = true;
  Check(RecoverStoppedNetworkFromRuntime() == ERROR_SUCCESS && removal_calls == 1 && removal_shared,
        "a driver another process still holds leaves the sublayer in use as well");
  OrphanedDnsRules();
  std::cout << "Runtime network recovery authorization tests passed (all OS operations mocked)\n";
  return EXIT_SUCCESS;
}
