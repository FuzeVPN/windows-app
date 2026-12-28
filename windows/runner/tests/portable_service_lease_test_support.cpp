// The actual lease implementation runs against injected Win32 adapters. No
// SCM command, process operation, named mutex or protected-file read is real.
#include <windows.h>
#include <winsvc.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <cstring>
#include <iostream>
#include "../broker_security.h"
#include "../installation_security.h"
#include "../update_security.h"
#include "../portable_service_lease_journal.h"

namespace {
ULONGLONG fixture_now = 10000;
ULONGLONG fixture_yield_at = 0;
ULONGLONG fixture_pending_at = 0;
ULONGLONG fixture_old_exit_at = 0;
DWORD fixture_control_delay = 0;
DWORD fixture_state = SERVICE_RUNNING;
DWORD fixture_query_error = ERROR_SUCCESS;
DWORD fixture_control_error = ERROR_SUCCESS;
DWORD fixture_start_error = ERROR_SUCCESS;
DWORD fixture_start_type = SERVICE_AUTO_START;
DWORD fixture_duplicate_error = ERROR_SUCCESS;
bool fixture_missing = false;
bool fixture_validate = true;
bool fixture_requested = false;
bool fixture_parent_alive = true;
bool fixture_old_exited = true;
bool fixture_runtime_free = true;
bool fixture_mutex_busy = false;
// The service, starting while the portable engine runs, asks for a later
// start (event 49), then settles.
ULONGLONG fixture_declined_at = 0;  // The service refuses the pending request,
bool fixture_declined_for_another = false;  // on behalf of another account.
ULONGLONG fixture_deferred_at = 0;  // It is in its driver check, and says so.
ULONGLONG fixture_accepts_at = 0;  // It runs, but takes no request before.
bool fixture_start_asked = false;
std::wstring fixture_event_name;
ULONGLONG fixture_settles_at = 0;
DWORD fixture_settled_state = SERVICE_STOPPED;
unsigned fixture_controls = 0;
unsigned fixture_starts = 0;
unsigned fixture_validation_calls = 0;
std::wstring fixture_config;
std::wstring fixture_mutex_sddl;
std::string fixture_order;
std::optional<fuzevpn_handoff::LeaseRecord> fixture_record;
fuzevpn_handoff::LeaseProcessState fixture_helper_state = fuzevpn_handoff::LeaseProcessState::dead;
fuzevpn_handoff::LeaseProcessState fixture_engine_state = fuzevpn_handoff::LeaseProcessState::dead;
fuzevpn_handoff::LeaseProcessState fixture_service_state = fuzevpn_handoff::LeaseProcessState::dead;
DWORD fixture_journal_error = ERROR_SUCCESS;
bool fixture_file_changed = false;
bool fixture_other_session = false;
ULONGLONG fixture_mutex_free_at = 0;
class FixtureJournal final : public fuzevpn_handoff::LeaseJournal {
 public:
  bool Read(std::optional<fuzevpn_handoff::LeaseRecord>* record, DWORD* error) override {
    if (fixture_journal_error) { if (error) *error = fixture_journal_error; return false; }
    *record = fixture_record; return true;
  }
  bool Create(const fuzevpn_handoff::LeaseRecord& record, DWORD* error) override {
    if (fixture_journal_error || fixture_record) {
      if (error) *error = fixture_journal_error ? fixture_journal_error : ERROR_ALREADY_EXISTS;
      return false;
    }
    fixture_record = record; return true;
  }
  bool Advance(const fuzevpn_handoff::LeaseRecord& record, fuzevpn_handoff::LeasePhase expected,
      DWORD* error) override {
    if (fixture_journal_error || !fixture_record || fixture_record->token != record.token ||
        fixture_record->phase != expected) {
      if (error) *error = fixture_journal_error ? fixture_journal_error : ERROR_INVALID_STATE;
      return false;
    }
    fixture_record = record; return true;
  }
  bool Erase(const std::string& token, DWORD* error) override {
    if (fixture_journal_error || (fixture_record && fixture_record->token != token)) {
      if (error) *error = fixture_journal_error ? fixture_journal_error : ERROR_INVALID_STATE;
      return false;
    }
    fixture_record.reset(); return true;
  }
  bool ProcessIdentity(HANDLE process, fuzevpn_handoff::LeaseProcessIdentity* identity, DWORD*) override {
    const ULONG_PTR number = reinterpret_cast<ULONG_PTR>(process);
    *identity = {number == 44 ? 123u : number == 46 ? 456u : number == 47 ? 789u : 321u,
        number == 44 ? 0u : 3u, number + 1000};
    return true;
  }
  fuzevpn_handoff::LeaseProcessState ProcessState(const fuzevpn_handoff::LeaseProcessIdentity& identity,
      DWORD* error) override {
    if (error) *error = ERROR_ACCESS_DENIED;
    return identity.pid == 123 ? fixture_service_state : identity.pid == 789 ?
        fixture_engine_state : fixture_helper_state;
  }
  bool FileIdentity(HANDLE, fuzevpn_handoff::LeaseFileIdentity* identity, DWORD*) override {
    *identity = {1, 2, fixture_file_changed ? 4u : 3u}; return true;
  }
  bool HelperInOtherSession() override { return fixture_other_session; }
} fixture_journal;
HANDLE FixtureHandle(ULONG_PTR number) { return reinterpret_cast<HANDLE>(number); }
SC_HANDLE WINAPI LeaseOpenManager(LPCWSTR, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(41); }
SC_HANDLE WINAPI LeaseOpenService(SC_HANDLE, LPCWSTR, DWORD access) {
  if (access & (SERVICE_STOP | DELETE | SERVICE_CHANGE_CONFIG)) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
  if (fixture_missing) { SetLastError(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr; }
  return reinterpret_cast<SC_HANDLE>(42);
}
BOOL WINAPI LeaseCloseService(SC_HANDLE) { return TRUE; }
// Preserve the Win32 call boundaries in optimized builds. The injected
// adapters mutate the same fixture state that the next call observes.
__declspec(noinline) BOOL WINAPI LeaseQuery(SC_HANDLE, SC_STATUS_TYPE, LPBYTE buffer, DWORD capacity, LPDWORD bytes) {
  if (fixture_query_error) { SetLastError(fixture_query_error); return FALSE; }
  if (fixture_deferred_at && fixture_now >= fixture_deferred_at) {
    fixture_deferred_at = 0;
    const auto service = fixture_record->service;
    fixture_journal.ProcessIdentity(GetCurrentProcess(), &fixture_record->service, nullptr);
    fuzevpn_handoff::DeferIdleYield(&fixture_journal);
    fixture_record->service = service;
  }
  if (fixture_declined_at && fixture_now >= fixture_declined_at) {
    fixture_declined_at = 0;
    // The request names the fixture's service; the answer comes from this process.
    const auto service = fixture_record->service;
    fixture_journal.ProcessIdentity(GetCurrentProcess(), &fixture_record->service, nullptr);
    fuzevpn_handoff::DeclineIdleYield(&fixture_journal, fixture_declined_for_another);
    if (fixture_record) fixture_record->service = service;
  }
  if (fixture_settles_at && fixture_now >= fixture_settles_at) {
    fixture_state = fixture_settled_state; fixture_settles_at = 0;
  }
  if (fixture_requested && fixture_pending_at && fixture_now >= fixture_pending_at) fixture_state = SERVICE_STOP_PENDING;
  if (fixture_requested && fixture_yield_at && fixture_now >= fixture_yield_at) fixture_state = SERVICE_STOPPED;
  if (fixture_requested && fixture_record && fixture_record->phase == fuzevpn_handoff::LeasePhase::requested &&
      (fixture_state == SERVICE_STOP_PENDING || fixture_state == SERVICE_STOPPED))
    fixture_record->phase = fuzevpn_handoff::LeasePhase::yielded;
  SERVICE_STATUS_PROCESS state{};
  *bytes = sizeof(state);
  if (capacity < sizeof(state)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
  state.dwCurrentState = fixture_state;
  state.dwProcessId = fixture_state == SERVICE_STOPPED ? 0 : 123;
  std::memcpy(buffer, &state, sizeof(state));
  return TRUE;
}
__declspec(noinline) BOOL WINAPI LeaseControl(SC_HANDLE, DWORD command, LPSERVICE_STATUS) {
  ++fixture_controls;
  if (command != 129 || fixture_control_error) {
    SetLastError(fixture_control_error ? fixture_control_error : ERROR_ACCESS_DENIED); return FALSE;
  }
  if (fixture_now < fixture_accepts_at) { SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL); return FALSE; }
  fixture_requested = true;
  fixture_now += fixture_control_delay;
  if (!fixture_yield_at) fixture_state = SERVICE_STOPPED;
  if (fixture_state == SERVICE_STOPPED && fixture_record) fixture_record->phase = fuzevpn_handoff::LeasePhase::yielded;
  return TRUE;
}
__declspec(noinline) BOOL WINAPI LeaseStart(SC_HANDLE, DWORD, LPCWSTR*) {
  ++fixture_starts; fixture_order += 'S';
  if (fixture_start_error) { SetLastError(fixture_start_error); return FALSE; }
  fixture_state = SERVICE_RUNNING; fixture_requested = false; return TRUE;
}
__declspec(noinline) BOOL WINAPI LeaseConfig(SC_HANDLE, LPQUERY_SERVICE_CONFIGW config, DWORD bytes, LPDWORD required) {
  *required = sizeof(QUERY_SERVICE_CONFIGW);
  if (!config || bytes < *required) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
  *config = {}; config->dwServiceType = SERVICE_WIN32_OWN_PROCESS; config->dwStartType = fixture_start_type;
  config->lpServiceStartName = const_cast<LPWSTR>(L"LocalSystem"); config->lpBinaryPathName = fixture_config.data();
  return TRUE;
}
HANDLE WINAPI LeaseProcess(DWORD access, BOOL, DWORD) {
  if (access != (SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
  return FixtureHandle(44);
}
std::vector<std::wstring> fixture_mutex_names;
bool fixture_namespace_bound = true;
// The public Global\ marker is handle 48, with its own creator and holder.
std::wstring fixture_marker_sddl;
bool fixture_marker_busy = false;
HANDLE WINAPI LeaseMutex(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR name) {
  fixture_mutex_names.emplace_back(name ? name : L"");
  return FixtureHandle(fixture_mutex_names.back().rfind(L"Global\\", 0) == 0 ? 48 : 43);
}
HANDLE WINAPI LeaseEvent(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR name) {
  fixture_event_name = name ? name : L"";
  return FixtureHandle(49);
}
__declspec(noinline) DWORD WINAPI LeaseSecurity(HANDLE handle, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID* owner, PSID*,
    PACL* acl, PACL*, PSECURITY_DESCRIPTOR* descriptor) {
  const auto& sddl = handle == FixtureHandle(48) ? fixture_marker_sddl : fixture_mutex_sddl;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
      descriptor, nullptr)) return GetLastError();
  BOOL defaulted = FALSE, present = FALSE;
  GetSecurityDescriptorOwner(*descriptor, owner, &defaulted);
  GetSecurityDescriptorDacl(*descriptor, &present, acl, &defaulted);
  return ERROR_SUCCESS;
}
__declspec(noinline) DWORD WINAPI LeaseWait(HANDLE handle, DWORD timeout) {
  if (handle == FixtureHandle(43)) {
    if (!fixture_mutex_busy) return WAIT_OBJECT_0;
    const ULONGLONG end = fixture_now + timeout;
    fixture_mutex_busy = !fixture_mutex_free_at || end < fixture_mutex_free_at;
    fixture_now = fixture_mutex_busy ? end : fixture_mutex_free_at;
    return fixture_mutex_busy ? WAIT_TIMEOUT : WAIT_OBJECT_0;
  }
  if (handle == FixtureHandle(48)) return fixture_marker_busy ? WAIT_TIMEOUT : WAIT_OBJECT_0;
  if (handle == FixtureHandle(49)) {
    fixture_order += 'A'; return fixture_start_asked ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
  }
  if (handle == FixtureHandle(44)) return fixture_old_exited ||
      (fixture_old_exit_at && fixture_now >= fixture_old_exit_at) ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
  if (handle == FixtureHandle(46)) return fixture_parent_alive ? WAIT_TIMEOUT : WAIT_OBJECT_0;
  if (handle == FixtureHandle(45) && timeout == INFINITE) { fixture_order += 'E'; return WAIT_OBJECT_0; }
  return WAIT_OBJECT_0;
}
BOOL WINAPI LeaseRelease(HANDLE) { return TRUE; }
BOOL WINAPI LeaseCloseHandle(HANDLE) { return TRUE; }
__declspec(noinline) BOOL WINAPI LeaseDuplicate(HANDLE, HANDLE, HANDLE, LPHANDLE target, DWORD, BOOL, DWORD) {
  if (fixture_duplicate_error) { SetLastError(fixture_duplicate_error); return FALSE; }
  *target = FixtureHandle(45); return TRUE;
}
ULONGLONG WINAPI LeaseNow() { return fixture_now; }
void WINAPI LeaseSleep(DWORD value) { fixture_now += value; }
void ResetLease() {
  fixture_now = 10000; fixture_yield_at = fixture_pending_at = fixture_old_exit_at = 0;
  fixture_control_delay = 0; fixture_state = SERVICE_RUNNING;
  fixture_query_error = fixture_control_error = fixture_start_error = fixture_duplicate_error = ERROR_SUCCESS;
  fixture_start_type = SERVICE_AUTO_START;
  fixture_missing = fixture_requested = fixture_mutex_busy = false;
  fixture_validate = fixture_parent_alive = fixture_old_exited = fixture_runtime_free = true;
  fixture_start_asked = false; fixture_event_name.clear();
  fixture_declined_at = fixture_deferred_at = fixture_accepts_at = 0;
  fixture_declined_for_another = false;
  fixture_settles_at = 0; fixture_settled_state = SERVICE_STOPPED;
  fixture_controls = fixture_starts = fixture_validation_calls = 0; fixture_order.clear();
  fixture_record.reset(); fixture_journal_error = ERROR_SUCCESS; fixture_file_changed = false;
  fixture_other_session = false; fixture_mutex_free_at = 0;
  fixture_helper_state = fixture_engine_state = fixture_service_state = fuzevpn_handoff::LeaseProcessState::dead;
  fixture_config = L"\"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe\" --fuzevpn-vpn-service";
  fixture_mutex_sddl = L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";
  fixture_mutex_names.clear(); fixture_namespace_bound = true;
  fixture_marker_sddl = fixture_mutex_sddl; fixture_marker_busy = false;
}
}
namespace fuzevpn_ipc_lease_test {
class ExclusiveRuntimeLock { public: bool AcquireMachineRuntime() { return fixture_runtime_free; } };
inline bool BindMachineRuntimeNamespace() {
  if (!fixture_namespace_bound) SetLastError(ERROR_ACCESS_DENIED);
  return fixture_namespace_bound;
}
}
namespace fuzevpn_handoff_lease_test { using namespace fuzevpn_handoff; }
#define fuzevpn_handoff fuzevpn_handoff_lease_test
#define fuzevpn_ipc fuzevpn_ipc_lease_test
#define OpenSCManagerW LeaseOpenManager
#define OpenServiceW LeaseOpenService
#define CloseServiceHandle LeaseCloseService
#define QueryServiceStatusEx LeaseQuery
#define ControlService LeaseControl
#define StartServiceW LeaseStart
#define QueryServiceConfigW LeaseConfig
#define OpenProcess LeaseProcess
#define CreateMutexW LeaseMutex
#define CreateEventW LeaseEvent
#define GetSecurityInfo LeaseSecurity
#define WaitForSingleObject LeaseWait
#define ReleaseMutex LeaseRelease
#define CloseHandle LeaseCloseHandle
#define DuplicateHandle LeaseDuplicate
#define GetTickCount64 LeaseNow
#define Sleep LeaseSleep
#include "../portable_service_lease.cpp"
#undef fuzevpn_handoff
#undef fuzevpn_ipc

namespace {
bool LeaseValidate(SC_HANDLE, const fuzevpn_update::PinnedFile&, fuzevpn_update::PinnedFile*,
    fuzevpn_installation::ProtectedInstallation*, std::wstring* command, DWORD* error) {
  ++fixture_validation_calls; *command = fixture_config;
  if (!fixture_validate) { if (error) *error = ERROR_ACCESS_DENIED; return false; }
  return true;
}
}
bool TestPortableServiceLease() {
  using fuzevpn_handoff_lease_test::InstalledServiceLease;
  fuzevpn_update::PinnedFile helper; DWORD error = ERROR_SUCCESS;
  const auto check = [&error](bool condition, const char* message) {
    if (!condition) std::cerr << "Portable service lease: " << message
        << " (error=" << error << ", state=" << fixture_state << ", controls=" << fixture_controls
        << ", validations=" << fixture_validation_calls << ", mutexes=" << fixture_mutex_names.size()
        << ", phase=" << (fixture_record ? static_cast<DWORD>(fixture_record->phase) : 0)
        << ", clock=" << fixture_now << ")\n";
    return condition;
  };
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error), "idle service yields") ||
        !check(fixture_controls == 1, "idle service receives exactly one request") ||
        !check(lease.TrackEngine(FixtureHandle(47), &error), "yielded lease tracks private engine")) return false;
  }
  if (!check(fixture_starts == 1 && fixture_order == "EAS", "engine actually exits before service restoration")) return false;
  for (const auto* failure : {"cache", "environment", "process", "response", "ack", "resume"}) {
    ResetLease();
    { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
      if (!check(lease.Acquire(helper, FixtureHandle(46), &error), failure)) return false;
      if (std::string(failure) == "ack" || std::string(failure) == "resume")
        if (!check(lease.TrackEngine(FixtureHandle(47), &error), failure)) return false;
    }
    if (!check(fixture_starts == 1, "every bootstrap exit after accepted yield restores service")) return false;
  }
  ResetLease(); fixture_control_error = ERROR_INVALID_SERVICE_CONTROL;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_INVALID_SERVICE_CONTROL,
        "unsupported control never falls back to service STOP")) return false;
  }
  if (!check(fixture_starts == 0 && fixture_controls == 1, "refused control never starts or stops service")) return false;
  ResetLease(); fixture_yield_at = fixture_now + 999999;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_SERVICE_ALREADY_RUNNING,
        "busy service yields no engine within bounded wait")) return false;
  }
  if (!check(fixture_starts == 0, "rejected expired yield leaves running service untouched")) return false;
  // AUDIT8516-369: the service answers that it keeps the VPN.
  ResetLease(); fixture_yield_at = fixture_now + 999999; fixture_declined_at = fixture_now + 200;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    const ULONGLONG started = fixture_now;
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) &&
            error == ERROR_SERVICE_ALREADY_RUNNING && fixture_now - started < 1000,
            "AUDIT8516-369 a declined request is reported at once, as such") ||
        !check(lease.Restore(&error), "a declined request leaves nothing to restore")) return false;
  }
  if (!check(fixture_starts == 0 && fixture_controls == 1 && !fixture_record,
      "a declined request leaves the running service untouched")) return false;
  ResetLease(); fixture_yield_at = fixture_now + 999999; fixture_declined_at = fixture_now + 200;
  fixture_declined_for_another = true;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    const ULONGLONG started = fixture_now;
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) &&
            error == fuzevpn_handoff_lease_test::kHeldByAnotherAccount && fixture_now - started < 1000,
            "AUDIT8516-369 a request refused for another account is reported at once, as such") ||
        !check(lease.Restore(&error) && fixture_starts == 0 && !fixture_record,
            "that refusal leaves the running service untouched as well")) return false;
  }
  // AUDIT8516-381: Windows reports a starting service as running just before
  // it takes the request.
  ResetLease(); fixture_accepts_at = fixture_now + 100;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls > 1,
        "AUDIT8516-381 a service that has just started is asked again")) return false;
  }
  ResetLease(); fixture_accepts_at = fixture_now + 999999;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    const ULONGLONG started = fixture_now;
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_SERVICE_CANNOT_ACCEPT_CTRL &&
            fixture_now - started <= 2000 && !fixture_record,
            "a service that never takes the request is reported soon, as such")) return false;
  }
  if (!check(fixture_starts == 0, "that service is left untouched")) return false;
  // AUDIT8516-381: the service was in its driver check, and said so.
  ResetLease(); fixture_yield_at = fixture_now + 999999; fixture_deferred_at = fixture_now + 100;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    const ULONGLONG started = fixture_now;
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_BUSY &&
            fixture_now - started >= 12000,
            "AUDIT8516-381 a service still in its driver check is not reported as holding the VPN") ||
        !check(lease.Restore(&error) && fixture_starts == 0 && !fixture_record,
            "a request that outlived its deadline leaves the running service untouched")) return false;
  }
  ResetLease(); fixture_deferred_at = fixture_now + 100; fixture_yield_at = fixture_now + 7000;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls == 1 &&
            lease.TrackEngine(FixtureHandle(47), &error),
            "AUDIT8516-381 a service that yields after its driver check is taken over")) return false;
  }
  if (!check(fixture_starts == 1 && !fixture_record, "that service is started again afterwards")) return false;
  for (const bool another : {false, true}) {
    ResetLease(); fixture_yield_at = fixture_now + 999999; fixture_deferred_at = fixture_now + 100;
    fixture_declined_at = fixture_now + 3000; fixture_declined_for_another = another;
    InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    const ULONGLONG started = fixture_now;
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && fixture_now - started < 4000 &&
            error == (another ? fuzevpn_handoff_lease_test::kHeldByAnotherAccount : ERROR_SERVICE_ALREADY_RUNNING),
            "AUDIT8516-381 a refusal after the driver check is reported at once, as such")) return false;
  }
  // The answer belongs to the service the request names.
  ResetLease();
  { fuzevpn_handoff::LeaseRecord foreign;
    foreign.token = "foreign"; foreign.service = {123, 0, 1044};
    fixture_record = foreign;
    fuzevpn_handoff::DeclineIdleYield(&fixture_journal, false);
    fuzevpn_handoff::DeclineIdleYield(&fixture_journal, true);
    fuzevpn_handoff::DeferIdleYield(&fixture_journal);
    if (!check(fixture_record && !fuzevpn_handoff::RefusedForAnotherAccount(*fixture_record) &&
            !fuzevpn_handoff::DeferredByService(*fixture_record),
        "another service's request is neither erased nor marked")) return false;
  }
  ResetLease(); fixture_yield_at = fixture_now + 7000; fixture_parent_alive = false;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_CANCELLED,
        "cancelled bootstrap is reported")) return false;
  }
  if (!check(fixture_starts == 1 && fixture_now >= 17000,
      "cancellation waits for queued lease resolution before restoring")) return false;
  ResetLease(); fixture_old_exited = false; fixture_old_exit_at = fixture_now + 20000;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error), "STOPPED before old process exit is not sufficient")) return false;
  }
  if (!check(fixture_starts == 1 && fixture_now >= 30000,
      "restoration waits for actual old service process exit even past bootstrap timeout")) return false;
  ResetLease(); fixture_pending_at = fixture_now + 1000; fixture_yield_at = fixture_now + 20000;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_BUSY,
        "slow accepted stop prevents private engine bootstrap past deadline")) return false;
  }
  if (!check(fixture_starts == 1 && fixture_now >= 30000,
      "accepted STOP_PENDING is restored after its eventual completion")) return false;
  ResetLease(); fixture_control_delay = 10000; fixture_yield_at = fixture_now + 18000;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error),
        "delayed control delivery starts helper deadline after successful queue")) return false;
  }
  if (!check(fixture_starts == 1 && fixture_now >= 28000,
      "delayed delivery still completes before the helper deadline")) return false;
  ResetLease(); fixture_validate = false;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls == 0,
        "untrusted/configuration mismatch never sends control")) return false;
  }
  ResetLease(); fixture_query_error = ERROR_ACCESS_DENIED;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls == 0,
        "unknown service state never sends control")) return false;
  }
  for (const bool missing : {false, true}) {
    ResetLease(); fixture_missing = missing; fixture_state = SERVICE_STOPPED;
    { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
      if (!check(lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls == 0,
          "absent/already stopped service is never changed")) return false;
    }
    if (!check(fixture_starts == 0, "pre-existing service stop is preserved")) return false;
  }
  // AUDIT8516-296: Windows starts the service while the portable engine runs.
  // The service ends without an error, and the helper starts it afterwards.
  for (const bool pending : {false, true}) {
    ResetLease(); fixture_state = SERVICE_STOPPED;
    { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
      if (!check(lease.Acquire(helper, FixtureHandle(46), &error) &&
              fixture_event_name == L"FuzeVPNPrivilegedRuntimeV2\\PortableDeferredStart",
              "AUDIT8516-296 a stopped service can ask for a later start") ||
          !check(lease.TrackEngine(FixtureHandle(47), &error), "a stopped service has an engine beside it"))
        return false;
      fixture_start_asked = true;
      if (pending) { fixture_state = SERVICE_START_PENDING; fixture_settles_at = fixture_now + 1000; }
      if (!check(lease.Restore(&error) && fixture_starts == 1 && fixture_order == "EAS",
          "AUDIT8516-296 the refused service starts once the portable engine has ended")) return false;
      fixture_state = SERVICE_STOPPED;  // A later explicit user stop.
      if (!check(lease.Restore(&error), "a second restoration is harmless")) return false;
    }
    if (!check(fixture_starts == 1, "AUDIT8516-296 a deferred start is never repeated")) return false;
  }
  ResetLease(); fixture_state = SERVICE_STOPPED;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error)) return false;
    fixture_start_asked = true; fixture_state = SERVICE_START_PENDING;
    fixture_settles_at = fixture_now + 500; fixture_settled_state = SERVICE_RUNNING;
    if (!check(lease.Restore(&error) && fixture_starts == 0,
        "a service that took the freed runtime itself is left alone")) return false;
  }
  ResetLease(); fixture_state = SERVICE_STOPPED; fixture_start_error = ERROR_SERVICE_DISABLED;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error)) return false;
    fixture_start_asked = true;
    if (!check(!lease.Restore(&error) && error == ERROR_SERVICE_DISABLED && lease.Restore(&error),
        "a service disabled meanwhile is not forced to start")) return false;
  }
  // A yielded service that Windows or the user tries to start meanwhile.
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error)) return false;
    fixture_start_asked = true;
    if (!check(lease.Restore(&error) && fixture_starts == 1, "a yielded service is restored once")) return false;
    fixture_state = SERVICE_STOPPED;  // A later explicit user stop.
  }
  if (!check(fixture_starts == 1, "a yielded service that asked for a start is not started twice")) return false;
  ResetLease(); fixture_runtime_free = false;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error) && !lease.Restore(&error) && error == ERROR_BUSY,
        "another surviving runtime prevents restart")) return false;
  }
  if (!check(fixture_starts == 0, "busy machine runtime remains untouched")) return false;
  ResetLease(); fixture_mutex_busy = true;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_BUSY && fixture_controls == 0,
        "second helper cannot adopt a lease")) return false;
  }
  for (const auto* sddl : {L"O:BUG:BUD:P(A;;GA;;;BU)", L"O:BAG:BAD:P(A;;GA;;;BA)(A;;GA;;;BU)",
      L"O:BAG:BAD:(A;;GA;;;SY)(A;;GA;;;BA)"}) {
    ResetLease(); fixture_mutex_sddl = sddl;
    { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
      if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_ACCESS_DENIED && fixture_controls == 0,
          "pre-created permissive, untrusted-owner or unprotected mutex is rejected")) return false;
    }
  }
  const auto orphan = [&](bool engine) {
    auto* lost = new InstalledServiceLease(LeaseValidate, &fixture_journal);
    if (!lost->Acquire(helper, FixtureHandle(46), &error)) return false;
    if (engine && !lost->TrackEngine(FixtureHandle(47), &error)) return false;
    // All handles are synthetic. Omit destruction to model abrupt process
    // death; the journal and SCM state survive the lost C++ lease object.
    return true;
  };
  for (const bool engine : {false, true}) {
    ResetLease();
    if (!check(orphan(engine), "crash fixture acquires accepted durable yield")) return false;
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == 1,
          "dead helper/engine journal restores original service before new handoff")) return false;
    }
    if (!check(fixture_starts == 2 && !fixture_record, "new handoff has its own exactly-once restoration")) return false;
  }
  for (const auto state : {fuzevpn_handoff::LeaseProcessState::alive, fuzevpn_handoff::LeaseProcessState::unknown}) {
    ResetLease();
    if (!orphan(true)) return false;
    fixture_engine_state = state;
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(!next.Acquire(helper, FixtureHandle(46), &error),
          "live or inaccessible engine prevents orphan restoration")) return false;
    }
    if (!check(fixture_starts == 0 && fixture_record, "blocked engine keeps recovery record")) return false;
    ResetLease();
    if (!orphan(false)) return false;
    fixture_helper_state = state;
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(!next.Acquire(helper, FixtureHandle(46), &error),
          "live or inaccessible helper prevents adoption")) return false;
    }
    if (!check(fixture_starts == 0 && fixture_record, "blocked helper preserves stopped service")) return false;
    ResetLease();
    if (!orphan(false)) return false;
    fixture_service_state = state;
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(!next.Acquire(helper, FixtureHandle(46), &error),
          "live or inaccessible original service process prevents adoption")) return false;
    }
    if (!check(fixture_starts == 0 && fixture_record, "unknown original service retains recovery record")) return false;
  }
  ResetLease();
  if (!orphan(false)) return false;
  fixture_record->phase = fuzevpn_handoff::LeasePhase::requested;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error), "unaccepted abandoned request is discarded")) return false;
  }
  if (!check(fixture_starts == 0 && !fixture_record, "request alone never authorizes restarting an explicit stop")) return false;
  for (const bool file_changed : {false, true}) {
    ResetLease();
    if (!orphan(true)) return false;
    if (file_changed) fixture_file_changed = true;
    else fixture_config += L" changed";
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(!next.Acquire(helper, FixtureHandle(46), &error),
          "changed service command or executable identity prevents recovery")) return false;
    }
    if (!check(fixture_starts == 0 && fixture_record, "service migration is never overwritten")) return false;
  }
  // A stale record whose service already runs again (restarted, reinstalled
  // or migrated) has nothing left to restore: it never blocks portable mode.
  for (const bool file_changed : {false, true}) {
    ResetLease();
    if (!orphan(true)) return false;
    if (file_changed) fixture_file_changed = true;
    else fixture_config += L" changed";
    fixture_requested = false; fixture_state = SERVICE_RUNNING;
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == 0,
          "running migrated service clears a stale record without restarting")) return false;
    }
    if (!check(fixture_starts == 1 && !fixture_record,
        "only the new handoff of the migrated service restarts it once")) return false;
  }
  ResetLease();
  if (!orphan(true)) return false;
  fixture_record->phase = fuzevpn_handoff::LeasePhase::restoring;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && !fixture_record && fixture_controls == 1,
        "AUDIT8516-2 a restart cut short by a shutdown refuses every portable start")) return false;
  }
  if (!check(fixture_starts == 0, "ambiguous crash around SCM restart is never replayed over a user stop")) return false;
  // That service, which Windows starts during the session, still starts after it.
  ResetLease();
  if (!orphan(true)) return false;
  fixture_record->phase = fuzevpn_handoff::LeasePhase::restoring;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && next.TrackEngine(FixtureHandle(47), &error),
        "a session begins after a restart cut short")) return false;
    fixture_start_asked = true;
    if (!check(next.Restore(&error) && fixture_starts == 1,
        "AUDIT8516-2 the service of a restart cut short still starts after the session it gave way to")) return false;
  }
  // Or it runs again and checks its driver: the new request waits for it.
  ResetLease();
  if (!orphan(true)) return false;
  fixture_record->phase = fuzevpn_handoff::LeasePhase::restoring;
  fixture_requested = false; fixture_state = SERVICE_RUNNING;
  fixture_deferred_at = fixture_now + 100; fixture_yield_at = fixture_now + 7000;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == 0,
        "AUDIT8516-2 a service back from a restart cut short yields after its driver check")) return false;
  }
  if (!check(fixture_starts == 1 && !fixture_record, "that service is started again once")) return false;
  ResetLease();
  if (!orphan(true)) return false;
  fixture_record->phase = fuzevpn_handoff::LeasePhase::restoring;
  fixture_requested = false; fixture_state = SERVICE_RUNNING;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == 0,
        "completed restart after helper crash is recognized without replay")) return false;
  }
  if (!check(fixture_starts == 1 && !fixture_record, "only the subsequent new handoff restarts once")) return false;
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error) || !lease.Restore(&error)) return false;
    fixture_state = SERVICE_STOPPED; // A later explicit user stop.
    if (!check(lease.Restore(&error) && fixture_starts == 1,
        "completed lease never restarts over a later user stop")) return false;
  }
  ResetLease(); fixture_journal_error = ERROR_ACCESS_DENIED;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls == 0,
        "unknown/unwritable journal prevents requesting any stop")) return false;
  }
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error)) return false;
    fixture_journal_error = ERROR_WRITE_FAULT;
    if (!check(!lease.TrackEngine(FixtureHandle(47), &error),
        "engine registration persistence failure prevents successful bootstrap")) return false;
    fixture_journal_error = ERROR_SUCCESS;
  }
  if (!check(fixture_starts == 1 && !fixture_record, "failed pre-Resume registration still restores after engine exit")) return false;
  // AUDIT8516-305: only a helper seen in another session blames that session.
  for (const bool other : {false, true}) {
    ResetLease(); fixture_mutex_busy = true; fixture_other_session = other;
    const ULONGLONG started = fixture_now;
    InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) &&
        error == static_cast<DWORD>(other ? ERROR_SINGLE_INSTANCE_APP : ERROR_BUSY) && fixture_controls == 0,
        "AUDIT8516-305 a busy reservation is always blamed on another session") ||
        !check(other ? fixture_now == started : fixture_now - started <= 10000,
            "AUDIT8516-305 a busy reservation is waited for too long")) return false;
  }
  for (const bool other : {false, true}) {
    ResetLease(); fixture_mutex_busy = !other; fixture_other_session = other;
    fixture_mutex_free_at = fixture_now + 1500;
    InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error),
        "AUDIT8516-305 a helper that was just finishing refuses the next one")) return false;
  }
  // Nor is an error of the lease journal one of a file of the portable copy.
  const struct { DWORD error, expected; } journal_errors[] = {
      {ERROR_INVALID_DATA, ERROR_INTERNAL_DB_CORRUPTION}, {ERROR_PATH_NOT_FOUND, ERROR_INTERNAL_DB_CORRUPTION},
      {ERROR_SHARING_VIOLATION, ERROR_BUSY}, {ERROR_ACCESS_DENIED, ERROR_ACCESS_DENIED}};
  for (const auto& item : journal_errors) {
    for (const bool missing : {false, true}) {
      ResetLease(); fixture_missing = missing; fixture_journal_error = item.error;
      InstalledServiceLease lease(LeaseValidate, &fixture_journal);
      if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == item.expected && fixture_controls == 0,
          "AUDIT8516-305 an unreadable lease journal is reported as a file of the portable copy")) return false;
    }
    ResetLease();
    InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error)) return false;
    fixture_journal_error = item.error;
    const bool tracked = lease.TrackEngine(FixtureHandle(47), &error);
    fixture_journal_error = ERROR_SUCCESS;
    if (!check(!tracked && error == item.expected,
        "AUDIT8516-305 a failed journal write is reported as a file of the portable copy")) return false;
  }
  // L-Mutex: the reservation cannot be pre-created by another account.
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(lease.Acquire(helper, FixtureHandle(46), &error) && fixture_mutex_names.size() == 2 &&
        fixture_mutex_names[0] == L"FuzeVPNPrivilegedRuntimeV2\\PortableHandoff" &&
        fixture_mutex_names[1] == L"Global\\FuzeVPN-Service-PortableHandoff-v1",
        "authoritative reservation is private; the public name is only a marker")) return false;
  }
  ResetLease(); fixture_namespace_bound = false;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_ACCESS_DENIED &&
        fixture_controls == 0 && fixture_mutex_names.empty(),
        "without the private namespace there is no reservation and no public-name fallback")) return false;
  }
  ResetLease(); fixture_mutex_busy = true;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && fixture_mutex_names.size() == 1,
        "a busy reservation never touches the public marker")) return false;
  }
  for (const auto* sddl : {L"O:BUG:BUD:P(A;;GA;;;BU)", L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;BU)",
      L"O:BAG:BAD:(A;;GA;;;SY)(A;;GA;;;BA)"}) {
    ResetLease(); fixture_marker_sddl = sddl; fixture_marker_busy = true;
    { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
      if (!check(lease.Acquire(helper, FixtureHandle(46), &error) && fixture_controls == 1,
          "a public name squatted by another account no longer blocks the hand-off")) return false;
    }
  }
  ResetLease(); fixture_marker_busy = true;
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!check(!lease.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_BUSY && fixture_controls == 0,
        "an older FuzeVPN holder of the public name still excludes a new hand-off")) return false;
  }
  // L-LeaseRestore: a service restarted during the portable session.
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error) || !lease.TrackEngine(FixtureHandle(47), &error))
      return false;
    fixture_state = SERVICE_RUNNING;  // restarted by the user or SCM; the yielded process exited
    const ULONGLONG started = fixture_now;
    if (!check(lease.Restore(&error) && fixture_starts == 0 && !fixture_record && fixture_now - started < 1000,
        "an already restarted service counts as restored, immediately")) return false;
  }
  if (!check(fixture_starts == 0, "destruction never restarts an already running service")) return false;
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error) || !lease.TrackEngine(FixtureHandle(47), &error))
      return false;
    fixture_state = SERVICE_RUNNING; fixture_config += L" changed";
    const ULONGLONG started = fixture_now;
    if (!check(lease.Restore(&error) && fixture_starts == 0 && !fixture_record &&
        fixture_now - started < 1000,
        "a restarted service with another configuration is restored, record cleared, no loop")) return false;
  }
  if (!check(fixture_starts == 0, "a migrated running service is never restarted")) return false;
  ResetLease();
  { InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error) || !lease.TrackEngine(FixtureHandle(47), &error))
      return false;
    fixture_state = SERVICE_STOP_PENDING;  // never settles
    if (!check(!lease.Restore(&error) && error == ERROR_TIMEOUT && fixture_starts == 0 && fixture_record,
        "a service that never settles ends a bounded wait and keeps the recovery record")) return false;
  }
  if (!check(fixture_starts == 0, "a timed-out restoration is not retried by destruction")) return false;
  // AUDIT151-2: Windows refuses to start the service again when the portable
  // copy closes. That must not refuse the next portable starts, exactly like a
  // service already stopped before any portable session.
  const auto session = [&](DWORD start_error) {
    ResetLease();
    InstalledServiceLease lease(LeaseValidate, &fixture_journal);
    if (!lease.Acquire(helper, FixtureHandle(46), &error) || !lease.TrackEngine(FixtureHandle(47), &error))
      return false;
    fixture_start_error = start_error;
    return !lease.Restore(&error) && error == start_error && fixture_starts == 1;
  };
  for (const DWORD refusal : {DWORD{ERROR_SERVICE_DISABLED}, DWORD{ERROR_SERVICE_MARKED_FOR_DELETE}}) {
    if (!check(session(refusal), "a refused restart is reported once") ||
        !check(!fixture_record, "AUDIT151-2 a disabled or deleted service has nothing left to restore")) return false;
    { InstalledServiceLease next(LeaseValidate, &fixture_journal);
      if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == 1,
          "AUDIT151-2 a disabled service refuses the next portable start")) return false;
    }
  }
  if (!check(session(ERROR_SERVICE_LOGON_FAILED), "a failed restart is reported once")) return false;
  for (unsigned attempt = 2; attempt <= 4; ++attempt) {
    InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == attempt && fixture_record,
        "AUDIT151-2 a service that cannot start refuses the portable starts")) return false;
  }
  fixture_start_error = ERROR_SUCCESS;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && fixture_starts == 5 && fixture_controls == 2,
        "AUDIT151-2 the service is restored at the next portable start, then yields again")) return false;
  }
  if (!check(fixture_starts == 6 && !fixture_record, "the restored service is restarted after its own session")) return false;
  if (!check(session(ERROR_SERVICE_LOGON_FAILED), "a failed restart is reported once")) return false;
  fixture_runtime_free = false;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(!next.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_BUSY && fixture_starts == 1,
        "another runtime still refuses the portable start")) return false;
  }
  // Uninstalled since: nothing to restore once every process of the lease is dead.
  ResetLease();
  if (!orphan(true)) return false;
  fixture_missing = true; fixture_engine_state = fuzevpn_handoff::LeaseProcessState::alive;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(!next.Acquire(helper, FixtureHandle(46), &error) && error == ERROR_BUSY && fixture_record,
        "a live engine keeps the record of a deleted service")) return false;
  }
  fixture_engine_state = fuzevpn_handoff::LeaseProcessState::dead;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && !fixture_record && fixture_starts == 0,
        "AUDIT151-2 a deleted service refuses every portable start")) return false;
  }
  // A record left ambiguous by an earlier version, for a service disabled since.
  ResetLease();
  if (!orphan(true)) return false;
  fixture_record->phase = fuzevpn_handoff::LeasePhase::restoring;
  fixture_start_type = SERVICE_DISABLED;
  { InstalledServiceLease next(LeaseValidate, &fixture_journal);
    if (!check(next.Acquire(helper, FixtureHandle(46), &error) && !fixture_record && fixture_starts == 0,
        "AUDIT151-2 an ambiguous record of a disabled service refuses every portable start")) return false;
  }
  std::cout <<"Portable durable lease: normal paths, crash stages, live/unknown identities, migration and restart replay passed\n";
  return true;
}
