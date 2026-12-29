// SPDX-License-Identifier: MPL-2.0
#include "portable_service_lease.h"
#include "service_idle_handoff.h"
#include <shellapi.h>
#include <sddl.h>
#include <vector>

namespace fuzevpn_handoff {
namespace {
constexpr wchar_t kService[] = L"FuzeVPNService";
// Upper bound for the yielded service to settle after the helper deadline.
constexpr ULONGLONG kRestoreWaitMs = 120000;
// A copy that has just closed leaves its helper restoring the service.
constexpr DWORD kReservationWaitMs = 5000;
// Windows reports a service as running just before it takes a request.
constexpr ULONGLONG kControlReadyWaitMs = 1000;
bool Fail(DWORD value, DWORD* error) { if (error) *error = value; return false; }
// What the lease could not open or read is the installed service's journal.
// With these errors, the interface would name a file of the portable copy.
bool FailLease(DWORD* error) {
  switch (error ? *error : ERROR_SUCCESS) {
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
      return Fail(ERROR_BUSY, error);
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DATA:
      return Fail(ERROR_INTERNAL_DB_CORRUPTION, error);
    default:
      return false;
  }
}
bool ReadConfiguration(SC_HANDLE service, std::wstring* command, DWORD* error) {
  DWORD bytes = 0;
  QueryServiceConfigW(service, nullptr, 0, &bytes);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes < sizeof(QUERY_SERVICE_CONFIGW) || bytes > 65536)
    return Fail(ERROR_BAD_CONFIGURATION, error);
  std::vector<BYTE> storage(bytes);
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
  if (!QueryServiceConfigW(service, config, bytes, &bytes)) return Fail(GetLastError(), error);
  if (config->dwServiceType != SERVICE_WIN32_OWN_PROCESS || !config->lpBinaryPathName ||
      !config->lpServiceStartName || _wcsicmp(config->lpServiceStartName, L"LocalSystem") != 0)
    return Fail(ERROR_BAD_CONFIGURATION, error);
  *command = config->lpBinaryPathName;
  return true;
}
}

bool ValidateInstalledService(SC_HANDLE service, const fuzevpn_update::PinnedFile& helper,
    fuzevpn_update::PinnedFile* installed, fuzevpn_installation::ProtectedInstallation* tree,
    std::wstring* command, DWORD* error) {
  if (!ReadConfiguration(service, command, error)) return false;
  int count = 0;
  LPWSTR* arguments = CommandLineToArgvW(command->c_str(), &count);
  if (!arguments) return Fail(GetLastError(), error);
  std::filesystem::path executable;
  if (count == 2 && std::wstring(arguments[1]) == L"--fuzevpn-vpn-service") executable = arguments[0];
  LocalFree(arguments);
  if (executable.empty() || !fuzevpn_installation::IsCanonicalLocalAbsolutePath(executable) ||
      !fuzevpn_installation::SamePath(executable.filename().wstring(), L"fuzevpn-service.exe") ||
      *command != L"\"" + executable.wstring() + L"\" --fuzevpn-vpn-service" ||
      !tree->ValidateEngine(executable) || !installed->Open(executable))
    return Fail(ERROR_BAD_CONFIGURATION, error);
  fuzevpn_update::Version version;
  std::vector<BYTE> first, second;
  // The previous service silently ignored unrecognised SCM user controls.
  // Never request a lease from a build without this bounded idle protocol.
  if (!fuzevpn_update::ReadVersion(executable, &version, true) || version.parts < std::array<unsigned, 3>{1, 0, 3} ||
      !fuzevpn_update::MatchesBuildArchitecture(installed->get()) ||
      !fuzevpn_update::TrustedPublisher(helper, &first) ||
      !fuzevpn_update::TrustedPublisher(*installed, &second) ||
      !fuzevpn_update::SamePublisher(first, second)) return Fail(ERROR_NOT_SUPPORTED, error);
  return true;
}

InstalledServiceLease::~InstalledServiceLease() {
  DWORD ignored = ERROR_SUCCESS;
  Restore(&ignored);
  if (engine_) CloseHandle(engine_);
  if (old_process_) CloseHandle(old_process_);
  if (service_) CloseServiceHandle(service_);
  if (manager_) CloseServiceHandle(manager_);
}
bool InstalledServiceLease::Query(SERVICE_STATUS_PROCESS* state, DWORD* error) {
  DWORD bytes = 0;
  return QueryServiceStatusEx(service_, SC_STATUS_PROCESS_INFO,
      reinterpret_cast<BYTE*>(state), sizeof(*state), &bytes) != FALSE || Fail(GetLastError(), error);
}
bool InstalledServiceLease::SameConfiguration(DWORD* error) {
  if (!record_) return Fail(ERROR_INVALID_STATE, error);
  std::wstring current;
  LeaseFileIdentity identity;
  return ReadConfiguration(service_, &current, error) &&
      (current == command_ || Fail(ERROR_BAD_CONFIGURATION, error)) && record_ &&
      journal_->FileIdentity(installed_.get(), &identity, error) &&
      (identity == record_->service_file || Fail(ERROR_BAD_CONFIGURATION, error));
}
bool InstalledServiceLease::ClearRecord(DWORD* error) {
  if (record_ && !journal_->Erase(record_->token, error)) return false;
  record_.reset();
  if (error) *error = ERROR_SUCCESS;
  return true;
}
bool InstalledServiceLease::StartAndComplete(DWORD* error) {
  if (!record_) return Fail(ERROR_INVALID_STATE, error);
  if (!SameConfiguration(error)) return false;
  {
    fuzevpn_ipc::ExclusiveRuntimeLock idle;
    if (!idle.AcquireMachineRuntime()) return Fail(ERROR_BUSY, error);
  }
  const auto previous = record_->phase;
  record_->phase = LeasePhase::restoring;
  if (!journal_->Advance(*record_, previous, error)) { record_->phase = previous; return false; }
  // Claim the restart durably before the SCM call. A crash after this point
  // must never replay a restart over a later explicit user stop: Recover()
  // drops the record of a service found stopped.
  requested_ = false;
  if (!StartServiceW(service_, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
    const DWORD status = GetLastError();
    DWORD ignored = ERROR_SUCCESS;
    start_refused_ = true;
    // Not ambiguous: Windows did not start it. Disabled or deleted, it has
    // nothing left to restore; otherwise the next portable start tries again.
    if (status == ERROR_SERVICE_DISABLED || status == ERROR_SERVICE_MARKED_FOR_DELETE ||
        status == ERROR_SERVICE_DOES_NOT_EXIST) {
      ClearRecord(&ignored);
    } else {
      record_->phase = previous;
      if (!journal_->Advance(*record_, LeasePhase::restoring, &ignored))
        record_->phase = LeasePhase::restoring;
    }
    return Fail(status, error);
  }
  return ClearRecord(error);
}
// The service ended, or is ending, on this helper's promise.
bool InstalledServiceLease::StartDeferred(DWORD* error) {
  const ULONGLONG limit = GetTickCount64() + kHelperWaitMs;
  SERVICE_STATUS_PROCESS state{};
  for (;;) {
    if (!Query(&state, error)) return false;
    // It took the runtime at its second attempt.
    if (state.dwCurrentState == SERVICE_RUNNING) return true;
    if (state.dwCurrentState == SERVICE_STOPPED && state.dwProcessId == 0) break;
    if (GetTickCount64() >= limit) return Fail(ERROR_TIMEOUT, error);
    Sleep(50);
  }
  return StartServiceW(service_, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING ||
      Fail(GetLastError(), error);
}
bool InstalledServiceLease::ProcessesEnded(DWORD* error) {
  const auto helper = journal_->ProcessState(record_->helper, error);
  if (helper != LeaseProcessState::dead) return Fail(helper == LeaseProcessState::alive ? ERROR_BUSY :
      (error && *error ? *error : ERROR_ACCESS_DENIED), error);
  // Without a durable decision by the service there was no engine, and the
  // service may well run.
  if (record_->phase == LeasePhase::requested) return true;
  if (record_->engine.pid) {
    const auto engine = journal_->ProcessState(record_->engine, error);
    if (engine != LeaseProcessState::dead) return Fail(engine == LeaseProcessState::alive ? ERROR_BUSY :
        (error && *error ? *error : ERROR_ACCESS_DENIED), error);
  }
  return journal_->ProcessState(record_->service, error) == LeaseProcessState::dead ||
      Fail(ERROR_BUSY, error);
}
bool InstalledServiceLease::Recover(DWORD* error) {
  if (!record_) return true;
  if (!ProcessesEnded(error)) return false;
  // No durable decision by the service: preserve any unrelated/user stop.
  if (record_->phase == LeasePhase::requested) return ClearRecord(error);
  SERVICE_STATUS_PROCESS state{};
  if (!Query(&state, error)) return false;
  // Already restored independently (the yielded process is dead, so this is
  // a new one); never restart it again. Checked before the configuration:
  // a record that can only lead to a restart is moot while the service runs.
  if (state.dwCurrentState == SERVICE_RUNNING || state.dwCurrentState == SERVICE_START_PENDING)
    return ClearRecord(error);
  // Its restart was claimed already. Whether it never came or somebody stopped
  // the service since, it is one that was stopped before the session: it keeps
  // no portable copy out and is not started.
  if (record_->phase == LeasePhase::restoring)
    return state.dwCurrentState == SERVICE_STOPPED && !state.dwProcessId ? ClearRecord(error)
                                                                        : Fail(ERROR_BUSY, error);
  // A restart would actually be issued below: only for the same service.
  if (command_ != record_->command) return Fail(ERROR_BAD_CONFIGURATION, error);
  if (!SameConfiguration(error)) return false;
  if (!Query(&state, error)) return false;
  if (state.dwCurrentState == SERVICE_RUNNING || state.dwCurrentState == SERVICE_START_PENDING)
    return ClearRecord(error);
  if (state.dwCurrentState != SERVICE_STOPPED || state.dwProcessId) return Fail(ERROR_BUSY, error);
  if (StartAndComplete(error)) return true;
  // A service that Windows cannot start holds no VPN: it must not keep every
  // portable copy out, any more than one that was already stopped.
  if (!start_refused_ || !Query(&state, error) ||
      state.dwCurrentState != SERVICE_STOPPED || state.dwProcessId) return false;
  if (error) *error = ERROR_SUCCESS;
  return true;
}
bool InstalledServiceLease::Acquire(const fuzevpn_update::PinnedFile& helper, HANDLE parent, DWORD* error) {
  // Only a helper really seen in another session is reported as such.
  const bool elsewhere = journal_->HelperInOtherSession();
  if (!reservation_.Acquire(elsewhere ? 0 : kReservationWaitMs)) {
    const DWORD status = GetLastError();
    return Fail(elsewhere && status == ERROR_BUSY ? ERROR_SINGLE_INSTANCE_APP : status, error);
  }
  return AcquireService(helper, parent, error) || FailLease(error);
}
bool InstalledServiceLease::AcquireService(const fuzevpn_update::PinnedFile& helper, HANDLE parent, DWORD* error) {
  manager_ = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!manager_) return Fail(GetLastError(), error);
  service_ = OpenServiceW(manager_, kService,
      SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_USER_DEFINED_CONTROL | SERVICE_START);
  if (!service_) {
    const DWORD status = GetLastError();
    if (status != ERROR_SERVICE_DOES_NOT_EXIST) return Fail(status, error);
    if (!journal_->Read(&record_, error)) return false;
    // Uninstalled during or after a portable session: nothing to restore.
    return !record_ || (ProcessesEnded(error) && ClearRecord(error));
  }
  deferred_start_.Promise();
  if (!journal_->Read(&record_, error)) return false;
  SERVICE_STATUS_PROCESS state{};
  if (!Query(&state, error)) return false;
  bool validated = false;
  if (record_) {
    if (!validate_(service_, helper, &installed_, &tree_, &command_, error)) return false;
    validated = true;
    if (!Recover(error) || !Query(&state, error)) return false;
    // A recovered service may need time to publish its endpoint before another
    // portable handoff. No force stop is used while it is starting.
    const ULONGLONG deadline = GetTickCount64() + kHelperWaitMs;
    while (state.dwCurrentState == SERVICE_START_PENDING && GetTickCount64() < deadline) {
      Sleep(50);
      if (!Query(&state, error)) return false;
    }
  }
  if (state.dwCurrentState == SERVICE_STOPPED && state.dwProcessId == 0) return true;
  if (state.dwCurrentState != SERVICE_RUNNING || state.dwProcessId == 0) return Fail(ERROR_BUSY, error);
  if (!validated && !validate_(service_, helper, &installed_, &tree_, &command_, error)) return false;
  old_process_ = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, state.dwProcessId);
  if (!old_process_) return Fail(GetLastError(), error);
  return RequestYield(parent, error) && AwaitYield(parent, error);
}
// Asks the running service to end, once the request is recorded durably.
bool InstalledServiceLease::RequestYield(HANDLE parent, DWORD* error) {
  LeaseRecord pending;
  pending.token = fuzevpn_update::NewToken();
  pending.command = command_;
  if (!journal_->ProcessIdentity(GetCurrentProcess(), &pending.helper, error) ||
      !journal_->ProcessIdentity(parent, &pending.parent, error) ||
      !journal_->ProcessIdentity(old_process_, &pending.service, error) ||
      !journal_->FileIdentity(installed_.get(), &pending.service_file, error) ||
      !journal_->Create(pending, error)) return false;
  record_ = pending;
  SERVICE_STATUS ignored{};
  const ULONGLONG ready = GetTickCount64() + kControlReadyWaitMs;
  while (!ControlService(service_, kYieldIdleControl, &ignored)) {
    const DWORD status = GetLastError();
    if (status == ERROR_SERVICE_CANNOT_ACCEPT_CTRL && GetTickCount64() < ready) {
      Sleep(50);
      continue;
    }
    DWORD cleanup = ERROR_SUCCESS;
    ClearRecord(&cleanup);
    return Fail(status, error);
  }
  requested_ = true;
  // SCM can delay delivery; the worker starts its shorter queue TTL inside
  // the control handler, so the helper deadline starts after delivery.
  deadline_ = GetTickCount64() + kHelperWaitMs;
  return true;
}
bool InstalledServiceLease::AwaitYield(HANDLE parent, DWORD* error) {
  SERVICE_STATUS_PROCESS state{};
  unsigned polls = 0;
  bool deferred = false;
  do {
    if (parent && WaitForSingleObject(parent, 0) != WAIT_TIMEOUT) return Fail(ERROR_CANCELLED, error);
    if (!Query(&state, error)) return false;
    std::optional<LeaseRecord> current;
    DWORD unread = ERROR_SUCCESS;
    if (state.dwCurrentState == SERVICE_RUNNING && ++polls % 5 == 0 &&
        journal_->Read(&current, &unread)) {
      if (!current || RefusedForAnotherAccount(*current)) {
        // Only the service erases or marks a pending request: it keeps the VPN.
        requested_ = false;
        DWORD cleanup = ERROR_SUCCESS;
        if (current) ClearRecord(&cleanup);
        record_.reset();
        return Fail(current ? kHeldByAnotherAccount : ERROR_SERVICE_ALREADY_RUNNING, error);
      }
      deferred = DeferredByService(*current);
    }
    if (state.dwCurrentState == SERVICE_STOPPED && state.dwProcessId == 0 &&
        WaitForSingleObject(old_process_, 0) == WAIT_OBJECT_0) {
      if (!journal_->Read(&record_, error) || !record_ || record_->phase != LeasePhase::yielded)
        return Fail(ERROR_NOT_SUPPORTED, error);
      return state.dwWin32ExitCode == ERROR_SUCCESS && state.dwServiceSpecificExitCode == 0 ||
          Fail(ERROR_SERVICE_SPECIFIC_ERROR, error);
    }
    Sleep(50);
  } while (GetTickCount64() < deadline_);
  // Still running, it uses the VPN or keeps its protection, unless it could
  // not decide in time.
  return Fail(state.dwCurrentState == SERVICE_RUNNING && !deferred
      ? ERROR_SERVICE_ALREADY_RUNNING : ERROR_BUSY, error);
}
bool InstalledServiceLease::TrackEngine(HANDLE engine, DWORD* error) {
  if (!requested_ && !deferred_start_.promised()) return true;
  if (!DuplicateHandle(GetCurrentProcess(), engine, GetCurrentProcess(), &engine_,
      SYNCHRONIZE, FALSE, 0)) return Fail(GetLastError(), error);
  if (!requested_) return true;
  if (!record_ || !journal_->ProcessIdentity(engine, &record_->engine, error)) return FailLease(error);
  record_->phase = LeasePhase::engine;
  return journal_->Advance(*record_, LeasePhase::yielded, error) || FailLease(error);
}
bool InstalledServiceLease::Restore(DWORD* error) {
  if (!requested_ && !deferred_start_.promised()) return true;
  // A failed ACK/Resume path terminates only a never-resumed process. Its
  // actual exit (not TerminateProcess's acknowledgement) precedes restoration.
  if (engine_ && WaitForSingleObject(engine_, INFINITE) != WAIT_OBJECT_0) return Fail(GetLastError(), error);
  const bool deferred = deferred_start_.Take();
  if (!requested_) return !deferred || StartDeferred(error);
  if (!journal_->Read(&record_, error)) return false;
  if (!record_) return Fail(ERROR_INVALID_STATE, error);
  SERVICE_STATUS_PROCESS state{};
  bool accepted = record_->phase != LeasePhase::requested;
  // Every wait is bounded. On timeout the durable record stays for the next
  // helper's crash recovery, which never restarts over a later user stop.
  const ULONGLONG now = GetTickCount64();
  const ULONGLONG limit = (deadline_ > now ? deadline_ : now) + kRestoreWaitMs;
  // Wait past the service request's TTL even on a cancelled bootstrap. An
  // early RUNNING snapshot is not proof that a queued yield was rejected.
  do {
    if (!Query(&state, error)) {
      if (!accepted && GetTickCount64() >= deadline_) return false;
      if (GetTickCount64() >= limit) { requested_ = false; return false; }
      Sleep(50);
      continue;
    }
    if (!accepted) {
      if (!journal_->Read(&record_, error) || !record_) return false;
      accepted = record_->phase != LeasePhase::requested;
    }
    const bool old_exited = WaitForSingleObject(old_process_, 0) == WAIT_OBJECT_0;
    if (state.dwCurrentState == SERVICE_STOPPED && state.dwProcessId == 0 && old_exited) {
      if (!accepted) { requested_ = false; return ClearRecord(error); }
      break;
    }
    // The yielded process is gone and a new one already runs: the user, SCM
    // recovery or an installer restarted the service during the portable
    // session. Restoration is done; never start it again. The record can
    // only ever lead to a restart, so it is cleared even if the service
    // command or executable changed meanwhile (a kept record would block
    // every later portable start with nothing left to restore).
    if (accepted && old_exited && state.dwProcessId != 0 &&
        (state.dwCurrentState == SERVICE_RUNNING || state.dwCurrentState == SERVICE_START_PENDING)) {
      requested_ = false;
      return ClearRecord(error);
    }
    if (!accepted && GetTickCount64() >= deadline_) {
      if (state.dwCurrentState == SERVICE_RUNNING) { requested_ = false; return ClearRecord(error); }
      return Fail(ERROR_BUSY, error);
    }
    if (GetTickCount64() >= limit) { requested_ = false; return Fail(ERROR_TIMEOUT, error); }
    Sleep(50);
  } while (true);
  return StartAndComplete(error);
}
}  // namespace fuzevpn_handoff
