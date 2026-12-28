// SPDX-License-Identifier: MPL-2.0
// Production process identity reader against synthetic Win32 adapters only.
#include <windows.h>
#include <winsvc.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <iostream>
#include "../runner/installation_security.h"
#include "../runner/update_security.h"
namespace {
DWORD open_error = ERROR_SUCCESS, query_error = ERROR_SUCCESS, wait_state = WAIT_TIMEOUT;
DWORD actual_pid = 123, actual_session = 7;
std::uint64_t actual_created = 456;
unsigned opened = 0, closed = 0;
bool invalid_access = false;
HANDLE WINAPI ProbeOpen(DWORD access, BOOL inherit, DWORD pid) {
  ++opened;
  invalid_access |= access != (SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION) || inherit || pid != 123;
  if (open_error) { SetLastError(open_error); return nullptr; }
  return reinterpret_cast<HANDLE>(19);
}
DWORD WINAPI ProbePid(HANDLE) { return actual_pid; }
BOOL WINAPI ProbeTimes(HANDLE, LPFILETIME created, LPFILETIME, LPFILETIME, LPFILETIME) {
  if (query_error) { SetLastError(query_error); return FALSE; }
  created->dwLowDateTime = static_cast<DWORD>(actual_created);
  created->dwHighDateTime = static_cast<DWORD>(actual_created >> 32);
  return TRUE;
}
struct Listed { const wchar_t* image; DWORD pid, session; };
std::vector<Listed> listed;
std::size_t listed_next = 0;
BOOL WINAPI ProbeSession(DWORD pid, DWORD* session) {
  *session = actual_session;
  for (const auto& process : listed) if (process.pid == pid) *session = process.session;
  // Of a process that has ended or cannot be opened.
  if (*session == MAXDWORD) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
  return TRUE;
}
HANDLE WINAPI ProbeSnapshot(DWORD, DWORD) { listed_next = 0; return reinterpret_cast<HANDLE>(20); }
BOOL WINAPI ProbeNext(HANDLE, PROCESSENTRY32W* entry) {
  if (listed_next == listed.size()) { SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
  wcscpy_s(entry->szExeFile, listed[listed_next].image);
  entry->th32ProcessID = listed[listed_next++].pid;
  return TRUE;
}
DWORD WINAPI ProbeWait(HANDLE, DWORD timeout) {
  invalid_access |= timeout != 0;
  if (wait_state == WAIT_FAILED) SetLastError(ERROR_ACCESS_DENIED);
  return wait_state;
}
BOOL WINAPI ProbeClose(HANDLE) { ++closed; return TRUE; }
void Reset() {
  open_error = query_error = ERROR_SUCCESS; wait_state = WAIT_TIMEOUT;
  actual_pid = 123; actual_session = 7; actual_created = 456;
  opened = closed = 0; invalid_access = false;
}
}
#define OpenProcess ProbeOpen
#define GetProcessId ProbePid
#define GetProcessTimes ProbeTimes
#define ProcessIdToSessionId ProbeSession
#define WaitForSingleObject ProbeWait
#define CloseHandle ProbeClose
#define CreateToolhelp32Snapshot ProbeSnapshot
#define Process32FirstW ProbeNext
#define Process32NextW ProbeNext
#include "../runner/portable_service_lease_journal.h"
#undef OpenProcess
#undef GetProcessId
#undef GetProcessTimes
#undef ProcessIdToSessionId
#undef WaitForSingleObject
#undef CloseHandle
#undef CreateToolhelp32Snapshot
#undef Process32FirstW
#undef Process32NextW

int main() {
  using namespace fuzevpn_handoff;
  ProtectedLeaseJournal journal;
  const LeaseProcessIdentity original{123, 7, 456};
  DWORD error = ERROR_SUCCESS;
  unsigned passed = 0;
  const auto check = [&](LeaseProcessState expected, const char* message) {
    if (journal.ProcessState(original, &error) != expected || invalid_access || opened != 1 ||
        closed != (open_error ? 0u : 1u)) {
      std::cerr << "Portable journal identity: " << message << '\n'; return false;
    }
    ++passed; return true;
  };
  Reset(); if (!check(LeaseProcessState::alive, "same live PID/session/creation blocks recovery")) return 1;
  Reset(); wait_state = WAIT_OBJECT_0;
  if (!check(LeaseProcessState::dead, "signaled process proves exit")) return 1;
  Reset(); actual_created = 789;
  if (!check(LeaseProcessState::dead, "recycled PID is a different original process")) return 1;
  Reset(); actual_session = 8;
  if (!check(LeaseProcessState::dead, "recycled PID in another session is not adopted")) return 1;
  Reset(); open_error = ERROR_INVALID_PARAMETER;
  if (!check(LeaseProcessState::dead, "nonexistent PID proves absence")) return 1;
  Reset(); open_error = ERROR_ACCESS_DENIED;
  if (!check(LeaseProcessState::unknown, "access denied never proves absence")) return 1;
  Reset(); query_error = ERROR_ACCESS_DENIED;
  if (!check(LeaseProcessState::unknown, "creation time query failure is unknown")) return 1;
  Reset(); actual_pid = 0;
  if (!check(LeaseProcessState::unknown, "PID query failure is unknown")) return 1;
  Reset(); wait_state = WAIT_FAILED;
  if (!check(LeaseProcessState::unknown, "wait failure is unknown")) return 1;
  Reset();
  if (journal.ProcessState({}, &error) != LeaseProcessState::unknown || opened) return 1;
  ++passed;
  // AUDIT8516-305: the helper of this session, and what is not a helper or
  // cannot be seen, never stand for another session. This one is 7.
  Reset();
  for (const DWORD session : {DWORD{7}, DWORD{MAXDWORD}, DWORD{8}}) {
    listed = {{L"explorer.exe", 40, 8}, {L"fuzevpn-service.exe", 41, 0}, {L"FuzeVPN-Runtime.exe", 42, session}};
    if (journal.HelperInOtherSession() != (session == 8)) {
      std::cerr << "Portable journal identity: AUDIT8516-305 helper of session " << session << '\n'; return 1;
    }
    ++passed;
  }
  listed.clear();
  LeaseRecord record;
  record.token = std::string(32, 'a'); record.command = L"service";
  record.helper = record.parent = record.service = original;
  record.service.session = 0;
  if (!lease_journal_detail::ValidRecord(record)) return 1;
  ++passed;
  // AUDIT8516-369: a helper that predates this answer still reads the request.
  record.engine = record.parent;
  if (!lease_journal_detail::ValidRecord(record) || !RefusedForAnotherAccount(record)) return 1;
  record.engine = {};
  if (RefusedForAnotherAccount(record) || DeferredByService(record)) return 1;
  ++passed;
  // AUDIT8516-381: so does the answer of a service in its driver check, which
  // is not a refusal.
  record.parent.pid = original.pid + 1;
  record.engine = record.helper;
  if (!lease_journal_detail::ValidRecord(record) || !DeferredByService(record) ||
      RefusedForAnotherAccount(record)) {
    std::cerr << "Portable journal identity: AUDIT8516-381 a service that cannot decide yet\n"; return 1;
  }
  record.engine = record.parent;
  if (DeferredByService(record) || !RefusedForAnotherAccount(record)) return 1;
  record.parent = original;
  record.engine = {};
  ++passed;
  record.phase = LeasePhase::engine;
  if (lease_journal_detail::ValidRecord(record)) return 1;
  ++passed;
  record.engine = original;
  if (!lease_journal_detail::ValidRecord(record)) return 1;
  ++passed;
  std::cout << passed << " portable journal identity/record cases passed; synthetic process APIs only.\n";
  return 0;
}
