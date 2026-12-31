// SPDX-License-Identifier: MPL-2.0
// Isolated tests of the service request boundary: pipe listening (audit M5),
// shared-PC logoff policy (M6), server authorization (M4) and connect
// cancellation (L-Cancel). Only private local test pipes and in-memory BCrypt
// keys are created: no service, VPN, WFP, registry or network access.
#include <windows.h>
#include <bcrypt.h>

#include "broker_pipe_listener.h"
#include "broker_pipe_server.h"
#include "connect_cancellation.h"
#include "server_authorization.h"
#include "profile_access.h"
#include "service_session_policy.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
int failures = 0;
void Check(bool condition, const char* message) {
  if (!condition) {
    ++failures;
    std::cerr << "FAIL: " << message << " (Windows " << GetLastError() << ")\n";
  }
}

// ---------------------------------------------------------------- M5 ----
// Simulated ConnectNamedPipe that keeps failing like a client which opened
// and closed the instance before the listen.
struct RefusingApi {
  static inline unsigned connects = 0, disconnects = 0, sleeps = 0;
  static inline std::vector<DWORD> delays;
  static inline DWORD connect_error = ERROR_NO_DATA;
  static inline unsigned succeed_after = ~0u;
  static void Reset() {
    connects = disconnects = sleeps = 0;
    delays.clear();
    connect_error = ERROR_NO_DATA;
    succeed_after = ~0u;
  }
  static HANDLE NewEvent() { return CreateEventW(nullptr, TRUE, FALSE, nullptr); }
  static void ClearEvent(HANDLE event) { ResetEvent(event); }
  static void CloseEvent(HANDLE event) { CloseHandle(event); }
  static BOOL Connect(HANDLE, OVERLAPPED*) {
    ++connects;
    if (connects > succeed_after) { SetLastError(ERROR_PIPE_CONNECTED); return FALSE; }
    SetLastError(connect_error);
    return FALSE;
  }
  static BOOL Disconnect(HANDLE) { ++disconnects; return TRUE; }
  static BOOL Result(HANDLE, OVERLAPPED*, DWORD*, BOOL) { return FALSE; }
  static void Cancel(HANDLE, OVERLAPPED*) {}
  static DWORD Wait(DWORD, const HANDLE*, DWORD milliseconds) {
    delays.push_back(milliseconds);
    return WAIT_TIMEOUT;
  }
  static void Sleep(DWORD milliseconds) { ++sleeps; delays.push_back(milliseconds); }
};

void TestListenerNeverSpins() {
  using Listener = fuzevpn_ipc::PipeListener<RefusingApi>;
  RefusingApi::Reset();
  HANDLE fake_pipe = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(901));
  {
    Listener listener;
    Check(listener.Arm(fake_pipe) && !listener.armed() &&
          listener.last_error() == ERROR_NO_DATA,
          "a listen that meets an already closed client is recognized as failed");
    const std::vector<DWORD> expected{25, 50, 100, 200, 400, 800, 1000, 1000};
    for (std::size_t index = 0; index < expected.size(); ++index) {
      Check(listener.Wait(nullptr, nullptr) == fuzevpn_ipc::ListenResult::retry,
            "a failed listen is retried, never reported as a client");
    }
    Check(RefusingApi::disconnects == expected.size() &&
          RefusingApi::connects == expected.size() + 1,
          "every failed listen releases the instance with DisconnectNamedPipe before listening again");
    Check(RefusingApi::delays == expected,
          "consecutive failures back off exponentially up to one second: no hot loop");
    RefusingApi::succeed_after = RefusingApi::connects;
    Check(listener.Wait(nullptr, nullptr) == fuzevpn_ipc::ListenResult::connected &&
          listener.consecutive_failures() == 0,
          "the listener recovers as soon as a client really connects");
  }
  RefusingApi::Reset();
  RefusingApi::connect_error = ERROR_INVALID_HANDLE;
  {
    Listener listener;
    listener.Arm(fake_pipe);
    for (int index = 0; index < 20; ++index) listener.Wait(nullptr, nullptr, 50);
    Check(RefusingApi::delays.size() == 20 && RefusingApi::delays.back() == 50,
          "a persistently broken instance waits at least the caller's timeout per attempt");
  }
}

// Real Windows pipe: the exact M5 race, reproduced deterministically.
void TestListenerRealPipe() {
  const std::wstring name = L"\\\\.\\pipe\\FuzeBrokerListenerTest-" +
      std::to_wstring(GetCurrentProcessId());
  HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX |
      FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 256, 256, 0, nullptr);
  Check(server != INVALID_HANDLE_VALUE, "create a private test pipe");
  if (server == INVALID_HANDLE_VALUE) return;
  // Open and close before any listen, as the audit's standard-user attacker did.
  HANDLE early = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                             OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
  Check(early != INVALID_HANDLE_VALUE, "a client reaches the instance before the listen");
  if (early != INVALID_HANDLE_VALUE) CloseHandle(early);

  HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  fuzevpn_ipc::PipeListener<> listener;
  Check(listener.Arm(server), "arm the listen");
  Check(!listener.armed() && listener.last_error() == ERROR_NO_DATA,
        "Windows reports the audit's ERROR_NO_DATA for a client gone before the listen");
  const ULONGLONG started = GetTickCount64();
  auto result = listener.Wait(stop, nullptr, 5000);
  if (result == fuzevpn_ipc::ListenResult::connected) {
    // Windows reported the vanished client as connected: it is dropped.
    listener.Recycle();
    result = listener.Wait(stop, nullptr, 100);
  }
  Check(result == fuzevpn_ipc::ListenResult::retry || result == fuzevpn_ipc::ListenResult::timeout,
        "the vanished client is released instead of looping on ERROR_NO_DATA");
  Check(GetTickCount64() - started < 3000, "recovery takes one short back-off");

  // The instance listens again: a legitimate client is served.
  std::thread client_thread([&name] {
    Sleep(50);
    HANDLE client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    if (client == INVALID_HANDLE_VALUE) return;
    const char byte = 42;
    DWORD written = 0;
    WriteFile(client, &byte, 1, &written, nullptr);
    Sleep(100);
    CloseHandle(client);
  });
  bool served = false;
  for (int attempt = 0; attempt < 10 && !served; ++attempt) {
    result = listener.Wait(stop, nullptr, 2000);
    served = result == fuzevpn_ipc::ListenResult::connected;
  }
  Check(served && listener.connected(), "a legitimate client connects after the race");
  char received = 0;
  DWORD read = 0;
  OVERLAPPED operation{};
  operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  const bool got = (ReadFile(server, &received, 1, &read, &operation) ||
                    (GetLastError() == ERROR_IO_PENDING &&
                     GetOverlappedResult(server, &operation, &read, TRUE))) && read == 1;
  CloseHandle(operation.hEvent);
  Check(got && received == 42, "the served client exchanges data");
  client_thread.join();
  listener.Recycle();
  Check(listener.armed(), "the listen is re-armed immediately after a client");
  Check(listener.Wait(stop, nullptr, 50) == fuzevpn_ipc::ListenResult::timeout,
        "an idle armed listener honours the caller's timeout");
  SetEvent(stop);
  Check(listener.Wait(stop, nullptr) == fuzevpn_ipc::ListenResult::stopped,
        "the stop event ends the wait at once");
  listener.Detach();
  CloseHandle(stop);
  CloseHandle(server);
}

// ------------------------------------------------- L-PipeSingleThread ----
// Real Windows pipe with several instances served concurrently: a client
// that connects and stays silent never delays another client, and the
// number of instances bounds how many clients are served at once.
HANDLE OpenInstance(const std::wstring& name) {
  return CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                     OPEN_EXISTING, 0, nullptr);
}

void TestConcurrentInstancesRealPipe() {
  const std::wstring name = L"\\\\.\\pipe\\FuzeBrokerInstancesTest-" +
      std::to_wstring(GetCurrentProcessId());
  constexpr DWORD kInstances = 2;
  constexpr DWORD kHandlerReadTimeoutMs = 4000;
  std::vector<HANDLE> instances;
  fuzevpn_ipc::PipeInstanceWorkers<> workers;
  bool armed = true;
  for (DWORD index = 0; index < kInstances; ++index) {
    const HANDLE instance = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX |
        FILE_FLAG_OVERLAPPED | (index == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, kInstances, 256, 256, 0,
        nullptr);
    Check(instance != INVALID_HANDLE_VALUE, "create a private multi-instance test pipe");
    if (instance == INVALID_HANDLE_VALUE) continue;
    instances.push_back(instance);
    armed &= workers.Arm(instance);
  }
  Check(armed && instances.size() == kInstances, "every instance is armed before serving");
  std::atomic<unsigned> served{0};
  // Echo one byte with bounded reads, as the service bounds a request read,
  // then hold the instance until the client closes (the service's ack read).
  Check(workers.Start([&served](HANDLE pipe, HANDLE stop) {
          OVERLAPPED operation{};
          operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
          auto read_byte = [&](char* byte) {
            DWORD transferred = 0;
            ResetEvent(operation.hEvent);
            bool got = ReadFile(pipe, byte, 1, &transferred, &operation) != FALSE;
            if (!got && GetLastError() == ERROR_IO_PENDING) {
              const HANDLE waits[] = {operation.hEvent, stop};
              const DWORD waited =
                  WaitForMultipleObjects(2, waits, FALSE, kHandlerReadTimeoutMs);
              if (waited != WAIT_OBJECT_0) CancelIoEx(pipe, &operation);
              got = GetOverlappedResult(pipe, &operation, &transferred, TRUE) != FALSE;
            }
            return got && transferred == 1;
          };
          char byte = 0;
          if (read_byte(&byte)) {
            DWORD transferred = 0;
            ResetEvent(operation.hEvent);
            if (!WriteFile(pipe, &byte, 1, &transferred, &operation) &&
                GetLastError() == ERROR_IO_PENDING)
              GetOverlappedResult(pipe, &operation, &transferred, TRUE);
            ++served;
            char ignored = 0;
            read_byte(&ignored);  // Ends when the client closes, stops or times out.
          }
          CloseHandle(operation.hEvent);
        }), "serve the instances on their own threads");

  HANDLE silent = OpenInstance(name);
  Check(silent != INVALID_HANDLE_VALUE, "a client connects and then stays silent");
  Sleep(100);
  const ULONGLONG started = GetTickCount64();
  HANDLE active = OpenInstance(name);
  char reply = 0;
  DWORD transferred = 0;
  const char request = 7;
  Check(active != INVALID_HANDLE_VALUE &&
        WriteFile(active, &request, 1, &transferred, nullptr) &&
        ReadFile(active, &reply, 1, &transferred, nullptr) && reply == request,
        "another client is served while the silent client holds its instance");
  Check(GetTickCount64() - started < kHandlerReadTimeoutMs / 2,
        "the silent client does not delay it (no serialized instance)");
  // Both instances busy: the next client is refused at once, never queued
  // without bound behind them.
  HANDLE third = OpenInstance(name);
  Check(third == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY,
        "the instance count bounds concurrent clients");
  if (third != INVALID_HANDLE_VALUE) CloseHandle(third);
  if (active != INVALID_HANDLE_VALUE) CloseHandle(active);
  // The served instance is recycled for the next client.
  HANDLE next = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 100 && next == INVALID_HANDLE_VALUE; ++attempt) {
    next = OpenInstance(name);
    if (next == INVALID_HANDLE_VALUE) Sleep(10);
  }
  Check(next != INVALID_HANDLE_VALUE &&
        WriteFile(next, &request, 1, &transferred, nullptr) &&
        ReadFile(next, &reply, 1, &transferred, nullptr) && reply == request,
        "a served instance listens again for the next client");
  if (next != INVALID_HANDLE_VALUE) CloseHandle(next);

  const ULONGLONG stopping = GetTickCount64();
  workers.Detach();
  Check(GetTickCount64() - stopping < 2000,
        "stopping cancels a silent client's pending read at once");
  Check(served.load() == 2, "only the two complete exchanges were served");
  if (silent != INVALID_HANDLE_VALUE) CloseHandle(silent);
  for (const HANDLE instance : instances) CloseHandle(instance);

  fuzevpn_ipc::PipeInstanceWorkers<> empty;
  Check(!empty.Start([](HANDLE, HANDLE) {}), "a server without an armed instance never starts");
}

// ---------------------------------------------------------------- M6 ----
void TestSessionPolicy() {
  using fuzevpn_session::LogoffAction;
  using fuzevpn_session::OwnerPresence;
  Check(fuzevpn_session::DecideOwnerLogoff(false, OwnerPresence::absent) == LogoffAction::none &&
        fuzevpn_session::DecideOwnerLogoff(true, OwnerPresence::present) == LogoffAction::none &&
        fuzevpn_session::DecideOwnerLogoff(true, OwnerPresence::absent) == LogoffAction::none &&
        fuzevpn_session::DecideOwnerLogoff(false, OwnerPresence::replaced) == LogoffAction::none &&
        fuzevpn_session::DecideOwnerLogoff(true, OwnerPresence::replaced) == LogoffAction::release &&
        fuzevpn_session::DecideOwnerLogoff(true, OwnerPresence::unknown) == LogoffAction::retry,
        "only an absent owner replaced by another account is released; unknown is retried");

  fuzevpn_session::LogoffQueue queue;
  std::vector<DWORD> logged_off;
  Check(queue.NextTimeout(1000) == INFINITE && !queue.TakeDue(1000, &logged_off),
        "an empty queue never wakes the worker");
  queue.Logoff(3, 1000);
  Check(queue.NextTimeout(1000) == fuzevpn_session::kOwnerLogoffGraceMs &&
        !queue.TakeDue(1000 + fuzevpn_session::kOwnerLogoffGraceMs - 1, &logged_off),
        "a logoff waits for its grace");
  Check(queue.TakeDue(1000 + fuzevpn_session::kOwnerLogoffGraceMs, &logged_off) &&
        logged_off == std::vector<DWORD>{3} && queue.NextTimeout(0) == INFINITE,
        "the elapsed logoff is decided once, with its session excluded");
  queue.Logoff(4, 0);
  queue.Logon(4, 100);
  Check(queue.NextTimeout(100) == fuzevpn_session::kLogonCheckDelayMs &&
        queue.TakeDue(100 + fuzevpn_session::kLogonCheckDelayMs, &logged_off) &&
        logged_off == std::vector<DWORD>{3},
        "a new logon in that session replaces the release by a short check of who logged on");
  queue.Logoff(8, 1000);
  queue.Suspend();
  queue.Logoff(9, 1000);
  queue.Logon(10, 1000);
  queue.Retry(1000);
  Check(queue.NextTimeout(1000) == INFINITE && !queue.TakeDue(~0ULL / 2, &logged_off),
        "a suspend cancels pending releases and queues nothing while suspended");
  queue.Resume(1000);
  Check(queue.NextTimeout(1000) == fuzevpn_session::kLogonCheckDelayMs &&
            queue.TakeDue(1000 + fuzevpn_session::kLogonCheckDelayMs, &logged_off) &&
            logged_off == std::vector<DWORD>{3, 8} && queue.NextTimeout(1000) == INFINITE,
        "AUDIT8516-290 a resume replaces the cancelled releases by one check of who is there");
  queue.Logoff(11, 2000);
  Check(queue.TakeDue(2000 + fuzevpn_session::kOwnerLogoffGraceMs, &logged_off),
        "logoffs after a resume are queued again");
  // Unbiased 30 s elapsed, biased 1 h: the machine slept during the grace.
  queue.Logoff(12, 5000, 5000);
  const ULONGLONG woken = 5000 + fuzevpn_session::kOwnerLogoffGraceMs;
  Check(!queue.TakeDue(woken, &logged_off, woken + 3600000) &&
            queue.NextTimeout(woken) == fuzevpn_session::kLogonCheckDelayMs &&
            queue.TakeDue(woken + fuzevpn_session::kLogonCheckDelayMs, &logged_off,
                          woken + fuzevpn_session::kLogonCheckDelayMs + 3600000) &&
            queue.NextTimeout(0) == INFINITE,
        "AUDIT8516-290 a grace that spans a sleep is not decided: a new check follows the wake");
  queue.Logoff(12, 5000, 5000);
  Check(queue.TakeDue(5000 + fuzevpn_session::kOwnerLogoffGraceMs, &logged_off,
                      5000 + fuzevpn_session::kOwnerLogoffGraceMs +
                          fuzevpn_session::kSuspendToleranceMs),
        "ordinary clock jitter is not a sleep");
  const ULONGLONG unbiased = fuzevpn_session::UnbiasedMilliseconds();
  Sleep(20);
  Check(fuzevpn_session::UnbiasedMilliseconds() >= unbiased + 15,
        "the unbiased clock advances in milliseconds");
  queue.Logoff(5, 0);
  queue.Shutdown();
  queue.Logoff(6, 0);
  queue.Retry(0);
  Check(!queue.TakeDue(~0ULL / 2, &logged_off) && queue.NextTimeout(0) == INFINITE,
        "a shutdown cancels and refuses every release: the boot policy is kept");
  queue.Resume(0);
  Check(queue.NextTimeout(0) == INFINITE, "a resume during a shutdown checks nobody");
  queue.Clear();
  queue.Retry(10);
  Check(queue.NextTimeout(10) == fuzevpn_session::kOwnerPresenceRetryMs,
        "an unknown presence is checked again later");
  queue.Check(10);
  queue.Retry(10);
  Check(queue.NextTimeout(10) == fuzevpn_session::kLogonCheckDelayMs,
        "a retry never postpones the check of an account that has just come back");
  queue.Clear();
  queue.Logoff(3, 10);
  queue.Check(10);
  Check(queue.TakeDue(10 + fuzevpn_session::kLogonCheckDelayMs, &logged_off) &&
            logged_off == std::vector<DWORD>{3} &&
            queue.NextTimeout(10) == fuzevpn_session::kOwnerLogoffGraceMs,
        "a check keeps the pending logoff, its session excluded");
  queue.Shutdown();
  queue.Check(10);
  Check(queue.NextTimeout(10) == INFINITE, "a shutdown refuses the check of a session too");

  using fuzevpn_session::SessionUser;
  const std::string owner = "S-1-5-21-1-2-3-1001";
  const std::vector<SessionUser> sessions{
      {0, false, ""}, {1, false, "S-1-5-21-1-2-3-1002"}, {2, false, owner}};
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, sessions, {}) == OwnerPresence::present,
        "another live session of the owner keeps it present");
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, sessions, {2}) == OwnerPresence::absent,
        "AUDIT8516-105 a session another account merely left open does not replace the owner");
  const std::vector<SessionUser> occupied{
      {1, false, "S-1-5-21-1-2-3-1002", true}, {2, false, owner}, {3, false, "", true}};
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, occupied, {}) == OwnerPresence::present &&
            fuzevpn_session::EvaluateOwnerPresence(owner, true, occupied, {2}) == OwnerPresence::replaced,
        "AUDIT8516-105 the session that logged off does not count: the other active account replaces it");
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, occupied, {1, 2}) == OwnerPresence::absent,
        "AUDIT8516-105 once every account has logged off, as in a shutdown, nobody replaces the owner");
  // The UI runs in the session of account 1002 with the owner's credentials.
  const std::string host = "S-1-5-21-1-2-3-1002";
  const std::vector<SessionUser> hosted{
      {1, false, host, true}, {3, false, "S-1-5-21-1-2-3-1003", true}};
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, hosted, {}, host) == OwnerPresence::present,
        "AUDIT8516-294 an owner is present in the session of another account that shows its window");
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, hosted, {1}, host) == OwnerPresence::replaced &&
            fuzevpn_session::EvaluateOwnerPresence(owner, true, hosted, {1, 3}, host) == OwnerPresence::absent &&
            fuzevpn_session::EvaluateOwnerPresence(owner, true, hosted, {}) == OwnerPresence::replaced,
        "once that session is closed, the owner has left like any other");
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, false, sessions, {}) == OwnerPresence::unknown,
        "a failed enumeration is unknown");
  const std::vector<SessionUser> uncertain{
      {1, true, ""}, {2, false, ""}, {3, false, "S-1-5-21-1-2-3-1002", true}};
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, uncertain, {}) == OwnerPresence::unknown,
        "a session whose user cannot be read is never assumed to be someone else");
  Check(fuzevpn_session::EvaluateOwnerPresence(owner, true, {{2, false, ""}}, {}) ==
            OwnerPresence::absent, "an empty session holds nobody");
}

// AUDIT8516-122: no account keeps the engine waiting for its own profile.
void TestBoundedProfileAccess() {
  // Never destroyed, like the production ones: a stuck work may outlive it.
  auto& access = *new fuzevpn::BoundedProfileAccess(500);
  std::atomic<int> completed{0};
  Check(access.Run("a", [&] { ++completed; }) && completed == 1, "ordinary work completes");
  Check(!access.Run("a", [] { throw std::runtime_error("work"); }) &&
            access.Run("a", [&] { ++completed; }) && completed == 2,
        "work that throws fails alone");

  // Waiting for an event is no file operation: Windows cannot cancel it.
  static HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  static std::atomic<int> abandoned{-1};
  ULONGLONG started = GetTickCount64();
  Check(!fuzevpn::BoundedProfileAccess::Abandoned() &&
            !access.Run("a", [] {
              WaitForSingleObject(release, 10000);
              abandoned = fuzevpn::BoundedProfileAccess::Abandoned() ? 1 : 0;
            }) && GetTickCount64() - started < 3000,
        "AUDIT8516-122 work that never ends is given up");
  started = GetTickCount64();
  Check(!access.Run("a", [&] { ++completed; }) && completed == 2 && GetTickCount64() - started < 200,
        "AUDIT8516-122 nothing more is started for that account while its work is stuck");
  Check(access.Run("b", [&] { ++completed; }) && completed == 3,
        "AUDIT8516-122 another account is served meanwhile");
  SetEvent(release);
  bool served = false;
  for (int waited = 0; waited < 200 && !served; ++waited) {
    served = access.Run("a", [&] { ++completed; });
    if (!served) Sleep(10);
  }
  Check(served && abandoned == 1, "the account is served again once its stuck work has ended");

  // A server end that nobody writes to: a synchronous read Windows can cancel.
  const std::wstring name = L"\\\\.\\pipe\\FuzeProfileAccessTest-" + std::to_wstring(GetCurrentProcessId());
  HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 64, 64, 0, nullptr);
  HANDLE client = CreateFileW(name.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
  Check(server != INVALID_HANDLE_VALUE && client != INVALID_HANDLE_VALUE, "create a silent peer");
  DWORD error = ERROR_SUCCESS;
  const auto read = [client, &error] {
    char byte = 0;
    DWORD size = 0;
    if (!ReadFile(client, &byte, 1, &size, nullptr)) error = GetLastError();
  };
  Check(access.Run("c", read) && error == ERROR_OPERATION_ABORTED,
        "AUDIT8516-122 a blocked file operation is cancelled and reports its failure");
  started = GetTickCount64();
  Check(access.Run("c", read) && GetTickCount64() - started < 400,
        "AUDIT8516-122 an account known to be slow no longer obtains the full delay");
  if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
  if (server != INVALID_HANDLE_VALUE) CloseHandle(server);
}

// A computer whose processors are all busy, reduced to one: this program keeps
// a single processor and shares it with a thread that never waits.
void TestProfileAccessOnBusyProcessor() {
  DWORD_PTR processors = 0, system = 0;
  Check(GetProcessAffinityMask(GetCurrentProcess(), &processors, &system) &&
            SetProcessAffinityMask(GetCurrentProcess(),
                                   DWORD_PTR{1} << GetCurrentProcessorNumber()),
        "keep a single processor");
  std::atomic<bool> stop{false};
  std::thread busy([&stop] { while (!stop) {} });
  auto& access = *new fuzevpn::BoundedProfileAccess(500);
  // Most accesses of a series, as another program may take this processor for a
  // moment. For a few seconds after a build, Windows also delays every thread of
  // the new program: the series is then repeated.
  int prompt = 0;
  for (const ULONGLONG end = GetTickCount64() + 15000; prompt < 8 && GetTickCount64() < end;) {
    prompt = 0;
    for (int count = 0; count < 15; ++count) {
      const auto started = std::chrono::steady_clock::now();
      if (access.Run("a", [] {}) &&
          std::chrono::steady_clock::now() - started < std::chrono::milliseconds(10)) ++prompt;
    }
  }
  stop = true;
  busy.join();
  SetProcessAffinityMask(GetCurrentProcess(), processors);
  Check(prompt >= 8, "an access to the profile does not wait for its turn on a busy processor");
}

// ---------------------------------------------------------------- M4 ----
std::string Base64(const std::vector<std::uint8_t>& bytes) {
  constexpr char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string text;
  for (std::size_t index = 0; index < bytes.size(); index += 3) {
    const std::uint32_t a = bytes[index];
    const std::uint32_t b = index + 1 < bytes.size() ? bytes[index + 1] : 0;
    const std::uint32_t c = index + 2 < bytes.size() ? bytes[index + 2] : 0;
    const std::uint32_t group = (a << 16) | (b << 8) | c;
    text.push_back(table[(group >> 18) & 63]);
    text.push_back(table[(group >> 12) & 63]);
    text.push_back(index + 1 < bytes.size() ? table[(group >> 6) & 63] : '=');
    text.push_back(index + 2 < bytes.size() ? table[group & 63] : '=');
  }
  return text;
}

struct TestSigner {
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_KEY_HANDLE key = nullptr;
  fuzevpn_authz::PinnedApiKey pinned{"test-2026", {}};
  TestSigner() {
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0 ||
        BCryptGenerateKeyPair(algorithm, &key, 256, 0) < 0 ||
        BCryptFinalizeKeyPair(key, 0) < 0) return;
    std::array<std::uint8_t, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
    ULONG size = 0;
    if (BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(),
                        static_cast<ULONG>(blob.size()), &size, 0) >= 0 && size == blob.size())
      std::copy(blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB), blob.end(), pinned.public_key.begin());
  }
  ~TestSigner() {
    if (key != nullptr) BCryptDestroyKey(key);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
  }
  std::string Sign(const std::string& payload) const {
    std::array<std::uint8_t, 32> digest{};
    BCRYPT_ALG_HANDLE hash = nullptr;
    BCryptOpenAlgorithmProvider(&hash, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    BCryptHash(hash, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(payload.data())),
               static_cast<ULONG>(payload.size()), digest.data(), 32);
    BCryptCloseAlgorithmProvider(hash, 0);
    std::vector<std::uint8_t> signature(64);
    ULONG size = 0;
    if (BCryptSignHash(key, nullptr, digest.data(), 32, signature.data(), 64, &size, 0) < 0)
      return {};
    return Base64(signature);
  }
};

fuzevpn_authz::ServerAuthorizationRequest WireGuardRequest() {
  fuzevpn_authz::ServerAuthorizationRequest request;
  request.protocol = fuzevpn_authz::Protocol::wireguard;
  request.endpoint = "198.51.100.10:51820";
  request.server_identity = std::string(43, 'A') + "=";
  request.client_binding = "device-1";
  request.addresses = {"10.10.0.2/32"};
  request.allowed_ips = {"0.0.0.0/0"};
  request.dns = {"10.10.0.1"};
  return request;
}

fuzevpn_authz::ServerAuthorizationRequest OpenVpnRequest() {
  fuzevpn_authz::ServerAuthorizationRequest request;
  request.protocol = fuzevpn_authz::Protocol::openvpn;
  request.endpoint = "198.51.100.7";
  request.server_identity = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
  request.server_name = "vpn-node-1";
  request.client_binding = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n";
  request.addresses = {"10.8.0.6/24"};
  request.dns = {"10.8.0.1"};
  return request;
}

void TestServerAuthorizationPolicy() {
  using fuzevpn_authz::AuthorizeServer;
  using fuzevpn_authz::Rejection;
  const fuzevpn_authz::Policy open_policy;
  Check(AuthorizeServer(WireGuardRequest(), open_policy) == Rejection::none,
        "a legitimate WireGuard configuration is accepted");
  Check(AuthorizeServer(OpenVpnRequest(), open_policy) == Rejection::none,
        "a legitimate historical OpenVPN activation without AllowedIPs is accepted");
  auto dual = OpenVpnRequest();
  dual.addresses = {"10.8.0.6/24", "fd00:0:0:1::6/128"};
  dual.allowed_ips = {"0.0.0.0/0", "::/0"};
  dual.dns = {"10.8.0.1", "fd00:0:0:1::1"};
  Check(AuthorizeServer(dual, open_policy) == Rejection::none,
        "a dual-stack full tunnel with in-tunnel resolvers is accepted");
  auto public_dns = WireGuardRequest();
  public_dns.dns = {"1.1.1.1"};
  public_dns.endpoint = "vpn.example.net:51820";
  Check(AuthorizeServer(public_dns, open_policy) == Rejection::none,
        "a public resolver reached through a full tunnel and a host-name endpoint are accepted");

  struct Case { void (*mutate)(fuzevpn_authz::ServerAuthorizationRequest*); Rejection expected; const char* what; };
  const Case cases[] = {
      {[](auto* r) { r->allowed_ips = {"0.0.0.0/1", "128.0.0.0/1"}; }, Rejection::partial_tunnel,
       "split AllowedIPs are refused"},
      {[](auto* r) { r->allowed_ips = {"203.0.113.0/24"}; }, Rejection::partial_tunnel,
       "a narrow AllowedIPs is refused"},
      {[](auto* r) { r->allowed_ips = {"::/0"}; }, Rejection::partial_tunnel,
       "an IPv6-only tunnel is refused"},
      {[](auto* r) { r->allowed_ips = {"0.0.0.0/0x"}; }, Rejection::invalid_tunnel,
       "a malformed AllowedIPs is refused"},
      {[](auto* r) { r->dns = {"2001:db8::53"}; }, Rejection::dns_outside_tunnel,
       "an IPv6 resolver outside an IPv4 tunnel is refused"},
      {[](auto* r) { r->dns = {"127.0.0.1"}; }, Rejection::hostile_dns, "a loopback resolver is refused"},
      {[](auto* r) { r->dns = {"169.254.169.254"}; }, Rejection::hostile_dns,
       "a link-local resolver is refused"},
      {[](auto* r) { r->dns = {"255.255.255.255"}; }, Rejection::hostile_dns,
       "a broadcast resolver is refused"},
      {[](auto* r) { r->dns = {}; }, Rejection::invalid_tunnel, "a missing resolver is refused"},
      {[](auto* r) { r->endpoint = "127.0.0.1:51820"; }, Rejection::hostile_endpoint,
       "a loopback endpoint is refused"},
      {[](auto* r) { r->endpoint = "[::1]:51820"; }, Rejection::hostile_endpoint,
       "an IPv6 loopback endpoint is refused"},
      {[](auto* r) { r->endpoint = "224.0.0.1:51820"; }, Rejection::hostile_endpoint,
       "a multicast endpoint is refused"},
      {[](auto* r) { r->endpoint = "[fe80::1]:51820"; }, Rejection::hostile_endpoint,
       "a link-local endpoint is refused"},
      {[](auto* r) { r->endpoint = "10.10.0.2:51820"; }, Rejection::hostile_endpoint,
       "the tunnel's own address is never its endpoint"},
      {[](auto* r) { r->endpoint = "localhost:51820"; }, Rejection::hostile_endpoint,
       "localhost is never an endpoint"},
      {[](auto* r) { r->addresses = {}; }, Rejection::invalid_tunnel, "a tunnel needs an address"},
      {[](auto* r) { r->addresses = {"fd00::2/128"}; }, Rejection::invalid_tunnel,
       "the first tunnel address is IPv4"},
  };
  for (const auto& item : cases) {
    auto request = WireGuardRequest();
    item.mutate(&request);
    Check(AuthorizeServer(request, open_policy) == item.expected, item.what);
  }
  Check(std::string(fuzevpn_authz::RejectionReason(Rejection::hostile_endpoint)) == "hostile_endpoint",
        "rejection reasons are fixed identifiers");

  // Dual-family resolver lists: tolerated while one resolver is carried, and
  // only the carried resolvers are handed to the engine.
  {
    auto mixed = WireGuardRequest();
    mixed.dns = {"10.10.0.1", "2001:db8::53", "9.9.9.9"};
    std::vector<std::string> carried;
    Check(AuthorizeServer(mixed, open_policy, &carried) == Rejection::none &&
              carried == std::vector<std::string>{"10.10.0.1", "9.9.9.9"},
          "an out-of-family resolver is dropped from an IPv4-only tunnel, not refused");
    mixed.dns = {"2001:db8::53", "fe80::1"};
    Check(AuthorizeServer(mixed, open_policy, &carried) == Rejection::hostile_dns,
          "a hostile resolver is refused whatever its family");
    auto dual_dns = OpenVpnRequest();
    dual_dns.addresses = {"10.8.0.6/24", "fd00:0:0:1::6/128"};
    dual_dns.dns = {"10.8.0.1", "2001:db8::53"};
    Check(AuthorizeServer(dual_dns, open_policy, &carried) == Rejection::none &&
              carried == dual_dns.dns,
          "a dual-stack tunnel keeps both resolver families");
  }

  // Attestation.
  TestSigner signer;
  fuzevpn_authz::Policy pinned;
  pinned.keys = &signer.pinned;
  pinned.key_count = 1;
  pinned.now_unix = 1800000000;
  auto signed_request = [&](fuzevpn_authz::ServerAuthorizationRequest request) {
    request.attestation_key_id = "test-2026";
    request.attestation_expires = "1800003600";
    request.attestation_signature = signer.Sign(fuzevpn_authz::CanonicalAttestationPayload(request));
    return request;
  };
  const auto attested = signed_request(WireGuardRequest());
  Check(!attested.attestation_signature.empty(), "sign a test attestation");
  Check(AuthorizeServer(attested, pinned) == Rejection::none,
        "a configuration signed by a pinned API key is accepted");
  Check(AuthorizeServer(signed_request(OpenVpnRequest()), pinned) == Rejection::none,
        "an OpenVPN activation is bound through its CA and client certificate digests");
  Check(AuthorizeServer(WireGuardRequest(), pinned) == Rejection::none,
        "while not required, an unsigned configuration is still accepted");
  auto tampered = attested;
  tampered.endpoint = "203.0.113.66:51820";
  Check(AuthorizeServer(tampered, pinned) == Rejection::attestation_invalid,
        "a signed configuration cannot be redirected to another server");
  tampered = attested;
  tampered.server_identity = std::string(42, 'B') + "A=";
  Check(AuthorizeServer(tampered, pinned) == Rejection::attestation_invalid,
        "a signed configuration cannot change the server key");
  tampered = attested;
  tampered.dns = {"10.10.0.53"};
  Check(AuthorizeServer(tampered, pinned) == Rejection::attestation_invalid,
        "a signed configuration cannot change the resolvers");
  auto ca_swap = signed_request(OpenVpnRequest());
  ca_swap.server_identity = "-----BEGIN CERTIFICATE-----\nMIIX\n-----END CERTIFICATE-----\n";
  Check(AuthorizeServer(ca_swap, pinned) == Rejection::attestation_invalid,
        "a signed OpenVPN activation cannot change its CA");
  auto expired = attested;
  pinned.now_unix = 1800003600;
  Check(AuthorizeServer(expired, pinned) == Rejection::attestation_expired,
        "an expired attestation is refused");
  pinned.now_unix = 1800000000;
  auto unknown = attested;
  unknown.attestation_key_id = "other";
  Check(AuthorizeServer(unknown, pinned) == Rejection::attestation_unknown_key,
        "an attestation from an unknown key is refused");
  auto malformed = attested;
  malformed.attestation_signature = "not base64!";
  Check(AuthorizeServer(malformed, pinned) == Rejection::attestation_malformed,
        "a malformed signature is refused");
  auto lifetime = WireGuardRequest();
  lifetime.attestation_key_id = "test-2026";
  lifetime.attestation_expires = "1899999999";
  lifetime.attestation_signature = signer.Sign(fuzevpn_authz::CanonicalAttestationPayload(lifetime));
  Check(AuthorizeServer(lifetime, pinned) == Rejection::attestation_malformed,
        "an attestation valid for months is refused");
  pinned.require_attestation = true;
  Check(AuthorizeServer(WireGuardRequest(), pinned) == Rejection::attestation_required &&
        AuthorizeServer(attested, pinned) == Rejection::none,
        "once required, only attested configurations are accepted (fail closed)");
  fuzevpn_authz::Policy required_without_key;
  required_without_key.require_attestation = true;
  required_without_key.now_unix = 1800000000;
  Check(AuthorizeServer(attested, required_without_key) == Rejection::attestation_unknown_key,
        "requiring attestation without a pinned key refuses everything rather than nothing");

  const auto production = fuzevpn_authz::ProductionPolicy();
  Check(!production.require_attestation && production.now_unix > 1700000000,
        "production does not yet require the attestation the API does not send");
  Check(AuthorizeServer(attested, production) == Rejection::none,
        "without a pinned production key an attestation is ignored, never trusted");

  auto golden = WireGuardRequest();
  golden.attestation_key_id = "k1";
  golden.attestation_expires = "1800003600";
  Check(fuzevpn_authz::CanonicalAttestationPayload(golden) ==
            "fuzevpn-server-authorization-v1\nprotocol=wireguard\nkey_id=k1\n"
            "expires=1800003600\nendpoint=198.51.100.10:51820\nserver_public_key=" +
            std::string(43, 'A') + "=\ndevice_id=device-1\naddresses=10.10.0.2/32\n"
            "allowed_ips=0.0.0.0/0\ndns=10.10.0.1\n",
        "the canonical payload is the documented backend contract");
}

// ----------------------------------------------------------- L-Cancel ----
void TestConnectCancellation() {
  auto& token = fuzevpn_cancel::ConnectCancellation::Instance();
  Check(!token.Request() && !fuzevpn_cancel::ConnectCancellationRequested(),
        "nothing is cancelled while no connect is in flight");
  token.Begin();
  Check(fuzevpn_cancel::WaitUnlessConnectCancelled(1), "an uncancelled wait completes normally");
  const ULONGLONG started = GetTickCount64();
  std::thread canceller([&token] { Sleep(50); token.Request(); });
  const bool completed = fuzevpn_cancel::WaitUnlessConnectCancelled(10000);
  canceller.join();
  Check(!completed && GetTickCount64() - started < 5000,
        "a cancellation interrupts an engine wait promptly");
  Check(fuzevpn_cancel::ConnectCancellationRequested() &&
        !fuzevpn_cancel::WaitUnlessConnectCancelled(10000),
        "once cancelled, every later wait returns at once");
  token.End();
  token.Begin();
  Check(!fuzevpn_cancel::ConnectCancellationRequested(),
        "a new connect never inherits an earlier cancellation");
  token.End();
}
}  // namespace

int main() {
  TestListenerNeverSpins();
  TestListenerRealPipe();
  TestConcurrentInstancesRealPipe();
  TestSessionPolicy();
  TestBoundedProfileAccess();
  TestProfileAccessOnBusyProcessor();
  TestServerAuthorizationPolicy();
  TestConnectCancellation();
  std::cout << (failures == 0 ? "PASS" : "FAIL")
            << ": broker pipe listening, concurrent instances, logoff release, server authorization, cancellation\n";
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
