// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_BROKER_PIPE_LISTENER_H_
#define RUNNER_BROKER_PIPE_LISTENER_H_

#include <windows.h>

#include <algorithm>

namespace fuzevpn_ipc {

// A failed listen (typically ERROR_NO_DATA: a client opened and closed the
// instance before ConnectNamedPipe) is retried after this back-off. It doubles
// on consecutive failures: a client racing open/close can never make the
// listener spin, and a legitimate client is still served promptly.
constexpr DWORD kListenRetryInitialMs = 25;
constexpr DWORD kListenRetryMaximumMs = 1000;

enum class ListenResult {
  connected,  // A client is connected: serve it, then call Recycle().
  stopped,    // The stop handle was signalled. The listen is left armed.
  woken,      // The wake handle was signalled. The listen is left armed.
  timeout,    // The caller's timeout elapsed. The listen is left armed.
  retry,      // A failed listen was released and re-armed after a back-off.
};

struct PipeListenerWin32Api {
  static HANDLE NewEvent() { return CreateEventW(nullptr, TRUE, FALSE, nullptr); }
  static void ClearEvent(HANDLE event) { ResetEvent(event); }
  static void CloseEvent(HANDLE event) { CloseHandle(event); }
  static BOOL Connect(HANDLE pipe, OVERLAPPED* operation) {
    return ConnectNamedPipe(pipe, operation);
  }
  static BOOL Disconnect(HANDLE pipe) { return DisconnectNamedPipe(pipe); }
  static BOOL Result(HANDLE pipe, OVERLAPPED* operation, DWORD* transferred, BOOL wait) {
    return GetOverlappedResult(pipe, operation, transferred, wait);
  }
  static void Cancel(HANDLE pipe, OVERLAPPED* operation) { CancelIoEx(pipe, operation); }
  static DWORD Wait(DWORD count, const HANDLE* handles, DWORD milliseconds) {
    return WaitForMultipleObjects(count, handles, FALSE, milliseconds);
  }
  static void Sleep(DWORD milliseconds) { ::Sleep(milliseconds); }
};

// Owns the overlapped ConnectNamedPipe of one server pipe instance. The listen
// is armed as soon as the instance exists, before its name is published, and
// re-armed immediately after each client: no window remains in which a client
// can reach an instance that nobody listens on. Every listen failure releases
// the instance with DisconnectNamedPipe before listening again.
template <typename Api = PipeListenerWin32Api>
class PipeListener final {
 public:
  PipeListener() = default;
  ~PipeListener() {
    Detach();
    if (event_ != nullptr) Api::CloseEvent(event_);
  }
  PipeListener(const PipeListener&) = delete;
  PipeListener& operator=(const PipeListener&) = delete;

  // Arms the first listen on a newly created instance. False only when the
  // completion event cannot be created; a failed listen is recovered by Wait.
  bool Arm(HANDLE pipe) {
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE) {
      SetLastError(ERROR_INVALID_HANDLE);
      return false;
    }
    if (event_ == nullptr) {
      event_ = Api::NewEvent();
      if (event_ == nullptr) return false;
    }
    Detach();
    pipe_ = pipe;
    failures_ = 0;
    Listen();
    return true;
  }

  // Drops the client just served (or rejected) and listens again at once.
  void Recycle() {
    if (pipe_ == INVALID_HANDLE_VALUE) return;
    Drain();
    Api::Disconnect(pipe_);
    Listen();
  }

  // Cancels a pending listen and waits for Windows to release the OVERLAPPED.
  // Call before the pipe handle is closed.
  void Detach() {
    Drain();
    pipe_ = INVALID_HANDLE_VALUE;
    state_ = State::idle;
  }

  ListenResult Wait(HANDLE stop, HANDLE wake, DWORD timeout_ms = INFINITE) {
    if (pipe_ == INVALID_HANDLE_VALUE) {
      SetLastError(ERROR_INVALID_HANDLE);
      return ListenResult::stopped;
    }
    if (state_ == State::idle) Listen();
    if (state_ == State::connected) {
      failures_ = 0;
      return ListenResult::connected;
    }
    HANDLE handles[3]{};
    DWORD count = 0;
    if (state_ == State::pending) handles[count++] = event_;
    const DWORD stop_index = count;
    if (stop != nullptr) handles[count++] = stop;
    const DWORD wake_index = count;
    if (wake != nullptr) handles[count++] = wake;

    if (state_ == State::failed) {
      // The instance holds a client that is already gone, or Windows refused
      // the listen. Release it before any new listen and never retry hot.
      Api::Disconnect(pipe_);
      const unsigned exponent = failures_ < 6 ? failures_ : 6;
      ++failures_;
      const DWORD backoff = (std::min)(kListenRetryInitialMs << exponent,
                                       kListenRetryMaximumMs);
      const DWORD delay = (std::min)(backoff, timeout_ms);
      last_backoff_ = delay;
      DWORD waited = WAIT_TIMEOUT;
      if (count == 0) Api::Sleep(delay);
      else waited = Api::Wait(count, handles, delay);
      if (stop != nullptr && waited == WAIT_OBJECT_0 + stop_index) return ListenResult::stopped;
      Listen();
      if (wake != nullptr && waited == WAIT_OBJECT_0 + wake_index) return ListenResult::woken;
      if (state_ == State::connected) {
        failures_ = 0;
        return ListenResult::connected;
      }
      return delay >= timeout_ms && timeout_ms != INFINITE ? ListenResult::timeout
                                                          : ListenResult::retry;
    }

    const DWORD waited = Api::Wait(count, handles, timeout_ms);
    if (waited == WAIT_OBJECT_0) {
      DWORD transferred = 0;
      if (Api::Result(pipe_, &operation_, &transferred, FALSE)) {
        state_ = State::connected;
        failures_ = 0;
        return ListenResult::connected;
      }
      error_ = GetLastError();
      state_ = State::failed;
      return ListenResult::retry;
    }
    if (stop != nullptr && waited == WAIT_OBJECT_0 + stop_index) return ListenResult::stopped;
    if (wake != nullptr && waited == WAIT_OBJECT_0 + wake_index) return ListenResult::woken;
    if (waited == WAIT_TIMEOUT) return ListenResult::timeout;
    // WAIT_FAILED: retire this listen; the next Wait releases and backs off.
    error_ = GetLastError();
    Drain();
    state_ = State::failed;
    return ListenResult::retry;
  }

  bool armed() const { return state_ == State::pending || state_ == State::connected; }
  bool connected() const { return state_ == State::connected; }
  DWORD last_error() const { return error_; }
  unsigned consecutive_failures() const { return failures_; }
  DWORD last_backoff() const { return last_backoff_; }

 private:
  enum class State { idle, pending, connected, failed };

  void Listen() {
    operation_ = OVERLAPPED{};
    operation_.hEvent = event_;
    Api::ClearEvent(event_);
    if (Api::Connect(pipe_, &operation_)) {
      state_ = State::connected;
      return;
    }
    const DWORD error = GetLastError();
    if (error == ERROR_IO_PENDING) {
      state_ = State::pending;
    } else if (error == ERROR_PIPE_CONNECTED) {
      state_ = State::connected;
    } else {
      // ERROR_NO_DATA and every other refusal: Wait releases the instance.
      error_ = error;
      state_ = State::failed;
    }
  }

  void Drain() {
    if (state_ != State::pending || pipe_ == INVALID_HANDLE_VALUE) return;
    Api::Cancel(pipe_, &operation_);
    DWORD transferred = 0;
    // Bounded by Windows: a cancelled listen completes promptly.
    Api::Result(pipe_, &operation_, &transferred, TRUE);
    state_ = State::idle;
  }

  HANDLE pipe_ = INVALID_HANDLE_VALUE;
  HANDLE event_ = nullptr;
  OVERLAPPED operation_{};
  State state_ = State::idle;
  DWORD error_ = ERROR_SUCCESS;
  unsigned failures_ = 0;
  DWORD last_backoff_ = 0;
};

}  // namespace fuzevpn_ipc
#endif  // RUNNER_BROKER_PIPE_LISTENER_H_
