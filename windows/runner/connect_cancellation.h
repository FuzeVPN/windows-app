// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_CONNECT_CANCELLATION_H_
#define RUNNER_CONNECT_CANCELLATION_H_

#include <windows.h>

#include <atomic>

// Cooperative cancellation of the connect request the privileged runtime is
// dispatching. The broker arms one token per cancellable request (connect,
// importAndConnect, reconnect) and its cancellation channel requests it on
// behalf of the account that owns that request. Engines poll it in their
// bounded waits and then fail the attempt exactly as a timeout would: the
// fail-closed policy prepared for the attempt is retained until the explicit
// Disconnect that follows, so a cancellation never opens a leak.
namespace fuzevpn_cancel {

class ConnectCancellation final {
 public:
  static ConnectCancellation& Instance() {
    static ConnectCancellation instance;
    return instance;
  }
  // Broker only: one cancellable request starts or ends.
  void Begin() {
    requested_.store(false);
    if (event_ != nullptr) ResetEvent(event_);
    in_flight_.store(true);
  }
  void End() {
    in_flight_.store(false);
    requested_.store(false);
    if (event_ != nullptr) ResetEvent(event_);
  }
  // True when a cancellable request was in flight and is now cancelled.
  bool Request() {
    if (!in_flight_.load()) return false;
    requested_.store(true);
    if (event_ != nullptr) SetEvent(event_);
    return true;
  }
  bool InFlight() const { return in_flight_.load(); }
  bool Requested() const { return requested_.load(); }
  // Replaces Sleep() in an engine wait. False, at once, when cancelled.
  bool WaitUnlessCancelled(DWORD milliseconds) {
    if (requested_.load()) return false;
    if (event_ == nullptr) {
      Sleep(milliseconds);
    } else if (WaitForSingleObject(event_, milliseconds) == WAIT_OBJECT_0) {
      return false;
    }
    return !requested_.load();
  }

 private:
  ConnectCancellation() : event_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
  ~ConnectCancellation() {
    if (event_ != nullptr) CloseHandle(event_);
  }
  ConnectCancellation(const ConnectCancellation&) = delete;
  ConnectCancellation& operator=(const ConnectCancellation&) = delete;

  HANDLE event_ = nullptr;
  std::atomic<bool> in_flight_{false};
  std::atomic<bool> requested_{false};
};

// Engine entry points.
inline bool ConnectCancellationRequested() {
  return ConnectCancellation::Instance().Requested();
}
inline bool WaitUnlessConnectCancelled(DWORD milliseconds) {
  return ConnectCancellation::Instance().WaitUnlessCancelled(milliseconds);
}

}  // namespace fuzevpn_cancel
#endif  // RUNNER_CONNECT_CANCELLATION_H_
