// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_WIREGUARD_SERVICE_CONTROL_H_
#define RUNNER_WIREGUARD_SERVICE_CONTROL_H_

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsvc.h>

#include <algorithm>
#include <cstdint>

namespace fuzevpn {

// Upper bound for one stop of the tunnel service, including the time spent
// waiting for a start in progress to reach a stoppable state.
inline constexpr std::uint64_t kWireGuardServiceStopTimeoutMs = 20000;
// Failure cleanup of a connection attempt must always be able to wait for a
// START_PENDING tunnel service and then stop it. Candidate attempts therefore
// end this long before the connection deadline that also bounds the cleanup.
inline constexpr std::uint64_t kWireGuardCleanupReserveMs = 5000;
// A stop that SCM accepted but that has not taken effect is repeated at this
// pace. A stop that SCM refuses because the service is still starting is
// retried at every poll, so that it lands as soon as the service accepts it.
inline constexpr std::uint64_t kWireGuardStopRetryMs = 1000;

enum class WireGuardServiceStop { stopped, failed, timed_out };

// SCM refuses SERVICE_CONTROL_STOP with ERROR_SERVICE_CANNOT_ACCEPT_CTRL while
// a service is START_PENDING and has not yet declared AcceptStop. The
// wireguard-windows tunnel service reads its configuration, creates and
// configures the adapter and only then accepts stop requests (still
// START_PENDING) before reporting RUNNING. Giving up at that point would leave
// a tunnel that comes up after its owner reported failure. Instead the stop is
// retried until the service accepts it, then STOPPED is awaited, all within
// one deadline. Any state other than STOPPED at the deadline is a timeout.
//
// query(DWORD* state, DWORD* error) and control(DWORD* error) return false
// with a Win32 error; now() is a monotonic millisecond clock.
template <typename Query, typename Control, typename Now, typename Sleep>
WireGuardServiceStop StopWireGuardServiceWithin(std::uint64_t deadline, Query query,
                                                Control control, Now now, Sleep sleep,
                                                DWORD* error) {
  DWORD ignored = ERROR_SUCCESS;
  if (error == nullptr) error = &ignored;
  *error = ERROR_SUCCESS;
  bool requested = false;
  std::uint64_t requested_at = 0;
  for (;;) {
    DWORD state = 0;
    DWORD failure = ERROR_SUCCESS;
    if (!query(&state, &failure)) {
      *error = failure;
      return WireGuardServiceStop::failed;
    }
    if (state == SERVICE_STOPPED) return WireGuardServiceStop::stopped;
    const auto current = now();
    if (state != SERVICE_STOP_PENDING &&
        (!requested || current - requested_at >= kWireGuardStopRetryMs)) {
      if (control(&failure)) {
        requested = true;
        requested_at = current;
      } else if (failure != ERROR_SERVICE_CANNOT_ACCEPT_CTRL &&
                 failure != ERROR_SERVICE_NOT_ACTIVE) {
        // Access denied and similar errors cannot improve by waiting.
        *error = failure;
        return WireGuardServiceStop::failed;
      }
      // CANNOT_ACCEPT_CTRL: still starting. NOT_ACTIVE: raced with an exit.
      // Both are observed again on the next query, and the stop is retried
      // at that poll (100 ms) since `requested` stays false.
    }
    const auto after = now();
    if (after >= deadline) {
      *error = ERROR_TIMEOUT;
      return WireGuardServiceStop::timed_out;
    }
    sleep(std::min<std::uint64_t>(100, deadline - after));
  }
}

}  // namespace fuzevpn

#endif  // RUNNER_WIREGUARD_SERVICE_CONTROL_H_
