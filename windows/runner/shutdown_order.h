// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SHUTDOWN_ORDER_H_
#define RUNNER_SHUTDOWN_ORDER_H_

#include <windows.h>

namespace fuzevpn_window {

// Windows ends the processes of a session from the highest level to the
// lowest, and promises no order within one. The interface keeps the default
// level (0x280): above it, the VPN would stop before another application had
// its chance to cancel the shutdown. The portable engine comes after the
// interface, which asks it for a clean stop, and the elevated helper last:
// its end closes the job that kills the engine.
inline constexpr DWORD kEngineShutdownLevel = 0x240;
inline constexpr DWORD kHelperShutdownLevel = 0x200;

// Best effort: a failure leaves the default order.
inline void SetShutdownLevel(DWORD level) { SetProcessShutdownParameters(level, 0); }

}  // namespace fuzevpn_window
#endif  // RUNNER_SHUTDOWN_ORDER_H_
