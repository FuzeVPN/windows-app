// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SESSION_END_H_
#define RUNNER_SESSION_END_H_

#include <windows.h>

namespace fuzevpn_window {

// WM_ENDSESSION waits this long for Dart to say whether a cleanup runs, then
// at most this long for that cleanup (an explicit VPN stop). Windows shows
// the block reason meanwhile and lets the user end the session anyway.
inline constexpr ULONGLONG kSessionEndAcknowledgeMs = 3000;
inline constexpr ULONGLONG kSessionEndCleanupMs = 20000;

// An installer that must replace a file in use asks the applications holding
// it to close (Restart Manager), with the messages of a session end. The
// session goes on: like the window's close button, this must not touch the
// VPN. A request that Windows will enforce, or that comes while the session
// ends, is handled as an end of session.
constexpr bool IsInstallerCloseRequest(LPARAM reason,
                                       bool session_shutting_down) {
  const auto flags = static_cast<DWORD>(reason);
  return !session_shutting_down && (flags & ENDSESSION_CLOSEAPP) != 0 &&
         (flags & (ENDSESSION_LOGOFF | ENDSESSION_CRITICAL)) == 0;
}

// The wait for Dart's cleanup, once per WM_ENDSESSION(TRUE). The process can
// outlive one (the user cancels on the screen that names the application
// Windows waits for): the next one starts a cleanup again.
class SessionEndCleanup {
 public:
  // The number that the answer to this event carries, or 0 while an earlier
  // event is still being waited for.
  unsigned Begin() {
    if (waiting_) return 0;
    waiting_ = true;
    answered_ = false;
    return ++event_;
  }
  // Dart answered event number [event]. A late answer to an earlier event
  // does not end the wait of this one.
  void Answer(unsigned event) {
    if (event == event_) answered_ = true;
  }
  void SetRunning(bool running) { running_ = running; }
  bool running() const { return running_; }
  bool MustWait(ULONGLONG elapsed) const {
    return (!answered_ && elapsed < kSessionEndAcknowledgeMs) ||
           (running_ && elapsed < kSessionEndCleanupMs);
  }
  void End() { waiting_ = running_ = false; }

 private:
  unsigned event_ = 0;
  bool waiting_ = false;
  bool answered_ = false;
  bool running_ = false;
};

}  // namespace fuzevpn_window

#endif  // RUNNER_SESSION_END_H_
