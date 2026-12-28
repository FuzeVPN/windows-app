// SPDX-License-Identifier: MPL-2.0
// AUDIT8516-313: the cleanup of a portable copy when Windows ends the session,
// and the close requests of other installers. No session is ended here.
#include "session_end.h"
#include "shutdown_order.h"

#include <cstdlib>
#include <iostream>

namespace {
void Require(bool condition, const char* what) {
  if (condition) return;
  std::cerr << "Failed: " << what << "\n";
  std::exit(1);
}
}  // namespace

int main() {
  using fuzevpn_window::IsInstallerCloseRequest;
  using fuzevpn_window::SessionEndCleanup;

  SessionEndCleanup cleanup;
  const unsigned first = cleanup.Begin();
  Require(first != 0, "the first end of session asks for a cleanup");
  Require(cleanup.Begin() == 0, "one cleanup at a time");
  Require(cleanup.MustWait(0) && cleanup.MustWait(2999) &&
              !cleanup.MustWait(3000),
          "three seconds for an answer");
  cleanup.SetRunning(true);
  cleanup.Answer(first);
  Require(cleanup.MustWait(3000) && cleanup.MustWait(19999) &&
              !cleanup.MustWait(20000),
          "twenty seconds for the cleanup");
  cleanup.SetRunning(false);
  Require(!cleanup.MustWait(0), "the end of the cleanup ends the wait");
  cleanup.End();

  // The process outlived this end of session and the user connected again.
  const unsigned second = cleanup.Begin();
  Require(second != 0,
          "AUDIT8516-313 the next end of session asks for a cleanup again");
  Require(cleanup.MustWait(0),
          "AUDIT8516-313 the next end of session is waited for");
  cleanup.Answer(first);
  Require(cleanup.MustWait(0), "a late answer does not end the next wait");
  cleanup.Answer(second);
  Require(!cleanup.MustWait(0), "nothing to clean up: no wait");
  cleanup.End();

  // The deadline passed while Dart was still cleaning up.
  cleanup.Answer(cleanup.Begin());
  cleanup.SetRunning(true);
  cleanup.End();
  Require(!cleanup.running() && cleanup.Begin() != 0,
          "a cleanup that ran out of time does not prevent the next one");

  volatile LPARAM reason = ENDSESSION_CLOSEAPP;
  Require(IsInstallerCloseRequest(reason, false),
          "AUDIT8516-313 an installer's request does not end the session");
  Require(!IsInstallerCloseRequest(reason, true),
          "a request during a real shutdown is never refused");
  for (const DWORD real :
       {DWORD{0}, static_cast<DWORD>(ENDSESSION_LOGOFF),
        static_cast<DWORD>(ENDSESSION_CRITICAL),
        static_cast<DWORD>(ENDSESSION_CLOSEAPP | ENDSESSION_LOGOFF),
        static_cast<DWORD>(ENDSESSION_CLOSEAPP | ENDSESSION_CRITICAL)}) {
    reason = static_cast<LPARAM>(real);
    Require(!IsInstallerCloseRequest(reason, false),
            "a shutdown, a sign-out or an enforced request is never refused");
  }

  // AUDIT8516-314: the interface still needs both while it cleans up.
  DWORD interface_level = 0, level = 0, flags = 0;
  Require(GetProcessShutdownParameters(&interface_level, &flags) != FALSE,
          "the default level is readable");
  for (const DWORD later : {fuzevpn_window::kEngineShutdownLevel,
                            fuzevpn_window::kHelperShutdownLevel}) {
    fuzevpn_window::SetShutdownLevel(later);
    Require(GetProcessShutdownParameters(&level, &flags) != FALSE &&
                level == later && level < interface_level,
            "AUDIT8516-314 Windows ends the engine and its helper after the "
            "interface");
  }
  Require(fuzevpn_window::kHelperShutdownLevel <
              fuzevpn_window::kEngineShutdownLevel,
          "AUDIT8516-314 the helper outlives the engine its end would kill");
  std::cout << "Session end checks passed\n";
}
