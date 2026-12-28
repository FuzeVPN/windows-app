// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_MODAL_LOOPS_H_
#define RUNNER_MODAL_LOOPS_H_

#include <windows.h>

#include <cwchar>

namespace fuzevpn_window {

// Closes what runs its own message loop on this thread, as Escape would: an
// open menu, then the dialog in front (file picker, message box). A dialog
// can uncover another one: call again until the main loop runs.
inline void EndModalLoops() {
  EndMenu();
  EnumThreadWindows(
      GetCurrentThreadId(),
      [](HWND window, LPARAM) -> BOOL {
        wchar_t name[16]{};
        // The dialogs behind the one in front are disabled.
        if (IsWindowVisible(window) && IsWindowEnabled(window) &&
            GetClassNameW(window, name, 16) != 0 &&
            std::wcscmp(name, L"#32770") == 0) {
          PostMessageW(window, WM_CLOSE, 0, 0);
        }
        return TRUE;
      },
      0);
}

}  // namespace fuzevpn_window

#endif  // RUNNER_MODAL_LOOPS_H_
