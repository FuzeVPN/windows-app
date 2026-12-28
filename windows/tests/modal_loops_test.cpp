// SPDX-License-Identifier: MPL-2.0
// AUDIT8516-317: leaving the loops of an open menu and of dialogs before the
// window is destroyed. Real windows, on a private desktop that is never shown.
#include <windows.h>
#include <imm.h>

#include <cstdlib>
#include <iostream>
#include <string>

#include "../../third_party/tray_manager/windows/tray_icon_state.h"
#include "modal_loops.h"

namespace {
constexpr UINT kOpen = WM_APP + 1;
constexpr UINT_PTR kTimer = 7;
constexpr UINT kItem = 1031;

void Require(bool condition, const std::string& what) {
  if (condition) return;
  std::cerr << "Failed: " << what << std::endl;
  // The other thread may be inside a loop that never ends.
  std::_Exit(1);
}

enum class Modal { menu, dialog, nested_dialogs };
Modal modal = Modal::menu;
bool end_loops = false;
int depth = 0;
int deepest = 0;
int results = 0;
int commands = 0;

INT_PTR CALLBACK DialogProc(HWND dialog, UINT message, WPARAM wparam, LPARAM);

INT_PTR OpenDialog(HWND owner, bool nested) {
  struct {
    DLGTEMPLATE header;
    WORD menu, window_class, title;
  } dialog{};
  dialog.header.style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
  dialog.header.cx = 100;
  dialog.header.cy = 50;
  ++depth;
  if (depth > deepest) deepest = depth;
  const INT_PTR result = DialogBoxIndirectParamW(
      GetModuleHandleW(nullptr), &dialog.header, owner, DialogProc, nested);
  --depth;
  return result;
}

INT_PTR CALLBACK DialogProc(HWND dialog, UINT message, WPARAM wparam,
                            LPARAM lparam) {
  if (message == WM_INITDIALOG) {
    if (lparam != 0) PostMessageW(dialog, kOpen, 0, 0);
    return TRUE;
  }
  if (message == kOpen) {
    OpenDialog(dialog, false);
    return TRUE;
  }
  if (message == WM_COMMAND && LOWORD(wparam) == IDCANCEL) {
    EndDialog(dialog, IDCANCEL);
    return TRUE;
  }
  return FALSE;
}

UINT OpenMenu(HWND window) {
  const HMENU menu = CreatePopupMenu();
  AppendMenuW(menu, MF_STRING, kItem, L"Item");
  ++depth;
  if (depth > deepest) deepest = depth;
  const UINT chosen = fuzevpn_tray::RunMenu(menu, window, POINT{10, 10}, false);
  --depth;
  DestroyMenu(menu);
  return chosen;
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam,
                            LPARAM lparam) {
  switch (message) {
    case kOpen:
      results = modal == Modal::menu
                    ? static_cast<int>(OpenMenu(window))
                    : static_cast<int>(
                          OpenDialog(window, modal == Modal::nested_dialogs));
      PostQuitMessage(0);
      return 0;
    case WM_TIMER:
      if (end_loops) {
        fuzevpn_window::EndModalLoops();
      } else if (modal == Modal::menu) {
        PostMessageW(window, WM_KEYDOWN, VK_DOWN, 0);
        PostMessageW(window, WM_KEYDOWN, VK_RETURN, 0);
      }
      return 0;
    case WM_COMMAND:
      ++commands;
      return 0;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

// The main loop: it only gets back control once every modal loop is over.
int Run(Modal kind, bool end) {
  modal = kind;
  end_loops = end;
  deepest = 0;
  results = -1;
  const HWND window =
      CreateWindowExW(0, L"FuzeVPN.ModalLoopsTest", L"", WS_POPUP, 0, 0, 0, 0,
                      nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
  Require(window != nullptr, "test window");
  PostMessageW(window, kOpen, 0, 0);
  Require(SetTimer(window, kTimer, 100, nullptr) != 0, "test timer");
  MSG message{};
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  Require(depth == 0, "a modal loop is still running");
  DestroyWindow(window);
  return results;
}

DWORD WINAPI Checks(void* desktop) {
  Require(SetThreadDesktop(static_cast<HDESK>(desktop)) != FALSE,
          "the private desktop is refused");
  // No text input service answers on a private desktop: every change of focus
  // would wait two seconds for one.
  ImmDisableIME(GetCurrentThreadId());
  WNDCLASSW window_class{};
  window_class.lpfnWndProc = WindowProc;
  window_class.hInstance = GetModuleHandleW(nullptr);
  window_class.lpszClassName = L"FuzeVPN.ModalLoopsTest";
  Require(RegisterClassW(&window_class) != 0, "test window class");

  Require(Run(Modal::menu, true) == 0 && deepest == 1,
          "AUDIT8516-317 an open menu is closed, without a choice");
  Require(Run(Modal::dialog, true) == IDCANCEL && deepest == 1,
          "AUDIT8516-317 an open dialog is cancelled");
  Require(Run(Modal::nested_dialogs, true) == IDCANCEL && deepest == 2,
          "AUDIT8516-317 a dialog opened by another one is closed first");

  Require(Run(Modal::menu, false) == static_cast<int>(kItem) && deepest == 1,
          "AUDIT151-52 an item chosen with the keyboard is returned");
  Require(commands == 0, "AUDIT151-52 the owner receives no command");
  return 0;
}
}  // namespace

int main() {
  const std::wstring name =
      L"FuzeVPN.ModalLoopsTest." + std::to_wstring(GetCurrentProcessId());
  const HDESK desktop =
      CreateDesktopW(name.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
  Require(desktop != nullptr, "the private desktop is unavailable");
  const HANDLE thread = CreateThread(nullptr, 0, Checks, desktop, 0, nullptr);
  Require(thread != nullptr, "test thread");
  Require(WaitForSingleObject(thread, 60000) == WAIT_OBJECT_0,
          "AUDIT8516-317 a menu or a dialog still holds the thread");
  DWORD result = 1;
  GetExitCodeThread(thread, &result);
  CloseHandle(thread);
  CloseDesktop(desktop);
  std::cout << "Modal loop checks passed\n";
  return static_cast<int>(result);
}
