// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SINGLE_INSTANCE_H_
#define RUNNER_SINGLE_INSTANCE_H_

#include <windows.h>

#include <algorithm>
#include <string>
#include <vector>

inline constexpr wchar_t kFuzeVpnSingleInstanceMutexName[] =
    L"Local\\FuzeVPN.Windows.SingleInstance";
inline constexpr wchar_t kFuzeVpnSingleInstanceMessageName[] =
    L"FuzeVPN.Windows.SingleInstance.Activate";

inline UINT FuzeVpnSingleInstanceMessage() noexcept {
  static const UINT message =
      RegisterWindowMessageW(kFuzeVpnSingleInstanceMessageName);
  return message;
}

inline bool FuzeVpnStartedMinimized(const std::vector<std::string>& arguments) {
  return std::find(arguments.begin(), arguments.end(), "--minimized") !=
         arguments.end();
}

enum class FuzeVpnSingleInstanceDecision { primary, reused, unavailable };

// An existing kernel object is only a signal to look for a genuine UI. It
// cannot establish that activation succeeded, or authorize a second primary.
// It also exists when Windows denies access to it: FuzeVPN was opened as
// administrator, and this launch has normal rights.
template <typename Reuse, typename ReportUnavailable>
FuzeVpnSingleInstanceDecision FuzeVpnDecideSingleInstanceStartup(
    HANDLE mutex, DWORD creation_error, Reuse reuse,
    ReportUnavailable report_unavailable) {
  if (mutex != nullptr && creation_error != ERROR_ALREADY_EXISTS)
    return FuzeVpnSingleInstanceDecision::primary;
  auto decision = FuzeVpnSingleInstanceDecision::unavailable;
  if (mutex != nullptr || creation_error == ERROR_ACCESS_DENIED) decision = reuse();
  if (decision == FuzeVpnSingleInstanceDecision::unavailable) report_unavailable();
  return decision;
}

// Waits a moment for the previous FuzeVPN to end. True once this process
// holds the lock: a handle someone else left open does not matter.
inline bool FuzeVpnWaitForSingleInstance(HANDLE* mutex, const wchar_t* name, DWORD milliseconds) {
  if (*mutex == nullptr) {
    // Held by a FuzeVPN opened as administrator: its end frees the name.
    Sleep(milliseconds);
    *mutex = CreateMutexW(nullptr, TRUE, name);
    return *mutex != nullptr && GetLastError() != ERROR_ALREADY_EXISTS;
  }
  const DWORD waited = WaitForSingleObject(*mutex, milliseconds);
  return waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED;
}

// `wait` pauses between two searches and answers whether this process now
// holds the lock.
template <typename FindWindow, typename PostActivation, typename Wait>
FuzeVpnSingleInstanceDecision FuzeVpnTryReuseExistingWindow(
    bool minimized, FindWindow find_window, PostActivation post_activation,
    Wait wait, unsigned attempts = 100) {
  for (unsigned attempt = 0; attempt < attempts; ++attempt) {
    const HWND window = find_window();
    // A delayed Windows startup launch still checks the existing instance,
    // but leaves the user's window exactly as it is.
    if (window != nullptr && (minimized || post_activation(window)))
      return FuzeVpnSingleInstanceDecision::reused;
    if (attempt + 1 < attempts && wait()) return FuzeVpnSingleInstanceDecision::primary;
  }
  return FuzeVpnSingleInstanceDecision::unavailable;
}

// A window stays visible to other processes, and accepts their messages, while
// its process waits for its last tasks: it will never show itself again.
inline constexpr wchar_t kFuzeVpnClosingWindowProperty[] = L"FuzeVPN.Closing";

inline void MarkFuzeVpnWindowClosing(HWND window) noexcept {
  SetPropW(window, kFuzeVpnClosingWindowProperty, reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(1)));
}

inline bool IsFuzeVpnWindowClosing(HWND window) noexcept {
  return GetPropW(window, kFuzeVpnClosingWindowProperty) != nullptr;
}

// Windows lets only the program the user has just started bring a window
// forward. Hand that right to the running FuzeVPN before asking it to show
// its window, which could otherwise only flash in the taskbar.
template <typename AllowForeground, typename Post>
bool FuzeVpnPostActivation(HWND window, AllowForeground allow_foreground, Post post) {
  const UINT message = FuzeVpnSingleInstanceMessage();
  if (message == 0) return false;
  DWORD process_id = 0;
  GetWindowThreadProcessId(window, &process_id);
  allow_foreground(process_id);
  return post(window, message, 0, 0) != FALSE;
}

// The window of an interface opened as administrator refuses the messages of
// programs with fewer rights: let the activation of a normal launch through.
// It carries nothing and only shows the window.
inline bool AllowFuzeVpnActivation(HWND window) noexcept {
  const UINT message = FuzeVpnSingleInstanceMessage();
  return message != 0 &&
         ChangeWindowMessageFilterEx(window, message, MSGFLT_ALLOW, nullptr) != FALSE;
}

inline void ActivateFuzeVpnWindow(HWND window) noexcept {
  if (window == nullptr || !IsWindow(window)) {
    return;
  }

  ShowWindow(window, IsIconic(window) ? SW_RESTORE : SW_SHOW);
  SetForegroundWindow(window);

  // Windows may temporarily refuse foreground activation because the request
  // comes from another process. Flashing the taskbar still gives the user a
  // visible indication that the already-running instance is being reused.
  if (GetForegroundWindow() != window) {
    FLASHWINFO flash = {};
    flash.cbSize = sizeof(flash);
    flash.hwnd = window;
    flash.dwFlags = FLASHW_ALL;
    flash.uCount = 3;
    flash.dwTimeout = 0;
    FlashWindowEx(&flash);
  }
}

#endif  // RUNNER_SINGLE_INSTANCE_H_
