// SPDX-License-Identifier: MPL-2.0
// Notification-area icon recovery and state badge, with simulated Shell
// calls only: no icon is shown and Explorer is never contacted.
#include "../../third_party/tray_manager/windows/tray_icon_state.h"

#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
int calls = 0;
DWORD operations[4] = {};
bool add_succeeds = false;
bool modify_succeeds = false;
bool displayed = false;
int probes = 0;

BOOL WINAPI Notify(DWORD operation, PNOTIFYICONDATAW data) {
  if (data->cbSize != sizeof(*data) || data->hWnd == nullptr ||
      data->hIcon == nullptr || data->uID != 1) {
    std::abort();
  }
  if (calls < 4) operations[calls] = operation;
  ++calls;
  return operation == NIM_ADD ? add_succeeds : modify_succeeds;
}

HRESULT WINAPI Probe(const NOTIFYICONIDENTIFIER* identity, RECT* rect) {
  ++probes;
  if (identity == nullptr || rect == nullptr ||
      identity->cbSize != sizeof(*identity) || identity->uID != 1) {
    std::abort();
  }
  return displayed ? S_OK : E_FAIL;
}

int filter_calls = 0;
HWND filter_window = nullptr;
UINT filter_message = 0;
DWORD filter_action = 0;
BOOL filter_result = TRUE;

BOOL WINAPI ChangeFilter(HWND window, UINT message, DWORD action,
                         PCHANGEFILTERSTRUCT status) {
  if (status == nullptr || status->cbSize != sizeof(*status)) std::abort();
  ++filter_calls;
  filter_window = window;
  filter_message = message;
  filter_action = action;
  return filter_result;
}

void Require(bool condition, const char* what) {
  if (!condition) {
    std::cerr << "Failed: " << what << "\n";
    std::exit(1);
  }
}

void Reset() {
  calls = 0;
  probes = 0;
  operations[0] = operations[1] = operations[2] = operations[3] = 0;
}
}  // namespace

int main() {
  using fuzevpn_tray::IconUpdate;
  NOTIFYICONDATAW data{};
  NOTIFYICONIDENTIFIER identity{};
  bool available = false;
  const HWND window = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(1));

  // No icon loaded: nothing is sent and nothing is retried as displayed.
  Require(fuzevpn_tray::UpdateIcon(data, identity, available, window, WM_APP,
                                   Notify, Probe) == IconUpdate::unavailable,
          "no icon");
  Require(calls == 0 && !available, "no icon sends nothing");

  data.hIcon = reinterpret_cast<HICON>(static_cast<ULONG_PTR>(2));
  // The first addition fails and no icon exists: unavailable, to be retried.
  Reset();
  Require(fuzevpn_tray::UpdateIcon(data, identity, available, window, WM_APP,
                                   Notify, Probe) == IconUpdate::unavailable,
          "first add fails");
  Require(!available && identity.cbSize == 0, "first add leaves no identity");
  Require(operations[0] == NIM_ADD && operations[1] == NIM_MODIFY,
          "a failed add tries modify (an add that timed out may have worked)");

  // An add that timed out after succeeding: the modify works, available.
  Reset();
  modify_succeeds = true;
  Require(fuzevpn_tray::UpdateIcon(data, identity, available, window, WM_APP,
                                   Notify, Probe) == IconUpdate::applied,
          "modify after a lost add");
  Require(available && identity.uID == 1, "available after modify");

  // A transient failure while the icon stays displayed: still available, the
  // update is retried, Dart is never told the icon disappeared.
  Reset();
  modify_succeeds = false;
  add_succeeds = false;
  displayed = true;
  Require(fuzevpn_tray::UpdateIcon(data, identity, available, window, WM_APP,
                                   Notify, Probe) ==
              IconUpdate::still_displayed,
          "transient failure");
  Require(available && identity.cbSize == sizeof(identity) && probes == 1,
          "transient failure keeps the icon available");
  Require(operations[0] == NIM_MODIFY && operations[1] == NIM_ADD,
          "modify first, then add");

  // Explorer lost the icon: unavailable.
  Reset();
  displayed = false;
  Require(fuzevpn_tray::UpdateIcon(data, identity, available, window, WM_APP,
                                   Notify, Probe) == IconUpdate::unavailable,
          "icon lost");
  Require(!available && identity.cbSize == 0, "icon lost clears availability");

  // A retry after Explorer is back adds it again.
  Reset();
  add_succeeds = true;
  Require(fuzevpn_tray::UpdateIcon(data, identity, available, window, WM_APP,
                                   Notify, Probe) == IconUpdate::applied,
          "retry adds again");
  Require(available && operations[0] == NIM_ADD && calls == 1, "single add");

  // Backoff: 1, 2, 4, 8, 16, then every 30 seconds.
  const UINT delays[] = {1000, 2000, 4000, 8000, 16000, 30000, 30000};
  for (unsigned i = 0; i < 7; ++i) {
    Require(fuzevpn_tray::RetryDelayMs(i) == delays[i], "retry delay");
  }
  Require(fuzevpn_tray::RetryDelayMs(1000) == 30000, "retry delay cap");

  // Elevated UI: only registered messages (TaskbarCreated, the icon callback)
  // are let through, only to the icon window.
  const UINT taskbar_created = 0xC123;
  Require(!fuzevpn_tray::AllowRegisteredMessage(window, taskbar_created, false,
                                             ChangeFilter) &&
              filter_calls == 0,
          "a process that is not elevated changes no filter");
  Require(fuzevpn_tray::AllowRegisteredMessage(window, taskbar_created, true,
                                            ChangeFilter),
          "elevated: a registered message is allowed");
  Require(filter_calls == 1 && filter_window == window &&
              filter_message == taskbar_created &&
              filter_action == MSGFLT_ALLOW,
          "per-window filter for that message only");
  filter_calls = 0;
  for (const UINT refused : {0u, static_cast<UINT>(WM_USER + 1),
                             static_cast<UINT>(WM_APP), 0xBFFFu, 0x10000u}) {
    Require(!fuzevpn_tray::AllowRegisteredMessage(window, refused, true,
                                               ChangeFilter),
            "a message outside the registered range is never opened");
  }
  Require(!fuzevpn_tray::AllowRegisteredMessage(nullptr, taskbar_created, true,
                                             ChangeFilter) &&
              !fuzevpn_tray::AllowRegisteredMessage(window, taskbar_created, true,
                                                 nullptr),
          "no window or no filter function: nothing changed");
  Require(filter_calls == 0, "refused requests never reach Windows");
  filter_result = FALSE;
  Require(!fuzevpn_tray::AllowRegisteredMessage(window, taskbar_created, true,
                                             ChangeFilter) &&
              filter_calls == 1,
          "a refused filter is reported, to be retried");
  // The messages the plugin opens are real registered messages, in range.
  filter_result = TRUE;
  for (const wchar_t* name :
       {L"TaskbarCreated", L"FuzeVPN.TrayManager.IconCallback"}) {
    const UINT registered = RegisterWindowMessageW(name);
    filter_calls = 0;
    Require(registered >= 0xC000u &&
                fuzevpn_tray::AllowRegisteredMessage(window, registered, true,
                                                     ChangeFilter) &&
                filter_calls == 1 && filter_message == registered,
            "registered shell and callback messages can be opened");
  }

  // Badges.
  fuzevpn_tray::Badge badge = fuzevpn_tray::Badge::none;
  Require(fuzevpn_tray::ParseBadge("protected", &badge) &&
              badge == fuzevpn_tray::Badge::protected_state,
          "parse protected");
  Require(fuzevpn_tray::ParseBadge("blocked", &badge) &&
              badge == fuzevpn_tray::Badge::blocked,
          "parse blocked");
  Require(!fuzevpn_tray::ParseBadge("Protected", &badge) &&
              !fuzevpn_tray::ParseBadge("", &badge) &&
              !fuzevpn_tray::ParseBadge(nullptr, &badge),
          "unknown badges are refused");
  Require(fuzevpn_tray::BadgeColor(fuzevpn_tray::Badge::none) == 0,
          "no badge, no color");
  Require(fuzevpn_tray::BadgeColor(fuzevpn_tray::Badge::protected_state) !=
              fuzevpn_tray::BadgeColor(fuzevpn_tray::Badge::blocked),
          "protected and blocked differ");

  for (const int size : {16, 20, 24, 32}) {
    std::vector<UINT32> pixels(static_cast<size_t>(size) * size, 0x11223344u);
    const UINT32 color =
        fuzevpn_tray::BadgeColor(fuzevpn_tray::Badge::blocked);
    fuzevpn_tray::PaintBadge(pixels.data(), size, size, color);
    const double radius = size * 0.28;
    const int center = static_cast<int>(size - radius);
    Require(pixels[static_cast<size_t>(center) * size + center] == color,
            "badge center painted");
    Require(pixels[0] == 0x11223344u &&
                pixels[static_cast<size_t>(size) - 1] == 0x11223344u,
            "top corners untouched");
    Require(pixels[static_cast<size_t>(size - 1) * size] == 0x11223344u,
            "bottom-left corner untouched");
    bool ring = false;
    for (const UINT32 pixel : pixels) ring |= pixel == 0xFFFFFFFFu;
    Require(ring, "white ring drawn");
  }
  std::vector<UINT32> untouched(64, 7);
  fuzevpn_tray::PaintBadge(untouched.data(), 8, 8, 0);
  fuzevpn_tray::PaintBadge(nullptr, 8, 8, 0xFF000000u);
  fuzevpn_tray::PaintBadge(untouched.data(), 4, 4, 0xFF000000u);
  for (const UINT32 pixel : untouched) Require(pixel == 7, "no-op badge");

  std::cout << "Tray icon recovery checks passed\n";
}
