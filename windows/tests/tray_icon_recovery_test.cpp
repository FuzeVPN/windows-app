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

int metrics_dpi = 0;
int WINAPI Metrics(int index, UINT dpi) {
  metrics_dpi = static_cast<int>(dpi);
  return index == SM_CXSMICON ? static_cast<int>(dpi) / 6
                              : static_cast<int>(dpi) / 6 + 1;
}

// The calls that show the menu, in order.
std::vector<const char*> menu_calls;
UINT menu_flags = 0;
POINT menu_point{};
HWND menu_owner = nullptr;
BOOL menu_choice = 0;

BOOL WINAPI Activate(HWND window) {
  menu_calls.push_back("activate");
  menu_owner = window;
  return TRUE;
}

BOOL WINAPI Track(HMENU, UINT flags, int x, int y, HWND window, LPTPMPARAMS) {
  menu_calls.push_back(window == menu_owner ? "track" : "track elsewhere");
  menu_flags = flags;
  menu_point = {x, y};
  return menu_choice;
}

BOOL WINAPI Post(HWND window, UINT message, WPARAM, LPARAM) {
  menu_calls.push_back(window == menu_owner && message == WM_NULL
                           ? "post"
                           : "post something else");
  return TRUE;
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

  // Clicks: on the icon, and on a notification that it shows.
  using fuzevpn_tray::ActionFor;
  using fuzevpn_tray::IconAction;
  Require(ActionFor(WM_LBUTTONUP) == IconAction::open &&
              ActionFor(WM_RBUTTONUP) == IconAction::open_menu,
          "clicks on the icon");
  Require(ActionFor(NIN_BALLOONUSERCLICK) == IconAction::open,
          "AUDIT8516-323 a click on a notification opens the window");
  for (const LPARAM ignored :
       {WM_MOUSEMOVE, WM_LBUTTONDOWN, WM_RBUTTONDOWN, NIN_BALLOONSHOW,
        NIN_BALLOONHIDE, NIN_BALLOONTIMEOUT}) {
    Require(ActionFor(ignored) == IconAction::none,
            "a notification shown, hidden or expired opens nothing");
  }

  // The window shown when the icon is lost.
  Require(fuzevpn_tray::ShowCommand(false) == SW_SHOW,
          "AUDIT8516-321 a hidden or maximized window keeps its size");
  Require(fuzevpn_tray::ShowCommand(true) == SW_RESTORE,
          "a minimized window comes back");

  // The size of the icon follows the scale of the taskbar.
  const SIZE at_150 = fuzevpn_tray::IconSize(144, Metrics);
  Require(at_150.cx == 24 && at_150.cy == 25 && metrics_dpi == 144,
          "AUDIT8516-318 the icon size is asked for the current scale");
  Require(fuzevpn_tray::IconSize(0, Metrics).cx == 16 && metrics_dpi == 96,
          "an unknown scale is 100%");
  const SIZE without = fuzevpn_tray::IconSize(192, nullptr);
  Require(without.cx == 32 && without.cy == 32,
          "the size is computed where Windows cannot give it");

  // Where the menu opens.
  const auto anchor = [](POINT pointer, const POINT* hovered,
                         const RECT* icon) {
    return fuzevpn_tray::MenuAnchor(pointer, hovered, icon);
  };
  const auto same = [](POINT a, POINT b) { return a.x == b.x && a.y == b.y; };
  const RECT icon_rect{1800, 1040, 1824, 1064};
  const POINT on_icon{1803, 1050};
  const POINT far_away{40, 60};
  const POINT icon_center{1812, 1052};
  Require(same(anchor(on_icon, nullptr, &icon_rect), on_icon),
          "a click on the icon opens the menu at the pointer");
  Require(same(anchor(far_away, nullptr, &icon_rect), icon_center) &&
              same(anchor(far_away, &on_icon, &icon_rect), icon_center),
          "AUDIT8516-324 the keyboard opens the menu at the icon");
  // Among the hidden icons, Windows may give the button's rectangle.
  const POINT in_flyout{1700, 900};
  const POINT hovered{1705, 893};
  Require(same(anchor(in_flyout, &hovered, &icon_rect), in_flyout),
          "a click on a hidden icon opens the menu at the pointer");
  const RECT empty{};
  Require(same(anchor(far_away, nullptr, nullptr), far_away) &&
              same(anchor(far_away, nullptr, &empty), far_away),
          "an icon that cannot be located leaves the pointer");

  // The menu itself.
  const HMENU menu = reinterpret_cast<HMENU>(static_cast<ULONG_PTR>(3));
  menu_choice = 1031;
  Require(fuzevpn_tray::RunMenu(menu, window, on_icon, false, Activate, Track,
                                Post) == 1031,
          "AUDIT151-52 the choice is returned to the caller");
  Require(menu_calls.size() == 3 &&
              lstrcmpA(menu_calls[0], "activate") == 0 &&
              lstrcmpA(menu_calls[1], "track") == 0 &&
              lstrcmpA(menu_calls[2], "post") == 0,
          "AUDIT151-52 the owner is in the foreground before the menu opens");
  Require((menu_flags & TPM_RETURNCMD) != 0 && same(menu_point, on_icon),
          "AUDIT151-52 no command goes through the owner's messages");
  Require((menu_flags & TPM_LAYOUTRTL) == 0, "left to right by default");
  menu_choice = 0;
  Require(fuzevpn_tray::RunMenu(menu, window, on_icon, true, Activate, Track,
                                Post) == 0,
          "a menu closed without a choice");
  Require((menu_flags & TPM_LAYOUTRTL) != 0,
          "AUDIT151-55 the menu is mirrored for a right-to-left language");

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
