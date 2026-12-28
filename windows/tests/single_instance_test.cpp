// SPDX-License-Identifier: MPL-2.0
// Only GUID-named test objects are created. No product process/window is used.
#include <windows.h>
#include <flutter_windows.h>
#include <objbase.h>
#include <sddl.h>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include "single_instance.h"
#include "win32_window.h"

// Stands for the Flutter engine, which this test does not load.
UINT FlutterDesktopGetDpiForMonitor(HMONITOR) { return 96; }

namespace {
void Check(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}
struct Handle {
  HANDLE value = nullptr;
  ~Handle() { if (value) CloseHandle(value); }
};

// Stands for a normal launch beside an interface opened as administrator: a
// process with a lower integrity level than the one that owns `window`.
constexpr int kSeesProcess = 1, kPosted = 2;
int RunLowerRights(HWND window) {
  int seen = 0;
  DWORD process_id = 0;
  GetWindowThreadProcessId(window, &process_id);
  Handle process{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id)};
  wchar_t image[MAX_PATH]{};
  DWORD length = MAX_PATH;
  if (process.value && QueryFullProcessImageNameW(process.value, 0, image, &length)) seen |= kSeesProcess;
  if (FuzeVpnPostActivation(window, AllowSetForegroundWindow, PostMessageW)) seen |= kPosted;
  return seen;
}
DWORD StartWithLowerRights(HWND window) {
  Handle own, token;
  Check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
      TOKEN_ADJUST_DEFAULT, &own.value) && DuplicateTokenEx(own.value, 0, nullptr, SecurityImpersonation,
      TokenPrimary, &token.value), "lower-rights token");
  PSID low = nullptr;
  Check(ConvertStringSidToSidW(L"S-1-16-4096", &low) != FALSE, "low integrity SID");
  TOKEN_MANDATORY_LABEL label{{low, SE_GROUP_INTEGRITY}};
  const BOOL lowered = SetTokenInformation(token.value, TokenIntegrityLevel, &label,
      sizeof(label) + GetLengthSid(low));
  LocalFree(low);
  Check(lowered != FALSE, "lower integrity level");
  wchar_t self[MAX_PATH]{};
  Check(GetModuleFileNameW(nullptr, self, MAX_PATH) != 0, "test path");
  std::wstring command = L"\"" + std::wstring(self) + L"\" --lower-rights " +
      std::to_wstring(reinterpret_cast<ULONG_PTR>(window));
  STARTUPINFOW startup{sizeof(startup)};
  PROCESS_INFORMATION child{};
  Check(CreateProcessAsUserW(token.value, self, command.data(), nullptr, nullptr, FALSE, 0, nullptr,
      nullptr, &startup, &child) != FALSE, "lower-rights process");
  Handle process{child.hProcess}, thread{child.hThread};
  Check(WaitForSingleObject(process.value, 5000) == WAIT_OBJECT_0, "lower-rights process ends");
  DWORD exit_code = 0;
  GetExitCodeProcess(process.value, &exit_code);
  return exit_code;
}
bool Activated(HWND window) {
  MSG message{};
  bool activated = false;
  while (PeekMessageW(&message, window, 0, 0, PM_REMOVE))
    activated |= message.message == FuzeVpnSingleInstanceMessage();
  return activated;
}

// AUDIT8516-325: a normal launch while FuzeVPN is open as administrator.
void RunOtherRightsCases(const std::wstring& name) {
  // The rights Windows gives the lock of an administrator, seen by the others.
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)(A;;GXGR;;;WD)",
      SDDL_REVISION_1, &descriptor, nullptr) != FALSE, "administrator lock rights");
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
  Handle elevated{CreateMutexW(&attributes, TRUE, (name + L".Elevated").c_str())};
  LocalFree(descriptor);
  Check(elevated.value != nullptr, "administrator lock");
  Handle normal{CreateMutexW(nullptr, TRUE, (name + L".Elevated").c_str())};
  const DWORD error = GetLastError();
  Check(normal.value == nullptr && error == ERROR_ACCESS_DENIED, "a normal launch cannot open that lock");
  unsigned searches = 0, errors = 0;
  auto decision = FuzeVpnDecideSingleInstanceStartup(normal.value, error,
      [&]() { ++searches; return FuzeVpnSingleInstanceDecision::reused; }, [&]() { ++errors; });
  Check(decision == FuzeVpnSingleInstanceDecision::reused && searches == 1 && errors == 0,
        "AUDIT8516-325: the window opened as administrator was not even looked for");
  decision = FuzeVpnDecideSingleInstanceStartup(normal.value, error,
      []() { return FuzeVpnSingleInstanceDecision::unavailable; }, [&]() { ++errors; });
  Check(decision == FuzeVpnSingleInstanceDecision::unavailable && errors == 1,
        "AUDIT8516-325: a lock without a window must be reported, never become primary");

  const HWND window = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPED, 0, 0, 10, 10, nullptr, nullptr,
                                      GetModuleHandleW(nullptr), nullptr);
  Check(window != nullptr, "test window");
  Check(StartWithLowerRights(window) == kSeesProcess && !Activated(window),
        "Windows filters the activation from a process with fewer rights");
  Check(AllowFuzeVpnActivation(window), "activation filter");
  Check(StartWithLowerRights(window) == (kSeesProcess | kPosted) && Activated(window),
        "AUDIT8516-325: the activation of a normal launch does not reach the window");
  // AUDIT8516-102: only the launch the user just made may bring a window
  // forward. It hands that right to the running FuzeVPN, then activates it.
  DWORD allowed = 0;
  bool allowed_first = false;
  Check(FuzeVpnPostActivation(window,
      [&](DWORD process_id) { allowed = process_id; return TRUE; },
      [&](HWND target, UINT message, WPARAM, LPARAM) -> BOOL {
        allowed_first = allowed != 0 && target == window && message == FuzeVpnSingleInstanceMessage();
        return TRUE;
      }) && allowed_first && allowed == GetCurrentProcessId(),
      "AUDIT8516-102: the running FuzeVPN did not receive the right to come forward");
  Check(FuzeVpnPostActivation(window, [](DWORD) { return FALSE; },
      [](HWND, UINT, WPARAM, LPARAM) -> BOOL { return TRUE; }) &&
      !FuzeVpnPostActivation(window, [](DWORD) { return TRUE; },
      [](HWND, UINT, WPARAM, LPARAM) -> BOOL { return FALSE; }),
      "only the delivery of the activation decides");
  DestroyWindow(window);
}

// AUDIT8516-315: FuzeVPN is started again while the previous process, whose
// window is gone, has not ended.
void RunPreviousProcessCases(const std::wstring& base) {
  const std::wstring name = base + L".Previous";
  unsigned errors = 0;
  const auto launch = [&](unsigned attempts) {
    Handle lock{CreateMutexW(nullptr, TRUE, name.c_str())};
    const DWORD error = GetLastError();
    const auto decision = FuzeVpnDecideSingleInstanceStartup(lock.value, error, [&]() {
      return FuzeVpnTryReuseExistingWindow(false, []() -> HWND { return nullptr; },
          [](HWND) { return true; },
          [&]() { return FuzeVpnWaitForSingleInstance(&lock.value, name.c_str(), 50); }, attempts);
    }, [&]() { ++errors; });
    if (decision == FuzeVpnSingleInstanceDecision::primary) ReleaseMutex(lock.value);
    return decision;
  };
  // Holds the lock for a moment, as the main thread of another process would.
  const auto previous = [&](LPSECURITY_ATTRIBUTES rights, DWORD milliseconds, bool release) {
    Handle ready{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::thread thread([name, rights, milliseconds, release, event = ready.value] {
      const HANDLE lock = CreateMutexW(rights, TRUE, name.c_str());
      SetEvent(event);
      Sleep(milliseconds);
      if (release) ReleaseMutex(lock);
      CloseHandle(lock);
    });
    WaitForSingleObject(ready.value, INFINITE);
    return thread;
  };
  std::thread ending = previous(nullptr, 300, true);
  auto decision = launch(60);
  ending.join();
  Check(decision == FuzeVpnSingleInstanceDecision::primary && errors == 0,
        "AUDIT8516-315: a launch gives up although the previous process has ended");
  ending = previous(nullptr, 300, false);
  decision = launch(60);
  ending.join();
  Check(decision == FuzeVpnSingleInstanceDecision::primary && errors == 0,
        "AUDIT8516-315: a lock its owner abandoned refuses a launch");
  {
    // The process that shows the startup failure keeps its handle.
    Handle dialog{CreateMutexW(nullptr, FALSE, name.c_str())};
    Check(launch(2) == FuzeVpnSingleInstanceDecision::primary && errors == 0,
          "AUDIT8516-315: an open error message refuses every launch");
  }
  // The previous process was opened as administrator.
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)(A;;GXGR;;;WD)",
      SDDL_REVISION_1, &descriptor, nullptr) != FALSE, "administrator lock rights");
  SECURITY_ATTRIBUTES rights{sizeof(rights), descriptor, FALSE};
  ending = previous(&rights, 300, true);
  decision = launch(60);
  ending.join();
  LocalFree(descriptor);
  Check(decision == FuzeVpnSingleInstanceDecision::primary && errors == 0,
        "AUDIT8516-315: the end of a FuzeVPN opened as administrator is not noticed");
  ending = previous(nullptr, 1000, true);
  decision = launch(4);
  ending.join();
  Check(decision == FuzeVpnSingleInstanceDecision::unavailable && errors == 1,
        "a lock still held is never taken for a free one");
  const HWND window = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPED, 0, 0, 10, 10, nullptr, nullptr,
                                      GetModuleHandleW(nullptr), nullptr);
  Check(window != nullptr && !IsFuzeVpnWindowClosing(window), "an open window can be shown again");
  MarkFuzeVpnWindowClosing(window);
  Check(IsFuzeVpnWindowClosing(window), "AUDIT8516-315: a closing window answers for FuzeVPN");
  DestroyWindow(window);
}

// The window class of the interface, never shown, under a title of its own.
class EndingWindow final : public Win32Window {
 public:
  std::function<void()> last_tasks;
 protected:
  void OnDestroy() override {
    if (last_tasks) std::exchange(last_tasks, nullptr)();
    Win32Window::OnDestroy();
  }
};

// AUDIT8516-382: once its window is destroyed, the interface can still wait
// for its last tasks. A launch meanwhile must take its place, not wake it.
void RunEndingWindowCase(const std::wstring& title) {
  unsigned posts = 0;
  const auto launch = [&]() {
    return FuzeVpnTryReuseExistingWindow(false, [&]() -> HWND {
          HWND candidate = nullptr;
          do {
            candidate = FindWindowExW(nullptr, candidate, L"FLUTTER_RUNNER_WIN32_WINDOW", title.c_str());
          } while (candidate != nullptr && IsFuzeVpnWindowClosing(candidate));
          return candidate;
        }, [&](HWND) { ++posts; return true; }, []() { return true; }, 2);
  };
  EndingWindow window;
  Check(window.Create(title, Win32Window::Point(10, 10), Win32Window::Size(200, 100)),
        "the window of the interface cannot be created");
  const HWND handle = window.GetHandle();
  bool present = false;
  auto during = FuzeVpnSingleInstanceDecision::unavailable;
  window.last_tasks = [&]() { present = IsWindow(handle) != FALSE; during = launch(); };
  Check(launch() == FuzeVpnSingleInstanceDecision::reused && posts == 1, "an open window must be shown again");
  Check(DestroyWindow(handle) && present, "the window must still exist during its last tasks");
  Check(during == FuzeVpnSingleInstanceDecision::primary && posts == 1,
        "AUDIT8516-382: a launch is handed to a window that is being destroyed");
}
}

int wmain(int argc, wchar_t** argv) {
  if (argc == 3 && std::wstring(argv[1]) == L"--lower-rights")
    return RunLowerRights(reinterpret_cast<HWND>(static_cast<ULONG_PTR>(std::stoull(argv[2]))));
  try {
    GUID guid{};
    Check(SUCCEEDED(CoCreateGuid(&guid)), "test GUID unavailable");
    wchar_t guid_text[40]{};
    Check(StringFromGUID2(guid, guid_text, 40) != 0, "test GUID formatting failed");
    const std::wstring name = L"Local\\FuzeVPN.SingleInstance.Test." + std::wstring(guid_text);
    Handle first{CreateMutexW(nullptr, TRUE, name.c_str())};
    const DWORD first_error = GetLastError();
    Check(first.value != nullptr, "isolated first mutex failed");
    unsigned activations = 0, errors = 0;
    auto decision = FuzeVpnDecideSingleInstanceStartup(first.value, first_error,
        [&]() { ++activations; return FuzeVpnSingleInstanceDecision::unavailable; }, [&]() { ++errors; });
    Check(decision == FuzeVpnSingleInstanceDecision::primary && activations == 0 && errors == 0,
          "new primary must not activate or report an error");
    Handle second{CreateMutexW(nullptr, TRUE, name.c_str())};
    const DWORD second_error = GetLastError();
    Check(second.value != nullptr && second_error == ERROR_ALREADY_EXISTS,
          "isolated duplicate mutex did not collide");
    unsigned searches = 0, waits = 0, posts = 0;
    decision = FuzeVpnDecideSingleInstanceStartup(second.value, second_error,
        [&]() {
          ++activations;
          return FuzeVpnTryReuseExistingWindow(false, [&]() -> HWND { ++searches; return nullptr; },
              [&](HWND) { ++posts; return true; }, [&]() { ++waits; return false; }, 4);
        }, [&]() { ++errors; });
    Check(decision == FuzeVpnSingleInstanceDecision::unavailable && errors == 1 &&
          activations == 1 && searches == 4 && waits == 3 && posts == 0,
          "mutex without validated window must report failure and never become primary");
    searches = waits = posts = 0;
    const HWND valid_window = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(101));
    decision = FuzeVpnDecideSingleInstanceStartup(second.value, second_error,
        [&]() {
          return FuzeVpnTryReuseExistingWindow(false,
              [&]() -> HWND { return ++searches >= 3 ? valid_window : nullptr; },
              [&](HWND window) { ++posts; return window == valid_window; },
              [&]() { ++waits; return false; }, 4);
        }, [&]() { ++errors; });
    Check(decision == FuzeVpnSingleInstanceDecision::reused && errors == 1 &&
          searches == 3 && waits == 2 && posts == 1,
          "late genuine window must produce successful activation without an error");
    searches = waits = 0;
    Check(FuzeVpnTryReuseExistingWindow(false,
        [&]() -> HWND { return ++searches >= 60 ? valid_window : nullptr; },
        [](HWND) { return true; }, [&]() { ++waits; return false; }) ==
        FuzeVpnSingleInstanceDecision::reused && searches == 60 && waits == 59,
        "normal startup window must tolerate initialization beyond the former two seconds");
    Check(FuzeVpnTryReuseExistingWindow(false, [&]() { return valid_window; },
        [](HWND) { return false; }, []() { return false; }, 4) ==
        FuzeVpnSingleInstanceDecision::unavailable,
        "failed activation post must not count as success");
    const auto relaunch = [&](const std::vector<std::string>& arguments, HWND existing) {
      return FuzeVpnTryReuseExistingWindow(
          FuzeVpnStartedMinimized(arguments), [existing]() { return existing; },
          [&](HWND) { ++posts; return true; }, []() { return false; }, 1) ==
          FuzeVpnSingleInstanceDecision::reused;
    };
    posts = 0;
    Check(relaunch({"--minimized"}, valid_window) && posts == 0,
          "startup must leave a hidden instance hidden");
    Check(!relaunch({"--minimized"}, nullptr) && posts == 0,
          "a silent launch still requires a genuine existing window");
    Check(relaunch({}, valid_window) && posts == 1,
          "an explicit launch must restore the hidden instance");
    Handle event{CreateEventW(nullptr, TRUE, FALSE, (name + L".Event").c_str())};
    Check(event.value != nullptr, "isolated event failed");
    Handle collision{CreateMutexW(nullptr, TRUE, (name + L".Event").c_str())};
    const DWORD collision_error = GetLastError();
    Check(collision.value == nullptr && collision_error == ERROR_INVALID_HANDLE,
          "isolated event must block the mutex name");
    decision = FuzeVpnDecideSingleInstanceStartup(collision.value, collision_error,
        [&]() { ++activations; return FuzeVpnSingleInstanceDecision::reused; }, [&]() { ++errors; });
    Check(decision == FuzeVpnSingleInstanceDecision::unavailable && errors == 2 && activations == 1,
          "unavailable object must report failure without activating or starting a second UI");
    ReleaseMutex(first.value);
    RunOtherRightsCases(name);
    RunPreviousProcessCases(name);
    RunEndingWindowCase(name);
    std::cout << "PASS: GUID-isolated single instance startup, collisions, delayed activation and failed delivery\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n'; return 1;
  }
}
