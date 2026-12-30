#include <cwchar>
#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <string>
#include <vector>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include "crash_reports.h"
#include "flutter_window.h"
#include "native_dialog_localization.h"
#include "openvpn_tunnel.h"
#include "protected_store.h"
#include "privileged_broker.h"
#include "single_instance.h"
#include "single_instance_identity.h"
#include "utils.h"
#include "wireguard_tunnel.h"

namespace {

std::wstring CurrentExecutablePath() {
  std::wstring path(32768, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, path.data(),
                                          static_cast<DWORD>(path.size()));
  if (length == 0 || length >= path.size()) {
    return {};
  }
  path.resize(length);
  return path;
}

bool BelongsToFuzeVpnUi(HWND window,
                       const FuzeVpnActivationIdentity& identity) {
  DWORD process_id = 0;
  GetWindowThreadProcessId(window, &process_id);
  if (process_id == 0) {
    return false;
  }

  HANDLE process =
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
  if (process == nullptr) {
    return false;
  }

  std::wstring target_path(32768, L'\0');
  DWORD target_length = static_cast<DWORD>(target_path.size());
  const BOOL queried = QueryFullProcessImageNameW(
      process, 0, target_path.data(), &target_length);
  CloseHandle(process);
  if (!queried) {
    return false;
  }

  target_path.resize(target_length);
  return identity.Matches(target_path);
}

HWND FindExistingFuzeVpnWindow(const FuzeVpnActivationIdentity& identity) {
  HWND previous = nullptr;
  while (true) {
    HWND candidate = FindWindowExW(nullptr, previous,
                                   L"FLUTTER_RUNNER_WIN32_WINDOW", L"FuzeVPN");
    if (candidate == nullptr) {
      return nullptr;
    }
    previous = candidate;
    if (!IsFuzeVpnWindowClosing(candidate) && BelongsToFuzeVpnUi(candidate, identity)) {
      return candidate;
    }
  }
}

// Rights that other processes of the signed-in user keep on this process:
// identification, waiting, and ending it from Task Manager. Never
// PROCESS_VM_WRITE, PROCESS_VM_OPERATION, PROCESS_CREATE_THREAD,
// PROCESS_DUP_HANDLE, PROCESS_VM_READ or WRITE_DAC. The UI itself only ever
// uses its all-access pseudo-handle; elevated FuzeVPN helpers (an
// administrator's token, BUILTIN\Administrators enabled) and SYSTEM keep full
// access, as they could obtain it anyway.
constexpr DWORD kUiProcessUserRights = PROCESS_QUERY_LIMITED_INFORMATION |
    PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE | READ_CONTROL;
// Same idea for the main (platform) thread, which also runs the Dart isolate
// when Flutter merges the platform and UI threads: no THREAD_SET_CONTEXT (APC, context hijack),
// THREAD_SUSPEND_RESUME, THREAD_SET_INFORMATION or WRITE_DAC.
constexpr DWORD kUiThreadUserRights = THREAD_QUERY_LIMITED_INFORMATION |
    SYNCHRONIZE | READ_CONTROL;

// Replaces the DACL of one of this process's own kernel objects: SYSTEM and
// elevated administrators keep full access, the signed-in user and OWNER
// RIGHTS get `user_rights` only.
void RestrictOwnObjectAccess(HANDLE object, DWORD user_rights) {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return;
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<BYTE> storage(size);
  LPWSTR user = nullptr;
  const bool have_user = size != 0 &&
      GetTokenInformation(token, TokenUser, storage.data(), size, &size) &&
      ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &user);
  CloseHandle(token);
  if (!have_user) return;
  wchar_t rights[16]{};
  swprintf_s(rights, L"0x%08lx", static_cast<unsigned long>(user_rights));
  // OWNER RIGHTS (OW) replaces the implicit READ_CONTROL | WRITE_DAC of the
  // object owner: the user cannot rewrite this DACL to grant itself more.
  const std::wstring sddl = std::wstring(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;") + rights +
      L";;;OW)(A;;" + rights + L";;;" + user + L")";
  LocalFree(user);
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) return;
  BOOL present = FALSE, defaulted = FALSE;
  PACL dacl = nullptr;
  if (GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present && dacl) {
    SetSecurityInfo(object, SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    nullptr, nullptr, dacl, nullptr);
  }
  LocalFree(descriptor);
}

// The service trusts this signed executable. Make it harder for
// code running under the same standard account to take it over. A failure of
// any step leaves the default protections and never prevents startup.
void HardenUiProcess() {
  // Library search: application directory and System32 only, never the
  // current directory or PATH.
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
  // No AppInit DLLs, legacy global-hook DLLs, Winsock LSPs or legacy IMEs
  // injected into this process. TSF input methods are unaffected.
  PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension_points{};
  extension_points.DisableExtensionPoints = 1;
  SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &extension_points,
                             sizeof(extension_points));
  // No image from a network share or with a low integrity label, and System32
  // first for names that also exist there. Every import of this executable
  // is already loaded at this point.
  PROCESS_MITIGATION_IMAGE_LOAD_POLICY image_load{};
  image_load.NoRemoteImages = 1;
  image_load.NoLowMandatoryLabelImages = 1;
  image_load.PreferSystem32Images = 1;
  SetProcessMitigationPolicy(ProcessImageLoadPolicy, &image_load, sizeof(image_load));
  // Deliberately not enabled: dynamic-code prohibition (the Dart VM and
  // Flutter generate code) and the Microsoft-signed-only image policy (the
  // Flutter engine, plugins and OpenSSL are not Microsoft-signed).
  RestrictOwnObjectAccess(GetCurrentProcess(), kUiProcessUserRights);
  RestrictOwnObjectAccess(GetCurrentThread(), kUiThreadUserRights);
  // Defence in depth only. The process creator always receives a full-access
  // handle before this code runs (CreateProcess, possibly suspended), threads
  // that Flutter creates later keep the token's default DACL, and the token's
  // default DACL is deliberately left unchanged: it also secures every object
  // created without a descriptor, such as the single-instance mutex that a
  // second launch looks for. A same-account attacker can still drive this
  // signed executable; only API-signed server configurations, enforced by the
  // service (docs/server-authorization.md), remove its choice of server.
}

FuzeVpnSingleInstanceDecision ReuseExistingInstance(bool minimized, HANDLE* mutex) {
  const FuzeVpnActivationIdentity identity(CurrentExecutablePath());
  // The first instance can hold the mutex before Flutter has created its
  // window. Retry briefly so a double-click during startup remains silent. It
  // can also be ending, its window already gone: this launch then replaces it.
  return FuzeVpnTryReuseExistingWindow(
      minimized,
      [&identity]() { return FindExistingFuzeVpnWindow(identity); },
      [](HWND window) {
        return FuzeVpnPostActivation(window, AllowSetForegroundWindow, PostMessageW);
      }, [mutex]() {
        return FuzeVpnWaitForSingleInstance(mutex, kFuzeVpnSingleInstanceMutexName, 50);
      });
}

const fuzevpn::l10n::NativeCatalog& SavedLanguageCatalog() {
  std::string saved_language;
  ReadProtectedValue("app_language", &saved_language);
  return fuzevpn::l10n::ResolveNativeCatalog(saved_language);
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  HardenUiProcess();
  ExcludeHeapFromCrashReports();
  // Elevated shared-PC recovery helper: no window, no Flutter engine and no
  // single-instance activation of the unelevated UI that started it.
  if (const auto release_exit = RunElevatedRuntimeReleaseIfRequested();
      release_exit.has_value()) {
    return *release_exit;
  }
  auto command_line_arguments = GetCommandLineArguments();
  const bool minimized = FuzeVpnStartedMinimized(command_line_arguments);
  HANDLE instance_mutex =
      CreateMutexW(nullptr, TRUE, kFuzeVpnSingleInstanceMutexName);
  const DWORD instance_error = GetLastError();
  const auto instance_decision = FuzeVpnDecideSingleInstanceStartup(
      instance_mutex, instance_error,
      [minimized, &instance_mutex]() { return ReuseExistingInstance(minimized, &instance_mutex); },
      [instance_error]() {
        const auto& catalog = SavedLanguageCatalog();
        fuzevpn::l10n::ShowNativeError(catalog, L"FuzeVPN",
            instance_error == ERROR_ACCESS_DENIED
                ? catalog.other_rights_failure
                : catalog.startup_failure);
      });
  if (instance_decision != FuzeVpnSingleInstanceDecision::primary) {
    if (instance_mutex != nullptr) CloseHandle(instance_mutex);
    return instance_decision == FuzeVpnSingleInstanceDecision::reused
        ? EXIT_SUCCESS : EXIT_FAILURE;
  }

#ifdef _DEBUG
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger. Never in a published build:
  // closing the terminal it was started from, or Ctrl+C there, would end it
  // without the Quit confirmation, and a portable VPN with it.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }
#endif

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");
  // The default renderer compiles all its shaders before the first frame: the
  // window would appear about a second later (flutter/flutter#191860).
  project.set_impeller_switch(flutter::ImpellerSwitch::Disabled);

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1080, 680);
  if (!window.Create(L"FuzeVPN", origin, size)) {
    // Another launch must neither find the empty window nor wait for this one.
    window.Destroy();
    ReleaseMutex(instance_mutex);
    CloseHandle(instance_mutex);
    // Nobody asked for a launch at sign-in; an installer waits for this exit.
    if (!minimized && !window.exit_requested()) {
      const auto& catalog = SavedLanguageCatalog();
      fuzevpn::l10n::ShowNativeError(catalog, L"FuzeVPN", catalog.window_failure);
    }
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
    window.DestroyIfRequested();
  }

  if (!IsPersistentVpnServiceRunning()) {
    // Unsigned development builds still use the per-UI elevated broker and
    // must clean it up with the UI. A signed production service owns the
    // tunnel and kill switch independently; only an explicit Disconnect
    // command may remove those protections.
    // The authenticated, exclusive broker owns cleanup. A UI with no broker
    // must never start a new elevated runtime merely to stop another session.
    ShutdownPrivilegedBroker();
  }
  ::CoUninitialize();
  ReleaseMutex(instance_mutex);
  CloseHandle(instance_mutex);
  // FuzeVPN can already be opened again.
  UpdateChannel::FinishStoppedWork();
  return EXIT_SUCCESS;
}
