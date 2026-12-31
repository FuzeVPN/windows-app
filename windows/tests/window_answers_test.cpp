// SPDX-License-Identifier: MPL-2.0
// The production window, asked by the interface while Windows is slow to
// answer. The Flutter engine and the list of drivers are simulated. The window
// is never shown, and no service, driver or setting is changed.
#include <winsock2.h>
#include <windows.h>
#include <winsvc.h>
#include <atomic>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <flutter_windows.h>
#include <flutter/binary_messenger.h>
#include <flutter/dart_project.h>
#include <flutter/engine_method_result.h>
#include <flutter/method_channel.h>
#include <flutter/method_result_functions.h>
#include <flutter/plugin_registry.h>
#include <flutter/standard_method_codec.h>

// The engine only lends its messenger to the window.
#define FLUTTER_SHELL_PLATFORM_WINDOWS_CLIENT_WRAPPER_INCLUDE_FLUTTER_FLUTTER_ENGINE_H_
#define FLUTTER_SHELL_PLATFORM_WINDOWS_CLIENT_WRAPPER_INCLUDE_FLUTTER_FLUTTER_VIEW_CONTROLLER_H_
namespace flutter {
class FixtureMessenger : public BinaryMessenger {
 public:
  void Send(const std::string&, const uint8_t*, size_t, BinaryReply) const override {}
  void SetMessageHandler(const std::string&, BinaryMessageHandler next) override { handler = std::move(next); }
  BinaryMessageHandler handler;
};
class FlutterEngine : public PluginRegistry {
 public:
  FixtureMessenger* messenger() { return &messenger_; }
  FlutterDesktopPluginRegistrarRef GetRegistrarForPlugin(const std::string&) override { return nullptr; }
  void SetNextFrameCallback(std::function<void()>) {}
  void ReloadSystemFonts() {}
 private:
  FixtureMessenger messenger_;
};
class FixtureView {
 public:
  HWND GetNativeWindow() { return nullptr; }
};
class FlutterViewController {
 public:
  static inline FlutterViewController* current = nullptr;
  FlutterViewController(int, int, const DartProject&) { current = this; }
  ~FlutterViewController() { current = nullptr; }
  FlutterEngine* engine() { return &engine_; }
  FixtureView* view() { return &view_; }
  void ForceRedraw() {}
  std::optional<LRESULT> HandleTopLevelWindowProc(HWND, UINT, WPARAM, LPARAM) { return std::nullopt; }
 private:
  FlutterEngine engine_;
  FixtureView view_;
};
namespace internal {
ReplyManager::ReplyManager(BinaryReply reply_handler) : reply_handler_(std::move(reply_handler)) {}
ReplyManager::~ReplyManager() = default;
void ReplyManager::SendResponseData(const std::vector<uint8_t>* data) {
  if (!reply_handler_) return;
  reply_handler_(data && !data->empty() ? data->data() : nullptr, data ? data->size() : 0);
  reply_handler_ = nullptr;
}
}  // namespace internal
}  // namespace flutter

namespace answers_fixture {
int failures = 0;
void Check(bool value, const std::string& message) {
  if (value) return;
  ++failures;
  std::cerr << "FAIL: " << message << '\n';
}

// Lists no driver, and only once the test lets it: each request waits for its
// own turn, so that the second one can end before the first.
constexpr int kLists = 4;
std::atomic<int> lists{0};
std::atomic<bool> released[kLists + 1];
BOOL WINAPI ListDrivers(SC_HANDLE, SC_ENUM_TYPE, DWORD, DWORD, LPBYTE, DWORD, LPDWORD needed, LPDWORD count,
                        LPDWORD, LPCWSTR) {
  const int list = ++lists;
  for (int waited = 0; waited < 4000 && list <= kLists && !released[list]; waited += 10) Sleep(10);
  *needed = *count = 0;
  return TRUE;
}
// No restart is pending, whatever happened on this PC.
LSTATUS WINAPI NoKey(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY) { return ERROR_FILE_NOT_FOUND; }
}  // namespace answers_fixture

#define EnumServicesStatusExW answers_fixture::ListDrivers
#define RegOpenKeyExW answers_fixture::NoKey
#include "../runner/flutter_window.cpp"
#undef RegOpenKeyExW
#undef EnumServicesStatusExW

// What surrounds the window in the application and has no part in this test.
namespace answers_fixture {
std::atomic<fuzevpn_distribution::Mode> mode{fuzevpn_distribution::Mode::installed};
}
fuzevpn_distribution::Mode fuzevpn_distribution::CurrentMode() { return answers_fixture::mode; }
bool fuzevpn_maintenance::UiMaintenance::ShouldExit(const std::wstring&) noexcept { return false; }
void fuzevpn_portable_update::CompletePortableStart(const std::vector<std::string>&, const std::filesystem::path&) {}
void fuzevpn_diagnostics::ShutdownLocalDiagnostics() {}
void RegisterPlugins(flutter::PluginRegistry*) {}
void RegisterSecureStoreChannel(flutter::FlutterEngine*) {}
void RegisterOpenVpnChannel(flutter::FlutterEngine*) {}
void RegisterWireGuardChannel(flutter::FlutterEngine*) {}
void RegisterDiagnosticsChannel(flutter::FlutterEngine*) {}
bool InitializePrivilegedCallDispatcher(HWND) { return true; }
void ProcessPrivilegedCallCompletions() {}
void ShutdownPrivilegedCallDispatcher() {}
void RequestElevatedRuntimeRelease(std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>) {}
struct UpdateChannel::Impl {};
UpdateChannel::UpdateChannel(flutter::FlutterEngine*, HWND) {}
UpdateChannel::~UpdateChannel() = default;
void UpdateChannel::ProcessCompletions() {}
struct DiagnosticsStoreChannel::Impl {};
DiagnosticsStoreChannel::DiagnosticsStoreChannel(flutter::FlutterEngine*, HWND) {}
DiagnosticsStoreChannel::~DiagnosticsStoreChannel() = default;
void DiagnosticsStoreChannel::ProcessCompletions() {}
void DiagnosticsStoreChannel::PurgeExpired() {}
struct TlsTrustChannel::Impl {};
TlsTrustChannel::TlsTrustChannel(flutter::FlutterEngine*, HWND) {}
TlsTrustChannel::~TlsTrustChannel() = default;
void TlsTrustChannel::ProcessCompletions() {}
std::string Utf8FromUtf16(const wchar_t*) { return {}; }
std::vector<std::string> GetCommandLineArguments() { return {}; }
UINT FlutterDesktopGetDpiForMonitor(HMONITOR) { return 96; }

namespace answers_fixture {
using flutter::EncodableMap;
using flutter::EncodableValue;

// What the interface receives for one call.
struct Answer {
  int count = 0;
  DWORD thread = 0;
  std::string text;
};

// Asks the window like the interface does. The time the call takes is the time
// the window is frozen.
ULONGLONG Ask(const char* method, Answer* answer) {
  const auto& codec = flutter::StandardMethodCodec::GetInstance();
  const auto message = codec.EncodeMethodCall(flutter::MethodCall<EncodableValue>(method, nullptr));
  const ULONGLONG started = GetTickCount64();
  flutter::FlutterViewController::current->engine()->messenger()->handler(
      message->data(), message->size(), [answer](const uint8_t* reply, size_t size) {
        ++answer->count;
        answer->thread = GetCurrentThreadId();
        flutter::MethodResultFunctions<EncodableValue> result(
            [answer](const EncodableValue* value) {
              const auto* map = value ? std::get_if<EncodableMap>(value) : nullptr;
              const auto status = map ? map->find(EncodableValue("status")) : EncodableMap::const_iterator{};
              answer->text = map && status != map->end() ? std::get<std::string>(status->second) : "success";
            },
            [answer](const std::string& code, const std::string&, const EncodableValue*) { answer->text = code; },
            [answer] { answer->text = "not implemented"; });
        flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(reply, size, &result);
      });
  return GetTickCount64() - started;
}

// Runs the messages of the window until `done`, for a limited time.
template <typename Done>
bool Pump(Done done, DWORD limit = 5000) {
  const ULONGLONG started = GetTickCount64();
  while (!done()) {
    if (GetTickCount64() - started > limit) return false;
    MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
    MSG message;
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
  }
  return true;
}

void RunCases() {
  FlutterWindow window(flutter::DartProject(L"data"));
  Check(window.Create(L"FuzeVPN window answers test", Win32Window::Point(10, 10), Win32Window::Size(640, 360)),
        "the window opens");
  if (!flutter::FlutterViewController::current) return;

  // The settings page asks whether applications can be excluded.
  Answer first, second, name;
  const ULONGLONG frozen = Ask("splitTunnelAppsAvailability", &first);
  Check(frozen < 1000, "the window is frozen while Windows lists the drivers, " + std::to_string(frozen) + " ms");
  Check(Pump([] { return lists == 1; }), "the drivers are listed");
  Check(first.count == 0, "no answer before the drivers are listed");
  Ask("getDeviceName", &name);
  Check(name.count == 1, "the window still answers another call");

  // The page is opened again meanwhile. Each request gets its own answer.
  mode = fuzevpn_distribution::Mode::portable;
  Ask("splitTunnelAppsAvailability", &second);
  Check(Pump([] { return lists == 2; }), "the second request does not wait for the first");
  released[2] = true;
  Check(Pump([&] { return second.count != 0; }) && second.text == "portable" && first.count == 0,
        "the second request gets its own answer first, " + second.text);
  released[1] = true;
  Check(Pump([&] { return first.count != 0; }) && first.text == "not_bundled",
        "the first request gets its own answer, " + first.text);
  Check(first.thread == GetCurrentThreadId() && second.thread == GetCurrentThreadId(),
        "an answer is sent from another thread than the window's");

  // FuzeVPN is quit while Windows still lists the drivers.
  Answer closed;
  Ask("splitTunnelAppsAvailability", &closed);
  Check(Pump([] { return lists == 3; }), "the drivers are listed again");
  SendMessageW(window.GetHandle(), WM_APP + 98, 0, 0);
  const ULONGLONG started = GetTickCount64();
  window.DestroyIfRequested();
  Check(GetTickCount64() - started < 1000, "Quit waits for the drivers");
  Check(!window.GetHandle() && !flutter::FlutterViewController::current, "the window and the engine are gone");
  Check(closed.count == 1 && closed.text == "window_unavailable", "the waiting request is answered, " + closed.text);
  released[3] = true;
  Pump([] { return false; }, 300);
  Check(first.count == 1 && second.count == 1 && closed.count == 1, "a request is answered more than once");
}
}  // namespace answers_fixture

int main() {
  answers_fixture::RunCases();
  if (answers_fixture::failures == 0) std::cout << "PASS: the window answers without waiting for Windows\n";
  return answers_fixture::failures == 0 ? 0 : 1;
}
