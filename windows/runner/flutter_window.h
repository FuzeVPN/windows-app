#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

#include <future>
#include <memory>
#include <vector>

#include "win32_window.h"
#include "maintenance_state.h"
#include "session_end.h"
#include "update_channel.h"
#include "diagnostics_store.h"
#include "tls_trust_channel.h"

// A window that does nothing but host a Flutter view.
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|.
  explicit FlutterWindow(const flutter::DartProject& project);
  virtual ~FlutterWindow();

  // For the main message loop, between two messages: destroys the window once
  // its exit was requested.
  void DestroyIfRequested();
  // After a failed Create: an installation is waiting for FuzeVPN to close.
  bool exit_requested() const { return exit_requested_; }

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  void RegisterWindowChannel();
  void HandleWindowCall(
      HWND window, const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void BeginSessionEndCleanup(HWND window, const flutter::EncodableValue* arguments,
                              flutter::MethodResult<flutter::EncodableValue>* result);
  // Computes an answer on another thread: the window keeps working meanwhile.
  void AnswerInBackground(
      flutter::EncodableValue (*compute)(),
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void SendBackgroundAnswers();
  void NotifyDart(const char* method);
  // A message can come from the loop of a menu or a dialog that a call of the
  // Flutter engine opened: destroying the engine there would leave that call
  // running on freed objects. Only the main loop destroys the window.
  void RequestExit();
  // Windows is ending the session (sign-out, restart, shutdown): Dart runs
  // the clean shutdown path (a portable copy stops the VPN, which releases
  // its kill switch) while WM_ENDSESSION waits for it, within a deadline.
  // False while an earlier one is still being waited for.
  bool BeginSessionEnd();
  void WaitForSessionEndCleanup();

  // The project to run.
  flutter::DartProject project_;

  // The Flutter instance hosted by this window.
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>>
      window_channel_;
  HANDLE connectivity_notification_ = nullptr;
  // Set on a PC with modern standby only.
  HPOWERNOTIFY standby_notification_ = nullptr;
  bool tray_available_ = false;
  bool exit_requested_ = false;
  fuzevpn_maintenance::UiMaintenance maintenance_;
  std::wstring maintenance_image_;
  fuzevpn_window::SessionEndCleanup session_end_;
  std::unique_ptr<UpdateChannel> update_channel_;
  std::unique_ptr<DiagnosticsStoreChannel> diagnostics_store_channel_;
  std::unique_ptr<TlsTrustChannel> tls_trust_channel_;
  // Only the window's thread touches these: Flutter results never leave it,
  // including destruction.
  struct BackgroundAnswer {
    std::future<flutter::EncodableValue> value;
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result;
  };
  std::vector<BackgroundAnswer> background_answers_;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_
