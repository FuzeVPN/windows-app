#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

#include <memory>

#include "win32_window.h"
#include "maintenance_state.h"
#include "update_channel.h"
#include "diagnostics_store.h"
#include "tls_trust_channel.h"

// A window that does nothing but host a Flutter view.
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|.
  explicit FlutterWindow(const flutter::DartProject& project);
  virtual ~FlutterWindow();

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  void RegisterWindowChannel();
  void NotifyDart(const char* method);
  // Windows is ending the session (sign-out, restart, shutdown): Dart runs
  // the clean shutdown path (a portable copy stops the VPN, which releases
  // its kill switch) while WM_ENDSESSION waits for it, within a deadline.
  void BeginSessionEnd();
  void WaitForSessionEndCleanup();

  // The project to run.
  flutter::DartProject project_;

  // The Flutter instance hosted by this window.
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>>
      window_channel_;
  HANDLE connectivity_notification_ = nullptr;
  bool tray_available_ = false;
  fuzevpn_maintenance::UiMaintenance maintenance_;
  std::wstring maintenance_image_;
  bool session_ending_ = false;
  bool session_end_acknowledged_ = false;
  bool session_cleanup_running_ = false;
  bool waiting_for_session_end_ = false;
  std::unique_ptr<UpdateChannel> update_channel_;
  std::unique_ptr<DiagnosticsStoreChannel> diagnostics_store_channel_;
  std::unique_ptr<TlsTrustChannel> tls_trust_channel_;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_
