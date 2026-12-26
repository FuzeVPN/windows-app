// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_UPDATE_CHANNEL_H_
#define RUNNER_UPDATE_CHANNEL_H_
#include <windows.h>
#include <memory>
#include <flutter/flutter_engine.h>
constexpr UINT kUpdateCompletedMessage = WM_APP + 43;
class UpdateChannel final {
 public:
  UpdateChannel(flutter::FlutterEngine* engine, HWND window);
  // Never waits for the network or for Windows: the work in progress stops by
  // itself and removes its files.
  ~UpdateChannel();
  void ProcessCompletions();
  // Leaves this work some time, once nothing holds back another launch.
  static bool FinishStoppedWork(DWORD timeout_ms = 10000);
 private:
  struct Impl;
  // Shared with the worker, which can outlive the window.
  std::shared_ptr<Impl> impl_;
};
#endif
