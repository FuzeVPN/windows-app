// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_PRIVILEGED_BROKER_H_
#define RUNNER_PRIVILEGED_BROKER_H_

#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <flutter/encodable_value.h>
#include <flutter/method_call.h>
#include <flutter/method_result.h>

// Returns an exit code only for the native broker command line. Normal Flutter
// launches return std::nullopt and stay at the caller's unelevated integrity.
std::optional<int> RunPrivilegedBrokerIfRequested();

// Sends one allow-listed VPN operation to the elevated broker. The original
// Flutter result receives the broker's standard success/error envelope. The
// only identity material that may be returned is a WireGuard public key.
void ForwardPrivilegedCall(
    const std::string& scope,
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result,
    bool start_if_missing);

// Every native_diagnostic.log writer uses this UTC stamp: the local reader
// drops any line whose first 24 characters do not have exactly this shape.
inline std::string FormatNativeDiagnosticTimestamp(const SYSTEMTIME& utc) {
  char timestamp[32]{};
  std::snprintf(timestamp, sizeof(timestamp), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute,
                utc.wSecond, utc.wMilliseconds);
  return timestamp;
}

bool IsPrivilegedBrokerRunning();
// false only for confirmed absence; nullopt preserves SCM/process-query errors.
std::optional<bool> PrivilegedRuntimePresence(bool* detection_failed = nullptr);

// Reports an unknown runtime state without implying that a VPN disconnect
// failed. Only a fixed error code and the numeric Windows error leave native
// code; registry paths and other users' runtime information are never exposed.
void CompleteRuntimeStatusFailure(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result,
    bool detection_failed = false);
void CompleteRuntimeStatusFailure(
    flutter::MethodResult<flutter::EncodableValue>* result,
    bool detection_failed = false);

// True only when the signed persistent service is available. The UI uses this
// distinction at shutdown so it never tears down a service-owned tunnel or
// kill switch merely because the window/process exits.
bool IsPersistentVpnServiceRunning();

#ifndef FUZEVPN_SERVICE_PROCESS
constexpr UINT kPrivilegedCallCompletedMessage = 0x8000 + 42;  // WM_APP + 42.
bool InitializePrivilegedCallDispatcher(HWND window);
void ProcessPrivilegedCallCompletions();
// Must run on the platform thread, before the Flutter engine is destroyed.
void ShutdownPrivilegedCallDispatcher();

// Platform thread. Asks the installed service, out of band (never queued
// behind the request in flight), to interrupt the connect being dispatched
// for this Windows account. Succeeds with {"cancelled": bool}; false when
// nothing was in flight or no cancellation channel exists (portable mode, an
// older service). The cancelled connect then fails like a timeout and keeps
// its fail-closed policy until the Disconnect the UI sends next.
void RequestPrivilegedConnectCancellation(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

// Platform thread. Shared-PC recovery: relaunches this signed UI elevated
// (UAC prompt) with --fuzevpn-release-runtime, which asks the service to
// disconnect and release a runtime that another Windows account owns. The
// service grants it only to an elevated BUILTIN\Administrators token.
// Succeeds with {"status": "released" | "cancelled" | "refused" |
// "unsupported" | "failed", "win32_error": int}.
void RequestElevatedRuntimeRelease(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

// Called first by the UI entry point: runs the elevated release helper
// without any window or Flutter engine and returns its exit code (0 released,
// 5 refused or not elevated, 50 portable, other Windows errors otherwise).
std::optional<int> RunElevatedRuntimeReleaseIfRequested();
#endif

// Best-effort lifecycle cleanup used after both tunnel engines are stopped.
void ShutdownPrivilegedBroker();

#endif  // RUNNER_PRIVILEGED_BROKER_H_
