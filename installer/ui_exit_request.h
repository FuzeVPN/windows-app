// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <windows.h>
#include <sddl.h>
#include <string>

#include "maintenance_state.h"

namespace fuzevpn::installer {
// Create the per-attempt signal before publishing the GUID in the gate. An
// application started in another session can wait on it but cannot reset it.
class UiExitRequest {
 public:
  explicit UiExitRequest(const std::wstring& transaction) {
    const auto name = fuzevpn_maintenance::ExitEvent(transaction);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;BU)",
        SDDL_REVISION_1, &descriptor, nullptr)) return;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    event_ = CreateEventW(&security, TRUE, TRUE, name.c_str());
    LocalFree(descriptor);
  }
  ~UiExitRequest() { if (event_) CloseHandle(event_); }
  UiExitRequest(const UiExitRequest&) = delete;
  UiExitRequest& operator=(const UiExitRequest&) = delete;
  // BeginMaintenance ends before the files are copied. Windows Installer runs
  // all elevated actions of a transaction in one process, which ends with the
  // transaction or with a crashed installer: leaving the handle open there also
  // turns away an application opened during the copy, and a stale gate still
  // lets it open for diagnostics.
  void KeepUntilProcessExit() { event_ = nullptr; }
 private:
  HANDLE event_ = nullptr;
};
}  // namespace fuzevpn::installer
