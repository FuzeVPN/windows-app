// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SERVICE_HANDOFF_MUTEX_H_
#define RUNNER_SERVICE_HANDOFF_MUTEX_H_
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include "runtime_namespace.h"
#include "service_idle_handoff.h"

namespace fuzevpn_handoff {
// Prefix: fuzevpn_ipc::kMachineRuntimeNamespace. Only a token with the
// Administrators group enabled (elevated helper, SYSTEM service) can create or
// open this namespace, and it is shared by every session.
constexpr wchar_t kHelperPrivateMutex[] = L"FuzeVPNPrivilegedRuntimeV2\\PortableHandoff";

// The authoritative hand-off reservation lives in the administrators' private
// namespace: unlike a Global\ name, no other account can pre-create or hold
// it to block portable mode or service installation.
// The historical public name (kHelperMutex) is still taken while reserved:
// it is the marker read by the unelevated "is a hand-off active?" probe and
// keeps exclusion with older FuzeVPN helpers that only know that name. Only a
// public mutex owned by SYSTEM/Administrators with a protected SYSTEM/admin
// DACL counts (an older FuzeVPN holder makes the reservation busy). One
// created by another account is ignored: squatting it can no longer block
// anything, the probe merely declines to start the service unelevated.
class Reservation final {
 public:
  ~Reservation() {
    if (marker_owned_) ReleaseMutex(marker_);
    if (marker_) CloseHandle(marker_);
    if (owned_) ReleaseMutex(handle_);
    if (handle_) CloseHandle(handle_);
  }
  Reservation() = default;
  Reservation(const Reservation&) = delete;
  Reservation& operator=(const Reservation&) = delete;
  bool Acquire() {
    if (handle_) { SetLastError(ERROR_INVALID_HANDLE); return false; }
    if (!fuzevpn_ipc::BindMachineRuntimeNamespace()) return false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const bool acquired = AcquireWith(&attributes);
    const DWORD error = GetLastError();
    LocalFree(descriptor);
    SetLastError(error);
    return acquired;
  }
 private:
  // SYSTEM/administrators owner, protected DACL granting only SYSTEM/admins.
  static bool Secure(HANDLE handle, DWORD* error) {
    PSID owner = nullptr; PACL acl = nullptr;
    PSECURITY_DESCRIPTOR current = nullptr;
    const DWORD status = GetSecurityInfo(handle, SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &current);
    bool secure = status == ERROR_SUCCESS && owner && acl &&
        (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
    SECURITY_DESCRIPTOR_CONTROL control = 0; DWORD revision = 0;
    secure = secure && GetSecurityDescriptorControl(current, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0;
    for (DWORD index = 0; secure && index < acl->AceCount; ++index) {
      void* raw = nullptr;
      if (!GetAce(acl, index, &raw)) { secure = false; break; }
      const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
      if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
          (ace->Header.AceFlags & (INHERITED_ACE | INHERIT_ONLY_ACE)) != 0 ||
          !(IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinLocalSystemSid) ||
            IsWellKnownSid(const_cast<DWORD*>(&ace->SidStart), WinBuiltinAdministratorsSid))) secure = false;
    }
    if (current) LocalFree(current);
    if (error) *error = secure ? ERROR_SUCCESS : (status == ERROR_SUCCESS ? ERROR_ACCESS_DENIED : status);
    return secure;
  }
  bool AcquireWith(SECURITY_ATTRIBUTES* attributes) {
    handle_ = CreateMutexW(attributes, FALSE, kHelperPrivateMutex);
    if (!handle_) return false;
    DWORD error = ERROR_SUCCESS;
    if (!Secure(handle_, &error)) { SetLastError(error); return false; }
    const DWORD waited = WaitForSingleObject(handle_, 0);
    owned_ = waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED;
    if (!owned_) { SetLastError(waited == WAIT_FAILED ? GetLastError() : ERROR_BUSY); return false; }
    marker_ = CreateMutexW(attributes, FALSE, kHelperMutex);
    if (marker_ && !Secure(marker_, nullptr)) {
      // Created by another account: ignore it entirely.
      CloseHandle(marker_);
      marker_ = nullptr;
    } else if (marker_) {
      const DWORD marked = WaitForSingleObject(marker_, 0);
      marker_owned_ = marked == WAIT_OBJECT_0 || marked == WAIT_ABANDONED;
      if (!marker_owned_ && marked != WAIT_FAILED) {
        // A trusted holder (an older FuzeVPN helper or installer) is active.
        ReleaseMutex(handle_);
        owned_ = false;
        SetLastError(ERROR_BUSY);
        return false;
      }
    }
    SetLastError(ERROR_SUCCESS);
    return true;
  }
  HANDLE handle_ = nullptr;
  HANDLE marker_ = nullptr;
  bool owned_ = false;
  bool marker_owned_ = false;
};
}  // namespace fuzevpn_handoff
#endif
