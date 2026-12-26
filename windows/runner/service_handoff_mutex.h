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
  // `wait_ms`: how long a holder that is finishing is waited for.
  bool Acquire(DWORD wait_ms = 0) {
    if (handle_) { SetLastError(ERROR_INVALID_HANDLE); return false; }
    if (!fuzevpn_ipc::BindMachineRuntimeNamespace()) return false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const bool acquired = AcquireWith(&attributes, wait_ms);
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
  bool AcquireWith(SECURITY_ATTRIBUTES* attributes, DWORD wait_ms) {
    handle_ = CreateMutexW(attributes, FALSE, kHelperPrivateMutex);
    if (!handle_) return false;
    DWORD error = ERROR_SUCCESS;
    if (!Secure(handle_, &error)) { SetLastError(error); return false; }
    const DWORD waited = WaitForSingleObject(handle_, wait_ms);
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
// The portable helper keeps this event, in the same private namespace, for as
// long as it holds the reservation. It is a promise to start the installed
// service once the portable engine has ended, should the service ask for it.
constexpr wchar_t kDeferredStartEvent[] = L"FuzeVPNPrivilegedRuntimeV2\\PortableDeferredStart";

class DeferredServiceStart final {
 public:
  DeferredServiceStart() = default;
  ~DeferredServiceStart() { if (event_) CloseHandle(event_); }
  DeferredServiceStart(const DeferredServiceStart&) = delete;
  DeferredServiceStart& operator=(const DeferredServiceStart&) = delete;
  // The reservation is held. Without the event the service refuses to run
  // for as long as the engine does, as it did before.
  void Promise() {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (event_ || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    event_ = CreateEventW(&attributes, TRUE, FALSE, kDeferredStartEvent);
    LocalFree(descriptor);
  }
  bool promised() const { return event_ != nullptr; }
  // The engine has ended. True once at most: a later stop is the user's.
  bool Take() {
    if (!event_) return false;
    const bool asked = WaitForSingleObject(event_, 0) == WAIT_OBJECT_0;
    CloseHandle(event_);
    event_ = nullptr;
    return asked;
  }
 private:
  HANDLE event_ = nullptr;
};

// Service side. False without a helper that promises to start the service.
inline bool AskForDeferredStart() {
  if (!fuzevpn_ipc::BindMachineRuntimeNamespace()) return false;
  HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, kDeferredStartEvent);
  if (!event) return false;
  const bool asked = SetEvent(event) != FALSE;
  CloseHandle(event);
  return asked;
}

enum class RuntimeClaim { acquired, deferred, refused };
// The runtime is claimed again after the request: the engine may have ended,
// and its helper found no request, just before.
template <typename Acquire, typename Ask>
RuntimeClaim ClaimRuntimeOrDefer(Acquire&& acquire, Ask&& ask) {
  if (acquire()) return RuntimeClaim::acquired;
  if (!ask()) return RuntimeClaim::refused;
  return acquire() ? RuntimeClaim::acquired : RuntimeClaim::deferred;
}
}  // namespace fuzevpn_handoff
#endif
