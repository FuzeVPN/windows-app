// SPDX-License-Identifier: MPL-2.0
#include "privileged_broker.h"
#include "api_bootstrap_resolver.h"
#include "split_tunnel_domains.h"
#include "broker_io.h"
#include "broker_security.h"
#include "broker_protocol.h"
#include "broker_passive_connect.h"
#include "broker_development_policy.h"
#include "broker_pipe_listener.h"
#include "broker_pipe_server.h"
#include "connect_cancellation.h"
#include "server_authorization.h"
#include "service_session_policy.h"
#include "installation_security.h"
#include "distribution_mode.h"
#include "portable_runtime.h"
#include "portable_runtime_client.h"
#include "portable_service_lease_journal.h"
#include "maintenance_service_config.h"
#include "maintenance_state.h"
#include "native_dialog_localization.h"
#include "runtime_ownership.h"
#include "service_idle_handoff.h"
#include "service_handoff_mutex.h"
#include "shutdown_order.h"
#include "service_pipe_endpoint.h"
#include "diagnostics_snapshot.h"
#include "openvpn_diagnostic_state.h"

#include "openvpn_tunnel.h"
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
#include "openvpn_core_module.h"
#include "openvpn_dco_driver.h"
#endif
#include "network_protection.h"
#include "protected_store.h"
#include "privileged_runtime.h"
#include "wireguard_tunnel.h"

#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <softpub.h>
#include <wintrust.h>
#include <winsvc.h>
#include <wtsapi32.h>

// Owner-session checks of the service (WTSEnumerateSessions/WTSQueryUserToken).
#pragma comment(lib, "wtsapi32.lib")

#include <chrono>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <flutter/standard_method_codec.h>

namespace {

#if FUZEVPN_DEVELOPMENT_BROKER
// Unsigned development broker: development test builds only.
constexpr wchar_t kBrokerSwitch[] = L"--fuzevpn-privileged-broker";
#endif
constexpr wchar_t kPortableBrokerSwitch[] = L"--fuzevpn-portable-broker";
constexpr wchar_t kServiceSwitch[] = L"--fuzevpn-vpn-service";
constexpr wchar_t kInstallServiceSwitch[] = L"--fuzevpn-install-service";
constexpr wchar_t kUninstallServiceSwitch[] =
    L"--fuzevpn-uninstall-service";
constexpr wchar_t kVpnServiceName[] = L"FuzeVPNService";
constexpr wchar_t kServiceExecutableName[] = L"fuzevpn-service.exe";
constexpr wchar_t kUiExecutableName[] = L"fuzevpn_windows.exe";
constexpr uint32_t kFrameMagic = 0x31455056;  // "VPE1", little endian.
constexpr uint32_t kFrameVersion = 1;
constexpr uint32_t kResponseAckMagic = 0x314B4341;  // "ACK1".
constexpr uint32_t kMaximumPayloadBytes = 1024 * 1024;
constexpr DWORD kBrokerStartupTimeoutMs = 30000;
constexpr DWORD kBrokerResponseTimeoutMs = 75000;
// Server side of each request pipe instance. The UI writes its whole request
// as soon as it connects and acknowledges the response as soon as it has read
// it, so an admitted client that stays silent can hold its instance only this
// long (it used to be the 75 s client response budget); the service serves
// the other instances meanwhile (fuzevpn_ipc::kServiceRequestPipeInstances).
// The dispatch itself is not bounded by these values.
constexpr DWORD kServerRequestReadTimeoutMs = 5000;
constexpr DWORD kServerResponseTimeoutMs = 10000;
// Out-of-band cancellation channel of the runtime (connect_cancellation.h).
constexpr wchar_t kCancellationPipeSuffix[] = L"-cancel";
constexpr DWORD kCancellationExchangeTimeoutMs = 3000;
constexpr uint32_t kCancellationPipeBufferBytes = 4096;

struct FrameHeader {
  uint32_t magic;
  uint32_t version;
  uint32_t payload_size;
};

enum class ExchangeFailure {
  kNone,
  kBrokerUnavailable,
  kInstallationRequired,
  kPortableFolderUnsupported,
  kPortableFileUnavailable,
  kPortableAccessDenied,
  kElevationCancelled,
  kPortableBusy,
  kPortableCopyActive,
  kInstalledCopyActive,
  kOtherAccountActive,
  kRequestWriteFailed,
  kResponseUnavailable,
};

std::mutex client_mutex;
HANDLE launched_broker_process = nullptr;  // Retained until dispatcher shutdown.
std::filesystem::path launched_portable_engine;
std::atomic<DWORD> launched_broker_pid{0};
// Also held to write the three above. The thread that interrupts a connect
// reads them under it alone: client_mutex is held during that whole connect.
std::mutex launched_broker_mutex;
HANDLE client_cancel_event = nullptr;
SERVICE_STATUS_HANDLE service_status_handle = nullptr;
HANDLE service_stop_event = nullptr;
HANDLE service_yield_event = nullptr;
std::atomic<bool> service_accepts_yield{false};
fuzevpn_handoff::IdleRequest service_idle_request;
std::atomic<DWORD> service_checkpoint{0};
fuzevpn::RuntimeOwnership runtime_ownership;
// Queued by the SCM handler, decided by the serialized service worker.
fuzevpn_session::LogoffQueue service_logoff_queue;
// Whether Windows reports a shutdown in progress (test seam).
bool SystemShuttingDown() { return GetSystemMetrics(SM_SHUTTINGDOWN) != 0; }
bool (*system_shutting_down)() = SystemShuttingDown;
// Set while the service's ovpn-dco upgrade thread runs: no idle
// handoff may give the machine runtime to another process meanwhile.
std::atomic<bool> dco_upgrade_running{false};
// Account whose cancellable connect the worker is dispatching right now.
std::mutex cancellation_mutex;
std::string cancellable_request_owner;

void Wipe(std::vector<uint8_t>* bytes) {
  if (bytes != nullptr && !bytes->empty()) {
    SecureZeroMemory(bytes->data(), bytes->size());
    bytes->clear();
  }
}

std::optional<std::filesystem::path> CurrentExecutablePath() {
  std::wstring executable(32768, L'\0');
  const DWORD length = GetModuleFileNameW(
      nullptr, executable.data(), static_cast<DWORD>(executable.size()));
  if (length == 0 || length >= executable.size()) {
    return std::nullopt;
  }
  executable.resize(length);
  return std::filesystem::path(executable);
}

std::optional<std::filesystem::path> SiblingExecutable(
    const wchar_t* filename) {
  const auto current = CurrentExecutablePath();
  if (!current.has_value()) {
    return std::nullopt;
  }
  return current->parent_path() / filename;
}


LONG FileTrustStatus(const std::wstring& executable) {
  WINTRUST_FILE_INFO file{};
  file.cbStruct = sizeof(file);
  file.pcwszFilePath = executable.c_str();
  GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  WINTRUST_DATA trust{};
  trust.cbStruct = sizeof(trust);
  trust.dwUIChoice = WTD_UI_NONE;
  trust.fdwRevocationChecks = WTD_REVOKE_NONE;
  trust.dwUnionChoice = WTD_CHOICE_FILE;
  trust.pFile = &file;
  trust.dwStateAction = WTD_STATEACTION_VERIFY;
  trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
  const LONG status = WinVerifyTrust(nullptr, &policy, &trust);
  trust.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &policy, &trust);
  return status;
}

bool IsFileTrusted(const std::wstring& executable) {
  return FileTrustStatus(executable) == ERROR_SUCCESS;
}

#if FUZEVPN_DEVELOPMENT_BROKER
// Development test builds (FUZEVPN_ALLOW_PORTABLE_DEV=ON) only: an unsigned
// pair installed in a protected location may use the elevated broker.
bool IsUnsignedDevelopmentPair() {
  const auto ui = SiblingExecutable(kUiExecutableName);
  const auto service = SiblingExecutable(kServiceExecutableName);
  return ui.has_value() && service.has_value() &&
         fuzevpn_broker::IsDevelopmentBrokerPair(FileTrustStatus(ui->wstring()),
                                                 FileTrustStatus(service->wstring()));
}
#else
// Production policy: the development broker is not compiled in. Its callers
// keep only their signed-service and portable branches.
constexpr bool IsUnsignedDevelopmentPair() { return false; }
#endif

bool IsCurrentExecutableTrusted() {
  const auto executable = CurrentExecutablePath();
  return executable.has_value() && IsFileTrusted(executable->wstring());
}

bool QueryProcessImage(HANDLE process, std::wstring* image) {
  image->assign(32768, L'\0');
  DWORD size = static_cast<DWORD>(image->size());
  if (!QueryFullProcessImageNameW(process, 0, image->data(), &size) ||
      size == 0) {
    image->clear();
    return false;
  }
  image->resize(size);
  return true;
}

// Caller authorization of the service pipe: exactly the signed UI executable
// installed beside this service (same full path, case-insensitive), never a
// same-named copy elsewhere. Pure so that native tests execute it.
template <typename Trust>
bool IsAuthorizedUiImage(const std::wstring& client_image,
                         const std::wstring& expected_ui, Trust&& trusted) {
  if (client_image.empty() || expected_ui.empty() ||
      client_image.size() > 32767 || expected_ui.size() > 32767 ||
      client_image.find(L'\0') != std::wstring::npos) return false;
  return CompareStringOrdinal(client_image.c_str(), static_cast<int>(client_image.size()),
                              expected_ui.c_str(), static_cast<int>(expected_ui.size()),
                              TRUE) == CSTR_EQUAL &&
         trusted(client_image);
}

bool IsTrustedUiProcess(HANDLE process) {
  std::wstring client_image;
  if (!QueryProcessImage(process, &client_image)) {
    return false;
  }
  const auto expected_ui = SiblingExecutable(kUiExecutableName);
  if (!expected_ui.has_value()) {
    return false;
  }
  return IsAuthorizedUiImage(client_image, expected_ui->wstring(),
                             [](const std::wstring& image) { return IsFileTrusted(image); });
}

// Enables SE_DEBUG_NAME on a per-thread copy of the process token only: the
// request worker and the cancellation thread inspect callers concurrently,
// and no other thread (engine code in particular) ever runs with it enabled.
class ScopedProcessInspectionPrivilege final {
 public:
  ScopedProcessInspectionPrivilege() {
    HANDLE existing = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &existing)) {
      // Already impersonating: never replace or revert that identity. The
      // inspection then runs without the privilege and may be refused.
      CloseHandle(existing);
      return;
    }
    if (!ImpersonateSelf(SecurityImpersonation)) return;
    impersonating_ = true;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY |
        TOKEN_ADJUST_PRIVILEGES, TRUE, &token_)) {
      token_ = nullptr;
      return;
    }
    TOKEN_PRIVILEGES requested{};
    requested.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME,
                              &requested.Privileges[0].Luid)) return;
    requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    DWORD returned = 0;
    // A different administrator's UAC token may need this existing privilege
    // to inspect the parent token. It is restored before handling any command.
    restore_ = AdjustTokenPrivileges(token_, FALSE, &requested,
        sizeof(previous_), &previous_, &returned) != FALSE;
  }
  ~ScopedProcessInspectionPrivilege() {
    if (restore_)
      AdjustTokenPrivileges(token_, FALSE, &previous_, 0, nullptr, nullptr);
    if (token_ != nullptr) CloseHandle(token_);
    if (impersonating_) RevertToSelf();
  }
  ScopedProcessInspectionPrivilege(const ScopedProcessInspectionPrivilege&) = delete;
  ScopedProcessInspectionPrivilege& operator=(const ScopedProcessInspectionPrivilege&) = delete;

 private:
  HANDLE token_ = nullptr;
  TOKEN_PRIVILEGES previous_{};
  bool restore_ = false;
  bool impersonating_ = false;
};

HANDLE ServiceClientToken(HANDLE pipe) {
  ULONG process_id = 0;
  if (!GetNamedPipeClientProcessId(pipe, &process_id) || process_id == 0) {
    return nullptr;
  }
  ScopedProcessInspectionPrivilege inspection_privilege;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                               static_cast<DWORD>(process_id));
  if (process == nullptr || !IsTrustedUiProcess(process)) {
    if (process != nullptr) CloseHandle(process);
    return nullptr;
  }
  HANDLE process_token = nullptr;
  HANDLE impersonation_token = nullptr;
  if (OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE,
                       &process_token)) {
    DuplicateTokenEx(process_token, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                     SecurityImpersonation, TokenImpersonation,
                     &impersonation_token);
    CloseHandle(process_token);
  }
  CloseHandle(process);
  return impersonation_token;
}

bool ReadExactOverlapped(HANDLE pipe, HANDLE cancel, void* buffer, DWORD size,
                         ULONGLONG deadline = 0) {
  return fuzevpn_ipc::Transfer(pipe, cancel, buffer, size, false,
      deadline == 0 ? GetTickCount64() + kBrokerResponseTimeoutMs : deadline);
}

bool WriteExactOverlapped(HANDLE pipe, HANDLE cancel, const void* buffer,
                          DWORD size, ULONGLONG deadline = 0) {
  return fuzevpn_ipc::Transfer(pipe, cancel, const_cast<void*>(buffer), size, true,
      deadline == 0 ? GetTickCount64() + kBrokerResponseTimeoutMs : deadline);
}

bool ReadFrameOverlapped(HANDLE pipe, HANDLE parent,
                         std::vector<uint8_t>* payload,
                         ULONGLONG deadline = 0) {
  if (deadline == 0) deadline = GetTickCount64() + kBrokerResponseTimeoutMs;
  FrameHeader header{};
  if (!ReadExactOverlapped(pipe, parent, &header, sizeof(header), deadline) ||
      header.magic != kFrameMagic || header.version != kFrameVersion ||
      header.payload_size == 0 ||
      header.payload_size > kMaximumPayloadBytes) {
    return false;
  }
  payload->assign(header.payload_size, 0);
  return ReadExactOverlapped(pipe, parent, payload->data(),
                             header.payload_size, deadline);
}

bool WriteFrameOverlapped(HANDLE pipe, HANDLE parent,
                          const std::vector<uint8_t>& payload,
                          ULONGLONG deadline = 0) {
  if (deadline == 0) deadline = GetTickCount64() + kBrokerResponseTimeoutMs;
  if (payload.empty() || payload.size() > kMaximumPayloadBytes) {
    return false;
  }
  const FrameHeader header{kFrameMagic, kFrameVersion,
                           static_cast<uint32_t>(payload.size())};
  return WriteExactOverlapped(pipe, parent, &header, sizeof(header), deadline) &&
         WriteExactOverlapped(pipe, parent, payload.data(),
                              header.payload_size, deadline);
}

// Every server pipe instance is listened on through fuzevpn_ipc::PipeListener
// (broker_pipe_listener.h): armed before its name is published, re-armed
// right after each client, and released with DisconnectNamedPipe plus a
// bounded back-off after any listen failure such as ERROR_NO_DATA.
using RequestPipeListener = fuzevpn_ipc::PipeListener<>;

// Server side of one admitted request: short deadlines for the client's own
// I/O, none for the privileged work itself.
ULONGLONG ServerRequestDeadline() { return GetTickCount64() + kServerRequestReadTimeoutMs; }
ULONGLONG ServerResponseDeadline() { return GetTickCount64() + kServerResponseTimeoutMs; }

bool TokenUserSid(HANDLE token, std::vector<BYTE>* storage, PSID* sid) {
  DWORD required = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &required);
  if (required == 0) {
    return false;
  }
  storage->assign(required, 0);
  if (!GetTokenInformation(token, TokenUser, storage->data(), required,
                           &required)) {
    storage->clear();
    return false;
  }
  const auto* user = reinterpret_cast<const TOKEN_USER*>(storage->data());
  if (!IsValidSid(user->User.Sid)) {
    storage->clear();
    return false;
  }
  *sid = user->User.Sid;
  return true;
}

bool ProcessUserSid(HANDLE process, std::vector<BYTE>* storage, PSID* sid) {
  HANDLE token = nullptr;
  if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
    return false;
  }
  const bool success = TokenUserSid(token, storage, sid);
  CloseHandle(token);
  return success;
}

bool IsElevated() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return false;
  }
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  const bool elevated =
      GetTokenInformation(token, TokenElevation, &elevation,
                          sizeof(elevation), &returned) &&
      elevation.TokenIsElevated != 0;
  CloseHandle(token);
  return elevated;
}

bool IsExpectedProcessImage(HANDLE process, const wchar_t* filename) {
  std::wstring image;
  const auto expected = SiblingExecutable(filename);
  return expected.has_value() && QueryProcessImage(process, &image) &&
         CompareStringOrdinal(image.c_str(), -1, expected->c_str(), -1,
                              TRUE) == CSTR_EQUAL;
}

// Identity of a development-broker peer (the unsigned UI or service beside
// this executable). Always false in production-policy builds.
bool IsDevelopmentBrokerImage([[maybe_unused]] HANDLE process,
                              [[maybe_unused]] const wchar_t* filename) {
#if FUZEVPN_DEVELOPMENT_BROKER
  return IsUnsignedDevelopmentPair() && IsExpectedProcessImage(process, filename);
#else
  return false;
#endif
}

bool IsProcessElevated(HANDLE process) {
  HANDLE token = nullptr;
  if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return false;
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  const bool result = GetTokenInformation(token, TokenElevation, &elevation,
      sizeof(elevation), &returned) && elevation.TokenIsElevated != 0;
  CloseHandle(token);
  return result;
}

bool IsLocalSystemProcess(HANDLE process) {
  std::vector<BYTE> storage;
  PSID sid = nullptr;
  return ProcessUserSid(process, &storage, &sid) &&
         IsWellKnownSid(sid, WinLocalSystemSid);
}

// An administrator caller is decided from the client's own token only: it
// must be elevated (full UAC token) and BUILTIN\Administrators must be enabled
// in it. A filtered UAC token, whose Administrators SID is deny-only, or a
// standard account never qualifies. `token` is an impersonation token.
bool IsElevatedAdministratorToken(HANDLE token) {
  if (token == nullptr) return false;
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation),
                           &returned) || elevation.TokenIsElevated == 0) return false;
  BYTE administrators[SECURITY_MAX_SID_SIZE]{};
  DWORD size = sizeof(administrators);
  if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &size))
    return false;
  BOOL member = FALSE;
  return CheckTokenMembership(token, administrators, &member) != FALSE && member != FALSE;
}

std::string TokenUserSidString(HANDLE token) {
  std::vector<BYTE> storage;
  PSID sid = nullptr;
  if (token == nullptr || !TokenUserSid(token, &storage, &sid)) return {};
  LPSTR text = nullptr;
  if (!ConvertSidToStringSidA(sid, &text)) return {};
  std::string result(text);
  LocalFree(text);
  return result;
}

bool GrantInteractiveInspection(HANDLE object, DWORD rights) {
  BYTE sid_buffer[SECURITY_MAX_SID_SIZE]{};
  DWORD sid_size = sizeof(sid_buffer);
  if (!CreateWellKnownSid(WinInteractiveSid, nullptr, sid_buffer, &sid_size))
    return false;
  PACL existing = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
      nullptr, nullptr, &existing, nullptr, &descriptor) != ERROR_SUCCESS)
    return false;
  EXPLICIT_ACCESSW access{};
  access.grfAccessPermissions = rights;
  access.grfAccessMode = GRANT_ACCESS;
  access.grfInheritance = NO_INHERITANCE;
  access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  access.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid_buffer);
  PACL updated = nullptr;
  const bool success = SetEntriesInAclW(1, &access, existing, &updated) ==
      ERROR_SUCCESS && SetSecurityInfo(object, SE_KERNEL_OBJECT,
          DACL_SECURITY_INFORMATION, nullptr, nullptr, updated, nullptr) ==
      ERROR_SUCCESS;
  if (updated != nullptr) LocalFree(updated);
  LocalFree(descriptor);
  return success;
}

bool AllowServerIdentityInspection() {
  // Standard users must be able to authenticate this elevated process. Grant
  // only identity inspection: never process write/create-thread or token
  // duplication/impersonation rights. Preserve every existing ACE.
  if (!GrantInteractiveInspection(GetCurrentProcess(),
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)) return false;
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | READ_CONTROL |
                         WRITE_DAC, &token)) return false;
  const bool granted = GrantInteractiveInspection(token, TOKEN_QUERY);
  CloseHandle(token);
  return granted;
}

std::optional<DWORD> QueryServiceProcessId(bool* running = nullptr) {
  if (running != nullptr) *running = false;
  SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (manager == nullptr) return std::nullopt;
  SC_HANDLE service = OpenServiceW(manager, kVpnServiceName,
                                   SERVICE_QUERY_STATUS);
  if (service == nullptr) {
    const DWORD error = GetLastError();
    CloseServiceHandle(manager);
    SetLastError(error == ERROR_SERVICE_DOES_NOT_EXIST ? ERROR_SUCCESS : error);
    return error == ERROR_SERVICE_DOES_NOT_EXIST ? std::optional<DWORD>(0) :
                                                 std::nullopt;
  }
  SERVICE_STATUS_PROCESS status{};
  DWORD returned = 0;
  const bool queried = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
      reinterpret_cast<BYTE*>(&status), sizeof(status), &returned) != FALSE;
  const DWORD query_error = queried ? ERROR_SUCCESS : GetLastError();
  CloseServiceHandle(service);
  CloseServiceHandle(manager);
  if (!queried) {
    SetLastError(query_error);
    return std::nullopt;
  }
  if (status.dwCurrentState == SERVICE_STOPPED) return 0;
  // A service still starting/stopping with no PID is not confirmed absent.
  if (status.dwProcessId == 0) {
    SetLastError(ERROR_NOT_READY);
    return std::nullopt;
  }
  if (running != nullptr) *running = status.dwCurrentState == SERVICE_RUNNING;
  return status.dwProcessId;
}

DWORD ServiceProcessId() {
  return QueryServiceProcessId().value_or(0);
}

bool ClientCancelled() {
  return client_cancel_event != nullptr &&
         WaitForSingleObject(client_cancel_event, 0) == WAIT_OBJECT_0;
}

// Test seam.
bool (*launched_broker_elevated)(HANDLE process) = IsProcessElevated;

// `launched` and `engine` describe the broker this process launched; unused
// for the service.
bool AuthenticatePipeServer(HANDLE pipe, bool service, HANDLE launched,
                            const std::filesystem::path& engine) {
  ULONG server_id = 0;
  if (!GetNamedPipeServerProcessId(pipe, &server_id) || server_id == 0)
    return false;
  if (service) {
    if (server_id != ServiceProcessId()) return false;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                  FALSE, server_id);
    if (process == nullptr) return false;
    const auto expected = SiblingExecutable(kServiceExecutableName);
    const bool valid = expected.has_value() &&
        WaitForSingleObject(process, 0) == WAIT_TIMEOUT &&
        IsExpectedProcessImage(process, kServiceExecutableName) &&
        IsLocalSystemProcess(process) && IsFileTrusted(expected->wstring());
    CloseHandle(process);
    return valid;
  }
  // The handle came from our own ShellExecuteEx call and is retained: a
  // pre-created named pipe or recycled PID cannot become an authorized broker.
  if (launched == nullptr || server_id != GetProcessId(launched) ||
      WaitForSingleObject(launched, 0) != WAIT_TIMEOUT) return false;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_id);
  if (process == nullptr) return false;
  std::wstring actual;
  const bool portable = !engine.empty();
  const bool image_valid = portable
      ? QueryProcessImage(process, &actual) &&
          fuzevpn_installation::SamePath(actual, engine.wstring())
      : IsDevelopmentBrokerImage(process, kServiceExecutableName);
  // Portable identity was established through the authenticated bootstrap and
  // retained process handle. Never accept an arbitrary same-named process.
  const bool valid = image_valid && launched_broker_elevated(process);
  CloseHandle(process);
  return valid;
}

bool IsExpectedPipeClientProcess(HANDLE pipe, DWORD expected_process_id) {
  ULONG client_process_id = 0;
  return GetNamedPipeClientProcessId(pipe, &client_process_id) &&
         client_process_id == expected_process_id;
}

class EncodedMethodResult final
    : public flutter::MethodResult<flutter::EncodableValue> {
 public:
  std::vector<uint8_t> Take() { return std::move(response_); }
  const std::string& error_code() const { return error_code_; }
  // `private_state`: the tunnel is another account's, even if offered to the
  // caller. The addresses that account listed are then left out.
  // `administrator_release`: see RuntimeOwnership::AdministratorRelease.
  void IncludeOwnership(bool owned_by_another_user, bool private_state,
                        std::uint64_t administrator_release) {
    owned_by_another_user_ = owned_by_another_user;
    private_state_ = private_state;
    administrator_release_ = administrator_release;
  }

 protected:
  void SuccessInternal(const flutter::EncodableValue* result) override {
    std::optional<flutter::EncodableValue> annotated;
    if (owned_by_another_user_.has_value() && result != nullptr) {
      if (const auto* map = std::get_if<flutter::EncodableMap>(result)) {
        auto copy = *map;
        copy[flutter::EncodableValue("ownedByAnotherUser")] =
            flutter::EncodableValue(*owned_by_another_user_);
        copy[flutter::EncodableValue("administratorRelease")] =
            flutter::EncodableValue(static_cast<int64_t>(administrator_release_));
        if (private_state_) copy.erase(flutter::EncodableValue(fuzevpn::kSplitTunnelUnroutedRangesKey));
        annotated = flutter::EncodableValue(std::move(copy));
        result = &*annotated;
      }
    }
    auto encoded = flutter::StandardMethodCodec::GetInstance()
                       .EncodeSuccessEnvelope(result);
    if (encoded != nullptr) {
      response_ = std::move(*encoded);
    }
  }

  void ErrorInternal(const std::string& error_code,
                     const std::string& error_message,
                     const flutter::EncodableValue* error_details) override {
    error_code_ = error_code;
    auto encoded = flutter::StandardMethodCodec::GetInstance()
                       .EncodeErrorEnvelope(error_code, error_message,
                                            error_details);
    if (encoded != nullptr) {
      response_ = std::move(*encoded);
    }
  }

  void NotImplementedInternal() override {
    auto encoded = flutter::StandardMethodCodec::GetInstance()
                       .EncodeErrorEnvelope("not_implemented",
                                            "Unsupported broker operation.");
    if (encoded != nullptr) {
      response_ = std::move(*encoded);
    }
  }

 private:
  std::vector<uint8_t> response_;
  std::string error_code_;
  std::optional<bool> owned_by_another_user_;
  bool private_state_ = false;
  std::uint64_t administrator_release_ = 0;
};

// Fixed identifiers only. Uppercase is accepted because allow-listed
// operations such as importAndConnect_started are camelCase, exactly as the
// local diagnostics reader expects them; separators still cannot forge fields.
bool IsSafeDiagnosticIdentifier(const std::string& value) {
  if (value.empty() || value.size() > 80) return false;
  for (const char character : value) {
    if (!((character >= 'a' && character <= 'z') ||
          (character >= 'A' && character <= 'Z') ||
          (character >= '0' && character <= '9') || character == '_' ||
          character == '.' || character == '-')) {
      return false;
    }
  }
  return true;
}

// The service serves its request instances on several threads, and each
// diagnostic file is opened without write sharing: writes are serialized.
std::mutex broker_diagnostic_mutex;
bool WriteBrokerDiagnostic(const std::string& filename, const std::string& text,
                           bool append) {
  std::lock_guard<std::mutex> lock(broker_diagnostic_mutex);
  return WriteUserDiagnostic(filename, text, append);
}

void AppendNativeDiagnostic(const std::string& area,
                            const std::string& event,
                            const std::string& code = "") {
  if (!IsSafeDiagnosticIdentifier(area) ||
      !IsSafeDiagnosticIdentifier(event) ||
      (!code.empty() && !IsSafeDiagnosticIdentifier(code))) {
    return;
  }
  SYSTEMTIME now{};
  GetSystemTime(&now);
  std::string text = FormatNativeDiagnosticTimestamp(now) + " area=" + area + " event=" + event;
  if (!code.empty()) text += " code=" + code;
  text += "\r\n";
  WriteBrokerDiagnostic("native_diagnostic.log", text, true);
}

void WriteSafeDiagnostic(const std::string& operation,
                         const std::string& error_code) {
  if (error_code.empty() || error_code.size() > 80 ||
      (operation != "wireguard.connect" &&
       operation != "wireguard.connectAmneziaWg" &&
       operation != "wireguard.connectStealth" &&
       operation != "wireguard.reconnect" &&
       operation != "wireguard.prepareConnection" &&
       operation != "wireguard.prepareAmneziaWgConnection" &&
       operation != "wireguard.getOrCreateAmneziaWgPublicKey" &&
       operation != "wireguard.resetAmneziaWgIdentity" &&
       operation != "wireguard.prepareIdentityForAccount" &&
       operation != "wireguard.recreateIdentityForAccount" &&
       operation != "wireguard.resetIdentity" &&
       operation != "openvpn.importAndConnect" &&
       operation != "openvpn.reconnect" &&
       operation != "openvpn.prepareConnection" &&
       operation != "openvpn.suspendForMigration" &&
       operation != "broker.releaseRuntime")) {
    return;
  }
  for (const char character : error_code) {
    if (!((character >= 'a' && character <= 'z') ||
          (character >= '0' && character <= '9') || character == '_')) {
      return;
    }
  }
  // The PlatformException keeps its code; the diagnostic files get the
  // support spelling.
  const std::string code(fuzevpn::OpenVpnDiagnosticCode(error_code));
  WriteBrokerDiagnostic("native_last_error.txt", operation + '=' + code, false);
  AppendNativeDiagnostic(operation.substr(0, operation.find('.')),
                         "native_error", code);
}

void WriteSafeOperation(const std::string& operation, const char* state) {
  const bool allowed_operation =
      operation == "wireguard.connect" ||
      operation == "wireguard.connectAmneziaWg" ||
      operation == "wireguard.connectStealth" ||
      operation == "wireguard.reconnect" ||
      operation == "wireguard.prepareConnection" ||
      operation == "wireguard.prepareAmneziaWgConnection" ||
      operation == "wireguard.getOrCreateAmneziaWgPublicKey" ||
      operation == "wireguard.resetAmneziaWgIdentity" ||
      operation == "wireguard.disconnect" ||
      operation == "wireguard.prepareIdentityForAccount" ||
      operation == "wireguard.recreateIdentityForAccount" ||
      operation == "wireguard.resetIdentity" ||
      operation == "openvpn.importAndConnect" ||
      operation == "openvpn.reconnect" ||
      operation == "openvpn.prepareConnection" ||
      operation == "openvpn.suspendForMigration" ||
      operation == "openvpn.disconnect" ||
      operation == "broker.releaseRuntime";
  const bool allowed_state = strcmp(state, "started") == 0 ||
                             strcmp(state, "succeeded") == 0 ||
                             strcmp(state, "failed") == 0;
  if (!allowed_operation || !allowed_state) {
    return;
  }
  WriteBrokerDiagnostic("native_last_operation.txt", operation + '=' + state, false);
  AppendNativeDiagnostic(operation.substr(0, operation.find('.')),
                         operation.substr(operation.find('.') + 1) + "_" +
                             state);
}

// Set for the request being served when it only reads the runtime's state (see
// fuzevpn_ipc::IsRuntimeStatusRequest).
thread_local bool quiet_broker_stages = false;

class QuietBrokerStages final {
 public:
  explicit QuietBrokerStages(bool quiet) { quiet_broker_stages = quiet; }
  ~QuietBrokerStages() { quiet_broker_stages = false; }
  QuietBrokerStages(const QuietBrokerStages&) = delete;
  QuietBrokerStages& operator=(const QuietBrokerStages&) = delete;
};

void WriteSafeStage(const char* stage) {
  if (quiet_broker_stages) return;
  constexpr const char* kAllowedStages[] = {
      "broker_ready",          "client_connected",
      "request_read",          "client_authenticated",
      "request_decoded",       "wireguard_dispatch",
      "wireguard_complete",    "openvpn_dispatch",
      "openvpn_complete",      "response_acknowledged",
      "shutdown_pending",      "shutdown_unconfirmed",
      "shutdown_complete",
  };
  bool allowed = false;
  for (const char* candidate : kAllowedStages) {
    if (strcmp(stage, candidate) == 0) {
      allowed = true;
      break;
    }
  }
  if (!allowed) {
    return;
  }
  WriteBrokerDiagnostic("native_stage.txt", stage, false);
  AppendNativeDiagnostic("broker", stage);
}

// The only trace of a quiet status read: its failure, written once for as long
// as it lasts, since the UI repeats the read. An empty code is a success.
void RecordStatusRead(const std::string& user, const std::string& name, const std::string& code) {
  static std::mutex failures_mutex;
  static std::map<std::string, std::string> failures;
  {
    std::lock_guard<std::mutex> lock(failures_mutex);
    const auto key = user + '\n' + name;
    const auto known = failures.find(key);
    if (code.empty()) {
      if (known != failures.end()) failures.erase(known);
      return;
    }
    if (known != failures.end() && known->second == code) return;
    failures[key] = code;
  }
  AppendNativeDiagnostic("runtime", "runtime_status_unavailable", code);
}

void PublishTunnelStatus(HANDLE wireguard_status, HANDLE openvpn_status) {
  if (IsWireGuardTunnelConnected()) {
    SetEvent(wireguard_status);
  } else {
    ResetEvent(wireguard_status);
  }
  if (IsOpenVpnTunnelConnected()) {
    SetEvent(openvpn_status);
  } else {
    ResetEvent(openvpn_status);
  }
}

std::optional<bool> RuntimeConfirmedIdle() {
  if (!IsNetworkProtectionStateKnown()) return std::nullopt;
  const auto wireguard_stopped = IsWireGuardTunnelStopped();
  if (!wireguard_stopped.has_value()) return std::nullopt;
  return *wireguard_stopped && IsOpenVpnTunnelStopped() &&
      !IsNetworkProtectionActive(NetworkProtectionOwner::wire_guard) &&
      !IsNetworkProtectionActive(NetworkProtectionOwner::open_vpn);
}

// Whether any account may take the runtime. Besides a confirmed
// idle runtime, that is a fail-closed block restored from a connection
// attempt that never reached its tunnel: it has no owner, so it never locks
// another account out of Disconnect or of a new connection.
std::optional<bool> RuntimeConfirmedUnclaimed() {
  const auto idle = RuntimeConfirmedIdle();
  if (!idle.has_value() || *idle) return idle;
  const auto wireguard_stopped = IsWireGuardTunnelStopped();
  if (!wireguard_stopped.has_value()) return std::nullopt;
  return *wireguard_stopped && IsOpenVpnTunnelStopped() && IsRetainedNetworkProtectionUnowned();
}


// Stop-only requests: allowed during maintenance and authorized through
// RuntimeOwnership::AuthorizeRelease.
bool IsRuntimeReleaseMethod(const std::string& name) {
  return name == "wireguard.disconnect" || name == "openvpn.disconnect" ||
      name == "broker.releaseRuntime";
}

// The one request with which an elevated administrator may stop a runtime
// another account owns. It is sent only by the explicit recovery
// helper (kReleaseRuntimeSwitch); a standard account, and every ordinary
// Disconnect, still receives runtime_owned_by_another_user.
bool IsAdministratorReleaseMethod(const std::string& name) {
  return name == "broker.releaseRuntime";
}

// Requests whose bounded connect wait the owner may interrupt.
bool IsCancellableConnectMethod(const std::string& name) {
  return name == "wireguard.connect" || name == "wireguard.reconnect" ||
      name == "wireguard.connectAmneziaWg" || name == "wireguard.connectStealth" ||
      name == "openvpn.importAndConnect" || name == "openvpn.reconnect";
}

// Requests that take the network for a tunnel to come.
bool IsConnectionAttemptMethod(const std::string& name) {
  return IsCancellableConnectMethod(name) || name == "wireguard.prepareConnection" ||
      name == "wireguard.prepareAmneziaWgConnection" || name == "openvpn.prepareConnection";
}

class ScopedCancellableRequest final {
 public:
  ScopedCancellableRequest(bool active, const std::string& user) : active_(active) {
    if (!active_) return;
    std::lock_guard<std::mutex> lock(cancellation_mutex);
    cancellable_request_owner = user;
    fuzevpn_cancel::ConnectCancellation::Instance().Begin();
  }
  ~ScopedCancellableRequest() {
    if (!active_) return;
    std::lock_guard<std::mutex> lock(cancellation_mutex);
    cancellable_request_owner.clear();
    fuzevpn_cancel::ConnectCancellation::Instance().End();
  }
  ScopedCancellableRequest(const ScopedCancellableRequest&) = delete;
  ScopedCancellableRequest& operator=(const ScopedCancellableRequest&) = delete;

 private:
  bool active_;
};

enum class CancellationAnswer { cancelled, idle, another_user };

// Cancellation channel thread. Only the account whose connect is in flight,
// or an elevated administrator, may interrupt it; nothing else is touched.
CancellationAnswer RequestConnectCancellation(const std::string& user,
                                              bool administrator) {
  std::lock_guard<std::mutex> lock(cancellation_mutex);
  if (cancellable_request_owner.empty()) return CancellationAnswer::idle;
  if (user.empty() || (cancellable_request_owner != user && !administrator))
    return CancellationAnswer::another_user;
  return fuzevpn_cancel::ConnectCancellation::Instance().Request()
      ? CancellationAnswer::cancelled : CancellationAnswer::idle;
}

// The service stops, or the interface of a portable engine ended: no client is
// left to wait for the connect in flight, which ends as a cancelled one (its
// fail-closed policy stays).
void CancelConnectForRuntimeStop() {
  std::lock_guard<std::mutex> lock(cancellation_mutex);
  fuzevpn_cancel::ConnectCancellation::Instance().Request();
}

const std::string* MapText(const flutter::EncodableMap& map, const char* key) {
  const auto found = map.find(flutter::EncodableValue(key));
  return found == map.end() ? nullptr : std::get_if<std::string>(&found->second);
}

std::vector<std::string> MapTextList(const flutter::EncodableMap& map, const char* key) {
  std::vector<std::string> values;
  const auto found = map.find(flutter::EncodableValue(key));
  const auto* list = found == map.end() ? nullptr :
      std::get_if<flutter::EncodableList>(&found->second);
  if (list == nullptr) return values;
  for (const auto& item : *list) {
    if (const auto* text = std::get_if<std::string>(&item)) values.push_back(*text);
  }
  return values;
}

// Test seam: production uses the pinned policy and the current clock.
fuzevpn_authz::Policy (*server_authorization_policy)() = fuzevpn_authz::ProductionPolicy;

// The service, not only the UI, decides whether a connect request
// names an acceptable server configuration (server_authorization.h).
// `sanitized`, when the request lists resolvers the tunnel cannot carry,
// receives a copy of the arguments with only the carried resolvers.
fuzevpn_authz::Rejection AuthorizeConnectServer(
    const std::string& name, const flutter::EncodableValue* arguments,
    std::optional<flutter::EncodableValue>* sanitized = nullptr) {
  const bool wireguard = name == "wireguard.connect" || name == "wireguard.connectAmneziaWg" ||
                         name == "wireguard.connectStealth";
  if (!wireguard && name != "openvpn.importAndConnect") return fuzevpn_authz::Rejection::none;
  const auto* map = arguments == nullptr ? nullptr :
      std::get_if<flutter::EncodableMap>(arguments);
  if (map == nullptr) return fuzevpn_authz::Rejection::invalid_tunnel;
  fuzevpn_authz::ServerAuthorizationRequest request;
  request.protocol = wireguard ? fuzevpn_authz::Protocol::wireguard
                               : fuzevpn_authz::Protocol::openvpn;
  auto text = [&](const char* key) {
    const auto* value = MapText(*map, key);
    return value == nullptr ? std::string() : *value;
  };
  request.endpoint = text("endpoint");
  request.server_identity = text(wireguard ? "serverPublicKey" : "caCertificatePem");
  request.server_name = wireguard ? std::string() : text("serverName");
  request.client_binding = text(wireguard ? "deviceId" : "certificatePem");
  request.addresses = MapTextList(*map, "addresses");
  if (request.addresses.empty()) {
    const std::string address = text("address");
    if (!address.empty()) request.addresses.push_back(address);
  }
  request.allowed_ips = MapTextList(*map, "allowedIps");
  request.dns = MapTextList(*map, "dns");
  request.attestation_key_id = text("serverAuthorizationKeyId");
  request.attestation_expires = text("serverAuthorizationExpires");
  request.attestation_signature = text("serverAuthorizationSignature");
  std::vector<std::string> carried_dns;
  const auto rejection = fuzevpn_authz::AuthorizeServer(
      request, server_authorization_policy(), &carried_dns);
  if (rejection == fuzevpn_authz::Rejection::none && sanitized != nullptr &&
      name != "wireguard.connectAmneziaWg" &&
      carried_dns.size() != request.dns.size()) {
    flutter::EncodableMap copy = *map;
    flutter::EncodableList resolvers;
    for (const auto& server : carried_dns) resolvers.emplace_back(server);
    copy[flutter::EncodableValue("dns")] = flutter::EncodableValue(std::move(resolvers));
    sanitized->emplace(std::move(copy));
  }
  return rejection;
}

// Records the transport endpoint of an authorized connect
// request before the engine arms its policy (network_protection.h). The
// OpenVPN profile names its address with the fixed port. A missing or
// malformed value declares nothing: the engine refuses that request itself.
// True for a connect request (whose declaration must be withdrawn after it).
bool DeclareConnectEndpoint(const std::string& name, const flutter::EncodableValue* arguments) {
  // AmneziaWG and stealth declare and withdraw their own validated transport.
  // In stealth the original WireGuard endpoint is never a direct destination.
  const bool wireguard = name == "wireguard.connect";
  if (!wireguard && name != "openvpn.importAndConnect") return false;
  const auto* map = arguments == nullptr ? nullptr : std::get_if<flutter::EncodableMap>(arguments);
  const auto* endpoint = map == nullptr ? nullptr : MapText(*map, "endpoint");
  if (endpoint == nullptr) {
    WithdrawNetworkProtectionEngineEndpoints();
    return true;
  }
  DeclareNetworkProtectionEngineEndpoints(
      wireguard ? NetworkProtectionOwner::wire_guard : NetworkProtectionOwner::open_vpn,
      {wireguard ? *endpoint : *endpoint + ":" + std::to_string(kOpenVpnTransportPort)});
  return true;
}

// A declaration lives for its request only: the engine's Prepare during the
// request binds it; whatever the outcome, nothing is left for a later one.
class ScopedConnectEndpoint {
 public:
  ScopedConnectEndpoint(bool authorized, const std::string& name, const flutter::EncodableValue* arguments)
      : declared_(authorized && DeclareConnectEndpoint(name, arguments)) {}
  ~ScopedConnectEndpoint() {
    if (declared_) WithdrawNetworkProtectionEngineEndpoints();
  }
  ScopedConnectEndpoint(const ScopedConnectEndpoint&) = delete;
  ScopedConnectEndpoint& operator=(const ScopedConnectEndpoint&) = delete;

 private:
  bool declared_;
};

// Explicit release of the whole runtime: both protocols are disconnected,
// which also removes the persistent policy, exactly as two Disconnects would.
void ReleaseRuntimeTunnels(EncodedMethodResult* result) {
  EncodedMethodResult wireguard;
  flutter::MethodCall<flutter::EncodableValue> disconnect_wireguard("disconnect", nullptr);
  HandleWireGuardPrivilegedCall(disconnect_wireguard, &wireguard);
  EncodedMethodResult openvpn;
  flutter::MethodCall<flutter::EncodableValue> disconnect_openvpn("disconnect", nullptr);
  try {
    HandleOpenVpnPrivilegedCall(disconnect_openvpn, &openvpn);
  } catch (...) {
    openvpn.Error("openvpn_connection_failed", "OpenVPN operation failed.");
  }
  if (!wireguard.error_code().empty()) {
    result->Error(wireguard.error_code(), "Windows could not confirm that the VPN stopped.");
  } else if (!openvpn.error_code().empty()) {
    result->Error(openvpn.error_code(), "Windows could not confirm that the VPN stopped.");
  } else {
    result->Success();
  }
}

bool MayReleaseRuntimeOwnership(const std::string& name, bool had_owner) {
  return name == "wireguard.disconnect" || name == "openvpn.disconnect" ||
      name == "broker.releaseRuntime" ||
      name == "wireguard.resetIdentity" || name == "openvpn.deleteProfile" ||
      name == "wireguard.resetAmneziaWgIdentity" ||
      // A standalone identity/cache lookup borrows the runtime only briefly.
      // Inside an existing prepare/enrol/connect sequence it must preserve
      // ownership even if all WFP options are disabled and no tunnel exists yet.
      (!had_owner && (name == "wireguard.prepareIdentityForAccount" ||
       name == "wireguard.recreateIdentityForAccount" ||
       name == "wireguard.getOrCreatePublicKey" ||
       name == "wireguard.getOrCreateAmneziaWgPublicKey" ||
       name == "openvpn.getOrCreateCsr" || name == "openvpn.renewCsr" ||
       name == "wireguard.reconnect" || name == "openvpn.reconnect"));
}

// The account whose shell shows the desktop of this process. None for a service.
std::string DesktopAccount() {
  DWORD process_id = 0;
  if (GetWindowThreadProcessId(GetShellWindow(), &process_id) == 0) return {};
  ScopedProcessInspectionPrivilege inspection_privilege;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
  if (process == nullptr) return {};
  HANDLE token = nullptr;
  std::string account;
  if (OpenProcessToken(process, TOKEN_QUERY, &token)) {
    account = TokenUserSidString(token);
    CloseHandle(token);
  }
  CloseHandle(process);
  return account;
}

// The account logged on in the Windows session the caller's process runs in.
// It is not the caller's account when the UI was started with the credentials
// of another one. Empty when Windows cannot say.
std::string ClientSessionAccount(HANDLE client_token) {
  DWORD session = 0;
  DWORD size = 0;
  HANDLE token = nullptr;
  if (!GetTokenInformation(client_token, TokenSessionId, &session, sizeof(session), &size) ||
      session == 0) return {};
  // Windows only answers the service. The portable broker runs on the desktop
  // of its interface.
  if (!WTSQueryUserToken(session, &token)) return DesktopAccount();
  std::string account = TokenUserSidString(token);
  CloseHandle(token);
  return account;
}
// Test seam for the WTS query above.
std::string (*client_session_account)(HANDLE client_token) = ClientSessionAccount;

fuzevpn::LostRuntimeWatch lost_runtime_watch;
// Test seam.
ULONGLONG (*lost_runtime_clock)() = [] { return GetTickCount64(); };

// A tunnel that dropped without a kill switch leaves nothing to protect or to
// share, but its engine may still be there and its owner may never come back
// to disconnect it. Requests are dispatched one at a time: no attempt of the
// owner is in flight here.
bool OwnerLostRuntime() {
  const bool lost = IsNetworkProtectionStateKnown() &&
      !IsNetworkProtectionActive(NetworkProtectionOwner::wire_guard) &&
      !IsNetworkProtectionActive(NetworkProtectionOwner::open_vpn) &&
      !IsWireGuardTunnelConnected() && !IsOpenVpnTunnelConnected();
  return lost_runtime_watch.Observe(lost, lost_runtime_clock());
}

// The kill switch policy found when this service started, which no request has
// touched since. Guarded by the request gate.
bool restored_block_untouched = false;

// The outcome of a request, which ends in the log as well as in its response.
std::vector<uint8_t> TakeRecorded(const std::string& name, EncodedMethodResult* result) {
  WriteSafeDiagnostic(name, result->error_code());
  WriteSafeOperation(name, result->error_code().empty() ? "succeeded" : "failed");
  return result->Take();
}

// The broker requests that concern no tunnel. False for any other request.
bool AnswerBrokerControl(const std::string& name, bool allow_shutdown,
                         bool* shutdown_requested, EncodedMethodResult* result) {
  if (name == "broker.shutdown") {
    fuzevpn_diagnostics::InvalidateRuntimeSnapshots();
    if (allow_shutdown) {
      *shutdown_requested = true;
      result->Success();
    } else {
      result->NotImplemented();
    }
    return true;
  }
  if (name == "broker.cancelConnect") {
    // Requests are dispatched one at a time: nothing is in flight while this
    // runs. In-flight cancellation uses the separate cancellation channel.
    result->Success(flutter::EncodableValue(flutter::EncodableMap{
        {flutter::EncodableValue("cancelled"), flutter::EncodableValue(false)}}));
    return true;
  }
  return false;
}

void AnswerDiagnosticsSnapshot(const std::string& user, EncodedMethodResult* result) {
  // Authenticated, query-only, and never reserves/releases tunnel ownership.
  // A damaged WFP session is reported as unknown rather than bypassing the
  // report entirely. Other users never receive retained engine evidence.
  try {
    const bool other = runtime_ownership.OwnedByAnotherUser(user);
    result->Success(flutter::EncodableValue(fuzevpn_diagnostics::RequestRuntimeSnapshot(
        user, runtime_ownership.HasOwner() && !other, other)));
  } catch (...) {
    result->Error("runtime_status_unavailable", "Windows diagnostics are unavailable.");
  }
}

// Stops the tunnels of an owner that is gone, as its own Disconnect would. An
// unconfirmed stop keeps the owner.
void ReleaseAbandonedRuntime(HANDLE wireguard_status, HANDLE openvpn_status) {
  fuzevpn_diagnostics::InvalidateRuntimeSnapshots();
  EncodedMethodResult stopped;
  ReleaseRuntimeTunnels(&stopped);
  PublishTunnelStatus(wireguard_status, openvpn_status);
  runtime_ownership.ReleaseIfIdle(RuntimeConfirmedIdle());
}

// A request about the runtime, and what its dispatch decides on the way.
struct RuntimeRequest {
  const std::string& name;
  const std::string& user;
  const flutter::EncodableValue* arguments;
  // `client_token` is the authenticated caller's.
  bool caller_is_administrator;
  HANDLE client_token;
  HANDLE wireguard_status;
  HANDLE openvpn_status;

  bool is_status = fuzevpn_ipc::IsRuntimeStatusMethod(name);
  bool is_resolver = name == "wireguard.resolveApiAddresses";
  bool reads_ownership = name == "wireguard.networkProtectionStatus" ||
      name == "openvpn.networkProtectionStatus";
  bool changes_runtime = !is_status && !is_resolver;
  bool had_owner = false;
  bool administrator_released = false;
};

// Reserves the runtime for the account of the request, or lets an
// administrator stop it. False when `result` holds the refusal.
bool AuthorizeRuntimeChange(RuntimeRequest* request, EncodedMethodResult* result) {
  using Authorization = fuzevpn::RuntimeOwnership::Authorization;
  const std::string& name = request->name;
  const std::string& user = request->user;
  fuzevpn_diagnostics::InvalidateRuntimeSnapshots();
  const auto confirmed_idle =
      request->had_owner ? std::optional<bool>() : RuntimeConfirmedUnclaimed();
  // Only the explicit recovery request may stop another account's runtime:
  // an elevated UI's routine Disconnect (toggle, startup cleanup) must
  // still be refused with runtime_owned_by_another_user.
  const bool administrator_release =
      request->caller_is_administrator && IsAdministratorReleaseMethod(name);
  const auto authorization = IsRuntimeReleaseMethod(name)
      ? runtime_ownership.AuthorizeRelease(user, administrator_release, confirmed_idle)
      : runtime_ownership.AuthorizeMutation(user, confirmed_idle);
  if (authorization != Authorization::allowed &&
      authorization != Authorization::administrator_release) {
    result->Error(
        authorization == Authorization::another_user ?
            "runtime_owned_by_another_user" : "runtime_status_unavailable",
        "Windows could not authorize control of the VPN runtime.");
    return false;
  }
  restored_block_untouched = false;
  request->administrator_released = authorization == Authorization::administrator_release;
  // A release by an administrator leaves the policy bound to the owner of
  // the runtime until the stop is confirmed and ownership released.
  if (request->administrator_released) return true;
  lost_runtime_watch.Reset();
  if (IsConnectionAttemptMethod(name)) runtime_ownership.NoteAttempt();
  if (request->client_token != nullptr)
    runtime_ownership.BindSession(client_session_account(request->client_token));
  if (!SetNetworkProtectionUser(user, runtime_ownership.session_account())) {
    result->Error("runtime_status_unavailable", "Windows could not bind the VPN filtering owner.");
    return false;
  }
  return true;
}

// Hands an authorized request to the engine its name designates.
void RunEngineRequest(const std::string& name, const flutter::EncodableValue* arguments,
                      HANDLE wireguard_status, HANDLE openvpn_status,
                      EncodedMethodResult* result) {
  constexpr char kWireGuardPrefix[] = "wireguard.";
  constexpr char kOpenVpnPrefix[] = "openvpn.";
  auto copy_arguments = [&]() -> std::unique_ptr<flutter::EncodableValue> {
    return arguments == nullptr
               ? nullptr
               : std::make_unique<flutter::EncodableValue>(*arguments);
  };
  if (name == "broker.releaseRuntime") {
    ReleaseRuntimeTunnels(result);
    PublishTunnelStatus(wireguard_status, openvpn_status);
  } else if (name.rfind(kWireGuardPrefix, 0) == 0) {
    WriteSafeStage("wireguard_dispatch");
    flutter::MethodCall<flutter::EncodableValue> scoped(
        name.substr(sizeof(kWireGuardPrefix) - 1), copy_arguments());
    HandleWireGuardPrivilegedCall(scoped, result);
    PublishTunnelStatus(wireguard_status, openvpn_status);
    WriteSafeStage("wireguard_complete");
  } else if (name.rfind(kOpenVpnPrefix, 0) == 0) {
    WriteSafeStage("openvpn_dispatch");
    flutter::MethodCall<flutter::EncodableValue> scoped(
        name.substr(sizeof(kOpenVpnPrefix) - 1), copy_arguments());
    try {
      HandleOpenVpnPrivilegedCall(scoped, result);
      PublishTunnelStatus(wireguard_status, openvpn_status);
    } catch (...) {
      // Keep the request pipe alive and retain ownership/filtering. Only an
      // explicit, confirmed cleanup may release them after a native exception.
      // Exception text may contain profile material and must never be returned.
      result->Error("openvpn_connection_failed", "OpenVPN operation failed.",
          flutter::EncodableValue(flutter::EncodableMap{
              {flutter::EncodableValue("stage"),
               flutter::EncodableValue("openvpn_native_exception")}}));
    }
    WriteSafeStage("openvpn_complete");
  } else {
    result->NotImplemented();
  }
}

// Runs a request that ownership allows, unless its server or another tunnel
// forbids it, then frees the runtime it leaves idle.
std::vector<uint8_t> RunRuntimeRequest(const RuntimeRequest& request,
                                       EncodedMethodResult* result) {
  const std::string& name = request.name;
  const flutter::EncodableValue* arguments = request.arguments;
  std::optional<flutter::EncodableValue> sanitized_arguments;
  const auto rejection = AuthorizeConnectServer(name, arguments, &sanitized_arguments);
  const bool authorized = rejection == fuzevpn_authz::Rejection::none;
  // An engine never receives a resolver its tunnel cannot carry.
  if (sanitized_arguments.has_value()) arguments = &*sanitized_arguments;
  const ScopedCancellableRequest cancellable(authorized && IsCancellableConnectMethod(name),
                                             request.user);
  // The engine arms its policy for this authorized server's
  // endpoint only, for this request only.
  const ScopedConnectEndpoint connect_endpoint(authorized, name, arguments);

  const bool amneziawg_in_the_way =
      (name == "openvpn.importAndConnect" || name == "openvpn.reconnect" ||
       name == "openvpn.prepareConnection") && IsAmneziaWgTunnelRunning();

  // The protection about to be armed also blocks what a resolver of this PC
  // forwards: the API address it can still give is learnt first.
  if (authorized && !amneziawg_in_the_way &&
      (name == "wireguard.prepareConnection" || name == "wireguard.prepareAmneziaWgConnection" ||
       name == "openvpn.prepareConnection"))
    LearnApiBootstrapAddresses();

  if (!authorized) {
    // Same public code as an engine's own configuration refusal, which the UI
    // already explains; the fixed reason identifies the rule for support.
    result->Error("invalid_configuration", "The VPN server configuration was refused.",
        flutter::EncodableValue(flutter::EncodableMap{
            {flutter::EncodableValue("stage"), flutter::EncodableValue("server_authorization")},
            {flutter::EncodableValue("reason"),
             flutter::EncodableValue(fuzevpn_authz::RejectionReason(rejection))}}));
  } else if (amneziawg_in_the_way) {
    result->Error("tunnel_active", "Stop the AmneziaWG tunnel before connecting OpenVPN.");
  } else {
    RunEngineRequest(name, arguments, request.wireguard_status, request.openvpn_status, result);
  }
  // A failed attempt frees the runtime as well, unless a tunnel or a block is
  // left: the next one reserves it again, and the account may never come back.
  if (request.changes_runtime &&
      (MayReleaseRuntimeOwnership(name, request.had_owner) ||
       ((!request.had_owner || IsCancellableConnectMethod(name)) &&
        !result->error_code().empty()))) {
    // Counted from the start of Windows, so that no other release, even by
    // another process of the service, has the same number.
    runtime_ownership.ReleaseIfIdle(RuntimeConfirmedUnclaimed(),
                                    request.administrator_released ? GetTickCount64() : 0,
                                    IsConnectionAttemptMethod(name));
  }
  if (request.is_status) RecordStatusRead(request.user, name, result->error_code());
  if (request.reads_ownership && result->error_code().empty())
    runtime_ownership.NoteAdministratorReleaseRead(request.user);
  return TakeRecorded(name, result);
}

// Refuses a request the state or the owner of the runtime forbids, and runs any
// other one.
std::vector<uint8_t> DispatchRuntimeRequest(RuntimeRequest request, bool* lookup_wanted,
                                            EncodedMethodResult* result) {
  const std::string& name = request.name;
  const std::string& user = request.user;
  if (fuzevpn_maintenance::IsBlocked() && !request.is_status && !IsRuntimeReleaseMethod(name)) {
    result->Error("maintenance_in_progress", "FuzeVPN is being updated. Retry after setup completes.");
    return TakeRecorded(name, result);
  }
  if (request.is_status && !IsNetworkProtectionStateKnown()) {
    result->Error("runtime_status_unavailable",
                  "Windows could not verify the VPN filtering policy.");
    RecordStatusRead(user, name, result->error_code());
    return result->Take();
  }
  bool owned_by_another_user = runtime_ownership.OwnedByAnotherUser(user);
  // A runtime its owner lost is offered to the other accounts. Reading that
  // changes nothing: only their own attempt stops what is left of it. A
  // Disconnect is no attempt, and is still refused.
  if (owned_by_another_user &&
      (request.reads_ownership || (!request.is_status && !IsRuntimeReleaseMethod(name))) &&
      OwnerLostRuntime()) {
    owned_by_another_user = false;
    // An unconfirmed stop keeps the owner: the request is refused below.
    if (request.changes_runtime)
      ReleaseAbandonedRuntime(request.wireguard_status, request.openvpn_status);
  }
  request.had_owner = runtime_ownership.HasOwner();
  if (request.reads_ownership)
    result->IncludeOwnership(owned_by_another_user, runtime_ownership.OwnedByAnotherUser(user),
                             runtime_ownership.AdministratorRelease(user));
  if (request.is_resolver && owned_by_another_user) {
    result->Error("runtime_owned_by_another_user",
                  "The VPN is managed by another Windows account.");
    return result->Take();
  }
  if (request.is_resolver && lookup_wanted != nullptr) {
    *lookup_wanted = true;
    return {};
  }
  // Another account's traffic volume is never disclosed: no counters.
  if ((name == "wireguard.trafficStatistics" ||
       name == "openvpn.trafficStatistics") &&
      runtime_ownership.OwnedByAnotherUser(user)) {
    result->Success();
    return result->Take();
  }
  // An administrator released the VPN of this account during an attempt of its
  // window: that attempt ends as a cancelled one instead of taking it back.
  if (IsConnectionAttemptMethod(name) && !runtime_ownership.OwnedByAnotherUser(user) &&
      runtime_ownership.AdministratorReleaseUnread(user)) {
    result->Error("connection_cancelled", "An administrator released the VPN.");
    return TakeRecorded(name, result);
  }
  if (request.changes_runtime && !AuthorizeRuntimeChange(&request, result))
    return TakeRecorded(name, result);
  return RunRuntimeRequest(request, result);
}

// `client_token` is the authenticated caller's. The portable broker releases no
// absent owner, but the installed service may restore its policy later.
// `lookup_wanted` is set, without a response, for an authorized
// wireguard.resolveApiAddresses: the caller makes its DNS lookup without the
// request gate (DispatchAdmitted).
std::vector<uint8_t> Dispatch(const std::vector<uint8_t>& request,
                              bool* shutdown_requested,
                              HANDLE wireguard_status,
                              HANDLE openvpn_status,
                              bool allow_shutdown,
                              bool caller_is_administrator = false,
                              HANDLE client_token = nullptr,
                              bool* lookup_wanted = nullptr) {
  EncodedMethodResult result;
  const auto call = fuzevpn_ipc::ValidateMethodRequest(request.data(), request.size())
      ? flutter::StandardMethodCodec::GetInstance().DecodeMethodCall(request) : nullptr;
  if (call == nullptr) {
    result.Error("invalid_request", "Invalid broker request.");
    return result.Take();
  }
  WriteSafeStage("request_decoded");

  const std::string& name = call->method_name();
  WriteSafeOperation(name, "started");
  if (AnswerBrokerControl(name, allow_shutdown, shutdown_requested, &result))
    return result.Take();

  const std::string user = ProtectedStoreUserId();
  if (user.empty()) {
    result.Error("runtime_status_unavailable", "Windows account is unavailable.");
    return TakeRecorded(name, &result);
  }
  if (name == "diagnostics.collectSnapshot") {
    AnswerDiagnosticsSnapshot(user, &result);
    RecordStatusRead(user, name, result.error_code());
    return result.Take();
  }
  return DispatchRuntimeRequest({name, user, call->arguments(), caller_is_administrator,
                                 client_token, wireguard_status, openvpn_status},
                                lookup_wanted, &result);
}

bool StopBrokerTunnels() {
  if (!PrepareNetworkProtectionForInternalStop()) return false;
  ScopedNetworkProtectionRetention retain;
  fuzevpn_diagnostics::InvalidateRuntimeSnapshots();
  EncodedMethodResult ignored_wireguard;
  flutter::MethodCall<flutter::EncodableValue> disconnect_wireguard(
      "disconnect", nullptr);
  HandleWireGuardPrivilegedCall(disconnect_wireguard, &ignored_wireguard);

  EncodedMethodResult ignored_openvpn;
  flutter::MethodCall<flutter::EncodableValue> disconnect_openvpn(
      "disconnect", nullptr);
  HandleOpenVpnPrivilegedCall(disconnect_openvpn, &ignored_openvpn);

  // Normal WireGuard disconnects keep an inert service registration so a
  // reconnect does not race SCM deletion. The privileged runtime owns that
  // registration and removes it when the runtime itself exits or recovers.
  if (ignored_wireguard.error_code().empty()) RemoveWireGuardTunnelService();
  return ignored_wireguard.error_code().empty() &&
      ignored_openvpn.error_code().empty();
}

bool CreatePipeSecurity(SECURITY_ATTRIBUTES* attributes,
                        PSECURITY_DESCRIPTOR* descriptor, HANDLE client_process,
                        bool events) {
  std::vector<BYTE> sid_storage;
  PSID sid = nullptr;
  if (!ProcessUserSid(client_process, &sid_storage, &sid)) return false;
  LPWSTR sid_text = nullptr;
  if (!ConvertSidToStringSidW(sid, &sid_text)) return false;
  const std::wstring sddl =
      L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;" +
      std::wstring(events ? L"0x00100000" : L"0x00100083") + L";;;" +
      sid_text + L")S:(ML;;NW;;;ME)";
  LocalFree(sid_text);
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, descriptor, nullptr)) return false;
  attributes->nLength = sizeof(*attributes);
  attributes->lpSecurityDescriptor = *descriptor;
  attributes->bInheritHandle = FALSE;
  return true;
}

bool CreateServiceObjectSecurity(SECURITY_ATTRIBUTES* attributes,
                                 PSECURITY_DESCRIPTOR* descriptor,
                                 bool events = false) {
  const wchar_t* sddl = events ? fuzevpn_ipc::kServiceEventSddl :
                                fuzevpn_ipc::kServicePipeSddl;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl, SDDL_REVISION_1, descriptor, nullptr)) return false;
  attributes->nLength = sizeof(*attributes);
  attributes->lpSecurityDescriptor = *descriptor;
  attributes->bInheritHandle = FALSE;
  return true;
}

void SetVpnServiceStatus(DWORD state, DWORD win32_exit_code = NO_ERROR,
                         DWORD wait_hint = 0) {
  if (service_status_handle == nullptr) {
    return;
  }
  SERVICE_STATUS status{};
  status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  status.dwCurrentState = state;
  status.dwControlsAccepted =
      state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN |
                                     SERVICE_ACCEPT_SESSIONCHANGE |
                                     SERVICE_ACCEPT_POWEREVENT
                               : 0;
  status.dwWin32ExitCode = win32_exit_code;
  status.dwWaitHint = wait_hint;
  if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
    status.dwCheckPoint = service_checkpoint.fetch_add(1) + 1;
  else service_checkpoint.store(0);
  SetServiceStatus(service_status_handle, &status);
}

void DrainBrokerTunnels(HANDLE ready_event, bool service) {
  // Once requests stop, never advertise a usable endpoint while a native
  // driver or a network cleanup action still prevents confirmed shutdown.
  ResetEvent(ready_event);
  WriteSafeStage("shutdown_pending");
  bool reported_unconfirmed = false;
  for (;;) {
    if (service) SetVpnServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 60000);
    if (StopBrokerTunnels()) break;
    if (!reported_unconfirmed) {
      WriteSafeStage("shutdown_unconfirmed");
      reported_unconfirmed = true;
    }
    // Keep the worker, machine lock and WFP session alive. A Windows driver
    // call that never returns cannot safely be forced from this process; the
    // service stays STOP_PENDING and this broker cannot accept new requests.
    Sleep(250);
  }
  WriteSafeStage("shutdown_complete");
}

DWORD WINAPI VpnServiceControlHandler(DWORD control, DWORD event_type,
                                      void* event_data, void*) {
  if (control == SERVICE_CONTROL_SESSIONCHANGE) {
    // Queue only: the serialized worker decides whether the runtime owner has
    // left. The shared wake is cleared by the worker before it
    // inspects both the idle request and this queue.
    const auto* notification = static_cast<const WTSSESSION_NOTIFICATION*>(event_data);
    if (notification == nullptr || notification->cbSize < sizeof(WTSSESSION_NOTIFICATION))
      return NO_ERROR;
    if (event_type == WTS_SESSION_LOGOFF) {
      // A logoff that Windows reports as part of a shutdown never schedules
      // a release: the persistent policy is kept for the next boot.
      if (system_shutting_down()) return NO_ERROR;
      service_logoff_queue.Logoff(notification->dwSessionId,
                                  fuzevpn_session::UnbiasedMilliseconds(), GetTickCount64());
    } else if (event_type == WTS_SESSION_LOGON) {
      service_logoff_queue.Logon(notification->dwSessionId,
                                 fuzevpn_session::UnbiasedMilliseconds(), GetTickCount64());
    } else if (event_type == WTS_CONSOLE_CONNECT || event_type == WTS_REMOTE_CONNECT ||
               event_type == WTS_SESSION_UNLOCK) {
      // An account coming back to the session it had left open never logs on.
      service_logoff_queue.Check(fuzevpn_session::UnbiasedMilliseconds(), GetTickCount64());
    } else {
      return NO_ERROR;
    }
    if (service_yield_event != nullptr) SetEvent(service_yield_event);
    return NO_ERROR;
  }
  if (control == SERVICE_CONTROL_POWEREVENT) {
    // Fast Startup and hibernation log every user off and then hibernate
    // session 0 without SERVICE_CONTROL_SHUTDOWN. A suspend cancels pending
    // releases and a resume only checks who is there, so the owner's policy is
    // still armed at the next logon screen.
    if (event_type == PBT_APMSUSPEND) {
      service_logoff_queue.Suspend();
    } else if (event_type == PBT_APMRESUMEAUTOMATIC) {  // Sent after every resume.
      service_logoff_queue.Resume(fuzevpn_session::UnbiasedMilliseconds(), GetTickCount64());
      if (service_yield_event != nullptr) SetEvent(service_yield_event);
    }
    return NO_ERROR;
  }
  if (control == SERVICE_CONTROL_SHUTDOWN) {
    // A restart keeps the persistent kill switch for the next boot: a logoff
    // that is part of it never releases the owner's policy.
    service_logoff_queue.Shutdown();
  }
  if (control == fuzevpn_handoff::kYieldIdleControl) {
    // The existing service DACL grants this user-defined control only to
    // administrators/SYSTEM. Never inspect mutable ownership on this thread.
    if (!service_yield_event || !service_accepts_yield.load()) return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
    if (!service_idle_request.Queue(GetTickCount64())) return ERROR_BUSY;
    if (!SetEvent(service_yield_event)) { service_idle_request.Clear(); return GetLastError(); }
    return NO_ERROR;
  }
  if ((control == SERVICE_CONTROL_STOP ||
       control == SERVICE_CONTROL_SHUTDOWN) &&
      service_stop_event != nullptr) {
    service_accepts_yield.store(false);
    SetVpnServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 30000);
    SetEvent(service_stop_event);
    CancelConnectForRuntimeStop();
  }
  return NO_ERROR;
}

// The Windows account whose portable copy asks this service to yield, empty
// when it cannot be established.
std::string YieldRequesterAccount() {
  fuzevpn_handoff::ProtectedLeaseJournal journal;
  std::optional<fuzevpn_handoff::LeaseRecord> record;
  fuzevpn_handoff::LeaseProcessIdentity actual;
  DWORD ignored = ERROR_SUCCESS;
  if (!journal.Read(&record, &ignored) || !record ||
      record->phase != fuzevpn_handoff::LeasePhase::requested) return {};
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, record->parent.pid);
  if (process == nullptr) return {};
  std::string account;
  HANDLE token = nullptr;
  if (journal.ProcessIdentity(process, &actual, &ignored) && actual == record->parent &&
      OpenProcessToken(process, TOKEN_QUERY, &token)) {
    account = TokenUserSidString(token);
    CloseHandle(token);
  }
  CloseHandle(process);
  return account;
}
// Test seams for the durable hand-off record.
bool (*confirm_idle_yield)(DWORD*) = fuzevpn_handoff::ConfirmInstalledServiceIdleYield;
void (*decline_idle_yield)(bool another_account) = fuzevpn_handoff::DeclineInstalledServiceIdleYield;
void (*defer_idle_yield)() = fuzevpn_handoff::DeferInstalledServiceIdleYield;
std::string (*yield_requester_account)() = YieldRequesterAccount;

// A portable engine that was killed leaves its block behind, and its account
// could not lift it from its portable copy otherwise. The service does not know
// which copy armed the block it restored: any block that no command used since
// the service started is handed over to its account, the installed copy's
// included. Windows keeps enforcing it meanwhile. A protection armed or used
// since then, and any tunnel, stay with the service.
bool RestoredBlockYieldsToRequester() {
  if (!restored_block_untouched || !IsNetworkProtectionStateKnown() ||
      IsWireGuardTunnelStopped() != std::optional<bool>(true) || !IsOpenVpnTunnelStopped())
    return false;
  const std::string account = yield_requester_account();
  if (account.empty()) return false;
  return runtime_ownership.HasOwner() ? runtime_ownership.owner() == account
                                      : IsRetainedNetworkProtectionUnowned();
}

// Called with the service request gate held. `clear_wake` is false on a
// request-instance thread: the wake it leaves set is shared with session
// notifications, which only the control thread consumes.
bool ConsumeServiceIdleHandoff(bool (*confirm_yield)(DWORD*) = confirm_idle_yield,
                               bool clear_wake = true) {
  // Always clear the wake first: the handler's SetEvent may arrive after the
  // preceding request was consumed, leaving a wake with no pending request.
  // A later queue remains visible in Pending() or signals its own wake.
  if (clear_wake && service_yield_event) ResetEvent(service_yield_event);
  if (!service_idle_request.Pending()) return false;
  // A running ovpn-dco upgrade is never handed over: another runtime taking
  // the machine lock could install the driver concurrently. The
  // request waits for EndDcoDriverUpgrade, within its own lifetime.
  if (dco_upgrade_running.load()) {
    if (clear_wake) defer_idle_yield();
    return false;
  }
  const bool yields_block = RestoredBlockYieldsToRequester();
  const bool owned = runtime_ownership.HasOwner() && !yields_block;
  const auto idle = owned ? std::optional<bool>()
      : yields_block ? std::optional<bool>(true) : RuntimeConfirmedIdle();
  const bool accepted = service_idle_request.Consume(GetTickCount64(), owned, idle);
  if (!accepted && (owned || idle == std::optional<bool>(false))) {
    // Only its owner can stop it: the installed copy of the requester could not.
    const std::string requester = owned ? yield_requester_account() : std::string();
    decline_idle_yield(!requester.empty() && runtime_ownership.OwnedByAnotherUser(requester));
  }
  if (accepted) {
    DWORD journal_error = ERROR_SUCCESS;
    if (!confirm_yield(&journal_error)) return false;
    service_accepts_yield.store(false);
    // Publish acceptance before any logging or shutdown I/O. The helper must
    // distinguish a rejected queue from a slow but committed idle handoff.
    SetVpnServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 30000);
  }
  return accepted;
}

// Whether `owner` still has a logged-on interactive session, and otherwise
// whether another account is using the PC. Every Windows failure is `unknown`:
// the owner's policy is never released on a guess.
fuzevpn_session::OwnerPresence QueryOwnerPresence(const std::string& owner,
                                                  const std::string& session_account,
                                                  const std::vector<DWORD>& logged_off) {
  PWTS_SESSION_INFOW sessions = nullptr;
  DWORD count = 0;
  if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count))
    return fuzevpn_session::EvaluateOwnerPresence(owner, false, {}, logged_off);
  std::vector<fuzevpn_session::SessionUser> users;
  for (DWORD index = 0; index < count; ++index) {
    const auto& session = sessions[index];
    if (session.State == WTSListen || session.State == WTSDown) continue;
    fuzevpn_session::SessionUser user;
    user.session = session.SessionId;
    user.active = session.State == WTSActive;
    HANDLE token = nullptr;
    if (WTSQueryUserToken(session.SessionId, &token)) {
      user.user = TokenUserSidString(token);
      user.query_failed = user.user.empty();
      CloseHandle(token);
    } else {
      // ERROR_NO_TOKEN: nobody is logged on in that session.
      user.query_failed = GetLastError() != ERROR_NO_TOKEN;
    }
    users.push_back(std::move(user));
  }
  WTSFreeMemory(sessions);
  return fuzevpn_session::EvaluateOwnerPresence(owner, true, users, logged_off, session_account);
}

// Test seam for the WTS query above.
fuzevpn_session::OwnerPresence (*owner_presence_query)(
    const std::string&, const std::string&, const std::vector<DWORD>&) = QueryOwnerPresence;

// Once the grace after a logoff (or the short delay after another
// account's arrival) has elapsed, a runtime whose owner has no session left
// while another account uses the PC is stopped and released exactly as the
// owner's own Disconnect would (tunnels down, persistent policy removed).
// Returns true when a release was attempted.
bool ProcessOwnerLogoffs(HANDLE wireguard_status, HANDLE openvpn_status) {
  std::vector<DWORD> logged_off;
  const ULONGLONG now = fuzevpn_session::UnbiasedMilliseconds();
  if (!service_logoff_queue.TakeDue(now, &logged_off, GetTickCount64())) return false;
  if (!runtime_ownership.HasOwner()) return false;
  // A shutdown that began during the grace keeps the policy for the boot.
  if (system_shutting_down()) {
    service_logoff_queue.Retry(now, GetTickCount64());
    return false;
  }
  const auto presence = owner_presence_query(runtime_ownership.owner(),
                                             runtime_ownership.session_account(), logged_off);
  switch (fuzevpn_session::DecideOwnerLogoff(true, presence)) {
    case fuzevpn_session::LogoffAction::none:
      return false;
    case fuzevpn_session::LogoffAction::retry:
      service_logoff_queue.Retry(now, GetTickCount64());
      return false;
    case fuzevpn_session::LogoffAction::release:
      break;
  }
  ReleaseAbandonedRuntime(wireguard_status, openvpn_status);
  // An unconfirmed stop keeps ownership and protection; try again later.
  if (runtime_ownership.HasOwner())
    service_logoff_queue.Retry(fuzevpn_session::UnbiasedMilliseconds(), GetTickCount64());
  return true;
}

// The only client a portable engine serves: the interface that launched it.
// The open process handle keeps its identifier from being reused.
struct ParentClient {
  HANDLE process = nullptr;
  DWORD process_id = 0;
  HANDLE user_token = nullptr;
};

// Second, request-free pipe of the runtime: it only interrupts the connect
// being dispatched. Its name is the published request pipe name
// plus kCancellationPipeSuffix, so it is as unguessable as the request pipe;
// it has the same DACL and caller authentication. With a parent, the connect
// also ends with that process: nobody is left to use it, and the engine keeps
// the machine runtime until then.
class CancellationChannel final {
 public:
  ~CancellationChannel() { Close(); }
  explicit CancellationChannel(const ParentClient& parent = {}) : parent_(parent) {}
  CancellationChannel(const CancellationChannel&) = delete;
  CancellationChannel& operator=(const CancellationChannel&) = delete;

  // Best effort: without this channel, a connect simply runs to its deadline.
  void Create(const std::wstring& name, SECURITY_ATTRIBUTES* security) {
    if (pipe_ != INVALID_HANDLE_VALUE) return;
    pipe_ = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
        FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, kCancellationPipeBufferBytes, kCancellationPipeBufferBytes, 0, security);
    if (pipe_ == INVALID_HANDLE_VALUE) return;
    if (!listener_.Arm(pipe_)) {
      CloseHandle(pipe_);
      pipe_ = INVALID_HANDLE_VALUE;
    }
  }
  void Start() {
    if (pipe_ == INVALID_HANDLE_VALUE || thread_.joinable()) return;
    stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_ == nullptr) return;
    thread_ = std::thread([this] { Run(); });
  }
  void Close() {
    if (stop_ != nullptr) SetEvent(stop_);
    if (thread_.joinable()) thread_.join();
    listener_.Detach();
    if (pipe_ != INVALID_HANDLE_VALUE) CloseHandle(pipe_);
    pipe_ = INVALID_HANDLE_VALUE;
    if (stop_ != nullptr) CloseHandle(stop_);
    stop_ = nullptr;
  }

 private:
  void Run() {
    for (;;) {
      const auto listened = listener_.Wait(stop_, parent_.process);
      if (listened == fuzevpn_ipc::ListenResult::stopped) return;
      if (listened == fuzevpn_ipc::ListenResult::woken) {
        // Asked again until the runtime stops: a request read just before may
        // still begin a connect.
        do CancelConnectForRuntimeStop();
        while (WaitForSingleObject(stop_, kParentEndedCancelIntervalMs) == WAIT_TIMEOUT);
        return;
      }
      if (listened != fuzevpn_ipc::ListenResult::connected) continue;
      HANDLE user_token = ClientToken();
      if (user_token != nullptr) {
        std::vector<uint8_t> request;
        const ULONGLONG deadline = GetTickCount64() + kCancellationExchangeTimeoutMs;
        if (ReadFrameOverlapped(pipe_, stop_, &request, deadline)) {
          std::vector<uint8_t> response = Answer(request, user_token);
          uint32_t response_ack = 0;
          if (WriteFrameOverlapped(pipe_, stop_, response, deadline)) {
            ReadExactOverlapped(pipe_, stop_, &response_ack, sizeof(response_ack), deadline);
          }
        }
        CloseHandle(user_token);
      }
      listener_.Recycle();
    }
  }

  // The connected client's account, null for a client that is not served.
  HANDLE ClientToken() const {
    if (parent_.process == nullptr) return ServiceClientToken(pipe_);
    HANDLE token = nullptr;
    if (!IsExpectedPipeClientProcess(pipe_, parent_.process_id) ||
        !DuplicateHandle(GetCurrentProcess(), parent_.user_token, GetCurrentProcess(), &token,
                         0, FALSE, DUPLICATE_SAME_ACCESS)) return nullptr;
    return token;
  }

  static std::vector<uint8_t> Answer(const std::vector<uint8_t>& request, HANDLE user_token) {
    EncodedMethodResult result;
    std::string_view method;
    fuzevpn_ipc::ProtocolReader reader(request.data(), request.size());
    if (!fuzevpn_ipc::ValidateMethodRequest(request.data(), request.size()) ||
        !reader.String(80, &method) || method != "broker.cancelConnect") {
      result.Error("invalid_request", "Invalid broker request.");
      return result.Take();
    }
    const auto answer = RequestConnectCancellation(TokenUserSidString(user_token),
                                                   IsElevatedAdministratorToken(user_token));
    if (answer == CancellationAnswer::another_user) {
      result.Error("runtime_owned_by_another_user",
                   "Windows could not authorize control of the VPN runtime.");
    } else {
      result.Success(flutter::EncodableValue(flutter::EncodableMap{
          {flutter::EncodableValue("cancelled"),
           flutter::EncodableValue(answer == CancellationAnswer::cancelled)}}));
    }
    return result.Take();
  }

  static constexpr DWORD kParentEndedCancelIntervalMs = 100;

  const ParentClient parent_;
  HANDLE pipe_ = INVALID_HANDLE_VALUE;
  HANDLE stop_ = nullptr;
  RequestPipeListener listener_;
  std::thread thread_;
};

// Wakes the control thread for a request that waited. Only after the flag: that
// thread clears the wake before it reads the flag, so it misses neither.
void EndDcoDriverUpgrade() {
  dco_upgrade_running.store(false);
  if (service_yield_event != nullptr) SetEvent(service_yield_event);
}

// A service start moves every ovpn-dco device still bound to an
// older package (for example 2.8.7 from 1.0.6-1.0.8) to the bundled driver
// without waiting for an OpenVPN connection. Best effort, on its own thread:
// it never delays SERVICE_RUNNING and its failure changes nothing else.
class DcoDriverUpgrade final {
 public:
  ~DcoDriverUpgrade() { Finish(); }
  void Start() {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    if (thread_ != nullptr) return;
    // Raised before the thread exists, so no idle handoff can slip in.
    dco_upgrade_running.store(true);
    thread_ = CreateThread(nullptr, 0, &DcoDriverUpgrade::Run, nullptr, 0, nullptr);
    if (thread_ == nullptr) dco_upgrade_running.store(false);
#endif
  }
  // At service stop. The machine runtime lock is held until the upgrade has
  // returned: like DrainBrokerTunnels, a driver installation is never left
  // running while another runtime may start. SCM sees STOP_PENDING progress.
  void Finish() {
    if (thread_ == nullptr) return;
    bool reported = false;
    while (WaitForSingleObject(thread_, kStopProgressMs) == WAIT_TIMEOUT) {
      SetVpnServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, kStopWaitHintMs);
      if (!reported) {
        OutputDebugStringW(L"FuzeVPN service: waiting for the ovpn-dco upgrade to finish.\n");
        reported = true;
      }
    }
    CloseHandle(thread_);
    thread_ = nullptr;
  }

 private:
  static constexpr DWORD kStopProgressMs = 5000;
  static constexpr DWORD kStopWaitHintMs = 30000;

  static DWORD WINAPI Run(void*) {
    struct Running {
      ~Running() { EndDcoDriverUpgrade(); }
    } running;
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    std::wstring error;
    if (!UpgradeInstalledDcoDriverIfOutdated(&error)) {
      // No user profile is selected in the service: the debugger stream is
      // the only log. The code is a fixed ASCII identifier; not every code is
      // a failure (openvpn_dco_foreign_abi_kept is informational).
      const std::wstring message = L"FuzeVPN service: ovpn-dco upgrade: " +
          error.substr(0, 160) + L"\n";
      OutputDebugStringW(message.c_str());
      return 1;
    }
#endif
    return 0;
  }
  HANDLE thread_ = nullptr;
};

// Shared by the request-instance threads of a runtime and its control thread.
// `mutex` serializes every runtime decision: request dispatch, idle handoff
// and owner-logoff release. Client I/O (authentication, request, response)
// happens outside it, on the instance's own thread, so a silent client delays
// nobody else.
struct ServiceRequestGate {
  // Timed so that a worker queued behind a long dispatch can notice that its
  // client gave up and return its instance and lease (ServeServiceClient).
  std::timed_mutex mutex;
  bool accepting = true;      // Guarded by mutex; false once stopping/yielded.
  bool yielded_idle = false;  // Guarded by mutex.
  HANDLE yielded = nullptr;   // Set when an instance thread accepted the yield.
  HANDLE wireguard_status = nullptr;
  HANDLE openvpn_status = nullptr;
};

// Cheap identification of the connected client's Windows account (the SID of
// its process token), WITHOUT authenticating it: no image path or signature
// check. It only selects the per-account quota bucket before the expensive
// caller authentication, so that unauthenticated or over-quota connections
// cannot hold instances of other accounts' share while WinVerifyTrust runs.
// The authenticated token's account must match it afterwards. Empty when the
// account cannot be read: the connection is then dropped (fail-closed).
std::string ServiceClientAccount(HANDLE pipe) {
  ULONG process_id = 0;
  if (!GetNamedPipeClientProcessId(pipe, &process_id) || process_id == 0) return {};
  ScopedProcessInspectionPrivilege inspection_privilege;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                               static_cast<DWORD>(process_id));
  if (process == nullptr) return {};
  HANDLE token = nullptr;
  std::string account;
  if (OpenProcessToken(process, TOKEN_QUERY, &token)) {
    account = TokenUserSidString(token);
    CloseHandle(token);
  }
  CloseHandle(process);
  return account;
}

// Caller identification and authentication of the service request instances
// (test seams).
std::string (*service_client_account)(HANDLE pipe) = ServiceClientAccount;
HANDLE (*service_client_token)(HANDLE pipe) = ServiceClientToken;
fuzevpn_ipc::AccountConnectionQuota service_connection_quota(
    fuzevpn_ipc::kMaxConnectionsPerAccount);
// How often a worker queued behind another dispatch re-checks its client.
constexpr auto kGateClientPollInterval = std::chrono::milliseconds(50);
// How often the control thread waiting for that dispatch looks for a stop.
constexpr auto kStoppingGatePollInterval = std::chrono::milliseconds(250);

// True while the client still waits for its response, which is exactly the
// protocol state after its request frame: connected, and nothing more sent
// (the acknowledgement is only sent after the response). False once the
// client has closed its end, when the state is unknown, or when it sent bytes
// after its frame; with unread bytes PeekNamedPipe would still succeed after
// the client closed, so such a request is refused instead of trusted. This
// is a point-in-time check: a client may still leave while its request runs.
bool PipeClientAwaitingResponse(HANDLE pipe) {
  DWORD available = 0;
  return PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) != FALSE &&
         available == 0;
}

// Takes gate->mutex for a request that is already read. While another
// dispatch (possibly a 30-60 s connect) holds it, the client is re-checked
// every kGateClientPollInterval: one that gave up (short-deadline requests
// such as diagnostics), sent extra bytes, or a stop, ends the wait at once,
// so the worker returns its instance and its account lease instead of
// holding them behind the dispatch. False (lock not taken) in those cases.
bool LockGateForClient(ServiceRequestGate* gate, HANDLE pipe, HANDLE stop,
                       std::unique_lock<std::timed_mutex>* lock) {
  *lock = std::unique_lock<std::timed_mutex>(gate->mutex, std::defer_lock);
  while (!lock->try_lock_for(kGateClientPollInterval)) {
    if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT || !PipeClientAwaitingResponse(pipe))
      return false;
  }
  return true;
}

// With gate->mutex held, before a request runs: a queued idle yield is
// decided first, and once it is accepted no mutation may follow.
bool AcceptQueuedIdleHandoff(ServiceRequestGate* gate) {
  if (!service_idle_request.Pending() ||
      !ConsumeServiceIdleHandoff(confirm_idle_yield, false))
    return false;
  gate->accepting = false;
  gate->yielded_idle = true;
  if (gate->yielded != nullptr) SetEvent(gate->yielded);
  return true;
}

// The end of a wireguard.resolveApiAddresses request, with the gate taken
// again after its lookup: the VPN may have changed hands meanwhile.
std::vector<uint8_t> AnswerApiAddressLookup(const std::vector<std::string>& addresses) {
  EncodedMethodResult result;
  const std::string name = "wireguard.resolveApiAddresses";
  const std::string user = ProtectedStoreUserId();
  if (user.empty()) {
    result.Error("runtime_status_unavailable", "Windows account is unavailable.");
  } else if (runtime_ownership.OwnedByAnotherUser(user) && !OwnerLostRuntime()) {
    result.Error("runtime_owned_by_another_user",
                 "The VPN is managed by another Windows account.");
  } else {
    AnswerApiAddressResolution(addresses, &result);
  }
  return TakeRecorded(name, &result);
}

// Runs one request. `admit` takes the request gate into `lock` and tells
// whether a request may still run; `dispatch` runs it. Nothing holds the gate
// during a DNS lookup, which a silent server makes last seconds: a Disconnect
// is served meanwhile. Empty when the request may not run.
template <typename Admit, typename Run>
std::vector<uint8_t> DispatchAdmitted(std::unique_lock<std::timed_mutex>* lock,
                                      const Admit& admit, const Run& dispatch) {
  if (!admit()) return {};
  bool lookup_wanted = false;
  auto response = dispatch(&lookup_wanted);
  if (!lookup_wanted) return response;
  lock->unlock();
  std::vector<std::string> addresses;
  if (!ResolveApiBootstrapAddresses(&addresses)) addresses.clear();
  return admit() ? AnswerApiAddressLookup(addresses) : std::vector<uint8_t>();
}

// One connected client of one request instance, on that instance's thread.
// The same caller authentication, per-account bound, ownership checks
// (Dispatch) and short client I/O deadlines apply to every instance. The
// account lease is taken first, from the client's process token, so an
// over-quota connection is dropped before the signature check runs.
void ServeServiceClient(HANDLE pipe, HANDLE stop, ServiceRequestGate* gate) {
  const fuzevpn_ipc::AccountConnectionQuota::Lease lease(
      &service_connection_quota, service_client_account(pipe));
  if (!lease) return;
  HANDLE user_token = service_client_token(pipe);
  if (user_token == nullptr) return;
  std::vector<uint8_t> request;
  // The authenticated caller must be the account the lease was charged to
  // (e.g. not a recycled client process ID).
  if (TokenUserSidString(user_token) == lease.account() &&
      ReadFrameOverlapped(pipe, stop, &request, ServerRequestDeadline())) {
    const QuietBrokerStages quiet(fuzevpn_ipc::IsRuntimeStatusRequest(
        request.data(), request.size()));
    const bool administrator = IsElevatedAdministratorToken(user_token);
    ScopedProtectedStoreUser user_scope(user_token);
    std::vector<uint8_t> response;
    {
      std::unique_lock<std::timed_mutex> lock;
      response = DispatchAdmitted(&lock,
          [&] {
            return LockGateForClient(gate, pipe, stop, &lock) &&
                gate->accepting && WaitForSingleObject(stop, 0) == WAIT_TIMEOUT &&
                !AcceptQueuedIdleHandoff(gate) && PipeClientAwaitingResponse(pipe);
          },
          [&](bool* lookup_wanted) {
            bool ignored_shutdown = false;
            return Dispatch(request, &ignored_shutdown, gate->wireguard_status,
                            gate->openvpn_status, false, administrator, user_token,
                            lookup_wanted);
          });
    }
    Wipe(&request);
    if (!response.empty()) {
      uint32_t response_ack = 0;
      const ULONGLONG response_deadline = ServerResponseDeadline();
      if (WriteFrameOverlapped(pipe, stop, response, response_deadline) &&
          ReadExactOverlapped(pipe, stop, &response_ack, sizeof(response_ack),
                              response_deadline) &&
          response_ack == kResponseAckMagic) {
        // DisconnectNamedPipe may discard unread response bytes. The UI
        // sends this acknowledgement only after it has consumed the entire
        // response frame, making the one-request instance deterministic.
        WriteSafeStage("response_acknowledged");
      }
    }
    Wipe(&response);
  }
  Wipe(&request);
  CloseHandle(user_token);
}

// Takes the request gate for the control thread. While the service stops, the
// request that holds it is asked to end again, since a connect may have begun
// after the first cancellation, and Windows is told that the stop progresses.
std::unique_lock<std::timed_mutex> LockGateForControl(ServiceRequestGate* gate) {
  std::unique_lock<std::timed_mutex> lock(gate->mutex, std::defer_lock);
  while (!lock.try_lock_for(kStoppingGatePollInterval)) {
    if (WaitForSingleObject(service_stop_event, 0) != WAIT_OBJECT_0) continue;
    CancelConnectForRuntimeStop();
    SetVpnServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 30000);
  }
  return lock;
}

int RunVpnServiceLoop() {
  SECURITY_ATTRIBUTES security{};
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!CreateServiceObjectSecurity(&security, &descriptor)) {
    return ERROR_ACCESS_DENIED;
  }

  SECURITY_ATTRIBUTES event_security{};
  PSECURITY_DESCRIPTOR event_descriptor = nullptr;
  if (!CreateServiceObjectSecurity(&event_security, &event_descriptor, true)) {
    LocalFree(descriptor);
    return ERROR_ACCESS_DENIED;
  }
  HANDLE ready_event = CreateEventW(&event_security, TRUE, TRUE,
                                    nullptr);
  HANDLE wireguard_status = CreateEventW(
      &event_security, TRUE, FALSE, nullptr);
  HANDLE openvpn_status = CreateEventW(
      &event_security, TRUE, FALSE, nullptr);
  LocalFree(event_descriptor);
  if (ready_event == nullptr || wireguard_status == nullptr ||
      openvpn_status == nullptr) {
    if (ready_event != nullptr) CloseHandle(ready_event);
    if (wireguard_status != nullptr) CloseHandle(wireguard_status);
    if (openvpn_status != nullptr) CloseHandle(openvpn_status);
    LocalFree(descriptor);
    return ERROR_NOT_ENOUGH_MEMORY;
  }

  // The persistent baseline survived the earlier process. Rebuild it with the
  // current executable paths, without inheriting a stale tunnel/UI exception,
  // and recover the Windows owner before cleanup or publishing availability.
  std::string recovered_user;
  std::string recovered_session_user;
  const bool recovered = RestoreNetworkProtection(&recovered_user, &recovered_session_user) &&
      (recovered_user.empty() || runtime_ownership.AuthorizeMutation(recovered_user, true) ==
          fuzevpn::RuntimeOwnership::Authorization::allowed);
  runtime_ownership.BindSession(recovered_session_user);
  if (!recovered || !StopBrokerTunnels()) {
    CloseHandle(openvpn_status);
    CloseHandle(wireguard_status);
    CloseHandle(ready_event);
    LocalFree(descriptor);
    return ERROR_BUSY;
  }
  // Best effort: a stale split-domain rule only affects the listed names.
  fuzevpn::RecoverSplitTunnelDomainState();
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
  if (!OpenVpnCoreRecoverNetworkState()) {
    CloseHandle(openvpn_status);
    CloseHandle(wireguard_status);
    CloseHandle(ready_event);
    LocalFree(descriptor);
    return ERROR_INVALID_DATA;
  }
#endif
  PublishTunnelStatus(wireguard_status, openvpn_status);
  restored_block_untouched = IsNetworkProtectionActive(NetworkProtectionOwner::wire_guard) ||
      IsNetworkProtectionActive(NetworkProtectionOwner::open_vpn);
  ServiceRequestGate gate;
  gate.wireguard_status = wireguard_status;
  gate.openvpn_status = openvpn_status;
  gate.yielded = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  fuzevpn_ipc::ServicePipeEndpoint endpoint;
  fuzevpn_ipc::PipeInstanceWorkers<> request_workers;
  CancellationChannel cancellation;
  DcoDriverUpgrade dco_upgrade;
  service_logoff_queue.Clear();
  // Every request instance and the cancellation listen are armed before the
  // name is published and before SCM is told the service is running.
  const bool pipe_created = gate.yielded != nullptr &&
      endpoint.Create(kMaximumPayloadBytes, &security,
          fuzevpn_ipc::kServiceRequestPipeInstances,
          [&](HANDLE created, const std::wstring& name) {
            if (!request_workers.Arm(created)) return false;
            cancellation.Create(name + kCancellationPipeSuffix, &security);
            return true;
          },
          [&](HANDLE) {
            cancellation.Close();
            request_workers.Detach();
          });
  const bool serving = pipe_created && request_workers.Start(
      [&gate](HANDLE pipe, HANDLE stop) { ServeServiceClient(pipe, stop, &gate); });
  const DWORD pipe_error = serving ? NO_ERROR :
      (GetLastError() == ERROR_SUCCESS ? ERROR_GEN_FAILURE : GetLastError());
  if (serving) {
    cancellation.Start();
    SetVpnServiceStatus(SERVICE_RUNNING);
    // Session changes are only notified from now on: an account that logged on
    // before must not wait for its next logon behind a restored owner's block.
    if (!recovered_user.empty())
      service_logoff_queue.Check(fuzevpn_session::UnbiasedMilliseconds(), GetTickCount64());
    dco_upgrade.Start();
  }
  service_accepts_yield.store(serving);
  // The instances live for the entire runtime: no name-squatting window
  // exists between authenticated requests. This control thread decides the
  // idle handoff and the owner-logoff releases under the same gate as the
  // requests; it never serves a client itself.
  bool yielded_idle = false;
  while (serving && WaitForSingleObject(service_stop_event, 0) == WAIT_TIMEOUT) {
    {
      const auto lock = LockGateForControl(&gate);
      if (!gate.yielded_idle && ConsumeServiceIdleHandoff()) {
        gate.accepting = false;
        gate.yielded_idle = true;
      }
      if (gate.yielded_idle) {
        yielded_idle = true;
        break;
      }
      ProcessOwnerLogoffs(wireguard_status, openvpn_status);
    }
    const HANDLE wakes[] = {service_stop_event, service_yield_event, gate.yielded};
    const DWORD waited = WaitForMultipleObjects(3, wakes, FALSE,
        service_logoff_queue.NextTimeout(fuzevpn_session::UnbiasedMilliseconds()));
    if (waited == WAIT_OBJECT_0) break;
    // Never spin on a failed wait; the next pass re-reads every wake.
    if (waited == WAIT_FAILED) Sleep(fuzevpn_ipc::kListenRetryMaximumMs);
  }
  {
    // No request is dispatched once the service stops or has yielded.
    const auto lock = LockGateForControl(&gate);
    gate.accepting = false;
    yielded_idle = yielded_idle || gate.yielded_idle;
  }
  service_accepts_yield.store(false);
  request_workers.Stop();
  cancellation.Close();
  request_workers.Detach();
  endpoint.Reset();
  if (gate.yielded != nullptr) CloseHandle(gate.yielded);

  // The worker accepted the handoff only after proving both protocols and
  // protections idle. No cleanup mutation is necessary for that transfer,
  // unless a restored block goes with it: this process then lets go of it as
  // at any stop, and Windows keeps its persistent filters.
  if (!yielded_idle || IsNetworkProtectionActive(NetworkProtectionOwner::wire_guard) ||
      IsNetworkProtectionActive(NetworkProtectionOwner::open_vpn))
    DrainBrokerTunnels(ready_event, true);
  SetVpnServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 30000);
  dco_upgrade.Finish();
  fuzevpn_diagnostics::ShutdownRuntimeSnapshots();
  ResetEvent(wireguard_status);
  ResetEvent(openvpn_status);
  CloseHandle(openvpn_status);
  CloseHandle(wireguard_status);
  CloseHandle(ready_event);
  LocalFree(descriptor);
  return static_cast<int>(pipe_error);
}

void WINAPI VpnServiceMain(DWORD, wchar_t**) {
  service_status_handle = RegisterServiceCtrlHandlerExW(
      kVpnServiceName, VpnServiceControlHandler, nullptr);
  if (service_status_handle == nullptr) {
    return;
  }
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::vpn_service);
  SetVpnServiceStatus(SERVICE_START_PENDING, NO_ERROR, 30000);
  if (!AllowServerIdentityInspection()) {
    SetVpnServiceStatus(SERVICE_STOPPED, ERROR_ACCESS_DENIED);
    return;
  }
  service_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_yield_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  service_idle_request.Clear();
  service_accepts_yield.store(false);
  if (service_stop_event == nullptr || service_yield_event == nullptr) {
    if (service_stop_event) CloseHandle(service_stop_event);
    if (service_yield_event) CloseHandle(service_yield_event);
    service_stop_event = service_yield_event = nullptr;
    SetVpnServiceStatus(SERVICE_STOPPED, GetLastError());
    return;
  }
  CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  bool secure_installation = false;
  std::optional<fuzevpn_ipc::ExclusiveRuntimeLock> runtime_lock;
  {
    const auto executable = CurrentExecutablePath();
    fuzevpn_installation::ProtectedInstallation installation;
    secure_installation = executable && IsCurrentExecutableTrusted() &&
        installation.Validate(*executable);
  }
  const auto claim = secure_installation ? fuzevpn_handoff::ClaimRuntimeOrDefer(
      [&runtime_lock] { return runtime_lock.emplace().AcquireMachineRuntime(); },
      fuzevpn_handoff::AskForDeferredStart) : fuzevpn_handoff::RuntimeClaim::refused;
  // Windows starts a service again and again, up to every 30 s, after any
  // exit code but zero: the portable helper starts this one when it is done.
  const int result = claim == fuzevpn_handoff::RuntimeClaim::deferred ? NO_ERROR
      : claim == fuzevpn_handoff::RuntimeClaim::refused ? ERROR_ACCESS_DENIED
      : fuzevpn_maintenance::IsBlocked() ? ERROR_INSTALL_ALREADY_RUNNING : RunVpnServiceLoop();
  CoUninitialize();
  CloseHandle(service_stop_event);
  CloseHandle(service_yield_event);
  service_stop_event = nullptr;
  service_yield_event = nullptr;
  SetVpnServiceStatus(SERVICE_STOPPED, static_cast<DWORD>(result));
}

int RunVpnServiceDispatcher() {
  SERVICE_TABLE_ENTRYW table[] = {
      {const_cast<LPWSTR>(kVpnServiceName), VpnServiceMain},
      {nullptr, nullptr},
  };
  return StartServiceCtrlDispatcherW(table) ? EXIT_SUCCESS : EXIT_FAILURE;
}

bool StopExistingVpnService(SC_HANDLE service) {
  SERVICE_STATUS status{};
  if (!QueryServiceStatus(service, &status)) {
    return false;
  }
  if (status.dwCurrentState == SERVICE_STOPPED) {
    return true;
  }
  ControlService(service, SERVICE_CONTROL_STOP, &status);
  const ULONGLONG deadline = GetTickCount64() + 30000;
  do {
    if (QueryServiceStatus(service, &status) &&
        status.dwCurrentState == SERVICE_STOPPED) {
      return true;
    }
    Sleep(100);
  } while (GetTickCount64() < deadline);
  return false;
}

bool StartExistingExpectedVpnService(SC_HANDLE service,
                                    const std::wstring& command) {
  DWORD needed = 0;
  QueryServiceConfigW(service, nullptr, 0, &needed);
  if (needed < sizeof(QUERY_SERVICE_CONFIGW) || needed > 64 * 1024) return false;
  std::vector<BYTE> buffer(needed);
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
  if (!QueryServiceConfigW(service, config, needed, &needed)) return false;
  if (config->dwServiceType != SERVICE_WIN32_OWN_PROCESS ||
      config->lpBinaryPathName == nullptr || config->lpServiceStartName == nullptr ||
      !fuzevpn_installation::SamePath(config->lpBinaryPathName, command) ||
      _wcsicmp(config->lpServiceStartName, L"LocalSystem") != 0) {
    SetLastError(ERROR_BAD_CONFIGURATION);
    return false;
  }
  // Preserve the registered service, its ACL, recovery policy and handles held
  // by management tools. A different installation needs an explicit installer
  // migration; silently deleting its registration is not a repair operation.
  return StartServiceW(service, 0, nullptr) != FALSE ||
      GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
}

int InstallVpnService() {
  if (fuzevpn_maintenance::IsBlocked()) return ERROR_BUSY;
  if (!IsElevated() || !IsCurrentExecutableTrusted()) {
    return EXIT_FAILURE;
  }
  // A healthy portable engine temporarily owns the service's idle lease.
  // Starting the installed service here would race its machine runtime mutex.
  fuzevpn_handoff::Reservation portable_lease;
  if (!portable_lease.Acquire()) return static_cast<int>(GetLastError());
  const auto current = CurrentExecutablePath();
  fuzevpn_installation::ProtectedInstallation installation;
  if (!current || !installation.Validate(*current)) {
    return EXIT_FAILURE;
  }
  std::wstring executable(32768, L'\0');
  DWORD length = GetModuleFileNameW(nullptr, executable.data(),
                                    static_cast<DWORD>(executable.size()));
  if (length == 0 || length >= executable.size()) {
    return EXIT_FAILURE;
  }
  executable.resize(length);
  const std::wstring command =
      L"\"" + executable + L"\" " + kServiceSwitch;

  SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
  if (manager == nullptr) {
    return EXIT_FAILURE;
  }
  SC_HANDLE existing = OpenServiceW(
      manager, kVpnServiceName,
      SERVICE_QUERY_CONFIG | SERVICE_START);
  if (existing != nullptr) {
    const bool started = StartExistingExpectedVpnService(existing, command);
    const DWORD start_error = started ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(existing);
    CloseServiceHandle(manager);
    // Last-error belongs to this process. Return the mismatch explicitly so
    // the unelevated parent can diagnose it in the original user's log.
    return started ? EXIT_SUCCESS : start_error == ERROR_BAD_CONFIGURATION
        ? static_cast<int>(ERROR_BAD_CONFIGURATION) : EXIT_FAILURE;
  }
  if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
    CloseServiceHandle(manager);
    return EXIT_FAILURE;
  }

  // As the installer does. Nothing recognizes the service by these texts.
  const auto& texts = fuzevpn::l10n::NativeSystemCatalog(
      fuzevpn::l10n::NativeSystemLocaleNames());
  const wchar_t dependencies[] = L"Nsi\0TcpIp\0\0";
  SC_HANDLE service = CreateServiceW(
      manager, kVpnServiceName, texts.service_display_name, SERVICE_ALL_ACCESS,
      SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
      command.c_str(), nullptr, nullptr, dependencies, nullptr, nullptr);
  if (service == nullptr) {
    CloseServiceHandle(manager);
    return EXIT_FAILURE;
  }
  SERVICE_SID_INFO sid_info{};
  sid_info.dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED;
  SERVICE_DELAYED_AUTO_START_INFO delayed{};
  delayed.fDelayedAutostart = TRUE;
  SERVICE_DESCRIPTIONW description{};
  description.lpDescription = const_cast<LPWSTR>(texts.service_description);
  SC_ACTION recovery_actions[3] = {
      {SC_ACTION_RESTART, 1000},
      {SC_ACTION_RESTART, 5000},
      {SC_ACTION_RESTART, 30000},
  };
  SERVICE_FAILURE_ACTIONSW recovery{};
  recovery.dwResetPeriod = 24 * 60 * 60;
  recovery.cActions = 3;
  recovery.lpsaActions = recovery_actions;
  SERVICE_FAILURE_ACTIONS_FLAG recovery_flag{};
  recovery_flag.fFailureActionsOnNonCrashFailures = TRUE;
  const bool configured =
      ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO,
                            &sid_info) &&
      ChangeServiceConfig2W(service, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                            &delayed) &&
      ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION,
                            &description) &&
      ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS,
                            &recovery) &&
      ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                            &recovery_flag);
  // Best effort, as at an installer commit: without it, the UI keeps using
  // the elevated start for this service.
  if (configured) fuzevpn_maintenance::ApplyServiceSecurity(service, SetServiceObjectSecurity);
  const bool started = configured &&
                       (StartServiceW(service, 0, nullptr) != FALSE ||
                        GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
  // Roll back only the record created by this invocation. An existing service
  // never enters this branch and can no longer be lost to a partial repair.
  if (!started && StopExistingVpnService(service)) DeleteService(service);
  CloseServiceHandle(service);
  CloseServiceHandle(manager);
  return started ? EXIT_SUCCESS : EXIT_FAILURE;
}

int UninstallVpnService() {
  if (!IsElevated()) {
    return EXIT_FAILURE;
  }
  SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (manager == nullptr) {
    return EXIT_FAILURE;
  }
  SC_HANDLE service = OpenServiceW(
      manager, kVpnServiceName,
      SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE);
  if (service == nullptr) {
    const DWORD error = GetLastError();
    CloseServiceHandle(manager);
    return error == ERROR_SERVICE_DOES_NOT_EXIST ? EXIT_SUCCESS
                                                  : EXIT_FAILURE;
  }
  const bool stopped = StopExistingVpnService(service);
  const bool removed = stopped &&
                       (DeleteService(service) != FALSE ||
                        GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE);
  CloseServiceHandle(service);
  CloseServiceHandle(manager);
  return removed ? EXIT_SUCCESS : EXIT_FAILURE;
}

// One connected client of the portable broker. The broker was launched for one
// already-validated parent process, and Windows confirms that the connected
// pipe client is exactly that process. DPAPI uses the separately duplicated
// parent token, including when UAC credentials belong to a different
// administrator account.
// `shutdown` is signalled once a request to stop the runtime is answered.
void ServeParentClient(HANDLE pipe, HANDLE stop, DWORD parent_process_id, HANDLE user_token,
                       bool administrator, ServiceRequestGate* gate, HANDLE shutdown) {
  ScopedProtectedStoreUser user_scope(user_token);
  const bool expected = IsExpectedPipeClientProcess(pipe, parent_process_id);
  std::vector<uint8_t> request;
  const bool request_complete =
      expected && ReadFrameOverlapped(pipe, stop, &request, ServerRequestDeadline());
  // No stage is written before the request is known: a status read is silent.
  const QuietBrokerStages quiet(request_complete &&
      fuzevpn_ipc::IsRuntimeStatusRequest(request.data(), request.size()));
  WriteSafeStage("client_connected");
  if (!request_complete) return;
  WriteSafeStage("request_read");
  WriteSafeStage("client_authenticated");
  bool shutdown_requested = false;
  std::vector<uint8_t> response;
  {
    std::unique_lock<std::timed_mutex> lock;
    response = DispatchAdmitted(&lock,
        [&] {
          return LockGateForClient(gate, pipe, stop, &lock) && gate->accepting &&
              WaitForSingleObject(stop, 0) == WAIT_TIMEOUT;
        },
        [&](bool* lookup_wanted) {
          auto answer = Dispatch(request, &shutdown_requested, gate->wireguard_status,
                                 gate->openvpn_status, true, administrator, user_token,
                                 lookup_wanted);
          if (shutdown_requested) gate->accepting = false;
          return answer;
        });
  }
  Wipe(&request);
  if (response.empty()) return;
  uint32_t response_ack = 0;
  const ULONGLONG response_deadline = ServerResponseDeadline();
  if (WriteFrameOverlapped(pipe, stop, response, response_deadline) &&
      ReadExactOverlapped(pipe, stop, &response_ack, sizeof(response_ack),
                          response_deadline) &&
      response_ack == kResponseAckMagic) {
    // Do not close the pipe until Flutter has consumed the complete
    // response. This removes the intermittent native-success/UI-error
    // race for small WireGuard replies.
    WriteSafeStage("response_acknowledged");
  }
  Wipe(&response);
  if (shutdown_requested) SetEvent(shutdown);
}

// Two instances suffice here, unlike the service: this broker admits only the
// one parent process it was launched for (IsExpectedPipeClientProcess, checked
// before any read), which sends its commands one at a time and its API address
// lookups beside them. Any other client is dropped at once.
constexpr DWORD kParentRequestPipeInstances = 2;

// Serves `parent` until it ends or asks the runtime to stop. False when no
// pipe could be published and served.
bool ServeParentRequests(const ParentClient& parent, SECURITY_ATTRIBUTES* security,
                         HANDLE wireguard_status, HANDLE openvpn_status) {
  ServiceRequestGate gate;
  gate.wireguard_status = wireguard_status;
  gate.openvpn_status = openvpn_status;
  HANDLE shutdown = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (shutdown == nullptr) return false;
  fuzevpn_ipc::ServicePipeEndpoint endpoint;
  fuzevpn_ipc::PipeInstanceWorkers<> request_workers;
  CancellationChannel cancellation(parent);
  const bool administrator = IsElevatedAdministratorToken(parent.user_token);
  const bool serving = endpoint.Create(kMaximumPayloadBytes, security,
      kParentRequestPipeInstances,
      [&](HANDLE created, const std::wstring& name) {
        if (!request_workers.Arm(created)) return false;
        cancellation.Create(name + kCancellationPipeSuffix, security);
        return true;
      },
      [&](HANDLE) {
        cancellation.Close();
        request_workers.Detach();
      }) &&
      request_workers.Start([&](HANDLE pipe, HANDLE stop) {
        ServeParentClient(pipe, stop, parent.process_id, parent.user_token, administrator,
                          &gate, shutdown);
      });
  if (serving) {
    cancellation.Start();
    const HANDLE ends[] = {parent.process, shutdown};
    WaitForMultipleObjects(2, ends, FALSE, INFINITE);
  }
  // The cancellation channel outlives the workers: it ends the connect one of
  // them may still run for a parent that is gone.
  request_workers.Stop();
  cancellation.Close();
  request_workers.Detach();
  endpoint.Reset();
  CloseHandle(shutdown);
  return serving;
}

int RunBroker(DWORD parent_process_id, bool portable) {
  // Production policy: only the authenticated portable engine runs a broker.
  if (!portable && !fuzevpn_broker::kDevelopmentBrokerCompiled) return EXIT_FAILURE;
  if (!IsElevated()) {
    return EXIT_FAILURE;
  }
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::elevated_broker);
  fuzevpn_window::SetShutdownLevel(fuzevpn_window::kEngineShutdownLevel);
  fuzevpn_ipc::ExclusiveRuntimeLock runtime_lock;
  if (!runtime_lock.AcquireMachineRuntime()) return EXIT_FAILURE;
  if (fuzevpn_maintenance::IsBlocked()) return ERROR_BUSY;
  HANDLE parent = nullptr;
  HANDLE user_token = nullptr;
  // Pin the mutable UI and its ancestors for the entire WFP exception lifetime,
  // including all cleanup retries after the UI process has exited.
  fuzevpn_update::PinnedFile portable_ui, portable_helper, portable_engine;
  fuzevpn_installation::ProtectedInstallation protected_engine;
  struct UiPathScope {
    ~UiPathScope() { ClearAuthenticatedBrokerUiPath(); }
  } ui_path_scope;
  {
    ScopedProcessInspectionPrivilege inspection_privilege;
    parent = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                         FALSE, parent_process_id);
    bool trusted_parent = false;
    if (parent != nullptr && portable) {
      std::wstring actual_ui;
      fuzevpn_portable::Manifest manifest;
      const auto self = CurrentExecutablePath();
      if (self && QueryProcessImage(parent, &actual_ui) &&
          fuzevpn_installation::SamePath(std::filesystem::path(actual_ui).filename().wstring(),
                                        kUiExecutableName) &&
          portable_ui.Open(actual_ui, true) &&
          portable_helper.Open(std::filesystem::path(actual_ui).parent_path() / L"fuzevpn-runtime.exe", true) &&
          portable_engine.Open(*self) &&
          fuzevpn_portable::ReadEmbeddedManifest(portable_helper.path(), &manifest) &&
          fuzevpn_portable::ValidatePublisherPair(portable_ui, portable_helper, manifest.version) &&
          fuzevpn_portable::ValidatePublisherPair(portable_ui, portable_engine, manifest.version) &&
          fuzevpn_portable::ValidateProtectedRuntime(self->parent_path(), manifest) &&
          protected_engine.ValidateEngine(*self)) {
        trusted_parent = SetAuthenticatedBrokerUiPath(actual_ui);
      }
    } else if (parent != nullptr) {
      trusted_parent = IsDevelopmentBrokerImage(parent, kUiExecutableName);
    }
    if (!trusted_parent) {
      if (parent != nullptr) CloseHandle(parent);
      return EXIT_FAILURE;
    }
    HANDLE parent_token = nullptr;
    if (OpenProcessToken(parent, TOKEN_QUERY | TOKEN_DUPLICATE, &parent_token)) {
      DuplicateTokenEx(parent_token, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                       SecurityImpersonation, TokenImpersonation, &user_token);
      CloseHandle(parent_token);
    }
  }
  if (user_token == nullptr || !AllowServerIdentityInspection()) {
    if (user_token != nullptr) CloseHandle(user_token);
    CloseHandle(parent);
    return EXIT_FAILURE;
  }
  // Early lifecycle diagnostics use the same account as request diagnostics,
  // including an over-the-shoulder UAC elevation by a different administrator.
  ScopedProtectedStoreUser broker_user_scope(user_token);

  // Holding the machine lock proves that no supported broker/service owns an
  // active tunnel. Recover resources orphaned by a previous hard process exit.
  std::string recovered_user;
  std::string recovered_session_user;
  const bool recovered = RestoreNetworkProtection(&recovered_user, &recovered_session_user) &&
      (recovered_user.empty() || runtime_ownership.AuthorizeMutation(recovered_user, true) ==
          fuzevpn::RuntimeOwnership::Authorization::allowed);
  runtime_ownership.BindSession(recovered_session_user);
  if (!recovered || !StopBrokerTunnels()) {
    CloseHandle(user_token);
    CloseHandle(parent);
    return EXIT_FAILURE;
  }
  fuzevpn::RecoverSplitTunnelDomainState();
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
  if (!OpenVpnCoreRecoverNetworkState()) {
    CloseHandle(user_token);
    CloseHandle(parent);
    return EXIT_FAILURE;
  }
#endif

  SECURITY_ATTRIBUTES security{};
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!CreatePipeSecurity(&security, &descriptor, parent, false)) {
    CloseHandle(user_token);
    CloseHandle(parent);
    return EXIT_FAILURE;
  }

  SECURITY_ATTRIBUTES event_security{};
  PSECURITY_DESCRIPTOR event_descriptor = nullptr;
  if (user_token == nullptr ||
      !CreatePipeSecurity(&event_security, &event_descriptor, parent, true)) {
    if (user_token != nullptr) CloseHandle(user_token);
    LocalFree(descriptor);
    CloseHandle(parent);
    return EXIT_FAILURE;
  }
  HANDLE ready_event = CreateEventW(&event_security, TRUE, TRUE,
                                    nullptr);
  HANDLE wireguard_status =
      CreateEventW(&event_security, TRUE, FALSE,
                   nullptr);
  HANDLE openvpn_status =
      CreateEventW(&event_security, TRUE, FALSE,
                   nullptr);
  LocalFree(event_descriptor);
  if (ready_event == nullptr || wireguard_status == nullptr ||
      openvpn_status == nullptr) {
    if (ready_event != nullptr) CloseHandle(ready_event);
    if (wireguard_status != nullptr) CloseHandle(wireguard_status);
    if (openvpn_status != nullptr) CloseHandle(openvpn_status);
    LocalFree(descriptor);
    CloseHandle(user_token);
    CloseHandle(parent);
    return EXIT_FAILURE;
  }
  PublishTunnelStatus(wireguard_status, openvpn_status);
  WriteSafeStage("broker_ready");
  const bool pipe_created = ServeParentRequests({parent, parent_process_id, user_token},
                                                &security, wireguard_status, openvpn_status);

  DrainBrokerTunnels(ready_event, false);
  fuzevpn_diagnostics::ShutdownRuntimeSnapshots();
  ResetEvent(wireguard_status);
  ResetEvent(openvpn_status);
  CloseHandle(wireguard_status);
  CloseHandle(openvpn_status);
  CloseHandle(ready_event);
  LocalFree(descriptor);
  CloseHandle(user_token);
  CloseHandle(parent);
  return pipe_created ? EXIT_SUCCESS : EXIT_FAILURE;
}

// Opens the pipe of the service, or of the broker described by `launched` and
// `engine`; `suffix` names another pipe of the same runtime.
HANDLE OpenBrokerPipe(bool service, HANDLE launched, const std::filesystem::path& engine,
                      const wchar_t* suffix) {
  std::wstring name;
  if (service) {
    bool running = false;
    const auto pid = QueryServiceProcessId(&running);
    if (!pid.has_value()) return INVALID_HANDLE_VALUE;
    if (*pid == 0) { SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    if (!running) { SetLastError(ERROR_PIPE_NOT_CONNECTED); return INVALID_HANDLE_VALUE; }
    if (!fuzevpn_ipc::ReadServicePipeName(*pid, &name)) return INVALID_HANDLE_VALUE;
  } else {
    if (launched == nullptr) {
      SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE;
    }
    const DWORD live = WaitForSingleObject(launched, 0);
    if (live != WAIT_TIMEOUT) {
      if (live != WAIT_FAILED) SetLastError(ERROR_FILE_NOT_FOUND);
      return INVALID_HANDLE_VALUE;
    }
    const DWORD pid = GetProcessId(launched);
    if (pid == 0 || !fuzevpn_ipc::ReadServicePipeName(pid, &name)) return INVALID_HANDLE_VALUE;
  }
  name += suffix;
  HANDLE pipe = CreateFileW(name.c_str(), fuzevpn_ipc::kPipeClientAccess, 0,
      nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED |
          SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
  if (pipe != INVALID_HANDLE_VALUE && !AuthenticatePipeServer(pipe, service, launched, engine)) {
    CloseHandle(pipe);
    SetLastError(ERROR_ACCESS_DENIED);
    return INVALID_HANDLE_VALUE;
  }
  return pipe;
}

// With client_mutex held.
HANDLE OpenAuthenticatedPipe(bool service) {
  return OpenBrokerPipe(service, launched_broker_process, launched_portable_engine, L"");
}

// With client_mutex held. Takes ownership of `process`; null forgets the
// broker launched before.
void RetainLaunchedBroker(HANDLE process, const std::filesystem::path& engine) {
  HANDLE previous = nullptr;
  {
    std::lock_guard<std::mutex> lock(launched_broker_mutex);
    previous = launched_broker_process;
    launched_broker_process = process;
    launched_portable_engine = engine;
    launched_broker_pid.store(process == nullptr ? 0 : GetProcessId(process));
  }
  if (previous != nullptr) CloseHandle(previous);
}

const char* ServiceInstallerFailureCode(DWORD exit_code) {
  if (exit_code == ERROR_SUCCESS || exit_code == STILL_ACTIVE) return nullptr;
  return exit_code == ERROR_BAD_CONFIGURATION
      ? "service_configuration_mismatch" : "service_install_failed";
}

void RecordServiceInstallerResult(HANDLE installer) {
  DWORD exit_code = STILL_ACTIVE;
  if (!GetExitCodeProcess(installer, &exit_code)) return;
  const char* failure = ServiceInstallerFailureCode(exit_code);
  if (failure == nullptr) return;
  // The GUI writes this after the installer exits, including when UAC used a
  // different administrator. Do not disclose the other installation's path.
  WriteBrokerDiagnostic("native_last_error.txt",
      std::string("broker.installService=") + failure, false);
  AppendNativeDiagnostic("broker", "service_install_failed", failure);
}

// The engine of a portable copy, open in another Windows session, holds the
// runtime. The public hand-off mutex alone proves nothing, since any account
// can create it: the engine's pipe is looked up in the protected registry
// record that only an administrator can write.
bool PortableEngineActive() {
  DWORD process = 0;
  std::wstring pipe;
  if (!fuzevpn_ipc::ReadPublishedServicePipe(&process, &pipe) ||
      QueryServiceProcessId() != std::optional<DWORD>(0)) return false;
  return WaitNamedPipeW(pipe.c_str(), 1) != FALSE || GetLastError() == ERROR_SEM_TIMEOUT;
}

enum class ServiceStart { started, portable_copy_active, refused };

// Starts the registered service as the calling user, without elevation. Its
// ACL grants Users SERVICE_START (kServiceSecurity). The service checks its
// own installation, maintenance gate and runtime lock when it starts. Any
// failure, including a service registered by an older installer that denied
// this right, leaves the elevated installer as the fallback.
ServiceStart StartRegisteredService() {
  // A portable hand-off lease or an elevated install holds this mutex: a
  // start now could take the runtime from the portable engine. Its ACL admits
  // only administrators, so ERROR_ACCESS_DENIED also means it exists.
  HANDLE handoff = OpenMutexW(SYNCHRONIZE, FALSE, fuzevpn_handoff::kHelperMutex);
  if (handoff != nullptr) CloseHandle(handoff);
  if (handoff != nullptr || GetLastError() != ERROR_FILE_NOT_FOUND)
    return PortableEngineActive() ? ServiceStart::portable_copy_active : ServiceStart::refused;
  SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (manager == nullptr) return ServiceStart::refused;
  SC_HANDLE service = OpenServiceW(manager, kVpnServiceName, SERVICE_START);
  const bool started = service != nullptr &&
      (StartServiceW(service, 0, nullptr) != FALSE ||
       GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
  if (service != nullptr) CloseServiceHandle(service);
  CloseServiceHandle(manager);
  return started ? ServiceStart::started : ServiceStart::refused;
}

HANDLE LaunchServiceInstaller(bool* installation_required, DWORD* elevation_error) {
  const auto executable = SiblingExecutable(kServiceExecutableName);
  if (!executable.has_value() || !IsCurrentExecutableTrusted() ||
      !IsFileTrusted(executable->wstring())) {
    return nullptr;
  }
  fuzevpn_installation::ProtectedInstallation installation;
  if (!installation.Validate(*executable)) {
    *installation_required = true;
    SetLastError(ERROR_BAD_CONFIGURATION);
    return nullptr;
  }
  SHELLEXECUTEINFOW execution{};
  execution.cbSize = sizeof(execution);
  execution.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
  execution.lpVerb = L"runas";
  const std::wstring executable_path = executable->wstring();
  execution.lpFile = executable_path.c_str();
  execution.lpParameters = kInstallServiceSwitch;
  execution.nShow = SW_HIDE;
  if (!ShellExecuteExW(&execution)) {
    *elevation_error = GetLastError();
    return nullptr;
  }
  return execution.hProcess;
}

#if FUZEVPN_DEVELOPMENT_BROKER
HANDLE LaunchBroker(bool* installation_required, DWORD* elevation_error) {
  const auto executable = SiblingExecutable(kServiceExecutableName);
  if (!executable.has_value()) {
    return nullptr;
  }
  // This check runs in the unelevated UI, before Windows loads the elevated
  // executable's imported DLLs. A check inside the service entry point would
  // be too late. Keep the checked tree pinned until process creation finishes.
  fuzevpn_installation::ProtectedInstallation installation;
  if (!installation.Validate(*executable)) {
    *installation_required = true;
    SetLastError(ERROR_BAD_CONFIGURATION);
    return nullptr;
  }
  if (!IsUnsignedDevelopmentPair()) return nullptr;
  const std::wstring executable_path = executable->wstring();
  const std::wstring parameters =
      std::wstring(kBrokerSwitch) + L" " +
      std::to_wstring(GetCurrentProcessId());
  SHELLEXECUTEINFOW execution{};
  execution.cbSize = sizeof(execution);
  execution.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
  execution.lpVerb = L"runas";
  execution.lpFile = executable_path.c_str();
  execution.lpParameters = parameters.c_str();
  execution.nShow = SW_HIDE;
  if (!ShellExecuteExW(&execution)) {
    *elevation_error = GetLastError();
    return nullptr;
  }
  return execution.hProcess;
}
#endif  // FUZEVPN_DEVELOPMENT_BROKER

// What the interface can say when the portable copy got no engine, from the
// error of the elevated helper or of its launch.
ExchangeFailure PortableRefusal(DWORD error) {
  switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
    case ERROR_VIRUS_INFECTED:
    case ERROR_VIRUS_DELETED:
    // Not the content, the version or the publisher the helper expects.
    case ERROR_INVALID_DATA:
    case ERROR_REVISION_MISMATCH:
    case ERROR_INVALID_IMAGE_HASH:
      return ExchangeFailure::kPortableFileUnavailable;
    // A helper or the installed service that is still starting or finishing.
    case ERROR_BUSY:
      return ExchangeFailure::kPortableBusy;
    case ERROR_SINGLE_INSTANCE_APP:
      return ExchangeFailure::kPortableCopyActive;
    case ERROR_SERVICE_ALREADY_RUNNING:
      return ExchangeFailure::kInstalledCopyActive;
    case fuzevpn_handoff::kHeldByAnotherAccount:
      return ExchangeFailure::kOtherAccountActive;
    case ERROR_ACCESS_DENIED:
    case ERROR_ACCESS_DISABLED_BY_POLICY:
      return ExchangeFailure::kPortableAccessDenied;
    case ERROR_REPARSE_POINT_ENCOUNTERED:
      return ExchangeFailure::kPortableFolderUnsupported;
    default:
      return ExchangeFailure::kBrokerUnavailable;
  }
}

HANDLE ConnectToBroker(bool start_if_missing, bool allow_service,
                       bool* installation_required, DWORD* elevation_error,
                       bool single_attempt = false, ExchangeFailure* refusal = nullptr) {
  *installation_required = false;
  if (ClientCancelled()) { SetLastError(ERROR_CANCELLED); return INVALID_HANDLE_VALUE; }
  const auto mode = fuzevpn_distribution::CurrentMode();
  if (mode == fuzevpn_distribution::Mode::unavailable) {
    return INVALID_HANDLE_VALUE;
  }
  const bool portable = mode == fuzevpn_distribution::Mode::portable;
  if (portable) allow_service = false;
  DWORD service_pipe_error = ERROR_SUCCESS;
  if (allow_service) {
    HANDLE pipe = OpenAuthenticatedPipe(true);
    service_pipe_error = GetLastError();
    if (pipe != INVALID_HANDLE_VALUE || service_pipe_error == ERROR_ACCESS_DENIED)
      return pipe;
    // A response ACK can precede the service's next pipe listener. Status
    // reads wait briefly for that existing service without starting/installing
    // anything or weakening the per-attempt server authentication.
    if (single_attempt) { SetLastError(service_pipe_error); return INVALID_HANDLE_VALUE; }
    if (!start_if_missing && fuzevpn_ipc::RetryableServicePipeError(service_pipe_error)) {
      bool running = false;
      const auto pid = QueryServiceProcessId(&running);
      if (!pid.has_value()) return INVALID_HANDLE_VALUE;
      if (running && *pid != 0) {
        return fuzevpn_ipc::RetryRunningServicePipe(*pid, service_pipe_error,
            [] { return OpenAuthenticatedPipe(true); },
            [] {
              bool still_running = false;
              const auto current = QueryServiceProcessId(&still_running);
              return !current.has_value() ? current :
                  std::optional<DWORD>(still_running ? *current : 0);
            }, [] { return ClientCancelled(); }, [] { return GetTickCount64(); },
            [](DWORD milliseconds) {
              if (client_cancel_event != nullptr)
                WaitForSingleObject(client_cancel_event, milliseconds);
              else std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
            });
      }
    }
  }

  const bool development = IsUnsignedDevelopmentPair();
  if (allow_service) SetLastError(service_pipe_error);
  if (!portable && !development) {
    // A signed or invalidly signed distribution never falls back to an
    // unsigned elevated broker, even when service installation fails.
    if (!allow_service || !start_if_missing) return INVALID_HANDLE_VALUE;
    const auto service_pid = QueryServiceProcessId();
    if (!service_pid.has_value()) return INVALID_HANDLE_VALUE;
    // A registered but stopped service, typically before its delayed start
    // after a reboot, is started directly: no elevation prompt is needed.
    const auto start = *service_pid == 0 ? StartRegisteredService() : ServiceStart::refused;
    const bool started = start == ServiceStart::started;
    const auto refuse_for_portable_copy = [refusal] {
      if (refusal != nullptr) *refusal = ExchangeFailure::kPortableCopyActive;
      SetLastError(ERROR_BUSY);
      return INVALID_HANDLE_VALUE;
    };
    // The elevated installer needs the reservation that copy holds: its
    // prompt could only end in a failure.
    if (start == ServiceStart::portable_copy_active) return refuse_for_portable_copy();
    HANDLE installer = *service_pid == 0 && !started
        ? LaunchServiceInstaller(installation_required, elevation_error) : nullptr;
    if (*service_pid == 0 && !started && installer == nullptr)
      return INVALID_HANDLE_VALUE;
    const ULONGLONG deadline = GetTickCount64() + kBrokerStartupTimeoutMs;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD pipe_error = ERROR_FILE_NOT_FOUND;
    while (!ClientCancelled() && GetTickCount64() < deadline) {
      pipe = OpenAuthenticatedPipe(true);
      pipe_error = GetLastError();
      if (pipe != INVALID_HANDLE_VALUE || pipe_error == ERROR_ACCESS_DENIED)
        break;
      if (installer != nullptr &&
          WaitForSingleObject(installer, 0) != WAIT_TIMEOUT &&
          ServiceProcessId() == 0) break;
      // The service refused to run (maintenance, invalid installation or a
      // runtime held elsewhere) and stopped again: waiting cannot help.
      if (started && QueryServiceProcessId() == std::optional<DWORD>(0)) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(75));
    }
    if (installer != nullptr) {
      RecordServiceInstallerResult(installer);
      // The portable copy was still starting its engine before the prompt.
      DWORD exit_code = ERROR_SUCCESS;
      const bool busy = pipe == INVALID_HANDLE_VALUE &&
          GetExitCodeProcess(installer, &exit_code) && exit_code == ERROR_BUSY;
      CloseHandle(installer);
      if (busy && PortableEngineActive()) return refuse_for_portable_copy();
    }
    // The caller reports the connection's own error, not that of a status
    // query made while waiting.
    if (pipe == INVALID_HANDLE_VALUE)
      SetLastError(ClientCancelled() ? ERROR_CANCELLED : pipe_error);
    return pipe;
  }

  if (launched_broker_process != nullptr &&
      WaitForSingleObject(launched_broker_process, 0) != WAIT_TIMEOUT)
    RetainLaunchedBroker(nullptr, {});
  if (launched_broker_process == nullptr) {
    if (!start_if_missing) {
      if (allow_service) SetLastError(service_pipe_error);
      return INVALID_HANDLE_VALUE;
    }
    std::filesystem::path engine;
#if FUZEVPN_DEVELOPMENT_BROKER
    HANDLE launched = portable
        ? LaunchPortableRuntime(client_cancel_event, &engine, elevation_error)
        : LaunchBroker(installation_required, elevation_error);
#else
    // Only the portable distribution reaches this point in production.
    HANDLE launched = portable
        ? LaunchPortableRuntime(client_cancel_event, &engine, elevation_error)
        : nullptr;
#endif
    if (launched == nullptr) {
      if (portable && refusal != nullptr) {
        *refusal = PortableRefusal(
            *elevation_error != ERROR_SUCCESS ? *elevation_error : GetLastError());
      }
      return INVALID_HANDLE_VALUE;
    }
    RetainLaunchedBroker(launched, engine);
  }
  // A diagnostic cache poll never waits for another client's pipe transaction.
  if (single_attempt) return OpenAuthenticatedPipe(false);
  const ULONGLONG deadline = GetTickCount64() +
      (start_if_missing ? kBrokerStartupTimeoutMs : 2000);
  while (!ClientCancelled() && GetTickCount64() < deadline) {
    HANDLE pipe = OpenAuthenticatedPipe(false);
    if (pipe != INVALID_HANDLE_VALUE || GetLastError() == ERROR_ACCESS_DENIED)
      return pipe;
    if (WaitForSingleObject(launched_broker_process, 0) != WAIT_TIMEOUT) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(75));
  }
  return INVALID_HANDLE_VALUE;
}

// One request and its response on an authenticated pipe, which it closes.
bool ExchangeFrames(HANDLE pipe, std::vector<uint8_t>* request, std::vector<uint8_t>* response,
                    ULONGLONG timeout_ms, ExchangeFailure* exchange_failure,
                    DWORD* windows_error) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  const bool wrote = WriteFrameOverlapped(pipe, client_cancel_event, *request,
                                         deadline);
  if (!wrote) {
    const DWORD write_error = GetLastError();
    if (windows_error != nullptr) *windows_error = write_error;
    if (exchange_failure != nullptr) {
      *exchange_failure = ExchangeFailure::kRequestWriteFailed;
    }
    AppendNativeDiagnostic("broker", "request_write_failed",
                           std::to_string(write_error));
  }
  const bool response_read =
      wrote &&
      ReadFrameOverlapped(pipe, client_cancel_event, response, deadline);
  if (wrote && !response_read) {
    const DWORD response_error = GetLastError();
    if (windows_error != nullptr) *windows_error = response_error;
    if (exchange_failure != nullptr) {
      *exchange_failure = ExchangeFailure::kResponseUnavailable;
    }
    AppendNativeDiagnostic("broker", "response_unavailable",
                           std::to_string(response_error));
  }
  // The broker disconnects only after this acknowledgement. It therefore
  // cannot discard a response between WriteFile and DisconnectNamedPipe.
  if (response_read &&
      !WriteExactOverlapped(pipe, client_cancel_event, &kResponseAckMagic,
                            sizeof(kResponseAckMagic), deadline)) {
    AppendNativeDiagnostic("broker", "response_ack_failed",
                           std::to_string(GetLastError()));
  }
  // Once the full response has been read it is safe to decode it. A failed
  // acknowledgement merely makes the server observe a closed pipe; it must
  // not convert an already received success response into a UI failure.
  Wipe(request);
  CloseHandle(pipe);
  return response_read;
}

bool Exchange(const flutter::MethodCall<flutter::EncodableValue>& call,
              bool start_if_missing, std::vector<uint8_t>* response,
              bool allow_service = true,
              ExchangeFailure* exchange_failure = nullptr,
              DWORD* windows_error = nullptr) {
  if (windows_error != nullptr) *windows_error = ERROR_SUCCESS;
  if (exchange_failure != nullptr) {
    *exchange_failure = ExchangeFailure::kNone;
  }
  const auto& codec = flutter::StandardMethodCodec::GetInstance();
  auto request = codec.EncodeMethodCall(call);
  if (request == nullptr || request->empty() ||
      request->size() > kMaximumPayloadBytes) {
    if (exchange_failure != nullptr) {
      *exchange_failure = ExchangeFailure::kRequestWriteFailed;
    }
    return false;
  }

  std::lock_guard<std::mutex> lock(client_mutex);
  bool installation_required = false;
  auto refusal = ExchangeFailure::kBrokerUnavailable;
  DWORD elevation_error = ERROR_SUCCESS;
  const bool diagnostic = call.method_name() == "diagnostics.collectSnapshot";
  HANDLE pipe = ConnectToBroker(start_if_missing, allow_service,
      &installation_required, &elevation_error, diagnostic, &refusal);
  if (pipe == INVALID_HANDLE_VALUE) {
    // Keep the failing worker thread's value before logging, wiping buffers or
    // closing handles can overwrite it. Platform delivery never re-reads
    // GetLastError() on the GUI thread.
    const DWORD connection_error = elevation_error != ERROR_SUCCESS
        ? elevation_error : GetLastError();
    if (windows_error != nullptr) *windows_error = connection_error;
    if (exchange_failure != nullptr) {
      if (elevation_error == ERROR_CANCELLED) {
        *exchange_failure = ExchangeFailure::kElevationCancelled;
      } else {
        *exchange_failure = installation_required
            ? ExchangeFailure::kInstallationRequired : refusal;
      }
    }
    AppendNativeDiagnostic("broker", "connection_failed",
                           std::to_string(connection_error));
    Wipe(request.get());
    return false;
  }
  return ExchangeFrames(pipe, request.get(), response,
                        diagnostic ? 1000 : kBrokerResponseTimeoutMs, exchange_failure,
                        windows_error);
}

}  // namespace

std::optional<int> RunPrivilegedBrokerIfRequested() {
  int argument_count = 0;
  LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argument_count);
  if (arguments == nullptr) {
    return std::nullopt;
  }
  const bool portable_requested =
      argument_count == 3 && wcscmp(arguments[1], kPortableBrokerSwitch) == 0;
#if FUZEVPN_DEVELOPMENT_BROKER
  const bool requested = portable_requested ||
      (argument_count == 3 && wcscmp(arguments[1], kBrokerSwitch) == 0);
#else
  // A production-policy binary has no development broker command line.
  const bool requested = portable_requested;
#endif
  const bool service_requested =
      argument_count == 2 && wcscmp(arguments[1], kServiceSwitch) == 0;
  const bool install_requested =
      argument_count == 2 && wcscmp(arguments[1], kInstallServiceSwitch) == 0;
  const bool uninstall_requested =
      argument_count == 2 &&
      wcscmp(arguments[1], kUninstallServiceSwitch) == 0;
  wchar_t* end = nullptr;
  const unsigned long parsed = requested ? wcstoul(arguments[2], &end, 10) : 0;
  const bool valid = requested && parsed != 0 && end != nullptr && *end == L'\0';
  LocalFree(arguments);
  if (service_requested) {
    return RunVpnServiceDispatcher();
  }
  if (install_requested) {
    return InstallVpnService();
  }
  if (uninstall_requested) {
    return UninstallVpnService();
  }
  if (!requested) {
    return std::nullopt;
  }
  if (!valid) {
    return EXIT_FAILURE;
  }
  CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  const int result = RunBroker(static_cast<DWORD>(parsed), portable_requested);
  CoUninitialize();
  return result;
}

namespace {
void CompletePrivilegedCall(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result,
    bool exchanged, ExchangeFailure exchange_failure,
    std::vector<uint8_t>* response, DWORD windows_error) {
  if (!exchanged) {
    const char* code = "broker_unavailable";
    const char* stage = "broker_connection";
    const char* message = "Windows could not authorize the VPN operation.";
    switch (exchange_failure) {
      case ExchangeFailure::kRequestWriteFailed:
        code = "broker_write_failed";
        stage = "broker_write";
        break;
      case ExchangeFailure::kResponseUnavailable:
        code = (windows_error == ERROR_BROKEN_PIPE ||
                windows_error == ERROR_PIPE_NOT_CONNECTED ||
                windows_error == ERROR_NO_DATA)
            ? "broker_unavailable" : "broker_response_timeout";
        stage = "broker_response";
        break;
      case ExchangeFailure::kInstallationRequired:
        code = "installation_required";
        message = "Install FuzeVPN in an administrator-protected directory before enabling the VPN.";
        break;
      case ExchangeFailure::kElevationCancelled:
        code = "connection_cancelled";
        message = "Windows elevation was cancelled.";
        break;
      case ExchangeFailure::kPortableBusy:
        code = "broker_busy";
        message = "The VPN helper or service is still starting or finishing.";
        break;
      case ExchangeFailure::kPortableCopyActive:
        code = "runtime_owned_by_another_user";
        message = "A portable FuzeVPN copy uses the VPN in another Windows session.";
        break;
      case ExchangeFailure::kInstalledCopyActive:
        code = "installed_copy_active";
        message = "The installed FuzeVPN service keeps the VPN or its protection.";
        break;
      case ExchangeFailure::kOtherAccountActive:
        code = "runtime_owned_by_another_user";
        message = "The installed FuzeVPN service keeps the VPN for another Windows account.";
        break;
      case ExchangeFailure::kPortableFolderUnsupported:
        code = "portable_folder_unsupported";
        message = "Move the FuzeVPN folder to a local disk of this PC.";
        break;
      case ExchangeFailure::kPortableFileUnavailable:
        code = "portable_file_unavailable";
        message = "A file of this portable FuzeVPN copy is missing, blocked or changed.";
        break;
      case ExchangeFailure::kPortableAccessDenied:
        code = "permission_denied";
        message = "Windows refused access to the portable VPN helper.";
        break;
      case ExchangeFailure::kNone:
      case ExchangeFailure::kBrokerUnavailable: break;
    }
    flutter::EncodableMap error_details{
        {flutter::EncodableValue("stage"), flutter::EncodableValue(stage)}};
    if (windows_error != ERROR_SUCCESS) {
      error_details.emplace(flutter::EncodableValue("win32_error"),
          flutter::EncodableValue(static_cast<int64_t>(windows_error)));
    }
    Wipe(response);
    result->Error(code, message, flutter::EncodableValue(std::move(error_details)));
    return;
  }
  if (!fuzevpn_ipc::ValidateResponseEnvelope(response->data(), response->size())) {
    Wipe(response);
    result->Error("broker_protocol_error", "Invalid broker response.");
    return;
  }
  const bool decoded = flutter::StandardMethodCodec::GetInstance()
      .DecodeAndProcessResponseEnvelope(response->data(), response->size(),
                                         result.get());
  Wipe(response);
  if (!decoded) result->Error("broker_protocol_error", "Invalid broker response.");
}

#ifndef FUZEVPN_SERVICE_PROCESS
constexpr wchar_t kReleaseRuntimeSwitch[] = L"--fuzevpn-release-runtime";
constexpr DWORD kElevatedReleaseTimeoutMs = 120000;

// Records only the outcome of a decoded broker envelope.
class CapturingMethodResult final
    : public flutter::MethodResult<flutter::EncodableValue> {
 public:
  bool replied() const { return replied_; }
  const std::string& error_code() const { return error_code_; }
 protected:
  void SuccessInternal(const flutter::EncodableValue*) override { replied_ = true; }
  void ErrorInternal(const std::string& code, const std::string&,
                     const flutter::EncodableValue*) override {
    replied_ = true;
    error_code_ = code.empty() ? "error" : code;
  }
  void NotImplementedInternal() override {
    replied_ = true;
    error_code_ = "not_implemented";
  }
 private:
  bool replied_ = false;
  std::string error_code_;
};

std::vector<uint8_t> EncodeSuccess(const flutter::EncodableValue& value) {
  auto encoded = flutter::StandardMethodCodec::GetInstance().EncodeSuccessEnvelope(&value);
  return encoded == nullptr ? std::vector<uint8_t>() : std::move(*encoded);
}

std::vector<uint8_t> NotCancelledResponse() {
  return EncodeSuccess(flutter::EncodableValue(flutter::EncodableMap{
      {flutter::EncodableValue("cancelled"), flutter::EncodableValue(false)}}));
}

// Opens a pipe of the runtime this window uses without client_mutex, which the
// request worker holds during a whole connect. A portable copy only ever
// reaches the engine it launched, never the installed service. An installed
// unsigned test build, whose service refuses to run, falls back to the broker it
// launched, as ConnectToBroker does; production compiles that branch out.
HANDLE OpenPipeBesideRequests(const wchar_t* suffix) {
  if (fuzevpn_distribution::CurrentMode() == fuzevpn_distribution::Mode::installed) {
    HANDLE pipe = OpenBrokerPipe(true, nullptr, {}, suffix);
    const DWORD error = pipe == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    if (pipe != INVALID_HANDLE_VALUE || error == ERROR_ACCESS_DENIED ||
        !IsUnsignedDevelopmentPair()) {
      SetLastError(error);
      return pipe;
    }
  }
  HANDLE launched = nullptr;
  std::filesystem::path engine;
  {
    std::lock_guard<std::mutex> lock(launched_broker_mutex);
    if (launched_broker_process != nullptr &&
        !DuplicateHandle(GetCurrentProcess(), launched_broker_process, GetCurrentProcess(),
                         &launched, 0, FALSE, DUPLICATE_SAME_ACCESS)) return INVALID_HANDLE_VALUE;
    engine = launched_portable_engine;
  }
  HANDLE pipe = OpenBrokerPipe(false, launched, engine, suffix);
  const DWORD error = GetLastError();
  if (launched != nullptr) CloseHandle(launched);
  SetLastError(error);
  return pipe;
}

// wireguard.resolveApiAddresses on its own connection: its DNS lookup may last
// seconds, and a Disconnect must find the request worker and client_mutex
// free. It never starts a runtime.
bool ExchangeBesideRequests(const flutter::MethodCall<flutter::EncodableValue>& call,
                            std::vector<uint8_t>* response, ExchangeFailure* failure,
                            DWORD* windows_error) {
  *failure = ExchangeFailure::kNone;
  auto request = flutter::StandardMethodCodec::GetInstance().EncodeMethodCall(call);
  if (request == nullptr || request->empty() || request->size() > kMaximumPayloadBytes) {
    *failure = ExchangeFailure::kRequestWriteFailed;
    return false;
  }
  const ULONGLONG deadline = GetTickCount64() + 2000;
  HANDLE pipe = INVALID_HANDLE_VALUE;
  for (;;) {
    pipe = OpenPipeBesideRequests(L"");
    *windows_error = pipe == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    if (pipe != INVALID_HANDLE_VALUE || !fuzevpn_ipc::RetryableServicePipeError(*windows_error) ||
        ClientCancelled() || GetTickCount64() >= deadline) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(75));
  }
  if (pipe == INVALID_HANDLE_VALUE) {
    *failure = ExchangeFailure::kBrokerUnavailable;
    AppendNativeDiagnostic("broker", "connection_failed", std::to_string(*windows_error));
    return false;
  }
  return ExchangeFrames(pipe, request.get(), response, kBrokerResponseTimeoutMs, failure,
                        windows_error);
}

// The cancellation of a connect, UI side.
bool ExchangeCancellation(std::vector<uint8_t>* response, ExchangeFailure* failure,
                          DWORD* windows_error) {
  *failure = ExchangeFailure::kNone;
  *windows_error = ERROR_SUCCESS;
  flutter::MethodCall<flutter::EncodableValue> call("broker.cancelConnect", nullptr);
  auto request = flutter::StandardMethodCodec::GetInstance().EncodeMethodCall(call);
  if (request == nullptr || request->empty()) {
    *failure = ExchangeFailure::kRequestWriteFailed;
    return false;
  }
  HANDLE pipe = OpenPipeBesideRequests(kCancellationPipeSuffix);
  if (pipe == INVALID_HANDLE_VALUE) {
    *windows_error = GetLastError();
    // No channel (older service, no running engine): nothing to interrupt here.
    *response = NotCancelledResponse();
    return !response->empty();
  }
  const ULONGLONG deadline = GetTickCount64() + kCancellationExchangeTimeoutMs;
  bool exchanged = false;
  if (!WriteFrameOverlapped(pipe, client_cancel_event, *request, deadline)) {
    *failure = ExchangeFailure::kRequestWriteFailed;
    *windows_error = GetLastError();
  } else if (!ReadFrameOverlapped(pipe, client_cancel_event, response, deadline)) {
    *failure = ExchangeFailure::kResponseUnavailable;
    *windows_error = GetLastError();
  } else {
    exchanged = true;
    WriteExactOverlapped(pipe, client_cancel_event, &kResponseAckMagic,
                         sizeof(kResponseAckMagic), deadline);
  }
  CloseHandle(pipe);
  return exchanged;
}

// The release of another account's runtime, UI side: starts this same signed UI
// executable elevated with kReleaseRuntimeSwitch and waits for it. Returns its
// exit code or the Windows error that prevented it (ERROR_CANCELLED when UAC was
// declined). Runs on its own thread, never on the FIFO worker; `owner` parents the
// consent prompt to the FuzeVPN window so that it opens in the foreground.
DWORD LaunchElevatedRuntimeRelease(HWND owner) {
  if (fuzevpn_distribution::CurrentMode() != fuzevpn_distribution::Mode::installed)
    return ERROR_NOT_SUPPORTED;
  const auto executable = CurrentExecutablePath();
  // Not "refused": that status means the credentials are not an
  // administrator's.
  if (!executable.has_value() || !IsCurrentExecutableTrusted()) return ERROR_INVALID_IMAGE_HASH;
  const std::wstring path = executable->wstring();
  SHELLEXECUTEINFOW execution{};
  execution.cbSize = sizeof(execution);
  execution.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
  execution.hwnd = owner;
  execution.lpVerb = L"runas";
  execution.lpFile = path.c_str();
  execution.lpParameters = kReleaseRuntimeSwitch;
  execution.nShow = SW_HIDE;
  if (!ShellExecuteExW(&execution)) return GetLastError();
  if (execution.hProcess == nullptr) return ERROR_INVALID_HANDLE;
  HANDLE waits[2]{execution.hProcess, client_cancel_event};
  const DWORD waited = WaitForMultipleObjects(client_cancel_event == nullptr ? 1 : 2,
                                              waits, FALSE, kElevatedReleaseTimeoutMs);
  DWORD exit_code = ERROR_TIMEOUT;
  if (waited == WAIT_OBJECT_0 && !GetExitCodeProcess(execution.hProcess, &exit_code))
    exit_code = GetLastError();
  else if (waited == WAIT_OBJECT_0 + 1) exit_code = ERROR_OPERATION_ABORTED;
  CloseHandle(execution.hProcess);
  return exit_code;
}

std::vector<uint8_t> ElevatedReleaseResponse(DWORD exit_code) {
  const char* status = exit_code == ERROR_SUCCESS ? "released" :
      exit_code == ERROR_CANCELLED ? "cancelled" :
      exit_code == ERROR_ACCESS_DENIED ? "refused" :
      exit_code == ERROR_NOT_SUPPORTED ? "unsupported" : "failed";
  return EncodeSuccess(flutter::EncodableValue(flutter::EncodableMap{
      {flutter::EncodableValue("status"), flutter::EncodableValue(status)},
      {flutter::EncodableValue("win32_error"),
       flutter::EncodableValue(static_cast<int64_t>(exit_code))}}));
}

// The helper's exit code for a request that never got the service's answer.
// The codes that ElevatedReleaseResponse maps to a specific outcome are
// reserved for that outcome: a pipe-level ERROR_ACCESS_DENIED (server
// authentication, pipe DACL) is a transport failure, not "refused".
DWORD ElevatedReleaseTransportError(DWORD windows_error) {
  switch (windows_error) {
    case ERROR_SUCCESS:
    case ERROR_ACCESS_DENIED:
    case ERROR_CANCELLED:
    case ERROR_NOT_SUPPORTED:
      return ERROR_SERVICE_NOT_ACTIVE;
    default:
      return windows_error;
  }
}

// The helper writes nothing in the user's profile: a program of that account
// could redirect the file and have it written with administrator rights. This
// unelevated process records the failure instead. An outcome the user chose or
// the service answered needs no trace here.
void RecordElevatedReleaseFailure(DWORD exit_code) {
  switch (exit_code) {
    case ERROR_SUCCESS:
    case ERROR_CANCELLED:
    case ERROR_OPERATION_ABORTED:
    case ERROR_ACCESS_DENIED:
    case ERROR_NOT_SUPPORTED:
    case ERROR_GEN_FAILURE:
      return;
    default:
      AppendNativeDiagnostic("broker", "connection_failed", std::to_string(exit_code));
  }
}

struct PendingPrivilegedCall {
  uint64_t id;
  std::unique_ptr<flutter::MethodCall<flutter::EncodableValue>> request;
  bool start_if_missing;
};
struct PrivilegedCompletion {
  uint64_t id;
  bool exchanged;
  ExchangeFailure failure;
  DWORD windows_error;
  std::vector<uint8_t> response;
};
std::mutex dispatcher_mutex;
std::condition_variable dispatcher_ready;
std::deque<PendingPrivilegedCall> dispatcher_requests;
// API address lookups, exchanged one at a time beside the requests.
std::deque<PendingPrivilegedCall> dispatcher_lookups;
std::deque<PrivilegedCompletion> dispatcher_completions;
std::map<uint64_t,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>> platform_results;
std::thread dispatcher_worker;
std::thread dispatcher_lookup_worker;
HWND dispatcher_window = nullptr;
bool dispatcher_stopping = false;
uint64_t next_call_id = 0;

void RunPrivilegedCallWorker(std::deque<PendingPrivilegedCall>* requests) {
  CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  while (true) {
    PendingPrivilegedCall call{};
    {
      std::unique_lock<std::mutex> lock(dispatcher_mutex);
      dispatcher_ready.wait(lock, [requests] {
        return dispatcher_stopping || !requests->empty();
      });
      if (dispatcher_stopping) break;
      call = std::move(requests->front());
      requests->pop_front();
    }
    PrivilegedCompletion completed{
        call.id, false, ExchangeFailure::kNone, ERROR_SUCCESS, {}};
    completed.exchanged = requests == &dispatcher_lookups
        ? ExchangeBesideRequests(*call.request, &completed.response, &completed.failure,
                                 &completed.windows_error)
        : Exchange(*call.request, call.start_if_missing, &completed.response, true,
                   &completed.failure, &completed.windows_error);
    {
      std::lock_guard<std::mutex> lock(dispatcher_mutex);
      if (dispatcher_stopping) {
        Wipe(&completed.response);
        break;
      }
      dispatcher_completions.push_back(std::move(completed));
      // No pointer or reply handle travels through the message queue. All
      // Flutter reply objects stay on the platform thread until completion.
      PostMessageW(dispatcher_window, kPrivilegedCallCompletedMessage, 0, 0);
    }
  }
  CoUninitialize();
}

// One out-of-band cancellation at a time, outside the FIFO request worker.
std::thread cancellation_worker;
std::atomic<bool> cancellation_busy{false};

void RunCancellationExchange(uint64_t id) {
  PrivilegedCompletion completed{id, false, ExchangeFailure::kNone, ERROR_SUCCESS, {}};
  completed.exchanged = ExchangeCancellation(&completed.response, &completed.failure,
                                             &completed.windows_error);
  {
    std::lock_guard<std::mutex> lock(dispatcher_mutex);
    if (dispatcher_stopping) {
      Wipe(&completed.response);
    } else {
      dispatcher_completions.push_back(std::move(completed));
      PostMessageW(dispatcher_window, kPrivilegedCallCompletedMessage, 0, 0);
    }
  }
  cancellation_busy.store(false);
}

// One elevated release at a time, outside the FIFO request worker: the UAC
// prompt and the helper may take up to kElevatedReleaseTimeoutMs, and status
// polling or a Disconnect must not wait behind them.
std::thread elevated_release_worker;
std::atomic<bool> elevated_release_busy{false};

void RunElevatedRelease(uint64_t id, HWND owner) {
  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
  PrivilegedCompletion completed{id, false, ExchangeFailure::kNone, ERROR_SUCCESS, {}};
  const DWORD exit_code = LaunchElevatedRuntimeRelease(owner);
  RecordElevatedReleaseFailure(exit_code);
  completed.response = ElevatedReleaseResponse(exit_code);
  completed.exchanged = !completed.response.empty();
  {
    std::lock_guard<std::mutex> lock(dispatcher_mutex);
    if (dispatcher_stopping) {
      Wipe(&completed.response);
    } else {
      dispatcher_completions.push_back(std::move(completed));
      PostMessageW(dispatcher_window, kPrivilegedCallCompletedMessage, 0, 0);
    }
  }
  CoUninitialize();
  elevated_release_busy.store(false);
}
#endif
}  // namespace

#ifndef FUZEVPN_SERVICE_PROCESS
bool InitializePrivilegedCallDispatcher(HWND window) {
  if (window == nullptr || dispatcher_worker.joinable()) return false;
  client_cancel_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (client_cancel_event == nullptr) return false;
  dispatcher_window = window;
  dispatcher_stopping = false;
  dispatcher_worker = std::thread(RunPrivilegedCallWorker, &dispatcher_requests);
  dispatcher_lookup_worker = std::thread(RunPrivilegedCallWorker, &dispatcher_lookups);
  return true;
}

void ProcessPrivilegedCallCompletions() {
  std::deque<PrivilegedCompletion> completed;
  {
    std::lock_guard<std::mutex> lock(dispatcher_mutex);
    completed.swap(dispatcher_completions);
  }
  for (auto& completion : completed) {
    auto found = platform_results.find(completion.id);
    if (found == platform_results.end()) {
      Wipe(&completion.response);
      continue;
    }
    auto result = std::move(found->second);
    platform_results.erase(found);
    CompletePrivilegedCall(std::move(result), completion.exchanged,
                            completion.failure, &completion.response,
                            completion.windows_error);
  }
}

void ShutdownPrivilegedCallDispatcher() {
  {
    std::lock_guard<std::mutex> lock(dispatcher_mutex);
    dispatcher_stopping = true;
    dispatcher_window = nullptr;
    dispatcher_requests.clear();
    dispatcher_lookups.clear();
    if (client_cancel_event != nullptr) SetEvent(client_cancel_event);
  }
  dispatcher_ready.notify_all();
  if (dispatcher_worker.joinable()) dispatcher_worker.join();
  if (dispatcher_lookup_worker.joinable()) dispatcher_lookup_worker.join();
  // Bounded by kCancellationExchangeTimeoutMs and aborted by the cancel event.
  if (cancellation_worker.joinable()) cancellation_worker.join();
  // The helper wait is aborted by the cancel event; an open UAC prompt is
  // answered or dismissed first (ShellExecuteEx returns only then).
  if (elevated_release_worker.joinable()) elevated_release_worker.join();
  // Called before engine destruction, on its platform thread. No worker may
  // retain a Flutter result or race the engine shutdown.
  for (auto& pending : platform_results) {
    pending.second->Error("operation_cancelled", "The application is closing.");
  }
  platform_results.clear();
  for (auto& completion : dispatcher_completions) Wipe(&completion.response);
  dispatcher_completions.clear();
  if (client_cancel_event != nullptr) CloseHandle(client_cancel_event);
  client_cancel_event = nullptr;
}

void RequestPrivilegedConnectCancellation(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const flutter::EncodableValue not_cancelled(flutter::EncodableMap{
      {flutter::EncodableValue("cancelled"), flutter::EncodableValue(false)}});
  if (dispatcher_window == nullptr || cancellation_busy.exchange(true)) {
    result->Success(not_cancelled);
    return;
  }
  // The previous exchange has finished (busy was false): this join is immediate.
  if (cancellation_worker.joinable()) cancellation_worker.join();
  const uint64_t id = ++next_call_id;
  platform_results.emplace(id, std::move(result));
  cancellation_worker = std::thread(RunCancellationExchange, id);
}

void RequestElevatedRuntimeRelease(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  if (dispatcher_window == nullptr) {
    result->Error("operation_cancelled", "The application is closing.");
    return;
  }
  if (elevated_release_busy.exchange(true)) {
    // A prompt is already open: this request does not open a second one.
    result->Success(flutter::EncodableValue(flutter::EncodableMap{
        {flutter::EncodableValue("status"), flutter::EncodableValue("failed")},
        {flutter::EncodableValue("win32_error"),
         flutter::EncodableValue(static_cast<int64_t>(ERROR_BUSY))}}));
    return;
  }
  // The previous release has finished (busy was false): this join is immediate.
  if (elevated_release_worker.joinable()) elevated_release_worker.join();
  const uint64_t id = ++next_call_id;
  platform_results.emplace(id, std::move(result));
  HWND owner = GetAncestor(dispatcher_window, GA_ROOT);
  if (owner == nullptr) owner = dispatcher_window;
  elevated_release_worker = std::thread(RunElevatedRelease, id, owner);
}

static int RequestRuntimeReleaseAsHelper();

std::optional<int> RunElevatedRuntimeReleaseIfRequested() {
  int argument_count = 0;
  LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argument_count);
  if (arguments == nullptr) return std::nullopt;
  const bool requested = argument_count == 2 &&
      wcscmp(arguments[1], kReleaseRuntimeSwitch) == 0;
  LocalFree(arguments);
  if (!requested) return std::nullopt;
  // The service decides from this process's own token; checking here only
  // avoids a pointless request from a filtered token.
  if (!IsElevated()) return static_cast<int>(ERROR_ACCESS_DENIED);
  return RequestRuntimeReleaseAsHelper();
}

static int RequestRuntimeReleaseAsHelper() {
  SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::release_helper);
  if (fuzevpn_distribution::CurrentMode() != fuzevpn_distribution::Mode::installed)
    return static_cast<int>(ERROR_NOT_SUPPORTED);
  CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  flutter::MethodCall<flutter::EncodableValue> call("broker.releaseRuntime", nullptr);
  std::vector<uint8_t> response;
  ExchangeFailure failure = ExchangeFailure::kNone;
  DWORD windows_error = ERROR_SUCCESS;
  int code = ERROR_SUCCESS;
  if (!Exchange(call, true, &response, true, &failure, &windows_error)) {
    code = static_cast<int>(ElevatedReleaseTransportError(windows_error));
  } else if (!fuzevpn_ipc::ValidateResponseEnvelope(response.data(), response.size())) {
    code = ERROR_INVALID_DATA;
  } else {
    CapturingMethodResult decoded;
    if (!flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
            response.data(), response.size(), &decoded) || !decoded.replied()) {
      code = ERROR_INVALID_DATA;
    } else if (decoded.error_code() == "runtime_owned_by_another_user") {
      code = ERROR_ACCESS_DENIED;
    } else if (!decoded.error_code().empty()) {
      code = ERROR_GEN_FAILURE;
    }
  }
  Wipe(&response);
  CoUninitialize();
  return code;
}
#endif

void ForwardPrivilegedCall(
    const std::string& scope,
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result,
    bool start_if_missing) {
  auto arguments = call.arguments() == nullptr ? nullptr :
      std::make_unique<flutter::EncodableValue>(*call.arguments());
  auto request = std::make_unique<flutter::MethodCall<flutter::EncodableValue>>(
      scope + "." + call.method_name(), std::move(arguments));
#ifndef FUZEVPN_SERVICE_PROCESS
  if (dispatcher_window != nullptr) {
    if (scope == "diagnostics" && !platform_results.empty()) {
      // Do not queue a passive poll behind an active VPN mutation. It can be
      // retried by a later manual diagnostic without delaying that command.
      result->Error("runtime_status_unavailable", "The VPN runtime is busy.");
      return;
    }
    if (platform_results.size() >= 64) {
      result->Error("broker_busy", "Too many VPN operations are pending.");
      return;
    }
    const uint64_t id = ++next_call_id;
    platform_results.emplace(id, std::move(result));
    {
      const bool lookup = request->method_name() == "wireguard.resolveApiAddresses";
      std::lock_guard<std::mutex> lock(dispatcher_mutex);
      (lookup ? dispatcher_lookups : dispatcher_requests)
          .push_back({id, std::move(request), start_if_missing});
    }
    dispatcher_ready.notify_all();
    return;
  }
#endif
  // Native shutdown cleanup runs after the window/message loop has ended and
  // uses native-only result objects. Normal GUI calls always use the worker.
  std::vector<uint8_t> response;
  ExchangeFailure failure = ExchangeFailure::kNone;
  DWORD windows_error = ERROR_SUCCESS;
  const bool exchanged = Exchange(*request, start_if_missing, &response, true,
                                   &failure, &windows_error);
  CompletePrivilegedCall(std::move(result), exchanged, failure, &response,
                          windows_error);
}

std::optional<bool> PrivilegedRuntimePresence(bool* detection_failed) {
  if (detection_failed != nullptr) *detection_failed = false;
  const auto mode = fuzevpn_distribution::CurrentMode();
  if (mode == fuzevpn_distribution::Mode::unavailable) {
    if (detection_failed != nullptr) *detection_failed = true;
    return std::nullopt;
  }
  if (mode == fuzevpn_distribution::Mode::installed) {
    const auto service_pid = QueryServiceProcessId();
    if (!service_pid.has_value()) return std::nullopt;
    if (*service_pid != 0) return true;
  }
  const DWORD pid = launched_broker_pid.load();
  if (pid == 0) return false;
  HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, pid);
  if (process == nullptr) return std::nullopt;
  const DWORD state = WaitForSingleObject(process, 0);
  const DWORD wait_error = state == WAIT_FAILED ? GetLastError() : ERROR_INVALID_DATA;
  CloseHandle(process);
  if (state == WAIT_OBJECT_0) return false;
  if (state == WAIT_TIMEOUT) return true;
  SetLastError(wait_error);
  return std::nullopt;
}

void CompleteRuntimeStatusFailure(
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result,
    bool detection_failed) {
  CompleteRuntimeStatusFailure(result.get(), detection_failed);
}

void CompleteRuntimeStatusFailure(
    flutter::MethodResult<flutter::EncodableValue>* result,
    bool detection_failed) {
  const DWORD windows_error = GetLastError();
  const char* code = detection_failed ? "runtime_detection_failed" :
                                        "runtime_status_unavailable";
  const flutter::EncodableValue details(flutter::EncodableMap{
      {flutter::EncodableValue("win32_error"),
       flutter::EncodableValue(static_cast<int64_t>(windows_error))}});
  AppendNativeDiagnostic("runtime", code, std::to_string(windows_error));
  result->Error(code, detection_failed
      ? "Windows could not identify this FuzeVPN copy."
      : "Windows could not read the VPN runtime status.", details);
}

bool IsPrivilegedBrokerRunning() {
  // Existing channel guards use false only for confirmed absence. Unknown
  // status must attempt authenticated IPC and report an error, never a false
  // disconnected bit or an unexecuted successful Disconnect.
  return PrivilegedRuntimePresence().value_or(true);
}

bool IsPersistentVpnServiceRunning() {
  if (fuzevpn_distribution::CurrentMode() == fuzevpn_distribution::Mode::portable)
    return false;
  const auto pid = QueryServiceProcessId();
  // At GUI shutdown, uncertainty must not tear down a service-owned tunnel.
  return !pid.has_value() || *pid != 0;
}

void ShutdownPrivilegedBroker() {
  if (launched_broker_pid.load() == 0) return;
  flutter::MethodCall<flutter::EncodableValue> call("broker.shutdown", nullptr);
  std::vector<uint8_t> response;
  Exchange(call, false, &response, false);
  Wipe(&response);
  std::lock_guard<std::mutex> lock(client_mutex);
  RetainLaunchedBroker(nullptr, {});
}
