// SPDX-License-Identifier: MPL-2.0
#include "update_channel.h"
#include "update_security.h"
#include "installation_security.h"
#include "maintenance_state.h"
#include "distribution_mode.h"
#include "runtime_architecture.h"
#include "portable_update.h"
#include "native_dialog_localization.h"
#include "protected_store.h"
#include "update_download.h"
#include <shellapi.h>
#include <softpub.h>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

namespace {
using flutter::EncodableMap;
using flutter::EncodableValue;
using Result = flutter::MethodResult<EncodableValue>;
using namespace fuzevpn_update;
struct FileHandle {
  HANDLE value = INVALID_HANDLE_VALUE;
  ~FileHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
Failure Failed(const char* code, const char* stage, DWORD windows_error = ERROR_SUCCESS,
               DWORD http_status = 0, LONG trust_status = ERROR_SUCCESS) {
  return {code, stage, windows_error, http_status, trust_status};
}
EncodableValue FailureDetails(const Failure& failure) {
  EncodableMap details;
  if (!failure.stage.empty()) details.emplace(EncodableValue("stage"), EncodableValue(failure.stage));
  if (failure.windows_error != ERROR_SUCCESS)
    details.emplace(EncodableValue("windows_error"), EncodableValue(static_cast<int64_t>(failure.windows_error)));
  if (failure.http_status != 0)
    details.emplace(EncodableValue("http_status"), EncodableValue(static_cast<int32_t>(failure.http_status)));
  if (failure.trust_status != ERROR_SUCCESS)
    details.emplace(EncodableValue("trust_status"), EncodableValue(static_cast<int32_t>(failure.trust_status)));
  return EncodableValue(details);
}
bool Elevated() {
  FileHandle token{nullptr};
  TOKEN_ELEVATION elevation{};
  DWORD size = 0;
  return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) &&
      GetTokenInformation(token.value, TokenElevation, &elevation, sizeof(elevation), &size) &&
      elevation.TokenIsElevated != 0;
}
// The worker of a closed channel. Used by the interface thread only.
FileHandle stopped_worker;
const std::string* Argument(const EncodableValue* arguments, const char* key) {
  const auto* map = arguments ? std::get_if<EncodableMap>(arguments) : nullptr;
  if (!map) return nullptr;
  const auto found = map->find(EncodableValue(key));
  return found == map->end() ? nullptr : std::get_if<std::string>(&found->second);
}
EncodableMap Environment() {
  if (!fuzevpn_architecture::NativeSystemMatchesBuild()) return {};
  Version version;
  OSVERSIONINFOEXW os{};
  os.dwOSVersionInfoSize = sizeof(os);
  using GetVersion = LONG(WINAPI*)(OSVERSIONINFOEXW*);
  const auto get_version = reinterpret_cast<GetVersion>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
  if (!ReadVersion(CurrentExecutable(), &version, true) || !get_version || get_version(&os) != 0) return {};
  const auto mode = fuzevpn_distribution::CurrentMode();
  const DWORD mode_error = GetLastError();
  return {{EncodableValue("version"), EncodableValue(version.text())},
          {EncodableValue("windows_build"), EncodableValue(static_cast<int32_t>(os.dwBuildNumber))},
          {EncodableValue("arch"), EncodableValue(fuzevpn_architecture::kBuildName)},
          {EncodableValue("installation_mode"), EncodableValue(fuzevpn_distribution::ModeName(mode))},
          {EncodableValue("service_file_missing"),
           EncodableValue(fuzevpn_distribution::IsServiceFileMissing(mode, mode_error))}};
}
}  // namespace

struct UpdateChannel::Impl {
  struct Prepared {
    std::unique_ptr<PrivateDirectory> directory;
    std::unique_ptr<PinnedFile> file;
    std::string token, hash;
    Version version;
    bool portable = false;
    ~Prepared() {
      file.reset();
      if (portable && directory) {
        fuzevpn_portable_update::RemoveStaging(directory->path() / L"portable");
        DeleteFileW((directory->path() / L"FuzeVPN-Portable.zip").c_str());
        DeleteFileW((directory->path() / L"fuzevpn-update.exe").c_str());
      }
    }
  };
  struct Job {
    std::string method, first, second, third, package;
    bool cancel = false;
  };
  struct Completion {
    Failure error;
    EncodableValue value;
  };
  const HWND window;
  std::atomic<bool> stopping{false};
  std::mutex mutex;
  std::condition_variable ready;
  std::deque<Job> jobs;
  std::deque<Completion> completions;
  // Used by the interface thread only, which must answer before the engine
  // closes. One call at a time.
  std::unique_ptr<flutter::MethodChannel<EncodableValue>> channel;
  std::unique_ptr<Result> outstanding;
  // Used by the worker only.
  std::unique_ptr<Prepared> prepared;
  FileHandle portable_process, portable_cancel;
  FileHandle worker;

  explicit Impl(HWND handle) : window(handle) {}
  void Open(flutter::FlutterEngine* engine) {
    channel = std::make_unique<flutter::MethodChannel<EncodableValue>>(
        engine->messenger(), "fuzevpn/update", &flutter::StandardMethodCodec::GetInstance());
    channel->SetMethodCallHandler([this](const auto& call, auto result) {
      if (call.method_name() == "getEnvironment") {
        const auto environment = Environment();
        if (environment.empty()) result->Error("update_environment_unavailable");
        else result->Success(EncodableValue(environment));
        return;
      }
      Job job;
      job.method = call.method_name();
      if (job.method == "prepareUpdate") {
        const auto* url = Argument(call.arguments(), "download_url");
        const auto* hash = Argument(call.arguments(), "sha256");
        const auto* version = Argument(call.arguments(), "version");
        const auto* package = Argument(call.arguments(), "package");
        Version parsed;
        if (!url || !hash || !version || !ValidHash(*hash) || !ParseVersion(*version, &parsed)) {
          result->Error("invalid_argument"); return;
        }
        job.first = *url; job.second = *hash; job.third = *version;
        job.package = package ? *package : "installer";
        if (job.package != "installer" && job.package != "portable") {
          result->Error("invalid_argument"); return;
        }
      } else if (job.method == "waitForPortableExit") {
        const auto* map = call.arguments() ? std::get_if<EncodableMap>(call.arguments()) : nullptr;
        if (!map) { result->Error("invalid_argument"); return; }
        const auto found = map->find(EncodableValue("cancel"));
        const auto* cancel = found == map->end() ? nullptr : std::get_if<bool>(&found->second);
        if (!cancel) { result->Error("invalid_argument"); return; }
        job.cancel = *cancel;
      } else if (job.method == "installUpdate" || job.method == "discardUpdate") {
        const auto* token = Argument(call.arguments(), "token");
        if (!token || !ValidToken(*token)) { result->Error("invalid_argument"); return; }
        job.first = *token;
      } else { result->NotImplemented(); return; }
      if (outstanding) { result->Error("update_busy"); return; }
      outstanding = std::move(result);
      std::lock_guard<std::mutex> lock(mutex);
      jobs.push_back(std::move(job));
      ready.notify_one();
    });
  }
  void Close() {
    channel->SetMethodCallHandler(nullptr);
    channel.reset();
    {
      // Publish the stop under the worker's mutex: otherwise the worker can
      // test its predicate, miss this store and notification, then block
      // forever (lost wakeup).
      std::lock_guard<std::mutex> lock(mutex);
      stopping = true;
    }
    ready.notify_all();
    if (outstanding) std::exchange(outstanding, nullptr)->Error("update_cancelled");
  }
  Failure Prepare(const Job& job, EncodableValue* value) {
    prepared.reset();
    if (!fuzevpn_architecture::NativeSystemMatchesBuild()) return Failed("update_unsupported", "environment");
    const auto mode = fuzevpn_distribution::CurrentMode();
    const bool portable = mode == fuzevpn_distribution::Mode::portable;
    if (!portable && mode != fuzevpn_distribution::Mode::installed) return Failed("update_environment_unavailable", "environment");
    if ((job.package == "portable") != portable)
      return Failed("update_package_mode_mismatch", "environment");
    Failure portable_target;
    if (portable && !fuzevpn_portable_update::CanReplaceTarget(CurrentExecutable().parent_path(), Elevated(), &portable_target))
      return portable_target;
    PinnedFile application;
    std::vector<BYTE> publisher;
    Version installed, target;
    if (!application.Open(CurrentExecutable()))
      return Failed("update_application_open_failed", "application_open");
    if (!MatchesBuildArchitecture(application.get()))
      return Failed("update_application_architecture_mismatch", "application_architecture");
    LONG trust_status = ERROR_SUCCESS;
    if (!TrustedPublisher(application, &publisher, &trust_status))
      return Failed(trust_status == TRUST_E_NOSIGNATURE ? "update_unsigned_application" :
          "update_application_signature_invalid", "application_signature", 0, 0, trust_status);
    if (!ReadVersion(application.path(), &installed, true))
      return Failed("update_version_invalid", "application_version");
    if (!ParseVersion(job.third, &target) || !(installed < target))
      return Failed("update_version_invalid", "target_version");
    auto next = std::make_unique<Prepared>();
    next->portable = portable;
    next->directory = std::make_unique<PrivateDirectory>();
    if (!next->directory->Create(false, Elevated() ? nullptr : fuzevpn_portable_update::RemoveStaging)) {
      if (GetLastError() == ERROR_REPARSE_POINT_ENCOUNTERED)
        return Failed(portable ? "update_portable_manual" : "update_installer_manual", "staging_create",
                      ERROR_REPARSE_POINT_ENCOUNTERED);
      return Failed("update_storage_failed", "staging_create");
    }
    const auto path = next->directory->path() / (portable ? L"FuzeVPN-Portable.zip" : L"FuzeVPN-Setup.exe");
    const auto downloaded = Download(job.first, path, stopping);
    if (!downloaded.code.empty()) return downloaded;
    next->file = std::make_unique<PinnedFile>();
    if (!next->file->Open(path)) return Failed("update_storage_failed", "package_open");
    Failure verification;
    if (portable) {
      const auto extracted = next->directory->path() / L"portable";
      if (!CreateDirectoryW(extracted.c_str(), nullptr)) return Failed("update_storage_failed", "portable_extract", GetLastError());
      if (!fuzevpn_portable_update::ExtractArchive(*next->file, job.second, extracted, &verification) ||
          !fuzevpn_portable_update::ValidateBundle(extracted, target, publisher, &verification, &stopping)) return verification;
      // The helper extracts and verifies the pinned archive again.
      fuzevpn_portable_update::RemoveStaging(extracted);
    } else if (!VerifyBundle(*next->file, job.second, target, publisher, &verification)) return verification;
    next->token = NewToken(); next->hash = job.second; next->version = target;
    if (next->token.empty()) return Failed("update_storage_failed", "token_create");
    *value = EncodableValue(next->token);
    prepared = std::move(next);
    return {};
  }
  Failure AwaitHelper(const FileHandle& read_pipe, const FileHandle& launched) {
    const ULONGLONG deadline = GetTickCount64() + 120000;
    DWORD available = 0;
    for (;;) {
      if (!PeekNamedPipe(read_pipe.value, nullptr, 0, nullptr, &available, nullptr))
        return Failed("update_install_failed", "portable_ready", GetLastError());
      if (available >= sizeof(DWORD)) break;
      if (stopping || GetTickCount64() >= deadline)
        return Failed(stopping ? "update_cancelled" : "update_install_failed", "portable_ready", ERROR_TIMEOUT);
      if (WaitForSingleObject(launched.value, 50) == WAIT_OBJECT_0) {
        // A helper that refuses writes its reason and ends with it at once.
        DWORD code = ERROR_SUCCESS;
        if (!GetExitCodeProcess(launched.value, &code) || code == ERROR_SUCCESS) code = ERROR_PROCESS_ABORTED;
        return Failed("update_install_failed", "portable_ready", code);
      }
    }
    DWORD result = ERROR_INVALID_DATA, read = 0;
    if (!ReadFile(read_pipe.value, &result, sizeof(result), &read, nullptr) || read != sizeof(result))
      return Failed("update_install_failed", "portable_ready", GetLastError());
    if (result != ERROR_SUCCESS)
      return Failed("update_install_failed", "portable_ready", result);
    return {};
  }
  Failure InstallPortable(const std::filesystem::path& directory,
                          const PinnedFile& helper, const std::vector<BYTE>& publisher) {
    Failure portable_target;
    if (!fuzevpn_portable_update::IsPortableTarget(directory, &portable_target)) return portable_target;
    if (portable_process.value != INVALID_HANDLE_VALUE) return Failed("update_busy", "portable_wait");
    if (!MatchesHash(prepared->file->get(), prepared->hash))
      return Failed("update_hash_mismatch", "portable_hash");
    const auto copied_helper = prepared->directory->path() / L"fuzevpn-update.exe";
    // Declared before the verification pin, so failed attempts release every
    // handle before cleanup. A still-running helper keeps its image locked;
    // the next attempt reports busy until that helper exits, then copies afresh.
    struct AttemptHelper {
      std::filesystem::path path;
      bool keep = false;
      ~AttemptHelper() { if (!keep) DeleteFileW(path.c_str()); }
    } attempt{copied_helper};
    Failure copy_failure;
    if (!fuzevpn_portable_update::CopyHelperForAttempt(helper, copied_helper, &copy_failure))
      return copy_failure;
    PinnedFile pinned_helper;
    std::vector<BYTE> helper_publisher;
    LONG trust_status = ERROR_SUCCESS;
    if (!pinned_helper.Open(copied_helper, true) || !MatchesBuildArchitecture(pinned_helper.get()) ||
        !TrustedPublisher(pinned_helper, &helper_publisher, &trust_status) ||
        !SamePublisher(helper_publisher, publisher))
      return Failed("update_verification_failed", "portable_helper_signature", 0, 0, trust_status);
    FileHandle read_pipe, write_pipe, parent_process;
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    FileHandle cancel{CreateEventW(&inheritable, TRUE, FALSE, nullptr)};
    if (!cancel.value) return Failed("update_install_failed", "portable_launch", GetLastError());
    if (!CreatePipe(&read_pipe.value, &write_pipe.value, &inheritable, 0) ||
        !SetHandleInformation(read_pipe.value, HANDLE_FLAG_INHERIT, 0) ||
        !DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &parent_process.value,
            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0))
      return Failed("update_install_failed", "portable_launch", GetLastError());
    SIZE_T attribute_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_size);
    std::vector<BYTE> attribute_bytes(attribute_size);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_bytes.data());
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &attribute_size))
      return Failed("update_install_failed", "portable_launch", GetLastError());
    struct Attributes { LPPROC_THREAD_ATTRIBUTE_LIST value; ~Attributes() { DeleteProcThreadAttributeList(value); } } cleanup{attributes};
    HANDLE inherited[] = {write_pipe.value, parent_process.value, cancel.value};
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited,
        sizeof(inherited), nullptr, nullptr))
      return Failed("update_install_failed", "portable_launch", GetLastError());
    STARTUPINFOEXW startup{}; startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW; startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process{};
    std::string saved_language;
    ReadProtectedValue("app_language", &saved_language);
    const auto& catalog = fuzevpn::l10n::ResolveNativeCatalog(saved_language);
    std::wstring command = L"\"" + copied_helper.wstring() + L"\" --apply-portable --source \"" +
        prepared->file->path().wstring() + L"\" --sha256 " + Wide(prepared->hash) +
        L" --version " + Wide(prepared->version.text()) + L" --target \"" + directory.wstring() +
        L"\" --parent-handle " + std::to_wstring(reinterpret_cast<uintptr_t>(parent_process.value)) +
        L" --ready-handle " + std::to_wstring(reinterpret_cast<uintptr_t>(write_pipe.value)) +
        L" --language " + catalog.code +
        L" --cancel-handle " + std::to_wstring(reinterpret_cast<uintptr_t>(cancel.value));
    if (stopping) return Failed("update_cancelled", "portable_launch");
    if (!CreateProcessW(copied_helper.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr,
        prepared->directory->path().c_str(), &startup.StartupInfo, &process))
      return Failed("update_install_failed", "portable_launch", GetLastError());
    FileHandle launched{process.hProcess}; CloseHandle(process.hThread);
    // The readiness write can race a timeout, a broken pipe or shutdown.
    // Every exit before ownership transfer must disarm the waiting helper.
    struct CancelUnacknowledged {
      const FileHandle& event;
      ~CancelUnacknowledged() { if (event.value != INVALID_HANDLE_VALUE) SetEvent(event.value); }
    } cancel_unacknowledged{cancel};
    CloseHandle(write_pipe.value); write_pipe.value = INVALID_HANDLE_VALUE;
    const Failure answer = AwaitHelper(read_pipe, launched);
    if (!answer.code.empty()) return answer;
    // The helper waits for this process to exit; keeping its random private
    // directory lets it continue after the prepared object is released.
    attempt.keep = true;
    prepared->directory->Keep();
    prepared.reset();
    portable_process.value = launched.value;
    launched.value = INVALID_HANDLE_VALUE;
    portable_cancel.value = cancel.value;
    cancel.value = INVALID_HANDLE_VALUE;
    return {};
  }
  Failure WaitForPortableExit(bool cancel) {
    // The helper normally outlives this frontend. Never join it during engine
    // teardown: it is waiting for this process to exit before touching files.
    if (portable_process.value == INVALID_HANDLE_VALUE)
      return Failed("update_install_failed", "portable_wait", ERROR_INVALID_HANDLE);
    FileHandle process{portable_process.value}, cancellation{portable_cancel.value};
    portable_process.value = portable_cancel.value = INVALID_HANDLE_VALUE;
    if (cancel && !SetEvent(cancellation.value))
      return Failed("update_install_failed", "portable_wait", GetLastError());
    while (!stopping) {
      const DWORD wait = WaitForSingleObject(process.value, 50);
      if (wait == WAIT_TIMEOUT) continue;
      DWORD result = ERROR_SUCCESS;
      if (wait == WAIT_FAILED || !GetExitCodeProcess(process.value, &result)) result = GetLastError();
      // This frontend is still running. Even an unexpected zero exit cannot
      // mean that the helper has completed its replacement.
      return Failed("update_install_failed", "portable_wait",
                    result == ERROR_SUCCESS ? ERROR_PROCESS_ABORTED : result);
    }
    return Failed("update_cancelled", "portable_wait");
  }
  Failure Install(const Job& job) {
    if (!fuzevpn_architecture::NativeSystemMatchesBuild()) return Failed("update_unsupported", "environment");
    const auto mode = fuzevpn_distribution::CurrentMode();
    const bool portable = mode == fuzevpn_distribution::Mode::portable;
    if (!portable && mode != fuzevpn_distribution::Mode::installed) return Failed("update_environment_unavailable", "environment");
    if (!prepared || prepared->token != job.first) return Failed("update_not_prepared", "environment");
    if (prepared->portable != portable) return Failed("update_package_mode_mismatch", "environment");
    // An interrupted installation must not refuse the update that completes it.
    if (fuzevpn_maintenance::IsBlocked() && fuzevpn_maintenance::InstallerRunning())
      return Failed("maintenance_in_progress", "environment");
    const auto directory = CurrentExecutable().parent_path();
    fuzevpn_installation::ProtectedInstallation installation;
    if (!portable && !installation.Validate(directory / L"fuzevpn-service.exe"))
      return Failed("update_installation_unprotected", "installation_security");
    PinnedFile application, helper;
    std::vector<BYTE> publisher, helper_publisher;
    const auto helper_path = directory / L"fuzevpn-update.exe";
    if (!application.Open(CurrentExecutable()))
      return Failed("update_application_open_failed", "application_open");
    if (!MatchesBuildArchitecture(application.get()))
      return Failed("update_application_architecture_mismatch", "application_architecture");
    LONG trust_status = ERROR_SUCCESS;
    if (!TrustedPublisher(application, &publisher, &trust_status))
      return Failed(trust_status == TRUST_E_NOSIGNATURE ? "update_unsigned_application" :
          "update_application_signature_invalid", "application_signature", 0, 0, trust_status);
    if (!helper.Open(helper_path)) return Failed("update_verification_failed", "helper_open");
    if (!MatchesBuildArchitecture(helper.get())) return Failed("update_verification_failed", "helper_architecture");
    if (!TrustedPublisher(helper, &helper_publisher, &trust_status))
      return Failed("update_verification_failed", "helper_signature", 0, 0, trust_status);
    if (!SamePublisher(publisher, helper_publisher)) return Failed("update_verification_failed", "helper_publisher");
    if (portable) return InstallPortable(directory, helper, publisher);
    Failure verification;
    if (!VerifyBundle(*prepared->file, prepared->hash, prepared->version, publisher, &verification)) return verification;
    const std::wstring arguments = L"--apply --source \"" + prepared->file->path().wstring() +
        L"\" --sha256 " + Wide(prepared->hash) + L" --version " + Wide(prepared->version.text());
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch); launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    launch.hwnd = window; launch.lpVerb = L"runas"; launch.lpFile = helper_path.c_str();
    launch.lpParameters = arguments.c_str(); launch.lpDirectory = directory.c_str();
    launch.nShow = SW_HIDE;
    // No request for administrator rights once the window is closed.
    if (stopping) return Failed("update_cancelled", "install_launch");
    if (!ShellExecuteExW(&launch)) {
      const DWORD error = GetLastError();
      return Failed(error == ERROR_CANCELLED ? "update_cancelled" : "update_install_failed", "install_launch", error);
    }
    if (!launch.hProcess) return Failed("update_install_failed", "install_launch");
    // The helper only copies/verifies/starts setup, then exits. It never waits
    // for MSI while holding files in the installation directory open.
    const DWORD wait = WaitForSingleObject(launch.hProcess, 120000);
    DWORD exit_code = ERROR_TIMEOUT;
    const DWORD wait_error = wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
    if (wait == WAIT_OBJECT_0 && !GetExitCodeProcess(launch.hProcess, &exit_code)) exit_code = GetLastError();
    CloseHandle(launch.hProcess);
    if (wait != WAIT_OBJECT_0) return Failed("update_install_failed", "install_wait", wait_error);
    if (exit_code != ERROR_SUCCESS) return Failed("update_install_failed", "install_exit", exit_code);
    prepared.reset();
    return {};
  }
  void Work() {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    for (;;) {
      Job job;
      {
        std::unique_lock<std::mutex> lock(mutex);
        ready.wait(lock, [this] { return stopping || !jobs.empty(); });
        if (stopping) break;
        job = std::move(jobs.front()); jobs.pop_front();
      }
      Completion completion;
      try {
        if (job.method == "prepareUpdate") completion.error = Prepare(job, &completion.value);
        else if (job.method == "installUpdate") completion.error = Install(job);
        else if (job.method == "waitForPortableExit") completion.error = WaitForPortableExit(job.cancel);
        else if (prepared && prepared->token == job.first) prepared.reset();
      } catch (...) {
        completion.error = job.method == "prepareUpdate" ?
            Failed("update_prepare_failed", "prepare_exception") : Failed("update_install_failed", "install_exception");
      }
      {
        std::lock_guard<std::mutex> lock(mutex);
        completions.push_back(std::move(completion));
      }
      // The window's queue can be full. Keep the completion outstanding until
      // the window can drain it or closes. It closes this channel first, which
      // needs the mutex: the window still exists when the message is posted.
      for (;;) {
        {
          std::lock_guard<std::mutex> lock(mutex);
          if (stopping || PostMessageW(window, kUpdateCompletedMessage, 0, 0) ||
              GetLastError() != ERROR_NOT_ENOUGH_QUOTA) break;
        }
        Sleep(25);
      }
    }
    prepared.reset();
    CoUninitialize();
  }
};
UpdateChannel::UpdateChannel(flutter::FlutterEngine* engine, HWND window)
    : impl_(std::make_shared<Impl>(window)) {
  impl_->Open(engine);
  std::thread worker([impl = impl_] { impl->Work(); });
  DuplicateHandle(GetCurrentProcess(), worker.native_handle(), GetCurrentProcess(),
                  &impl_->worker.value, SYNCHRONIZE, FALSE, 0);
  worker.detach();
}
UpdateChannel::~UpdateChannel() {
  impl_->Close();
  std::swap(stopped_worker.value, impl_->worker.value);
}
bool UpdateChannel::FinishStoppedWork(DWORD timeout_ms) {
  return stopped_worker.value == INVALID_HANDLE_VALUE ||
      WaitForSingleObject(stopped_worker.value, timeout_ms) == WAIT_OBJECT_0;
}
void UpdateChannel::ProcessCompletions() {
  Impl::Completion completion;
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->completions.empty()) return;
    completion = std::move(impl_->completions.front());
    impl_->completions.pop_front();
  }
  // Released first: the answer can lead to the next call at once.
  const auto result = std::move(impl_->outstanding);
  if (completion.error.code.empty()) result->Success(completion.value);
  else result->Error(completion.error.code, "", FailureDetails(completion.error));
}
