// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_AMNEZIAWG_PROCESS_H_
#define RUNNER_AMNEZIAWG_PROCESS_H_

#include <windows.h>

#include <charconv>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

#include "portable_engine_job.h"
#include "wireguard_runtime_state.h"

namespace fuzevpn_awg {

inline constexpr wchar_t kExecutable[] = L"fuzevpn-amneziawg.exe";
inline constexpr wchar_t kAdapter[] = L"FuzeAWG";
inline constexpr char kEndpointPort[] = ":51821";

inline bool ParseNumber(std::string_view text, std::uint64_t* value) {
  if (text.empty()) return false;
  const auto* end = text.data() + text.size();
  const auto parsed = std::from_chars(text.data(), end, *value);
  return parsed.ec == std::errc() && parsed.ptr == end;
}

enum class EngineError { none, configuration, adapter_create, adapter_config, outer_route, engine };
enum class Mode { amneziawg, stealth };

struct State {
  std::uint64_t luid = 0;
  std::uint16_t local_port = 0;
  fuzevpn::WireGuardPeerStats initial_stats;
  fuzevpn::WireGuardPeerStats stats;
  std::uint64_t observed_at = 0;
  bool probe = false;
  bool failed = false;
  EngineError error = EngineError::none;
};

// Unlike the AmneziaWG engine, Xray owns no adapter and cannot attest a
// handshake. READY only identifies its loopback UDP listener.
inline bool ReadStealthRecord(std::string_view line, State* state) {
  if (state->failed) return false;
  if (line == "ERROR invalid_config" || line == "ERROR network") {
    state->error = line == "ERROR invalid_config" ? EngineError::configuration
                                                  : EngineError::outer_route;
    state->failed = true;
    return true;
  }
  std::uint64_t port = 0;
  if (state->local_port || !line.starts_with("READY ") ||
      !ParseNumber(line.substr(6), &port) || !port || port > 65535) return false;
  state->local_port = static_cast<std::uint16_t>(port);
  return true;
}

inline bool ReadEngineRecord(std::string_view line, State* state) {
  if (state->failed) return false;
  // The Go process emits one terminal error before it exits. Keep only the
  // known categories, never an arbitrary message from the status pipe.
  if (line.starts_with("ERROR ")) {
    const auto name = line.substr(6);
    if (name == "invalid_config" || name == "engine_config")
      state->error = EngineError::configuration;
    else if (name == "adapter_create") state->error = EngineError::adapter_create;
    else if (name == "adapter_config") state->error = EngineError::adapter_config;
    else if (name == "outer_route") state->error = EngineError::outer_route;
    else if (name == "engine_start" || name == "engine_stopped" ||
             name == "engine_stats" || name == "status_pipe")
      state->error = EngineError::engine;
    else return false;
    state->failed = true;
    return true;
  }
  if (line.starts_with("READY ")) {
    std::uint64_t luid = 0;
    if (state->luid != 0 || !ParseNumber(line.substr(6), &luid) || luid == 0)
      return false;
    state->luid = luid;
    return true;
  }
  if (line == "PROBE" && state->luid != 0) {
    state->probe = true;
    return true;
  }
  if (!line.starts_with("STATS ") || state->luid == 0) return false;
  line.remove_prefix(6);
  fuzevpn::WireGuardPeerStats stats;
  for (auto* field : {&stats.handshake, &stats.rx}) {
    const auto separator = line.find(' ');
    if (separator == std::string_view::npos || !ParseNumber(line.substr(0, separator), field))
      return false;
    line.remove_prefix(separator + 1);
  }
  if (!ParseNumber(line, &stats.tx)) return false;
  if (!state->observed_at) state->initial_stats = stats;
  state->stats = stats;
  state->observed_at = GetTickCount64();
  return true;
}

class Handle final {
 public:
  explicit Handle(HANDLE value = nullptr) : value_(value) {}
  ~Handle() { Reset(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  HANDLE Get() const { return value_; }
  HANDLE* Put() { return &value_; }
  void Reset() {
    if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
    value_ = nullptr;
  }

 private:
  HANDLE value_;
};

class ChildAttributes final {
 public:
  ~ChildAttributes() {
    if (value) DeleteProcThreadAttributeList(value);
    if (buffer_) HeapFree(GetProcessHeap(), 0, buffer_);
  }
  bool SetHandles(HANDLE (&handles)[3]) {
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    buffer_ = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(), 0, size));
    if (!buffer_ || !InitializeProcThreadAttributeList(buffer_, 1, 0, &size))
      return false;
    value = buffer_;
    return UpdateProcThreadAttribute(value, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                    handles, sizeof(handles), nullptr, nullptr) != FALSE;
  }
  LPPROC_THREAD_ATTRIBUTE_LIST value = nullptr;

 private:
  LPPROC_THREAD_ATTRIBUTE_LIST buffer_ = nullptr;
};

// The broker owns the only write side of the control pipe and the only job
// handle. A crash either closes stdin or ends the job, including on portable
// installs. Only these explicitly listed handles cross the privilege boundary.
class Process final {
 public:
  ~Process() {
    if (!Stop() && reader_.joinable()) {
      CancelSynchronousIo(reader_.native_handle());
      reader_.join();
    }
  }

  bool Start(const std::filesystem::path& executable, std::string_view configuration,
             Mode mode = Mode::amneziawg) {
    if (process_.Get() || configuration.empty() || configuration.size() > 2048) return false;
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    Handle input;
    Handle output;
    Handle errors(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (errors.Get() == INVALID_HANDLE_VALUE ||
        !CreatePipe(input.Put(), input_write_.Put(), &inherit, 4096) ||
        !SetHandleInformation(input_write_.Get(), HANDLE_FLAG_INHERIT, 0) ||
        !CreatePipe(output_read_.Put(), output.Put(), &inherit, 4096) ||
        !SetHandleInformation(output_read_.Get(), HANDLE_FLAG_INHERIT, 0)) return false;

    HANDLE handles[]{input.Get(), output.Get(), errors.Get()};
    ChildAttributes attributes;
    if (!attributes.SetHandles(handles) || !job_.Create(nullptr)) return false;
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.Get();
    startup.StartupInfo.hStdOutput = output.Get();
    startup.StartupInfo.hStdError = errors.Get();
    startup.lpAttributeList = attributes.value;
    PROCESS_INFORMATION process{};
    std::wstring command = L"\"" + executable.wstring() + L"\" " +
        (mode == Mode::stealth ? L"--fuzevpn-stealth-tunnel" : L"--fuzevpn-amneziawg-tunnel");
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                        nullptr, executable.parent_path().c_str(), &startup.StartupInfo,
                        &process)) return false;
    *process_.Put() = process.hProcess;
    Handle primary_thread(process.hThread);
    input.Reset();
    output.Reset();
    if (!job_.AssignSuspended(process_.Get(), nullptr) ||
        ResumeThread(primary_thread.Get()) == static_cast<DWORD>(-1)) return false;
    reader_ = std::thread([this, mode] { ReadOutput(mode); });
    const auto prefix = "CONFIG " + std::to_string(configuration.size()) + "\n";
    return Write(prefix) && Write(configuration);
  }

  // The Stealth relay forwards the datagrams of one local sender, the
  // WireGuard driver, and ignores those of any other program.
  bool AdmitSource(std::uint16_t port) {
    return Write("SOURCE " + std::to_string(port) + "\n");
  }

  bool Running() const {
    return process_.Get() && WaitForSingleObject(process_.Get(), 0) == WAIT_TIMEOUT;
  }

  // A killed engine runs no more code and forwards no more packets, but on a
  // loaded machine Windows can keep its process object for a while, until the
  // adapter it owned is torn down. `lingering` reports that state.
  enum class StopResult { stopped, lingering, failed };

  StopResult StopOrAbandon() {
    input_write_.Reset();
    if (Running() && WaitForSingleObject(process_.Get(), 3000) == WAIT_TIMEOUT) {
      // This handle has every right: Windows only denies the kill of a process
      // that is already ending, by itself or since an earlier kill.
      if (TerminateProcess(process_.Get(), ERROR_TIMEOUT) || GetLastError() == ERROR_ACCESS_DENIED)
        killed_ = true;
      WaitForSingleObject(process_.Get(), 3000);
    }
    if (Running()) return killed_ ? StopResult::lingering : StopResult::failed;
    if (reader_.joinable()) reader_.join();
    process_.Reset();
    return StopResult::stopped;
  }

  bool Stop() { return StopOrAbandon() == StopResult::stopped; }

  // Collects an engine killed earlier once Windows has released it, after
  // `wait_ms` at most.
  bool Reap(DWORD wait_ms = 0) {
    if (process_.Get() && WaitForSingleObject(process_.Get(), wait_ms) == WAIT_TIMEOUT) return false;
    if (reader_.joinable()) reader_.join();
    process_.Reset();
    return true;
  }

  State Snapshot() {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_;
  }

  State FailureSnapshot() {
    // The child may already have exited with its last ERROR buffered in
    // stdout. Join only after exit, when its pipe writer has closed.
    if (!Running() && reader_.joinable()) reader_.join();
    return Snapshot();
  }

 private:
  bool Write(std::string_view bytes) {
    DWORD written = 0;
    return WriteFile(input_write_.Get(), bytes.data(), static_cast<DWORD>(bytes.size()),
                     &written, nullptr) && written == bytes.size();
  }

  void ReadOutput(Mode mode) noexcept {
    const auto read_record = mode == Mode::stealth ? ReadStealthRecord : ReadEngineRecord;
    char buffer[256];
    char line[128];
    size_t length = 0;
    DWORD count = 0;
    while (ReadFile(output_read_.Get(), buffer, sizeof(buffer), &count, nullptr) && count) {
      for (DWORD i = 0; i < count; ++i) {
        if (buffer[i] != '\n' && length < sizeof(line)) {
          line[length++] = buffer[i];
          continue;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (buffer[i] != '\n' || !read_record({line, length}, &state_) || state_.failed) {
          state_.failed = true;
          return;
        }
        length = 0;
      }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    state_.failed = true;
  }

  fuzevpn_portable::EngineJob job_;
  Handle process_, input_write_, output_read_;
  std::thread reader_;
  std::mutex mutex_;
  State state_;
  bool killed_ = false;
};

}  // namespace fuzevpn_awg
#endif  // RUNNER_AMNEZIAWG_PROCESS_H_
