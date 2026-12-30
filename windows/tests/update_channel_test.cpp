// SPDX-License-Identifier: MPL-2.0
// The production update channel, driven like the interface drives it. Around
// it, the Flutter engine, the profile folder, the signatures, the archive and
// the download are simulated: nothing is downloaded, this program is the only
// one launched, and nothing is written outside the fixture folder.
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <softpub.h>
#include <wincrypt.h>
#include <winioctl.h>
#include <wintrust.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <flutter/binary_messenger.h>
#include <flutter/engine_method_result.h>
#include <flutter/method_channel.h>
#include <flutter/method_result_functions.h>
#include <flutter/standard_method_codec.h>

#include "distribution_mode.h"
#include "installation_security.h"
#include "maintenance_state.h"
#include "portable_update.h"
#include "protected_store.h"
#include "runtime_architecture.h"
#include "update_download.h"
#include "update_security.h"

// The engine only lends its messenger to the channel.
#define FLUTTER_SHELL_PLATFORM_WINDOWS_CLIENT_WRAPPER_INCLUDE_FLUTTER_FLUTTER_ENGINE_H_
namespace flutter {
class FixtureMessenger : public BinaryMessenger {
 public:
  void Send(const std::string&, const uint8_t*, size_t, BinaryReply) const override {}
  void SetMessageHandler(const std::string&, BinaryMessageHandler next) override { handler = std::move(next); }
  BinaryMessageHandler handler;
};
class FlutterEngine {
 public:
  FixtureMessenger* messenger() { return &messenger_; }
 private:
  FixtureMessenger messenger_;
};
namespace internal {
ReplyManager::ReplyManager(BinaryReply reply_handler) : reply_handler_(std::move(reply_handler)) {}
ReplyManager::~ReplyManager() = default;
void ReplyManager::SendResponseData(const std::vector<uint8_t>* data) {
  if (!reply_handler_) return;
  reply_handler_(data && !data->empty() ? data->data() : nullptr, data ? data->size() : 0);
  reply_handler_ = nullptr;
}
}  // namespace internal
}  // namespace flutter

namespace channel_fixture {
namespace fs = std::filesystem;
int failures = 0;
void Check(bool value, const std::string& message) {
  if (value) return;
  ++failures;
  std::cerr << "FAIL: " << message << '\n';
}

fs::path executable, profile;
fuzevpn_distribution::Mode mode = fuzevpn_distribution::Mode::installed;
bool elevated = false;
// A volume without a letter, mounted in the folder `mount`: Windows gives no
// other name to what it holds.
fs::path mount, mounted;

// Work that Windows does not let anyone interrupt: a request to the network
// or to the certificate services.
struct Uninterrupted {
  std::atomic<bool> enabled{false}, entered{false}, released{false};
  void Pass() {
    if (!enabled) return;
    entered = true;
    for (int waited = 0; waited < 4000 && !released; waited += 10) Sleep(10);
  }
  void Reset(bool enable) { entered = released = false; enabled = enable; }
} network, certificates;
std::atomic<int> downloads{0};

fs::path Executable() { return executable; }
bool TrustedPublisher(const fuzevpn_update::PinnedFile&, std::vector<BYTE>* publisher, LONG* status = nullptr) {
  *publisher = {1};
  if (status) *status = ERROR_SUCCESS;
  return true;
}
bool SamePublisher(const std::vector<BYTE>& first, const std::vector<BYTE>& second) { return first == second; }
bool ReadVersion(const fs::path&, fuzevpn_update::Version* version, bool) {
  return fuzevpn_update::ParseVersion("1.5.1", version);
}
bool VerifyBundle(const fuzevpn_update::PinnedFile&, const std::string&, const fuzevpn_update::Version&,
                  const std::vector<BYTE>&, fuzevpn_update::Failure*) {
  certificates.Pass();
  return true;
}
HRESULT WINAPI KnownFolder(REFKNOWNFOLDERID, DWORD, HANDLE, PWSTR* path) {
  const auto value = profile.wstring();
  *path = static_cast<PWSTR>(CoTaskMemAlloc((value.size() + 1) * sizeof(wchar_t)));
  if (!*path) return E_OUTOFMEMORY;
  std::copy_n(value.c_str(), value.size() + 1, *path);
  return S_OK;
}
DWORD WINAPI FinalPath(HANDLE file, LPWSTR buffer, DWORD size, DWORD flags) {
  const DWORD length = GetFinalPathNameByHandleW(file, buffer, size, flags);
  const std::wstring inside = L"\\\\?\\" + mounted.wstring();
  if (mounted.empty() || !length || length >= size ||
      std::wstring_view(buffer, length).substr(0, inside.size()) != inside) return length;
  const std::wstring result = L"\\\\?\\" + mount.wstring() + std::wstring(buffer, length).substr(inside.size());
  if (result.size() >= size) return static_cast<DWORD>(result.size() + 1);
  std::copy_n(result.c_str(), result.size() + 1, buffer);
  return static_cast<DWORD>(result.size());
}
BOOL WINAPI TokenInformation(HANDLE token, TOKEN_INFORMATION_CLASS kind, LPVOID data, DWORD size, PDWORD needed) {
  const BOOL result = GetTokenInformation(token, kind, data, size, needed);
  if (result && kind == TokenElevation) static_cast<TOKEN_ELEVATION*>(data)->TokenIsElevated = elevated;
  return result;
}
}  // namespace channel_fixture

namespace fuzevpn_distribution {
Mode CurrentMode() { return channel_fixture::mode; }
const char* ModeName(Mode) { return "fixture"; }
}  // namespace fuzevpn_distribution
namespace fuzevpn_maintenance {
bool IsBlocked() { return false; }
bool InstallerRunning() { return false; }
}  // namespace fuzevpn_maintenance
bool ReadProtectedValue(const std::string&, std::string*) { return false; }
namespace fuzevpn_update {
Failure Download(const std::string&, const std::filesystem::path& path, const std::atomic<bool>& cancelled) {
  ++channel_fixture::downloads;
  { std::ofstream(path, std::ios::binary) << "package"; }
  channel_fixture::network.Pass();
  return cancelled ? Failure{"update_cancelled", "download_read"} : Failure{};
}
}  // namespace fuzevpn_update
namespace fuzevpn_portable_update {
bool FixtureExtractArchive(const fuzevpn_update::PinnedFile&, const std::string&,
                           const std::filesystem::path& destination, fuzevpn_update::Failure*) {
  std::filesystem::create_directory(destination / L"data");
  std::ofstream(destination / L"data" / L"app.so", std::ios::binary) << "extracted";
  return true;
}
template <typename... Rest>
bool FixtureValidateBundle(Rest&&...) { channel_fixture::certificates.Pass(); return true; }
}  // namespace fuzevpn_portable_update

#define SHGetKnownFolderPath channel_fixture::KnownFolder
#define GetFinalPathNameByHandleW channel_fixture::FinalPath
#include "../runner/update_security.cpp"
#undef GetFinalPathNameByHandleW
#undef SHGetKnownFolderPath
#define CurrentExecutable channel_fixture::Executable
#define TrustedPublisher channel_fixture::TrustedPublisher
#define SamePublisher channel_fixture::SamePublisher
#define ReadVersion channel_fixture::ReadVersion
#define VerifyBundle channel_fixture::VerifyBundle
#define ExtractArchive FixtureExtractArchive
#define ValidateBundle FixtureValidateBundle
#define GetTokenInformation channel_fixture::TokenInformation
#include "../runner/update_channel.cpp"
#undef GetTokenInformation
#undef ValidateBundle
#undef ExtractArchive
#undef VerifyBundle
#undef ReadVersion
#undef SamePublisher
#undef TrustedPublisher
#undef CurrentExecutable

namespace channel_fixture {
using flutter::EncodableMap;
using flutter::EncodableValue;

// What the interface receives.
struct Answer {
  bool received = false;
  std::string code, stage;
  int64_t windows_error = 0;
  std::string Text() const { return received ? (code.empty() ? "success" : code + "/" + stage) : "no answer"; }
};
struct Client {
  flutter::FlutterEngine engine;
  std::unique_ptr<UpdateChannel> channel;
  Answer answer;
  std::string token;

  Client() : channel(std::make_unique<UpdateChannel>(&engine, HWND_MESSAGE)) {}
  ~Client() {
    channel.reset();
    Check(UpdateChannel::FinishStoppedWork(), "the worker ends");
  }
  void Prepare(const char* package) {
    Send("prepareUpdate", {
        {EncodableValue("download_url"), EncodableValue("https://updates.example.test/package")},
        // Of the file that Download writes.
        {EncodableValue("sha256"), EncodableValue("bc4a71180870f7945155fbb02f4b0a2e3faa2a62d6d31b7039013055ed19869a")},
        {EncodableValue("version"), EncodableValue("1.6.0")},
        {EncodableValue("package"), EncodableValue(package)}});
  }
  void Install() { Send("installUpdate", {{EncodableValue("token"), EncodableValue(token)}}); }
  void Send(const char* method, EncodableMap arguments) {
    answer = {};
    const auto& codec = flutter::StandardMethodCodec::GetInstance();
    const auto message = codec.EncodeMethodCall(flutter::MethodCall<EncodableValue>(method,
        std::make_unique<EncodableValue>(std::move(arguments))));
    engine.messenger()->handler(message->data(), message->size(), [this](const uint8_t* reply, size_t size) {
      flutter::MethodResultFunctions<EncodableValue> result(
          [this](const EncodableValue* value) {
            answer.received = true;
            if (const auto* text = value ? std::get_if<std::string>(value) : nullptr) token = *text;
          },
          [this](const std::string& code, const std::string&, const EncodableValue* details) {
            answer.received = true;
            answer.code = code;
            const auto* map = details ? std::get_if<EncodableMap>(details) : nullptr;
            if (!map) return;
            if (const auto stage = map->find(EncodableValue("stage")); stage != map->end())
              answer.stage = std::get<std::string>(stage->second);
            if (const auto error = map->find(EncodableValue("windows_error")); error != map->end())
              answer.windows_error = error->second.LongValue();
          }, nullptr);
      flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(reply, size, &result);
    });
  }
  const Answer& Wait() {
    for (int waited = 0; waited < 10000 && !answer.received; waited += 10) {
      Sleep(10);
      channel->ProcessCompletions();
    }
    return answer;
  }
};

void Junction(const fs::path& link, const fs::path& target) {
  struct Header { DWORD tag; WORD length, reserved, substitute, substitute_size, print, print_size; };
  fs::create_directory(link);
  const std::wstring substitute = L"\\??\\" + target.wstring(), print = target.wstring();
  std::vector<BYTE> storage(sizeof(Header) + (substitute.size() + print.size() + 2) * sizeof(wchar_t));
  const WORD first = static_cast<WORD>(substitute.size() * sizeof(wchar_t));
  const WORD second = static_cast<WORD>(print.size() * sizeof(wchar_t));
  const Header header{IO_REPARSE_TAG_MOUNT_POINT, static_cast<WORD>(storage.size() - 8), 0,
                      0, first, static_cast<WORD>(first + sizeof(wchar_t)), second};
  std::memcpy(storage.data(), &header, sizeof(header));
  std::memcpy(storage.data() + sizeof(header), substitute.c_str(), first);
  std::memcpy(storage.data() + sizeof(header) + first + sizeof(wchar_t), print.c_str(), second);
  HANDLE handle = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  DWORD returned = 0;
  const bool set = handle != INVALID_HANDLE_VALUE && DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT,
      storage.data(), static_cast<DWORD>(storage.size()), nullptr, 0, &returned, nullptr);
  if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
  if (!set) throw std::runtime_error("junction fixture");
}
void PortableCopy(const fs::path& folder) {
  fs::create_directories(folder);
  { std::ofstream(folder / L"fuzevpn.portable", std::ios::binary) << "FuzeVPN portable v1\n"; }
  executable = folder / L"fuzevpn_windows.exe";
  fs::copy_file(fuzevpn_update::CurrentExecutable(), executable);
}
size_t Generations() {
  std::error_code none;
  size_t count = 0;
  for (const auto& entry : fs::directory_iterator(profile / L"FuzeVPN-Updates", none)) { (void)entry; ++count; }
  return count;
}

// FuzeVPN is quit while Windows works for the update.
void RunQuitCases() {
  for (Uninterrupted* work : {&network, &certificates}) {
    const std::string name = work == &network ? "download" : "verification";
    work->Reset(true);
    Client client;
    client.Prepare("installer");
    for (int waited = 0; waited < 5000 && !work->entered; waited += 10) Sleep(10);
    Check(work->entered, "the " + name + " has started");
    const ULONGLONG started = GetTickCount64();
    client.channel.reset();
    const ULONGLONG elapsed = GetTickCount64() - started;
    Check(elapsed < 1000, "AUDIT8516-312: Quit waits for the " + name + ", " + std::to_string(elapsed) + " ms");
    Check(client.answer.code == "update_cancelled", "the interface is answered, " + client.answer.Text());
    Check(!UpdateChannel::FinishStoppedWork(100), "the end of the process waits for a limited time");
    work->released = true;
    work->enabled = false;
    Check(UpdateChannel::FinishStoppedWork() && Generations() == 0,
          "AUDIT8516-312: the files of the cancelled " + name + " stay on the disk");
  }
}

// This program, started by the channel as the helper of a portable update. Like
// the real one, it refuses with the same error in the pipe and at its end.
int RefuseUpdate(int count, wchar_t** arguments) {
  const DWORD error = ERROR_DISK_FULL;
  for (int i = 2; i + 1 < count; ++i) {
    if (wcscmp(arguments[i], L"--ready-handle")) continue;
    const auto pipe = reinterpret_cast<HANDLE>(wcstoull(arguments[i + 1], nullptr, 10));
    DWORD written = 0;
    WriteFile(pipe, &error, sizeof(error), &written, nullptr);
  }
  return static_cast<int>(error);
}
void RunRefusedInstallation(const fs::path& folder) {
  PortableCopy(folder);
  fs::copy_file(executable, folder / L"fuzevpn-update.exe");
  // The channel sees either the answer or the end of the helper first.
  for (int attempt = 0; attempt < 3; ++attempt) {
    Client client;
    client.Prepare("portable");
    client.Wait();
    client.Install();
    client.Wait();
    Check(client.answer.code == "update_install_failed" && client.answer.stage == "portable_ready" &&
              client.answer.windows_error == ERROR_DISK_FULL,
          "the reason why the helper refuses is lost, " + client.answer.Text() + " " +
              std::to_string(client.answer.windows_error));
  }
}
}  // namespace channel_fixture

int wmain(int count, wchar_t** arguments) {
  using namespace channel_fixture;
  if (count > 1 && !wcscmp(arguments[1], L"--apply-portable")) return RefuseUpdate(count, arguments);
  std::error_code ignored;
  std::wstring temporary(32768, L'\0');
  temporary.resize(GetLongPathNameW(fs::temp_directory_path().c_str(), temporary.data(),
                                    static_cast<DWORD>(temporary.size())));
  const fs::path root = fs::path(temporary) / (L"fuzevpn-channel-" + std::to_wstring(GetCurrentProcessId()));
  try {
    fs::create_directory(root);
    const auto local = root / L"Local";
    fs::create_directory(local);
    profile = local;
    executable = fuzevpn_update::CurrentExecutable();
    {
      Client client;
      client.Prepare("installer");
      client.Wait();
      Check(client.answer.code.empty() && client.answer.received, "an ordinary update is prepared, " + client.answer.Text());
    }
    RunQuitCases();

    // The profile was moved to another disk.
    const auto disk = root / L"Disk", link = root / L"Link";
    fs::create_directories(disk / L"Local");
    Junction(link, disk);
    profile = link / L"Local";
    {
      Client client;
      client.Prepare("installer");
      client.Wait();
      Check(client.answer.code.empty() && client.answer.received,
            "AUDIT8516-311: no update when a junction moved the profile, " + client.answer.Text());
    }
    mount = link; mounted = disk;
    for (const bool portable : {false, true}) {
      mode = portable ? fuzevpn_distribution::Mode::portable : fuzevpn_distribution::Mode::installed;
      if (portable) PortableCopy(root / L"Mounted" / L"FuzeVPN");
      Client client;
      client.Prepare(portable ? "portable" : "installer");
      client.Wait();
      Check(client.answer.code == (portable ? "update_portable_manual" : "update_installer_manual") &&
            client.answer.stage == "staging_create" && client.answer.windows_error == ERROR_REPARSE_POINT_ENCOUNTERED,
            "AUDIT8516-311: the disk is blamed for a profile on a mounted volume, " + client.answer.Text());
    }
    mount.clear(); mounted.clear();
    profile = local;

    mode = fuzevpn_distribution::Mode::portable;
    PortableCopy(root / L"Copy" / L"FuzeVPN");
    {
      // Left by an update that Windows interrupted three days ago.
      const auto old = local / L"FuzeVPN-Updates" / std::wstring(32, L'a');
      fs::create_directories(old / L"portable" / L"data");
      { std::ofstream(old / L"portable" / L"data" / L"app.so", std::ios::binary) << "extracted"; }
      { std::ofstream(old / L"FuzeVPN-Portable.zip", std::ios::binary) << "archive"; }
      HANDLE handle = CreateFileW(old.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      ULARGE_INTEGER time{};
      FILETIME created{};
      GetSystemTimeAsFileTime(&created);
      time.LowPart = created.dwLowDateTime; time.HighPart = created.dwHighDateTime;
      time.QuadPart -= 72ull * 60 * 60 * 10000000;
      created = {time.LowPart, time.HighPart};
      SetFileTime(handle, &created, nullptr, nullptr);
      CloseHandle(handle);
      Client client;
      client.Prepare("portable");
      client.Wait();
      Check(client.answer.code.empty() && client.answer.received, "a portable update is prepared, " + client.answer.Text());
      Check(!fs::exists(old), "AUDIT151-8: the files an interrupted update had extracted are never removed");
      size_t extracted = 0, archives = 0;
      for (const auto& entry : fs::recursive_directory_iterator(local / L"FuzeVPN-Updates")) {
        extracted += entry.path().filename() == L"app.so" && entry.path().native().find(old.native()) != 0;
        archives += entry.path().filename() == L"FuzeVPN-Portable.zip" && entry.path().parent_path() != old;
      }
      Check(archives == 1, "the verified archive is kept for the installation");
      Check(extracted == 0, "AUDIT151-8: the verified files stay on the disk until FuzeVPN closes");
    }
    // Refused before the download, therefore before the VPN is stopped.
    const auto refused = [&](const std::string& reason) {
      downloads = 0;
      Client client;
      client.Prepare("portable");
      client.Wait();
      Check(client.answer.code == "update_portable_manual" && client.answer.stage == "environment" && downloads == 0,
            reason + ", " + client.answer.Text() + ", downloads " + std::to_string(downloads));
    };
    elevated = true;
    refused("AUDIT151-6: an update that an administrator copy cannot install is downloaded");
    elevated = false;
    const auto deep = root / std::wstring(160 - root.native().size() - 1, L'd');
    PortableCopy(deep / L"FuzeVPN");
    refused("AUDIT8516-308: an update that its folder is too deep for is downloaded");
    RunRefusedInstallation(root / L"Refused" / L"FuzeVPN");
  } catch (const std::exception& error) {
    Check(false, error.what());
  }
  fs::remove(root / L"Link", ignored);
  fs::remove_all(root, ignored);
  if (failures == 0) std::cout << "PASS: update channel, from the request to Quit\n";
  return failures == 0 ? 0 : 1;
}
