// SPDX-License-Identifier: MPL-2.0
#include "portable_update.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <sddl.h>
#include <shellapi.h>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

// AUDIT151-5: the updater's own PrivateCandidate. Its entry point is renamed
// and never called; no dialog and no distribution lookup can run.
#include "distribution_mode.h"
#include "elevated_dll_search.h"
#include "installation_security.h"
#include "runtime_architecture.h"
namespace fuzevpn_fixture {
inline HRESULT WINAPI NoDialog(const TASKDIALOGCONFIG*, int*, int*, BOOL*) { return S_OK; }
}  // namespace fuzevpn_fixture
#define TaskDialogIndirect fuzevpn_fixture::NoDialog
#include "native_dialog_localization.h"
#undef TaskDialogIndirect
namespace fuzevpn_distribution { Mode CurrentMode() { return Mode::unavailable; } }
namespace fuzevpn_update_main {
#define wWinMain FixtureUpdateMain
#include "../runner/update_main.cpp"
#undef wWinMain
}  // namespace fuzevpn_update_main

namespace {
using Bytes = std::vector<BYTE>;
using fuzevpn_update::Failure;
void Require(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}
void U16(Bytes* bytes, unsigned value) {
  bytes->push_back(static_cast<BYTE>(value));
  bytes->push_back(static_cast<BYTE>(value >> 8));
}
void U32(Bytes* bytes, uint32_t value) {
  U16(bytes, value & 0xffff); U16(bytes, value >> 16);
}
void Put32(Bytes* bytes, size_t offset, uint32_t value) {
  Require(offset + 4 <= bytes->size(), "fixture patch overflow");
  for (unsigned i = 0; i < 4; ++i) (*bytes)[offset + i] = static_cast<BYTE>(value >> (i * 8));
}
uint32_t Crc(const std::string& text) {
  uint32_t crc = 0xffffffffu;
  for (unsigned char byte : text) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
  }
  return crc ^ 0xffffffffu;
}
std::string Hash(const Bytes& bytes) {
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_HASH_HANDLE hash = nullptr;
  DWORD object_size = 0, actual = 0;
  Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0,
          "fixture hash algorithm failed");
  Require(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_size),
          sizeof(object_size), &actual, 0) == 0, "fixture hash object failed");
  Bytes object(object_size), digest(32);
  Require(BCryptCreateHash(algorithm, &hash, object.data(), object_size, nullptr, 0, 0) == 0 &&
      BCryptHashData(hash, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()), 0) == 0 &&
      BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0, "fixture hash failed");
  BCryptDestroyHash(hash); BCryptCloseAlgorithmProvider(algorithm, 0);
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  for (BYTE byte : digest) { result += hex[byte >> 4]; result += hex[byte & 15]; }
  return result;
}
void Write(const std::filesystem::path& path, const Bytes& bytes) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  Require(static_cast<bool>(stream), "fixture file open failed");
  stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  Require(static_cast<bool>(stream), "fixture file write failed");
}
void WriteText(const std::filesystem::path& path, const std::string& text) {
  Write(path, Bytes(text.begin(), text.end()));
}
std::string ReadText(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
struct Entry {
  std::string name, content = "hello", local_name;
  uint16_t method = 0, flags = 0;
  uint32_t attributes = 0, expanded = 0xffffffffu;
  Bytes extra, compressed;
  bool corrupt_crc = false;
  explicit Entry(std::string value) : name(std::move(value)) {}
};
Bytes Zip(const std::vector<Entry>& entries) {
  Bytes bytes, central;
  for (const auto& entry : entries) {
    const auto offset = static_cast<uint32_t>(bytes.size());
    const auto& local_name = entry.local_name.empty() ? entry.name : entry.local_name;
    const auto compressed = entry.compressed.empty() && entry.method == 0
        ? Bytes(entry.content.begin(), entry.content.end()) : entry.compressed;
    const auto crc = Crc(entry.content) ^ (entry.corrupt_crc ? 1u : 0u);
    const auto expanded = entry.expanded == 0xffffffffu
        ? static_cast<uint32_t>(entry.content.size()) : entry.expanded;
    U32(&bytes, 0x04034b50); U16(&bytes, 20); U16(&bytes, entry.flags); U16(&bytes, entry.method);
    U32(&bytes, 0); U32(&bytes, (entry.flags & 8) ? 0 : crc);
    U32(&bytes, (entry.flags & 8) ? 0 : static_cast<uint32_t>(compressed.size()));
    U32(&bytes, (entry.flags & 8) ? 0 : expanded);
    U16(&bytes, static_cast<unsigned>(local_name.size())); U16(&bytes, static_cast<unsigned>(entry.extra.size()));
    bytes.insert(bytes.end(), local_name.begin(), local_name.end());
    bytes.insert(bytes.end(), entry.extra.begin(), entry.extra.end());
    bytes.insert(bytes.end(), compressed.begin(), compressed.end());
    if (entry.flags & 8) { U32(&bytes, 0x08074b50); U32(&bytes, crc);
      U32(&bytes, static_cast<uint32_t>(compressed.size())); U32(&bytes, expanded); }
    U32(&central, 0x02014b50); U16(&central, 20); U16(&central, 20);
    U16(&central, entry.flags); U16(&central, entry.method); U32(&central, 0);
    U32(&central, crc); U32(&central, static_cast<uint32_t>(compressed.size())); U32(&central, expanded);
    U16(&central, static_cast<unsigned>(entry.name.size())); U16(&central, static_cast<unsigned>(entry.extra.size()));
    U16(&central, 0); U16(&central, 0); U16(&central, 0); U32(&central, entry.attributes); U32(&central, offset);
    central.insert(central.end(), entry.name.begin(), entry.name.end());
    central.insert(central.end(), entry.extra.begin(), entry.extra.end());
  }
  const auto central_offset = static_cast<uint32_t>(bytes.size());
  bytes.insert(bytes.end(), central.begin(), central.end());
  U32(&bytes, 0x06054b50); U16(&bytes, 0); U16(&bytes, 0);
  U16(&bytes, static_cast<unsigned>(entries.size())); U16(&bytes, static_cast<unsigned>(entries.size()));
  U32(&bytes, static_cast<uint32_t>(central.size())); U32(&bytes, central_offset); U16(&bytes, 0);
  return bytes;
}
size_t FindSignature(const Bytes& bytes, uint32_t signature) {
  for (size_t offset = 0; offset + 4 <= bytes.size(); ++offset) {
    const uint32_t candidate = bytes[offset] | static_cast<uint32_t>(bytes[offset + 1]) << 8 |
        static_cast<uint32_t>(bytes[offset + 2]) << 16 | static_cast<uint32_t>(bytes[offset + 3]) << 24;
    if (candidate == signature) return offset;
  }
  throw std::runtime_error("fixture signature missing");
}
class Fixtures {
 public:
  explicit Fixtures(std::filesystem::path root) : root_(std::move(root)) {
    Require(root_.is_absolute() && root_ != root_.root_path(), "unsafe fixture root");
    std::filesystem::create_directories(root_);
    root_ /= L"run-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    Require(!std::filesystem::exists(root_) && std::filesystem::create_directory(root_),
        "test fixture must be fresh and empty");
  }
  bool Extract(const Bytes& bytes, Failure* failure, bool bad_hash = false) {
    current_ = root_ / (L"case-" + std::to_wstring(++index_));
    std::filesystem::create_directory(current_);
    const auto archive = current_ / L"archive.zip";
    output_ = current_ / L"output";
    std::filesystem::create_directory(output_);
    Write(archive, bytes);
    fuzevpn_update::PinnedFile file;
    Require(file.Open(archive, true), "fixture pin failed");
    return fuzevpn_portable_update::ExtractArchive(file, bad_hash ? std::string(64, '0') : Hash(bytes), output_, failure);
  }
  void Reject(const Bytes& bytes, const char* code) {
    Failure failure;
    Require(!Extract(bytes, &failure), "unsafe archive accepted");
    Require(failure.code == code, "unexpected rejection code");
  }
  const std::filesystem::path& output() const { return output_; }
  const std::filesystem::path& root() const { return root_; }
 private:
  std::filesystem::path root_, current_, output_;
  unsigned index_ = 0;
};
void PortableFolder(const std::filesystem::path& root, const std::string& value) {
  std::filesystem::create_directory(root);
  WriteText(root / L"fuzevpn.portable", "FuzeVPN portable v1\n");
  WriteText(root / L"generation.txt", value);
}
BOOL WINAPI NoPersistentAcls(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD flags, LPWSTR, DWORD) {
  *flags = 0;
  return TRUE;
}
BOOL WINAPI ReadOnlyVolume(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD flags, LPWSTR, DWORD) {
  *flags = FILE_PERSISTENT_ACLS | FILE_READ_ONLY_VOLUME;
  return TRUE;
}
void RunPortableLifecycleCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  Failure failure;
  const auto root = fixtures->root() / L"lifecycle";
  std::filesystem::create_directory(root);
  const auto target = root / L"FuzeVPN", candidate = root / L"candidate", backup = root / L"backup";
  PortableFolder(target, "old");
  Require(!IsPortableTarget(target, &failure, NoPersistentAcls) &&
      failure.code == "update_portable_manual", "exFAT should recommend manual extraction");
  Require(!IsPortableTarget(target, &failure, ReadOnlyVolume) &&
      failure.code == "update_portable_target_invalid" && failure.windows_error == ERROR_WRITE_PROTECT,
      "read-only volume should recommend a writable location");
  Require(IsPortableTarget(target, &failure) && failure.code.empty(), "valid target remained unavailable");

  HANDLE cancelled = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  Require(cancelled != nullptr, "cancellation event unavailable");
  // The helper receives a real process handle. The current-process pseudo
  // handle also represents INVALID_HANDLE_VALUE to a multiple-object wait.
  HANDLE running = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
  Require(running != nullptr, "cannot obtain a waitable process handle");
  Require(WaitForPortableParent(running, cancelled, 1) == ERROR_TIMEOUT,
          "frontend that stays open should time out");
  Require(SetEvent(cancelled) && WaitForPortableParent(running, cancelled, 1000) == ERROR_CANCELLED,
          "frontend shutdown failure should cancel handoff");
  CloseHandle(running);
  HANDLE exited = CreateEventW(nullptr, TRUE, TRUE, nullptr);
  Require(exited && WaitForPortableParent(exited, cancelled, 1000) == ERROR_CANCELLED,
          "an abandoned handoff must stay cancelled even if the frontend exits");
  CloseHandle(cancelled);
  Require(WaitForPortableParent(exited, nullptr, 1000) == ERROR_SUCCESS,
          "handoff after cancellation should be retryable");
  CloseHandle(exited);

  // AUDIT-N1: run the updater's actual finalization through the first-frame
  // handshake. The synthetic child is a copy of this test, never the product.
  WriteText(target / L"notes.txt", "personal");
  std::filesystem::create_directory(target / L"personal");
  WriteText(target / L"personal" / L"nested.txt", "nested");
  WriteText(target / L"generation.txt", "modified locally");
  PortableFolder(candidate, "new");
  std::filesystem::copy_file(fuzevpn_update::CurrentExecutable(), candidate / L"fuzevpn_windows.exe");
  Require(ReplaceAndRestart(target, candidate, backup, &failure, 10000), "first frame not acknowledged");
  Require(ReadText(target / L"generation.txt") == "new" && !std::filesystem::exists(candidate) &&
      ReadText(backup / L"notes.txt") == "personal" &&
      ReadText(backup / L"personal" / L"nested.txt") == "nested" &&
      ReadText(backup / L"generation.txt") == "modified locally", "post-restart cleanup lost user files");

  const auto restored = root / L"restored", failed = root / L"failed", saved = root / L"saved";
  PortableFolder(restored, "previous");
  WriteText(restored / L"notes.txt", "personal");
  PortableFolder(failed, "exit-before-frame");
  std::filesystem::copy_file(fuzevpn_update::CurrentExecutable(), failed / L"fuzevpn_windows.exe");
  Require(!ReplaceAndRestart(restored, failed, saved, &failure, 10000) &&
      failure.code == "update_install_failed" && failure.stage == "portable_restart" &&
      failure.windows_error == ERROR_PROCESS_ABORTED &&
      ReadText(restored / L"generation.txt") == "previous" &&
      ReadText(restored / L"notes.txt") == "personal" && !std::filesystem::exists(saved),
      "early process exit failed to restore the previous folder");
}

void AgeDirectory(const std::filesystem::path& directory) {
  HANDLE handle = CreateFileW(directory.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  Require(handle != INVALID_HANDLE_VALUE, "cannot date fixture generation");
  FILETIME old{};
  GetSystemTimeAsFileTime(&old);
  ULARGE_INTEGER time{};
  time.LowPart = old.dwLowDateTime;
  time.HighPart = old.dwHighDateTime;
  time.QuadPart -= 72ull * 60 * 60 * 10000000;
  old = {time.LowPart, time.HighPart};
  const bool changed = SetFileTime(handle, &old, nullptr, nullptr) != FALSE;
  CloseHandle(handle);
  Require(changed, "cannot age fixture generation");
}
void RunPortablePurgeCases(Fixtures* fixtures) {
  const auto root = fixtures->root() / L"purge";
  std::filesystem::create_directory(root);
  const auto stale = root / std::wstring(32, L'a'), active = root / std::wstring(32, L'b');
  const auto fresh = root / std::wstring(32, L'c'), mixed = root / std::wstring(32, L'd');
  for (const auto& directory : {stale, active, fresh, mixed}) {
    std::filesystem::create_directory(directory);
    WriteText(directory / L"fuzevpn-update.exe", "inactive fixture");
    WriteText(directory / L"FuzeVPN-Portable.zip", "archive fixture");
    if (directory != fresh) AgeDirectory(directory);
  }
  WriteText(mixed / L"notes.txt", "personal");
  HANDLE busy = CreateFileW((active / L"fuzevpn-update.exe").c_str(), GENERIC_READ, FILE_SHARE_READ,
      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(busy != INVALID_HANDLE_VALUE, "failed to pin live helper");
  HANDLE reading = CreateFileW((active / L"FuzeVPN-Portable.zip").c_str(), GENERIC_READ, FILE_SHARE_READ,
      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(reading != INVALID_HANDLE_VALUE, "failed to pin live archive");
  fuzevpn_update::PurgeOldPackages(root, false);
  CloseHandle(reading);
  CloseHandle(busy);
  Require(!std::filesystem::exists(stale) && std::filesystem::exists(active / L"fuzevpn-update.exe") &&
      std::filesystem::exists(active / L"FuzeVPN-Portable.zip") &&
      std::filesystem::exists(fresh / L"fuzevpn-update.exe") &&
      std::filesystem::exists(fresh / L"FuzeVPN-Portable.zip") &&
      !std::filesystem::exists(mixed / L"FuzeVPN-Portable.zip") &&
      ReadText(mixed / L"notes.txt") == "personal", "targeted portable cleanup used the wrong generation");
  fuzevpn_update::PurgeOldPackages(root, false);
  Require(!std::filesystem::exists(active), "released helper or archive remained after later purge");
}
// AUDIT8516-310: an update that Windows interrupted leaves its new files
// beside the copy.
void RunOldCandidateCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  const auto root = fixtures->root() / L"candidates";
  std::filesystem::create_directory(root);
  const auto target = root / L"FuzeVPN";
  PortableFolder(target, "old");
  const auto name = [](std::wstring_view prefix, wchar_t digit) { return std::wstring(prefix) + std::wstring(32, digit); };
  const auto leave = [&](const std::wstring& folder, bool closed, bool aged = true) {
    const auto path = root / folder;
    Require(closed ? fuzevpn_update_main::PrivateCandidate(path) : std::filesystem::create_directory(path),
        "candidate fixture");
    std::filesystem::create_directory(path / L"data");
    WriteText(path / L"data" / L"app.so", "partial");
    if (aged) AgeDirectory(path);
    return path;
  };
  const auto first = leave(name(kCandidatePrefix, L'a'), true), second = leave(name(kCandidatePrefix, L'b'), true);
  const auto current = leave(name(kCandidatePrefix, L'c'), true, false);  // of another copy
  // Launched by a person, from its private folder: no helper waits for it.
  const auto used = leave(name(kCandidatePrefix, L'd'), true);
  WriteText(used / L"fuzevpn.portable", "FuzeVPN portable v1\n");
  CompletePortableStart({}, used);
  const auto backup = leave(name(kBackupPrefix, L'a'), true);
  const auto longer = leave(name(kCandidatePrefix, L'a') + L"a", true);
  const auto named = leave(std::wstring(kCandidatePrefix) + L"notes", true);
  RemoveOldCandidates(target);
  Require(!std::filesystem::exists(first) && !std::filesystem::exists(second),
      "AUDIT8516-310: interrupted updates pile up beside the copy");
  for (const auto& kept : {current, used, backup, longer, named, target})
    Require(std::filesystem::exists(kept), "AUDIT8516-310: a folder that is not an old candidate was removed");
  const auto running = leave(name(kCandidatePrefix, L'e'), true);
  RemoveOldCandidates(running);
  Require(std::filesystem::exists(running / L"data" / L"app.so"), "AUDIT8516-310: the copy to update was removed");
}
// AUDIT8516-308: the new files are prepared in a folder with a longer name
// than the copy. The longest folder accepted must hold the longest path.
void RunDeepFolderCases() {
  using namespace fuzevpn_portable_update;
  std::wstring temporary(32768, L'\0');
  temporary.resize(GetLongPathNameW(std::filesystem::temp_directory_path().c_str(), temporary.data(),
      static_cast<DWORD>(temporary.size())));
  const auto root = std::filesystem::path(temporary) / (L"fuzevpn-deep-" + std::to_wstring(GetCurrentProcessId()));
  std::filesystem::create_directory(root);
  struct Cleanup {
    const std::filesystem::path& root;
    ~Cleanup() { std::error_code ignored; std::filesystem::remove_all(root, ignored); }
  } cleanup{root};
  constexpr size_t longest = MAX_PATH - 1 - kMaximumBundlePath - 1 - (kCandidatePrefix.size() + 32) - 1;
  const auto copy = [&](size_t length) {
    const auto parent = root / std::wstring(length - root.native().size() - 1, L'd');
    std::filesystem::create_directory(parent);
    PortableFolder(parent / L"FuzeVPN", "old");
    return parent / L"FuzeVPN";
  };
  Failure failure;
  const auto accepted = copy(longest);
  Require(CanReplaceTarget(accepted, false, &failure) && failure.code.empty(), "a folder that is short enough is refused");
  std::string path = "data/flutter_assets/assets/branding/";
  path += std::string(kMaximumBundlePath - path.size(), 'f');
  const auto bytes = Zip({Entry("FuzeVPN/" + path)});
  Write(root / L"archive.zip", bytes);
  const auto candidate = accepted.parent_path() / (std::wstring(kCandidatePrefix) + std::wstring(32, L'a'));
  Require(fuzevpn_update_main::PrivateCandidate(candidate), "deep candidate");
  {
    fuzevpn_update::PinnedFile archive;
    Require(archive.Open(root / L"archive.zip", true) && ExtractArchive(archive, Hash(bytes), candidate, &failure) &&
        ReadText(candidate / path) == "hello", "AUDIT8516-308: an accepted folder is too deep for the new files");
  }
  Require(!CanReplaceTarget(copy(longest + 1), false, &failure) && failure.code == "update_portable_manual" &&
      failure.stage == "environment" && failure.windows_error == ERROR_FILENAME_EXCED_RANGE,
      "AUDIT8516-308: a folder that is too deep is accepted");
  // AUDIT151-6: the helper refuses these rights, after the download.
  Require(!CanReplaceTarget(accepted, true, &failure) && failure.code == "update_portable_manual" &&
      failure.stage == "environment" && failure.windows_error == ERROR_ACCESS_DENIED,
      "AUDIT151-6: a copy started as administrator is accepted");
}
void RunCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  Failure failure;
  auto good = Zip({Entry("FuzeVPN/data/example.txt")});
  Require(fixtures->Extract(good, &failure), "stored ZIP rejected");
  Require(ReadText(fixtures->output() / L"data/example.txt") == "hello", "stored output incorrect");
  Entry deflate("FuzeVPN/deflated.txt");
  deflate.method = 8; deflate.compressed = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00};
  Require(fixtures->Extract(Zip({deflate}), &failure), "raw DEFLATE rejected");
  Require(ReadText(fixtures->output() / L"deflated.txt") == "hello", "deflate output incorrect");
  deflate.flags = 8;
  Require(fixtures->Extract(Zip({deflate}), &failure), "data descriptor rejected");
  Require(!fixtures->Extract(good, &failure, true) && failure.code == "update_hash_mismatch" &&
      std::filesystem::is_empty(fixtures->output()), "hash check did not precede extraction");
  for (const char* name : {"../escape.txt", "FuzeVPN/../escape.txt", "FuzeVPN/data/../../escape.txt",
      "FuzeVPN//escape.txt", "FuzeVPN/./escape.txt", "FuzeVPN/C:/escape.txt", "FuzeVPN/CON.txt",
      "FuzeVPN/NUL", "FuzeVPN/LPT1.txt", "FuzeVPN/trailing.", "FuzeVPN/trailing ",
      "FuzeVPN/file.txt:stream", "FuzeVPN/data\\escape.txt", "OtherRoot/file.txt"}) {
    fixtures->Reject(Zip({Entry(name)}), "update_archive_unsafe");
  }
  fixtures->Reject(Zip({Entry("FuzeVPN/a.txt"), Entry("FuzeVPN/A.txt")}), "update_archive_unsafe");
  fixtures->Reject(Zip({Entry("FuzeVPN/data"), Entry("FuzeVPN/data/item.txt")}), "update_archive_unsafe");
  Entry symlink("FuzeVPN/link"); symlink.attributes = 0120777u << 16;
  fixtures->Reject(Zip({symlink}), "update_archive_unsafe");
  symlink.attributes = FILE_ATTRIBUTE_REPARSE_POINT;
  fixtures->Reject(Zip({symlink}), "update_archive_unsafe");
  Entry encrypted("FuzeVPN/file.txt"); encrypted.flags = 1;
  fixtures->Reject(Zip({encrypted}), "update_archive_unsafe");
  Entry unsupported("FuzeVPN/file.txt"); unsupported.method = 12;
  fixtures->Reject(Zip({unsupported}), "update_archive_unsafe");
  Entry alternate("FuzeVPN/file.txt"); alternate.extra = {0x75, 0x70, 0, 0};
  fixtures->Reject(Zip({alternate}), "update_archive_unsafe");
  alternate.extra = {1, 0, 0, 0};
  fixtures->Reject(Zip({alternate}), "update_archive_unsafe");
  Entry mismatch("FuzeVPN/file.txt"); mismatch.local_name = "FuzeVPN/evil.txt";
  fixtures->Reject(Zip({mismatch}), "update_archive_invalid");
  Entry damaged("FuzeVPN/file.txt"); damaged.corrupt_crc = true;
  fixtures->Reject(Zip({damaged}), "update_archive_invalid");
  auto descriptor = Zip({deflate});
  Put32(&descriptor, FindSignature(descriptor, 0x08074b50) + 4, 1);
  fixtures->Reject(descriptor, "update_archive_invalid");
  auto overlap = Zip({Entry("FuzeVPN/a.txt"), Entry("FuzeVPN/b.txt")});
  const auto first_central = FindSignature(overlap, 0x02014b50);
  const size_t second_central = first_central + 46 + std::string("FuzeVPN/a.txt").size();
  Put32(&overlap, second_central + 42, 0);
  fixtures->Reject(overlap, "update_archive_invalid");
  auto trailing = good; trailing.push_back(0);
  fixtures->Reject(trailing, "update_archive_invalid");
  Entry bomb("FuzeVPN/bomb.txt"); bomb.method = 8; bomb.compressed = {3, 0};
  bomb.expanded = static_cast<uint32_t>(kMaximumEntryBytes + 1);
  fixtures->Reject(Zip({bomb}), "update_archive_too_large");
  bomb.expanded = 400000000;
  Entry bomb2 = bomb; bomb2.name = "FuzeVPN/bomb2.txt";
  Entry bomb3 = bomb; bomb3.name = "FuzeVPN/bomb3.txt";
  fixtures->Reject(Zip({bomb, bomb2, bomb3}), "update_archive_too_large");
  std::vector<Entry> many;
  for (unsigned index = 0; index <= kMaximumArchiveEntries; ++index)
    many.emplace_back("FuzeVPN/f-" + std::to_string(index));
  fixtures->Reject(Zip(many), "update_archive_too_large");

  const auto rename_root = fixtures->root() / L"rename";
  std::filesystem::create_directory(rename_root);
  const auto target = rename_root / L"FuzeVPN", candidate = rename_root / L"candidate", backup = rename_root / L"backup";
  PortableFolder(target, "old"); PortableFolder(candidate, "new");
  Require(ReplaceDirectory(target, candidate, backup, &failure), "transaction replacement rejected");
  Require(ReadText(target / L"generation.txt") == "new" && ReadText(backup / L"generation.txt") == "old" &&
      !std::filesystem::exists(candidate), "transaction generations incorrect");
  const auto rollback_root = fixtures->root() / L"rollback";
  std::filesystem::create_directory(rollback_root);
  const auto old = rollback_root / L"FuzeVPN", next = rollback_root / L"candidate", saved = rollback_root / L"backup";
  PortableFolder(old, "old"); PortableFolder(next, "new");
  HANDLE lock = CreateFileW(next.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  Require(lock != INVALID_HANDLE_VALUE, "rollback fixture lock failed");
  const bool replaced = ReplaceDirectory(old, next, saved, &failure);
  CloseHandle(lock);
  Require(!replaced && failure.stage == "portable_replace" && ReadText(old / L"generation.txt") == "old" &&
      ReadText(next / L"generation.txt") == "new" && !std::filesystem::exists(saved), "rollback lost old folder");
  PortableFolder(saved, "unrelated");
  Require(!ReplaceDirectory(old, next, saved, &failure) && failure.code == "update_portable_target_invalid" &&
      ReadText(saved / L"generation.txt") == "unrelated", "existing backup overwritten");
  Require(!RemoveStaging(fixtures->root().root_path()), "volume root deletion accepted");
  Require(RemoveStaging(next) && !std::filesystem::exists(next), "bounded staging removal failed");
}
void RunInventoryCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  // Deliberately inert text fixtures: no PE, ELF, application or helper runs.
  const auto root = fixtures->root() / L"inventory";
  std::filesystem::create_directories(root / L"data/flutter_assets");
  std::filesystem::create_directories(root / L"plugins");
  const std::vector<std::pair<std::string, std::string>> files = {
    {"data/app.so", "synthetic-aot-data"}, {"data/flutter_assets/AssetManifest.bin", "synthetic-assets"},
    {"plugins/frontend.dll", "synthetic-library"}, {"frontend.txt", "synthetic-frontend"}
  };
  const std::string header = "FUZEVPN_PORTABLE_V1\nversion=1.2.3\n" +
      std::string(kInventoryExclusions) + "\n";
  std::string text = header;
  for (const auto& [name, contents] : files) {
    WriteText(root / fuzevpn_update::Wide(name), contents);
    text += "file=" + std::to_string(contents.size()) + "\t" +
        Hash(Bytes(contents.begin(), contents.end())) + "\t" + name + "\n";
  }
  Inventory inventory;
  Failure failure;
  Require(ParseInventory(text, &inventory) && inventory.files.size() == files.size() &&
      inventory.version.text() == "1.2.3", "complete inventory framing rejected");
  Require(VerifyInventoryFiles(root, inventory, &failure), "complete file inventory rejected");
  for (const auto& [name, contents] : files) {
    std::string changed = contents; changed.back() ^= 1;
    WriteText(root / fuzevpn_update::Wide(name), changed);
    Require(!VerifyInventoryFiles(root, inventory, &failure) &&
        failure.code == "update_portable_manifest_invalid", "altered frontend bytes authorized");
    WriteText(root / fuzevpn_update::Wide(name), contents);
  }
  WriteText(root / L"plugins/unlisted.dll", "synthetic-extra-library");
  Require(!VerifyInventoryFiles(root, inventory, &failure), "unlisted plugin authorized");
  Require(DeleteFileW((root / L"plugins/unlisted.dll").c_str()), "extra fixture cleanup");
  Require(DeleteFileW((root / L"frontend.txt").c_str()), "missing-file fixture setup");
  Require(!VerifyInventoryFiles(root, inventory, &failure), "missing inventory file authorized");
  WriteText(root / L"frontend.txt", files.back().second);
  Require(VerifyInventoryFiles(root, inventory, &failure), "restored inventory rejected");
  const std::string hash(64, 'a');
  const auto record = [&](const std::string& size, const std::string& name) {
    return "file=" + size + "\t" + hash + "\t" + name + "\n";
  };
  for (const auto& invalid : {
      std::string("FUZEVPN_PORTABLE_V0\nversion=1.2.3\n") + std::string(kInventoryExclusions) + "\n" + record("1", "file.txt"),
      std::string("FUZEVPN_PORTABLE_V1\nversion=1.2.3\nexclude=data/app.so\n") + record("1", "file.txt"),
      header + record("0", "file.txt"), header + record("01", "file.txt"),
      header + record("536870913", "file.txt"), header + record("1", "../escape"),
      header + record("1", "file.txt") + record("1", "FILE.TXT"),
      header + record("1", "data") + record("1", "data/app.so"),
      header + record("1", "fuzevpn-runtime.exe"), header + record("1", "README-PORTABLE.TXT")}) {
    Require(!ParseInventory(invalid, &inventory), "invalid signed inventory accepted");
  }
  Require(!ParseInventory(text.substr(0, text.size() - 1), &inventory), "missing inventory newline accepted");
  Require(!ParseInventory("\xef\xbb\xbf" + text, &inventory), "inventory BOM accepted");
  Require(!ParseInventory(text + std::string("\0", 1), &inventory), "inventory NUL accepted");
  Require(!ParseInventory(header + record("1", "data/CON.txt"), &inventory), "reserved inventory name accepted");
  std::string too_many = header;
  for (unsigned index = 0; index <= kMaximumArchiveEntries; ++index)
    too_many += record("1", "f-" + std::to_string(index));
  Require(!ParseInventory(too_many, &inventory), "inventory entry bound bypassed");
}
void RunHelperAttemptCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  const auto root = fixtures->root() / L"helper-attempt";
  std::filesystem::create_directory(root);
  const auto source_path = root / L"inert-source.txt";
  const auto destination = root / L"fuzevpn-update.exe";
  WriteText(source_path, "inert helper fixture, never executed");
  fuzevpn_update::PinnedFile source;
  Require(source.Open(source_path, true), "helper source fixture pin failed");
  Failure failure;
  Require(CopyHelperForAttempt(source, destination, &failure), "first helper attempt rejected");
  // A failed launcher leaves its copied file behind. Retry must replace that
  // operation-owned file, including an incomplete previous copy.
  WriteText(destination, "partial previous attempt");
  Require(CopyHelperForAttempt(source, destination, &failure) &&
      ReadText(destination) == ReadText(source_path), "failed launch poisoned helper retry");
  // Model a running image using the same no-delete sharing boundary, without
  // creating any process or executing the inert fixture.
  HANDLE running_image = CreateFileW(destination.c_str(), GENERIC_READ, FILE_SHARE_READ,
      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(running_image != INVALID_HANDLE_VALUE, "running-helper double failed");
  const bool while_running = CopyHelperForAttempt(source, destination, &failure);
  CloseHandle(running_image);
  Require(!while_running && failure.code == "update_busy", "live helper should remain busy");
  Require(CopyHelperForAttempt(source, destination, &failure) &&
      ReadText(destination) == ReadText(source_path), "retry stayed poisoned after helper exit");
  Require(!CopyHelperForAttempt(source, source_path, &failure), "helper copy replaced its source");
}
// AUDIT151-5: this process's token without its own user identifier and its
// Administrators group: what another ordinary account of the PC would have.
class OtherAccount {
 public:
  OtherAccount() {
    HANDLE own = nullptr, restricted = nullptr;
    Require(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &own),
        "own token");
    DWORD size = 0;
    GetTokenInformation(own, TokenUser, nullptr, 0, &size);
    Bytes user(size), administrators(SECURITY_MAX_SID_SIZE);
    DWORD administrators_size = SECURITY_MAX_SID_SIZE;
    if (GetTokenInformation(own, TokenUser, user.data(), size, &size) &&
        CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &administrators_size)) {
      SID_AND_ATTRIBUTES disabled[] = {{reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, 0},
                                       {administrators.data(), 0}};
      if (CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 2, disabled, 0, nullptr, 0, nullptr, &restricted))
        DuplicateTokenEx(restricted, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation,
                         TokenImpersonation, &token_);
    }
    if (restricted) CloseHandle(restricted);
    CloseHandle(own);
    Require(token_ != nullptr, "restricted token");
  }
  ~OtherAccount() { CloseHandle(token_); }
  OtherAccount(const OtherAccount&) = delete;
  OtherAccount& operator=(const OtherAccount&) = delete;
  bool Reads(const std::filesystem::path& folder) const {
    return Opens(folder) && Opens(folder / L"generation.txt") && Opens(folder / L"data" / L"nested.txt");
  }

 private:
  bool Opens(const std::filesystem::path& path) const {
    Require(SetThreadToken(nullptr, token_) != FALSE, "impersonation");
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    SetThreadToken(nullptr, nullptr);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return file != INVALID_HANDLE_VALUE;
  }
  HANDLE token_ = nullptr;
};
std::wstring Access(const std::filesystem::path& path) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  LPWSTR text = nullptr;
  Require(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
      nullptr, nullptr, &descriptor) == ERROR_SUCCESS && ConvertSecurityDescriptorToStringSecurityDescriptorW(
      descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, nullptr), "access list unreadable");
  std::wstring result(text);
  LocalFree(text);
  LocalFree(descriptor);
  // "Auto-inherited" is bookkeeping, not a right: Windows sets it on every list
  // it recomputes, even if the original had been created without it.
  if (result.rfind(L"D:AI", 0) == 0) result.erase(2, 2);
  return result;
}
// Removes the inherited rights, as "disable inheritance" in Explorer does.
void Restrict(const std::filesystem::path& path) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  PACL list = nullptr;
  BOOL present = FALSE, defaulted = FALSE;
  Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
      SDDL_REVISION_1, &descriptor, nullptr) && GetSecurityDescriptorDacl(descriptor, &present, &list, &defaulted) &&
      SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
          PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, list, nullptr) == ERROR_SUCCESS, "restriction");
  LocalFree(descriptor);
}
void Fill(const std::filesystem::path& root, const std::string& value) {
  WriteText(root / L"fuzevpn.portable", "FuzeVPN portable v1\n");
  WriteText(root / L"generation.txt", value);
  std::filesystem::create_directory(root / L"data");
  WriteText(root / L"data" / L"nested.txt", value);
}
// The accounts that used a portable copy still can after its update.
void RunSharedFolderCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  const OtherAccount other;
  // As on a data volume: authenticated users may change what the folder holds.
  const auto shared = fixtures->root() / L"shared";
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)", SDDL_REVISION_1, &descriptor, nullptr),
      "shared descriptor");
  SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
  const bool created = CreateDirectoryW(shared.c_str(), &security) != FALSE;
  LocalFree(descriptor);
  Require(created, "shared folder");
  Failure failure;
  const auto backup_name = [](char digit) { return fuzevpn_update::Wide(".FuzeVPN-backup-" + std::string(32, digit)); };
  const auto place = [&](const wchar_t* name) {
    std::filesystem::create_directory(shared / name);
    return shared / name / L"FuzeVPN";
  };
  const auto update = [&](const std::filesystem::path& target, char digit) {
    const auto candidate = target.parent_path() / L"candidate";
    Require(fuzevpn_update_main::PrivateCandidate(candidate), "private candidate");
    Fill(candidate, "new");
    Require(!other.Reads(candidate), "the candidate must stay private until the replacement");
    Require(ReplaceDirectory(target, candidate, target.parent_path() / backup_name(digit), &failure) &&
        ReadText(target / L"generation.txt") == "new", "replacement");
  };

  const auto ordinary = place(L"ordinary");
  std::filesystem::create_directory(ordinary);
  Fill(ordinary, "old");
  Require(other.Reads(ordinary), "another account reads the copy before the update");
  auto before = Access(ordinary);
  auto before_file = Access(ordinary / L"data" / L"nested.txt");
  update(ordinary, 'a');
  Require(other.Reads(ordinary), "AUDIT151-5: another account lost the copy after a portable update");
  Require(Access(ordinary) == before && Access(ordinary / L"data" / L"nested.txt") == before_file,
      "AUDIT151-5: the updated copy has other rights than the previous one");

  const auto restricted = place(L"restricted");
  std::filesystem::create_directory(restricted);
  Fill(restricted, "old");
  Restrict(restricted);
  before = Access(restricted);
  Require(!other.Reads(restricted), "restricted fixture");
  update(restricted, 'a');
  Require(!other.Reads(restricted) && Access(restricted) == before,
      "AUDIT151-5: an update opened a folder its owner had restricted");

  // A copy already closed by an older helper: its own list is not a reference.
  const auto close = [&](const std::filesystem::path& target) {
    Require(fuzevpn_update_main::PrivateCandidate(target), "closed fixture");
    Fill(target, "closed");
    Require(!other.Reads(target), "closed fixture is open");
  };
  const auto closed = place(L"closed");
  close(closed);
  update(closed, 'a');
  Require(other.Reads(closed), "AUDIT151-5: a copy closed by an earlier update stays closed");
  // The new interface, restarted by such a helper, repairs its own folder.
  const auto restarted = place(L"restarted");
  close(restarted);
  Require(RepairUpdatedFolderAccess(restarted) && other.Reads(restarted) &&
      ReadText(restarted / L"generation.txt") == "closed", "AUDIT151-5: the running copy stays closed");
  before = Access(restarted);
  Require(RepairUpdatedFolderAccess(restarted) && Access(restarted) == before, "a repaired copy changed again");
  Require(RepairUpdatedFolderAccess(restricted) && !other.Reads(restricted),
      "AUDIT151-5: the repair opened a folder its owner had restricted");
  // The backup kept by that helper still has the owner's restriction.
  const auto known = place(L"known");
  close(known);
  const auto kept = known.parent_path() / backup_name('b');
  std::filesystem::create_directory(kept);
  Fill(kept, "old");
  Restrict(kept);
  Require(RepairUpdatedFolderAccess(known) && !other.Reads(known) && Access(known) == Access(kept),
      "AUDIT151-5: the repair ignored the original rights kept with the backup");
}
// The portable engine's helper, started from the folder to replace, still
// runs for a moment after the interface has closed.
void RunClosingEngineCases(Fixtures* fixtures) {
  using namespace fuzevpn_portable_update;
  const auto root = fixtures->root() / L"closing-engine";
  std::filesystem::create_directory(root);
  const auto target = root / L"FuzeVPN", candidate = root / L"candidate", backup = root / L"backup";
  PortableFolder(target, "old"); PortableFolder(candidate, "new");
  WriteText(target / L"fuzevpn-runtime.exe", "inert helper fixture, never executed");
  // The sharing of a running image, without any process.
  HANDLE image = CreateFileW((target / L"fuzevpn-runtime.exe").c_str(), GENERIC_READ, FILE_SHARE_READ,
      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(image != INVALID_HANDLE_VALUE, "closing engine fixture");
  std::thread closing([image] { Sleep(7000); CloseHandle(image); });
  Failure failure;
  const bool replaced = ReplaceDirectory(target, candidate, backup, &failure);
  closing.join();
  Require(replaced && ReadText(target / L"generation.txt") == "new" &&
      ReadText(backup / L"generation.txt") == "old",
      "AUDIT151-7: the update gives up while the portable engine is still closing");
}
BOOL WINAPI FullDisk(HANDLE, LPCVOID, DWORD, LPDWORD written, LPOVERLAPPED) {
  *written = 0;
  SetLastError(ERROR_DISK_FULL);
  return FALSE;
}
BOOL WINAPI ShortWrite(HANDLE file, LPCVOID bytes, DWORD size, LPDWORD written, LPOVERLAPPED overlapped) {
  return WriteFile(file, bytes, size - 1, written, overlapped);
}
// A disk that cannot take the files is not a damaged archive.
void RunFullDiskCases(Fixtures* fixtures) {
  const auto root = fixtures->root() / L"full-disk";
  std::filesystem::create_directory(root);
  Entry stored("FuzeVPN/file.txt"), deflated("FuzeVPN/file.txt");
  deflated.method = 8; deflated.compressed = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00};
  unsigned index = 0;
  for (const auto& entry : {stored, deflated}) {
    const auto bytes = Zip({entry});
    const auto archive = root / (std::to_wstring(++index) + L".zip");
    Write(archive, bytes);
    fuzevpn_update::PinnedFile file;
    Require(file.Open(archive, true), "full disk fixture");
    const auto extract = [&](const wchar_t* name, decltype(&WriteFile) write, Failure* failure) {
      const auto output = root / (std::to_wstring(index) + name);
      std::filesystem::create_directory(output);
      return fuzevpn_portable_update::ExtractArchive(file, Hash(bytes), output, failure, write);
    };
    Failure failure;
    Require(extract(L"-ok", WriteFile, &failure), "the same archive is extracted when the disk has room");
    Require(!extract(L"-full", FullDisk, &failure) && failure.code == "update_archive_extract_failed" &&
        failure.windows_error == ERROR_DISK_FULL, "AUDIT151-9: a full disk is reported as a damaged archive");
    Require(!extract(L"-short", ShortWrite, &failure) && failure.code == "update_archive_extract_failed" &&
        failure.windows_error == ERROR_WRITE_FAULT, "AUDIT151-9: a short write is reported as a damaged archive");
  }
}
}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc == 2 && std::string_view(argv[1]).rfind("--fuzevpn-portable-ready=", 0) == 0) {
      if (ReadText(L"generation.txt") != "new") return 2;
      if (!fuzevpn_portable_update::SignalPortableFirstFrame(argv[1])) return 3;
      Sleep(500); // Remain alive while the parent consumes the acknowledgement.
      return 0;
    }
    if (argc == 5 && std::string(argv[1]) == "--verify-archive") {
      // ZIP integrity/extraction is architecture-independent. Release PE/AOT
      // architecture, signature and manifest audits remain separate checks.
      const auto archive_path = std::filesystem::absolute(argv[2]).lexically_normal();
      const auto output = std::filesystem::absolute(argv[4]).lexically_normal();
      Require(!std::filesystem::exists(output), "release fixture must not already exist");
      std::filesystem::create_directories(output);
      fuzevpn_update::PinnedFile archive;
      Require(archive.Open(archive_path, true), "release archive pin failed");
      Failure failure;
      if (!fuzevpn_portable_update::ExtractArchive(archive, argv[3], output, &failure)) {
        std::cerr << "ZIP verification failed: " << failure.code << " stage=" << failure.stage << '\n';
        return 1;
      }
      std::cout << "Portable ZIP hash and safe extraction verified without execution\n";
      return 0;
    }
    if (argc == 7 && std::string(argv[1]) == "--verify-package") {
      // Read-only release verification plus extraction into a fresh test folder.
      // Neither updater helper nor application nor VPN engine is executed.
      const auto archive_path = std::filesystem::absolute(argv[2]).lexically_normal();
      const auto publisher_path = std::filesystem::absolute(argv[4]).lexically_normal();
      const auto output = std::filesystem::absolute(argv[6]).lexically_normal();
      Require(!std::filesystem::exists(output), "release fixture must not already exist");
      std::filesystem::create_directories(output);
      fuzevpn_update::PinnedFile archive, publisher;
      Require(archive.Open(archive_path, true) && publisher.Open(publisher_path, true), "release file pin failed");
      std::vector<BYTE> subject;
      Require(fuzevpn_update::TrustedPublisher(publisher, &subject), "expected GUI publisher untrusted");
      fuzevpn_update::Version version;
      Require(fuzevpn_update::ParseVersion(argv[5], &version), "target version invalid");
      Failure failure;
      if (!fuzevpn_portable_update::ExtractArchive(archive, argv[3], output, &failure) ||
          !fuzevpn_portable_update::ValidateBundle(output, version, subject, &failure)) {
        std::cerr << "Release verification failed: " << failure.code << " stage=" << failure.stage << '\n';
        return 1;
      }
      std::cout << "Portable ZIP hash, extraction, architecture, signatures, publisher and manifest verified without execution\n";
      return 0;
    }
    Require(argc == 2, "provide fresh absolute test fixture directory");
    Fixtures fixtures(std::filesystem::absolute(argv[1]).lexically_normal());
    RunCases(&fixtures);
    RunInventoryCases(&fixtures);
    RunHelperAttemptCases(&fixtures);
    RunPortableLifecycleCases(&fixtures);
    RunPortablePurgeCases(&fixtures);
    RunOldCandidateCases(&fixtures);
    RunDeepFolderCases();
    RunSharedFolderCases(&fixtures);
    RunFullDiskCases(&fixtures);
    RunClosingEngineCases(&fixtures);
    std::cout << "Portable ZIP, inventory, retries, delayed cleanup, AUDIT-N1 and early-exit rollback passed\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "Portable update tests failed: " << error.what() << '\n';
    return 1;
  }
}
