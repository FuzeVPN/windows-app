// SPDX-License-Identifier: MPL-2.0
// Portable-update ZIP reader (portable_update.cpp: ExtractArchive), including
// the bundled miniz inflater. The production entry point takes a pinned file
// and its expected SHA-256, so each input is written to a private scratch
// directory, hashed, pinned and extracted into a fresh empty directory.
//
// Scratch location: a new fuzevpn-zip-fuzz-<pid>-<tick> directory below
// %FUZEVPN_FUZZ_WORKDIR% if set (CTest and run-fuzzers.ps1 point it at
// <build>/scratch), otherwise below %TEMP%. Nothing outside such directories is
// written or deleted; stale ones left by crashed runs are removed at start-up.
#include "portable_update.h"

#include <bcrypt.h>

#include <filesystem>
#include <iterator>
#include <string>
#include <system_error>

#include "fuzz_support.h"

namespace {
namespace fs = std::filesystem;
using fuzevpn_update::Failure;

fs::path g_root;
unsigned long long g_iteration = 0;

std::string Sha256(const uint8_t* data, size_t size) {
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_HASH_HANDLE hash = nullptr;
  DWORD object_size = 0, actual = 0;
  std::vector<UCHAR> digest(32);
  bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
            BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_size),
                              sizeof(object_size), &actual, 0) == 0;
  std::vector<UCHAR> object(ok ? object_size : 0);
  ok = ok && BCryptCreateHash(algorithm, &hash, object.data(), object_size, nullptr, 0, 0) == 0 &&
       BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) == 0 &&
       BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0;
  if (hash) BCryptDestroyHash(hash);
  if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
  FUZEVPN_FUZZ_CHECK(ok, "harness SHA-256 failed");
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  for (UCHAR byte : digest) {
    result += hex[byte >> 4];
    result += hex[byte & 15];
  }
  return result;
}

bool WriteFileBytes(const fs::path& path, const uint8_t* data, size_t size) {
  HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return false;
  DWORD written = 0;
  const bool ok = WriteFile(file, data, static_cast<DWORD>(size), &written, nullptr) && written == size;
  CloseHandle(file);
  return ok;
}

void RemoveTree(const fs::path& path) {
  std::error_code error;
  fs::remove_all(path, error);
}

// Every extracted item must stay below the destination, be a plain file or
// directory (no reparse point), and the total must respect the limits.
void CheckExtractedTree(const fs::path& destination) {
  std::error_code error;
  uint64_t total = 0;
  size_t files = 0;
  for (fs::recursive_directory_iterator it(destination, fs::directory_options::none, error), end;
       !error && it != end; it.increment(error)) {
    const auto attributes = GetFileAttributesW(it->path().c_str());
    FUZEVPN_FUZZ_CHECK(attributes != INVALID_FILE_ATTRIBUTES &&
                           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                       "extraction created a reparse point");
    const auto relative = it->path().lexically_relative(destination);
    FUZEVPN_FUZZ_CHECK(!relative.empty() && *relative.begin() != L"..",
                       "extraction wrote outside the destination");
    FUZEVPN_FUZZ_CHECK(it.depth() <= 16, "extraction exceeded the directory depth budget");
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      ++files;
      total += static_cast<uint64_t>(it->file_size(error));
    }
  }
  FUZEVPN_FUZZ_CHECK(!error, "extracted tree could not be enumerated");
  FUZEVPN_FUZZ_CHECK(files <= fuzevpn_portable_update::kMaximumArchiveEntries,
                     "extraction exceeded the entry budget");
  FUZEVPN_FUZZ_CHECK(total <= fuzevpn_portable_update::kMaximumExpandedBytes,
                     "extraction exceeded the expansion budget");
}

bool EmptyDirectory(const fs::path& path) {
  std::error_code error;
  return fs::is_empty(path, error) && !error;
}

// PinnedFile compares every ancestor with its FILE_NAME_NORMALIZED final path,
// so the scratch base must be spelled exactly as Windows reports it: no 8.3
// short names (GitHub runners set TEMP=C:\Users\RUNNER~1\...), no relative
// or redundant components, no case differences.
fs::path NormalizedDirectory(const fs::path& path) {
  HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  FUZEVPN_FUZZ_CHECK(handle != INVALID_HANDLE_VALUE, "cannot open the scratch base directory");
  std::wstring final_path(32768, L'\0');
  const DWORD length = GetFinalPathNameByHandleW(handle, final_path.data(), static_cast<DWORD>(final_path.size()),
                                                 FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  CloseHandle(handle);
  FUZEVPN_FUZZ_CHECK(length > 0 && length < final_path.size(), "cannot normalize the scratch base directory");
  final_path.resize(length);
  FUZEVPN_FUZZ_CHECK(final_path.rfind(L"\\\\?\\UNC\\", 0) != 0,
                     "the scratch base must be on a local volume, not a network share");
  if (final_path.rfind(L"\\\\?\\", 0) == 0) final_path.erase(0, 4);
  return fs::path(final_path);
}

std::wstring EnvironmentValue(const wchar_t* name) {
  std::wstring value(GetEnvironmentVariableW(name, nullptr, 0), L'\0');
  if (value.empty()) return {};
  const DWORD length = GetEnvironmentVariableW(name, value.data(), static_cast<DWORD>(value.size()));
  if (length == 0 || length >= value.size()) return {};
  value.resize(length);
  return value;
}

constexpr wchar_t kScratchPrefix[] = L"fuzevpn-zip-fuzz-";

// libFuzzer leaves through abort()/TerminateProcess on a finding, a timeout or
// the RSS limit, which skips the atexit cleanup. Remove scratch trees of this
// harness whose owning process no longer exists. A tree is only removed when
// its name is exactly fuzevpn-zip-fuzz-<pid>-<tick> and OpenProcess reports
// that <pid> does not exist; anything else (running process, access denied,
// reused PID, other names) is left alone.
void RemoveStaleScratch(const fs::path& base) {
  std::error_code error;
  for (fs::directory_iterator it(base, error), end; !error && it != end; it.increment(error)) {
    const std::wstring name = it->path().filename().wstring();
    if (name.rfind(kScratchPrefix, 0) != 0) continue;
    const std::wstring suffix = name.substr(std::size(kScratchPrefix) - 1);
    const size_t dash = suffix.find(L'-');
    if (dash == 0 || dash == std::wstring::npos || dash + 1 == suffix.size() ||
        suffix.find_first_not_of(L"0123456789-") != std::wstring::npos ||
        suffix.find(L'-', dash + 1) != std::wstring::npos || dash > 10) {
      continue;
    }
    const unsigned long long pid = std::stoull(suffix.substr(0, dash));
    if (pid == GetCurrentProcessId() || pid > 0xffffffffull) continue;
    const DWORD attributes = GetFileAttributesW(it->path().c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      continue;
    }
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (process) {
      CloseHandle(process);
      continue;
    }
    if (GetLastError() == ERROR_INVALID_PARAMETER) RemoveTree(it->path());
  }
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  fs::path base = EnvironmentValue(L"FUZEVPN_FUZZ_WORKDIR");
  if (base.empty()) {
    wchar_t temp[MAX_PATH + 1] = {};
    const DWORD temp_length = GetTempPathW(MAX_PATH + 1, temp);
    FUZEVPN_FUZZ_CHECK(temp_length > 0 && temp_length <= MAX_PATH, "no temporary directory");
    base = temp;
  }
  std::error_code error;
  base = fs::absolute(base, error);
  FUZEVPN_FUZZ_CHECK(!error && base.is_absolute(), "scratch base is not absolute");
  fs::create_directories(base, error);
  base = NormalizedDirectory(base);
  RemoveStaleScratch(base);
  g_root = base / (kScratchPrefix + std::to_wstring(GetCurrentProcessId()) + L"-" +
                   std::to_wstring(GetTickCount64()));
  FUZEVPN_FUZZ_CHECK(fs::create_directory(g_root, error) && !error,
                     "cannot create a fresh scratch directory");
  // Fail early (and clearly) if the environment cannot pin a file at all:
  // that is a harness setup problem, not a parser finding.
  const auto probe = g_root / L"pin-probe.bin";
  const uint8_t byte = 0;
  FUZEVPN_FUZZ_CHECK(WriteFileBytes(probe, &byte, 1), "cannot write into the scratch directory");
  {
    fuzevpn_update::PinnedFile file;
    FUZEVPN_FUZZ_CHECK(file.Open(probe, true),
                       "PinnedFile rejects the scratch directory; set FUZEVPN_FUZZ_WORKDIR to a local, "
                       "non-reparse directory owned by the current user");
  }
  DeleteFileW(probe.c_str());
  std::atexit([] { RemoveTree(g_root); });
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 4 * 1024 * 1024) return 0;
  const auto case_root = g_root / std::to_wstring(++g_iteration);
  std::error_code error;
  FUZEVPN_FUZZ_CHECK(fs::create_directory(case_root, error) && !error, "cannot create case directory");
  const auto archive_path = case_root / L"archive.zip";
  const auto destination = case_root / L"output";
  FUZEVPN_FUZZ_CHECK(WriteFileBytes(archive_path, data, size) && fs::create_directory(destination, error),
                     "cannot stage the archive");
  {
    fuzevpn_update::PinnedFile archive;
    FUZEVPN_FUZZ_CHECK(archive.Open(archive_path, true), "cannot pin the staged archive");
    // A wrong expected hash must stop before any parsing or write. Checked on
    // a deterministic eighth of the inputs to keep the harness fast.
    Failure failure;
    if (size % 8 == 0) {
      FUZEVPN_FUZZ_CHECK(!fuzevpn_portable_update::ExtractArchive(archive, std::string(64, '0'), destination,
                                                                  &failure) &&
                             failure.code == "update_hash_mismatch" && EmptyDirectory(destination),
                         "archive processed despite a hash mismatch");
      failure = {};
    }
    const bool extracted =
        fuzevpn_portable_update::ExtractArchive(archive, Sha256(data, size), destination, &failure);
    if (extracted) {
      FUZEVPN_FUZZ_CHECK(failure.code.empty(), "successful extraction reported a failure code");
    } else {
      FUZEVPN_FUZZ_CHECK(!failure.code.empty() && !failure.stage.empty(),
                         "rejected archive without a stable failure code");
    }
    // Partial output of a rejected archive is discarded by the caller
    // (RemoveStaging); it must still be confined to the destination.
    CheckExtractedTree(destination);
  }
  RemoveTree(case_root);
  return 0;
}
