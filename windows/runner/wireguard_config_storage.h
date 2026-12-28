// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_WIREGUARD_CONFIG_STORAGE_H_
#define RUNNER_WIREGUARD_CONFIG_STORAGE_H_
#include "installation_security.h"

#include <iterator>

namespace fuzevpn_installation {
// A WireGuard configuration contains the device's private key. Overwrite it
// with zeros before unlinking it so that the deleted file does not leave the
// key in its former MFT record or clusters (best effort: copy-on-write media
// may still remap the blocks). Only a plain, single-link file is overwritten.
// Readers that share write and delete access (scanners, indexers) do not block
// the overwrite. With require_overwrite, a plain file that could not be opened
// or fully overwritten is left in place (false) so that the caller can retry
// the overwrite; otherwise the unlink is attempted in every case. Returns true
// once the file is gone.
inline bool ScrubAndDeleteWireGuardConfiguration(const std::filesystem::path& path,
                                                 bool require_overwrite = false) {
  HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
  bool overwrite_incomplete = false;
  if (file == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return true;
    overwrite_incomplete = true;
  } else {
    BY_HANDLE_FILE_INFORMATION information{};
    const bool described = GetFileInformationByHandle(file, &information) != FALSE;
    overwrite_incomplete = !described;
    if (described &&
        (information.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        information.nNumberOfLinks == 1 && information.nFileSizeHigh == 0 &&
        information.nFileSizeLow <= 1024 * 1024) {
      static constexpr char kZeros[4096] = {};
      DWORD remaining = information.nFileSizeLow;
      while (remaining != 0) {
        const DWORD chunk = remaining < sizeof(kZeros) ? remaining
                                                       : static_cast<DWORD>(sizeof(kZeros));
        DWORD written = 0;
        if (!WriteFile(file, kZeros, chunk, &written, nullptr) || written != chunk) break;
        remaining -= chunk;
      }
      const bool flushed = FlushFileBuffers(file) != FALSE;
      overwrite_incomplete = remaining != 0 || !flushed;
    }
    CloseHandle(file);
  }
  if (require_overwrite && overwrite_incomplete) return false;
  if (DeleteFileW(path.c_str())) return true;
  const DWORD error = GetLastError();
  return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

// Whether the engine that wrote a temporary configuration may still be at work.
// The calls of this process are serialized, so a file under its own identifier
// comes from an earlier one. An identifier reused since the file belongs to
// another process too. An unanswered question spares the file until later.
inline bool TemporaryConfigurationInUse(DWORD writer, const FILETIME& file_created) {
  if (writer == GetCurrentProcessId()) return false;
  const HANDLE process =
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, writer);
  if (process == nullptr) return GetLastError() != ERROR_INVALID_PARAMETER;
  FILETIME created{}, exited{}, kernel{}, user{};
  const bool gone = WaitForSingleObject(process, 0) == WAIT_OBJECT_0 ||
      (GetProcessTimes(process, &created, &exited, &kernel, &user) &&
       CompareFileTime(&created, &file_created) > 0);
  CloseHandle(process);
  return !gone;
}

// Removes the temporary configurations, with their private key, that a crash
// or a power cut left before their rename. Returns true once none remains but
// those another engine is writing.
inline bool RemoveAbandonedWireGuardConfigurations(const std::filesystem::path& directory,
                                                   bool require_overwrite = false) {
  static constexpr wchar_t kPrefix[] = L"FuzeVPN.conf.tmp.";
  WIN32_FIND_DATAW entry{};
  const HANDLE search = FindFirstFileW((directory / (std::wstring(kPrefix) + L"*")).c_str(), &entry);
  if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
  bool removed = true;
  do {
    const wchar_t* number = entry.cFileName + std::size(kPrefix) - 1;
    wchar_t* end = nullptr;
    const DWORD writer = std::wcstoul(number, &end, 10);
    if (end == number || *end != L'.' || TemporaryConfigurationInUse(writer, entry.ftCreationTime))
      continue;
    if (!ScrubAndDeleteWireGuardConfiguration(directory / entry.cFileName, require_overwrite))
      removed = false;
  } while (FindNextFileW(search, &entry));
  FindClose(search);
  return removed;
}

inline bool WriteWireGuardConfiguration(const std::string& configuration,
                                       RuntimeStorageFailure* failure) {
  *failure = {};
  ProtectedRuntimeDirectory directory;
  if (!directory.Open(true, failure)) return false;
  const auto config_path = directory.path() / L"FuzeVPN.conf";
  auto temporary = config_path;
  temporary += L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." +
               std::to_wstring(GetTickCount64());
  struct TemporaryCleanup {
    const std::filesystem::path& path;
    bool created = false;
    ~TemporaryCleanup() { if (created) ScrubAndDeleteWireGuardConfiguration(path); }
  } temporary_cleanup{temporary};
  PSECURITY_DESCRIPTOR private_descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"D:P(A;;FA;;;BA)(A;;FA;;;SY)", SDDL_REVISION_1,
      &private_descriptor, nullptr))
    return failure->Set("config", "descriptor", GetLastError());
  SECURITY_ATTRIBUTES private_security{sizeof(SECURITY_ATTRIBUTES), private_descriptor, FALSE};
  HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE | READ_CONTROL, 0, &private_security,
                            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  const DWORD creation_error = file == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
  LocalFree(private_descriptor);
  if (file == INVALID_HANDLE_VALUE)
    return failure->Set("config", "create", creation_error);
  temporary_cleanup.created = true;
  bool complete = true;
  PSECURITY_DESCRIPTOR actual_descriptor = nullptr;
  const DWORD security_error = GetSecurityInfo(file, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr,
      nullptr, nullptr, nullptr, &actual_descriptor);
  if (security_error != ERROR_SUCCESS)
    complete = failure->Set("config", "security", security_error);
  else if (!IsPrivateRuntimeFileDescriptor(actual_descriptor))
    complete = failure->Set("config", "acl", ERROR_ACCESS_DENIED);
  if (actual_descriptor != nullptr) LocalFree(actual_descriptor);
  DWORD written = 0;
  if (!complete) {
    CloseHandle(file);
    return false;
  }
  if (configuration.size() > MAXDWORD)
    complete = failure->Set("config", "write", ERROR_FILE_TOO_LARGE);
  else if (!WriteFile(file, configuration.data(), static_cast<DWORD>(configuration.size()),
                     &written, nullptr))
    complete = failure->Set("config", "write", GetLastError());
  else if (written != configuration.size())
    complete = failure->Set("config", "write", ERROR_WRITE_FAULT);
  else if (!FlushFileBuffers(file))
    complete = failure->Set("config", "flush", GetLastError());
  const BOOL closed = CloseHandle(file);
  if (complete && !closed) complete = failure->Set("config", "close", GetLastError());
  if (!complete) return false;
  if (!MoveFileExW(temporary.c_str(), config_path.c_str(),
                   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    return failure->Set("config", "replace", GetLastError());
  return true;
}
}  // namespace fuzevpn_installation
#endif  // RUNNER_WIREGUARD_CONFIG_STORAGE_H_
