// SPDX-License-Identifier: MPL-2.0
#pragma once
// Machine-wide FuzeVPN data roots below %ProgramData% and the protected
// portable-engine cache below %ProgramFiles%, handled by the MSI:
// - install/repair/upgrade: create both data roots with the runtime's
//   SYSTEM/Administrators-only DACL. A pre-existing object that is not such a
//   directory (another owner, a writable DACL, a junction or symbolic link) is
//   renamed aside by handle, never opened through, repaired or deleted: its
//   contents may belong to someone else.
// - uninstall: delete trusted trees only, without following reparse points,
//   and only when nothing holds them open (a running portable engine pins its
//   cache without delete sharing).
#include <windows.h>
#include <aclapi.h>
#include <objbase.h>
#include <sddl.h>

#include <cstddef>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "installation_security.h"

namespace fuzevpn::installer::data {

// Same descriptor the runtime creates (installation_security.h,
// update_security.cpp): SYSTEM and Administrators only, no inheritance.
inline constexpr wchar_t kMachineDataSddl[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
inline constexpr const wchar_t* kMachineDataDirectories[] = {L"FuzeVPN", L"FuzeVPN-Updates"};
inline constexpr wchar_t kPortableRuntimeCache[] = L"FuzeVPN Runtime";

enum class State { absent, trusted, untrusted };
enum class Removal { absent, removed, untrusted_kept, in_use, failed };

// Decides whether an existing directory's owner and DACL may be kept/deleted.
using TrustPolicy = bool (*)(PSECURITY_DESCRIPTOR descriptor);

inline bool TrustedMachineDirectory(PSECURITY_DESCRIPTOR descriptor) {
  return fuzevpn_installation::IsProtectedDescriptor(descriptor, true);
}

class ScopedHandle final {
 public:
  explicit ScopedHandle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
  ~ScopedHandle() { Reset(); }
  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
  HANDLE get() const { return value_; }
  bool valid() const { return value_ != INVALID_HANDLE_VALUE && value_ != nullptr; }
  void Reset(HANDLE value = INVALID_HANDLE_VALUE) {
    if (valid()) CloseHandle(value_);
    value_ = value;
  }

 private:
  HANDLE value_;
};

// SYSTEM needs backup/restore semantics to rename an object whose DACL denies
// it. Enabled on an impersonation copy of the process token for this scope
// only; unprivileged callers (tests) simply keep their normal rights.
class ScopedBackupPrivileges final {
 public:
  ScopedBackupPrivileges() {
    if (!ImpersonateSelf(SecurityImpersonation)) return;
    impersonating_ = true;
    HANDLE token = nullptr;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, TRUE, &token)) return;
    for (const wchar_t* name : {SE_BACKUP_NAME, SE_RESTORE_NAME}) {
      TOKEN_PRIVILEGES privileges{};
      privileges.PrivilegeCount = 1;
      privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      if (LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    }
    CloseHandle(token);
  }
  ~ScopedBackupPrivileges() {
    if (impersonating_) RevertToSelf();
  }
  ScopedBackupPrivileges(const ScopedBackupPrivileges&) = delete;
  ScopedBackupPrivileges& operator=(const ScopedBackupPrivileges&) = delete;

 private:
  bool impersonating_ = false;
};

namespace detail {
inline bool Fail(DWORD code, DWORD* error) {
  if (error) *error = code ? code : ERROR_GEN_FAILURE;
  return false;
}

inline std::wstring NewSuffix() {
  GUID id{};
  wchar_t text[40]{};
  if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, text, 40)) return {};
  return std::wstring(text + 1, 36);
}

inline bool ExactPath(HANDLE handle, const std::filesystem::path& expected_path) {
  std::wstring actual(32768, L'\0');
  const DWORD count = GetFinalPathNameByHandleW(handle, actual.data(),
      static_cast<DWORD>(actual.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (!count || count >= actual.size()) return false;
  actual.resize(count);
  if (actual.rfind(L"\\\\?\\", 0) == 0) actual.erase(0, 4);
  auto expected = expected_path.wstring();
  while (actual.size() > 3 && actual.back() == L'\\') actual.pop_back();
  while (expected.size() > 3 && expected.back() == L'\\') expected.pop_back();
  return fuzevpn_installation::SamePath(actual, expected);
}

// A real directory (no reparse point) at exactly this path whose owner and
// DACL satisfy the policy.
inline bool TrustedDirectoryHandle(HANDLE handle, const std::filesystem::path& path, TrustPolicy trust) {
  BY_HANDLE_FILE_INFORMATION information{};
  if (!GetFileInformationByHandle(handle, &information) ||
      (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !ExactPath(handle, path))
    return false;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  const bool trusted = GetSecurityInfo(handle, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      nullptr, nullptr, nullptr, nullptr, &descriptor) == ERROR_SUCCESS && trust(descriptor);
  if (descriptor) LocalFree(descriptor);
  return trusted;
}

inline bool RenameByHandle(HANDLE handle, const std::filesystem::path& target, DWORD* error) {
  const std::wstring name = target.wstring();
  const std::size_t bytes = offsetof(FILE_RENAME_INFO, FileName) + (name.size() + 1) * sizeof(wchar_t);
  std::vector<unsigned char> storage(bytes, 0);
  auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
  rename->ReplaceIfExists = FALSE;
  rename->RootDirectory = nullptr;
  rename->FileNameLength = static_cast<DWORD>(name.size() * sizeof(wchar_t));
  std::memcpy(rename->FileName, name.c_str(), (name.size() + 1) * sizeof(wchar_t));
  if (SetFileInformationByHandle(handle, FileRenameInfo, rename, static_cast<DWORD>(bytes))) return true;
  return Fail(GetLastError(), error);
}

// Marks an opened object for deletion; the name disappears when the handle closes.
inline bool MarkForDeletion(HANDLE handle, DWORD* error) {
  FILE_DISPOSITION_INFO_EX extended{};
  extended.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
      FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
  if (SetFileInformationByHandle(handle, FileDispositionInfoEx, &extended, sizeof(extended))) return true;
  // Older Windows 10 builds and some file systems lack the extended class.
  FILE_BASIC_INFO basic{};
  if (GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)) &&
      (basic.FileAttributes & FILE_ATTRIBUTE_READONLY)) {
    basic.FileAttributes &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
    if (!basic.FileAttributes) basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    SetFileInformationByHandle(handle, FileBasicInfo, &basic, sizeof(basic));
  }
  FILE_DISPOSITION_INFO disposition{};
  disposition.DeleteFile = TRUE;
  if (SetFileInformationByHandle(handle, FileDispositionInfo, &disposition, sizeof(disposition))) return true;
  return Fail(GetLastError(), error);
}

inline HANDLE OpenForDeletion(const std::filesystem::path& path) {
  // No FILE_SHARE_DELETE: while held, nobody can rename or replace the object,
  // so paths below a held directory keep naming what was inspected.
  return CreateFileW(path.c_str(),
      DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}

// Empties a directory that the caller holds open (see OpenForDeletion). Links
// of every kind are deleted as links; their targets are never enumerated.
inline bool EmptyDirectory(const std::filesystem::path& directory, unsigned depth, DWORD* error) {
  if (depth > 32) return Fail(ERROR_CANT_RESOLVE_FILENAME, error);
  WIN32_FIND_DATAW entry{};
  HANDLE search = FindFirstFileExW((directory / L"*").c_str(), FindExInfoBasic, &entry,
                                   FindExSearchNameMatch, nullptr, 0);
  if (search == INVALID_HANDLE_VALUE) {
    const DWORD status = GetLastError();
    return status == ERROR_FILE_NOT_FOUND || Fail(status, error);
  }
  bool success = true;
  do {
    if (std::wcscmp(entry.cFileName, L".") == 0 || std::wcscmp(entry.cFileName, L"..") == 0) continue;
    const auto child = directory / entry.cFileName;
    ScopedHandle handle(OpenForDeletion(child));
    BY_HANDLE_FILE_INFORMATION information{};
    if (!handle.valid() || !GetFileInformationByHandle(handle.get(), &information)) {
      success = Fail(GetLastError(), error);
      break;
    }
    const bool real_directory = (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    if ((real_directory && !EmptyDirectory(child, depth + 1, error)) || !MarkForDeletion(handle.get(), error)) {
      success = false;
      break;
    }
  } while (FindNextFileW(search, &entry));
  if (success && GetLastError() != ERROR_NO_MORE_FILES) success = Fail(GetLastError(), error);
  FindClose(search);
  return success;
}
}  // namespace detail

// Reports what is at path without following a reparse point. Returns false
// only when the object exists but cannot be examined at all.
inline bool Inspect(const std::filesystem::path& path, TrustPolicy trust, State* state, DWORD* error) {
  *state = State::untrusted;
  ScopedHandle handle(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!handle.valid()) {
    const DWORD status = GetLastError();
    if (status == ERROR_FILE_NOT_FOUND) {
      *state = State::absent;
      return true;
    }
    // Present but unreadable even with backup semantics: never trusted.
    if (status == ERROR_ACCESS_DENIED) return true;
    return detail::Fail(status, error);
  }
  *state = detail::TrustedDirectoryHandle(handle.get(), path, trust) ? State::trusted : State::untrusted;
  return true;
}

// Renames an untrusted object (directory, file or link) to a sibling name.
inline bool Quarantine(const std::filesystem::path& path, std::filesystem::path* moved, DWORD* error) {
  const auto suffix = detail::NewSuffix();
  if (suffix.empty()) return detail::Fail(ERROR_GEN_FAILURE, error);
  ScopedHandle handle(CreateFileW(path.c_str(), DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!handle.valid()) return detail::Fail(GetLastError(), error);
  const auto target = path.parent_path() / (path.filename().wstring() + L".untrusted-" + suffix);
  if (!detail::RenameByHandle(handle.get(), target, error)) return false;
  if (moved) *moved = target;
  return true;
}

// Leaves a trusted directory at path, creating it with sddl when absent.
// Untrusted objects found there are quarantined (reported in *quarantined).
inline bool EnsureProtectedDirectory(const std::filesystem::path& path, const wchar_t* sddl,
                                     TrustPolicy trust, std::vector<std::filesystem::path>* quarantined,
                                     DWORD* error) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr))
    return detail::Fail(GetLastError(), error);
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
  bool ensured = false;
  DWORD status = ERROR_RETRY;
  // Bounded: another account can recreate the name between two steps; the
  // loop re-examines whatever is there and never trusts its own earlier view.
  for (int attempt = 0; attempt < 6 && !ensured; ++attempt) {
    State state = State::untrusted;
    if (!Inspect(path, trust, &state, &status)) break;
    if (state == State::trusted) {
      ensured = true;
    } else if (state == State::untrusted) {
      std::filesystem::path moved;
      if (!Quarantine(path, &moved, &status)) break;
      if (quarantined) quarantined->push_back(moved);
      status = ERROR_RETRY;
    } else if (!CreateDirectoryW(path.c_str(), &attributes)) {
      status = GetLastError();
      if (status != ERROR_ALREADY_EXISTS) break;
      status = ERROR_RETRY;
    }
  }
  LocalFree(descriptor);
  return ensured || detail::Fail(status, error);
}

// Deletes a trusted directory tree. It is first renamed aside by handle, which
// fails while anything holds it without delete sharing, so a tree in use is
// left complete rather than half deleted.
inline Removal RemoveTrustedTree(const std::filesystem::path& path, TrustPolicy trust, DWORD* error) {
  if (error) *error = ERROR_SUCCESS;
  ScopedHandle root(detail::OpenForDeletion(path));
  if (!root.valid()) {
    const DWORD status = GetLastError();
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return Removal::absent;
    if (error) *error = status;
    return status == ERROR_SHARING_VIOLATION ? Removal::in_use : Removal::failed;
  }
  if (!detail::TrustedDirectoryHandle(root.get(), path, trust)) return Removal::untrusted_kept;
  const auto suffix = detail::NewSuffix();
  if (suffix.empty()) {
    detail::Fail(ERROR_GEN_FAILURE, error);
    return Removal::failed;
  }
  const auto staged = path.parent_path() / (path.filename().wstring() + L".removing-" + suffix);
  DWORD status = ERROR_SUCCESS;
  if (!detail::RenameByHandle(root.get(), staged, &status)) {
    if (error) *error = status;
    return status == ERROR_ACCESS_DENIED || status == ERROR_SHARING_VIOLATION ? Removal::in_use : Removal::failed;
  }
  if (!detail::EmptyDirectory(staged, 0, error) || !detail::MarkForDeletion(root.get(), error))
    return Removal::failed;
  return Removal::removed;
}

// The known folder and each of its ancestors must be real directories that
// ordinary accounts cannot rename, delete or re-permission.
inline bool TrustedContainer(const std::filesystem::path& folder, DWORD* error) {
  if (!fuzevpn_installation::IsCanonicalLocalAbsolutePath(folder)) return detail::Fail(ERROR_BAD_PATHNAME, error);
  for (auto path = folder;;) {
    ScopedHandle handle(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!handle.valid()) return detail::Fail(GetLastError(), error);
    if (!detail::TrustedDirectoryHandle(handle.get(), path, [](PSECURITY_DESCRIPTOR descriptor) {
          return fuzevpn_installation::IsProtectedDescriptor(descriptor, true, true);
        }))
      return detail::Fail(ERROR_ACCESS_DENIED, error);
    const auto parent = path.parent_path();
    if (parent == path || parent.empty()) return true;
    path = parent;
  }
}

inline std::filesystem::path KnownFolder(REFKNOWNFOLDERID id, DWORD* error) {
  PWSTR known = nullptr;
  const HRESULT status = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &known);
  if (FAILED(status)) {
    if (known) CoTaskMemFree(known);
    detail::Fail(HRESULT_FACILITY(status) == FACILITY_WIN32 ? HRESULT_CODE(status) : ERROR_PATH_NOT_FOUND, error);
    return {};
  }
  std::filesystem::path folder(known);
  CoTaskMemFree(known);
  return folder;
}

}  // namespace fuzevpn::installer::data
