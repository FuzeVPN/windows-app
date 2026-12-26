// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_INSTALLATION_SECURITY_H_
#define RUNNER_INSTALLATION_SECURITY_H_

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

#include <cstring>
#include <cwchar>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace fuzevpn_installation {

inline bool SamePath(const std::wstring& first, const std::wstring& second) {
  return CompareStringOrdinal(first.c_str(), -1, second.c_str(), -1, TRUE) ==
      CSTR_EQUAL;
}

// Lexical policy only. Existing objects are additionally checked by handle
// below; a DOS drive letter alone does not prove that its volume is local.
inline bool IsCanonicalLocalAbsolutePath(const std::filesystem::path& path) {
  const auto& value = path.native();
  if (value.size() <= 3 || value.size() > 32000 ||
      !((value[0] >= L'A' && value[0] <= L'Z') ||
        (value[0] >= L'a' && value[0] <= L'z')) ||
      value[1] != L':' || value[2] != L'\\' || !path.is_absolute()) return false;
  for (size_t start = 3; start < value.size();) {
    const size_t end = value.find(L'\\', start);
    const auto part = value.substr(start, end == std::wstring::npos ? end : end - start);
    if (part.empty() || part == L"." || part == L".." ||
        part.back() == L'.' || part.back() == L' ') return false;
    for (const wchar_t c : part) {
      if (c < 32 || c == L'/' || c == L':' || c == L'"' ||
          c == L'<' || c == L'>' || c == L'|' || c == L'?' || c == L'*') return false;
    }
    const auto stem = part.substr(0, part.find(L'.'));
    if (SamePath(stem, L"CON") || SamePath(stem, L"PRN") ||
        SamePath(stem, L"AUX") || SamePath(stem, L"NUL") ||
        (stem.size() == 4 &&
         (SamePath(stem.substr(0, 3), L"COM") || SamePath(stem.substr(0, 3), L"LPT")) &&
         ((stem[3] >= L'1' && stem[3] <= L'9') || stem[3] == L'\u00b9' ||
          stem[3] == L'\u00b2' || stem[3] == L'\u00b3'))) return false;
    if (end == std::wstring::npos) return true;
    start = end + 1;
    if (start == value.size()) return false;
  }
  return false;
}

inline bool IsLocalFixedVolume(const std::filesystem::path& path) {
  if (!IsCanonicalLocalAbsolutePath(path)) return false;
  const auto root = path.root_path().wstring();
  DWORD flags = 0;
  return GetDriveTypeW(root.c_str()) == DRIVE_FIXED &&
      GetVolumeInformationW(root.c_str(), nullptr, 0, nullptr, nullptr, &flags,
                            nullptr, 0) && (flags & FILE_PERSISTENT_ACLS) != 0;
}

inline bool IsDescendant(const std::filesystem::path& candidate,
                         const std::filesystem::path& root) {
  const std::wstring child = candidate.wstring();
  std::wstring parent = root.wstring();
  while (!parent.empty() && (parent.back() == L'\\' || parent.back() == L'/'))
    parent.pop_back();
  return child.size() > parent.size() && child[parent.size()] == L'\\' &&
      CompareStringOrdinal(child.c_str(), static_cast<int>(parent.size()),
                           parent.c_str(), static_cast<int>(parent.size()),
                           TRUE) == CSTR_EQUAL;
}

inline bool IsTrustedOwner(PSID sid) {
  if (sid == nullptr || !IsValidSid(sid)) return false;
  if (IsWellKnownSid(sid, WinLocalSystemSid) ||
      IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
  // Windows owns Program Files through this fixed TrustedInstaller service SID.
  PSID installer = nullptr;
  if (!ConvertStringSidToSidW(
          L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
          &installer)) return false;
  const bool trusted = EqualSid(sid, installer) != FALSE;
  LocalFree(installer);
  return trusted;
}

// Conservative ACL policy: an installer must not leave any effective write
// grant to an ordinary account, even if a separate deny ACE might cancel it.
// Checking the owner also prevents that account from granting itself access.
inline bool IsProtectedDescriptor(PSECURITY_DESCRIPTOR descriptor,
                                   bool directory,
                                   bool containing_ancestor = false,
                                   const char** rejection = nullptr) {
  if (rejection != nullptr) *rejection = "descriptor";
  PSID owner = nullptr;
  BOOL defaulted = FALSE;
  if (descriptor == nullptr || !IsValidSecurityDescriptor(descriptor) ||
      !GetSecurityDescriptorOwner(descriptor, &owner, &defaulted)) return false;
  if (rejection != nullptr) *rejection = "owner";
  if (!IsTrustedOwner(owner)) return false;
  if (rejection != nullptr) *rejection = "acl";
  PACL acl = nullptr;
  BOOL present = FALSE;
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) ||
      !present || acl == nullptr || !IsValidAcl(acl)) return false;
  const DWORD dangerous = containing_ancestor ?
      (DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER) :
      (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
       FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
       (directory ? FILE_DELETE_CHILD : 0));
  GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                           FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
  for (DWORD index = 0; index < acl->AceCount; ++index) {
    void* raw = nullptr;
    if (!GetAce(acl, index, &raw)) return false;
    const auto* header = static_cast<const ACE_HEADER*>(raw);
    if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
    if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
        header->AceSize < sizeof(ACCESS_ALLOWED_ACE)) return false;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    DWORD rights = ace->Mask;
    MapGenericMask(&rights, &mapping);
    if ((rights & dangerous) != 0 &&
        !IsTrustedOwner(const_cast<DWORD*>(&ace->SidStart))) return false;
  }
  return true;
}

// Executable trees may be readable by ordinary users. Plaintext runtime keys
// need a separate confidentiality policy and a protected, private file DACL.
inline bool IsPrivateRuntimeFileDescriptor(PSECURITY_DESCRIPTOR descriptor) {
  if (!IsProtectedDescriptor(descriptor, false)) return false;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) ||
      (control & SE_DACL_PROTECTED) == 0) return false;
  PACL acl = nullptr;
  BOOL present = FALSE, defaulted = FALSE;
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) ||
      !present || acl == nullptr) return false;
  for (DWORD index = 0; index < acl->AceCount; ++index) {
    void* raw = nullptr;
    if (!GetAce(acl, index, &raw)) return false;
    const auto* header = static_cast<const ACE_HEADER*>(raw);
    if ((header->AceFlags & INHERIT_ONLY_ACE) != 0 ||
        header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
        header->AceSize < sizeof(ACCESS_ALLOWED_ACE)) return false;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    PSID sid = const_cast<DWORD*>(&ace->SidStart);
    if (ace->Mask != 0 && !IsWellKnownSid(sid, WinLocalSystemSid) &&
        !IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return false;
  }
  return true;
}

// What the packages put directly in the installation folder: these directories,
// and FuzeVPN's programs with the libraries beside them, which they may load.
inline bool IsInstalledObject(const std::wstring& name, bool directory) {
  if (directory) {
    for (const wchar_t* known : {L"data", L"licenses", L"openvpn-dco", L"split-tunnel", L"installer-licenses"})
      if (SamePath(name, known)) return true;
    return false;
  }
  const auto extension = std::filesystem::path(name).extension().wstring();
  return SamePath(extension, L".dll") ||
      (SamePath(extension, L".exe") && SamePath(name.substr(0, 7), L"fuzevpn"));
}

// Keep every checked object open without write/delete sharing until service
// registration finishes. No install-time check changes an ACL or a file.
class ProtectedInstallation final {
 public:
  ~ProtectedInstallation() {
    for (HANDLE handle : handles_) CloseHandle(handle);
  }
  ProtectedInstallation() = default;
  ProtectedInstallation(const ProtectedInstallation&) = delete;
  ProtectedInstallation& operator=(const ProtectedInstallation&) = delete;

  bool Validate(const std::filesystem::path& executable, bool require_runtime_files = true) {
    return ValidateFiles(executable, require_runtime_files, require_runtime_files);
  }

  // The protected portable-engine cache need not contain the frontend.
  bool ValidateEngine(const std::filesystem::path& executable) {
    return ValidateFiles(executable, true, false);
  }

  // New installation targets may be created only below an already-protected
  // direct parent. Checking by handle also rejects aliases and reparse paths.
  // An uninstallation neither runs nor deletes a foreign object of the folder:
  // it only needs FuzeVPN's own ones to be protected.
  bool ValidateTarget(const std::filesystem::path& directory, bool uninstalling = false) {
    if (!handles_.empty() || !IsLocalFixedVolume(directory)) return false;
    installed_objects_only_ = uninstalling;
    const DWORD attributes = GetFileAttributesW(directory.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES)
      return ValidateFiles(directory / L"fuzevpn-service.exe", false, false);
    const DWORD error = GetLastError();
    if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) return false;
    const auto parent = directory.parent_path();
    return PinAncestors(parent) && Pin(parent, true);
  }

  // The first object refused by the last validation. Empty when the path
  // itself or its volume was refused.
  const std::filesystem::path& rejected() const { return rejected_; }

 private:
  bool PinAncestors(const std::filesystem::path& directory) {
    std::vector<std::filesystem::path> ancestors;
    for (auto parent = directory.parent_path(); !parent.empty();) {
      if (ancestors.size() >= 64) return false;
      ancestors.push_back(parent);
      const auto next = parent.parent_path();
      if (next == parent) break;
      parent = next;
    }
    for (auto it = ancestors.rbegin(); it != ancestors.rend(); ++it) {
      if (!Pin(*it, true, true)) return false;
    }
    return true;
  }

  bool ValidateFiles(const std::filesystem::path& executable,
                     bool require_service, bool require_ui) {
    if (!handles_.empty() || !IsLocalFixedVolume(executable) ||
        !SamePath(executable.filename().wstring(), L"fuzevpn-service.exe"))
      return false;
    const auto directory = executable.parent_path();
    if (!IsCanonicalLocalAbsolutePath(directory) || !PinAncestors(directory) ||
        !Pin(directory, true)) return false;
    if (!PinTree(directory, 0)) return false;
    return (!require_service || saw_service_) && (!require_ui || saw_ui_);
  }

  bool Pin(const std::filesystem::path& path, bool directory,
           bool containing_ancestor = false) {
    return PinObject(path, directory, containing_ancestor) || Reject(path);
  }

  bool Reject(const std::filesystem::path& path) {
    rejected_ = path;
    return false;
  }

  bool PinObject(const std::filesystem::path& path, bool directory, bool containing_ancestor) {
    if (handles_.size() >= 8192) return false;
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION information{};
    std::wstring final_path(32768, L'\0');
    const DWORD final_length = GetFinalPathNameByHandleW(file, final_path.data(),
        static_cast<DWORD>(final_path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    bool valid = GetFileInformationByHandle(file, &information) &&
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        ((information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory &&
        final_length != 0 && final_length < final_path.size();
    if (valid) {
      final_path.resize(final_length);
      if (final_path.rfind(L"\\\\?\\", 0) == 0) final_path.erase(0, 4);
      auto expected = path.wstring();
      // Windows may omit the trailing separator on a volume handle.
      while (expected.size() > 2 && expected.back() == L'\\') expected.pop_back();
      while (final_path.size() > 2 && final_path.back() == L'\\') final_path.pop_back();
      valid = SamePath(final_path, expected);
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (valid) {
      valid = GetSecurityInfo(file, SE_FILE_OBJECT,
          OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          nullptr, nullptr, nullptr, nullptr, &descriptor) == ERROR_SUCCESS &&
          IsProtectedDescriptor(descriptor, directory, containing_ancestor);
    }
    if (descriptor != nullptr) LocalFree(descriptor);
    if (!valid) {
      CloseHandle(file);
      return false;
    }
    handles_.push_back(file);
    return true;
  }

  bool PinTree(const std::filesystem::path& directory, unsigned depth) {
    if (depth > 16) return Reject(directory);
    WIN32_FIND_DATAW entry{};
    const auto pattern = directory / L"*";
    HANDLE enumeration = FindFirstFileW(pattern.c_str(), &entry);
    if (enumeration == INVALID_HANDLE_VALUE)
      return GetLastError() == ERROR_FILE_NOT_FOUND || Reject(directory);
    bool valid = true;
    do {
      if (wcscmp(entry.cFileName, L".") == 0 || wcscmp(entry.cFileName, L"..") == 0)
        continue;
      const auto path = directory / entry.cFileName;
      const bool is_directory = (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      if (installed_objects_only_ && depth == 0 && !IsInstalledObject(entry.cFileName, is_directory)) continue;
      if (!Pin(path, is_directory) || (is_directory && !PinTree(path, depth + 1))) {
        valid = false;
        break;
      }
      if (depth == 0 && !is_directory) {
        saw_service_ |= SamePath(entry.cFileName, L"fuzevpn-service.exe");
        saw_ui_ |= SamePath(entry.cFileName, L"fuzevpn_windows.exe");
      }
    } while (FindNextFileW(enumeration, &entry));
    if (valid && GetLastError() != ERROR_NO_MORE_FILES) valid = Reject(directory);
    FindClose(enumeration);
    return valid;
  }

  std::vector<HANDLE> handles_;
  std::filesystem::path rejected_;
  bool installed_objects_only_ = false;
  bool saw_service_ = false;
  bool saw_ui_ = false;
};

inline bool ValidateInstallationTarget(const std::filesystem::path& directory,
                                       bool uninstalling = false, std::wstring* rejected = nullptr) {
  ProtectedInstallation target;
  const bool valid = target.ValidateTarget(directory, uninstalling);
  if (rejected) *rejected = valid ? std::wstring() : target.rejected().wstring();
  return valid;
}

namespace repair_detail {
inline bool HandlePathIs(HANDLE handle, const std::filesystem::path& expected) {
  std::wstring final_path(32768, L'\0');
  const DWORD length = GetFinalPathNameByHandleW(handle, final_path.data(),
      static_cast<DWORD>(final_path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (length == 0 || length >= final_path.size()) return false;
  final_path.resize(length);
  if (final_path.rfind(L"\\\\?\\", 0) == 0) final_path.erase(0, 4);
  auto value = expected.wstring();
  while (value.size() > 2 && value.back() == L'\\') value.pop_back();
  while (final_path.size() > 2 && final_path.back() == L'\\') final_path.pop_back();
  return SamePath(final_path, value);
}

// Only an elevated administrator or SYSTEM token (Administrators enabled) may
// repair machine directories. A filtered UAC token has the group deny-only.
inline bool AdministratorToken() {
  BYTE sid[SECURITY_MAX_SID_SIZE]{};
  DWORD size = sizeof(sid);
  BOOL member = FALSE;
  return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size) &&
      CheckTokenMembership(nullptr, sid, &member) && member;
}

// Enables backup/restore (inspect and rename an object whose DACL denies the
// caller) on a private copy of the process token for this thread only; the
// process token and other threads are unchanged.
// An existing impersonation is never replaced (or dropped by RevertToSelf).
class RepairPrivilegeScope final {
 public:
  RepairPrivilegeScope() {
    HANDLE existing = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &existing)) {
      CloseHandle(existing);
      error_ = ERROR_CANNOT_IMPERSONATE;
      return;
    }
    if (GetLastError() != ERROR_NO_TOKEN) { error_ = GetLastError(); return; }
    if (!ImpersonateSelf(SecurityImpersonation)) { error_ = GetLastError(); return; }
    impersonating_ = true;
    HANDLE token = nullptr;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, TRUE, &token)) {
      error_ = GetLastError();
      return;
    }
    bool all = true;
    for (const wchar_t* name : {L"SeBackupPrivilege", L"SeRestorePrivilege"}) {
      TOKEN_PRIVILEGES privileges{};
      privileges.PrivilegeCount = 1;
      privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid) ||
          !AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr) ||
          GetLastError() == ERROR_NOT_ALL_ASSIGNED) all = false;
    }
    CloseHandle(token);
    if (all) ready_ = true;
    else error_ = ERROR_PRIVILEGE_NOT_HELD;
  }
  ~RepairPrivilegeScope() { if (impersonating_) RevertToSelf(); }
  RepairPrivilegeScope(const RepairPrivilegeScope&) = delete;
  RepairPrivilegeScope& operator=(const RepairPrivilegeScope&) = delete;
  bool ready() const { return ready_; }
  DWORD error() const { return error_; }

 private:
  bool impersonating_ = false;
  bool ready_ = false;
  DWORD error_ = ERROR_SUCCESS;
};

inline bool RenameAside(HANDLE handle, const std::filesystem::path& path) {
  FILETIME now{};
  GetSystemTimeAsFileTime(&now);
  for (unsigned attempt = 0; attempt < 3; ++attempt) {
    wchar_t suffix[64]{};
    swprintf_s(suffix, L".untrusted-%08lx%08lx-%lx-%u", now.dwHighDateTime,
               now.dwLowDateTime, GetCurrentProcessId(), attempt);
    const std::wstring target = (path.parent_path() / (path.filename().wstring() + suffix)).wstring();
    const size_t bytes = target.size() * sizeof(wchar_t);
    std::vector<BYTE> storage(sizeof(FILE_RENAME_INFO) + bytes + sizeof(wchar_t));
    auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
    rename->ReplaceIfExists = FALSE;
    rename->RootDirectory = nullptr;
    rename->FileNameLength = static_cast<DWORD>(bytes);
    memcpy(rename->FileName, target.c_str(), bytes);
    if (SetFileInformationByHandle(handle, FileRenameInfo, rename,
                                   static_cast<DWORD>(storage.size()))) return true;
    const DWORD error = GetLastError();
    if (error != ERROR_ALREADY_EXISTS && error != ERROR_FILE_EXISTS) return false;
  }
  return false;
}
}  // namespace repair_detail

// Elevated repair of a fixed machine directory that an ordinary account may
// have created before FuzeVPN (C:\ProgramData is writable by Users). Works by
// handle only, never follows a reparse point and never recurses or changes
// children. A directory that is not already owned by SYSTEM/Administrators
// with a protected DACL is renamed aside with everything it holds; *renamed
// then asks the caller to create it afresh. It is never re-permissioned in
// place: handles opened before a repair keep the rights they were granted
// (an owner's WRITE_DAC, a child left open), so an in-place repair could be
// undone by whoever pre-created it. When renaming is impossible (a handle
// without delete sharing, an open descendant), the repair fails and the
// caller keeps its original rejection; a later attempt may succeed. This is
// the same policy as the MSI (installer/protected_data_directories.h).
// The caller must still re-validate the result by handle.
inline bool RepairPrecreatedDirectory(const std::filesystem::path& path,
                                      bool* renamed, DWORD* error = nullptr) {
  const auto fail_with = [error](DWORD code) {
    if (error != nullptr) *error = code;
    SetLastError(code);
    return false;
  };
  if (renamed != nullptr) *renamed = false;
  if (renamed == nullptr || !IsCanonicalLocalAbsolutePath(path))
    return fail_with(ERROR_INVALID_PARAMETER);
  if (!repair_detail::AdministratorToken()) return fail_with(ERROR_ACCESS_DENIED);
  repair_detail::RepairPrivilegeScope privileges;
  if (!privileges.ready()) return fail_with(privileges.error());
  // No FILE_SHARE_DELETE: a holder that refused delete sharing makes this a
  // sharing violation, and nothing can rename the object under this handle.
  HANDLE handle = CreateFileW(path.c_str(),
      DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) return fail_with(GetLastError());
  struct Handle {
    HANDLE value;
    ~Handle() { CloseHandle(value); }
  } opened{handle};
  BY_HANDLE_FILE_INFORMATION info{};
  FILE_BASIC_INFO basic{};
  if (!GetFileInformationByHandle(handle, &info) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      !GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)) ||
      (basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      !repair_detail::HandlePathIs(handle, path)) return fail_with(ERROR_ACCESS_DENIED);
  PSECURITY_DESCRIPTOR current = nullptr;
  const DWORD queried = GetSecurityInfo(handle, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr,
      nullptr, &current);
  if (queried != ERROR_SUCCESS) return fail_with(queried);
  const bool already_protected = IsProtectedDescriptor(current, true);
  LocalFree(current);
  if (already_protected) {
    if (error != nullptr) *error = ERROR_SUCCESS;
    return true;  // Nothing to repair; the caller's re-validation decides.
  }
  if (!repair_detail::RenameAside(handle, path)) {
    const DWORD code = GetLastError();
    return fail_with(code == ERROR_SUCCESS ? ERROR_ACCESS_DENIED : code);
  }
  *renamed = true;
  if (error != nullptr) *error = ERROR_SUCCESS;
  return true;
}

// Machine-owned tunnel configuration must not traverse an interactive user's
// profile. Existing untrusted objects are rejected, never repaired by pathname.
// Only fixed targets/operations and system error numbers may cross into reports.
struct RuntimeStorageFailure {
  std::string stage;
  DWORD win32_error = ERROR_SUCCESS;
  bool Set(const char* target, const char* operation, DWORD code) {
    stage = std::string("wg_storage_") + target + "_" + operation;
    win32_error = code;
    return false;
  }
};

class ProtectedRuntimeDirectory final {
 public:
  ~ProtectedRuntimeDirectory() {
    for (HANDLE handle : handles_) CloseHandle(handle);
  }
  ProtectedRuntimeDirectory() = default;
  ProtectedRuntimeDirectory(const ProtectedRuntimeDirectory&) = delete;
  ProtectedRuntimeDirectory& operator=(const ProtectedRuntimeDirectory&) = delete;

  bool Open(bool create, RuntimeStorageFailure* failure = nullptr) {
    RuntimeStorageFailure ignored;
    if (failure == nullptr) failure = &ignored;
    *failure = {};
    if (!handles_.empty())
      return failure->Set("directory", "open", ERROR_INVALID_STATE);
    PWSTR known = nullptr;
    const HRESULT status = SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &known);
    if (FAILED(status))
      return failure->Set("program_data", "lookup", HRESULT_FACILITY(status) == FACILITY_WIN32 ?
          HRESULT_CODE(status) : ERROR_PATH_NOT_FOUND);
    std::filesystem::path root(known);
    CoTaskMemFree(known);
    std::vector<std::filesystem::path> ancestors;
    for (auto path = root; !path.empty();) {
      ancestors.push_back(path);
      const auto parent = path.parent_path();
      if (parent == path) break;
      path = parent;
    }
    for (auto it = ancestors.rbegin(); it != ancestors.rend(); ++it) {
      if (!Pin(*it, true, *it == root ? "program_data" : "ancestor", failure)) return false;
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", SDDL_REVISION_1,
        &descriptor, nullptr)) return failure->Set("directory", "descriptor", GetLastError());
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    bool valid = true;
    for (const auto& component : {std::pair{L"FuzeVPN", "fuzevpn"},
                                  std::pair{L"Runtime", "runtime"},
                                  std::pair{L"WireGuard", "wireguard"}}) {
      root /= component.first;
      if (create && !CreateDirectoryW(root.c_str(), &security) &&
          GetLastError() != ERROR_ALREADY_EXISTS) {
        valid = failure->Set(component.second, "create", GetLastError());
        break;
      }
      if (!Pin(root, false, component.second, failure) &&
          (!create || !RepairComponent(root, &security, component.second, failure))) {
        valid = false;
        break;
      }
    }
    LocalFree(descriptor);
    if (valid) directory_ = root;
    return valid;
  }
  const std::filesystem::path& path() const { return directory_; }

 private:
  // The SYSTEM/elevated writer repairs a component pre-created by an ordinary
  // account (ProgramData lets Users create folders), then re-validates it by
  // handle. A reparse point or any failure keeps the original rejection.
  bool RepairComponent(const std::filesystem::path& path, SECURITY_ATTRIBUTES* security,
                       const char* target, RuntimeStorageFailure* failure) {
    const RuntimeStorageFailure rejected = *failure;
    bool renamed = false;
    if (!RepairPrecreatedDirectory(path, &renamed)) {
      *failure = rejected;
      return false;
    }
    if (renamed && !CreateDirectoryW(path.c_str(), security))
      return failure->Set(target, "create", GetLastError());
    *failure = {};
    return Pin(path, false, target, failure);
  }

  bool Pin(const std::filesystem::path& path, bool ancestor,
           const char* target, RuntimeStorageFailure* failure) {
    HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return failure->Set(target, "open", GetLastError());
    BY_HANDLE_FILE_INFORMATION info{};
    std::wstring final_path(32768, L'\0');
    bool valid = GetFileInformationByHandle(handle, &info) != FALSE;
    if (!valid) failure->Set(target, "metadata", GetLastError());
    if (valid && ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0))
      valid = failure->Set(target, "type", ERROR_ACCESS_DENIED);
    const DWORD length = GetFinalPathNameByHandleW(handle, final_path.data(),
        static_cast<DWORD>(final_path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (valid && (length == 0 || length >= final_path.size()))
      valid = failure->Set(target, "path", length == 0 ? GetLastError() : ERROR_INSUFFICIENT_BUFFER);
    if (valid) {
      final_path.resize(length);
      if (final_path.rfind(L"\\\\?\\", 0) == 0) final_path.erase(0, 4);
      auto expected = path.wstring();
      while (expected.size() > 2 && expected.back() == L'\\') expected.pop_back();
      while (final_path.size() > 2 && final_path.back() == L'\\') final_path.pop_back();
      if (!SamePath(final_path, expected))
        valid = failure->Set(target, "path", ERROR_ACCESS_DENIED);
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (valid) {
      const DWORD code = GetSecurityInfo(handle, SE_FILE_OBJECT,
          OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr,
          nullptr, nullptr, nullptr, &descriptor);
      if (code != ERROR_SUCCESS) valid = failure->Set(target, "security", code);
      else {
        const char* rejection = "descriptor";
        if (!IsProtectedDescriptor(descriptor, true, ancestor, &rejection))
          valid = failure->Set(target, rejection, ERROR_ACCESS_DENIED);
      }
    }
    if (descriptor != nullptr) LocalFree(descriptor);
    if (!valid) { CloseHandle(handle); return false; }
    handles_.push_back(handle);
    return true;
  }
  std::vector<HANDLE> handles_;
  std::filesystem::path directory_;
};

}  // namespace fuzevpn_installation
#endif  // RUNNER_INSTALLATION_SECURITY_H_
