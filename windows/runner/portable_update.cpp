// SPDX-License-Identifier: MPL-2.0
#include "portable_update.h"
#include "portable_runtime.h"
#include "installation_security.h"
#include "runtime_architecture.h"
#include "../../third_party/miniz/miniz_tinfl.h"
#include <aclapi.h>
#include <algorithm>
#include <array>
#include <set>
#include <memory>
#include <map>

namespace fuzevpn_portable_update {
namespace {
using fuzevpn_update::Failure;
using fuzevpn_update::PinnedFile;
bool Fail(Failure* failure, const char* code, const char* stage,
          DWORD error = ERROR_SUCCESS, LONG trust = ERROR_SUCCESS) {
  if (failure) *failure = {code, stage, error, 0, trust};
  return false;
}
uint16_t U16(const BYTE* p) { return p[0] | static_cast<uint16_t>(p[1]) << 8; }
uint32_t U32(const BYTE* p) { return U16(p) | static_cast<uint32_t>(U16(p + 2)) << 16; }
bool Read(HANDLE file, uint64_t offset, void* data, DWORD count) {
  LARGE_INTEGER position{}; position.QuadPart = static_cast<LONGLONG>(offset);
  DWORD read = 0;
  return SetFilePointerEx(file, position, nullptr, FILE_BEGIN) &&
      ReadFile(file, data, count, &read, nullptr) && read == count;
}
std::string Lower(std::string value) {
  for (char& c : value) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
  return value;
}
bool SafeName(const std::string& name, bool directory, std::string* relative) {
  if (name.empty() || name.size() > 240 || name.rfind("FuzeVPN/", 0) != 0 ||
      name.find('\0') != std::string::npos || name.find('\\') != std::string::npos) return false;
  std::string path = name.substr(8);
  if (directory) {
    if (name.back() != '/') return false;
    if (!path.empty()) path.pop_back();
    if (path.empty()) { *relative = {}; return true; }
  } else if (path.empty() || path.back() == '/') return false;
  unsigned depth = 0;
  for (size_t start = 0; start < path.size();) {
    const auto slash = path.find('/', start);
    const auto part = path.substr(start, slash == std::string::npos ? slash : slash - start);
    if (++depth > 16 || part.empty() || part == "." || part == ".." || part.back() == '.') return false;
    for (char c : part) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) return false;
    const auto base = Lower(part.substr(0, part.find('.')));
    if (base == "con" || base == "prn" || base == "aux" || base == "nul" ||
        (base.size() == 4 && (base.rfind("com", 0) == 0 || base.rfind("lpt", 0) == 0) &&
         base[3] >= '0' && base[3] <= '9')) return false;
    if (slash == std::string::npos) break;
    start = slash + 1;
  }
  *relative = path;
  return true;
}
bool ExtraSafe(const BYTE* extra, size_t size) {
  for (size_t offset = 0; offset < size;) {
    if (size - offset < 4) return false;
    const auto type = U16(extra + offset), length = U16(extra + offset + 2);
    offset += 4;
    if (length > size - offset || type == 0x0001 || type == 0x7075 || type == 0x6375)
      return false; // ZIP64 and alternate Unicode names are not used by packaging.
    offset += length;
  }
  return true;
}
bool InventoryExcluded(const std::string& name) {
  const auto value = Lower(name);
  return value == "fuzevpn-runtime.exe" || value == "portable-runtime.manifest" ||
      value == "fuzevpn.portable" || value == "readme-portable.txt";
}
bool InventorySize(std::string_view value, uint64_t* result) {
  if (value.empty() || value.size() > 10 || value.front() == '0') return false;
  uint64_t size = 0;
  for (char c : value) {
    if (c < '0' || c > '9' || size > (kMaximumEntryBytes - (c - '0')) / 10) return false;
    size = size * 10 + (c - '0');
  }
  *result = size;
  return true;
}
bool ReadEmbeddedInventory(const PinnedFile& carrier, Inventory* inventory) {
  // The caller retains its authenticated handle while resource bytes are read;
  // this mapping never executes the carrier or resolves its imports.
  HMODULE resource = LoadLibraryExW(carrier.path().c_str(), nullptr,
      LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
  if (!resource) return false;
  HRSRC found = FindResourceW(resource, MAKEINTRESOURCEW(kInventoryResourceId), MAKEINTRESOURCEW(10));
  const DWORD size = found ? SizeofResource(resource, found) : 0;
  HGLOBAL loaded = size && size <= kMaximumInventoryBytes ? LoadResource(resource, found) : nullptr;
  const auto* bytes = loaded ? static_cast<const char*>(LockResource(loaded)) : nullptr;
  const bool valid = bytes && ParseInventory(std::string_view(bytes, size), inventory);
  FreeLibrary(resource);
  return valid;
}
struct Entry {
  std::string name, relative;
  uint32_t compressed = 0, expanded = 0, crc = 0, offset = 0;
  uint16_t flags = 0, method = 0;
  bool directory = false;
  uint64_t data_offset = 0, end_offset = 0;
};
uint32_t Crc(uint32_t crc, const BYTE* data, size_t size) {
  static const std::array<uint32_t, 256> table = [] {
    std::array<uint32_t, 256> result{};
    for (unsigned i = 0; i < result.size(); ++i) {
      uint32_t value = i;
      for (unsigned bit = 0; bit < 8; ++bit) value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1)));
      result[i] = value;
    }
    return result;
  }();
  for (size_t i = 0; i < size; ++i) crc = table[(crc ^ data[i]) & 255] ^ (crc >> 8);
  return crc;
}
bool Directory(const std::filesystem::path& path) {
  const DWORD attributes = GetFileAttributesW(path.c_str());
  return attributes != INVALID_FILE_ATTRIBUTES &&
      (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
      (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}
bool EmptyDirectory(const std::filesystem::path& path) {
  if (!Directory(path)) return false;
  WIN32_FIND_DATAW item{};
  HANDLE find = FindFirstFileW((path / L"*").c_str(), &item);
  if (find == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
  bool empty = true;
  do {
    if (wcscmp(item.cFileName, L".") && wcscmp(item.cFileName, L"..")) { empty = false; break; }
  } while (FindNextFileW(find, &item));
  if (empty && GetLastError() != ERROR_NO_MORE_FILES) empty = false;
  FindClose(find);
  return empty;
}
bool Rename(const std::filesystem::path& source, const std::filesystem::path& destination,
            DWORD timeout_ms = 5000) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  for (;;) {
    if (MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH)) return true;
    const DWORD error = GetLastError();
    if ((error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION && error != ERROR_ACCESS_DENIED) ||
        GetTickCount64() >= deadline) { SetLastError(error); return false; }
    Sleep(100);
  }
}
bool DeleteTree(const std::filesystem::path& path, unsigned depth, unsigned* count) {
  if (depth > 16 || ++*count > kMaximumArchiveEntries * 2) return false;
  HANDLE handle = CreateFileW(path.c_str(), DELETE | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION info{};
  bool ok = GetFileInformationByHandle(handle, &info) &&
      !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && info.nNumberOfLinks == 1;
  if (ok && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
    WIN32_FIND_DATAW child{};
    HANDLE find = FindFirstFileW((path / L"*").c_str(), &child);
    if (find == INVALID_HANDLE_VALUE) ok = GetLastError() == ERROR_FILE_NOT_FOUND;
    else {
      do {
        if (!wcscmp(child.cFileName, L".") || !wcscmp(child.cFileName, L"..")) continue;
        if (!DeleteTree(path / child.cFileName, depth + 1, count)) { ok = false; break; }
      } while (FindNextFileW(find, &child));
      if (ok && GetLastError() != ERROR_NO_MORE_FILES) ok = false;
      FindClose(find);
    }
  }
  // The open parent stays pinned against rename while children are traversed.
  if (ok) {
    FILE_DISPOSITION_INFO disposition{TRUE};
    ok = SetFileInformationByHandle(handle, FileDispositionInfo, &disposition, sizeof(disposition)) != FALSE;
  }
  CloseHandle(handle);
  return ok;
}
bool MakeDirectories(const std::filesystem::path& root, const std::string& relative) {
  auto current = root;
  if (!Directory(current)) return false;
  for (size_t start = 0; start < relative.size();) {
    const auto slash = relative.find('/', start);
    current /= fuzevpn_update::Wide(relative.substr(start, slash == std::string::npos ? slash : slash - start));
    if (!CreateDirectoryW(current.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
    if (!Directory(current)) return false;
    if (slash == std::string::npos) break;
    start = slash + 1;
  }
  return true;
}
bool Enumerate(const std::filesystem::path& root, const std::filesystem::path& directory,
               std::vector<std::filesystem::path>* files, unsigned depth = 0) {
  if (depth > 16 || !Directory(directory)) return false;
  WIN32_FIND_DATAW item{};
  HANDLE find = FindFirstFileW((directory / L"*").c_str(), &item);
  if (find == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
  bool ok = true;
  do {
    if (!wcscmp(item.cFileName, L".") || !wcscmp(item.cFileName, L"..")) continue;
    if ((item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { ok = false; break; }
    const auto path = directory / item.cFileName;
    std::string relative;
    const bool is_directory = (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (!SafeName("FuzeVPN/" + path.lexically_relative(root).generic_string() + (is_directory ? "/" : ""),
                  is_directory, &relative)) { ok = false; break; }
    if (is_directory) { if (!Enumerate(root, path, files, depth + 1)) { ok = false; break; } }
    else {
      if (files->size() >= kMaximumArchiveEntries) { ok = false; break; }
      files->push_back(path);
    }
  } while (FindNextFileW(find, &item));
  if (ok && GetLastError() != ERROR_NO_MORE_FILES) ok = false;
  FindClose(find);
  return ok;
}
bool ReadAccess(const std::filesystem::path& path, std::vector<BYTE>* access) {
  DWORD size = 0;
  GetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &size);
  access->resize(size);
  return size && GetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION, access->data(), size, &size);
}
// The list an update candidate is created with (PrivateCandidate in
// update_main.cpp): SYSTEM, administrators and the updating account. A folder
// restricted by a person is marked auto-inherited by Windows; this one is not.
bool PrivateCandidateAccess(std::vector<BYTE>* access) {
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  PACL list = nullptr;
  BOOL present = FALSE, defaulted = FALSE;
  if (!GetSecurityDescriptorControl(access->data(), &control, &revision) ||
      (control & (SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED)) != SE_DACL_PROTECTED ||
      !GetSecurityDescriptorDacl(access->data(), &present, &list, &defaulted) || !present || !list ||
      list->AceCount != 3) return false;
  constexpr WELL_KNOWN_SID_TYPE expected[] = {WinLocalSystemSid, WinBuiltinAdministratorsSid};
  for (DWORD index = 0; index < 3; ++index) {
    void* raw = nullptr;
    if (!GetAce(list, index, &raw)) return false;
    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
    if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Mask != FILE_ALL_ACCESS ||
        ace->Header.AceFlags != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) ||
        (index < 2 && !IsWellKnownSid(&ace->SidStart, expected[index]))) return false;
  }
  return true;
}
// The prefix and the random identifier of one update, nothing else.
bool NamedByUpdate(std::wstring_view name, std::wstring_view prefix) {
  if (name.substr(0, prefix.size()) != prefix) return false;
  std::string token;
  for (const wchar_t c : name.substr(prefix.size())) token += c < 128 ? static_cast<char>(c) : '?';
  return fuzevpn_update::ValidToken(token);
}
// A copy that an older helper closed to the other accounts has its original
// list on the backup this helper kept. Empty when no such backup is left.
std::vector<BYTE> BackupAccess(const std::filesystem::path& folder) {
  std::vector<BYTE> result;
  LONGLONG newest = 0;
  WIN32_FIND_DATAW item{};
  HANDLE find = FindFirstFileW((folder.parent_path() / (std::wstring(kBackupPrefix) + L"*")).c_str(), &item);
  if (find == INVALID_HANDLE_VALUE) return result;
  do {
    const auto backup = folder.parent_path() / item.cFileName;
    std::vector<BYTE> access;
    if (!NamedByUpdate(item.cFileName, kBackupPrefix) || !IsPortableTarget(backup) ||
        !ReadAccess(backup, &access) || PrivateCandidateAccess(&access)) continue;
    HANDLE handle = CreateFileW(backup.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) continue;
    FILE_BASIC_INFO times{};
    const bool read = GetFileInformationByHandleEx(handle, FileBasicInfo, &times, sizeof(times)) != FALSE;
    CloseHandle(handle);
    if (!read || times.ChangeTime.QuadPart <= newest) continue;
    newest = times.ChangeTime.QuadPart;
    result = std::move(access);
  } while (FindNextFileW(find, &item));
  FindClose(find);
  return result;
}
// Only what the parent folder grants, as for a file created there.
bool InheritAccess(const std::filesystem::path& path) {
  ACL none{};
  if (!InitializeAcl(&none, sizeof(none), ACL_REVISION)) return false;
  const DWORD error = SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, &none, nullptr);
  SetLastError(error);
  return error == ERROR_SUCCESS;
}
bool InheritContents(const std::filesystem::path& directory, unsigned depth = 0) {
  if (depth > 16) { SetLastError(ERROR_INVALID_DATA); return false; }
  WIN32_FIND_DATAW item{};
  HANDLE find = FindFirstFileW((directory / L"*").c_str(), &item);
  if (find == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
  DWORD error = ERROR_SUCCESS;
  do {
    if (!wcscmp(item.cFileName, L".") || !wcscmp(item.cFileName, L"..") ||
        (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
    const auto path = directory / item.cFileName;
    if (!InheritAccess(path) || ((item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !InheritContents(path, depth + 1))) { error = GetLastError(); break; }
  } while (FindNextFileW(find, &item));
  if (error == ERROR_SUCCESS && GetLastError() != ERROR_NO_MORE_FILES) error = GetLastError();
  FindClose(find);
  SetLastError(error);
  return error == ERROR_SUCCESS;
}
struct Output {
  decltype(&WriteFile) write_file = WriteFile;
  HANDLE handle = INVALID_HANDLE_VALUE;
  uint64_t written = 0, limit = 0;
  uint32_t crc = 0xffffffffu;
  // Of a refused write, which says nothing about the archive.
  DWORD error = ERROR_SUCCESS;
  ~Output() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
  bool Write(const BYTE* bytes, size_t length) {
    if (length > limit - written || length > MAXDWORD) return false;
    DWORD actual = 0;
    if (!write_file(handle, bytes, static_cast<DWORD>(length), &actual, nullptr) || actual != length) {
      error = actual == 0 ? GetLastError() : ERROR_WRITE_FAULT;
      if (error == ERROR_SUCCESS) error = ERROR_WRITE_FAULT;
      return false;
    }
    written += length; crc = Crc(crc, bytes, length);
    return true;
  }
};
int InflateOutput(const void* data, int length, void* context) {
  return length >= 0 && static_cast<Output*>(context)->Write(static_cast<const BYTE*>(data), length);
}
struct CentralDirectory {
  uint32_t offset = 0;
  unsigned count = 0;
  std::vector<BYTE> records;
};
bool ReadCentralDirectory(HANDLE archive, CentralDirectory* directory, Failure* failure) {
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(archive, &size) || size.QuadPart < 22 ||
      static_cast<uint64_t>(size.QuadPart) > fuzevpn_update::kMaximumDownloadBytes)
    return Fail(failure, "update_archive_invalid", "portable_archive");
  const uint64_t length = static_cast<uint64_t>(size.QuadPart);
  const auto tail_size = static_cast<DWORD>(std::min<uint64_t>(length, 65557));
  std::vector<BYTE> tail(tail_size);
  if (!Read(archive, length - tail_size, tail.data(), tail_size))
    return Fail(failure, "update_archive_invalid", "portable_archive", GetLastError());
  size_t end = tail.size();
  for (size_t i = tail.size() - 22;; --i) {
    if (U32(tail.data() + i) == 0x06054b50 && i + 22 + U16(tail.data() + i + 20) == tail.size()) { end = i; break; }
    if (i == 0) break;
  }
  if (end == tail.size()) return Fail(failure, "update_archive_invalid", "portable_archive");
  const BYTE* eocd = tail.data() + end;
  const unsigned count = U16(eocd + 10);
  const uint32_t central_size = U32(eocd + 12), central_offset = U32(eocd + 16);
  if (U16(eocd + 4) || U16(eocd + 6) || U16(eocd + 8) != count || !count ||
      count == 65535 || count > kMaximumArchiveEntries || central_size > 1024 * 1024 ||
      static_cast<uint64_t>(central_offset) + central_size != length - tail_size + end)
    return Fail(failure, count > kMaximumArchiveEntries ? "update_archive_too_large" :
        "update_archive_invalid", "portable_archive");
  directory->offset = central_offset;
  directory->count = count;
  directory->records.resize(central_size);
  if (!Read(archive, central_offset, directory->records.data(), central_size))
    return Fail(failure, "update_archive_invalid", "portable_archive", GetLastError());
  return true;
}
bool ParseEntries(const CentralDirectory& directory, std::vector<Entry>* entries, Failure* failure) {
  std::set<std::string> names, file_names;
  const auto& central = directory.records;
  size_t position = 0;
  uint64_t expanded = 0;
  for (unsigned i = 0; i < directory.count; ++i) {
    if (central.size() - position < 46 || U32(central.data() + position) != 0x02014b50)
      return Fail(failure, "update_archive_invalid", "portable_archive");
    const BYTE* header = central.data() + position;
    const unsigned name_size = U16(header + 28), extra_size = U16(header + 30), comment_size = U16(header + 32);
    const size_t record_size = 46ull + name_size + extra_size + comment_size;
    if (!name_size || record_size > central.size() - position || U16(header + 34))
      return Fail(failure, "update_archive_invalid", "portable_archive");
    Entry entry;
    entry.name.assign(reinterpret_cast<const char*>(header + 46), name_size);
    entry.flags = U16(header + 8); entry.method = U16(header + 10);
    entry.crc = U32(header + 16); entry.compressed = U32(header + 20);
    entry.expanded = U32(header + 24); entry.offset = U32(header + 42);
    entry.directory = entry.name.back() == '/';
    const uint32_t attributes = U32(header + 38), unix_type = (attributes >> 16) & 0170000;
    if ((entry.flags & ~0x080e) != 0 || (entry.method != 0 && entry.method != 8) ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (unix_type && unix_type != 0100000 && unix_type != 0040000) ||
        (unix_type == 0040000 && !entry.directory) ||
        !SafeName(entry.name, entry.directory, &entry.relative) ||
        !ExtraSafe(header + 46 + name_size, extra_size) ||
        !names.insert(Lower(entry.relative)).second)
      return Fail(failure, "update_archive_unsafe", "portable_archive");
    if ((entry.directory && (entry.expanded || entry.compressed || entry.crc)) ||
        entry.expanded > kMaximumEntryBytes || entry.compressed > fuzevpn_update::kMaximumDownloadBytes ||
        entry.expanded > kMaximumExpandedBytes - expanded ||
        (entry.method == 0 && entry.compressed != entry.expanded))
      return Fail(failure, "update_archive_too_large", "portable_archive");
    expanded += entry.expanded;
    if (!entry.directory) file_names.insert(Lower(entry.relative));
    entries->push_back(std::move(entry));
    position += record_size;
  }
  if (position != central.size()) return Fail(failure, "update_archive_invalid", "portable_archive");
  for (const auto& name : names) {
    for (auto slash = name.find('/'); slash != std::string::npos; slash = name.find('/', slash + 1))
      if (file_names.count(name.substr(0, slash))) return Fail(failure, "update_archive_unsafe", "portable_archive");
  }
  return true;
}
// Finds the data of one entry behind its local record, which must agree with
// the central metadata.
bool LocateEntry(HANDLE archive, uint32_t central_offset, Entry* entry) {
  std::array<BYTE, 30> local{};
  if (entry->offset > central_offset || central_offset - entry->offset < local.size() ||
      !Read(archive, entry->offset, local.data(), static_cast<DWORD>(local.size())) ||
      U32(local.data()) != 0x04034b50 || U16(local.data() + 6) != entry->flags ||
      U16(local.data() + 8) != entry->method || U16(local.data() + 26) != entry->name.size())
    return false;
  const unsigned extra_size = U16(local.data() + 28);
  std::vector<BYTE> extra(entry->name.size() + extra_size);
  entry->data_offset = static_cast<uint64_t>(entry->offset) + local.size() + extra.size();
  if (entry->data_offset > central_offset || entry->compressed > central_offset - entry->data_offset ||
      !Read(archive, entry->offset + local.size(), extra.data(), static_cast<DWORD>(extra.size())) ||
      !std::equal(entry->name.begin(), entry->name.end(), extra.begin()) ||
      !ExtraSafe(extra.data() + entry->name.size(), extra_size))
    return false;
  entry->end_offset = entry->data_offset + entry->compressed;
  if ((entry->flags & 8) == 0) {
    if (U32(local.data() + 14) != entry->crc || U32(local.data() + 18) != entry->compressed ||
        U32(local.data() + 22) != entry->expanded)
      return false;
  } else {
    std::array<BYTE, 16> descriptor{};
    if (entry->end_offset > central_offset || central_offset - entry->end_offset < 12 ||
        !Read(archive, entry->end_offset, descriptor.data(), 12))
      return false;
    unsigned offset = 0;
    if (U32(descriptor.data()) == 0x08074b50) {
      if (central_offset - entry->end_offset < 16 || !Read(archive, entry->end_offset, descriptor.data(), 16))
        return false;
      offset = 4;
    }
    if (U32(descriptor.data() + offset) != entry->crc || U32(descriptor.data() + offset + 4) != entry->compressed ||
        U32(descriptor.data() + offset + 8) != entry->expanded)
      return false;
    entry->end_offset += offset + 12;
  }
  return true;
}
// Local records may not overlap nor leave a gap before the central directory.
bool LocateEntries(HANDLE archive, uint32_t central_offset, std::vector<Entry>* entries) {
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  for (auto& entry : *entries) {
    if (!LocateEntry(archive, central_offset, &entry)) return false;
    ranges.emplace_back(entry.offset, entry.end_offset);
  }
  std::sort(ranges.begin(), ranges.end());
  uint64_t last = 0;
  for (const auto& range : ranges) {
    if (range.first != last) return false;
    last = range.second;
  }
  return last == central_offset;
}
bool ExtractFile(HANDLE archive, const Entry& entry, const std::filesystem::path& destination,
                 decltype(&WriteFile) write_file, Failure* failure) {
  const auto slash = entry.relative.rfind('/');
  if (slash != std::string::npos && !MakeDirectories(destination, entry.relative.substr(0, slash)))
    return Fail(failure, "update_archive_extract_failed", "portable_extract", GetLastError());
  const auto path = destination / fuzevpn_update::Wide(entry.relative);
  Output output;
  output.write_file = write_file;
  output.limit = entry.expanded;
  output.handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (output.handle == INVALID_HANDLE_VALUE)
    return Fail(failure, "update_archive_extract_failed", "portable_extract", GetLastError());
  std::vector<BYTE> compressed(entry.compressed);
  if (!Read(archive, entry.data_offset, compressed.data(), entry.compressed))
    return Fail(failure, "update_archive_extract_failed", "portable_extract", GetLastError());
  bool copied = false;
  if (entry.method == 0) copied = output.Write(compressed.data(), compressed.size());
  else {
    size_t consumed = compressed.size();
    copied = tinfl_decompress_mem_to_callback(compressed.data(), &consumed,
        InflateOutput, &output, 0) != 0 && consumed == compressed.size();
  }
  if (output.error != ERROR_SUCCESS)
    return Fail(failure, "update_archive_extract_failed", "portable_extract", output.error);
  if (!copied || output.written != entry.expanded || (output.crc ^ 0xffffffffu) != entry.crc)
    return Fail(failure, "update_archive_invalid", "portable_extract");
  if (!FlushFileBuffers(output.handle))
    return Fail(failure, "update_archive_extract_failed", "portable_extract", GetLastError());
  return true;
}
}  // namespace

bool ParseInventory(std::string_view text, Inventory* inventory) {
  if (!inventory || text.empty() || text.size() > kMaximumInventoryBytes || text.back() != '\n' ||
      text.find('\0') != std::string_view::npos || text.find('\r') != std::string_view::npos) return false;
  std::vector<std::string_view> lines;
  for (size_t start = 0; start < text.size();) {
    const auto end = text.find('\n', start);
    lines.push_back(text.substr(start, end - start));
    if (lines.size() > kMaximumArchiveEntries + 3) return false;
    start = end + 1;
  }
  Inventory parsed;
  if (lines.size() < 4 || lines[0] != "FUZEVPN_PORTABLE_V1" || lines[1].rfind("version=", 0) != 0 ||
      !fuzevpn_update::ParseVersion(std::string(lines[1].substr(8)), &parsed.version) ||
      lines[2] != kInventoryExclusions) return false;
  std::set<std::string> names;
  uint64_t total = 0;
  for (size_t index = 3; index < lines.size(); ++index) {
    const auto line = lines[index];
    const auto first = line.find('\t');
    const auto second = first == std::string_view::npos ? first : line.find('\t', first + 1);
    InventoryFile file;
    std::string relative;
    if (line.rfind("file=", 0) != 0 || first == std::string_view::npos || second == std::string_view::npos ||
        line.find('\t', second + 1) != std::string_view::npos ||
        !InventorySize(line.substr(5, first - 5), &file.size) ||
        file.size > kMaximumExpandedBytes - total) return false;
    file.sha256 = Lower(std::string(line.substr(first + 1, second - first - 1)));
    file.relative_path = std::string(line.substr(second + 1));
    if (!fuzevpn_update::ValidHash(file.sha256) ||
        !SafeName("FuzeVPN/" + file.relative_path, false, &relative) ||
        InventoryExcluded(relative) || !names.insert(Lower(relative)).second) return false;
    total += file.size;
    parsed.files.push_back(std::move(file));
  }
  for (const auto& name : names)
    for (auto slash = name.find('/'); slash != std::string::npos; slash = name.find('/', slash + 1))
      if (names.count(name.substr(0, slash))) return false;
  *inventory = std::move(parsed);
  return true;
}

bool VerifyInventoryFiles(const std::filesystem::path& root, const Inventory& inventory, Failure* failure) {
  if (failure) *failure = {};
  std::vector<std::filesystem::path> paths;
  if (!root.is_absolute() || root == root.root_path() || inventory.files.empty() ||
      inventory.files.size() > kMaximumArchiveEntries || !Enumerate(root, root, &paths))
    return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
  std::map<std::string, const InventoryFile*> expected;
  uint64_t total = 0;
  for (const auto& file : inventory.files) {
    std::string relative;
    if (!file.size || file.size > kMaximumEntryBytes || file.size > kMaximumExpandedBytes - total ||
        !fuzevpn_update::ValidHash(file.sha256) || !SafeName("FuzeVPN/" + file.relative_path, false, &relative) ||
        InventoryExcluded(relative) || !expected.emplace(Lower(relative), &file).second)
      return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
    total += file.size;
  }
  std::vector<std::unique_ptr<PinnedFile>> pins;
  size_t matched = 0;
  for (const auto& path : paths) {
    const auto name = Lower(path.lexically_relative(root).generic_string());
    if (InventoryExcluded(name)) continue;
    const auto entry = expected.find(name);
    if (entry == expected.end()) return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
    auto file = std::make_unique<PinnedFile>();
    LARGE_INTEGER size{};
    if (!file->Open(path, true) || !GetFileSizeEx(file->get(), &size) ||
        size.QuadPart != static_cast<LONGLONG>(entry->second->size) ||
        !fuzevpn_update::MatchesHash(file->get(), entry->second->sha256))
      return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
    pins.push_back(std::move(file));
    ++matched;
  }
  if (matched != expected.size()) return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
  return true;
}

bool CopyHelperForAttempt(const PinnedFile& source, const std::filesystem::path& destination,
                          Failure* failure) {
  if (failure) *failure = {};
  if (!destination.is_absolute() || destination.filename() != L"fuzevpn-update.exe" ||
      fuzevpn_installation::SamePath(source.path().wstring(), destination.wstring()))
    return Fail(failure, "update_storage_failed", "portable_helper_copy", ERROR_INVALID_PARAMETER);
  if (!DeleteFileW(destination.c_str())) {
    const DWORD error = GetLastError();
    if (error != ERROR_FILE_NOT_FOUND) return Fail(failure,
        error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION || error == ERROR_ACCESS_DENIED ?
            "update_busy" : "update_storage_failed", "portable_helper_copy", error);
  }
  HANDLE output = CreateFileW(destination.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (output == INVALID_HANDLE_VALUE)
    return Fail(failure, "update_storage_failed", "portable_helper_copy", GetLastError());
  const bool copied = fuzevpn_update::CopyFileContents(source.get(), output);
  const DWORD error = copied ? ERROR_SUCCESS : GetLastError();
  CloseHandle(output);
  if (!copied) {
    DeleteFileW(destination.c_str());
    return Fail(failure, "update_storage_failed", "portable_helper_copy", error ? error : ERROR_WRITE_FAULT);
  }
  return true;
}

bool ExtractArchive(const PinnedFile& archive, const std::string& sha256,
                    const std::filesystem::path& destination, Failure* failure,
                    decltype(&WriteFile) write_file) {
  if (failure) *failure = {};
  if (!fuzevpn_update::MatchesHash(archive.get(), sha256))
    return Fail(failure, "update_hash_mismatch", "portable_hash");
  CentralDirectory directory;
  std::vector<Entry> entries;
  if (!ReadCentralDirectory(archive.get(), &directory, failure) ||
      !ParseEntries(directory, &entries, failure)) return false;
  if (!LocateEntries(archive.get(), directory.offset, &entries))
    return Fail(failure, "update_archive_invalid", "portable_archive");
  if (!destination.is_absolute() || !EmptyDirectory(destination))
    return Fail(failure, "update_archive_extract_failed", "portable_extract", ERROR_ACCESS_DENIED);
  for (const auto& entry : entries) {
    if (!entry.directory) {
      if (!ExtractFile(archive.get(), entry, destination, write_file, failure)) return false;
    } else if (!MakeDirectories(destination, entry.relative)) {
      return Fail(failure, "update_archive_extract_failed", "portable_extract", GetLastError());
    }
  }
  return true;
}

bool IsPortableTarget(const std::filesystem::path& root, Failure* failure,
                      decltype(&GetVolumeInformationW) volume_information) {
  if (failure) *failure = {"update_portable_target_invalid", "portable_target"};
  if (!root.is_absolute() || root == root.root_path() || !Directory(root) ||
      !fuzevpn_installation::IsCanonicalLocalAbsolutePath(root.wstring())) return false;
  std::array<wchar_t, MAX_PATH> volume{};
  DWORD filesystem_flags = 0;
  if (!GetVolumePathNameW(root.c_str(), volume.data(), static_cast<DWORD>(volume.size())) ||
      !volume_information(volume.data(), nullptr, 0, nullptr, nullptr, &filesystem_flags, nullptr, 0))
    return Fail(failure, "update_portable_target_invalid", "portable_target", GetLastError());
  if (!(filesystem_flags & FILE_PERSISTENT_ACLS))
    return Fail(failure, "update_portable_manual", "portable_target", ERROR_NOT_SUPPORTED);
  if (filesystem_flags & FILE_READ_ONLY_VOLUME)
    return Fail(failure, "update_portable_target_invalid", "portable_target", ERROR_WRITE_PROTECT);
  // The candidate is a sibling. Being allowed to write inside the existing
  // application directory alone does not permit creating that sibling.
  HANDLE parent = CreateFileW(root.parent_path().c_str(), FILE_ADD_SUBDIRECTORY,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (parent == INVALID_HANDLE_VALUE)
    return Fail(failure, "update_portable_target_invalid", "portable_target", GetLastError());
  CloseHandle(parent);
  PinnedFile marker;
  if (!marker.Open(root / L"fuzevpn.portable", true)) return false;
  constexpr char contents[] = "FuzeVPN portable v1\n";
  LARGE_INTEGER size{};
  std::array<char, sizeof(contents) - 1> bytes{};
  const bool valid = GetFileSizeEx(marker.get(), &size) && size.QuadPart == static_cast<LONGLONG>(bytes.size()) &&
      Read(marker.get(), 0, bytes.data(), static_cast<DWORD>(bytes.size())) &&
      std::equal(bytes.begin(), bytes.end(), contents);
  if (valid && failure) *failure = {};
  return valid;
}
bool CanReplaceTarget(const std::filesystem::path& target, bool elevated, Failure* failure) {
  if (elevated) return Fail(failure, "update_portable_manual", "environment", ERROR_ACCESS_DENIED);
  constexpr size_t candidate = kCandidatePrefix.size() + 32;
  if (target.parent_path().native().size() + 1 + candidate + 1 + kMaximumBundlePath >= MAX_PATH)
    return Fail(failure, "update_portable_manual", "environment", ERROR_FILENAME_EXCED_RANGE);
  return IsPortableTarget(target, failure);
}
namespace {
bool CheckExecutable(const PinnedFile& file, const std::string& name, const fuzevpn_update::Version& target,
                     const std::vector<BYTE>& publisher, Failure* failure) {
  if (!fuzevpn_update::MatchesBuildArchitecture(file.get()))
    return Fail(failure, "update_package_architecture_mismatch", "portable_bundle");
  std::vector<BYTE> subject;
  LONG status = ERROR_SUCCESS;
  const bool product = name == "fuzevpn_windows.exe" || name == "fuzevpn-service.exe" ||
      name == "fuzevpn-runtime.exe" || name == "fuzevpn-update.exe" ||
      name == "fuzevpn-tunnel.exe";
  // The FuzeVPN executables (whose embedded resources bind every other
  // byte of the bundle) need a definitive revocation answer: offline, the
  // update is refused with CERT_E_REVOCATION_FAILURE and retried later.
  if (!fuzevpn_update::TrustedPublisher(file, &subject, &status, true, product))
    return Fail(failure, "update_signature_invalid", "portable_bundle", 0, status);
  if (product) {
    fuzevpn_update::Version version;
    if (!fuzevpn_update::SamePublisher(subject, publisher))
      return Fail(failure, "update_publisher_mismatch", "portable_bundle");
    if (!fuzevpn_update::ReadVersion(file.path(), &version, true) || !(version == target))
      return Fail(failure, "update_package_version_mismatch", "portable_bundle");
  }
  return true;
}
bool SnapshotMatchesBuild(HANDLE file) {
  // Flutter AOT snapshots use ELF64 on Windows. Resource 301 binds their
  // exact bytes to the FuzeVPN signer; inspect the target without loading it.
  std::array<BYTE, 64> elf{};
  const unsigned machine = fuzevpn_architecture::kBuildMachine ==
      fuzevpn_architecture::kX64Machine ? 62 : 183;
  return Read(file, 0, elf.data(), static_cast<DWORD>(elf.size())) &&
      elf[0] == 0x7f && elf[1] == 'E' && elf[2] == 'L' && elf[3] == 'F' &&
      elf[4] == 2 && elf[5] == 1 && elf[6] == 1 && U16(elf.data() + 18) == machine;
}
// The resources of the authenticated runtime must describe the pinned files.
bool CheckManifests(const std::filesystem::path& root, const fuzevpn_update::Version& target,
                    Failure* failure) {
  fuzevpn_portable::Manifest manifest;
  DWORD error = ERROR_SUCCESS;
  if (!fuzevpn_portable::ReadEmbeddedManifest(root / L"fuzevpn-runtime.exe", &manifest, &error) ||
      !(manifest.version == target) || !fuzevpn_portable::VerifyManifestFiles(root, manifest, &error))
    return Fail(failure, "update_portable_manifest_invalid", "portable_manifest", error);
  PinnedFile manifest_file;
  if (!manifest_file.Open(root / L"portable-runtime.manifest", true) ||
      !fuzevpn_update::MatchesHash(manifest_file.get(), manifest.sha256))
    return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
  // Resource 301 binds every frontend byte to the already authenticated FuzeVPN
  // runtime signer. The API-supplied ZIP hash alone cannot authorize AOT/assets
  // or a replacement DLL signed by another trusted publisher.
  PinnedFile inventory_carrier;
  Inventory inventory;
  if (!inventory_carrier.Open(root / L"fuzevpn-runtime.exe", true) ||
      !ReadEmbeddedInventory(inventory_carrier, &inventory) || !(inventory.version == target) ||
      !VerifyInventoryFiles(root, inventory, failure))
    return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
  return true;
}
}  // namespace

bool ValidateBundle(const std::filesystem::path& root, const fuzevpn_update::Version& target,
                    const std::vector<BYTE>& publisher, Failure* failure,
                    const std::atomic<bool>* cancelled) {
  if (failure) *failure = {};
  if (!IsPortableTarget(root)) return Fail(failure, "update_portable_target_invalid", "portable_bundle");
  std::vector<std::filesystem::path> paths;
  if (!Enumerate(root, root, &paths)) return Fail(failure, "update_archive_unsafe", "portable_bundle");
  std::vector<std::unique_ptr<PinnedFile>> pins;
  uint64_t total = 0;
  std::set<std::string> names;
  for (const auto& path : paths) {
    // Each signature can wait for the certificate services.
    if (cancelled && *cancelled) return Fail(failure, "update_cancelled", "portable_bundle");
    auto file = std::make_unique<PinnedFile>();
    LARGE_INTEGER size{};
    if (!file->Open(path, true) || !GetFileSizeEx(file->get(), &size) || size.QuadPart <= 0 ||
        static_cast<uint64_t>(size.QuadPart) > kMaximumExpandedBytes - total)
      return Fail(failure, "update_archive_unsafe", "portable_bundle");
    total += static_cast<uint64_t>(size.QuadPart);
    const auto name = Lower(path.lexically_relative(root).generic_string());
    if (!names.insert(name).second) return Fail(failure, "update_archive_unsafe", "portable_bundle");
    const auto extension = Lower(path.extension().string());
    std::array<BYTE, 2> magic{};
    const bool pe = Read(file->get(), 0, magic.data(), 2) && magic[0] == 'M' && magic[1] == 'Z';
    if (pe || extension == ".exe" || extension == ".dll" || extension == ".sys") {
      if (!CheckExecutable(*file, name, target, publisher, failure)) return false;
    }
    if (name == "data/app.so" && !SnapshotMatchesBuild(file->get()))
      return Fail(failure, "update_package_architecture_mismatch", "portable_bundle");
    pins.push_back(std::move(file));
  }
  for (const char* required : {"fuzevpn_windows.exe", "fuzevpn-service.exe", "fuzevpn-runtime.exe",
      "fuzevpn-update.exe", "fuzevpn-tunnel.exe", "flutter_windows.dll", "data/app.so", "data/icudtl.dat",
      "data/flutter_assets/assetmanifest.bin", "portable-runtime.manifest", "fuzevpn_tray.ico"})
    if (!names.count(required)) return Fail(failure, "update_portable_manifest_invalid", "portable_manifest");
  return CheckManifests(root, target, failure);
}
bool RemoveStaging(const std::filesystem::path& root) {
  if (!root.is_absolute() || root == root.root_path()) return false;
  unsigned count = 0;
  return DeleteTree(root, 0, &count);
}
void RemoveOldCandidates(const std::filesystem::path& target) {
  constexpr uint64_t age = 60ull * 60 * 10000000;
  FILETIME current{};
  GetSystemTimeAsFileTime(&current);
  const uint64_t now = (static_cast<uint64_t>(current.dwHighDateTime) << 32) | current.dwLowDateTime;
  std::vector<std::filesystem::path> old;
  WIN32_FIND_DATAW item{};
  HANDLE find = FindFirstFileW((target.parent_path() / (std::wstring(kCandidatePrefix) + L"*")).c_str(), &item);
  if (find == INVALID_HANDLE_VALUE) return;
  do {
    const uint64_t created = (static_cast<uint64_t>(item.ftCreationTime.dwHighDateTime) << 32) |
        item.ftCreationTime.dwLowDateTime;
    const auto candidate = target.parent_path() / item.cFileName;
    std::vector<BYTE> access;
    if (NamedByUpdate(item.cFileName, kCandidatePrefix) && created < now && now - created >= age &&
        Directory(candidate) && !fuzevpn_installation::SamePath(candidate.wstring(), target.wstring()) &&
        ReadAccess(candidate, &access) && PrivateCandidateAccess(&access))
      old.push_back(candidate);
  } while (FindNextFileW(find, &item));
  FindClose(find);
  for (const auto& candidate : old) RemoveStaging(candidate);
}
bool RestoreFolderAccess(const std::filesystem::path& folder, const std::filesystem::path& previous) {
  std::vector<BYTE> access;
  if (!ReadAccess(previous, &access)) return false;
  if (PrivateCandidateAccess(&access)) access = BackupAccess(previous);
  if (access.empty()) return InheritAccess(folder) && InheritContents(folder);
  // The exact list, inherited entries included: a folder moved here keeps the
  // rights of the place it came from.
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (!GetSecurityDescriptorControl(access.data(), &control, &revision) ||
      ((control & SE_DACL_AUTO_INHERITED) && !SetSecurityDescriptorControl(access.data(),
          SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERIT_REQ))) return false;
  return SetFileSecurityW(folder.c_str(), DACL_SECURITY_INFORMATION, access.data()) &&
      InheritContents(folder);
}
bool RepairUpdatedFolderAccess(const std::filesystem::path& folder) {
  std::vector<BYTE> access;
  if (!ReadAccess(folder, &access)) return false;
  return !PrivateCandidateAccess(&access) || RestoreFolderAccess(folder, folder);
}
bool ReplaceDirectory(const std::filesystem::path& target, const std::filesystem::path& candidate,
                      const std::filesystem::path& backup, Failure* failure) {
  if (failure) *failure = {};
  if (!target.is_absolute() || !candidate.is_absolute() || !backup.is_absolute() ||
      target.parent_path() != candidate.parent_path() || target.parent_path() != backup.parent_path() ||
      target == candidate || target == backup || candidate == backup ||
      !IsPortableTarget(target) || !IsPortableTarget(candidate) ||
      GetFileAttributesW(backup.c_str()) != INVALID_FILE_ATTRIBUTES)
    return Fail(failure, "update_portable_target_invalid", "portable_target", ERROR_ACCESS_DENIED);
  // Before any rename: nothing has moved yet if this fails.
  if (!RestoreFolderAccess(candidate, target))
    return Fail(failure, "update_portable_replace_failed", "portable_replace", GetLastError());
  // The elevated helper runs from this folder until the engine has closed the
  // VPN and the installed service is back, some time after the interface left.
  if (!Rename(target, backup, 60000))
    return Fail(failure, "update_portable_replace_failed", "portable_replace", GetLastError());
  if (Rename(candidate, target)) return true;
  const DWORD error = GetLastError();
  if (!Rename(backup, target))
    return Fail(failure, "update_portable_replace_failed", "portable_rollback", GetLastError());
  return Fail(failure, "update_portable_replace_failed", "portable_replace", error);
}

DWORD WaitForPortableParent(HANDLE parent, HANDLE cancel, DWORD timeout_ms) {
  const HANDLE handles[] = {cancel, parent};
  const DWORD wait = WaitForMultipleObjects(cancel ? 2 : 1, cancel ? handles : handles + 1,
                                            FALSE, timeout_ms);
  if (wait == WAIT_FAILED) return GetLastError();
  if (wait == WAIT_TIMEOUT) return ERROR_TIMEOUT;
  if (cancel && wait == WAIT_OBJECT_0) return ERROR_CANCELLED;
  return wait == WAIT_OBJECT_0 + (cancel ? 1u : 0u) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

namespace {
constexpr char kFirstFrameArgument[] = "--fuzevpn-portable-ready=";
std::wstring FirstFrameEvent(const std::string& token) {
  return L"Local\\FuzeVPN-PortableFirstFrame-" + fuzevpn_update::Wide(token);
}
enum class Startup { ready, failed, unconfirmed };

// Only an observed exit or a failed launch makes it safe to move the target
// back. A slow or stalled process can still have the new tree mapped.
Startup Restart(const std::filesystem::path& target, bool confirm, DWORD timeout, DWORD* error) {
  const auto executable = target / L"fuzevpn_windows.exe";
  std::wstring command = L"\"" + executable.wstring() + L"\"";
  struct Event {
    HANDLE value = nullptr;
    ~Event() { if (value) CloseHandle(value); }
  } ready;
  if (confirm) {
    const auto token = fuzevpn_update::NewToken();
    if (token.empty()) { *error = ERROR_GEN_FAILURE; return Startup::failed; }
    ready.value = CreateEventW(nullptr, TRUE, FALSE, FirstFrameEvent(token).c_str());
    const DWORD created = GetLastError();
    if (!ready.value || created == ERROR_ALREADY_EXISTS) {
      *error = created;
      return Startup::failed;
    }
    command += L" " + fuzevpn_update::Wide(kFirstFrameArgument + token);
  }
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, 0,
                      nullptr, target.c_str(), &startup, &process)) {
    *error = GetLastError();
    return Startup::failed;
  }
  CloseHandle(process.hThread);
  Startup result = Startup::ready;
  if (confirm) {
    const HANDLE handles[] = {process.hProcess, ready.value};
    const DWORD wait = WaitForMultipleObjects(2, handles, FALSE, timeout);
    if (wait == WAIT_OBJECT_0) {
      *error = ERROR_PROCESS_ABORTED;
      result = Startup::failed;
    } else if (wait != WAIT_OBJECT_0 + 1) {
      *error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
      result = Startup::unconfirmed;
    }
  }
  CloseHandle(process.hProcess);
  return result;
}
}  // namespace

bool SignalPortableFirstFrame(std::string_view argument) {
  if (argument.rfind(kFirstFrameArgument, 0) != 0) return false;
  const std::string token(argument.substr(sizeof(kFirstFrameArgument) - 1));
  if (!fuzevpn_update::ValidToken(token)) return false;
  HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, FirstFrameEvent(token).c_str());
  if (!ready) return false;
  const bool signalled = SetEvent(ready) != FALSE;
  CloseHandle(ready);
  return signalled;
}
void CompletePortableStart(const std::vector<std::string>& arguments, const std::filesystem::path& folder) {
  for (const auto& argument : arguments)
    if (SignalPortableFirstFrame(argument)) break;
  if (IsPortableTarget(folder)) RepairUpdatedFolderAccess(folder);
}

bool ReplaceAndRestart(const std::filesystem::path& target, const std::filesystem::path& candidate,
                       const std::filesystem::path& backup, Failure* failure, DWORD startup_timeout_ms) {
  DWORD ignored = ERROR_SUCCESS;
  Failure local;
  if (!failure) failure = &local;
  if (!candidate.is_absolute() || candidate.parent_path() != target.parent_path() ||
      candidate == target || candidate == backup || target == backup)
    return Fail(failure, "update_portable_target_invalid", "portable_target", ERROR_INVALID_PARAMETER);
  if (!ReplaceDirectory(target, candidate, backup, failure)) {
    if (failure->stage != "portable_rollback") Restart(target, false, 0, &ignored);
    RemoveStaging(candidate);
    return false;
  }
  DWORD error = ERROR_SUCCESS;
  const auto started = Restart(target, true, startup_timeout_ms, &error);
  // The backup belongs to the user. Even an apparently pristine installation
  // can contain edits to files excluded from the signed inventory.
  if (started == Startup::ready) return true;
  if (started == Startup::failed) {
    if (!Rename(target, candidate) || !Rename(backup, target))
      return Fail(failure, "update_portable_replace_failed", "portable_rollback", GetLastError());
    Restart(target, false, 0, &ignored);
    RemoveStaging(candidate);
  }
  return Fail(failure, "update_install_failed", "portable_restart", error);
}
}  // namespace fuzevpn_portable_update
