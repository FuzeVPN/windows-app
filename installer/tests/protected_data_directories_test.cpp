// SPDX-License-Identifier: MPL-2.0
// Exercises the MSI's machine-data directory policy on real NTFS objects in a
// private temporary folder: pre-created hostile directories and junctions are
// renamed aside without touching their contents or targets, trusted trees are
// deleted without following links, and a tree held open is left intact. It
// never touches %ProgramData%, %ProgramFiles% or any installed product.
#include "../protected_data_directories.h"

#include <winioctl.h>

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace data = fuzevpn::installer::data;
namespace fs = std::filesystem;

namespace {
int failures = 0;
void Check(bool condition, const char* message) {
  if (condition) return;
  std::cerr << "Machine data directory regression: " << message << '\n';
  ++failures;
}

// Tests run unprivileged: a directory is "trusted" here when its DACL is
// protected and grants nothing to Everyone, Authenticated Users or Users.
bool TestTrust(PSECURITY_DESCRIPTOR descriptor) {
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  PACL acl = nullptr;
  BOOL present = FALSE, defaulted = FALSE;
  if (!GetSecurityDescriptorControl(descriptor, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
      !GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl) return false;
  for (DWORD index = 0; index < acl->AceCount; ++index) {
    void* raw = nullptr;
    if (!GetAce(acl, index, &raw)) return false;
    if (static_cast<ACE_HEADER*>(raw)->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
    PSID sid = &static_cast<ACCESS_ALLOWED_ACE*>(raw)->SidStart;
    if (IsWellKnownSid(sid, WinWorldSid) || IsWellKnownSid(sid, WinAuthenticatedUserSid) ||
        IsWellKnownSid(sid, WinBuiltinUsersSid)) return false;
  }
  return true;
}

constexpr wchar_t kTestPrivateSddl[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";
constexpr wchar_t kHostileSddl[] = L"D:P(A;OICI;FA;;;WD)";

bool MakeDirectory(const fs::path& path, const wchar_t* sddl) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr))
    return false;
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
  const bool created = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
  LocalFree(descriptor);
  return created;
}

bool WriteFile(const fs::path& path, const char* text) {
  std::ofstream output(path, std::ios::binary);
  output << text;
  return static_cast<bool>(output);
}

bool Exists(const fs::path& path) {
  return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Mount-point reparse buffer (ntifs.h REPARSE_DATA_BUFFER, MountPointReparseBuffer).
bool MakeJunction(const fs::path& link, const fs::path& target) {
  if (!CreateDirectoryW(link.c_str(), nullptr)) return false;
  data::ScopedHandle handle(CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!handle.valid()) return false;
  const std::wstring substitute = L"\\??\\" + target.wstring();
  const std::wstring print = target.wstring();
  const USHORT substitute_bytes = static_cast<USHORT>(substitute.size() * sizeof(wchar_t));
  const USHORT print_bytes = static_cast<USHORT>(print.size() * sizeof(wchar_t));
  const USHORT path_buffer = static_cast<USHORT>(substitute_bytes + print_bytes + 2 * sizeof(wchar_t));
  std::vector<unsigned char> buffer(8 + 8 + path_buffer, 0);
  auto put16 = [&buffer](std::size_t offset, USHORT value) { std::memcpy(buffer.data() + offset, &value, 2); };
  const DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
  std::memcpy(buffer.data(), &tag, 4);
  put16(4, static_cast<USHORT>(8 + path_buffer));  // ReparseDataLength
  put16(8, 0);                                     // SubstituteNameOffset
  put16(10, substitute_bytes);                     // SubstituteNameLength
  put16(12, static_cast<USHORT>(substitute_bytes + sizeof(wchar_t)));  // PrintNameOffset
  put16(14, print_bytes);                          // PrintNameLength
  std::memcpy(buffer.data() + 16, substitute.c_str(), substitute_bytes);
  std::memcpy(buffer.data() + 16 + substitute_bytes + sizeof(wchar_t), print.c_str(), print_bytes);
  DWORD returned = 0;
  return DeviceIoControl(handle.get(), FSCTL_SET_REPARSE_POINT, buffer.data(),
                         static_cast<DWORD>(buffer.size()), nullptr, 0, &returned, nullptr) != FALSE;
}

fs::path NewScratch() {
  wchar_t temp[MAX_PATH + 1]{};
  const DWORD length = GetTempPathW(MAX_PATH + 1, temp);
  if (!length || length > MAX_PATH) return {};
  GUID id{};
  wchar_t text[40]{};
  if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, text, 40)) return {};
  const auto scratch = fs::path(temp) / (std::wstring(L"fuzevpn-machine-data-test-") + std::wstring(text + 1, 36));
  // The scratch root is private to this account so its children inherit nothing broader.
  return MakeDirectory(scratch, kTestPrivateSddl) ? fs::canonical(scratch) : fs::path{};
}

std::vector<fs::path> Siblings(const fs::path& parent, const std::wstring& prefix) {
  std::vector<fs::path> found;
  std::error_code ignored;
  for (const auto& entry : fs::directory_iterator(parent, ignored))
    if (entry.path().filename().wstring().rfind(prefix, 0) == 0) found.push_back(entry.path());
  return found;
}
}  // namespace

int main() {
  const auto scratch = NewScratch();
  if (scratch.empty()) {
    std::cerr << "Cannot create the private scratch folder.\n";
    return 1;
  }
  DWORD error = ERROR_SUCCESS;
  data::State state = data::State::trusted;

  // Absent, then created with the requested protected descriptor.
  const auto fresh = scratch / L"FuzeVPN";
  Check(data::Inspect(fresh, TestTrust, &state, &error) && state == data::State::absent, "absent root reported absent");
  std::vector<fs::path> quarantined;
  Check(data::EnsureProtectedDirectory(fresh, kTestPrivateSddl, TestTrust, &quarantined, &error) &&
        quarantined.empty(), "absent root is created");
  Check(data::Inspect(fresh, TestTrust, &state, &error) && state == data::State::trusted, "created root is trusted");
  Check(data::EnsureProtectedDirectory(fresh, kTestPrivateSddl, TestTrust, &quarantined, &error) &&
        quarantined.empty(), "a trusted root is kept as is");

  // A pre-created world-writable directory is renamed aside with its content.
  const auto hostile = scratch / L"FuzeVPN-Updates";
  Check(MakeDirectory(hostile, kHostileSddl) && WriteFile(hostile / L"planted.txt", "planted"),
        "fixture: hostile directory");
  Check(data::Inspect(hostile, data::TrustedMachineDirectory, &state, &error) && state == data::State::untrusted,
        "the production policy rejects a world-writable directory");
  Check(data::Inspect(hostile, TestTrust, &state, &error) && state == data::State::untrusted,
        "a world-writable directory is untrusted");
  quarantined.clear();
  Check(data::EnsureProtectedDirectory(hostile, kTestPrivateSddl, TestTrust, &quarantined, &error) &&
        quarantined.size() == 1, "a hostile directory is replaced");
  Check(data::Inspect(hostile, TestTrust, &state, &error) && state == data::State::trusted,
        "the replacement is protected");
  Check(!Exists(hostile / L"planted.txt"), "the replacement starts empty");
  Check(quarantined.size() == 1 && Exists(quarantined[0] / L"planted.txt"),
        "the planted content is preserved, not deleted");

  // A junction named like the root is renamed as a link; its target is untouched.
  const auto outside = scratch / L"outside";
  Check(MakeDirectory(outside, kTestPrivateSddl) && WriteFile(outside / L"sentinel.txt", "keep"),
        "fixture: junction target");
  const auto junction_root = scratch / L"JunctionRoot";
  if (MakeJunction(junction_root, outside)) {
    Check(data::Inspect(junction_root, TestTrust, &state, &error) && state == data::State::untrusted,
          "a junction is never trusted, even to a trusted target");
    quarantined.clear();
    Check(data::EnsureProtectedDirectory(junction_root, kTestPrivateSddl, TestTrust, &quarantined, &error) &&
          quarantined.size() == 1, "a junction root is replaced");
    Check(Exists(outside / L"sentinel.txt") && Exists(quarantined[0] / L"sentinel.txt"),
          "the junction was moved as a link and its target kept");
    Check(data::RemoveTrustedTree(quarantined[0], TestTrust, &error) == data::Removal::untrusted_kept &&
          Exists(outside / L"sentinel.txt"), "removal never follows a junction root");
  } else {
    std::cerr << "Junction fixture unavailable (error " << GetLastError() << "); junction cases skipped.\n";
  }

  // A trusted tree is deleted without following links inside it.
  const auto tree = scratch / L"Tree";
  Check(MakeDirectory(tree, kTestPrivateSddl), "fixture: trusted tree");
  CreateDirectoryW((tree / L"Runtime").c_str(), nullptr);
  CreateDirectoryW((tree / L"Runtime" / L"WireGuard").c_str(), nullptr);
  Check(WriteFile(tree / L"Runtime" / L"WireGuard" / L"tunnel.conf", "secret") &&
        WriteFile(tree / L"readonly.txt", "ro"), "fixture: tree files");
  SetFileAttributesW((tree / L"readonly.txt").c_str(), FILE_ATTRIBUTE_READONLY);
  const bool inner_junction = MakeJunction(tree / L"Runtime" / L"escape", outside);
  const bool file_link = CreateSymbolicLinkW((tree / L"link.txt").c_str(),
      (outside / L"sentinel.txt").c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != FALSE;
  {
    // A process holding a file of the tree open (as the portable engine pins
    // its cache files with read sharing only) blocks removal; nothing is deleted.
    data::ScopedHandle pin(CreateFileW((tree / L"Runtime" / L"WireGuard" / L"tunnel.conf").c_str(),
        GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    Check(pin.valid(), "fixture: pinned tree");
    Check(data::RemoveTrustedTree(tree, TestTrust, &error) == data::Removal::in_use, "a pinned tree is in use");
    Check(Exists(tree / L"Runtime" / L"WireGuard" / L"tunnel.conf"), "a pinned tree is left complete");
  }
  Check(data::RemoveTrustedTree(tree, TestTrust, &error) == data::Removal::removed, "a trusted tree is removed");
  Check(!Exists(tree) && Siblings(scratch, L"Tree.removing-").empty(), "the tree and its staging name are gone");
  Check(Exists(outside / L"sentinel.txt"), "links inside the tree were not followed");
  if (!inner_junction) std::cerr << "Inner junction fixture unavailable.\n";
  if (!file_link) std::cerr << "File symbolic link fixture unavailable (needs Developer Mode); case skipped.\n";
  Check(data::RemoveTrustedTree(tree, TestTrust, &error) == data::Removal::absent, "an absent tree is reported");

  // An untrusted tree is never deleted.
  const auto moved_hostile = Siblings(scratch, L"FuzeVPN-Updates.untrusted-");
  Check(moved_hostile.size() == 1, "exactly one quarantined hostile directory");
  for (const auto& moved : moved_hostile) {
    Check(data::RemoveTrustedTree(moved, TestTrust, &error) == data::Removal::untrusted_kept,
          "an untrusted tree is kept");
    Check(Exists(moved / L"planted.txt"), "untrusted content survives removal attempts");
  }

  // The production container check accepts the real Windows directory.
  wchar_t windows[MAX_PATH]{};
  if (GetWindowsDirectoryW(windows, MAX_PATH))
    Check(data::TrustedContainer(fs::path(windows), &error), "the Windows directory is a trusted container");
  Check(!data::TrustedContainer(fs::path(L"relative\\path"), &error), "relative containers are rejected");

  std::error_code ignored;
  for (const auto& entry : fs::recursive_directory_iterator(scratch, ignored))
    SetFileAttributesW(entry.path().c_str(), FILE_ATTRIBUTE_NORMAL);
  fs::remove_all(scratch, ignored);
  if (failures) return 1;
  std::cout << "Machine data directories: hostile objects quarantined, links never followed, "
               "pinned trees kept, trusted trees removed.\n";
  return 0;
}
