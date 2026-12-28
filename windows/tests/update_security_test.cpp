// SPDX-License-Identifier: MPL-2.0
#include "update_security.h"
#include "installation_security.h"
#include "runtime_architecture.h"
#include "single_instance_identity.h"
#include <wincrypt.h>
#include <bcrypt.h>
#include <sddl.h>
#include <softpub.h>
#include <winioctl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <cstddef>
#include <cstring>

namespace {
void Require(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}
std::vector<BYTE> Name(const wchar_t* value) {
  DWORD bytes = 0;
  Require(CertStrToNameW(X509_ASN_ENCODING, value, CERT_X500_NAME_STR, nullptr, nullptr, &bytes, nullptr) != FALSE, "name size");
  std::vector<BYTE> name(bytes);
  Require(CertStrToNameW(X509_ASN_ENCODING, value, CERT_X500_NAME_STR, nullptr, name.data(), &bytes, nullptr) != FALSE, "name");
  return name;
}
std::vector<BYTE> Identity(const wchar_t* subject, BYTE root = 1, bool verified = true) {
  fuzevpn_update::PublisherIdentity identity;
  identity.subject = Name(subject);
  identity.root_key.fill(root);
  identity.identity_verified = verified;
  return fuzevpn_update::EncodePublisherIdentity(identity);
}
std::wstring CurrentUserSid() {
  HANDLE token = nullptr;
  Require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != FALSE, "process token");
  DWORD bytes = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
  std::vector<BYTE> data(bytes);
  const bool ok = GetTokenInformation(token, TokenUser, data.data(), bytes, &bytes) != FALSE;
  CloseHandle(token);
  Require(ok, "token user");
  LPWSTR text = nullptr;
  Require(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid, &text) != FALSE,
      "user SID text");
  std::wstring result(text);
  LocalFree(text);
  return result;
}
void SecuredDirectory(const std::filesystem::path& path, const std::wstring& sddl) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
      &descriptor, nullptr) != FALSE, "fixture descriptor");
  SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
  const bool created = CreateDirectoryW(path.c_str(), &security) != FALSE;
  LocalFree(descriptor);
  Require(created, "secured directory fixture");
}
bool ProtectedDirectory(const std::filesystem::path& path) {
  HANDLE handle = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) return false;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  const bool result = GetSecurityInfo(handle, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr,
      nullptr, &descriptor) == ERROR_SUCCESS &&
      fuzevpn_installation::IsProtectedDescriptor(descriptor, true);
  if (descriptor) LocalFree(descriptor);
  CloseHandle(handle);
  return result;
}
struct MountPointBuffer {
  DWORD tag;
  WORD data_length;
  WORD reserved;
  WORD substitute_offset;
  WORD substitute_length;
  WORD print_offset;
  WORD print_length;
  wchar_t path[1];
};
void Junction(const std::filesystem::path& link, const std::filesystem::path& target) {
  Require(CreateDirectoryW(link.c_str(), nullptr) != FALSE, "junction directory");
  HANDLE handle = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  Require(handle != INVALID_HANDLE_VALUE, "open junction directory");
  const std::wstring substitute = L"\\??\\" + target.wstring();
  const std::wstring print = target.wstring();
  const size_t names = (substitute.size() + 1 + print.size() + 1) * sizeof(wchar_t);
  std::vector<BYTE> storage(offsetof(MountPointBuffer, path) + names);
  auto* buffer = reinterpret_cast<MountPointBuffer*>(storage.data());
  buffer->tag = IO_REPARSE_TAG_MOUNT_POINT;
  buffer->data_length = static_cast<WORD>(storage.size() - 8);
  buffer->substitute_offset = 0;
  buffer->substitute_length = static_cast<WORD>(substitute.size() * sizeof(wchar_t));
  buffer->print_offset = static_cast<WORD>((substitute.size() + 1) * sizeof(wchar_t));
  buffer->print_length = static_cast<WORD>(print.size() * sizeof(wchar_t));
  memcpy(buffer->path, substitute.c_str(), (substitute.size() + 1) * sizeof(wchar_t));
  memcpy(reinterpret_cast<BYTE*>(buffer->path) + buffer->print_offset, print.c_str(),
      (print.size() + 1) * sizeof(wchar_t));
  DWORD returned = 0;
  const bool set = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, storage.data(),
      static_cast<DWORD>(storage.size()), nullptr, 0, &returned, nullptr) != FALSE;
  CloseHandle(handle);
  Require(set, "junction fixture");
}
// Removes every "<name>.untrusted-*" sibling left by a repair; returns how many.
int RemoveAside(const std::filesystem::path& root, const std::filesystem::path& original) {
  int found = 0;
  for (const auto& entry : std::filesystem::directory_iterator(root)) {
    const auto name = entry.path().filename().wstring();
    if (name.rfind(original.filename().wstring() + L".untrusted-", 0) != 0) continue;
    ++found;
    std::error_code ignored;
    std::filesystem::remove_all(entry.path(), ignored);
  }
  return found;
}
// Owner SID text of a directory, without following a reparse point.
std::wstring OwnerOf(const std::filesystem::path& path) {
  HANDLE handle = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) return {};
  PSID owner = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  std::wstring result;
  if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr,
                      nullptr, nullptr, &descriptor) == ERROR_SUCCESS) {
    LPWSTR text = nullptr;
    if (ConvertSidToStringSidW(owner, &text)) { result = text; LocalFree(text); }
  }
  if (descriptor) LocalFree(descriptor);
  CloseHandle(handle);
  return result;
}
// L-ProgramDataPrecreate: the repair used for C:\ProgramData\FuzeVPN(-Updates)
// exercised on scratch directories. An ordinary token can never repair; an
// elevated one renames aside any folder that is not already protected, never
// re-permissions one in place (even when the rename is blocked by a handle
// held without delete sharing or by an open child) and never follows a
// junction.
void TestDirectoryRepair(const std::filesystem::path& root) {
  using fuzevpn_installation::RepairPrecreatedDirectory;
  bool renamed = true;
  DWORD error = ERROR_SUCCESS;
  Require(!RepairPrecreatedDirectory(L"relative\\folder", &renamed, &error) &&
      error == ERROR_INVALID_PARAMETER && !renamed, "relative repair target rejected");
  const std::wstring user = CurrentUserSid();
  const auto victim = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  SecuredDirectory(victim, L"O:" + user + L"D:P(A;OICI;FA;;;WD)");
  if (!fuzevpn_installation::repair_detail::AdministratorToken()) {
    Require(!RepairPrecreatedDirectory(victim, &renamed, &error) &&
        error == ERROR_ACCESS_DENIED && !renamed, "an ordinary token cannot repair machine folders");
    Require(GetFileAttributesW(victim.c_str()) != INVALID_FILE_ATTRIBUTES && !ProtectedDirectory(victim),
        "refused repair leaves the folder untouched");
    Require(RemoveDirectoryW(victim.c_str()) != FALSE, "repair fixture cleanup");
    return;
  }
  // A squatter keeps the folder open without delete sharing: the rename is a
  // sharing violation and the folder must keep its owner and writable DACL
  // (an in-place re-protection would be undone through that same handle).
  HANDLE held = CreateFileW(victim.c_str(), FILE_LIST_DIRECTORY | READ_CONTROL | WRITE_DAC,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
      nullptr);
  Require(held != INVALID_HANDLE_VALUE, "squatter handle fixture");
  const bool held_refused = !RepairPrecreatedDirectory(victim, &renamed, &error) && !renamed &&
      error == ERROR_SHARING_VIOLATION;
  CloseHandle(held);
  Require(held_refused, "a held folder is not repaired");
  Require(!ProtectedDirectory(victim) && OwnerOf(victim) == user,
      "a held folder keeps its security unchanged");
  // An open child makes NTFS refuse the directory rename: still no repair.
  const auto planted = victim / L"FuzeVPN.conf";
  HANDLE child = CreateFileW(planted.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
      nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(child != INVALID_HANDLE_VALUE, "open child fixture");
  const bool child_refused = !RepairPrecreatedDirectory(victim, &renamed, &error) && !renamed &&
      error != ERROR_SUCCESS;
  CloseHandle(child);
  Require(child_refused, "a folder with an open child is not repaired");
  Require(!ProtectedDirectory(victim) && OwnerOf(victim) == user &&
      GetFileAttributesW(planted.c_str()) != INVALID_FILE_ATTRIBUTES,
      "a folder with an open child keeps its security and contents");
  Require(RepairPrecreatedDirectory(victim, &renamed, &error) && renamed &&
      error == ERROR_SUCCESS, "untrusted pre-created folder is renamed aside");
  Require(GetFileAttributesW(victim.c_str()) == INVALID_FILE_ATTRIBUTES,
      "the fixed name is free for a protected folder");
  Require(RemoveAside(root, victim) == 1, "aside folder keeps the untrusted contents");
  // A trusted owner with a writable DACL may have untrusted children or
  // handles too: it is moved aside like any other unprotected folder.
  const auto writable = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  SecuredDirectory(writable, L"O:BAD:P(A;OICI;FA;;;WD)(A;OICI;FA;;;BA)");
  Require(RepairPrecreatedDirectory(writable, &renamed, &error) && renamed &&
      GetFileAttributesW(writable.c_str()) == INVALID_FILE_ATTRIBUTES,
      "trusted owner's writable folder is renamed aside, not re-protected in place");
  Require(RemoveAside(root, writable) == 1, "writable aside cleanup");
  // An already protected folder is left exactly where it is.
  const auto intact = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  SecuredDirectory(intact, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
  Require(RepairPrecreatedDirectory(intact, &renamed, &error) && !renamed &&
      ProtectedDirectory(intact), "a protected folder needs no repair");
  Require(RemoveDirectoryW(intact.c_str()) != FALSE, "protected fixture cleanup");
  const auto target = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  const auto link = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  SecuredDirectory(target, L"O:" + user + L"D:P(A;OICI;FA;;;WD)");
  Junction(link, target);
  Require(!RepairPrecreatedDirectory(link, &renamed, &error) && !renamed,
      "a junction is never repaired or followed");
  Require(!ProtectedDirectory(target) && GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES,
      "the junction target is untouched");
  Require(RemoveDirectoryW(link.c_str()) != FALSE && RemoveDirectoryW(target.c_str()) != FALSE,
      "junction fixture cleanup");
}
// A portable copy started through a junction is refused, and the person can act
// on it: this reason must differ from a missing or unreadable file.
void RunIndirectPathCases(const std::filesystem::path& root) {
  const auto target = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  const auto link = root / fuzevpn_update::Wide(fuzevpn_update::NewToken());
  Require(CreateDirectoryW(target.c_str(), nullptr) != FALSE, "indirect path fixture");
  { std::ofstream(target / L"app.exe", std::ios::binary) << "app"; }
  Junction(link, target);
  bool direct = false, indirect = false, missing = false;
  DWORD indirect_error = 0, missing_error = 0;
  {
    fuzevpn_update::PinnedFile file;
    direct = file.Open(target / L"app.exe", true);
  }
  {
    fuzevpn_update::PinnedFile file;
    SetLastError(ERROR_SUCCESS);
    indirect = file.Open(link / L"app.exe", true);
    indirect_error = GetLastError();
  }
  {
    fuzevpn_update::PinnedFile file;
    SetLastError(ERROR_SUCCESS);
    missing = file.Open(target / L"absent.exe", true);
    missing_error = GetLastError();
  }
  const bool cleaned = RemoveDirectoryW(link.c_str()) && DeleteFileW((target / L"app.exe").c_str()) &&
      RemoveDirectoryW(target.c_str());
  Require(direct, "a file reached directly is pinned");
  Require(!indirect && indirect_error == ERROR_REPARSE_POINT_ENCOUNTERED,
      "AUDIT8516-304 a file reached through a junction is refused with its reason");
  Require(!missing && missing_error == ERROR_FILE_NOT_FOUND, "a missing file keeps its own reason");
  Require(cleaned, "indirect path fixture cleanup");
}
void PeFixture(const std::filesystem::path& path, USHORT machine, bool pe64 = true,
               LONG offset = static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)), bool truncated = false) {
  IMAGE_DOS_HEADER dos{};
  dos.e_magic = IMAGE_DOS_SIGNATURE;
  dos.e_lfanew = offset;
  IMAGE_NT_HEADERS64 nt{};
  nt.Signature = IMAGE_NT_SIGNATURE;
  nt.FileHeader.Machine = machine;
  nt.FileHeader.NumberOfSections = 1;
  nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
  nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
  nt.OptionalHeader.Magic = pe64 ? IMAGE_NT_OPTIONAL_HDR64_MAGIC : IMAGE_NT_OPTIONAL_HDR32_MAGIC;
  IMAGE_SECTION_HEADER section{};
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  file.write(reinterpret_cast<const char*>(&dos), sizeof(dos));
  if (!truncated) {
    file.write(reinterpret_cast<const char*>(&nt), sizeof(nt));
    file.write(reinterpret_cast<const char*>(&section), sizeof(section));
  }
  Require(static_cast<bool>(file), "PE fixture write");
}
std::string FixtureHash(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  std::vector<BYTE> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0,
      "fixture hash provider");
  BYTE digest[32]{};
  const auto status = BCryptHash(algorithm, nullptr, 0, bytes.data(),
      static_cast<ULONG>(bytes.size()), digest, sizeof(digest));
  BCryptCloseAlgorithmProvider(algorithm, 0);
  Require(status >= 0, "fixture hash calculation");
  constexpr char alphabet[] = "0123456789abcdef";
  std::string result;
  for (BYTE byte : digest) { result += alphabet[byte >> 4]; result += alphabet[byte & 15]; }
  return result;
}
}
int main(int argc, char** argv) {
  using namespace fuzevpn_update;
  try {
    Version version;
    for (const char* value : {"0.1.0", "255.255.65535", "1.10.2"})
      Require(ParseVersion(value, &version) && version.text() == value, "valid MSI version");
    for (const char* value : {"", "01.2.3", "1.02.3", "1.2", "1.2.3.4", "256.0.0", "1.256.0", "1.0.65536", "1.2.3+1", "1.2.3-beta", "1.2.3 ", "-1.2.3"})
      Require(!ParseVersion(value, &version), "invalid MSI version accepted");
    Require(!ParseVersion(std::string("1.2.3\0", 6), &version), "NUL version");
    Version old, next;
    Require(ParseVersion("1.9.99", &old) && ParseVersion("1.10.0", &next) && old < next, "numeric comparison");
    const auto token = NewToken();
    Require(ValidToken(token) && token != NewToken(), "opaque random token");
    Require(!ValidToken("../../payload") && !ValidToken(std::string(32, 'g')), "token validation");
    const std::string hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    Require(ValidHash(hash) && !ValidHash(std::string(64, 'z')), "hash syntax");
    const auto identity = Identity(L"CN=Example Software,O=Example,C=FR");
    Require(SamePublisher(identity, identity), "same certified subject");
    Require(SamePublisher(identity, Identity(L"CN=Example Software,O=Example,C=FR")),
        "a rotated leaf (new key, same subject, root and identity EKU) stays the same publisher");
    Require(!SamePublisher(identity, Identity(L"CN=Example Software,O=Another,C=FR")), "display-name collision");
    Require(!SamePublisher(identity, Identity(L"CN=Example Software,O=Example,C=FR", 2)),
        "the same subject DN certified under another root is another publisher");
    Require(!SamePublisher(identity, Identity(L"CN=Example Software,O=Example,C=FR", 1, false)),
        "the same subject DN without the Artifact Signing identity EKU is another publisher");
    Require(!SamePublisher({}, identity), "empty publisher");
    Require(!SamePublisher(Name(L"CN=Example Software,O=Example,C=FR"), identity) &&
        !SamePublisher(Name(L"CN=Example Software,O=Example,C=FR"),
                       Name(L"CN=Example Software,O=Example,C=FR")),
        "a bare subject DN is no longer a publisher identity");
    {
      PublisherIdentity decoded;
      Require(DecodePublisherIdentity(identity, &decoded) && decoded.identity_verified &&
          decoded.root_key[0] == 1 && decoded.subject == Name(L"CN=Example Software,O=Example,C=FR"),
          "publisher identity round trip");
      auto truncated = identity; truncated.pop_back();
      auto extended = identity; extended.push_back(0);
      auto future = identity; future[4] = 2;
      auto flags = identity; flags[5] = 2;
      for (const auto* encoded : {&truncated, &extended, &future, &flags})
        Require(!DecodePublisherIdentity(*encoded, &decoded) && !SamePublisher(*encoded, identity),
            "malformed or future publisher identity rejected");
      Require(EncodePublisherIdentity(PublisherIdentity{}).empty(), "identity without subject");
    }
    Require(RevocationStatusKnown(0) && RevocationStatusKnown(CERT_TRUST_IS_NOT_TIME_VALID),
        "a definitive revocation answer is known");
    Require(!RevocationStatusKnown(CERT_TRUST_REVOCATION_STATUS_UNKNOWN) &&
        !RevocationStatusKnown(CERT_TRUST_IS_OFFLINE_REVOCATION) &&
        !RevocationStatusKnown(CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION),
        "an offline or unknown revocation check is not a good status");
    Require(argc == 2 || argc == 3, "explicit workspace scratch required");
    const auto root = std::filesystem::absolute(argv[1]);
    std::filesystem::create_directories(root);
    const auto directory = root / Wide(NewToken());
    std::filesystem::create_directory(directory);
    const auto path = directory / L"fixture.exe";
    for (const auto machine : {fuzevpn_architecture::kX64Machine, fuzevpn_architecture::kArm64Machine}) {
      PeFixture(path, machine);
      PinnedFile pe;
      USHORT actual = IMAGE_FILE_MACHINE_UNKNOWN;
      Require(pe.Open(path) && ReadPeMachine(pe.get(), &actual) && actual == machine,
          "supported PE architecture not read");
      Require(MatchesBuildArchitecture(pe.get()) == (machine == fuzevpn_architecture::kBuildMachine),
          "cross-architecture update package accepted");
      Failure failure;
      Require(!VerifyBundle(pe, std::string(64, '0'), next, identity, &failure),
          "unverified fixture accepted");
      Require(failure.code == (machine == fuzevpn_architecture::kBuildMachine ?
          "update_hash_mismatch" : "update_package_architecture_mismatch"),
          "architecture/hash rejection reason lost");
      Require(failure.stage == (machine == fuzevpn_architecture::kBuildMachine ?
          "package_hash" : "package_architecture"), "verification stage lost");
      if (machine == fuzevpn_architecture::kBuildMachine) {
        Require(!VerifyBundle(pe, FixtureHash(path), next, identity, &failure) &&
            failure.code == "update_signature_invalid" && failure.stage == "package_signature" &&
            failure.trust_status != ERROR_SUCCESS, "unsigned PE rejection reason lost");
        std::vector<BYTE> subject = identity;
        LONG trust_status = ERROR_SUCCESS;
        Require(!TrustedPublisher(pe, &subject, &trust_status) && subject.empty() &&
            trust_status == failure.trust_status, "signature reason or stale publisher");
        subject = identity;
        Require(!TrustedPublisher(pe, &subject, &trust_status, true, true) && subject.empty() &&
            trust_status == failure.trust_status, "strict revocation keeps the signature reason");
      }
    }
    {
      PinnedFile application;
      std::vector<BYTE> publisher = identity;
      LONG trust_status = ERROR_SUCCESS;
      Require(application.Open(CurrentExecutable()), "pin unsigned regression executable");
      Require(!TrustedPublisher(application, &publisher, &trust_status) && publisher.empty() &&
          trust_status == TRUST_E_NOSIGNATURE, "unsigned application classification");
      Require(!TrustedPublisher(application, &publisher, &trust_status, false) && publisher.empty() &&
          trust_status == TRUST_E_NOSIGNATURE, "cache-only trust keeps unsigned images rejected");
      const FuzeVpnActivationIdentity local(CurrentExecutable());
      Require(local.Matches(CurrentExecutable()) && !local.Matches(path),
          "unsigned development instance can activate only its own executable path");
    }
    if (argc == 3) {
      // Optional real release evidence, never launch the supplied application.
      const auto release = std::filesystem::absolute(argv[2]);
      const auto left = directory / L"installed";
      const auto right = directory / L"portable";
      std::filesystem::create_directory(left);
      std::filesystem::create_directory(right);
      const auto first = left / L"fuzevpn_windows.exe";
      const auto second = right / L"fuzevpn_windows.exe";
      const auto wrong_name = right / L"another_product.exe";
      std::filesystem::copy_file(release, first);
      std::filesystem::copy_file(release, second);
      std::filesystem::copy_file(release, wrong_name);
      {
        const FuzeVpnActivationIdentity portable(second);
        Require(portable.Matches(first),
            "cross-distribution activation also works from portable to installed");
      }
      {
        const FuzeVpnActivationIdentity installed(first);
        Require(installed.Matches(second),
            "signed FuzeVPN UI activates the existing instance from another distribution");
        Require(!installed.Matches(wrong_name),
            "a differently named signed executable cannot impersonate the UI");
        std::fstream changed(second, std::ios::binary | std::ios::in | std::ios::out);
        changed.seekg(0x20);
        char byte = 0;
        changed.read(&byte, 1);
        Require(static_cast<bool>(changed), "read signed regression fixture");
        byte ^= 1;
        changed.seekp(0x20);
        changed.write(&byte, 1);
        changed.close();
        Require(!installed.Matches(second),
            "a tampered FuzeVPN executable cannot acquire cross-distribution activation");
        Require(DeleteFileW(second.c_str()), "remove tampered regression fixture");
        std::filesystem::copy_file(CurrentExecutable(), second);
        Require(!installed.Matches(second),
            "an unsigned same-named executable cannot impersonate the UI");
      }
      Require(DeleteFileW(first.c_str()) && DeleteFileW(second.c_str()) &&
          DeleteFileW(wrong_name.c_str()) && RemoveDirectoryW(left.c_str()) &&
          RemoveDirectoryW(right.c_str()), "signed identity fixture cleanup");
    }
    for (unsigned variant = 0; variant < 4; ++variant) {
      const auto machine = variant == 0 ? static_cast<USHORT>(IMAGE_FILE_MACHINE_I386)
          : fuzevpn_architecture::kBuildMachine;
      PeFixture(path, machine, variant != 1,
          variant == 2 ? 0x7fffffff : static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)), variant == 3);
      PinnedFile malformed;
      USHORT actual = IMAGE_FILE_MACHINE_UNKNOWN;
      Require(malformed.Open(path) && !ReadPeMachine(malformed.get(), &actual),
          "unsupported or malformed PE accepted");
    }
    { std::ofstream file(path, std::ios::binary); file << "abc"; }
    {
      PinnedFile pinned;
      Require(pinned.Open(path), "pin regular file");
      Require(MatchesHash(pinned.get(), hash), "stream SHA256");
      Require(!MatchesHash(pinned.get(), std::string(64, '0')), "wrong hash rejected");
      HANDLE writer = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
      Require(writer == INVALID_HANDLE_VALUE, "file cannot change after verification");
      Require(!MoveFileW(path.c_str(), (directory / L"replacement.exe").c_str()), "file cannot be swapped");
      Require(!MoveFileW(directory.c_str(), (root / L"replacement-directory").c_str()), "parent cannot be swapped");
      std::vector<BYTE> publisher;
      Require(!TrustedPublisher(pinned, &publisher), "unsigned test file must fail closed");
    }
    const auto alias = directory / L"alias.exe";
    {
      PinnedFile strict;
      Require(strict.Open(path, true), "strict portable ancestor pins");
      HANDLE deleter = CreateFileW(directory.c_str(), DELETE,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      Require(deleter == INVALID_HANDLE_VALUE, "portable parent cannot be opened for rename or deletion");
      if (deleter != INVALID_HANDLE_VALUE) CloseHandle(deleter);
      Require(!MoveFileW(directory.c_str(), (root / L"strict-replacement-directory").c_str()),
          "strict parent cannot be swapped");
      // M7: the pins must not block other processes inside these folders
      // (Downloads, Desktop, profile): renames, moves and hard links work.
      const auto sibling = directory / L"sibling.tmp";
      const auto renamed = directory / L"sibling.renamed";
      const auto outside = root / (Wide(NewToken()) + L".tmp");
      const auto moved = directory / L"moved-in.tmp";
      const auto linked = directory / L"linked.tmp";
      { std::ofstream file(sibling, std::ios::binary); file << "sibling"; }
      { std::ofstream file(outside, std::ios::binary); file << "outside"; }
      Require(MoveFileW(sibling.c_str(), renamed.c_str()) != FALSE,
          "renaming another file inside a strictly pinned folder still works");
      Require(MoveFileW(outside.c_str(), moved.c_str()) != FALSE,
          "moving a file into a strictly pinned folder still works");
      Require(CreateHardLinkW(linked.c_str(), renamed.c_str(), nullptr) != FALSE,
          "hard-linking into a strictly pinned folder still works");
      Require(DeleteFileW(linked.c_str()) && DeleteFileW(renamed.c_str()) && DeleteFileW(moved.c_str()),
          "strict pin sibling cleanup");
    }
    Require(CreateHardLinkW(alias.c_str(), path.c_str(), nullptr) != FALSE, "create local hard-link fixture");
    { PinnedFile linked; Require(!linked.Open(path), "multiply-linked file rejected"); }
    Require(DeleteFileW(alias.c_str()) && DeleteFileW(path.c_str()) && RemoveDirectoryW(directory.c_str()), "fixture cleanup");
    TestDirectoryRepair(root);
    RunIndirectPathCases(root);
    std::cout << "Update policy, publisher identity, SHA256 and immutable file tests passed\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n'; return 1;
  }
}
