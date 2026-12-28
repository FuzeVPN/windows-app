// SPDX-License-Identifier: MPL-2.0
#include "portable_runtime.h"
#include "broker_development_policy.h"
#include "installation_security.h"
#include "runtime_architecture.h"
#include "runtime_namespace.h"
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <thread>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <softpub.h>
#include <wintrust.h>

// AUDIT151-1: the production PrepareRuntime, compiled a second time in its own
// namespace. Its cache lives in a test folder instead of Program Files, and
// the ownership rules an unelevated test cannot satisfy are accepted.
namespace fuzevpn_fixture {
std::filesystem::path program_files;
HRESULT WINAPI KnownFolder(REFKNOWNFOLDERID, DWORD, HANDLE, PWSTR* path) {
  const std::size_t size = (program_files.native().size() + 1) * sizeof(wchar_t);
  *path = static_cast<PWSTR>(CoTaskMemAlloc(size));
  if (*path) memcpy(*path, program_files.c_str(), size);
  return *path ? S_OK : E_OUTOFMEMORY;
}
BOOL WINAPI Descriptor(LPCWSTR, DWORD revision, PSECURITY_DESCRIPTOR* descriptor, PULONG size) {
  return ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;FA;;;WD)", revision, descriptor, size);
}
HANDLE WINAPI Mutex(LPSECURITY_ATTRIBUTES, BOOL owned, LPCWSTR) { return CreateMutexW(nullptr, owned, nullptr); }
// Called before each file is copied, with its position; false makes it fail.
std::function<bool(unsigned)> before_copy;
unsigned copied_files = 0;
}  // namespace fuzevpn_fixture
namespace fuzevpn_update {
inline bool FixtureCopyFileContents(HANDLE source, HANDLE output, CopyCommit commit) {
  if (fuzevpn_fixture::before_copy && !fuzevpn_fixture::before_copy(fuzevpn_fixture::copied_files++)) {
    SetLastError(ERROR_DISK_FULL);
    return false;
  }
  return CopyFileContents(source, output, commit);
}
}  // namespace fuzevpn_update
namespace fuzevpn_installation {
inline bool FixtureDescriptor(PSECURITY_DESCRIPTOR, bool, bool = false) { return true; }
}
namespace fuzevpn_ipc { inline bool FixtureNamespace() { return true; } }
#undef RUNNER_PORTABLE_RUNTIME_H_
#define fuzevpn_portable fuzevpn_portable_fixture
#define SHGetKnownFolderPath fuzevpn_fixture::KnownFolder
#define ConvertStringSecurityDescriptorToSecurityDescriptorW fuzevpn_fixture::Descriptor
#undef CreateMutexW
#define CreateMutexW fuzevpn_fixture::Mutex
#define IsProtectedDescriptor FixtureDescriptor
#define BindMachineRuntimeNamespace FixtureNamespace
#define CopyFileContents FixtureCopyFileContents
#include "../runner/portable_runtime.cpp"
#undef CopyFileContents
#undef BindMachineRuntimeNamespace
#undef IsProtectedDescriptor
#undef CreateMutexW
#undef ConvertStringSecurityDescriptorToSecurityDescriptorW
#undef SHGetKnownFolderPath
#undef fuzevpn_portable

namespace {
void Require(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}
constexpr const char* kHash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const char* const kFiles[] = {
  "fuzevpn-service.exe", "lz4.dll", fuzevpn_architecture::kOpenSslDll,
  fuzevpn_architecture::kOpenCryptoDll, "fuzevpn-tunnel.exe",
  "fuzevpn-amneziawg.exe", "wintun.dll", "licenses/AmneziaWG-NOTICES.txt",
  "licenses/Wintun-LICENSE.txt", "licenses/Wintun-README.md",
  "tunnel.dll", "wireguard.dll", "concrt140.dll", "msvcp140.dll", "msvcp140_1.dll",
  "msvcp140_2.dll", "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll",
  "vcruntime140.dll",
#if defined(_M_X64) || defined(__x86_64__)
  "vcruntime140_1.dll",
#endif
  "openvpn-dco/NOTICE.md",
  "openvpn-dco/win10/ovpn-dco.inf", "openvpn-dco/win10/ovpn-dco.cat",
  "openvpn-dco/win10/ovpn-dco.sys", "openvpn-dco/win11/ovpn-dco.inf",
  "openvpn-dco/win11/ovpn-dco.cat", "openvpn-dco/win11/ovpn-dco.sys",
  "THIRD_PARTY_NOTICES.md", "WIREGUARD_NOTICE.md", "licenses/OpenVPN3-corresponding-source.zip"};
std::string Text() {
  std::string text = "FUZEVPN_RUNTIME_V1\nversion=0.1.0\nipc=1\n";
  for (const char* file : kFiles) text += std::string("file=3\t") + kHash + "\t" + file + "\n";
  return text;
}
std::filesystem::path Relative(const char* value) {
  auto path = std::filesystem::path(value);
  return path.make_preferred();
}
void Write(const std::filesystem::path& path, const char* bytes) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  Require(static_cast<bool>(file), "fixture open failed");
  file << bytes;
  Require(static_cast<bool>(file), "fixture write failed");
}
bool SignatureAbsent(const fuzevpn_update::PinnedFile& file) {
  WINTRUST_FILE_INFO info{};
  info.cbStruct = sizeof(info); info.pcwszFilePath = file.path().c_str(); info.hFile = file.get();
  WINTRUST_DATA trust{};
  trust.cbStruct = sizeof(trust); trust.dwUIChoice = WTD_UI_NONE;
  trust.dwUnionChoice = WTD_CHOICE_FILE; trust.pFile = &info;
  trust.dwStateAction = WTD_STATEACTION_VERIFY;
  trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  const LONG status = WinVerifyTrust(nullptr, &action, &trust);
  trust.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &action, &trust);
  return status == TRUST_E_NOSIGNATURE;
}
// AUDIT8516-357: this check decides whether the interface may start the engine
// with administrator rights. Two copies of this unsigned program stand for them.
void PublisherPairPolicy(const std::filesystem::path& root) {
  using namespace fuzevpn_portable;
  const auto executable = fuzevpn_update::CurrentExecutable();
  const auto gui_path = root / L"pair-interface.exe", helper_path = root / L"pair-engine.exe";
  Require(CopyFileW(executable.c_str(), gui_path.c_str(), TRUE) &&
      CopyFileW(executable.c_str(), helper_path.c_str(), TRUE), "publisher pair fixture copy failed");
  {
    fuzevpn_update::PinnedFile gui, helper;
    fuzevpn_update::Version version, other;
    Require(gui.Open(gui_path) && helper.Open(helper_path), "publisher pair fixture pin failed");
    Require(SignatureAbsent(gui) && SignatureAbsent(helper), "the test program must be unsigned");
    Require(fuzevpn_update::ReadVersion(helper.path(), &version, true), "the test program has no FuzeVPN version");
    DWORD error = ERROR_SUCCESS;
    const bool accepted = ValidatePublisherPair(helper, gui, version, &error);
    if constexpr (fuzevpn_broker::kAllowPortableDevelopment) {
      Require(accepted && error == ERROR_SUCCESS, "a development build refused its own unsigned engine");
    } else {
      Require(!accepted && error == ERROR_ACCESS_DENIED, "the production policy accepted an unsigned engine");
    }
    other = version;
    ++other.parts[2];
    Require(!ValidatePublisherPair(helper, gui, other, &error) && error == ERROR_REVISION_MISMATCH,
        "an engine of another version was accepted");
  }
  Require(DeleteFileW(gui_path.c_str()) && DeleteFileW(helper_path.c_str()), "publisher pair fixture cleanup");
}
std::string Read(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(file), {}};
}
HANDLE Hold(const std::filesystem::path& path) {
  return CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}
// AUDIT151-1: one damaged file in the cache must not refuse this version for
// good. `source` holds the extracted ZIP, `scratch` an empty Program Files.
void RunDamagedCacheCases(const std::filesystem::path& source, const std::filesystem::path& scratch) {
  using namespace fuzevpn_portable_fixture;
  fuzevpn_fixture::program_files = scratch;
  Manifest manifest;
  Require(ParseManifest(Text(), &manifest), "AUDIT151-1 fixture manifest");
  const auto cache = RuntimeCachePath(manifest);
  const auto entries = [&] {
    std::size_t count = 0;
    for (const auto& item : std::filesystem::directory_iterator(cache.parent_path())) { (void)item; ++count; }
    return count;
  };
  std::filesystem::path prepared;
  DWORD error = ERROR_SUCCESS;
  Require(PrepareRuntime(source, manifest, &prepared, &error) && prepared == cache && entries() == 1,
      "AUDIT151-1 fixture: first preparation");
  const auto tunnel = cache / L"fuzevpn-tunnel.exe";
  const auto require_repaired = [&](const char* message) {
    prepared.clear();
    Require(PrepareRuntime(source, manifest, &prepared, &error) && error == ERROR_SUCCESS && prepared == cache &&
        Read(tunnel) == "abc" && VerifyManifestFiles(cache, manifest), message);
    Require(entries() == 1, "AUDIT151-1: the damaged cache was left on the disk");
  };
  Require(DeleteFileW(tunnel.c_str()) != FALSE, "AUDIT151-1 fixture: quarantined file");
  require_repaired("AUDIT151-1: a cache with a quarantined file is replaced");
  Write(tunnel, "abd");
  require_repaired("AUDIT151-1: a cache with a modified file is replaced");
  Write(cache / L"extra.dll", "abc");
  require_repaired("AUDIT151-1: a cache with a foreign file is replaced");

  // Held, not damaged: wait, then report it, and never move the cache.
  const auto identity = [&] {
    HANDLE handle = CreateFileW(cache.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    Require(handle != INVALID_HANDLE_VALUE && GetFileInformationByHandle(handle, &info), "cache identity");
    CloseHandle(handle);
    return std::pair(info.nFileIndexHigh, info.nFileIndexLow);
  };
  const auto original = identity();
  HANDLE held = Hold(tunnel);
  Require(held != INVALID_HANDLE_VALUE, "AUDIT151-1 fixture: held file");
  const bool accepted = PrepareRuntime(source, manifest, &prepared, &error);
  CloseHandle(held);
  Require(!accepted && error == ERROR_SHARING_VIOLATION && identity() == original,
      "AUDIT151-1: a held file is reported as such and the cache stays in place");
  held = Hold(tunnel);
  std::thread scan([&held] { Sleep(1000); CloseHandle(held); });
  const bool resumed = PrepareRuntime(source, manifest, &prepared, &error);
  scan.join();
  Require(resumed && identity() == original, "AUDIT151-1: a file released in time keeps the same cache");
  // A damaged cache whose files are still in use cannot be moved: refuse it.
  Write(tunnel, "abd");
  held = CreateFileW((cache / L"fuzevpn-service.exe").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(held != INVALID_HANDLE_VALUE, "AUDIT151-1 fixture: engine file");
  const bool moved = PrepareRuntime(source, manifest, &prepared, &error);
  CloseHandle(held);
  Require(!moved && error != ERROR_SUCCESS && identity() == original,
      "AUDIT151-1: a damaged cache still in use is refused and left alone");
  require_repaired("AUDIT151-1: the same cache is replaced once it is free");
  std::filesystem::remove_all(cache.parent_path());
}
// The copy to the cache itself: what a failure leaves, and its publication.
void RunStagingCases(const std::filesystem::path& source, const std::filesystem::path& scratch) {
  using namespace fuzevpn_portable_fixture;
  fuzevpn_fixture::program_files = scratch;
  Manifest manifest;
  Require(ParseManifest(Text(), &manifest), "staging fixture manifest");
  const auto cache = RuntimeCachePath(manifest);
  const auto parent = cache.parent_path();
  const auto entries = [&] {
    std::vector<std::filesystem::path> found;
    for (const auto& item : std::filesystem::directory_iterator(parent)) found.push_back(item.path());
    return found;
  };
  std::filesystem::path prepared;
  DWORD error = ERROR_SUCCESS;
  const auto prepare = [&](std::function<bool(unsigned)> before_copy) {
    fuzevpn_fixture::before_copy = std::move(before_copy);
    fuzevpn_fixture::copied_files = 0;
    prepared.clear();
    const bool ok = PrepareRuntime(source, manifest, &prepared, &error);
    fuzevpn_fixture::before_copy = nullptr;
    return ok;
  };
  const unsigned last = static_cast<unsigned>(std::size(kFiles)) - 1;
  // Some files, then every file but the last, in subfolders too.
  for (const unsigned failing : {1u, last}) {
    Require(!prepare([failing](unsigned index) { return index != failing; }) && error == ERROR_DISK_FULL,
        "AUDIT8516-306 fixture: the copy fails and says why");
    Require(entries().empty(), "AUDIT8516-306: a failed copy left its temporary folder on the disk");
  }
  // What an interrupted copy left goes with the next preparation. A link in
  // it is removed itself: what it leads to is not FuzeVPN's.
  const auto interrupted = parent / L".staging-0123456789abcdef0123456789abcdef";
  std::filesystem::create_directories(interrupted / L"licenses");
  Write(interrupted / L"fuzevpn-service.exe", "abc");
  Write(interrupted / L"licenses" / L"notice.txt", "abc");
  const auto outside = scratch / L"outside";
  std::filesystem::create_directories(outside);
  Write(outside / L"kept.txt", "abc");
  const std::wstring junction = L"cmd.exe /d /c mklink /J \"" + (interrupted / L"link").wstring() + L"\" \"" +
      outside.wstring() + L"\" >nul";
  Require(_wsystem(junction.c_str()) == 0, "AUDIT8516-306 fixture: junction");
  Require(prepare(nullptr) && prepared == cache, "AUDIT8516-306: the preparation after an interrupted one");
  Require(entries() == std::vector{cache}, "AUDIT8516-306: an interrupted copy stayed on the disk");
  Require(Read(outside / L"kept.txt") == "abc", "AUDIT8516-306: the cleanup followed a link");
  std::filesystem::remove_all(parent);

  // An antivirus that still reads one of the new files, sharing everything,
  // makes Windows refuse to rename their folder.
  std::thread scan;
  const bool published = prepare([&](unsigned index) {
    if (index != last) return true;
    HANDLE scanned = CreateFileW((entries().at(0) / kFiles[0]).c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    Require(scanned != INVALID_HANDLE_VALUE, "AUDIT8516-307 fixture: scanned file");
    scan = std::thread([scanned] { Sleep(1500); CloseHandle(scanned); });
    return true;
  });
  if (scan.joinable()) scan.join();
  Require(published && prepared == cache && VerifyManifestFiles(cache, manifest),
      "AUDIT8516-307: a file read for a moment refused the whole preparation");
  Require(entries() == std::vector{cache}, "AUDIT8516-307: only the cache remains");
  std::filesystem::remove_all(parent);
  std::filesystem::remove_all(outside);
}
} // namespace

int main(int argc, char** argv) {
  using namespace fuzevpn_portable;
  try {
    if (argc == 3 && (std::string(argv[1]) == "--bundle" ||
        std::string(argv[1]) == "--reject-unsigned-bundle")) {
      // Read-only release integration check, also suitable for a ZIP extracted
      // under a path with spaces. No cache creation, elevation or VPN process.
      const auto root = std::filesystem::absolute(argv[2]).lexically_normal();
      fuzevpn_update::PinnedFile gui, helper, service;
      Manifest release;
      DWORD release_error = ERROR_SUCCESS;
      Require(gui.Open(root / L"fuzevpn_windows.exe", true) &&
          helper.Open(root / L"fuzevpn-runtime.exe", true) &&
          service.Open(root / L"fuzevpn-service.exe", true), "release executable pin failed");
      Require(ReadEmbeddedManifest(helper.path(), &release, &release_error), "real helper RCDATA300 invalid");
      Require(VerifyManifestFiles(root, release, &release_error), "real runtime payload differs from signed manifest");
      for (const auto* file : {&gui, &helper, &service}) {
        fuzevpn_update::Version version;
        Require(fuzevpn_update::ReadVersion(file->path(), &version, true) && version == release.version,
            "bundle executable metadata differs from manifest");
      }
      if (std::string(argv[1]) == "--reject-unsigned-bundle") {
        Require(SignatureAbsent(gui) && SignatureAbsent(helper) && SignatureAbsent(service),
            "production rejection test requires three genuinely unsigned EXEs");
        Require(!ValidatePublisherPair(helper, gui, release.version, &release_error) &&
            release_error == ERROR_ACCESS_DENIED, "production accepted unsigned helper/GUI pair");
        Require(!ValidatePublisherPair(helper, service, release.version, &release_error) &&
            release_error == ERROR_ACCESS_DENIED, "production accepted unsigned helper/engine pair");
        std::cout << "Production policy refused both unsigned pairs despite valid manifest, payload and versions\n";
        return 0;
      }
      Require(ValidatePublisherPair(helper, gui, release.version, &release_error), "helper/GUI identity or version differs");
      Require(ValidatePublisherPair(helper, service, release.version, &release_error), "helper/engine identity or version differs");
      std::cout << "Portable release resource, payload, version and publisher policy passed; version="
                << release.version.text() << " files=" << release.files.size()
                << " manifest_sha256=" << release.sha256 << '\n';
      return 0;
    }
    Manifest manifest;
    DWORD error = 0;
    const auto text = Text();
    Require(ParseManifest(text, &manifest, &error), "canonical runtime manifest rejected");
    Require(manifest.files.size() == std::size(kFiles) && manifest.version.text() == "0.1.0" &&
        manifest.ipc_version == 1 && manifest.sha256.size() == 64, "manifest metadata incomplete");
    Manifest again;
    Require(ParseManifest(text, &again) && again.sha256 == manifest.sha256, "manifest cache key is not stable");
    const auto cache = RuntimeCachePath(manifest);
    Require(cache.is_absolute() && cache.filename().wstring() ==
        fuzevpn_update::Wide("0.1.0-" + manifest.sha256), "cache name must bind full manifest hash");
    auto changed = text;
    changed.replace(changed.find("version=0.1.0"), 13, "version=0.1.1");
    Require(ParseManifest(changed, &again) && again.sha256 != manifest.sha256, "version changes cache identity");
    for (const auto& invalid : {
        std::string{}, text + "\n", text.substr(0, text.size() - 1), text + "unknown=1\n",
        std::string("\xEF\xBB\xBF") + text, text + std::string(1, '\0'),
        text + "file=3\t" + kHash + "\tFUZEvpn-service.exe\n",
        text + "file=3\t" + kHash + "\tfuzevpn-service.exe/extra.dll\n",
        std::string(kMaximumManifestBytes + 1, 'x')}) {
      Require(!ParseManifest(invalid, &again), "malformed manifest accepted");
    }
    for (const char* path : {"../x.dll", "a/../x.dll", "a//b.dll", "a\\b.dll", "/x.dll",
         "C:/x.dll", "a.dll:stream", "a./x.dll", "CON.txt", "a/LPT1.dll", "a/NUL", "a b.dll"}) {
      Require(!ParseManifest(text + "file=3\t" + kHash + "\t" + path + "\n", &again),
          "unsafe manifest relative path accepted");
    }
    for (const char* size : {"0", "-1", "01", "536870913", "184467440737095516160"}) {
      Require(!ParseManifest(text + "file=" + size + "\t" + kHash + "\textra.dll\n", &again),
          "invalid or overflowing file size accepted");
    }
    for (const char* version : {"1.2.3.4", "256.0.0", "1.0.65536"}) {
      auto invalid = text;
      invalid.replace(invalid.find("version=0.1.0"), 13, std::string("version=") + version);
      Require(!ParseManifest(invalid, &again), "non-contract version accepted");
    }
    auto missing = text;
    const auto missing_start = missing.find("file=3\t");
    missing.erase(missing_start, missing.find('\n', missing_start) - missing_start + 1);
    Require(!ParseManifest(missing, &again), "manifest without mandatory engine accepted");
    auto wrong_architecture = text;
    const std::string wrong_ssl = fuzevpn_architecture::kBuildMachine == fuzevpn_architecture::kX64Machine
        ? "libssl-3-arm64.dll" : "libssl-3-x64.dll";
    const std::string expected_ssl = fuzevpn_architecture::kOpenSslDll;
    wrong_architecture.replace(wrong_architecture.find(expected_ssl), expected_ssl.size(), wrong_ssl);
    Require(!ParseManifest(wrong_architecture, &again), "manifest with another architecture's OpenSSL accepted");
    auto bad_ipc = text;
    bad_ipc.replace(bad_ipc.find("ipc=1"), 5, "ipc=2");
    Require(!ParseManifest(bad_ipc, &again), "unknown IPC accepted");
    Require(BootstrapPipeName(42, std::string(32, 'a')) ==
        L"\\\\.\\pipe\\FuzeVPN-PortableBootstrap-42-" + std::wstring(32, L'a'), "bootstrap pipe identity");
    Require(BootstrapPipeName(0, std::string(32, 'a')).empty() &&
        BootstrapPipeName(42, "../").empty(), "invalid bootstrap endpoint accepted");

    Require(argc == 2, "explicit project-local fixture directory required");
    const auto scratch = std::filesystem::absolute(argv[1]).lexically_normal();
    // CTest supplies the project's native-tests directory, never Program Files.
    Require(!fuzevpn_installation::IsDescendant(scratch, cache.parent_path().parent_path()),
        "tests must never create a real runtime cache");
    std::filesystem::create_directories(scratch);
    const auto root = scratch / fuzevpn_update::Wide(fuzevpn_update::NewToken());
    Require(std::filesystem::create_directory(root), "fresh fixture root required");
    for (const char* name : kFiles) {
      const auto path = root / Relative(name);
      std::filesystem::create_directories(path.parent_path());
      Write(path, "abc");
    }
    Require(VerifyManifestFiles(root, manifest, &error), "valid pinned manifest files rejected");
    const auto service = root / L"fuzevpn-service.exe";
    Write(service, "abd");
    Require(!VerifyManifestFiles(root, manifest), "same-size changed payload accepted");
    Write(service, "abc");
    const auto alias = root / L"hardlink.exe";
    Require(CreateHardLinkW(alias.c_str(), service.c_str(), nullptr) != FALSE, "local hardlink fixture");
    Require(!VerifyManifestFiles(root, manifest), "multiply-linked source accepted");
    Require(DeleteFileW(alias.c_str()) != FALSE, "hardlink cleanup");
    Require(DeleteFileW(service.c_str()) != FALSE, "remove source fixture");
    Require(!VerifyManifestFiles(root, manifest), "missing declared file accepted");
    Write(service, "abc");
    Require(!ValidateProtectedRuntime(root, manifest), "arbitrary source directory accepted as protected cache");
    Require(!ReadEmbeddedManifest(service, &again), "non-PE fixture accepted as signed resource container");
    // L-PortableManifest: the elevated helper trusts only its running image.
    Require(!ReadModuleManifest(nullptr, &again, &error) && error == ERROR_INVALID_PARAMETER,
        "manifest without a mapped image accepted");
    Require(!ReadModuleManifest(GetModuleHandleW(nullptr), &again, &error) && error == ERROR_INVALID_DATA,
        "a running image without RCDATA 300 supplied a manifest");
    {
      const auto executable = fuzevpn_update::CurrentExecutable();
      const auto copy = root / L"replacement-runtime.exe";
      Require(CopyFileW(executable.c_str(), copy.c_str(), TRUE) != FALSE, "running image copy fixture");
      fuzevpn_update::PinnedFile running, replacement;
      Require(running.Open(executable) && replacement.Open(copy), "running image pin fixture");
      Require(IsRunningImage(running, &error) && error == ERROR_SUCCESS,
          "the file backing this process is recognized as the running image");
      Require(!IsRunningImage(replacement, &error) && error == ERROR_ACCESS_DENIED,
          "an identical copy on disk is not the running image");
      fuzevpn_update::PinnedFile unopened;
      Require(!IsRunningImage(unopened, &error), "an unopened pin is not the running image");
    }
    Require(DeleteFileW((root / L"replacement-runtime.exe").c_str()) != FALSE, "running image copy cleanup");
    PublisherPairPolicy(root);
    {
      // The staging copy writes every file out and flushes once, on the last.
      // Both commit modes must produce the same bytes and refuse an empty source.
      const auto source_path = root / L"copy-source.bin", empty_path = root / L"copy-empty.bin";
      std::string payload(200000, '\0');
      for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<char>(i * 31 + 7);
      { std::ofstream file(source_path, std::ios::binary); file.write(payload.data(), payload.size()); }
      { std::ofstream file(empty_path, std::ios::binary); }
      const auto open = [](const std::filesystem::path& path, bool write) {
        return CreateFileW(path.c_str(), write ? GENERIC_WRITE : GENERIC_READ, write ? 0 : FILE_SHARE_READ,
            nullptr, write ? CREATE_NEW : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      };
      for (const auto commit : {fuzevpn_update::CopyCommit::write_out, fuzevpn_update::CopyCommit::durable}) {
        const auto copy_path = root / L"copy-output.bin";
        HANDLE source = open(source_path, false), output = open(copy_path, true);
        Require(source != INVALID_HANDLE_VALUE && output != INVALID_HANDLE_VALUE, "copy fixture open failed");
        const bool copied = fuzevpn_update::CopyFileContents(source, output, commit);
        CloseHandle(output); CloseHandle(source);
        Require(copied, "commit mode refused a valid copy");
        std::ifstream written(copy_path, std::ios::binary);
        Require(std::string(std::istreambuf_iterator<char>(written), {}) == payload, "commit mode changed the copied bytes");
        written.close();
        Require(DeleteFileW(copy_path.c_str()) != FALSE, "copy output cleanup");
        HANDLE empty = open(empty_path, false);
        output = open(copy_path, true);
        Require(empty != INVALID_HANDLE_VALUE && output != INVALID_HANDLE_VALUE, "empty copy fixture open failed");
        const bool accepted = fuzevpn_update::CopyFileContents(empty, output, commit);
        CloseHandle(output); CloseHandle(empty);
        Require(DeleteFileW(copy_path.c_str()) != FALSE, "empty copy output cleanup");
        Require(!accepted, "empty source accepted as a copied payload");
      }
      // A handle that cannot be flushed must fail in both modes, not pass silently.
      HANDLE source = open(source_path, false), read_only = open(empty_path, false);
      Require(source != INVALID_HANDLE_VALUE && read_only != INVALID_HANDLE_VALUE, "read-only copy fixture open failed");
      const bool written_out = fuzevpn_update::CopyFileContents(source, read_only, fuzevpn_update::CopyCommit::write_out);
      CloseHandle(read_only); CloseHandle(source);
      Require(!written_out, "a destination without write access accepted a copy");
      Require(DeleteFileW(source_path.c_str()) != FALSE && DeleteFileW(empty_path.c_str()) != FALSE, "copy fixture cleanup");
    }
    {
      // The preparation refuses a folder given by its short name (RUNNER~1).
      std::wstring temporary(32768, L'\0');
      temporary.resize(GetLongPathNameW(std::filesystem::temp_directory_path().c_str(), temporary.data(),
          static_cast<DWORD>(temporary.size())));
      // The cache name is long: a short parent keeps its files below MAX_PATH.
      const auto program_files = std::filesystem::path(temporary) / (L"fuzevpn-test-" + root.filename().wstring().substr(0, 12));
      Require(std::filesystem::create_directory(program_files), "fresh cache fixture required");
      RunDamagedCacheCases(root, program_files);
      RunStagingCases(root, program_files);
      Require(RemoveDirectoryW(program_files.c_str()) != FALSE, "cache fixture cleanup");
    }
    // Delete only the exact fixtures created above; no recursive path deletion.
    for (const char* name : kFiles) Require(DeleteFileW((root / Relative(name)).c_str()) != FALSE, "file cleanup");
    for (const wchar_t* directory : {L"openvpn-dco\\win10", L"openvpn-dco\\win11", L"openvpn-dco", L"licenses"})
      Require(RemoveDirectoryW((root / directory).c_str()) != FALSE, "directory cleanup");
    Require(RemoveDirectoryW(root.c_str()) != FALSE, "fixture root cleanup");
    std::cout << "Portable manifest, payload integrity, path and IPC policy tests passed\n";
    return 0;
  } catch (const std::exception& exception) {
    std::cerr << exception.what() << '\n';
    return 1;
  }
}
