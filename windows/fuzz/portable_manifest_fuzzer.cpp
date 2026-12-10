// SPDX-License-Identifier: MPL-2.0
// Signed text formats of the portable distribution: runtime manifest
// (portable_runtime.cpp: ParseManifest, resource 300), frontend inventory
// (portable_update.cpp: ParseInventory, resource 301) and the version grammar
// shared by updates (update_security.cpp: ParseVersion), plus the PE header
// check that ValidateBundle runs on extracted files before their Authenticode
// verification (update_security.cpp: ReadPeMachine). The first input byte
// selects the parser; the rest is the text or file content.
#include "portable_update.h"
#include "portable_runtime.h"
#include "runtime_architecture.h"

#include <set>

#include "fuzz_support.h"

namespace {

HANDLE g_pe_file = INVALID_HANDLE_VALUE;

std::string Lower(std::string value) {
  for (char& c : value)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
  return value;
}

// Independent restatement of the path policy: relative, '/'-separated, no
// empty, "." or ".." component, no Windows-trimmed trailing dot, no drive,
// stream, backslash or other character outside the portable alphabet.
bool SafeRelative(const std::string& path) {
  if (path.empty() || path.size() > 240) return false;
  for (char c : path)
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
          c == '_' || c == '.' || c == '/'))
      return false;
  for (size_t start = 0;;) {
    const auto slash = path.find('/', start);
    const auto part = path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
    if (part.empty() || part == "." || part == ".." || part.back() == '.') return false;
    if (slash == std::string::npos) return true;
    start = slash + 1;
  }
}

void CheckVersion(const std::string& text) {
  fuzevpn_update::Version version;
  if (!fuzevpn_update::ParseVersion(text, &version)) return;
  // The grammar has no leading zeros or signs: accepted text is canonical.
  FUZEVPN_FUZZ_CHECK(version.text() == text, "accepted version text is not canonical");
  FUZEVPN_FUZZ_CHECK(version.parts[0] <= 255 && version.parts[1] <= 255 && version.parts[2] <= 65535,
                     "version component outside its Windows resource range");
}

void CheckManifest(std::string_view text) {
  fuzevpn_portable::Manifest manifest;
  DWORD error = ERROR_SUCCESS;
  if (!fuzevpn_portable::ParseManifest(text, &manifest, &error)) {
    FUZEVPN_FUZZ_CHECK(error != ERROR_SUCCESS, "manifest rejected without an error code");
    return;
  }
  FUZEVPN_FUZZ_CHECK(!manifest.files.empty() && manifest.files.size() <= fuzevpn_portable::kMaximumFiles,
                     "manifest file count outside its budget");
  FUZEVPN_FUZZ_CHECK(fuzevpn_update::ValidHash(manifest.sha256), "manifest digest missing");
  uint64_t total = 0;
  std::set<std::string> names;
  for (const auto& file : manifest.files) {
    FUZEVPN_FUZZ_CHECK(file.size > 0 && file.size <= fuzevpn_portable::kMaximumPayloadBytes - total,
                       "manifest payload budget exceeded");
    total += file.size;
    FUZEVPN_FUZZ_CHECK(fuzevpn_update::ValidHash(file.sha256), "manifest file hash invalid");
    FUZEVPN_FUZZ_CHECK(SafeRelative(file.relative_path), "manifest path can escape the runtime root");
    FUZEVPN_FUZZ_CHECK(names.insert(Lower(file.relative_path)).second,
                       "case-insensitive duplicate manifest path accepted");
  }
  // The cache location is derived from the authenticated version and digest
  // only: one fixed directory name below Program Files, never a parsed path.
  const auto cache = fuzevpn_portable::RuntimeCachePath(manifest);
  FUZEVPN_FUZZ_CHECK(!cache.empty() &&
                         cache.filename() == fuzevpn_update::Wide(manifest.version.text() + "-" + manifest.sha256) &&
                         cache.parent_path().filename() == L"FuzeVPN Runtime",
                     "runtime cache path not derived from the version and digest");
}

void CheckInventory(std::string_view text) {
  fuzevpn_portable_update::Inventory inventory;
  if (!fuzevpn_portable_update::ParseInventory(text, &inventory)) return;
  FUZEVPN_FUZZ_CHECK(!inventory.files.empty() &&
                         inventory.files.size() <= fuzevpn_portable_update::kMaximumArchiveEntries,
                     "inventory file count outside its budget");
  uint64_t total = 0;
  std::set<std::string> names;
  for (const auto& file : inventory.files) {
    FUZEVPN_FUZZ_CHECK(file.size > 0 && file.size <= fuzevpn_portable_update::kMaximumEntryBytes &&
                           file.size <= fuzevpn_portable_update::kMaximumExpandedBytes - total,
                       "inventory size budget exceeded");
    total += file.size;
    FUZEVPN_FUZZ_CHECK(fuzevpn_update::ValidHash(file.sha256), "inventory hash invalid");
    FUZEVPN_FUZZ_CHECK(SafeRelative(file.relative_path), "inventory path can escape the bundle root");
    FUZEVPN_FUZZ_CHECK(names.insert(Lower(file.relative_path)).second,
                       "case-insensitive duplicate inventory path accepted");
  }
  // A path may not be both a file and the directory of another file.
  for (const auto& name : names)
    for (auto slash = name.find('/'); slash != std::string::npos; slash = name.find('/', slash + 1))
      FUZEVPN_FUZZ_CHECK(!names.count(name.substr(0, slash)), "inventory file shadows a directory");
}

void CheckPeHeader(const uint8_t* data, size_t size) {
  // One private, delete-on-close scratch file is rewritten for every input.
  LARGE_INTEGER start{};
  DWORD written = 0;
  FUZEVPN_FUZZ_CHECK(SetFilePointerEx(g_pe_file, start, nullptr, FILE_BEGIN) &&
                         (size == 0 || (WriteFile(g_pe_file, data, static_cast<DWORD>(size), &written, nullptr) &&
                                        written == size)) &&
                         SetEndOfFile(g_pe_file),
                     "cannot stage the PE scratch file");
  USHORT machine = 0;
  if (!fuzevpn_update::ReadPeMachine(g_pe_file, &machine)) {
    FUZEVPN_FUZZ_CHECK(machine == IMAGE_FILE_MACHINE_UNKNOWN, "rejected image reported a machine");
    FUZEVPN_FUZZ_CHECK(!fuzevpn_update::MatchesBuildArchitecture(g_pe_file),
                       "architecture accepted for an image without a valid header");
    return;
  }
  FUZEVPN_FUZZ_CHECK(machine == fuzevpn_architecture::kX64Machine || machine == fuzevpn_architecture::kArm64Machine,
                     "image accepted for an unsupported machine");
  FUZEVPN_FUZZ_CHECK(size >= sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64) && data[0] == 'M' && data[1] == 'Z',
                     "image accepted without complete DOS and NT headers");
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  wchar_t directory[MAX_PATH + 1] = {};
  wchar_t path[MAX_PATH + 1] = {};
  FUZEVPN_FUZZ_CHECK(GetTempPathW(MAX_PATH + 1, directory) != 0 &&
                         GetTempFileNameW(directory, L"fzp", 0, path) != 0,
                     "cannot name the PE scratch file");
  g_pe_file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                          FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
  FUZEVPN_FUZZ_CHECK(g_pe_file != INVALID_HANDLE_VALUE, "cannot create the PE scratch file");
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const uint8_t selector = data[0];
  // Exact-size heap copy: ASan then reports any read past the text.
  const std::string text(reinterpret_cast<const char*>(data + 1), size - 1);
  switch (selector % 4) {
    case 0: CheckManifest(text); break;
    case 1: CheckInventory(text); break;
    case 2: CheckVersion(text); break;
    default: CheckPeHeader(data + 1, size - 1); break;
  }
  return 0;
}
