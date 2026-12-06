// SPDX-License-Identifier: MPL-2.0
// Reads linked FuzeVPN images as data and checks their exploit mitigations:
// high-entropy ASLR, DEP, Control Flow Guard (PE characteristic and an
// instrumented load configuration) and, where requested, CET shadow-stack
// compatibility (or its deliberate absence) and EH continuation metadata
// (/guard:ehcont). It never loads or starts the inspected images.
//
// Usage: fuzevpn_pe_hardening_test
//            [[--cet|--no-cet] [--ehcont] [--no-go-tunnel] [--kernel32-only] <image>]...
//   --cet            the next image must be CET shadow-stack compatible
//   --no-cet         the next image must not be (it hosts a foreign runtime)
//   --ehcont         the next image must carry an EH continuation table
//   --no-go-tunnel   the next image must not name tunnel.dll's Go entry point
//   --kernel32-only  the next image must import (statically or delay-loaded)
//                    nothing but KERNEL32.dll
// The test executable always checks itself first (it is built with the same
// global flags) and proves the parser rejects images missing each flag.
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

// The installer project reuses this test without EH continuation metadata.
#ifndef FUZEVPN_EXPECT_EHCONT
#define FUZEVPN_EXPECT_EHCONT 0
#endif

namespace {
constexpr WORD kGuardCfCharacteristic = 0x4000;   // IMAGE_DLLCHARACTERISTICS_GUARD_CF
// IMAGE_GUARD_CF_INSTRUMENTED | IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT: the
// linker emits the valid-target table only for a /guard:cf link.
constexpr DWORD kGuardCfInstrumented = 0x00000100 | 0x00000400;
constexpr DWORD kGuardEhContinuationTablePresent = 0x00400000;  // IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT
constexpr DWORD kDebugTypeExDllCharacteristics = 20;  // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
constexpr DWORD kExCetCompatible = 0x0001;          // IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT
constexpr WORD kRequiredCharacteristics = IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA |
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT |
    kGuardCfCharacteristic;
constexpr std::uintmax_t kMaximumImageBytes = 512ull * 1024 * 1024;

struct PeFacts {
  WORD machine = 0;
  WORD characteristics = 0;
  bool cf_instrumented = false;
  bool eh_continuation = false;
  bool cet_compatible = false;
  // Static and delay-load import module names, as written in the image.
  std::vector<std::string> imports;
  std::uint64_t characteristics_offset = 0;
  std::uint64_t guard_flags_offset = 0;
  std::uint64_t cet_offset = 0;
};

template <typename T>
bool ReadAt(const std::vector<unsigned char>& image, std::uint64_t offset, T* value) {
  if (offset > image.size() || image.size() - offset < sizeof(T)) return false;
  std::memcpy(value, image.data() + offset, sizeof(T));
  return true;
}

bool RvaToOffset(const std::vector<unsigned char>& image, std::uint64_t sections, WORD count,
                 DWORD rva, DWORD size, std::uint64_t* offset) {
  for (WORD index = 0; index < count; ++index) {
    IMAGE_SECTION_HEADER section{};
    if (!ReadAt(image, sections + std::uint64_t{index} * sizeof(section), &section)) return false;
    const DWORD extent = (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
    if (rva < section.VirtualAddress || rva - section.VirtualAddress >= extent) continue;
    const std::uint64_t delta = rva - section.VirtualAddress;
    if (delta + size > section.SizeOfRawData) return false;
    *offset = std::uint64_t{section.PointerToRawData} + delta;
    return *offset <= image.size() && image.size() - *offset >= size;
  }
  return false;
}

bool ReadName(const std::vector<unsigned char>& image, std::uint64_t sections, WORD count,
              DWORD rva, std::string* name) {
  std::uint64_t offset = 0;
  if (!RvaToOffset(image, sections, count, rva, 1, &offset)) return false;
  name->clear();
  for (; offset < image.size() && name->size() < 256; ++offset) {
    const char c = static_cast<char>(image[offset]);
    if (c == '\0') return !name->empty();
    *name += c;
  }
  return false;
}

// Collects the module names of an import or delay-import descriptor table
// (IMAGE_IMPORT_DESCRIPTOR::Name or IMAGE_DELAYLOAD_DESCRIPTOR::DllNameRVA),
// up to its all-zero terminator.
bool ReadImportNames(const std::vector<unsigned char>& image, std::uint64_t sections, WORD count,
                     const IMAGE_DATA_DIRECTORY& directory, std::size_t descriptor_size,
                     std::size_t name_offset, std::vector<std::string>* names, std::string* error) {
  if (!directory.VirtualAddress || !directory.Size) return true;
  for (DWORD index = 0; index < 4096; ++index) {
    std::uint64_t offset = 0;
    const DWORD rva = directory.VirtualAddress + index * static_cast<DWORD>(descriptor_size);
    if (!RvaToOffset(image, sections, count, rva, static_cast<DWORD>(descriptor_size), &offset)) {
      *error = "unreadable import table";
      return false;
    }
    DWORD name_rva = 0;
    bool terminator = true;
    for (std::size_t byte = 0; byte < descriptor_size; ++byte) {
      if (image[static_cast<std::size_t>(offset) + byte] != 0) terminator = false;
    }
    if (terminator) return true;
    std::memcpy(&name_rva, image.data() + offset + name_offset, sizeof(name_rva));
    std::string name;
    if (!ReadName(image, sections, count, name_rva, &name)) {
      *error = "unreadable import module name";
      return false;
    }
    names->push_back(name);
  }
  *error = "unterminated import table";
  return false;
}

bool Inspect(const std::vector<unsigned char>& image, PeFacts* facts, std::string* error) {
  *facts = {};
  IMAGE_DOS_HEADER dos{};
  if (!ReadAt(image, 0, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
    *error = "not an MZ image";
    return false;
  }
  const auto nt = static_cast<std::uint64_t>(dos.e_lfanew);
  IMAGE_NT_HEADERS64 headers{};
  if (!ReadAt(image, nt, &headers) || headers.Signature != IMAGE_NT_SIGNATURE ||
      headers.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
      headers.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
      headers.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
    *error = "not a complete PE32+ image";
    return false;
  }
  facts->machine = headers.FileHeader.Machine;
  facts->characteristics = headers.OptionalHeader.DllCharacteristics;
  facts->characteristics_offset = nt + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
      offsetof(IMAGE_OPTIONAL_HEADER64, DllCharacteristics);
  const std::uint64_t sections = nt + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
      headers.FileHeader.SizeOfOptionalHeader;
  const WORD section_count = headers.FileHeader.NumberOfSections;

  const auto& load_config = headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
  if (load_config.VirtualAddress && load_config.Size >= sizeof(DWORD)) {
    std::uint64_t offset = 0;
    DWORD declared = 0;
    if (!RvaToOffset(image, sections, section_count, load_config.VirtualAddress, sizeof(DWORD), &offset) ||
        !ReadAt(image, offset, &declared)) {
      *error = "unreadable load configuration";
      return false;
    }
    constexpr DWORD kGuardFlagsEnd = static_cast<DWORD>(
        offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardFlags) + sizeof(DWORD));
    if (declared >= kGuardFlagsEnd) {
      if (!RvaToOffset(image, sections, section_count, load_config.VirtualAddress, kGuardFlagsEnd, &offset)) {
        *error = "truncated load configuration";
        return false;
      }
      DWORD guard_flags = 0;
      facts->guard_flags_offset = offset + offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardFlags);
      if (!ReadAt(image, facts->guard_flags_offset, &guard_flags)) {
        *error = "truncated guard flags";
        return false;
      }
      facts->cf_instrumented = (guard_flags & kGuardCfInstrumented) == kGuardCfInstrumented;
      // The flag alone is not enough: the declared structure must also hold
      // the table fields, and a non-empty table needs an address.
      constexpr DWORD kEhContinuationEnd = static_cast<DWORD>(
          offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardEHContinuationCount) + sizeof(ULONGLONG));
      if ((guard_flags & kGuardEhContinuationTablePresent) != 0 && declared >= kEhContinuationEnd) {
        std::uint64_t base = 0;
        ULONGLONG table = 0;
        ULONGLONG count = 0;
        if (!RvaToOffset(image, sections, section_count, load_config.VirtualAddress,
                         kEhContinuationEnd, &base) ||
            !ReadAt(image, base + offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardEHContinuationTable), &table) ||
            !ReadAt(image, base + offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardEHContinuationCount), &count)) {
          *error = "truncated EH continuation metadata";
          return false;
        }
        facts->eh_continuation = count == 0 || table != 0;
      }
    }
  }

  if (headers.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
      !ReadImportNames(image, sections, section_count,
                       headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT],
                       sizeof(IMAGE_IMPORT_DESCRIPTOR), offsetof(IMAGE_IMPORT_DESCRIPTOR, Name),
                       &facts->imports, error)) {
    return false;
  }
  if (headers.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT &&
      !ReadImportNames(image, sections, section_count,
                       headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT],
                       sizeof(IMAGE_DELAYLOAD_DESCRIPTOR),
                       offsetof(IMAGE_DELAYLOAD_DESCRIPTOR, DllNameRVA), &facts->imports, error)) {
    return false;
  }

  const auto& debug = headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
  if (debug.VirtualAddress && debug.Size) {
    const DWORD count = debug.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
    if (count == 0 || count > 64) {
      *error = "implausible debug directory";
      return false;
    }
    std::uint64_t table = 0;
    if (!RvaToOffset(image, sections, section_count, debug.VirtualAddress,
                     count * static_cast<DWORD>(sizeof(IMAGE_DEBUG_DIRECTORY)), &table)) {
      *error = "unreadable debug directory";
      return false;
    }
    for (DWORD index = 0; index < count; ++index) {
      IMAGE_DEBUG_DIRECTORY entry{};
      if (!ReadAt(image, table + std::uint64_t{index} * sizeof(entry), &entry)) {
        *error = "truncated debug directory";
        return false;
      }
      if (entry.Type != kDebugTypeExDllCharacteristics) continue;
      DWORD extended = 0;
      if (entry.SizeOfData < sizeof(extended) || !entry.PointerToRawData ||
          !ReadAt(image, entry.PointerToRawData, &extended)) {
        *error = "unreadable extended characteristics";
        return false;
      }
      facts->cet_offset = entry.PointerToRawData;
      facts->cet_compatible = (extended & kExCetCompatible) != 0;
    }
  }
  return true;
}

enum class Cet { any, required, forbidden };

struct Expectation {
  Cet cet = Cet::any;
  bool ehcont = false;
  // The image never resolves tunnel.dll's Go entry point: only the
  // non-CET tunnel service host may (wireguard_tunnel_host.h).
  bool no_go_tunnel = false;
  // The image imports KERNEL32 only (no SHELL32, hence no user32 mapped, and
  // no AppInit_DLLs, before the image sets its own mitigations).
  bool kernel32_only = false;
};

bool IsKernel32(const std::string& name) {
  return name.size() == 12 && _stricmp(name.c_str(), "kernel32.dll") == 0;
}

std::string ForeignImports(const PeFacts& facts) {
  std::string foreign;
  for (const auto& name : facts.imports) {
    if (IsKernel32(name)) continue;
    if (!foreign.empty()) foreign += ' ';
    foreign += name;
  }
  return foreign;
}

constexpr char kGoTunnelEntryPoint[] = "WireGuardTunnelService";

bool ContainsAscii(const std::vector<unsigned char>& image, const char* text) {
  const auto* begin = reinterpret_cast<const unsigned char*>(text);
  const auto* end = begin + std::strlen(text);
  return std::search(image.begin(), image.end(), begin, end) != image.end();
}

std::string Missing(const PeFacts& facts, Expectation expected) {
  std::string missing;
  const auto add = [&missing](const char* name) {
    if (!missing.empty()) missing += ", ";
    missing += name;
  };
  if (!(facts.characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA)) add("HIGH_ENTROPY_VA");
  if (!(facts.characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)) add("DYNAMIC_BASE");
  if (!(facts.characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)) add("NX_COMPAT");
  if (!(facts.characteristics & kGuardCfCharacteristic)) add("GUARD_CF");
  if (!facts.cf_instrumented) add("CF_INSTRUMENTED load configuration");
  if (expected.ehcont && !facts.eh_continuation) add("EH continuation table (/guard:ehcont)");
  if (expected.cet == Cet::required && !facts.cet_compatible) add("CET_COMPAT");
  // A foreign-runtime host (Go tunnel.dll, Dart VM) marked CET-compatible
  // would be terminated by its first non-matching return.
  if (expected.cet == Cet::forbidden && facts.cet_compatible) add("absence of CET_COMPAT (foreign runtime host)");
  if (expected.kernel32_only) {
    const std::string foreign = ForeignImports(facts);
    if (!foreign.empty()) add(("KERNEL32-only imports (also imports " + foreign + ")").c_str());
  }
  return missing;
}

std::string Missing(const PeFacts& facts, bool require_cet) {
  return Missing(facts, Expectation{require_cet ? Cet::required : Cet::any, false});
}

bool ReadImage(const std::wstring& path, std::vector<unsigned char>* image) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) return false;
  const auto size = input.tellg();
  if (size <= 0 || static_cast<std::uintmax_t>(size) > kMaximumImageBytes) return false;
  image->resize(static_cast<std::size_t>(size));
  input.seekg(0);
  return static_cast<bool>(input.read(reinterpret_cast<char*>(image->data()), size));
}

std::string Narrow(const std::wstring& text) {
  std::string result;
  for (const wchar_t c : text) result += c < 128 ? static_cast<char>(c) : '?';
  return result;
}

int failures = 0;
void Check(bool condition, const std::string& message) {
  if (condition) return;
  std::cerr << "PE hardening regression: " << message << '\n';
  ++failures;
}

bool CheckImage(const std::wstring& path, Expectation expected, WORD expected_machine) {
  std::vector<unsigned char> image;
  PeFacts facts;
  std::string error;
  if (!ReadImage(path, &image) || !Inspect(image, &facts, &error)) {
    Check(false, Narrow(path) + ": unreadable image " + error);
    return false;
  }
  const std::string missing = Missing(facts, expected);
  Check(missing.empty(), Narrow(path) + ": missing " + missing);
  Check(facts.machine == expected_machine, Narrow(path) + ": machine differs from this build");
  const bool go_tunnel = expected.no_go_tunnel && ContainsAscii(image, kGoTunnelEntryPoint);
  Check(!go_tunnel, Narrow(path) + ": references tunnel.dll's Go entry point outside fuzevpn-tunnel.exe");
  return missing.empty() && facts.machine == expected_machine && !go_tunnel;
}

void CheckParserRejections(const std::vector<unsigned char>& own, const PeFacts& facts) {
  std::string error;
  PeFacts mutated;
  auto copy = own;
  WORD characteristics = facts.characteristics & static_cast<WORD>(~kGuardCfCharacteristic);
  std::memcpy(copy.data() + facts.characteristics_offset, &characteristics, sizeof(characteristics));
  Check(Inspect(copy, &mutated, &error) && Missing(mutated, false).find("GUARD_CF") != std::string::npos,
        "an image without the GUARD_CF characteristic is detected");

  copy = own;
  DWORD guard_flags = 0;
  std::memcpy(&guard_flags, copy.data() + facts.guard_flags_offset, sizeof(guard_flags));
  guard_flags &= ~kGuardCfInstrumented;
  std::memcpy(copy.data() + facts.guard_flags_offset, &guard_flags, sizeof(guard_flags));
  Check(Inspect(copy, &mutated, &error) && !mutated.cf_instrumented,
        "an image without instrumented CFG metadata is detected");

  if (facts.eh_continuation) {
    copy = own;
    std::memcpy(&guard_flags, copy.data() + facts.guard_flags_offset, sizeof(guard_flags));
    guard_flags &= ~kGuardEhContinuationTablePresent;
    std::memcpy(copy.data() + facts.guard_flags_offset, &guard_flags, sizeof(guard_flags));
    Check(Inspect(copy, &mutated, &error) && !mutated.eh_continuation &&
              !Missing(mutated, Expectation{Cet::any, true}).empty() &&
              Missing(mutated, Expectation{Cet::any, false}).empty(),
          "an image without EH continuation metadata is detected only when it is required");
  }

  if (facts.cet_offset) {
    copy = own;
    const DWORD cleared = 0;
    std::memcpy(copy.data() + facts.cet_offset, &cleared, sizeof(cleared));
    Check(Inspect(copy, &mutated, &error) && !Missing(mutated, true).empty() && Missing(mutated, false).empty(),
          "an image without CET compatibility is detected only when CET is required");
    Check(Missing(mutated, Expectation{Cet::forbidden, false}).empty(),
          "an image without CET compatibility satisfies a foreign-runtime host");
    copy = own;
    const DWORD marked = kExCetCompatible;
    std::memcpy(copy.data() + facts.cet_offset, &marked, sizeof(marked));
    Check(Inspect(copy, &mutated, &error) && mutated.cet_compatible &&
              !Missing(mutated, Expectation{Cet::forbidden, false}).empty() &&
              Missing(mutated, Expectation{Cet::required, false}).empty(),
          "a CET-marked foreign-runtime host is detected");
  }

  // Import parsing: this test calls GetModuleFileNameW, so its parsed import
  // table must list KERNEL32. The verdicts below use synthetic import lists
  // because the runtime it links (static or DLL CRT) differs per project.
  Check(std::any_of(facts.imports.begin(), facts.imports.end(), IsKernel32),
        "the import table of the test executable lists KERNEL32");
  if (!ForeignImports(facts).empty()) {
    Check(Missing(facts, Expectation{Cet::any, false, false, true}).find("KERNEL32-only") !=
                  std::string::npos &&
              Missing(facts, Expectation{Cet::any, false, false, false}).find("KERNEL32-only") ==
                  std::string::npos,
          "an image importing more than KERNEL32 is detected only when KERNEL32-only is required");
  }
  PeFacts kernel_only = facts;
  kernel_only.imports = {"KERNEL32.dll"};
  Check(Missing(kernel_only, Expectation{Cet::any, false, false, true}).find("KERNEL32-only") ==
            std::string::npos,
        "an image importing only KERNEL32 satisfies KERNEL32-only");
  kernel_only.imports.push_back("SHELL32.dll");
  Check(Missing(kernel_only, Expectation{Cet::any, false, false, true}).find("SHELL32.dll") !=
            std::string::npos,
        "a SHELL32 import breaks KERNEL32-only");

  // This test carries the entry-point name itself; a header-only prefix does not.
  Check(ContainsAscii(own, kGoTunnelEntryPoint), "a referenced Go tunnel entry point is detected");
  copy.assign(own.begin(), own.begin() + 64);
  Check(!ContainsAscii(copy, kGoTunnelEntryPoint), "an image without the Go tunnel entry point passes");
  Check(!Inspect(copy, &mutated, &error), "a truncated image is rejected");
  copy = own;
  const LONG invalid = 0x7ffffff0;
  std::memcpy(copy.data() + offsetof(IMAGE_DOS_HEADER, e_lfanew), &invalid, sizeof(invalid));
  Check(!Inspect(copy, &mutated, &error), "an out-of-range PE header offset is rejected");
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  std::wstring self(32768, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
  if (!length || length >= self.size()) {
    std::cerr << "Cannot locate the test executable.\n";
    return 1;
  }
  self.resize(length);
  std::vector<unsigned char> own;
  PeFacts own_facts;
  std::string error;
  if (!ReadImage(self, &own) || !Inspect(own, &own_facts, &error)) {
    std::cerr << "Cannot parse the test executable: " << error << '\n';
    return 1;
  }
  const bool expect_cet = FUZEVPN_EXPECT_CETCOMPAT != 0;
  const bool expect_ehcont = FUZEVPN_EXPECT_EHCONT != 0;
  CheckImage(self, Expectation{expect_cet ? Cet::required : Cet::any, expect_ehcont},
             own_facts.machine);
  Check(own_facts.guard_flags_offset != 0, "the test executable has CFG load configuration");
  if (own_facts.guard_flags_offset) CheckParserRejections(own, own_facts);

  unsigned images = 1;
  Expectation pending;
  bool flagged = false;
  for (int index = 1; index < argc; ++index) {
    const std::wstring argument = argv[index];
    if (argument == L"--cet" || argument == L"--no-cet") {
      Check(pending.cet == Cet::any, "one CET expectation per image");
      pending.cet = argument == L"--cet" ? Cet::required : Cet::forbidden;
      flagged = true;
      continue;
    }
    if (argument == L"--ehcont") {
      pending.ehcont = true;
      flagged = true;
      continue;
    }
    if (argument == L"--no-go-tunnel") {
      pending.no_go_tunnel = true;
      flagged = true;
      continue;
    }
    if (argument == L"--kernel32-only") {
      pending.kernel32_only = true;
      flagged = true;
      continue;
    }
    CheckImage(argument, pending, own_facts.machine);
    pending = {};
    flagged = false;
    ++images;
  }
  Check(!flagged, "--cet, --no-cet, --ehcont, --no-go-tunnel and --kernel32-only must precede an image path");
  if (failures) return 1;
  std::cout << images << " image(s) carry ASLR, DEP and Control Flow Guard"
            << (expect_ehcont ? ", EH continuation metadata" : "")
            << (expect_cet ? " (CET exactly as required)" : "") << "; parser rejections verified.\n";
  return 0;
}
