// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_WIREGUARD_TUNNEL_HOST_H_
#define RUNNER_WIREGUARD_TUNNEL_HOST_H_

// The embeddable WireGuard tunnel.dll is a Go c-shared library. Its runtime
// switches goroutine stacks and resumes goroutines on other threads, which a
// CET shadow stack reports as return-address mismatches. It therefore runs
// only in fuzevpn-tunnel.exe, the image of the per-session
// WireGuardTunnel$FuzeVPN service, which is the one FuzeVPN executable linked
// without CET shadow-stack compatibility. The broker that registers the
// service (fuzevpn-service.exe) never maps tunnel.dll and is CET-compatible.
//
// The host lives beside the broker: the protected installation directory or
// the validated portable engine cache, both checked as a whole tree, so it has
// the same file protection as the broker image itself. The service account
// (LocalSystem) and its unrestricted service SID belong to the service name,
// not to the image, and are unchanged.

#include <windows.h>
#include <psapi.h>

#include <cstring>
#include <cwchar>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fuzevpn_tunnel_host {

inline constexpr wchar_t kExecutableName[] = L"fuzevpn-tunnel.exe";
inline constexpr wchar_t kServiceSwitch[] = L"--fuzevpn-wireguard-service";
inline constexpr wchar_t kRuntimeDllName[] = L"tunnel.dll";

// The tunnel service host for a broker image: always its sibling.
inline std::filesystem::path ExecutableBeside(const std::filesystem::path& broker) {
  return broker.parent_path() / kExecutableName;
}

// A path that CommandLineToArgvW returns unchanged once quoted: absolute, no
// quote or control character, and no trailing backslash (which would escape
// the closing quote).
inline bool QuotableAbsolutePath(const std::wstring& value) {
  if (value.empty() || value.back() == L'\\' || value.back() == L'/') return false;
  for (const wchar_t character : value) {
    if (character == L'"' || character < 0x20) return false;
  }
  const std::filesystem::path path(value);
  return path.is_absolute() && path.has_filename();
}

// The service ImagePath: "<host>" --fuzevpn-wireguard-service "<config>".
// Empty when either path cannot be represented without ambiguity.
inline std::wstring ServiceCommandLine(const std::filesystem::path& host,
                                       const std::filesystem::path& config) {
  const std::wstring host_text = host.wstring();
  const std::wstring config_text = config.wstring();
  if (!QuotableAbsolutePath(host_text) || !QuotableAbsolutePath(config_text)) return {};
  return L"\"" + host_text + L"\" " + kServiceSwitch + L" \"" + config_text + L"\"";
}

// The configuration path from the host's command line, or nothing for any
// other shape. tunnel.dll derives the tunnel name from this file name.
inline std::optional<std::wstring> ServiceConfigurationArgument(int argument_count,
                                                                const wchar_t* const* arguments) {
  if (argument_count != 3 || arguments == nullptr || arguments[1] == nullptr ||
      arguments[2] == nullptr || std::wcscmp(arguments[1], kServiceSwitch) != 0) {
    return std::nullopt;
  }
  std::wstring configuration(arguments[2]);
  if (!QuotableAbsolutePath(configuration)) return std::nullopt;
  return configuration;
}

// The configuration path from the host's raw command line (GetCommandLineW),
// parsed without CommandLineToArgvW so that the host imports no SHELL32 and
// therefore maps no user32 (which loads AppInit_DLLs) before its process
// mitigations are set. Only the exact shape ServiceCommandLine writes is
// accepted: the program name (quoted without inner quotes, or a bare token),
// the switch, then the quoted configuration and nothing else. For that shape
// the result equals ServiceConfigurationArgument over CommandLineToArgvW.
inline std::optional<std::wstring> ServiceConfigurationFromCommandLine(const wchar_t* command_line) {
  if (command_line == nullptr) return std::nullopt;
  const std::wstring_view line(command_line);
  const auto is_blank = [](wchar_t c) { return c == L' ' || c == L'\t'; };
  size_t position = 0;
  if (!line.empty() && line[0] == L'"') {
    const size_t closing = line.find(L'"', 1);
    if (closing == std::wstring_view::npos || closing == 1) return std::nullopt;
    position = closing + 1;
    // CommandLineToArgvW would glue trailing characters onto the program name.
    if (position >= line.size() || !is_blank(line[position])) return std::nullopt;
  } else {
    while (position < line.size() && !is_blank(line[position])) {
      if (line[position] == L'"') return std::nullopt;
      ++position;
    }
    if (position == 0) return std::nullopt;
  }
  while (position < line.size() && is_blank(line[position])) ++position;
  const std::wstring_view service_switch(kServiceSwitch);
  if (line.compare(position, service_switch.size(), service_switch) != 0) return std::nullopt;
  position += service_switch.size();
  if (position >= line.size() || !is_blank(line[position])) return std::nullopt;
  while (position < line.size() && is_blank(line[position])) ++position;
  if (position >= line.size() || line[position] != L'"') return std::nullopt;
  const size_t closing = line.find(L'"', position + 1);
  if (closing == std::wstring_view::npos) return std::nullopt;
  std::wstring configuration(line.substr(position + 1, closing - position - 1));
  for (size_t rest = closing + 1; rest < line.size(); ++rest) {
    if (!is_blank(line[rest])) return std::nullopt;
  }
  if (!QuotableAbsolutePath(configuration)) return std::nullopt;
  return configuration;
}

// True when a mapped module exports tunnel.dll's Go service entry point. Reads
// the module's own export names in memory; a module unloaded concurrently
// faults inside the guarded read and counts as a match (fail closed).
inline bool ModuleExportsGoTunnelEntry(HMODULE module) {
  if (module == nullptr) return false;
  constexpr char kEntry[] = "WireGuardTunnelService";
  __try {
    const auto* base = reinterpret_cast<const unsigned char*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
      return false;
    }
    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (directory.VirtualAddress == 0 || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;
    const auto* exports =
        reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + directory.VirtualAddress);
    const auto* names = reinterpret_cast<const DWORD*>(base + exports->AddressOfNames);
    for (DWORD index = 0; index < exports->NumberOfNames; ++index) {
      const auto* name = reinterpret_cast<const char*>(base + names[index]);
      if (std::strncmp(name, kEntry, sizeof(kEntry)) == 0) return true;
    }
    return false;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return true;
  }
}

// True when this process maps the Go tunnel runtime: a module named
// tunnel.dll, or any module (renamed or not) exporting its service entry
// point. The CET-compatible broker refuses to connect in that state, since
// the first goroutine switch under enforced shadow stacks ends the process.
// An unreadable module list also counts as mapped (fail closed).
inline bool ProcessMapsGoTunnelRuntime() {
  if (GetModuleHandleW(kRuntimeDllName) != nullptr) return true;
  const HANDLE process = GetCurrentProcess();
  std::vector<HMODULE> modules(256);
  DWORD needed = 0;
  for (int attempt = 0; attempt < 4; ++attempt) {
    const DWORD bytes = static_cast<DWORD>(modules.size() * sizeof(HMODULE));
    if (!K32EnumProcessModules(process, modules.data(), bytes, &needed)) return true;
    if (needed <= bytes) break;
    modules.resize(needed / sizeof(HMODULE) + 32);
    needed = 0;
  }
  if (needed > modules.size() * sizeof(HMODULE)) return true;
  modules.resize(needed / sizeof(HMODULE));
  for (const HMODULE module : modules) {
    if (ModuleExportsGoTunnelEntry(module)) return true;
  }
  return false;
}

inline std::optional<std::filesystem::path> CurrentExecutableDirectory() {
  std::wstring path(MAX_PATH, L'\0');
  while (true) {
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0) return std::nullopt;
    if (length < path.size() - 1) {
      path.resize(length);
      return std::filesystem::path(path).parent_path();
    }
    if (path.size() >= 32768) return std::nullopt;
    path.resize(path.size() * 2);
  }
}

using TunnelServiceFunction = BOOL(__cdecl*)(LPCWSTR);

// tunnel.dll's DllMain starts a Go runtime whose threads, vectored exception
// handlers and power/console callbacks are never unregistered. Unmapping it
// kills the process silently later (sysmon wakes within 60 s), so once loaded
// it is pinned and never freed. Only fuzevpn-tunnel.exe calls this; key pairs
// never need it. A failed LoadLibraryExW is not cached and a later call may
// retry.
inline TunnelServiceFunction LoadTunnelService() {
  static std::mutex load_mutex;
  static HMODULE runtime_module = nullptr;
  std::lock_guard<std::mutex> lock(load_mutex);
  if (runtime_module == nullptr) {
    const auto directory = CurrentExecutableDirectory();
    if (!directory.has_value()) return nullptr;
    // tunnel.dll subsequently loads wireguard.dll. Keep the application
    // directory in the safe DLL search path for the lifetime of this process.
    SetDllDirectoryW(directory->c_str());
    const auto path = *directory / kRuntimeDllName;
    HMODULE loaded = LoadLibraryExW(
        path.c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
            LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (loaded == nullptr) return nullptr;
    // Pin from the module base before resolving any export: the Go runtime
    // is already running, even if an export later turns out to be missing.
    // The load reference itself is deliberately never released either.
    HMODULE pinned = nullptr;
    GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        reinterpret_cast<LPCWSTR>(loaded), &pinned);
    runtime_module = loaded;
  }
  return reinterpret_cast<TunnelServiceFunction>(
      GetProcAddress(runtime_module, "WireGuardTunnelService"));
}

}  // namespace fuzevpn_tunnel_host

#endif  // RUNNER_WIREGUARD_TUNNEL_HOST_H_
