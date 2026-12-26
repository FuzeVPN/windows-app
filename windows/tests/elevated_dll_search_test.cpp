// SPDX-License-Identifier: MPL-2.0
// AUDIT8516-104: another program can drop a DLL beside the helpers Windows
// starts elevated. Each helper runs here, unelevated, from a fresh folder that
// also holds copies of Windows DLLs, and the debugging API reports every image
// it maps: none may come from that folder, before or after its entry point.
//
// The real helpers receive no command, so they return ERROR_INVALID_PARAMETER
// at once. What they do later (signature checks, on-demand DLLs) is played by
// this executable, linked with the same options, as `--probe`.
//
// Usage: fuzevpn_elevated_dll_search_test <fixture folder> <signed file> <helper>...
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>

#include <filesystem>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "elevated_dll_search.h"
#include "update_security.h"

namespace {
// Windows DLLs outside KnownDLLs that a signature check, a delay-loaded import
// or the shell can bring in. Names missing from this Windows are skipped.
constexpr const wchar_t* kPlanted[] = {
    L"apphelp.dll", L"bcrypt.dll", L"bcryptprimitives.dll", L"cfgmgr32.dll", L"comctl32.dll",
    L"crypt32.dll", L"cryptbase.dll", L"cryptnet.dll", L"cryptsp.dll", L"devobj.dll",
    L"dhcpcsvc.dll", L"dhcpcsvc6.dll", L"dnsapi.dll", L"fwpuclnt.dll", L"gpapi.dll",
    L"iphlpapi.dll", L"kernel.appcore.dll", L"msasn1.dll", L"msi.dll", L"ncrypt.dll",
    L"ntasn1.dll", L"ntmarta.dll", L"powrprof.dll", L"profapi.dll", L"propsys.dll",
    L"rsaenh.dll", L"sspicli.dll", L"umpdc.dll", L"userenv.dll", L"uxtheme.dll",
    L"version.dll", L"windows.storage.dll", L"winnsi.dll", L"wintrust.dll", L"wintypes.dll",
    L"wldp.dll"};
constexpr int kProbeFailed = 90;

void Require(bool value, const std::string& message) {
  if (!value) throw std::runtime_error(message);
}
std::string Narrow(const std::wstring& text) {
  std::string result;
  for (const wchar_t c : text) result += c < 128 ? static_cast<char>(c) : '?';
  return result;
}
std::wstring FinalPath(HANDLE file) {
  std::wstring path(32768, L'\0');
  const DWORD length = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()), 0);
  if (!length || length >= path.size()) return {};
  path.resize(length);
  return path;
}
bool Below(const std::wstring& path, const std::wstring& folder) {
  return path.size() > folder.size() + 1 && path[folder.size()] == L'\\' &&
      CompareStringOrdinal(path.c_str(), static_cast<int>(folder.size()), folder.c_str(),
                           static_cast<int>(folder.size()), TRUE) == CSTR_EQUAL;
}

struct Run {
  std::set<std::wstring> planted;  // DLLs mapped from the helper's own folder
  unsigned images = 0;
  DWORD exit_code = STILL_ACTIVE;
};
// Starts `executable` under the debugging API and follows it to its exit.
Run Follow(const std::filesystem::path& executable, const std::wstring& arguments) {
  HANDLE directory = CreateFileW(executable.parent_path().c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  Require(directory != INVALID_HANDLE_VALUE, "fixture folder unavailable");
  const auto folder = FinalPath(directory);
  CloseHandle(directory);
  Require(!folder.empty(), "fixture folder has no final path");
  std::wstring command = L"\"" + executable.wstring() + L"\"" + arguments;
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  Require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
      DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, nullptr, executable.parent_path().c_str(),
      &startup, &process) != FALSE, "helper launch failed: " + std::to_string(GetLastError()));
  Run run;
  for (bool running = true; running;) {
    DEBUG_EVENT event{};
    if (!WaitForDebugEvent(&event, 30000)) {
      TerminateProcess(process.hProcess, ERROR_TIMEOUT);
      break;
    }
    DWORD answer = DBG_CONTINUE;
    if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
      ++run.images;
      if (event.u.LoadDll.hFile) {
        const auto path = FinalPath(event.u.LoadDll.hFile);
        if (path.empty() || Below(path, folder)) run.planted.insert(path.substr(path.rfind(L'\\') + 1));
        CloseHandle(event.u.LoadDll.hFile);
      }
    } else if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
      if (event.u.CreateProcessInfo.hFile) CloseHandle(event.u.CreateProcessInfo.hFile);
    } else if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
      if (event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT)
        answer = DBG_EXCEPTION_NOT_HANDLED;
    } else if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
      run.exit_code = event.u.ExitProcess.dwExitCode;
      running = false;
    }
    ContinueDebugEvent(event.dwProcessId, event.dwThreadId, answer);
  }
  CloseHandle(process.hThread);
  CloseHandle(process.hProcess);
  return run;
}
std::string List(const std::set<std::wstring>& names) {
  std::string text;
  for (const auto& name : names) text += (text.empty() ? "" : " ") + Narrow(name);
  return text.empty() ? "none" : text;
}

// The part of the helpers' work that brings Windows DLLs in on demand.
int Probe(bool restricted, const std::filesystem::path& signed_file) {
  if (restricted && !RestrictDllSearchToSystem32()) return kProbeFailed;
  if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return kProbeFailed + 1;
  {
    fuzevpn_update::PinnedFile file;
    std::vector<BYTE> publisher;
    // Local trust data only: no retrieval, and the verdict does not matter.
    if (!file.Open(signed_file)) return kProbeFailed + 2;
    fuzevpn_update::TrustedPublisher(file, &publisher, nullptr, false);
    fuzevpn_update::Version version;
    fuzevpn_update::ReadVersion(signed_file, &version, false);
  }
  PWSTR known = nullptr;
  if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &known))) return kProbeFailed + 3;
  CoTaskMemFree(known);
  // The updater's dialogs need the version 6 controls its manifest asks for:
  // a delay-loaded comctl32.dll must still come from the side-by-side store.
  InitCommonControls();
  const HMODULE controls = GetModuleHandleW(L"comctl32.dll");
  std::wstring controls_path(32768, L'\0');
  controls_path.resize(controls ? GetModuleFileNameW(controls, controls_path.data(),
      static_cast<DWORD>(controls_path.size())) : 0);
  if (!controls || !GetProcAddress(controls, "TaskDialogIndirect") ||
      (restricted && controls_path.find(L"\\WinSxS\\") == std::wstring::npos)) return kProbeFailed + 4;
  for (const auto* name : kPlanted) LoadLibraryW(name);
  CoUninitialize();
  return 0;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc == 3 && std::wstring_view(argv[1]) == L"--probe") return Probe(true, argv[2]);
  if (argc == 3 && std::wstring_view(argv[1]) == L"--probe-unrestricted") return Probe(false, argv[2]);
  try {
    Require(argc >= 4, "fixture folder, signed file and helper paths required");
    const auto root = std::filesystem::absolute(argv[1]).lexically_normal() /
        (L"run-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    const auto signed_file = std::filesystem::absolute(argv[2]).lexically_normal();
    std::filesystem::create_directories(root);
    std::wstring system(MAX_PATH, L'\0');
    system.resize(GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size())));
    Require(!system.empty(), "System32 unavailable");
    std::set<std::wstring> copied;
    for (const auto* name : kPlanted) {
      if (CopyFileW((std::filesystem::path(system) / name).c_str(), (root / name).c_str(), TRUE)) copied.insert(name);
    }
    for (const auto* name : {L"cryptbase.dll", L"cryptsp.dll", L"msasn1.dll"})
      Require(copied.count(name) != 0, "a DLL of the reported case could not be copied: " + Narrow(name));

    int failures = 0;
    const auto check = [&](const std::string& name, const Run& run, DWORD expected_exit) {
      std::cout << name << ": " << run.images << " images, from its own folder: " << List(run.planted)
                << ", exit code " << run.exit_code << '\n';
      if (!run.planted.empty()) {
        std::cerr << "AUDIT8516-104: " << name << " loaded DLLs from its own folder: " << List(run.planted) << '\n';
        ++failures;
      }
      if (run.exit_code != expected_exit) {
        std::cerr << "AUDIT8516-104: " << name << " did not reach its end: exit code " << run.exit_code << '\n';
        ++failures;
      }
    };
    for (int index = 3; index < argc; ++index) {
      const std::filesystem::path helper(argv[index]);
      const auto copy = root / helper.filename();
      Require(CopyFileW(helper.c_str(), copy.c_str(), TRUE) != FALSE, "helper copy failed: " + Narrow(argv[index]));
      check(Narrow(helper.filename().wstring()), Follow(copy, L""), ERROR_INVALID_PARAMETER);
    }
    const auto probe = root / L"probe.exe";
    Require(CopyFileW(fuzevpn_update::CurrentExecutable().c_str(), probe.c_str(), TRUE) != FALSE, "probe copy failed");
    const std::wstring target = L" \"" + signed_file.wstring() + L"\"";
    check("signature check and on-demand DLLs", Follow(probe, L" --probe" + target), 0);
    // Witness: the same copies are loadable and this test does see them.
    const auto witness = Follow(probe, L" --probe-unrestricted" + target);
    std::cout << "witness without the restriction: " << List(witness.planted) << '\n';
    Require(witness.planted.count(L"cryptbase.dll") != 0, "the witness did not load the copied DLLs");

    std::error_code ignored;
    for (const auto& name : copied) std::filesystem::remove(root / name, ignored);
    std::filesystem::remove(probe, ignored);
    for (int index = 3; index < argc; ++index)
      std::filesystem::remove(root / std::filesystem::path(argv[index]).filename(), ignored);
    std::filesystem::remove(root, ignored);
    if (failures) return 1;
    std::cout << "The elevated helpers load no DLL from their own folder\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "Elevated DLL search test failed: " << error.what() << '\n';
    return 1;
  }
}
