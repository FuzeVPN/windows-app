// SPDX-License-Identifier: MPL-2.0
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <shlobj.h>
#include <sddl.h>
#include <objbase.h>
#include <tlhelp32.h>
#include <array>
#include <string>
#include <string_view>
#include <vector>
#include <cwchar>
#include "l10n/generated/installer_catalogs.h"
#include "installed_version.h"
#include "installer_version.h"
#include "transaction_data.h"
#include "language_selection.h"
#include "platform_detection.h"
#include "broker_security.h"
#include "maintenance_state.h"
#include "startup_command.h"
#include "driver_restart.h"
#include "installation_security.h"
#include "orphaned_dns_rules.h"
#include "desktop_preference.h"
#include "install_folder.h"
#include "maintenance_failure.h"
#include "tunnel_service.h"
#include "ui_exit_request.h"
#include "protected_data_directories.h"
#include "amneziawg_firewall.h"
#include "openvpn_dco_package.h"
#include "split_tunnel_driver_package.h"

namespace {
namespace localization = fuzevpn::installer::l10n;
namespace driver_restart = fuzevpn::installer::restart;
static_assert(std::wstring_view(driver_restart::kSplitTunnel) ==
                  std::wstring_view(fuzevpn::split_tunnel_package::kRestartPendingKey),
              "the installer reports the split tunnel driver's own restart marker");
using Message = localization::Message;
std::wstring Property(MSIHANDLE install, const wchar_t* name) {
  DWORD length = 0;
  wchar_t empty[1]{};
  const auto first = MsiGetPropertyW(install, name, empty, &length);
  if (first != ERROR_SUCCESS && first != ERROR_MORE_DATA) return {};
  std::wstring result(length + 1, L'\0');
  DWORD capacity = static_cast<DWORD>(result.size());
  if (MsiGetPropertyW(install, name, result.data(), &capacity) != ERROR_SUCCESS) return {};
  result.resize(capacity);
  return result;
}
const localization::Catalog& SelectedCatalog(MSIHANDLE install) {
  const auto data = Property(install, L"CustomActionData");
  if (!data.empty()) {
    const auto last = data.rfind(L'\n');
    if (last != std::wstring::npos) {
      if (const auto* catalog = localization::Find(data.substr(last + 1))) return *catalog;
    }
    // Old cached packages used four fields, with no locale. Never read paths as language codes.
    return localization::Resolve(1033);
  }
  // Named locales need no synthetic or shared LOCALE_CUSTOM_UNSPECIFIED ID.
  return fuzevpn::installer::ResolveSuppliedLanguage(Property(install, L"FUZEVPN_LANGUAGE"),
                                                     fuzevpn::l10n::NativeSystemLocaleNames());
}
const wchar_t* T(MSIHANDLE install, Message message) {
  return localization::Text(SelectedCatalog(install), message);
}
void Replace(std::wstring* text, const std::wstring& token, const std::wstring& value) {
  size_t position = 0;
  while ((position = text->find(token, position)) != std::wstring::npos) {
    text->replace(position, token.size(), value);
    position += value.size();
  }
}
UINT Fail(MSIHANDLE install, const wchar_t* message) {
  MSIHANDLE record = MsiCreateRecord(1);
  if (record) {
    MsiRecordSetStringW(record, 0, L"FuzeVPN: [1]");
    MsiRecordSetStringW(record, 1, message);
    MsiProcessMessage(install, INSTALLMESSAGE_ERROR, record);
    MsiCloseHandle(record);
  }
  return ERROR_INSTALL_FAILURE;
}
UINT FailCode(MSIHANDLE install, const wchar_t* message, DWORD error) {
  std::wstring detail = T(install, Message::WindowsCode);
  Replace(&detail, L"{code}", std::to_wstring(error));
  Replace(&detail, L"{message}", message);
  return Fail(install, detail.c_str());
}
// Log-only diagnostic (never shown as a dialog). The text is a record field,
// so brackets in paths are not interpreted as MSI formatting.
void Info(MSIHANDLE install, const std::wstring& text) {
  MSIHANDLE record = MsiCreateRecord(1);
  if (!record) return;
  MsiRecordSetStringW(record, 0, L"FuzeVPN: [1]");
  MsiRecordSetStringW(record, 1, text.c_str());
  MsiProcessMessage(install, INSTALLMESSAGE_INFO, record);
  MsiCloseHandle(record);
}
const wchar_t* RemovalText(fuzevpn::installer::data::Removal removal) {
  using fuzevpn::installer::data::Removal;
  switch (removal) {
    case Removal::absent: return L"absent";
    case Removal::removed: return L"removed";
    case Removal::untrusted_kept: return L"kept (not a protected FuzeVPN directory)";
    case Removal::in_use: return L"kept (in use)";
    case Removal::failed: break;
  }
  return L"failed";
}
// Communication between deferred/commit actions and the immediate reporting
// action uses volatile machine-wide keys, removed automatically on restart.
bool RecordRestart(const wchar_t* name) {
  HKEY key = nullptr;
  const LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, name, 0, nullptr,
      REG_OPTION_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key, nullptr);
  if (status != ERROR_SUCCESS) return false;
  RegCloseKey(key);
  return true;
}
LSTATUS RestartStatus(const wchar_t* name) {
  HKEY key = nullptr;
  const LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, name, 0,
                                       KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
  if (key) RegCloseKey(key);
  return status;
}
std::wstring EffectiveTokenDiagnostic() {
  HANDLE token = nullptr;
  DWORD error = ERROR_SUCCESS;
  if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
    error = GetLastError();
    if (error == ERROR_NO_TOKEN) {
      if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) error = ERROR_SUCCESS;
      else error = GetLastError();
    }
  }
  std::wstring system = L"unknown", elevated = L"unknown";
  if (token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size && size <= 65536) {
      std::vector<BYTE> storage(size);
      if (GetTokenInformation(token, TokenUser, storage.data(), size, &size)) {
        const auto* user = reinterpret_cast<const TOKEN_USER*>(storage.data());
        system = IsWellKnownSid(user->User.Sid, WinLocalSystemSid) ? L"true" : L"false";
      } else error = GetLastError();
    } else error = ERROR_INVALID_DATA;
    TOKEN_ELEVATION state{};
    if (GetTokenInformation(token, TokenElevation, &state, sizeof(state), &size))
      elevated = state.TokenIsElevated ? L"true" : L"false";
    else error = GetLastError();
    CloseHandle(token);
  }
  return L" is_system=" + system + L" elevated=" + elevated +
      L" token_query_error=" + std::to_wstring(error);
}
UINT RestartWarning(MSIHANDLE install, DWORD error) {
  MSIHANDLE record = MsiCreateRecord(2);
  if (record) {
    MsiRecordSetStringW(record, 0, T(install, Message::WarningFormat));
    MsiRecordSetStringW(record, 1, T(install, Message::Native1));
    MsiRecordSetInteger(record, 2, static_cast<int>(error));
    MsiProcessMessage(install, INSTALLMESSAGE_WARNING, record);
    MsiCloseHandle(record);
  }
  // A service could already have mapped the new files. Starting a rollback
  // after an ambiguous start would replace those files underneath the process.
  return ERROR_SUCCESS;
}
std::wstring Normalize(std::wstring value) {
  std::wstring path(32768, L'\0');
  const DWORD size = GetFullPathNameW(value.c_str(), static_cast<DWORD>(path.size()), path.data(), nullptr);
  if (!size || size >= path.size()) return {};
  path.resize(size);
  while (!path.empty() && (path.back() == L'\\' || path.back() == L'/')) path.pop_back();
  return path;
}
bool ValidInstallDirectory(std::wstring supplied) {
  // MSI directory properties conventionally end in a separator. Validate the
  // actual requested path before normalization could hide relative/traversal
  // input. The elevated maintenance action validates owners, ACLs and reparse
  // points again before any installed file is replaced.
  while (!supplied.empty() && (supplied.back() == L'\\' || supplied.back() == L'/')) supplied.pop_back();
  return fuzevpn_installation::IsCanonicalLocalAbsolutePath(std::filesystem::path(supplied));
}
bool VersionAllowed(const std::wstring& directory, const std::wstring& incoming) {
  fuzevpn::installer::Version target;
  if (!fuzevpn::installer::ParseVersion(incoming, &target)) return false;
  return fuzevpn::installer::VersionAllowed(Normalize(directory) + L"\\fuzevpn_windows.exe", target,
                                            MsiEnumRelatedProductsW, MsiGetProductInfoExW);
}
bool ApplicationProcessesExited(const std::wstring& directory) {
  const auto root = Normalize(directory);
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE) return false;
  PROCESSENTRY32W entry{}; entry.dwSize = sizeof(entry);
  bool exited = true;
  if (!Process32FirstW(snapshot, &entry)) exited = GetLastError() == ERROR_NO_MORE_FILES;
  else do {
    if (_wcsicmp(entry.szExeFile, L"fuzevpn_windows.exe") != 0 &&
        _wcsicmp(entry.szExeFile, L"fuzevpn-update.exe") != 0) continue;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        FALSE, entry.th32ProcessID);
    if (!process) {
      if (GetLastError() != ERROR_INVALID_PARAMETER) exited = false;
      continue;
    }
    wchar_t path[32768]{}; DWORD size = static_cast<DWORD>(std::size(path));
    if (WaitForSingleObject(process, 0) != WAIT_OBJECT_0) {
      if (!QueryFullProcessImageNameW(process, 0, path, &size)) exited = false;
      else {
        const auto normalized = Normalize(path);
        for (const auto* name : {L"fuzevpn_windows.exe", L"fuzevpn-update.exe"})
          if (_wcsicmp(normalized.c_str(), (root + L"\\" + name).c_str()) == 0) exited = false;
      }
    }
    CloseHandle(process);
  } while (Process32NextW(snapshot, &entry));
  CloseHandle(snapshot);
  return exited;
}
bool WaitForApplicationExit(const std::wstring& directory) {
  const auto deadline = GetTickCount64() + 30000;
  do {
    if (ApplicationProcessesExited(directory)) return true;
    Sleep(100);
  } while (GetTickCount64() < deadline);
  return false;
}
// Windows gives the name it shows for this service, in its own language.
std::wstring FilteringServiceName() {
  wchar_t name[256]{};
  DWORD size = static_cast<DWORD>(std::size(name));
  const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  const bool found = manager && GetServiceDisplayNameW(manager, L"BFE", name, &size);
  if (manager) CloseServiceHandle(manager);
  return found ? std::wstring(name) + L" (BFE)" : L"Base Filtering Engine (BFE)";
}
struct Transaction { std::wstring token, directory, version; bool restart = false; };
bool ReadTransaction(MSIHANDLE install, Transaction* transaction) {
  auto data = Property(install, L"CustomActionData");
  const auto parsed = fuzevpn::installer::SplitTransactionData(data);
  if (!parsed) return false;
  const auto& fields = *parsed;
  GUID guid{};
  const auto braced_token = L"{" + fields[0] + L"}";
  if (fields[0].size() != 36 || CLSIDFromString(braced_token.c_str(), &guid) != S_OK || !ValidInstallDirectory(fields[1]) ||
      (fields[3] != L"0" && fields[3] != L"1")) return false;
  *transaction = {fields[0], Normalize(fields[1]), fields[2], fields[3] == L"1"};
  return true;
}
}

extern "C" __declspec(dllexport) UINT __stdcall InitializeLocalization(MSIHANDLE install) {
  try {
    const auto& catalog = SelectedCatalog(install);
    struct LocalizedProperty { const wchar_t* name; Message message; };
    const LocalizedProperty properties[] = {
      {L"FUZEVPN_DOWNGRADE", Message::Downgrade},
      {L"FUZEVPN_WINDOWS_X64", Message::WindowsX64},
      {L"FUZEVPN_ROLLBACK", Message::Rollback},
      {L"FUZEVPN_SERVICE_NAME", Message::ServiceDisplayName},
      {L"FUZEVPN_SERVICE_DESCRIPTION", Message::ServiceDescription},
    };
    for (const auto& property : properties) {
      std::wstring text = localization::Text(catalog, property.message);
      Replace(&text, L"{Architecture}", fuzevpn::installer::kTargetArchitecture);
      if (MsiSetPropertyW(install, property.name, text.c_str()) != ERROR_SUCCESS) return ERROR_INSTALL_FAILURE;
    }
    // Persist the code, not the LANGID: a catalog without one (Malagasy) would
    // otherwise come back as English on the next evaluation.
    return MsiSetPropertyW(install, L"FUZEVPN_LANGUAGE",
                           fuzevpn::installer::PersistedLanguageValue(catalog));
  } catch (...) { return ERROR_INSTALL_FAILURE; }
}

extern "C" __declspec(dllexport) UINT __stdcall InitializeDesktopShortcut(MSIHANDLE install) {
  try {
    const auto preference = fuzevpn::installer::ResolveDesktopPreference(
        Property(install, L"DESKTOP_SHORTCUT"), MsiEnumRelatedProductsW, MsiQueryComponentStateW, [] {
          DWORD error = ERROR_SUCCESS;
          const auto desktop = fuzevpn::installer::data::KnownFolder(FOLDERID_PublicDesktop, &error);
          return !desktop.empty() &&
              fuzevpn::installer::ShortcutRemoved(desktop / fuzevpn::installer::kDesktopShortcutFile);
        });
    if (preference.error != ERROR_SUCCESS) {
      MSIHANDLE record = MsiCreateRecord(1);
      if (record) {
        MsiRecordSetStringW(record, 0,
            L"FuzeVPN: previous desktop shortcut could not be queried (Windows code [1]); defaulting to no shortcut.");
        MsiRecordSetInteger(record, 1, static_cast<int>(preference.error));
        MsiProcessMessage(install, INSTALLMESSAGE_INFO, record);
        MsiCloseHandle(record);
      }
    }
    return preference.value ? MsiSetPropertyW(install, L"DESKTOP_SHORTCUT", preference.value) : ERROR_SUCCESS;
  } catch (...) { return ERROR_INSTALL_FAILURE; }
}

// Immediate, before costing, on a first installation only.
extern "C" __declspec(dllexport) UINT __stdcall SelectInstallFolder(MSIHANDLE install) {
  try {
    const auto requested = Property(install, L"INSTALLFOLDER");
    const auto folder = fuzevpn::installer::FirstInstallFolder(requested);
    return folder == requested ? ERROR_SUCCESS : MsiSetPropertyW(install, L"INSTALLFOLDER", folder.c_str());
  } catch (...) { return ERROR_INSTALL_FAILURE; }
}

extern "C" __declspec(dllexport) UINT __stdcall InitializeMaintenance(MSIHANDLE install) {
  try {
    const auto platform = fuzevpn::installer::ReadPlatform();
    MSIHANDLE record = MsiCreateRecord(1);
    if (record) {
      MsiRecordSetStringW(record, 0, L"[1]");
      MsiRecordSetStringW(record, 1, fuzevpn::installer::PlatformDiagnostic(platform).c_str());
      MsiProcessMessage(install, INSTALLMESSAGE_INFO, record);
      MsiCloseHandle(record);
    }
    switch (fuzevpn::installer::EvaluatePlatform(platform)) {
      case fuzevpn::installer::PlatformStatus::detection_failed:
        return FailCode(install, T(install, Message::Native2), platform.error);
      case fuzevpn::installer::PlatformStatus::unsupported_os:
        return Fail(install, T(install, Message::Native3));
      case fuzevpn::installer::PlatformStatus::unsupported_architecture:
        {
          std::wstring text = T(install, Message::Native4);
          Replace(&text, L"{Architecture}", fuzevpn::installer::kTargetArchitecture);
          return Fail(install, text.c_str());
        }
      case fuzevpn::installer::PlatformStatus::supported:
        break;
    }
    if (!Property(install, L"RollbackDisabled").empty())
      return Fail(install, T(install, Message::Native5));
    const auto requested_directory = Property(install, L"INSTALLFOLDER");
    if (!ValidInstallDirectory(requested_directory)) return Fail(install, T(install, Message::Native6));
    const auto directory = Normalize(requested_directory);
    const auto version = Property(install, L"FUZEVPN_VERSION4");
    const bool removing = Property(install, L"REMOVE") == L"ALL";
    if (!removing && !VersionAllowed(directory, version))
      return Fail(install, T(install, Message::Native7));
    GUID id{}; wchar_t token[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, token, 40)) return ERROR_INSTALL_FAILURE;
    const std::wstring data = std::wstring(token + 1, 36) + L"\n" + directory + L"\n" + version + L"\n" + (removing ? L"0" : L"1") + L"\n" + SelectedCatalog(install).code;
    for (const auto* action : {L"BeginMaintenance", L"CommitMaintenance", L"RollbackMaintenance",
                               L"PrepareMachineData", L"RemoveMachineData", L"RemoveStartupEntry",
                               L"UpgradeDcoDriver"})
      if (MsiSetPropertyW(install, action, data.c_str()) != ERROR_SUCCESS) return ERROR_INSTALL_FAILURE;
    return ERROR_SUCCESS;
  } catch (...) { return Fail(install, T(install, Message::Native8)); }
}
extern "C" __declspec(dllexport) UINT __stdcall BeginMaintenance(MSIHANDLE install) {
  try {
    Transaction transaction;
    if (!ReadTransaction(install, &transaction) ||
        (transaction.restart && !VersionAllowed(transaction.directory, transaction.version)))
      return Fail(install, T(install, Message::Native9));
    DWORD error = ERROR_SUCCESS;
    fuzevpn::installer::UiExitRequest request(transaction.token);
    std::wstring refused;
    if (!fuzevpn_maintenance::BeginInstallerMaintenance(transaction.token, transaction.directory, &error,
                                                        !transaction.restart, &refused)) {
      MSIHANDLE diagnostic = MsiCreateRecord(0);
      if (diagnostic) {
        const std::wstring text = L"FuzeVPN maintenance: stage=" +
            std::wstring(fuzevpn_maintenance::LastInstallerMaintenanceStage()) +
            L" win32=" + std::to_wstring(error) + EffectiveTokenDiagnostic();
        MsiRecordSetStringW(diagnostic, 0, text.c_str());
        MsiProcessMessage(install, INSTALLMESSAGE_INFO, diagnostic);
        MsiCloseHandle(diagnostic);
      }
      if (!refused.empty()) Info(install, L"maintenance: not protected: " + refused);
      // Another folder can be chosen for a first installation. An existing one
      // has to be corrected, so its message names the object.
      const bool installed = !transaction.restart ||
          GetFileAttributesW((transaction.directory + L"\\fuzevpn-service.exe").c_str()) != INVALID_FILE_ATTRIBUTES;
      const auto failure = fuzevpn::installer::DescribeMaintenanceFailure(
          fuzevpn_maintenance::LastInstallerMaintenanceStage(), error, installed && !refused.empty());
      std::wstring text = T(install, failure.message);
      Replace(&text, L"{service}", FilteringServiceName());
      Replace(&text, L"{path}", refused);
      return failure.show_code ? FailCode(install, text.c_str(), error) : Fail(install, text.c_str());
    }
    if (!WaitForApplicationExit(transaction.directory))
      return Fail(install, T(install, Message::Native11));
    request.KeepUntilProcessExit();
    return ERROR_SUCCESS;
  } catch (...) { return Fail(install, T(install, Message::Native12)); }
}
extern "C" __declspec(dllexport) UINT __stdcall CommitMaintenance(MSIHANDLE install) {
  bool restart_attempted = false;
  try {
    Transaction transaction; DWORD error = ERROR_SUCCESS;
    if (!ReadTransaction(install, &transaction)) return ERROR_INSTALL_FAILURE;
    if (!fuzevpn_maintenance::EndInstallerMaintenance(transaction.token, transaction.restart, &error, &restart_attempted)) {
      if (restart_attempted) return RestartWarning(install, error);
      return FailCode(install, T(install, Message::Native13), error);
    }
    return ERROR_SUCCESS;
  } catch (...) { return restart_attempted ? RestartWarning(install, ERROR_UNHANDLED_EXCEPTION) : ERROR_INSTALL_FAILURE; }
}
extern "C" __declspec(dllexport) UINT __stdcall RollbackMaintenance(MSIHANDLE install) {
  try {
    Transaction transaction; DWORD error = ERROR_SUCCESS;
    if (!ReadTransaction(install, &transaction) || !fuzevpn_maintenance::EndInstallerMaintenance(transaction.token, true, &error))
      return FailCode(install, T(install, Message::Native14), error);
    return ERROR_SUCCESS;
  } catch (...) { return ERROR_INSTALL_FAILURE; }
}

// Deferred (SYSTEM), install/repair/upgrade: the runtime refuses machine data
// roots that another account could have created first (WireGuard storage,
// machine update downloads). Create them here by handle with the runtime's
// protected DACL; move any untrusted pre-existing object aside by handle (its
// contents are never opened, repaired or deleted).
// Best effort, never fatal: any standard user can create a missing root in
// %ProgramData% and hold a handle on it, which makes the rename aside fail;
// failing the installation would let that user block every install and
// security update. Nothing else in the MSI uses these paths (Package.wxs has
// no CreateFolder/PermissionEx for them), and the runtime re-validates owner
// and DACL by handle on every use, repairing or refusing an untrusted root, so
// a root left in place here keeps the runtime's fail-closed protection.
extern "C" __declspec(dllexport) UINT __stdcall PrepareMachineData(MSIHANDLE install) {
  namespace data = fuzevpn::installer::data;
  try {
    data::ScopedBackupPrivileges privileges;
    DWORD error = ERROR_SUCCESS;
    const auto root = data::KnownFolder(FOLDERID_ProgramData, &error);
    if (root.empty() || !data::TrustedContainer(root, &error)) {
      Info(install, L"machine data: ProgramData is not a protected container, roots left to the runtime (win32=" +
          std::to_wstring(error) + L")");
      return ERROR_SUCCESS;
    }
    for (const auto* name : data::kMachineDataDirectories) {
      const auto path = root / name;
      std::vector<std::filesystem::path> quarantined;
      error = ERROR_SUCCESS;
      const bool ensured = data::EnsureProtectedDirectory(path, data::kMachineDataSddl,
          data::TrustedMachineDirectory, &quarantined, &error);
      for (const auto& moved : quarantined)
        Info(install, L"machine data: untrusted pre-existing object renamed to " + moved.wstring());
      if (!ensured)
        Info(install, L"machine data: cannot protect " + path.wstring() +
            L", left to the runtime's validation (win32=" + std::to_wstring(error) + L")");
    }
  } catch (...) {
    Info(install, L"machine data preparation interrupted, roots left to the runtime");
  }
  return ERROR_SUCCESS;
}

namespace {
// RtlGetVersion is not subject to the manifest-based version lie that
// VerifyVersionInfo applies inside msiexec.
bool RunningOnWindows11OrNewer() {
  using RtlGetVersionFunction = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  const auto get_version = ntdll == nullptr ? nullptr
      : reinterpret_cast<RtlGetVersionFunction>(GetProcAddress(ntdll, "RtlGetVersion"));
  RTL_OSVERSIONINFOW version{};
  version.dwOSVersionInfoSize = sizeof(version);
  return get_version != nullptr && get_version(&version) == 0 &&
         version.dwMajorVersion >= 10 && version.dwBuildNumber >= 22000;
}
}  // namespace

// Deferred (SYSTEM), every install, repair and upgrade: once the new files
// are in place, moves any ovpn-dco adapter still bound to an older same-ABI
// package (for instance the vulnerable 2.8.7 left by FuzeVPN
// 1.0.6-1.0.8) to the bundled package, without waiting for the service to
// start or for an OpenVPN connection. Same shared routine and policy as the
// service start (windows/runner/openvpn_dco_package.h): never creates an
// adapter, never downgrades, never crosses a major ABI. Best effort: the
// service repeats it at its next start, so a failure never fails the install.
extern "C" __declspec(dllexport) UINT __stdcall UpgradeDcoDriver(MSIHANDLE install) {
  try {
    Transaction transaction;
    if (!ReadTransaction(install, &transaction) || !transaction.restart ||
        transaction.directory.empty()) {
      Info(install, L"ovpn-dco upgrade: skipped (no installation transaction)");
      return ERROR_SUCCESS;
    }
    const std::wstring directory = transaction.directory + L"\\openvpn-dco\\" +
        (RunningOnWindows11OrNewer() ? L"win11" : L"win10");
    std::wstring error;
    bool restart = false;
    const LSTATUS previous = RestartStatus(driver_restart::kRuntime);
    const bool upgraded = fuzevpn::dco::UpgradeOutdatedDevices(directory, &error, &restart,
        previous != ERROR_FILE_NOT_FOUND);
    const auto recorded = driver_restart::RecordUpgrade(restart, previous, RecordRestart);
    if (!recorded.runtime_ok)
      Info(install, L"ovpn-dco upgrade: could not record the runtime restart marker");
    if (!recorded.installer_ok)
      Info(install, L"ovpn-dco upgrade: could not record the installer restart marker");
    Info(install, std::wstring(L"ovpn-dco upgrade: ") + (upgraded ? L"current" : L"incomplete") +
        (error.empty() ? std::wstring() : L" (" + error + L")"));
  } catch (...) {
    Info(install, L"ovpn-dco upgrade interrupted");
  }
  return ERROR_SUCCESS;
}

// Commit (SYSTEM), explicit full uninstall only (never the removal of an
// older product during an upgrade). Rollback cannot restore these, so it runs
// after the uninstallation succeeded and never fails it:
// - the ovpn-dco adapters FuzeVPN marked and the driver packages they used,
//   once no adapter uses them, through the shared routine of
//   windows/runner/openvpn_dco_package.h;
// - FuzeVPN's split tunnel driver service (FuzeVPNSplitTunnel), reset and
//   unloaded first (windows/runner/split_tunnel_driver_package.h);
// - the Windows Firewall rule of the AmneziaWG engine (amneziawg_firewall.h)
//   and the DNS rules (orphaned_dns_rules.h) of an engine that ended abruptly;
// - the stopped WireGuardTunnel$FuzeVPN service, when its image is in a folder
//   removed here (tunnel_service.h);
// - the protected machine data roots and the portable-engine cache, only when
//   they are trusted FuzeVPN directories that nothing holds open. Untrusted
//   objects at those names and user folders (portable copies and the
//   ".FuzeVPN-backup-*" folder a failed portable update keeps beside them) are left.
extern "C" __declspec(dllexport) UINT __stdcall RemoveMachineData(MSIHANDLE install) {
  namespace data = fuzevpn::installer::data;
  try {
    // Each driver cleanup is attempted even when the other one throws.
    try {
      std::wstring dco_error;
      bool restart = false;
      const bool dco_removed = fuzevpn::dco::RemoveForUninstall(&dco_error, &restart);
      // The error text is logged even on success: openvpn_dco_kept_for_other_product
      // means adapters or packages were deliberately kept for another product.
      Info(install, std::wstring(L"ovpn-dco cleanup: ") + (dco_removed ? L"complete" : L"incomplete") +
          (dco_error.empty() ? std::wstring() : L" (" + dco_error + L")") +
          (restart ? L"; Windows restart required to finish" : L""));
      if (restart && !RecordRestart(driver_restart::kInstaller))
        Info(install, L"ovpn-dco cleanup: the pending restart could not be recorded");
    } catch (...) {
      Info(install, L"ovpn-dco cleanup interrupted");
    }
    // The split tunnel driver: FuzeVPN's own kernel service only, never a
    // driver another product registered. A driver that cannot be reset stays
    // loaded until Windows restarts; its service is then deleted at restart.
    try {
      std::wstring split_error;
      bool split_restart = false;
      const bool split_removed = fuzevpn::split_tunnel_package::RemoveForUninstall(&split_error, &split_restart);
      Info(install, std::wstring(L"split tunnel driver cleanup: ") + (split_removed ? L"complete" : L"incomplete") +
          (split_error.empty() ? std::wstring() : L" (" + split_error + L")") +
          (split_restart ? L"; Windows restart required to finish" : L""));
      if (split_restart && !RecordRestart(driver_restart::kInstaller))
        Info(install, L"split tunnel driver cleanup: the pending restart could not be recorded");
    } catch (...) {
      Info(install, L"split tunnel driver cleanup interrupted");
    }
    try {
      fuzevpn_ipc::ExclusiveRuntimeLock runtime;
      if (!runtime.AcquireMachineRuntime()) {
        Info(install, L"firewall rule, DNS rule and tunnel service cleanup: skipped, FuzeVPN is running (win32=" +
            std::to_wstring(GetLastError()) + L")");
      } else {
        Info(install, std::wstring(L"firewall rule cleanup: ") +
            (fuzevpn_awg::RemoveInboundBlockRule() ? L"complete" : L"incomplete"));
        Info(install, std::wstring(L"DNS rule cleanup: ") +
            (fuzevpn_dns_rules::RemoveOrphaned() ? L"complete" : L"incomplete"));
        Transaction transaction;
        DWORD error = ERROR_SUCCESS;
        std::vector<std::filesystem::path> folders;
        if (ReadTransaction(install, &transaction)) folders.push_back(transaction.directory);
        const auto programs = data::KnownFolder(FOLDERID_ProgramFiles, &error);
        if (!programs.empty()) folders.push_back(programs / data::kPortableRuntimeCache);
        using fuzevpn::installer::TunnelServiceRemoval;
        const auto removal = fuzevpn::installer::RemoveTunnelService(folders, &error);
        Info(install, std::wstring(L"tunnel service cleanup: ") +
            (removal == TunnelServiceRemoval::absent ? L"absent"
                : removal == TunnelServiceRemoval::removed ? L"removed"
                : removal == TunnelServiceRemoval::kept ? L"kept (running, or another product's)"
                : L"failed") +
            (error == ERROR_SUCCESS ? std::wstring() : L" (win32=" + std::to_wstring(error) + L")"));
      }
    } catch (...) {
      Info(install, L"tunnel service cleanup interrupted");
    }
    data::ScopedBackupPrivileges privileges;
    struct Root { REFKNOWNFOLDERID folder; const wchar_t* name; };
    const Root roots[] = {{FOLDERID_ProgramData, data::kMachineDataDirectories[0]},
                          {FOLDERID_ProgramData, data::kMachineDataDirectories[1]},
                          {FOLDERID_ProgramFiles, data::kPortableRuntimeCache}};
    for (const auto& root : roots) {
      DWORD error = ERROR_SUCCESS;
      const auto container = data::KnownFolder(root.folder, &error);
      if (container.empty() || !data::TrustedContainer(container, &error)) {
        Info(install, std::wstring(L"machine data: ") + root.name + L" kept (container unverified, win32=" +
            std::to_wstring(error) + L")");
        continue;
      }
      const auto path = container / root.name;
      const auto removal = data::RemoveTrustedTree(path, data::TrustedMachineDirectory, &error);
      Info(install, L"machine data: " + path.wstring() + L" " + RemovalText(removal) +
          (error == ERROR_SUCCESS ? std::wstring() : L" (win32=" + std::to_wstring(error) + L")"));
    }
  } catch (...) {
    Info(install, L"machine data cleanup interrupted");
  }
  return ERROR_SUCCESS;
}

// Commit, impersonating the caller. Never enumerate other users' hives or
// use the service process's cached HKEY_CURRENT_USER.
extern "C" __declspec(dllexport) UINT __stdcall RemoveStartupEntry(MSIHANDLE install) {
  try {
    Transaction transaction;
    if (!ReadTransaction(install, &transaction) || transaction.restart ||
        transaction.directory.empty()) return ERROR_SUCCESS;
    const auto command = fuzevpn_startup::Command(transaction.directory + L"\\fuzevpn_windows.exe");
    HKEY user = nullptr;
    LSTATUS status = RegOpenCurrentUser(KEY_READ, &user);
    if (status == ERROR_SUCCESS) {
      status = fuzevpn_startup::Remove(user, command);
      RegCloseKey(user);
    }
    if (status != ERROR_SUCCESS)
      Info(install, L"startup cleanup: current user entry left in place (win32=" +
          std::to_wstring(status) + L")");
  } catch (...) {
    Info(install, L"startup cleanup interrupted");
  }
  return ERROR_SUCCESS;
}

// Immediate, after InstallFinalize. With REBOOT=ReallySuppress, a pending
// driver restart is returned to the caller as 3010, without rebooting here.
extern "C" __declspec(dllexport) UINT __stdcall ReportDriverRestart(MSIHANDLE install) {
  try {
    const auto result = driver_restart::ReportPending(install, RestartStatus, MsiSetMode,
        [](const wchar_t* name) { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, name, KEY_WOW64_64KEY, 0); });
    if (result == driver_restart::Report::failed)
      Info(install, L"drivers: the pending restart could not be reported");
    if (result == driver_restart::Report::reported)
      Info(install, L"drivers: a Windows restart is required to finish");
  } catch (...) {}
  return ERROR_SUCCESS;
}
