// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OPENVPN_DCO_PACKAGE_H_
#define RUNNER_OPENVPN_DCO_PACKAGE_H_

// Header-only SetupAPI helpers for the ovpn-dco adapter and its driver-store
// packages. Self-contained (Windows SDK + openvpn_driver_version.h) so that
// the installer's custom-action DLL can include it for the uninstall cleanup.
// Link: setupapi.lib cfgmgr32.lib advapi32.lib (and uuid.lib for
// GUID_DEVCLASS_NET when the default libraries are not used); newdev.lib too
// for a caller of UpgradeOutdatedDevices.

#include <windows.h>
#include <devguid.h>
#include <devpropdef.h>
#include <setupapi.h>
#include <newdev.h>
#include <cfgmgr32.h>

#include <cstdint>
#include <cwchar>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "openvpn_driver_version.h"

namespace fuzevpn::dco {

// Marks the root-enumerated adapters FuzeVPN itself registers: the uninstaller
// removes only these, never an adapter another product created.
// Custom device property: {6f1c3a52-9d2e-4b7a-8e41-2c5f93a710d4}, pid 2.
inline constexpr DEVPROPKEY kFuzeVpnOwnerKey{
    {0x6f1c3a52, 0x9d2e, 0x4b7a, {0x8e, 0x41, 0x2c, 0x5f, 0x93, 0xa7, 0x10, 0xd4}}, 2};

inline bool IsDcoHardwareId(const wchar_t* ids, DWORD byte_count) {
  if (!ids || byte_count < sizeof(wchar_t)) return false;
  const size_t characters = byte_count / sizeof(wchar_t);
  for (size_t offset = 0; offset < characters && ids[offset] != L'\0';) {
    const wchar_t* id = ids + offset;
    const size_t remaining = characters - offset;
    const size_t length = wcsnlen_s(id, remaining);
    if (length == remaining) return false;
    if (_wcsicmp(id, L"ovpn-dco") == 0 || _wcsicmp(id, L"root\\ovpn-dco") == 0)
      return true;
    offset += length + 1;
  }
  return false;
}

// ---- Pure decisions (exercised by the native maintenance test) ----

struct DeviceObservation {
  bool version_known = false;
  std::uint64_t version = 0;
  bool started = false;
  bool fuzevpn_owned = false;
};

inline constexpr std::uint64_t DriverMajor(std::uint64_t version) { return version >> 48; }

inline bool BundleUsable(std::uint64_t bundled) {
  // A missing, unreadable or itself vulnerable bundled package is never
  // staged (see kMinimumSafeOpenVpnDriverVersion).
  return bundled != 0 && bundled >= kMinimumSafeOpenVpnDriverVersion;
}

// A device is moved to the bundled package only when its bound package is
// identified, strictly older and has the same major ABI. A different major
// ABI (for instance a 1.x adapter OpenVPN 2.6 owns) belongs to another product
// whose user-mode side may not speak the 2.x interface: it is reported and
// left alone (OpenVpnDriverVersionCompatible applies the same major rule).
inline bool DeviceNeedsUpgrade(const DeviceObservation& device, std::uint64_t bundled) {
  return BundleUsable(bundled) && device.version_known && device.version < bundled &&
         DriverMajor(device.version) == DriverMajor(bundled);
}

struct UpgradePlan {
  bool bundle_usable = false;
  unsigned targets = 0;       // devices DeviceNeedsUpgrade selects
  unsigned foreign_abi = 0;   // outdated devices kept: different major ABI
  unsigned unidentified = 0;  // started devices whose bound version is unreadable
  // True when installing for hardware id ovpn-dco as a whole (the
  // connect-time mechanism) cannot touch a device outside the targets: every
  // other device is already on the bundled version or has no driver loaded.
  // Otherwise each target is installed individually and nothing else moves.
  bool bulk_safe = true;
};

inline UpgradePlan PlanUpgrade(const std::vector<DeviceObservation>& devices,
                               std::uint64_t bundled) {
  UpgradePlan plan;
  plan.bundle_usable = BundleUsable(bundled);
  if (!plan.bundle_usable) {
    plan.bulk_safe = false;
    return plan;
  }
  for (const auto& device : devices) {
    if (DeviceNeedsUpgrade(device, bundled)) {
      ++plan.targets;
      continue;
    }
    if (!device.version_known) {
      // A device without a bound driver loads nothing. A started one whose
      // version cannot be read cannot be ranked against the bundled package.
      if (device.started) {
        ++plan.unidentified;
        plan.bulk_safe = false;
      }
      continue;
    }
    if (device.version == bundled) continue;
    if (device.version < bundled) ++plan.foreign_abi;
    plan.bulk_safe = false;  // newer, or a different major ABI
  }
  return plan;
}

// The driver version for a new adapter of our own, next to these devices: the
// bundled one when installing for the hardware id as a whole is safe. Otherwise
// the newer one that every other adapter is bound to, for the new device alone:
// Windows loads a single ovpn-dco.sys, which then stays as it is. 0 when no
// adapter can be added without touching the driver of another product.
inline std::uint64_t OwnAdapterVersion(const std::vector<DeviceObservation>& devices,
                                       std::uint64_t bundled) {
  const auto plan = PlanUpgrade(devices, bundled);
  if (plan.bulk_safe) return bundled;
  if (!plan.bundle_usable || plan.unidentified != 0) return 0;
  std::uint64_t shared = 0;
  for (const auto& device : devices) {
    if (!device.version_known) continue;
    if (shared != 0 && device.version != shared) return 0;
    shared = device.version;
  }
  return shared > bundled && DriverMajor(shared) == DriverMajor(bundled) ? shared : 0;
}

// Driver-store cleanup. Only a package with a known vulnerability (below
// kMinimumSafeOpenVpnDriverVersion) and the given major ABI is deleted, and
// only while another same-ABI package at or above that minimum stays staged:
// any product (FuzeVPN or another OpenVPN client) that creates an adapter
// later still finds a safe, compatible package. Unparsable packages and other
// major ABIs are never deleted. Windows itself refuses to delete a package a
// device is still bound to.
inline std::vector<bool> SelectVulnerablePackagesToDelete(
    const std::vector<std::uint64_t>& packages, std::uint64_t abi_major) {
  std::vector<bool> remove(packages.size(), false);
  bool safe_replacement = false;
  for (const auto version : packages)
    safe_replacement |= version >= kMinimumSafeOpenVpnDriverVersion &&
                        DriverMajor(version) == abi_major;
  if (!safe_replacement) return remove;
  for (size_t index = 0; index < packages.size(); ++index) {
    const auto version = packages[index];
    remove[index] = version != 0 && version < kMinimumSafeOpenVpnDriverVersion &&
                    DriverMajor(version) == abi_major;
  }
  return remove;
}

// Uninstall: the packages FuzeVPN's removed adapters were bound to are deleted.
// Any other one came from another product, which may create its adapter only
// while it connects, and so did one newer than ours (OwnAdapterVersion). With another OpenVPN product (or when that cannot be
// determined), FuzeVPN's own are kept as well: it may rely on them. Of the kept
// packages, only the vulnerable same-ABI ones go, under the rule above.
inline std::vector<bool> SelectPackagesToDeleteAtUninstall(
    std::vector<std::uint64_t> packages, const std::vector<bool>& used_by_fuzevpn,
    bool other_product) {
  std::vector<bool> remove(packages.size(), false);
  if (!other_product) {
    for (size_t index = 0; index < packages.size(); ++index) {
      if (!used_by_fuzevpn[index] || packages[index] > kBundledOpenVpnDriverVersion) continue;
      remove[index] = true;
      packages[index] = 0;  // no longer a safe replacement
    }
  }
  const auto vulnerable = SelectVulnerablePackagesToDelete(
      packages, DriverMajor(kMinimumSafeOpenVpnDriverVersion));
  for (size_t index = 0; index < packages.size(); ++index)
    if (vulnerable[index]) remove[index] = true;
  return remove;
}

inline bool IsOtherOpenVpnProductName(std::wstring_view name) {
  std::wstring lower(name);
  for (auto& c : lower) if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + (L'a' - L'A'));
  return lower.find(L"openvpn") != std::wstring::npos &&
         lower.find(L"fuzevpn") == std::wstring::npos;
}

// ---- SetupAPI / registry access ----

inline bool BoundDriverVersion(HDEVINFO devices, SP_DEVINFO_DATA* device, std::uint64_t* version) {
  const HKEY key = SetupDiOpenDevRegKey(devices, device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
  if (key == INVALID_HANDLE_VALUE) return false;
  wchar_t text[64]{};
  DWORD bytes = sizeof(text);
  const auto status = RegGetValueW(key, nullptr, L"DriverVersion", RRF_RT_REG_SZ, nullptr, text, &bytes);
  RegCloseKey(key);
  return status == ERROR_SUCCESS && ParseOpenVpnDriverVersion(text, version);
}

// Published name (oemNN.inf) of the package the device is bound to, or empty.
inline std::wstring BoundPackageName(HDEVINFO devices, SP_DEVINFO_DATA* device) {
  const HKEY key = SetupDiOpenDevRegKey(devices, device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
  if (key == INVALID_HANDLE_VALUE) return {};
  wchar_t text[MAX_PATH]{};
  DWORD bytes = sizeof(text);
  const auto status = RegGetValueW(key, nullptr, L"InfPath", RRF_RT_REG_SZ, nullptr, text, &bytes);
  RegCloseKey(key);
  return status == ERROR_SUCCESS ? std::wstring(text) : std::wstring();
}

inline bool IsFuzeVpnOwned(HDEVINFO devices, SP_DEVINFO_DATA* device) {
  DEVPROPTYPE type = DEVPROP_TYPE_EMPTY;
  DEVPROP_BOOLEAN value = DEVPROP_FALSE;
  DWORD required = 0;
  return SetupDiGetDevicePropertyW(devices, device, &kFuzeVpnOwnerKey, &type,
                                   reinterpret_cast<PBYTE>(&value), sizeof(value),
                                   &required, 0) &&
         type == DEVPROP_TYPE_BOOLEAN && value == DEVPROP_TRUE;
}

inline bool MarkFuzeVpnOwned(HDEVINFO devices, SP_DEVINFO_DATA* device) {
  DEVPROP_BOOLEAN value = DEVPROP_TRUE;
  return SetupDiSetDevicePropertyW(devices, device, &kFuzeVpnOwnerKey, DEVPROP_TYPE_BOOLEAN,
                                   reinterpret_cast<PBYTE>(&value), sizeof(value), 0) != FALSE;
}

// Calls visit(devices, &device) for every ovpn-dco network device. With
// present_only false, phantom (non-present) devices are included. Returns
// false if the enumeration itself could not be completed; *failure then
// holds the Win32 error captured where it happened (when not null).
template <typename Visit>
bool ForEachDevice(bool present_only, Visit visit, DWORD* failure = nullptr) {
  if (failure) *failure = ERROR_SUCCESS;
  const auto fail = [failure](DWORD code) {
    if (failure && *failure == ERROR_SUCCESS)
      *failure = code == ERROR_SUCCESS ? ERROR_GEN_FAILURE : code;
  };
  HDEVINFO devices = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr,
                                           present_only ? DIGCF_PRESENT : 0);
  if (devices == INVALID_HANDLE_VALUE) {
    fail(GetLastError());
    return false;
  }
  bool complete = true;
  for (DWORD index = 0;; ++index) {
    SP_DEVINFO_DATA device{};
    device.cbSize = sizeof(device);
    if (!SetupDiEnumDeviceInfo(devices, index, &device)) {
      const DWORD code = GetLastError();
      if (code != ERROR_NO_MORE_ITEMS) {
        complete = false;
        fail(code);
      }
      break;
    }
    if (index >= 65536) {
      complete = false;
      fail(ERROR_BUFFER_OVERFLOW);
      break;
    }
    wchar_t ids[4096]{};
    DWORD type = 0, required = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_HARDWAREID, &type,
                                           reinterpret_cast<PBYTE>(ids), sizeof(ids), &required)) {
      const DWORD code = GetLastError();
      if (code != ERROR_INVALID_DATA) {
        complete = false;
        fail(code);
      }
      continue;
    }
    if ((type != REG_MULTI_SZ && type != REG_SZ) || !IsDcoHardwareId(ids, required)) continue;
    visit(devices, &device);
  }
  SetupDiDestroyDeviceInfoList(devices);
  return complete;
}

inline DeviceObservation ObserveDevice(HDEVINFO devices, SP_DEVINFO_DATA* device,
                                       CONFIGRET* status_result = nullptr) {
  DeviceObservation observation;
  observation.version_known = BoundDriverVersion(devices, device, &observation.version);
  ULONG status = 0, problem = 0;
  const CONFIGRET result = CM_Get_DevNode_Status(&status, &problem, device->DevInst, 0);
  if (result == CR_SUCCESS) observation.started = (status & DN_STARTED) != 0;
  if (status_result) *status_result = result;
  observation.fuzevpn_owned = IsFuzeVpnOwned(devices, device);
  return observation;
}

// *failure (optional) receives the Win32 error of the first failure, mapped
// from the CONFIGRET when the device status could not be read.
inline bool ObserveDevices(std::vector<DeviceObservation>* out, DWORD* failure = nullptr) {
  if (failure) *failure = ERROR_SUCCESS;
  if (!out) return false;
  out->clear();
  bool status_known = true;
  DWORD status_failure = ERROR_SUCCESS;
  const bool complete = ForEachDevice(true, [&](HDEVINFO devices, SP_DEVINFO_DATA* device) {
    CONFIGRET result = CR_SUCCESS;
    out->push_back(ObserveDevice(devices, device, &result));
    if (result != CR_SUCCESS) {
      if (status_known) status_failure = CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE);
      status_known = false;
    }
  }, failure);
  if (failure && *failure == ERROR_SUCCESS && !status_known) *failure = status_failure;
  return complete && status_known;
}

struct DriverStorePackage {
  std::wstring published_name;  // e.g. oem42.inf
  std::uint64_t version = 0;    // 0 when DriverVer cannot be parsed
};

namespace detail {
inline bool InfOriginalNameIs(const std::wstring& path, const wchar_t* original) {
  DWORD required = 0;
  if (!SetupGetInfInformationW(path.c_str(), INFINFO_INF_NAME_IS_ABSOLUTE, nullptr, 0, &required) ||
      required == 0 || required > 1024 * 1024)
    return false;
  std::vector<std::uint64_t> storage((required + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t));
  auto* information = reinterpret_cast<PSP_INF_INFORMATION>(storage.data());
  if (!SetupGetInfInformationW(path.c_str(), INFINFO_INF_NAME_IS_ABSOLUTE, information,
                               required, nullptr))
    return false;
  SP_ORIGINAL_FILE_INFO_W file{};
  file.cbSize = sizeof(file);
  return SetupQueryInfOriginalFileInformationW(information, 0, nullptr, &file) &&
         _wcsicmp(file.OriginalInfName, original) == 0;
}

inline bool InfVersionField(HINF inf, const wchar_t* key, DWORD field, wchar_t* text, DWORD size) {
  INFCONTEXT context{};
  return SetupFindFirstLineW(inf, L"Version", key, &context) &&
         SetupGetStringFieldW(&context, field, text, size, nullptr);
}
}  // namespace detail

// Driver-store packages whose original INF is ovpn-dco.inf (Net class).
inline bool EnumerateDriverStorePackages(std::vector<DriverStorePackage>* out) {
  if (!out) return false;
  out->clear();
  wchar_t windows[MAX_PATH]{};
  const UINT length = GetWindowsDirectoryW(windows, MAX_PATH);
  if (length == 0 || length >= MAX_PATH) return false;
  const std::wstring directory = std::wstring(windows, length) + L"\\INF\\";
  WIN32_FIND_DATAW found{};
  const HANDLE search = FindFirstFileExW((directory + L"oem*.inf").c_str(), FindExInfoBasic,
                                         &found, FindExSearchNameMatch, nullptr, 0);
  if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
  bool complete = true;
  do {
    if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
    const std::wstring path = directory + found.cFileName;
    const HINF inf = SetupOpenInfFileW(path.c_str(), nullptr, INF_STYLE_WIN4, nullptr);
    if (inf == INVALID_HANDLE_VALUE) continue;
    wchar_t class_guid[64]{}, version_text[64]{};
    const bool net = detail::InfVersionField(inf, L"ClassGuid", 1, class_guid,
                                             static_cast<DWORD>(std::size(class_guid))) &&
        _wcsicmp(class_guid, L"{4d36e972-e325-11ce-bfc1-08002be10318}") == 0;
    const bool versioned = detail::InfVersionField(inf, L"DriverVer", 2, version_text,
                                                   static_cast<DWORD>(std::size(version_text)));
    SetupCloseInfFile(inf);
    if (!net || !detail::InfOriginalNameIs(path, L"ovpn-dco.inf")) continue;
    DriverStorePackage package;
    package.published_name = found.cFileName;
    if (!versioned || !ParseOpenVpnDriverVersion(version_text, &package.version)) package.version = 0;
    out->push_back(std::move(package));
  } while (FindNextFileW(search, &found));
  if (GetLastError() != ERROR_NO_MORE_FILES) complete = false;
  FindClose(search);
  return complete;
}

// Deletes one package from the driver store. Never forced: Windows refuses
// while any device is still bound to it (ERROR_INF_IN_USE_BY_DEVICES).
inline DWORD DeleteDriverStorePackage(const std::wstring& published_name) {
  return SetupUninstallOEMInfW(published_name.c_str(), 0, nullptr) ? ERROR_SUCCESS : GetLastError();
}

// ---- Upgrade of outdated bindings to the bundled package ----
// Used at service start (openvpn_dco_driver.cpp) and usable from an MSI
// deferred custom action. Callers of UpgradeOutdatedDevices also link
// newdev.lib.

// DriverVer of an INF file, 0 when it cannot be read or parsed.
inline std::uint64_t InfDriverVersion(const std::wstring& inf) {
  const HINF file = SetupOpenInfFileW(inf.c_str(), nullptr, INF_STYLE_WIN4, nullptr);
  if (file == INVALID_HANDLE_VALUE) return 0;
  wchar_t text[64]{};
  const bool read = detail::InfVersionField(file, L"DriverVer", 2, text,
                                            static_cast<DWORD>(std::size(text)));
  SetupCloseInfFile(file);
  std::uint64_t version = 0;
  return read && ParseOpenVpnDriverVersion(text, &version) ? version : 0;
}

// Best effort: a vulnerable package no device is bound to any more is removed
// from the driver store, so a later device installation cannot pick it again
// (see SelectVulnerablePackagesToDelete: only below the minimum safe version,
// same major ABI, and only while a safe package stays staged). Windows
// refuses (and nothing changes) while a device still uses it.
inline void RemoveUnusedVulnerablePackages(std::uint64_t bundled) {
  std::vector<DriverStorePackage> packages;
  (void)EnumerateDriverStorePackages(&packages);
  std::vector<std::uint64_t> versions;
  versions.reserve(packages.size());
  for (const auto& package : packages) versions.push_back(package.version);
  const auto remove = SelectVulnerablePackagesToDelete(versions, DriverMajor(bundled));
  for (size_t index = 0; index < packages.size(); ++index) {
    if (remove[index]) (void)DeleteDriverStorePackage(packages[index].published_name);
  }
}

namespace detail {
inline void SetUpgradeCode(std::wstring* error, const wchar_t* code, DWORD win32 = ERROR_SUCCESS) {
  if (!error) return;
  *error = code;
  if (win32 != ERROR_SUCCESS) *error += L" (win32=" + std::to_wstring(win32) + L")";
}

inline bool ObservePlan(std::uint64_t bundled, UpgradePlan* plan, DWORD* failure) {
  std::vector<DeviceObservation> devices;
  if (!ObserveDevices(&devices, failure)) return false;
  *plan = PlanUpgrade(devices, bundled);
  return true;
}

// Stages the signed bundled package in the driver store without installing it
// on any device. Returns the published %windir%\INF\oemNN.inf path.
inline DWORD StageBundledPackage(const std::wstring& inf, std::wstring* published) {
  wchar_t destination[MAX_PATH]{};
  DWORD required = 0;
  if (!SetupCopyOEMInfW(inf.c_str(), nullptr, SPOST_PATH, 0, destination,
                        static_cast<DWORD>(std::size(destination)), &required, nullptr)) {
    const DWORD status = GetLastError();
    return status == ERROR_SUCCESS ? ERROR_GEN_FAILURE : status;
  }
  *published = destination;
  return published->empty() ? ERROR_FILE_NOT_FOUND : ERROR_SUCCESS;
}

// Installs exactly one driver node (matched by its DriverVer) on one device,
// from the published package, or from any staged one when `published` is empty.
// Only devices DeviceNeedsUpgrade selects and a new adapter of our own
// (OwnAdapterVersion) reach this, so it never downgrades and never crosses a
// major ABI.
inline DWORD InstallVersionOnDevice(HDEVINFO devices, SP_DEVINFO_DATA* device,
                                    const std::wstring& published, std::uint64_t version,
                                    bool* reboot) {
  SP_DEVINSTALL_PARAMS_W params{};
  params.cbSize = sizeof(params);
  if (!SetupDiGetDeviceInstallParamsW(devices, device, &params)) return GetLastError();
  if (!published.empty()) {
    if (wcscpy_s(params.DriverPath, published.c_str()) != 0) return ERROR_FILENAME_EXCED_RANGE;
    params.Flags |= DI_ENUMSINGLEINF;
  }
  params.FlagsEx &= ~static_cast<DWORD>(DI_FLAGSEX_ALLOWEXCLUDEDDRVS);
  if (!SetupDiSetDeviceInstallParamsW(devices, device, &params)) return GetLastError();
  if (!SetupDiBuildDriverInfoList(devices, device, SPDIT_COMPATDRIVER)) return GetLastError();
  SP_DRVINFO_DATA_W driver{};
  driver.cbSize = sizeof(driver);
  bool selected = false;
  for (DWORD index = 0; index < 64; ++index) {
    if (!SetupDiEnumDriverInfoW(devices, device, SPDIT_COMPATDRIVER, index, &driver)) break;
    if (driver.DriverVersion == version) {
      selected = true;
      break;
    }
  }
  DWORD status = ERROR_NO_COMPAT_DRIVERS;
  if (selected) {
    BOOL need_reboot = FALSE;
    status = DiInstallDevice(nullptr, devices, device, &driver, 0, &need_reboot)
        ? ERROR_SUCCESS : GetLastError();
    if (need_reboot) *reboot = true;
  }
  SetupDiDestroyDriverInfoList(devices, device, SPDIT_COMPATDRIVER);
  return status;
}

// Mixed case (a newer, unidentified or other-ABI binding sits next to an
// outdated one): only the outdated same-ABI devices are moved, one by one.
inline DWORD UpgradeDevicesIndividually(const std::wstring& inf, std::uint64_t bundled,
                                        bool* reboot) {
  std::wstring published;
  const DWORD staged = StageBundledPackage(inf, &published);
  if (staged != ERROR_SUCCESS) return staged;
  DWORD failure = ERROR_SUCCESS, enumeration = ERROR_SUCCESS;
  const bool complete = ForEachDevice(true, [&](HDEVINFO devices, SP_DEVINFO_DATA* device) {
    if (!DeviceNeedsUpgrade(ObserveDevice(devices, device), bundled)) return;
    const DWORD status = InstallVersionOnDevice(devices, device, published, bundled, reboot);
    if (status != ERROR_SUCCESS && failure == ERROR_SUCCESS) failure = status;
  }, &enumeration);
  if (failure == ERROR_SUCCESS && !complete) failure = enumeration;
  return failure;
}
}  // namespace detail

// Moves every present ovpn-dco device bound to a package older than the one
// in `inf_directory` (ovpn-dco.inf/.cat/.sys) with the same major ABI to that
// package, then deletes unused vulnerable packages. Never creates an adapter,
// never replaces a newer package, never crosses a major ABI. Elevated or
// SYSTEM caller. `restart_pending`: an earlier upgrade already waits for a
// Windows restart, so nothing is attempted. Returns true when no device
// remains bound to an outdated package; otherwise *error holds the stable
// code documented on UpgradeInstalledDcoDriverIfOutdated
// (openvpn_dco_driver.h) and *restart_required is true when the installed
// package loads only after a Windows restart.
inline bool UpgradeOutdatedDevices(const std::wstring& inf_directory, std::wstring* error,
                                   bool* restart_required, bool restart_pending = false) {
  if (error) error->clear();
  if (restart_required) *restart_required = false;
  const std::wstring inf = inf_directory + L"\\ovpn-dco.inf";
  const auto exists = [](const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
  };
  if (inf_directory.empty() || !exists(inf) || !exists(inf_directory + L"\\ovpn-dco.cat") ||
      !exists(inf_directory + L"\\ovpn-dco.sys")) {
    detail::SetUpgradeCode(error, L"openvpn_dco_bundle_missing");
    return false;
  }
  const auto bundled = InfDriverVersion(inf);
  if (!BundleUsable(bundled)) {
    detail::SetUpgradeCode(error, L"openvpn_dco_bundle_invalid");
    return false;
  }
  UpgradePlan plan;
  DWORD failure = ERROR_SUCCESS;
  if (!detail::ObservePlan(bundled, &plan, &failure)) {
    detail::SetUpgradeCode(error, L"openvpn_dco_enumeration_failed", failure);
    return false;
  }
  if (plan.targets != 0) {
    if (restart_pending) {
      detail::SetUpgradeCode(error, L"openvpn_dco_restart_required");
      return false;
    }
    BOOL reboot_required = FALSE;
    bool reboot = false;
    if (plan.bulk_safe) {
      // Every other device is already current or has no driver: the
      // connect-time mechanism (Windows ranking, never forced) cannot touch
      // anything else.
      if (!DiInstallDriverW(nullptr, inf.c_str(), 0, &reboot_required)) failure = GetLastError();
      reboot |= reboot_required != FALSE;
      UpgradePlan after;
      DWORD observed = ERROR_SUCCESS;
      if (!reboot && (!detail::ObservePlan(bundled, &after, &observed) || after.targets != 0)) {
        // DiInstallDriver only stages when Windows sees no better match for
        // a device; bind the existing ovpn-dco devices explicitly.
        reboot_required = FALSE;
        if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, L"ovpn-dco", inf.c_str(),
                                                INSTALLFLAG_NONINTERACTIVE, &reboot_required))
          failure = GetLastError();
        reboot |= reboot_required != FALSE;
      }
    } else {
      // A newer, unidentified or other-ABI binding is present too: moving the
      // whole hardware id could touch it, so each outdated device is
      // installed on its own and nothing else changes.
      failure = detail::UpgradeDevicesIndividually(inf, bundled, &reboot);
    }
    if (reboot) {
      if (restart_required) *restart_required = true;
      detail::SetUpgradeCode(error, L"openvpn_dco_restart_required");
      return false;
    }
    DWORD observed = ERROR_SUCCESS;
    if (!detail::ObservePlan(bundled, &plan, &observed)) {
      detail::SetUpgradeCode(error, L"openvpn_dco_enumeration_failed", observed);
      return false;
    }
    if (plan.targets != 0) {
      detail::SetUpgradeCode(error, L"openvpn_dco_upgrade_failed", failure);
      return false;
    }
  }
  RemoveUnusedVulnerablePackages(bundled);
  if (plan.unidentified != 0) {
    // A started adapter whose bound version cannot be read: nothing was
    // changed on it, and it cannot be proven safe.
    detail::SetUpgradeCode(error, L"openvpn_dco_binding_unidentified");
    return false;
  }
  if (plan.foreign_abi != 0) {
    // An outdated adapter with another major ABI (another OpenVPN product)
    // was deliberately left alone.
    detail::SetUpgradeCode(error, L"openvpn_dco_foreign_abi_kept");
    return false;
  }
  return true;
}

namespace detail {
inline bool KeyExists(HKEY root, const wchar_t* path, REGSAM view) {
  HKEY key = nullptr;
  const auto status = RegOpenKeyExW(root, path, 0, KEY_QUERY_VALUE | view, &key);
  if (key) RegCloseKey(key);
  return status == ERROR_SUCCESS;
}

// Returns false only when the uninstall list cannot be read.
inline bool ScanUninstallEntries(REGSAM view, bool* found) {
  HKEY root = nullptr;
  const auto opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0,
      KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | view, &root);
  if (opened == ERROR_FILE_NOT_FOUND) return true;
  if (opened != ERROR_SUCCESS) return false;
  bool complete = true;
  for (DWORD index = 0; index < 65536; ++index) {
    wchar_t name[256]{};
    DWORD name_length = static_cast<DWORD>(std::size(name));
    const auto status = RegEnumKeyExW(root, index, name, &name_length, nullptr, nullptr, nullptr, nullptr);
    if (status == ERROR_NO_MORE_ITEMS) break;
    if (status != ERROR_SUCCESS) { complete = false; break; }
    wchar_t display[512]{};
    DWORD bytes = sizeof(display);
    if (RegGetValueW(root, name, L"DisplayName", RRF_RT_REG_SZ, nullptr, display, &bytes) ==
            ERROR_SUCCESS &&
        IsOtherOpenVpnProductName(display)) {
      *found = true;
      break;
    }
  }
  RegCloseKey(root);
  return complete;
}
}  // namespace detail

// True when another OpenVPN product appears to be installed, or when that
// cannot be determined. The name does not reveal every product that uses
// ovpn-dco: an adapter FuzeVPN did not mark counts as one too.
inline bool OtherOpenVpnProductRegistered() {
  for (const REGSAM view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
    if (detail::KeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\OpenVPN", view) ||
        detail::KeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\OpenVPN Inc.", view))
      return true;
    bool found = false;
    if (!detail::ScanUninstallEntries(view, &found) || found) return true;
  }
  return false;
}

// Uninstall cleanup: removes the ovpn-dco adapters FuzeVPN marked, then deletes
// the driver-store packages they were bound to once no device uses them (see
// SelectPackagesToDeleteAtUninstall). An unmarked adapter is kept: it belongs
// to another product, or to FuzeVPN 1.3.1 or older, which nothing tells apart.
// Requires an elevated or SYSTEM caller. Returns true when everything it
// decided to remove was removed; *restart_required reports a pending reboot.
// On success *error may still name what was deliberately kept:
// openvpn_dco_kept_for_other_product.
inline bool RemoveForUninstall(std::wstring* error, bool* restart_required) {
  if (error) error->clear();
  if (restart_required) *restart_required = false;
  const bool other_product = OtherOpenVpnProductRegistered();
  bool success = true, kept_device = false, reboot = false;
  DWORD first_failure = ERROR_SUCCESS, enumeration_failure = ERROR_SUCCESS;
  std::vector<std::wstring> used;
  const bool enumerated = ForEachDevice(false, [&](HDEVINFO devices, SP_DEVINFO_DATA* device) {
    if (!IsFuzeVpnOwned(devices, device)) {
      kept_device = true;
      return;
    }
    auto package = BoundPackageName(devices, device);
    SP_REMOVEDEVICE_PARAMS remove{};
    remove.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
    remove.ClassInstallHeader.InstallFunction = DIF_REMOVE;
    remove.Scope = DI_REMOVEDEVICE_GLOBAL;
    if (!SetupDiSetClassInstallParamsW(devices, device, &remove.ClassInstallHeader, sizeof(remove)) ||
        !SetupDiCallClassInstaller(DIF_REMOVE, devices, device)) {
      if (first_failure == ERROR_SUCCESS) first_failure = GetLastError();
      success = false;
      kept_device = true;
      return;
    }
    if (!package.empty()) used.push_back(std::move(package));
    SP_DEVINSTALL_PARAMS_W params{};
    params.cbSize = sizeof(params);
    if (SetupDiGetDeviceInstallParamsW(devices, device, &params) &&
        (params.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART)))
      reboot = true;
  }, &enumeration_failure);
  if (!enumerated) {
    success = false;
    kept_device = true;
    if (error)
      *error = L"openvpn_dco_enumeration_failed (win32=" +
               std::to_wstring(enumeration_failure) + L")";
  }
  std::vector<DriverStorePackage> packages;
  if (!EnumerateDriverStorePackages(&packages)) {
    success = false;
    if (error && error->empty()) *error = L"openvpn_dco_driver_store_unreadable";
  }
  std::vector<std::uint64_t> versions;
  std::vector<bool> used_by_fuzevpn;
  versions.reserve(packages.size());
  used_by_fuzevpn.reserve(packages.size());
  for (const auto& package : packages) {
    versions.push_back(package.version);
    bool found = false;
    for (const auto& name : used) found |= _wcsicmp(name.c_str(), package.published_name.c_str()) == 0;
    used_by_fuzevpn.push_back(found);
  }
  const auto selected = SelectPackagesToDeleteAtUninstall(std::move(versions), used_by_fuzevpn,
                                                          other_product || kept_device);
  bool kept_package = false;
  for (size_t index = 0; index < packages.size(); ++index) {
    if (!selected[index]) {
      kept_package = true;
      continue;
    }
    const DWORD status = DeleteDriverStorePackage(packages[index].published_name);
    if (status == ERROR_SUCCESS) continue;
    // Still bound to an adapter that is deliberately kept (another product).
    if (status == ERROR_INF_IN_USE_BY_DEVICES && kept_device) continue;
    if (first_failure == ERROR_SUCCESS) first_failure = status;
    success = false;
  }
  if (restart_required) *restart_required = reboot;
  if (!success && error && error->empty())
    *error = L"openvpn_dco_removal_failed (win32=" + std::to_wstring(first_failure) + L")";
  if (success && error && (kept_package || kept_device))
    *error = L"openvpn_dco_kept_for_other_product";
  return success;
}

}  // namespace fuzevpn::dco

#endif  // RUNNER_OPENVPN_DCO_PACKAGE_H_
