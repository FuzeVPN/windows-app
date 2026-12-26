// SPDX-License-Identifier: MPL-2.0
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>

#include "openvpn_dco_driver.h"
#include "retryable_installation.h"
#include "openvpn_driver_version.h"
#include "openvpn_dco_package.h"

#include <windows.h>
#include <devguid.h>
#include <newdev.h>
#include <setupapi.h>
#include <cfgmgr32.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace {

fuzevpn::RetryableInstallation installation;
// Serializes every driver-store/PnP change made by this process: the
// connect-time install and the service-start upgrade.
std::mutex driver_mutex;
std::atomic<bool> driver_restart_required{false};
OpenVpnDriverFailure last_failure;  // guarded by driver_mutex
constexpr wchar_t kPendingRestartKey[] = L"SOFTWARE\\FuzeVPN\\PendingDcoRestart";

bool DriverRestartPending() {
  if (driver_restart_required.load()) return true;
  HKEY key = nullptr;
  const auto status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPendingRestartKey, 0, KEY_QUERY_VALUE, &key);
  if (key) RegCloseKey(key);
  return status != ERROR_FILE_NOT_FOUND;
}
void MarkDriverRestartPending() {
  // Do not lose the OS result on a retry in this runtime if the registry
  // marker cannot be written. The volatile marker also covers later runtimes.
  driver_restart_required.store(true);
  HKEY key = nullptr;
  // This marker survives a service restart but disappears on Windows reboot.
  if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kPendingRestartKey, 0, nullptr,
      REG_OPTION_VOLATILE, KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS) RegCloseKey(key);
}

// The code of a call that just failed, never ERROR_SUCCESS.
DWORD Refusal() {
  const DWORD status = GetLastError();
  return status == ERROR_SUCCESS ? ERROR_GEN_FAILURE : status;
}
// What Windows refuses next often follows from its first refusal, so that one
// is kept.
void RecordFailure(const char* step, DWORD code) {
  if (std::string_view(last_failure.step) == "none") last_failure = {step, code};
}

std::uint64_t BundledDriverVersion(const std::wstring& inf) {
  const auto file = SetupOpenInfFileW(inf.c_str(), nullptr, INF_STYLE_WIN4, nullptr);
  if (file == INVALID_HANDLE_VALUE) return 0;
  INFCONTEXT context{};
  wchar_t text[64]{};
  const bool read = SetupFindFirstLineW(file, L"Version", L"DriverVer", &context) &&
      SetupGetStringFieldW(&context, 2, text, static_cast<DWORD>(std::size(text)), nullptr);
  SetupCloseInfFile(file);
  std::uint64_t version = 0;
  return read && fuzevpn::ParseOpenVpnDriverVersion(text, &version) ? version : 0;
}

bool InstalledDriverVersion(HDEVINFO devices, SP_DEVINFO_DATA* device, std::uint64_t* installed) {
  const HKEY key = SetupDiOpenDevRegKey(devices, device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
  if (key == INVALID_HANDLE_VALUE) return false;
  wchar_t text[64]{}; DWORD bytes = sizeof(text);
  const auto status = RegGetValueW(key, nullptr, L"DriverVersion", RRF_RT_REG_SZ,
                                   nullptr, text, &bytes);
  RegCloseKey(key);
  return status == ERROR_SUCCESS && fuzevpn::ParseOpenVpnDriverVersion(text, installed);
}

std::wstring ExecutableDirectory() {
  std::wstring path(MAX_PATH, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
  if (length == 0 || length >= path.size()) return {};
  path.resize(length);
  const size_t separator = path.find_last_of(L"\\/");
  return separator == std::wstring::npos ? std::wstring{} : path.substr(0, separator);
}

bool IsWindows11OrNewer() {
  OSVERSIONINFOEXW version{};
  version.dwOSVersionInfoSize = sizeof(version);
  version.dwMajorVersion = 10;
  version.dwMinorVersion = 0;
  version.dwBuildNumber = 22000;
  DWORDLONG mask = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
  mask = VerSetConditionMask(mask, VER_MINORVERSION, VER_GREATER_EQUAL);
  mask = VerSetConditionMask(mask, VER_BUILDNUMBER, VER_GREATER_EQUAL);
  return VerifyVersionInfoW(&version, VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER, mask) != FALSE;
}

bool Exists(const std::wstring& path) {
  const DWORD attributes = GetFileAttributesW(path.c_str());
  return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

using fuzevpn::dco::IsDcoHardwareId;

// A started adapter without a PnP problem whose driver is compatible, among
// those that FuzeVPN marked or among all. False when any started adapter has an
// incompatible driver of the same major version.
bool DcoAdapterReady(std::uint64_t minimum_version, bool owned_only) {
  HDEVINFO devices = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr,
                                           DIGCF_PRESENT);
  if (devices == INVALID_HANDLE_VALUE) return false;
  bool found = false;
  bool incompatible = false;
  for (DWORD index = 0;; ++index) {
    SP_DEVINFO_DATA device{};
    device.cbSize = sizeof(device);
    if (!SetupDiEnumDeviceInfo(devices, index, &device)) {
      if (GetLastError() != ERROR_NO_MORE_ITEMS) incompatible = true;
      break;
    }
    wchar_t ids[4096]{};
    DWORD type = 0;
    DWORD required = 0;
    if (SetupDiGetDeviceRegistryPropertyW(
            devices, &device, SPDRP_HARDWAREID, &type,
            reinterpret_cast<PBYTE>(ids), sizeof(ids), &required) &&
        (type == REG_MULTI_SZ || type == REG_SZ) &&
        IsDcoHardwareId(ids, required)) {
      std::uint64_t installed = 0;
      const bool known = InstalledDriverVersion(devices, &device, &installed);
      // The adapter of another OpenVPN product, whatever state it is in.
      if (known && fuzevpn::dco::DriverMajor(installed) != fuzevpn::dco::DriverMajor(minimum_version)) continue;
      ULONG status = 0, problem = 0;
      const bool usable =
          CM_Get_DevNode_Status(&status, &problem, device.DevInst, 0) == CR_SUCCESS &&
          (status & DN_STARTED) != 0 && (status & DN_HAS_PROBLEM) == 0 && problem == 0;
      if (!usable) continue;
      if (!owned_only || fuzevpn::dco::IsFuzeVpnOwned(devices, &device)) found = true;
      if (!known || !fuzevpn::OpenVpnDriverVersionCompatible(installed, minimum_version)) incompatible = true;
    }
  }
  SetupDiDestroyDeviceInfoList(devices);
  return found && !incompatible;
}

void RemoveRegisteredDevice(HDEVINFO devices, SP_DEVINFO_DATA* device) {
  SP_REMOVEDEVICE_PARAMS remove{};
  remove.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
  remove.ClassInstallHeader.InstallFunction = DIF_REMOVE;
  remove.Scope = DI_REMOVEDEVICE_GLOBAL;
  remove.HwProfile = 0;
  if (SetupDiSetClassInstallParamsW(
          devices, device, &remove.ClassInstallHeader, sizeof(remove))) {
    SetupDiCallClassInstaller(DIF_REMOVE, devices, device);
  }
}

// Windows asked for a restart. It concerns every connection, unless the loaded
// driver was not replaced and another adapter still works with it.
bool WaitsForRestart(bool asked, bool driver_replaced, std::uint64_t minimum_version) {
  if (!asked || (!driver_replaced && DcoAdapterReady(minimum_version, false))) return false;
  MarkDriverRestartPending();
  last_failure = {"restart_pending", 0};
  return true;
}

// Registers an adapter of our own and binds `version` to it: the bundled
// package, for the hardware id as a whole, or the driver that the adapters of
// another product already use, for the new device alone. `alone`: no other
// ovpn-dco adapter exists.
void CreateDcoAdapter(const std::wstring& inf, std::uint64_t minimum_version, std::uint64_t version,
                      bool driver_replaced, bool alone) {
  GUID class_guid{};
  wchar_t class_name[256]{};
  if (!SetupDiGetINFClassW(inf.c_str(), &class_guid, class_name,
                           static_cast<DWORD>(sizeof(class_name) / sizeof(*class_name)), nullptr))
    return RecordFailure("adapter_create", Refusal());

  HDEVINFO devices = SetupDiCreateDeviceInfoList(&class_guid, nullptr);
  if (devices == INVALID_HANDLE_VALUE) return RecordFailure("adapter_create", Refusal());
  SP_DEVINFO_DATA device{};
  device.cbSize = sizeof(device);
  bool registered = false;
  const char* step = "adapter_create";
  DWORD status = ERROR_SUCCESS;
  bool reboot = false;
  do {
    if (!SetupDiCreateDeviceInfoW(
            devices, class_name, &class_guid, nullptr, nullptr,
            DICD_GENERATE_ID, &device)) {
      status = Refusal();
      break;
    }
    // REG_MULTI_SZ requires two terminating NUL characters. The explicit NUL
    // below plus the string literal terminator provide exactly that.
    const wchar_t hardware_id[] = L"ovpn-dco\0";
    if (!SetupDiSetDeviceRegistryPropertyW(
            devices, &device, SPDRP_HARDWAREID,
            reinterpret_cast<const BYTE*>(hardware_id), sizeof(hardware_id)) ||
        !SetupDiCallClassInstaller(DIF_REGISTERDEVICE, devices, &device)) {
      status = Refusal();
      break;
    }
    registered = true;
    // Tells this adapter from one another OpenVPN product created, here and in
    // the uninstaller. An unmarked adapter is still fully usable, but next to
    // others it would be created again at each connection.
    if (!fuzevpn::dco::MarkFuzeVpnOwned(devices, &device) && !alone) {
      status = Refusal();
      step = "adapter_mark";
      break;
    }

    step = "adapter_install";
    if (version == minimum_version) {
      BOOL reboot_required = FALSE;
      if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, L"ovpn-dco", inf.c_str(),
                                              INSTALLFLAG_NONINTERACTIVE, &reboot_required))
        status = Refusal();
      reboot = reboot_required != FALSE;
    } else {
      status = fuzevpn::dco::detail::InstallVersionOnDevice(devices, &device, {}, version, &reboot);
    }
  } while (false);

  if (status != ERROR_SUCCESS) {
    RecordFailure(step, status);
    if (registered) RemoveRegisteredDevice(devices, &device);
  } else {
    (void)WaitsForRestart(reboot, driver_replaced, minimum_version);
  }
  SetupDiDestroyDeviceInfoList(devices);
}

// The problem Windows reports on an adapter, ours first. 0 when it reports none.
DWORD AdapterProblem() {
  DWORD found = 0;
  (void)fuzevpn::dco::ForEachDevice(true, [&](HDEVINFO devices, SP_DEVINFO_DATA* device) {
    ULONG status = 0, problem = 0;
    if (CM_Get_DevNode_Status(&status, &problem, device->DevInst, 0) == CR_SUCCESS && problem != 0 &&
        (found == 0 || fuzevpn::dco::IsFuzeVpnOwned(devices, device))) found = problem;
  });
  return found;
}

// Creates or repairs an adapter of our own. Each refusal is recorded.
void InstallOwnAdapter(const std::wstring& inf, std::uint64_t minimum_version) {
  std::vector<fuzevpn::dco::DeviceObservation> devices;
  DWORD unreadable = ERROR_SUCCESS;
  if (!fuzevpn::dco::ObserveDevices(&devices, &unreadable)) return RecordFailure("enumeration", unreadable);
  const bool owned = std::any_of(devices.begin(), devices.end(),
      [](const auto& device) { return device.fuzevpn_owned; });
  // Installing the bundled package reaches the hardware id as a whole, and
  // Windows loads one ovpn-dco.sys for all adapters. Same rule as at service
  // start: a newer driver, or one of another major ABI that another OpenVPN
  // product needs, is never replaced, not even to create an adapter of our own.
  const auto version = fuzevpn::dco::OwnAdapterVersion(devices, minimum_version);
  if (!version) return RecordFailure("foreign_driver", ERROR_SUCCESS);
  if (version != minimum_version) {
    if (!owned) CreateDcoAdapter(inf, minimum_version, version, false, false);
    return;
  }
  const bool replaced = fuzevpn::dco::PlanUpgrade(devices, minimum_version).targets != 0;
  BOOL reboot_required = FALSE;
  // Stage/update the signed package first. DiInstallDriver does not create a
  // root-enumerated virtual adapter when none exists, so explicitly register
  // one below before binding the package to it.
  //
  // CreateDcoAdapter also binds this exact signed INF and reports the final
  // result. Continue when staging alone reports no applicable device.
  if (!DiInstallDriverW(nullptr, inf.c_str(), 0, &reboot_required)) {
    const DWORD status = Refusal();
    if (status != ERROR_NO_MORE_ITEMS && status != ERROR_NO_SUCH_DEVINST) RecordFailure("package_install", status);
  }
  if (WaitsForRestart(reboot_required != FALSE, replaced, minimum_version) ||
      DcoAdapterReady(minimum_version, true)) return;
  if (!owned) {
    CreateDcoAdapter(inf, minimum_version, version, replaced, devices.empty());
    if (devices.empty() || DriverRestartPending() || DcoAdapterReady(minimum_version, false)) return;
  }
  // Repair binding of an existing unhealthy device instead of creating an
  // additional root adapter on every failed attempt. Disabled/reboot-pending
  // devices remain unavailable and are not advertised as a working driver.
  if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, L"ovpn-dco", inf.c_str(),
                                          INSTALLFLAG_NONINTERACTIVE, &reboot_required)) {
    const DWORD status = Refusal();
    if (status != ERROR_NO_MORE_ITEMS) RecordFailure("adapter_update", status);
  }
  (void)WaitsForRestart(reboot_required != FALSE, replaced, minimum_version);
}

bool Install() {
  const auto failed = [](const char* step, DWORD code) {
    RecordFailure(step, code);
    return false;
  };
  const std::wstring base = ExecutableDirectory();
  if (base.empty()) return failed("package_missing", Refusal());
  const std::wstring directory = base + L"\\openvpn-dco\\" +
      (IsWindows11OrNewer() ? L"win11" : L"win10");
  const std::wstring inf = directory + L"\\ovpn-dco.inf";
  // The catalog and driver must be adjacent to the INF. Windows verifies the
  // signed catalog while adding the package to its driver store.
  if (!Exists(inf) || !Exists(directory + L"\\ovpn-dco.cat") ||
      !Exists(directory + L"\\ovpn-dco.sys")) return failed("package_missing", Refusal());
  const auto minimum_version = BundledDriverVersion(inf);
  if (!minimum_version) return failed("package_invalid", ERROR_SUCCESS);
  if (DriverRestartPending()) return failed("restart_pending", ERROR_SUCCESS);
  // A started adapter without a PnP problem can be reused. Re-running DiInstallDriver for an
  // installed package may legitimately report that there is no applicable
  // installation work; that must not make the OpenVPN runtime unavailable.
  if (DcoAdapterReady(minimum_version, true)) return true;
  InstallOwnAdapter(inf, minimum_version);
  if (DriverRestartPending()) return false;
  // Without an adapter of our own, Core can still try the one of another product.
  if (DcoAdapterReady(minimum_version, false)) return true;
  return failed("adapter_not_ready", AdapterProblem());
}

// Windows publishes the two families of a new adapter one after the other: only
// an adapter that still has IPv4 alone after a second goes without IPv6.
bool AdapterHasIpv6(const NET_LUID& luid) {
  const auto lookup = [&luid](ADDRESS_FAMILY family) {
    MIB_IPINTERFACE_ROW row{};
    InitializeIpInterfaceEntry(&row);
    row.InterfaceLuid = luid;
    row.Family = family;
    return GetIpInterfaceEntry(&row);
  };
  for (unsigned waited = 0, ipv4_alone = 0; waited < 3000; waited += 50) {
    const DWORD ipv6 = lookup(AF_INET6);
    if (ipv6 == ERROR_NOT_SUPPORTED) return false;
    if (ipv6 != ERROR_NOT_FOUND && ipv6 != ERROR_FILE_NOT_FOUND) return true;
    if (lookup(AF_INET) == NO_ERROR && (ipv4_alone += 50) > 1000) return false;
    Sleep(50);
  }
  return true;
}

}  // namespace

bool EnsureBundledOpenVpnDcoDriver() {
  // Failed staging is retryable (PnP may be busy). Also recover if an adapter
  // that existed earlier has since been removed.
  // Validate the actual bound package on every use, not only hardware presence.
  // Install uses Windows' normal ranking; it never forces a downgrade.
  const auto directory = ExecutableDirectory() + L"\\openvpn-dco\\" +
      (IsWindows11OrNewer() ? L"win11" : L"win10");
  const auto minimum_version = BundledDriverVersion(directory + L"\\ovpn-dco.inf");
  std::lock_guard<std::mutex> lock(driver_mutex);
  last_failure = {};
  const bool ready = installation.Ensure([minimum_version] {
    return minimum_version && !DriverRestartPending() && DcoAdapterReady(minimum_version, true);
  }, Install);
  if (ready) last_failure = {};
  return ready;
}

OpenVpnDriverFailure LastOpenVpnDcoDriverFailure() {
  std::lock_guard<std::mutex> lock(driver_mutex);
  return last_failure;
}

bool OpenVpnDcoAdapterHasIpv6() {
  std::vector<NET_LUID> own, others;
  (void)fuzevpn::dco::ForEachDevice(true, [&](HDEVINFO devices, SP_DEVINFO_DATA* device) {
    const auto observed = fuzevpn::dco::ObserveDevice(devices, device);
    if (!observed.started) return;
    const HKEY key = SetupDiOpenDevRegKey(devices, device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
    if (key == INVALID_HANDLE_VALUE) return;
    DWORD index = 0, type = 0, index_size = sizeof(index), type_size = sizeof(type);
    const bool read = RegGetValueW(key, nullptr, L"NetLuidIndex", RRF_RT_REG_DWORD, nullptr, &index, &index_size) == ERROR_SUCCESS &&
        RegGetValueW(key, nullptr, L"*IfType", RRF_RT_REG_DWORD, nullptr, &type, &type_size) == ERROR_SUCCESS;
    RegCloseKey(key);
    if (!read) return;
    NET_LUID luid{};
    luid.Info.NetLuidIndex = index;
    luid.Info.IfType = type;
    (observed.fuzevpn_owned ? own : others).push_back(luid);
  });
  // Core opens ours first. Without it, any of the others can carry the tunnel.
  const auto& adapters = own.empty() ? others : own;
  return std::all_of(adapters.begin(), adapters.end(), AdapterHasIpv6);
}

bool UpgradeInstalledDcoDriverIfOutdated(std::wstring* error) {
  if (error) error->clear();
  const std::wstring base = ExecutableDirectory();
  const std::wstring directory = base.empty() ? std::wstring() :
      base + L"\\openvpn-dco\\" + (IsWindows11OrNewer() ? L"win11" : L"win10");
  // Same policy as an MSI deferred action would apply (openvpn_dco_package.h);
  // the restart marker stays this process's concern.
  std::lock_guard<std::mutex> lock(driver_mutex);
  bool restart = false;
  const bool upgraded = fuzevpn::dco::UpgradeOutdatedDevices(
      directory, error, &restart, DriverRestartPending());
  if (restart) MarkDriverRestartPending();
  return upgraded;
}

bool BundledOpenVpnDcoDriverAvailable() {
  const std::wstring base = ExecutableDirectory();
  if (base.empty()) return false;
  const std::wstring directory = base + L"\\openvpn-dco\\" +
      (IsWindows11OrNewer() ? L"win11" : L"win10");
  return Exists(directory + L"\\ovpn-dco.inf") &&
         Exists(directory + L"\\ovpn-dco.cat") &&
         Exists(directory + L"\\ovpn-dco.sys");
}

bool OpenVpnDcoDriverRestartRequired() { return DriverRestartPending(); }

fuzevpn_diagnostics::DriverObservation ObserveOpenVpnDcoDriver() {
  using namespace fuzevpn_diagnostics;
  DriverObservation out;
  HKEY pending = nullptr;
  const auto restart_status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPendingRestartKey, 0, KEY_QUERY_VALUE, &pending);
  if (pending) RegCloseKey(pending);
  const bool restart_pending = driver_restart_required.load() || restart_status == ERROR_SUCCESS;
  const bool restart_unknown = restart_status != ERROR_SUCCESS && restart_status != ERROR_FILE_NOT_FOUND;
  HDEVINFO devices = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
  if (devices == INVALID_HANDLE_VALUE) return out;
  bool usable = false, unknown = false;
  std::optional<std::uint64_t> version;
  bool version_conflict = false;
  for (DWORD index = 0; index < 4096; ++index) {
    SP_DEVINFO_DATA device{}; device.cbSize = sizeof(device);
    if (!SetupDiEnumDeviceInfo(devices, index, &device)) {
      if (GetLastError() != ERROR_NO_MORE_ITEMS) unknown = true;
      break;
    }
    if (index == 4095) unknown = true;
    wchar_t ids[4096]{}; DWORD type = 0, required = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_HARDWAREID, &type,
        reinterpret_cast<PBYTE>(ids), sizeof(ids), &required)) {
      if (GetLastError() != ERROR_INVALID_DATA) unknown = true;
      continue;
    }
    if ((type != REG_MULTI_SZ && type != REG_SZ) || !IsDcoHardwareId(ids, required)) continue;
    ULONG state = 0, problem = 0;
    if (CM_Get_DevNode_Status(&state, &problem, device.DevInst, 0) != CR_SUCCESS) { unknown = true; continue; }
    usable |= (state & DN_STARTED) && !(state & DN_HAS_PROBLEM) && problem == 0;
    std::uint64_t current = 0;
    if (!InstalledDriverVersion(devices, &device, &current)) version_conflict = true;
    else if (version && *version != current) version_conflict = true;
    else version = current;
  }
  SetupDiDestroyDeviceInfoList(devices);
  out.available = restart_pending ? CheckResult::failed : restart_unknown ? CheckResult::unknown :
      usable ? CheckResult::passed : unknown ? CheckResult::unknown : CheckResult::failed;
  if (version && !version_conflict) out.version = std::to_string((*version >> 48) & 65535) + "." +
      std::to_string((*version >> 32) & 65535) + "." + std::to_string((*version >> 16) & 65535) + "." +
      std::to_string(*version & 65535);
  return out;
}
