// SPDX-License-Identifier: MPL-2.0
// Runs the production ovpn-dco uninstall cleanup against an in-memory device
// list, driver store and registry. Nothing on this machine is read or changed.
#include <windows.h>
#include <devguid.h>
#include <devpropdef.h>
#include <setupapi.h>
#include <newdev.h>
#include <cfgmgr32.h>

#include <cstring>
#include <cwchar>
#include <iostream>
#include <string>
#include <vector>

#include "openvpn_driver_version.h"

namespace {
struct FakeDevice {
  std::wstring hardware_id;
  bool fuzevpn_owned = false;
  std::wstring package;  // published name of the bound package
  bool removed = false;
};
struct FakePackage {
  std::wstring published_name;
  std::wstring version;
  bool deleted = false;
};
std::vector<FakeDevice> fixture_devices;
std::vector<FakePackage> fixture_packages;
bool openvpn_registered = false;
bool enumeration_fails = false;
size_t found_package = 0;

template <typename T>
T Pseudo(size_t value) { return reinterpret_cast<T>(static_cast<ULONG_PTR>(value)); }
size_t Index(const void* handle) { return static_cast<size_t>(reinterpret_cast<ULONG_PTR>(handle)) - 1; }

HDEVINFO WINAPI FakeGetClassDevs(const GUID*, PCWSTR, HWND, DWORD) { return Pseudo<HDEVINFO>(1); }
BOOL WINAPI FakeEnumDevice(HDEVINFO, DWORD index, PSP_DEVINFO_DATA device) {
  if (index >= fixture_devices.size()) {
    SetLastError(enumeration_fails ? ERROR_ACCESS_DENIED : ERROR_NO_MORE_ITEMS);
    return FALSE;
  }
  device->DevInst = index;
  return TRUE;
}
BOOL WINAPI FakeDestroyList(HDEVINFO) { return TRUE; }
BOOL WINAPI FakeDeviceProperty(HDEVINFO, PSP_DEVINFO_DATA device, DWORD, PDWORD type, PBYTE buffer,
                               DWORD, PDWORD required) {
  const auto& id = fixture_devices[device->DevInst].hardware_id;
  *required = static_cast<DWORD>((id.size() + 2) * sizeof(wchar_t));
  std::memset(buffer, 0, *required);
  std::memcpy(buffer, id.data(), id.size() * sizeof(wchar_t));
  *type = REG_MULTI_SZ;
  return TRUE;
}
BOOL WINAPI FakeGetProperty(HDEVINFO, PSP_DEVINFO_DATA device, const DEVPROPKEY*, DEVPROPTYPE* type,
                            PBYTE buffer, DWORD, PDWORD, DWORD) {
  if (!fixture_devices[device->DevInst].fuzevpn_owned) { SetLastError(ERROR_NOT_FOUND); return FALSE; }
  *type = DEVPROP_TYPE_BOOLEAN;
  *reinterpret_cast<DEVPROP_BOOLEAN*>(buffer) = DEVPROP_TRUE;
  return TRUE;
}
BOOL WINAPI FakeSetInstallParams(HDEVINFO, PSP_DEVINFO_DATA, PSP_CLASSINSTALL_HEADER, DWORD) { return TRUE; }
BOOL WINAPI FakeClassInstaller(DI_FUNCTION function, HDEVINFO, PSP_DEVINFO_DATA device) {
  if (function == DIF_REMOVE) fixture_devices[device->DevInst].removed = true;
  return TRUE;
}
BOOL WINAPI FakeGetDeviceParams(HDEVINFO, PSP_DEVINFO_DATA, PSP_DEVINSTALL_PARAMS_W) { return TRUE; }
HKEY WINAPI FakeOpenDeviceKey(HDEVINFO, PSP_DEVINFO_DATA device, DWORD, DWORD, DWORD, REGSAM) {
  if (fixture_devices[device->DevInst].package.empty()) {
    SetLastError(ERROR_KEY_DOES_NOT_EXIST);
    return static_cast<HKEY>(INVALID_HANDLE_VALUE);
  }
  return Pseudo<HKEY>(device->DevInst + 1);
}
LSTATUS WINAPI FakeGetValue(HKEY key, LPCWSTR, LPCWSTR name, DWORD, LPDWORD, PVOID data, LPDWORD bytes) {
  if (wcscmp(name, L"InfPath") != 0) return ERROR_FILE_NOT_FOUND;
  const auto& package = fixture_devices[Index(key)].package;
  wcscpy_s(static_cast<wchar_t*>(data), *bytes / sizeof(wchar_t), package.c_str());
  return ERROR_SUCCESS;
}
LSTATUS WINAPI FakeOpenKey(HKEY, LPCWSTR path, DWORD, REGSAM, PHKEY key) {
  if (wcscmp(path, L"SOFTWARE\\OpenVPN") != 0 || !openvpn_registered) return ERROR_FILE_NOT_FOUND;
  *key = Pseudo<HKEY>(1);
  return ERROR_SUCCESS;
}
LSTATUS WINAPI FakeCloseKey(HKEY) { return ERROR_SUCCESS; }

void FillFound(WIN32_FIND_DATAW* found) {
  *found = {};
  wcscpy_s(found->cFileName, fixture_packages[found_package].published_name.c_str());
}
HANDLE WINAPI FakeFindFirst(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID found, FINDEX_SEARCH_OPS, LPVOID, DWORD) {
  found_package = 0;
  if (fixture_packages.empty()) { SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
  FillFound(static_cast<WIN32_FIND_DATAW*>(found));
  return Pseudo<HANDLE>(1);
}
BOOL WINAPI FakeFindNext(HANDLE, LPWIN32_FIND_DATAW found) {
  if (++found_package >= fixture_packages.size()) { SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
  FillFound(found);
  return TRUE;
}
BOOL WINAPI FakeFindClose(HANDLE) { return TRUE; }
HINF WINAPI FakeOpenInf(PCWSTR, PCWSTR, DWORD, PUINT) { return Pseudo<HINF>(found_package + 1); }
void WINAPI FakeCloseInf(HINF) {}
BOOL WINAPI FakeFindLine(HINF inf, PCWSTR, PCWSTR key, PINFCONTEXT context) {
  context->Inf = inf;
  context->Line = wcscmp(key, L"DriverVer") == 0 ? 1 : 0;
  return TRUE;
}
BOOL WINAPI FakeStringField(PINFCONTEXT context, DWORD, PWSTR text, DWORD size, PDWORD) {
  return wcscpy_s(text, size, context->Line == 1 ? fixture_packages[Index(context->Inf)].version.c_str()
                                                 : L"{4d36e972-e325-11ce-bfc1-08002be10318}") == 0;
}
BOOL WINAPI FakeInfInformation(LPCVOID, DWORD, PSP_INF_INFORMATION, DWORD, PDWORD required) {
  if (required) *required = sizeof(SP_INF_INFORMATION);
  return TRUE;
}
BOOL WINAPI FakeOriginalName(PSP_INF_INFORMATION, UINT, PSP_ALTPLATFORM_INFO, PSP_ORIGINAL_FILE_INFO_W file) {
  wcscpy_s(file->OriginalInfName, L"ovpn-dco.inf");
  return TRUE;
}
// Like Windows, refuses to delete a package a device is still bound to.
BOOL WINAPI FakeUninstallInf(PCWSTR name, DWORD, PVOID) {
  for (const auto& device : fixture_devices) {
    if (!device.removed && _wcsicmp(device.package.c_str(), name) == 0) {
      SetLastError(ERROR_INF_IN_USE_BY_DEVICES);
      return FALSE;
    }
  }
  for (auto& package : fixture_packages)
    if (_wcsicmp(package.published_name.c_str(), name) == 0) package.deleted = true;
  return TRUE;
}
}  // namespace

#define dco dco_uninstall_test
#define SetupDiGetClassDevsW FakeGetClassDevs
#define SetupDiEnumDeviceInfo FakeEnumDevice
#define SetupDiDestroyDeviceInfoList FakeDestroyList
#define SetupDiGetDeviceRegistryPropertyW FakeDeviceProperty
#define SetupDiGetDevicePropertyW FakeGetProperty
#define SetupDiSetClassInstallParamsW FakeSetInstallParams
#define SetupDiCallClassInstaller FakeClassInstaller
#define SetupDiGetDeviceInstallParamsW FakeGetDeviceParams
#define SetupDiOpenDevRegKey FakeOpenDeviceKey
#define RegGetValueW FakeGetValue
#define RegOpenKeyExW FakeOpenKey
#define RegCloseKey FakeCloseKey
#define FindFirstFileExW FakeFindFirst
#define FindNextFileW FakeFindNext
#define FindClose FakeFindClose
#define SetupOpenInfFileW FakeOpenInf
#define SetupCloseInfFile FakeCloseInf
#define SetupFindFirstLineW FakeFindLine
#define SetupGetStringFieldW FakeStringField
#define SetupGetInfInformationW FakeInfInformation
#define SetupQueryInfOriginalFileInformationW FakeOriginalName
#define SetupUninstallOEMInfW FakeUninstallInf
#include "openvpn_dco_package.h"
#undef dco

unsigned TestDcoUninstall() {
  unsigned failures = 0;
  const auto check = [&failures](bool ok, const char* message) {
    if (!ok) { ++failures; std::cerr << "FAIL: " << message << '\n'; }
  };
  std::wstring error;
  const auto uninstall = [&error](std::vector<FakeDevice> present, std::vector<FakePackage> staged) {
    fixture_devices = std::move(present);
    fixture_packages = std::move(staged);
    bool restart = false;
    return fuzevpn::dco_uninstall_test::RemoveForUninstall(&error, &restart);
  };
  const FakeDevice own{L"ovpn-dco", true, L"oem10.inf"};
  const FakePackage bundled{L"oem10.inf", L"2.8.15.0"};

  check(uninstall({own, {L"wintun", false, L"oem3.inf"}}, {bundled}) && fixture_devices[0].removed &&
            !fixture_devices[1].removed && fixture_packages[0].deleted && error.empty(),
        "FuzeVPN alone: its adapter and its driver package are removed");
  check(uninstall({own, {L"root\\ovpn-dco", false, L"oem20.inf"}}, {bundled, {L"oem20.inf", L"2.9.0.0"}}) &&
            fixture_devices[0].removed && !fixture_devices[1].removed && !fixture_packages[1].deleted &&
            error == L"openvpn_dco_kept_for_other_product",
        "AUDIT8516-120 the adapter and driver of another VPN not named OpenVPN are kept");
  check(uninstall({own, {L"ovpn-dco", false, L"oem10.inf"}}, {bundled}) && fixture_devices[0].removed &&
            !fixture_devices[1].removed && !fixture_packages[0].deleted,
        "AUDIT8516-120 a driver package the other VPN's adapter shares is kept");
  // The other VPN creates its adapter for each connection: none exists here.
  check(uninstall({own}, {bundled, {L"oem20.inf", L"2.9.0.0"}, {L"oem21.inf", L"1.2.1.0"}}) &&
            fixture_devices[0].removed && fixture_packages[0].deleted &&
            !fixture_packages[1].deleted && !fixture_packages[2].deleted &&
            error == L"openvpn_dco_kept_for_other_product",
        "AUDIT8516-120 driver packages no FuzeVPN adapter used are kept");
  check(uninstall({{L"ovpn-dco", false, L"oem10.inf"}}, {bundled}) && !fixture_devices[0].removed &&
            !fixture_packages[0].deleted,
        "AUDIT8516-120 without a FuzeVPN adapter nothing is removed");

  openvpn_registered = true;
  check(uninstall({own}, {bundled}) && fixture_devices[0].removed && !fixture_packages[0].deleted,
        "a safe package stays for an OpenVPN product that is installed");
  openvpn_registered = false;
  enumeration_fails = true;
  check(!uninstall({own}, {bundled}) && !fixture_packages[0].deleted &&
            error == L"openvpn_dco_enumeration_failed (win32=5)",
        "an incomplete adapter list deletes no safe package");
  enumeration_fails = false;
  return failures;
}
