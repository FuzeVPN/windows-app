// SPDX-License-Identifier: MPL-2.0
// Runs openvpn_dco_driver.cpp, which this file includes, on a scripted list of
// ovpn-dco adapters. Every SetupAPI, driver installation and registry call it
// makes is answered here: nothing on this machine is read, installed or
// changed.
#include <winsock2.h>
#include <windows.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <devguid.h>
#include <setupapi.h>
#include <newdev.h>
#include <cfgmgr32.h>

#include <iostream>
#include <map>
#include <string>
#include <vector>

#include "../../third_party/openvpn3-core/openvpn/win/dco_adapter_reuse.hpp"
#include "openvpn_driver_version.h"

namespace fake {
struct Adapter {
  std::wstring version;  // of the bound driver, empty when there is none
  bool started = true;
  bool owned = false;    // marked by FuzeVPN
  // When Windows publishes each family, in ms, and what it answers until then.
  DWORD ipv4_at = 0, ipv6_at = 0, no_ipv6 = ERROR_NOT_FOUND;
};
const wchar_t* const kBundled = L"2.8.15.0";
std::vector<Adapter> adapters;
std::vector<std::string> installs;  // each one covers every ovpn-dco adapter
std::map<std::string, DWORD> errors;  // the calls that Windows refuses
bool reboot = false;                  // an installation asks for a restart
int files = 0;
DWORD now = 0;

Adapter* Of(const SP_DEVINFO_DATA* device) {
  return device->DevInst && device->DevInst <= adapters.size() ? &adapters[device->DevInst - 1] : nullptr;
}
Adapter* Of(HKEY key) {
  const auto index = reinterpret_cast<ULONG_PTR>(key);
  return index && index <= adapters.size() ? &adapters[index - 1] : nullptr;
}
BOOL Fail(DWORD error) { SetLastError(error); return FALSE; }
BOOL Answer(const char* call) {
  const auto error = errors.find(call);
  return error == errors.end() ? TRUE : Fail(error->second);
}
std::uint64_t Version(const std::wstring& text) {
  std::uint64_t version = 0;
  return !text.empty() && fuzevpn::ParseOpenVpnDriverVersion(text.c_str(), &version) ? version : 0;
}
BOOL Text(const wchar_t* text, wchar_t* out, DWORD size) {
  return wcscpy_s(out, size, text) == 0 ? TRUE : Fail(ERROR_INSUFFICIENT_BUFFER);
}

HDEVINFO WINAPI Devices(const GUID*, PCWSTR, HWND, DWORD) {
  return Answer("Devices") ? static_cast<HDEVINFO>(&files) : INVALID_HANDLE_VALUE;
}
HDEVINFO WINAPI NewList(const GUID*, HWND) { return &files; }
BOOL WINAPI CloseDevices(HDEVINFO) { return TRUE; }
BOOL WINAPI Device(HDEVINFO, DWORD index, SP_DEVINFO_DATA* device) {
  if (index >= adapters.size()) return Fail(ERROR_NO_MORE_ITEMS);
  device->DevInst = index + 1;
  return TRUE;
}
BOOL WINAPI HardwareId(HDEVINFO, SP_DEVINFO_DATA*, DWORD, DWORD* type, BYTE* out, DWORD, DWORD* size) {
  const wchar_t ids[] = L"ovpn-dco\0";
  memcpy(out, ids, sizeof(ids));
  *type = REG_MULTI_SZ;
  *size = sizeof(ids);
  return TRUE;
}
HKEY WINAPI DriverKey(HDEVINFO, SP_DEVINFO_DATA* device, DWORD, DWORD, DWORD, REGSAM) {
  if (Of(device)->version.empty()) return static_cast<HKEY>(INVALID_HANDLE_VALUE);
  return reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(device->DevInst));
}
LSTATUS WINAPI Value(HKEY key, PCWSTR, PCWSTR name, DWORD, DWORD*, void* out, DWORD* size) {
  const std::wstring_view value(name);
  if (value == L"NetLuidIndex" || value == L"*IfType") {
    *static_cast<DWORD*>(out) = value == L"*IfType" ? IF_TYPE_PROP_VIRTUAL
        : static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(key));
    return ERROR_SUCCESS;
  }
  if (value != L"DriverVersion") return ERROR_FILE_NOT_FOUND;
  return Text(Of(key)->version.c_str(), static_cast<wchar_t*>(out), *size / sizeof(wchar_t))
      ? ERROR_SUCCESS : ERROR_MORE_DATA;
}
LSTATUS WINAPI OpenKey(HKEY, PCWSTR, DWORD, REGSAM, HKEY*) { return ERROR_FILE_NOT_FOUND; }
LSTATUS WINAPI CreateKey(HKEY, PCWSTR, DWORD, PWSTR, DWORD, REGSAM, const SECURITY_ATTRIBUTES*, HKEY*, DWORD*) {
  return ERROR_ACCESS_DENIED;
}
LSTATUS WINAPI CloseKey(HKEY) { return ERROR_SUCCESS; }
CONFIGRET WINAPI Status(ULONG* status, ULONG* problem, DEVINST device, ULONG) {
  *status = adapters[device - 1].started ? DN_STARTED : DN_HAS_PROBLEM;
  *problem = adapters[device - 1].started ? 0 : CM_PROB_DISABLED;
  return CR_SUCCESS;
}
BOOL WINAPI Owner(HDEVINFO, SP_DEVINFO_DATA* device, const DEVPROPKEY*, DEVPROPTYPE* type, BYTE* out,
                  DWORD, DWORD*, DWORD) {
  if (!Of(device)->owned) return Fail(ERROR_NOT_FOUND);
  *type = DEVPROP_TYPE_BOOLEAN;
  *reinterpret_cast<DEVPROP_BOOLEAN*>(out) = DEVPROP_TRUE;
  return TRUE;
}
BOOL WINAPI SetOwner(HDEVINFO, SP_DEVINFO_DATA* device, const DEVPROPKEY*, DEVPROPTYPE, const BYTE*, DWORD, DWORD) {
  if (!Answer("Mark")) return FALSE;
  Of(device)->owned = true;
  return TRUE;
}

// The creation of an adapter.
BOOL WINAPI ClassOf(PCWSTR, GUID* guid, PWSTR name, DWORD size, DWORD*) {
  *guid = GUID_DEVCLASS_NET;
  return Text(L"Net", name, size);
}
BOOL WINAPI NewDevice(HDEVINFO, PCWSTR, const GUID*, PCWSTR, HWND, DWORD, SP_DEVINFO_DATA* device) {
  device->DevInst = static_cast<DEVINST>(adapters.size() + 1);
  return TRUE;
}
BOOL WINAPI SetHardwareId(HDEVINFO, SP_DEVINFO_DATA*, DWORD, const BYTE*, DWORD) { return TRUE; }
BOOL WINAPI InstallClass(HDEVINFO, SP_DEVINFO_DATA*, SP_CLASSINSTALL_HEADER*, DWORD) { return TRUE; }
BOOL WINAPI Installer(DI_FUNCTION function, HDEVINFO, SP_DEVINFO_DATA*) {
  if (function == DIF_REGISTERDEVICE && !Answer("Register")) return FALSE;
  if (function == DIF_REGISTERDEVICE) adapters.push_back({L"", false});
  if (function == DIF_REMOVE) adapters.pop_back();
  return TRUE;
}

// What Windows does: an installation for the hardware id reaches every adapter
// with an older driver, or none, whoever created it.
BOOL Install(const char* call, BOOL* restart) {
  installs.push_back(call);
  if (!Answer(call)) return FALSE;
  for (auto& adapter : adapters)
    if (Version(adapter.version) < Version(kBundled)) adapter = {kBundled, true, adapter.owned};
  *restart = reboot;
  return TRUE;
}
BOOL WINAPI InstallDriver(HWND, PCWSTR, DWORD, BOOL* restart) { return Install("DiInstallDriver", restart); }
BOOL WINAPI UpdateDriver(HWND, PCWSTR, PCWSTR, DWORD, BOOL* restart) { return Install("UpdateDriver", restart); }

// The installation of one staged driver on one adapter: here, those of the
// other adapters, the first one being too new for FuzeVPN.
BOOL WINAPI InstallParams(HDEVINFO, SP_DEVINFO_DATA*, SP_DEVINSTALL_PARAMS_W*) { return TRUE; }
BOOL WINAPI BuildDrivers(HDEVINFO, SP_DEVINFO_DATA*, DWORD) { return TRUE; }
BOOL WINAPI FreeDrivers(HDEVINFO, SP_DEVINFO_DATA*, DWORD) { return TRUE; }
BOOL WINAPI DriverAt(HDEVINFO, SP_DEVINFO_DATA*, DWORD, DWORD index, SP_DRVINFO_DATA_W* driver) {
  if (index > adapters.size()) return Fail(ERROR_NO_MORE_ITEMS);
  driver->DriverVersion = index ? Version(adapters[index - 1].version) : Version(L"3.0.0.0");
  return TRUE;
}
BOOL WINAPI InstallOnDevice(HWND, HDEVINFO, SP_DEVINFO_DATA* device, SP_DRVINFO_DATA_W* driver, DWORD, BOOL*) {
  if (!Answer("DiInstallDevice")) return FALSE;
  for (const auto& adapter : adapters)
    if (Version(adapter.version) == driver->DriverVersion) {
      *Of(device) = {adapter.version, true, Of(device)->owned};
      return TRUE;
    }
  return Fail(ERROR_NO_COMPAT_DRIVERS);
}

// The bundled package.
DWORD WINAPI Attributes(PCWSTR) { return Answer("Files") ? FILE_ATTRIBUTE_NORMAL : INVALID_FILE_ATTRIBUTES; }
HINF WINAPI OpenInf(PCWSTR, PCWSTR, DWORD, UINT*) { return &files; }
void WINAPI CloseInf(HINF) {}
BOOL WINAPI FindLine(HINF, PCWSTR, PCWSTR, INFCONTEXT*) { return TRUE; }
BOOL WINAPI Field(INFCONTEXT*, DWORD, PWSTR text, DWORD size, DWORD*) { return Text(kBundled, text, size); }

DWORD WINAPI IpInterface(MIB_IPINTERFACE_ROW* row) {
  const auto index = row->InterfaceLuid.Info.NetLuidIndex;
  if (row->InterfaceLuid.Info.IfType != IF_TYPE_PROP_VIRTUAL || !index || index > adapters.size())
    return ERROR_INVALID_PARAMETER;
  const auto& adapter = adapters[static_cast<size_t>(index) - 1];
  if (row->Family == AF_INET) return now >= adapter.ipv4_at ? NO_ERROR : ERROR_NOT_FOUND;
  return now >= adapter.ipv6_at ? NO_ERROR : adapter.no_ipv6;
}
void WINAPI Wait(DWORD milliseconds) { now += milliseconds; }
}  // namespace fake

#define SetupDiGetClassDevsW fake::Devices
#define SetupDiCreateDeviceInfoList fake::NewList
#define SetupDiDestroyDeviceInfoList fake::CloseDevices
#define SetupDiEnumDeviceInfo fake::Device
#define SetupDiGetDeviceRegistryPropertyW fake::HardwareId
#define SetupDiSetDeviceRegistryPropertyW fake::SetHardwareId
#define SetupDiOpenDevRegKey fake::DriverKey
#define SetupDiGetDevicePropertyW fake::Owner
#define SetupDiSetDevicePropertyW fake::SetOwner
#define SetupDiGetINFClassW fake::ClassOf
#define SetupDiCreateDeviceInfoW fake::NewDevice
#define SetupDiSetClassInstallParamsW fake::InstallClass
#define SetupDiCallClassInstaller fake::Installer
#define SetupOpenInfFileW fake::OpenInf
#define SetupCloseInfFile fake::CloseInf
#define SetupFindFirstLineW fake::FindLine
#define SetupGetStringFieldW fake::Field
#define SetupDiGetDeviceInstallParamsW fake::InstallParams
#define SetupDiSetDeviceInstallParamsW fake::InstallParams
#define SetupDiBuildDriverInfoList fake::BuildDrivers
#define SetupDiEnumDriverInfoW fake::DriverAt
#define SetupDiDestroyDriverInfoList fake::FreeDrivers
#define DiInstallDevice fake::InstallOnDevice
#define DiInstallDriverW fake::InstallDriver
#define UpdateDriverForPlugAndPlayDevicesW fake::UpdateDriver
#undef CM_Get_DevNode_Status
#define CM_Get_DevNode_Status fake::Status
#define GetFileAttributesW fake::Attributes
#define RegOpenKeyExW fake::OpenKey
#define RegCreateKeyExW fake::CreateKey
#define RegGetValueW fake::Value
#define RegCloseKey fake::CloseKey
#define GetIpInterfaceEntry fake::IpInterface
#define Sleep fake::Wait
#include "../runner/openvpn_dco_driver.cpp"

namespace {
unsigned failures = 0;
void Check(bool ok, const char* message) {
  if (!ok) { ++failures; std::cerr << "FAIL: " << message << '\n'; }
}

// One connection, on these adapters, while Windows refuses these calls.
bool Ready(std::vector<fake::Adapter> adapters, std::map<std::string, DWORD> errors = {}) {
  fake::adapters = std::move(adapters);
  fake::installs.clear();
  fake::errors = std::move(errors);
  const bool ready = EnsureBundledOpenVpnDcoDriver();
  fake::errors.clear();
  return ready;
}

void DriverOfAnotherProduct() {
  const fake::Adapter other{L"1.2.1.0"}, disabled{L"1.2.1.0", false};
  for (const auto& adapter : {other, disabled}) {
    Check(!Ready({adapter}) && fake::installs.empty() && fake::adapters.size() == 1 &&
              fake::adapters[0].version == L"1.2.1.0",
          "AUDIT151-27 a connection never replaces the 1.x driver of another OpenVPN product");
    Check(!Ready({{L"2.8.7.0", true, true}, adapter}) && fake::installs.empty() &&
              fake::adapters[1].version == L"1.2.1.0",
          "AUDIT151-27 nor does it to update the FuzeVPN adapter");
    Check(Ready({{fake::kBundled, true, true}, adapter}) && fake::installs.empty(),
          "AUDIT151-27 an up-to-date FuzeVPN adapter is used without touching the other one");
  }
  Check(!Ready({{L"3.0.0.0"}}) && fake::installs.empty(), "a newer major version is left alone too");
}

void OwnDriver() {
  Check(Ready({}) && fake::adapters.size() == 1 && fake::adapters[0].owned &&
            fake::adapters[0].version == fake::kBundled,
        "without any adapter, a connection creates and marks one");
  Check(Ready({{L"2.8.7.0", true, true}}) && fake::adapters.size() == 1 && fake::adapters[0].version == fake::kBundled,
        "an outdated adapter of the same major version is updated");
  Check(Ready({{L"", false, true}}) && fake::adapters.size() == 1 && fake::adapters[0].version == fake::kBundled,
        "an adapter without a driver is repaired, not duplicated");
  Check(Ready({{L"2.9.0.0", true, true}}) && fake::installs.empty() && fake::adapters.size() == 1,
        "a newer driver of the same major version is used as it is");
  Check(!Ready({{L"2.9.0.0", false, true}}) && fake::installs.empty() && fake::adapters.size() == 1,
        "a disabled newer adapter is never downgraded, nor doubled");
}

// Core opens an adapter alone, and skips one that another product uses or left
// configured: only an adapter of our own is sure to be free.
void AdapterOfAnotherProduct() {
  for (const wchar_t* version : {fake::kBundled, L"2.9.0.0"}) {
    const bool newer = std::wstring_view(version) != fake::kBundled;
    const fake::Adapter other{version}, disabled{version, false};
    for (const auto& adapter : {other, disabled}) {
      Check(Ready({adapter}) && fake::adapters.size() == 2 && fake::adapters[1].owned && fake::adapters[1].started &&
                fake::adapters[1].version == version,
            "AUDIT8516-331 a connection gets its own adapter next to the one of another product");
      Check(!fake::adapters[0].owned && fake::adapters[0].version == version &&
                fake::adapters[0].started == adapter.started && (!newer || fake::installs.empty()),
            "AUDIT8516-331 the adapter of the other product stays as it was");
      Check(Ready(fake::adapters) && fake::adapters.size() == 2, "AUDIT8516-331 one adapter is enough");
    }
    for (const char* call : {"Register", "Mark", "UpdateDriver", "DiInstallDevice"}) {
      const bool other_way = std::string_view(call) == (newer ? "UpdateDriver" : "DiInstallDevice");
      Check(Ready({other}, {{call, ERROR_ACCESS_DENIED}}) && fake::adapters.size() == (other_way ? 2u : 1u),
            "AUDIT8516-331 without an adapter of its own, a connection still tries the other one");
    }
  }
  Check(Ready({{L"2.8.7.0"}}) && fake::adapters.size() == 2 && fake::adapters[0].version == fake::kBundled &&
            fake::adapters[1].owned, "AUDIT8516-331 an outdated adapter of the other product is updated too");
  Check(!Ready({{L"2.9.0.0"}, {L"2.8.7.0"}}) && fake::adapters.size() == 2 && fake::installs.empty(),
        "AUDIT8516-331 nothing is added next to two different drivers");
  Check(Ready({}, {{"Mark", ERROR_ACCESS_DENIED}}) && fake::adapters.size() == 1 && !fake::adapters[0].owned &&
            Ready(fake::adapters, {{"Mark", ERROR_ACCESS_DENIED}}) && fake::adapters.size() == 1,
        "AUDIT8516-331 an adapter that cannot be marked is not added again at each connection");
}

// What the support needs to know when a connection gets no adapter.
void FailureIsExplained() {
  const auto told = [](const char* step, DWORD code) {
    const auto failure = LastOpenVpnDcoDriverFailure();
    const bool same = std::string_view(failure.step) == step && failure.code == code;
    if (!same) std::cerr << "  told: " << failure.step << ' ' << failure.code << '\n';
    return same;
  };
  constexpr DWORD kPolicy = ERROR_ACCESS_DISABLED_BY_POLICY;
  Check(!Ready({}, {{"Files", ERROR_FILE_NOT_FOUND}}) && told("package_missing", ERROR_FILE_NOT_FOUND),
        "AUDIT8516-335 a missing driver file is told");
  Check(!Ready({}, {{"DiInstallDriver", kPolicy}, {"UpdateDriver", ERROR_NOT_FOUND}}) && told("package_install", kPolicy),
        "AUDIT8516-335 the first refusal of Windows is told, not what follows from it");
  Check(!Ready({}, {{"DiInstallDriver", ERROR_NO_MORE_ITEMS}, {"UpdateDriver", kPolicy}}) &&
            told("adapter_install", kPolicy) && fake::adapters.empty(),
        "AUDIT8516-335 a package that was already there is not a failure");
  Check(!Ready({}, {{"Register", ERROR_ACCESS_DENIED}}) && told("adapter_create", ERROR_ACCESS_DENIED),
        "AUDIT8516-335 an adapter that cannot be created is told");
  Check(!Ready({{L"", false, true}}, {{"DiInstallDriver", ERROR_NO_MORE_ITEMS}, {"UpdateDriver", kPolicy}}) &&
            told("adapter_update", kPolicy), "AUDIT8516-335 an adapter that cannot be repaired is told");
  Check(!Ready({}, {{"Devices", ERROR_ACCESS_DENIED}}) && told("enumeration", ERROR_ACCESS_DENIED),
        "AUDIT8516-335 a list of adapters that cannot be read is told");
  Check(!Ready({{L"2.9.0.0", false, true}}) && told("adapter_not_ready", CM_PROB_DISABLED),
        "AUDIT8516-335 the problem that Windows reports on the adapter is told");
  Check(!Ready({{L"1.2.1.0"}}) && told("foreign_driver", 0), "AUDIT8516-335 the driver of another product is told");
  Check(Ready({}) && told("none", 0), "AUDIT8516-335 a success forgets the failure");
  fake::reboot = true;
  Check(Ready({{fake::kBundled}}) && fake::adapters.size() == 2 && !OpenVpnDcoDriverRestartRequired(),
        "AUDIT8516-331 a restart asked for the new adapter alone does not stop the connections");
  // Last: this process then waits for the restart.
  Check(!Ready({}) && told("restart_pending", 0) && !Ready({}) && told("restart_pending", 0),
        "AUDIT8516-335 a driver that waits for a restart is told");
}

// The answer, and how long it took.
bool HasIpv6(std::vector<fake::Adapter> adapters, DWORD at_most) {
  fake::adapters = std::move(adapters);
  fake::now = 0;
  const bool ipv6 = OpenVpnDcoAdapterHasIpv6();
  Check(fake::now <= at_most, "AUDIT8516-117 the adapter's IPv6 is looked up in a bounded time");
  return ipv6;
}

void AdapterIpv6() {
  constexpr DWORD kNever = MAXDWORD;
  const fake::Adapter ready{fake::kBundled}, without{fake::kBundled, true, false, 0, kNever},
      own{fake::kBundled, true, true}, own_without{fake::kBundled, true, true, 0, kNever},
      own_disabled{fake::kBundled, false, true};
  Check(HasIpv6({ready}, 0), "AUDIT8516-117 an adapter with IPv6 is used at once");
  Check(!HasIpv6({without}, 1000), "AUDIT8516-117 an adapter without IPv6 is recognised");
  Check(!HasIpv6({{fake::kBundled, true, true, 0, kNever, ERROR_NOT_SUPPORTED}}, 0),
        "AUDIT8516-117 a Windows without IPv6 is recognised at once");
  Check(HasIpv6({{fake::kBundled, true, true, 1500, 2000}}, 2000),
        "AUDIT8516-117 a new adapter gets the time to publish IPv6");
  Check(!HasIpv6({ready, without}, 1000), "AUDIT8516-117 every adapter Core can choose needs IPv6");
  Check(HasIpv6({without, own}, 0) && HasIpv6({own, without}, 0),
        "AUDIT8516-331 the adapter of another product never takes IPv6 from ours, which Core opens first");
  Check(openvpn::Win::kFuzeVpnOwnerKey == fuzevpn::dco::kFuzeVpnOwnerKey,
        "AUDIT8516-331 Core recognises the adapter by the mark that FuzeVPN sets");
  Check(!HasIpv6({ready, own_without}, 1000), "AUDIT8516-331 nor does it give IPv6 to ours");
  Check(!HasIpv6({without, own_disabled}, 1000) && HasIpv6({ready, own_disabled}, 0),
        "AUDIT8516-331 an adapter of ours that is disabled leaves the choice to the others");
  Check(HasIpv6({ready, {fake::kBundled, false, false, 0, kNever}}, 0), "a disabled adapter does not count");
  Check(HasIpv6({}, 0) && HasIpv6({{fake::kBundled, true, true, kNever, kNever}}, 3000) &&
            HasIpv6({{fake::kBundled, true, true, 0, kNever, ERROR_ACCESS_DENIED}}, 0),
        "without a clear answer, IPv6 stays in the tunnel");
}
}  // namespace

int main() {
  OwnDriver();
  DriverOfAnotherProduct();
  AdapterOfAnotherProduct();
  AdapterIpv6();
  FailureIsExplained();
  std::cout << (failures == 0 ? "PASS" : "FAIL") << ": OpenVPN DCO driver\n";
  return failures == 0 ? 0 : 1;
}
