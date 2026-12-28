// SPDX-License-Identifier: MPL-2.0
// Windows calls of the OpenVPN Core fork that a test must answer itself, or
// that its executable must never make. Without a test's answer each one still
// reaches Windows. Include before any OpenVPN Core header.
#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <setupapi.h>
#include <cfgmgr32.h>

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace windows_doubles {
// The routing table, and what Windows knows of each interface.
struct Network {
  struct Interface { NET_IFINDEX index; ULONG metric; bool connected; };
  std::vector<MIB_IPFORWARD_ROW2> routes;
  std::vector<Interface> interfaces;
};
inline const Network* network = nullptr;
inline void* network_table = nullptr;

// One route at a time: its creation, lookup and removal.
struct RouteCalls {
  std::function<DWORD(const MIB_IPFORWARD_ROW2&)> lookup, create, remove;
};
inline const RouteCalls* route_calls = nullptr;

// The interface that leads to the VPN server.
inline const MIB_IF_ROW2* outer_interface = nullptr;

// No command runs either: what a test does where one would have started.
inline std::function<void(const std::wstring& command)> command_started;

// The DNS client service: the error that a notification gets.
inline DWORD dns_client_error = ERROR_SUCCESS;
inline int dns_client_calls = 0;
inline int fake_service = 0;

// The ovpn-dco adapters of the computer, in the order of their registry keys.
struct DcoAdapter {
  std::string guid;
  NET_IFINDEX index;
  bool marked = false;  // with dco_mark
  bool busy = false;    // another program holds it open
};
inline const std::vector<DcoAdapter>* dco_adapters = nullptr;
inline DEVPROPKEY dco_mark{};
inline std::vector<std::string> dco_opened;  // each one Core tried to open

// The WFP filters of one engine session, seen as they are added.
inline std::function<void(const FWPM_FILTER0&)> filter_added;
inline int fake_engine = 0;

inline DWORD WINAPI RoutingTable(ADDRESS_FAMILY family, PMIB_IPFORWARD_TABLE2* table) {
  if (!network) return ::GetIpForwardTable2(family, table);
  auto* copy = static_cast<MIB_IPFORWARD_TABLE2*>(std::calloc(1,
      offsetof(MIB_IPFORWARD_TABLE2, Table) + (network->routes.size() + 1) * sizeof(MIB_IPFORWARD_ROW2)));
  if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
  for (const auto& route : network->routes)
    if (route.DestinationPrefix.Prefix.si_family == family) copy->Table[copy->NumEntries++] = route;
  network_table = *table = copy;
  return NO_ERROR;
}
inline VOID WINAPI FreeTable(PVOID table) {
  if (table != network_table) return ::FreeMibTable(table);
  network_table = nullptr;
  std::free(table);
}
inline DWORD WINAPI InterfaceEntry(PMIB_IPINTERFACE_ROW row) {
  if (!network) return ::GetIpInterfaceEntry(row);
  for (const auto& known : network->interfaces) {
    if (known.index != row->InterfaceIndex) continue;
    row->Metric = known.metric;
    row->Connected = known.connected;
    return NO_ERROR;
  }
  return ERROR_NOT_FOUND;
}
inline DWORD WINAPI BestInterface(sockaddr* destination, PDWORD index) {
  if (!network) return ::GetBestInterfaceEx(destination, index);
  *index = network->interfaces.front().index;
  return NO_ERROR;
}
inline DWORD WINAPI BestRoute(NET_LUID* luid, NET_IFINDEX index, const SOCKADDR_INET* source,
    const SOCKADDR_INET* destination, ULONG options, PMIB_IPFORWARD_ROW2 route, SOCKADDR_INET* best_source) {
  if (outer_interface) {
    *route = {};
    return NO_ERROR;
  }
  if (!network) return ::GetBestRoute2(luid, index, source, destination, options, route, best_source);
  *route = network->routes.front();
  return NO_ERROR;
}
inline DWORD WINAPI OuterInterface(PMIB_IF_ROW2 row) {
  if (!outer_interface) return ::GetIfEntry2(row);
  *row = *outer_interface;
  return NO_ERROR;
}
inline DWORD WINAPI RouteEntry(PMIB_IPFORWARD_ROW2 row) {
  return route_calls ? route_calls->lookup(*row) : ::GetIpForwardEntry2(row);
}
inline DWORD WINAPI CreateRoute(const MIB_IPFORWARD_ROW2* row) {
  return route_calls ? route_calls->create(*row) : ::CreateIpForwardEntry2(row);
}
inline DWORD WINAPI DeleteRoute(const MIB_IPFORWARD_ROW2* row) {
  return route_calls ? route_calls->remove(*row) : ::DeleteIpForwardEntry2(row);
}

inline BOOL WINAPI StartCommand(LPCWSTR, LPWSTR command, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL,
                                DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION) {
  if (command_started) command_started(command);
  SetLastError(ERROR_ACCESS_DENIED);
  return FALSE;
}

inline std::string DcoDriverKey(DWORD number) {
  return "SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\000" +
      std::to_string(number);
}
inline std::string DcoPath(const DcoAdapter& adapter) { return adapter.guid + "\\ovpn-dco"; }
inline HDEVINFO WINAPI Devices(const GUID* type, PCSTR enumerator, HWND parent, DWORD flags, HDEVINFO set,
                               PCSTR machine, PVOID reserved) {
  if (!dco_adapters) return ::SetupDiGetClassDevsExA(type, enumerator, parent, flags, set, machine, reserved);
  return &fake_service;
}
inline BOOL WINAPI CloseDevices(HDEVINFO devices) {
  return devices == &fake_service || ::SetupDiDestroyDeviceInfoList(devices);
}
inline BOOL WINAPI Device(HDEVINFO devices, DWORD index, PSP_DEVINFO_DATA device) {
  if (!dco_adapters) return ::SetupDiEnumDeviceInfo(devices, index, device);
  device->DevInst = index + 1;
  SetLastError(ERROR_NO_MORE_ITEMS);
  return index < dco_adapters->size();
}
inline HKEY WINAPI DeviceKey(HDEVINFO devices, PSP_DEVINFO_DATA device, DWORD scope, DWORD profile, DWORD type,
                             REGSAM access) {
  if (!dco_adapters) return ::SetupDiOpenDevRegKey(devices, device, scope, profile, type, access);
  HKEY key = nullptr;
  return RegOpenKeyExA(HKEY_LOCAL_MACHINE, DcoDriverKey(device->DevInst).c_str(), 0, access, &key) == ERROR_SUCCESS
      ? key : static_cast<HKEY>(INVALID_HANDLE_VALUE);
}
inline BOOL WINAPI DeviceProperty(HDEVINFO devices, PSP_DEVINFO_DATA device, const DEVPROPKEY* key,
                                  DEVPROPTYPE* type, PBYTE value, DWORD size, PDWORD required, DWORD flags) {
  if (!dco_adapters) return ::SetupDiGetDevicePropertyW(devices, device, key, type, value, size, required, flags);
  SetLastError(ERROR_NOT_FOUND);
  if (*key != dco_mark || !(*dco_adapters)[device->DevInst - 1].marked ||
      size != sizeof(DEVPROP_BOOLEAN)) return FALSE;
  *type = DEVPROP_TYPE_BOOLEAN;
  *reinterpret_cast<DEVPROP_BOOLEAN*>(value) = DEVPROP_TRUE;
  return TRUE;
}
// The identifier of a device here is its number.
inline BOOL WINAPI DeviceId(HDEVINFO devices, PSP_DEVINFO_DATA device, PSTR id, DWORD size, PDWORD required) {
  if (!dco_adapters) return ::SetupDiGetDeviceInstanceIdA(devices, device, id, size, required);
  *required = 2;
  SetLastError(ERROR_INSUFFICIENT_BUFFER);
  return size >= 2 && strcpy_s(id, size, std::to_string(device->DevInst).c_str()) == 0;
}
inline CONFIGRET WINAPI InterfacesSize(PULONG size, LPGUID type, DEVINSTID_A id, ULONG flags) {
  if (!dco_adapters) return ::CM_Get_Device_Interface_List_SizeA(size, type, id, flags);
  *size = static_cast<ULONG>(DcoPath((*dco_adapters)[std::atoi(id) - 1]).size() + 2);
  return CR_SUCCESS;
}
inline CONFIGRET WINAPI Interfaces(LPGUID type, DEVINSTID_A id, PCHAR list, ULONG size, ULONG flags) {
  if (!dco_adapters) return ::CM_Get_Device_Interface_ListA(type, id, list, size, flags);
  const auto path = DcoPath((*dco_adapters)[std::atoi(id) - 1]);  // the list ends with an empty string
  return size >= path.size() + 2 && memcpy(list, path.c_str(), path.size() + 1) ? CR_SUCCESS : CR_BUFFER_SMALL;
}
inline DWORD WINAPI AdapterIndex(LPWSTR name, PULONG index) {
  if (!dco_adapters) return ::GetAdapterIndex(name, index);
  for (const auto& adapter : *dco_adapters) {
    if (!std::wstring_view(name).ends_with(std::wstring(adapter.guid.begin(), adapter.guid.end()))) continue;
    *index = adapter.index;
    return NO_ERROR;
  }
  return ERROR_NO_DATA;
}
inline HANDLE WINAPI OpenFileOrAdapter(LPCSTR path, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES security,
                                       DWORD creation, DWORD flags, HANDLE model) {
  if (!dco_adapters) return ::CreateFileA(path, access, share, security, creation, flags, model);
  for (const auto& adapter : *dco_adapters) {
    if (path != DcoPath(adapter)) continue;
    dco_opened.push_back(adapter.guid);
    if (!adapter.busy && share == 0) return CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetLastError(ERROR_ACCESS_DENIED);
    return INVALID_HANDLE_VALUE;
  }
  SetLastError(ERROR_FILE_NOT_FOUND);
  return INVALID_HANDLE_VALUE;
}

// Never the real service manager: a notification acts on this machine.
inline SC_HANDLE WINAPI OpenManager(LPCSTR, LPCSTR, DWORD) {
  return reinterpret_cast<SC_HANDLE>(&fake_service);
}
inline SC_HANDLE WINAPI OpenDnsClient(SC_HANDLE, LPCSTR, DWORD) {
  return reinterpret_cast<SC_HANDLE>(&fake_service);
}
inline BOOL WINAPI NotifyDnsClient(SC_HANDLE, DWORD, LPSERVICE_STATUS) {
  ++dns_client_calls;
  SetLastError(dns_client_error);
  return dns_client_error == ERROR_SUCCESS;
}
inline BOOL WINAPI CloseService(SC_HANDLE service) {
  return service == reinterpret_cast<SC_HANDLE>(&fake_service) || ::CloseServiceHandle(service);
}

// Never the real filter engine either.
inline DWORD WINAPI OpenEngine(const wchar_t*, UINT32, SEC_WINNT_AUTH_IDENTITY_W*, const FWPM_SESSION0*,
                               HANDLE* engine) {
  *engine = &fake_engine;
  return filter_added ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}
inline DWORD WINAPI CloseEngine(HANDLE) { return ERROR_SUCCESS; }
inline DWORD WINAPI AddSubLayer(HANDLE, const FWPM_SUBLAYER0*, PSECURITY_DESCRIPTOR) { return ERROR_SUCCESS; }
inline DWORD WINAPI AddFilter(HANDLE, const FWPM_FILTER0* filter, PSECURITY_DESCRIPTOR, UINT64*) {
  if (filter_added) filter_added(*filter);
  return ERROR_SUCCESS;
}
}  // namespace windows_doubles

#define GetIpForwardTable2 windows_doubles::RoutingTable
#define FreeMibTable windows_doubles::FreeTable
#define GetIpInterfaceEntry windows_doubles::InterfaceEntry
#define GetBestInterfaceEx windows_doubles::BestInterface
#define GetBestRoute2 windows_doubles::BestRoute
#define GetIfEntry2 windows_doubles::OuterInterface
#define GetIpForwardEntry2 windows_doubles::RouteEntry
#define CreateIpForwardEntry2 windows_doubles::CreateRoute
#define DeleteIpForwardEntry2 windows_doubles::DeleteRoute
#define CreateProcessW windows_doubles::StartCommand
#define SetupDiGetClassDevsExA windows_doubles::Devices
#define SetupDiDestroyDeviceInfoList windows_doubles::CloseDevices
#define SetupDiEnumDeviceInfo windows_doubles::Device
#define SetupDiOpenDevRegKey windows_doubles::DeviceKey
#define SetupDiGetDevicePropertyW windows_doubles::DeviceProperty
#define SetupDiGetDeviceInstanceIdA windows_doubles::DeviceId
#define CM_Get_Device_Interface_List_SizeA windows_doubles::InterfacesSize
#define CM_Get_Device_Interface_ListA windows_doubles::Interfaces
#define GetAdapterIndex windows_doubles::AdapterIndex
#define CreateFileA windows_doubles::OpenFileOrAdapter
#define OpenSCManagerA windows_doubles::OpenManager
#define OpenServiceA windows_doubles::OpenDnsClient
#define ControlService windows_doubles::NotifyDnsClient
#define CloseServiceHandle windows_doubles::CloseService
#define FwpmEngineOpen0 windows_doubles::OpenEngine
#define FwpmEngineClose0 windows_doubles::CloseEngine
#define FwpmSubLayerAdd0 windows_doubles::AddSubLayer
#define FwpmFilterAdd0 windows_doubles::AddFilter
