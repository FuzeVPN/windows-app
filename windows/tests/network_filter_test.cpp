// SPDX-License-Identifier: MPL-2.0
// Production WFP construction, intercepted entirely in memory. No engine,
// filter or interface is created on the test machine. Only the domain resolver
// scenarios open sockets, on 127.0.0.1.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <rpc.h>
#include <sddl.h>
#include <softpub.h>
#include <wintrust.h>
#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <limits>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include "maintenance_network_policy.h"
#include "privileged_runtime.h"

namespace capture {
struct Condition {
  GUID field;
  FWP_MATCH_TYPE match;
  FWP_DATA_TYPE type;
  UINT64 integer = 0;
  std::wstring app;
  std::array<UINT8, 16> address{};
  UINT8 prefix = 128;
  std::vector<std::string> accounts;  // SIDs the condition lets match
};
struct Filter {
  GUID layer;
  FWP_ACTION_TYPE action;
  int weight;  // UINT8 range, 16 for max UINT64, or -1 for an automatic weight
  std::vector<Condition> conditions;
  UINT64 id = 0;
  UINT32 flags = 0;
  GUID key{};
  std::vector<UINT8> metadata;
  HANDLE dynamic_owner = nullptr;
  GUID provider{};
  GUID sublayer{};
  bool world_readable = false;
};
struct Session {
  bool committed = false;
  std::vector<Filter> filters;
  bool dynamic = false;
  std::vector<UINT64> deleted;
  bool remove_provider = false;
  bool add_provider = false;
  bool add_layer = false;
  bool open_transaction = false;
};
std::map<HANDLE, Session> sessions;
std::map<UINT64, Filter> active_filters;
bool provider_present = false, layer_present = false;
bool disabled_provider = false;
UINT64 next_filter_id = 0;
struct QueryAllocation { FWPM_FILTER0 filter{}; GUID provider{}; std::vector<UINT8> metadata; };
std::map<void*, std::unique_ptr<QueryAllocation>> query_allocations;
std::map<void*, std::vector<std::unique_ptr<QueryAllocation>>> enum_allocations;
std::map<HANDLE, std::pair<std::vector<UINT64>, size_t>> enumerations;
std::vector<std::string> events;
ULONG_PTR next_handle = 0;
bool fail_commit = false;
bool refuse_filter_delete = false;
int fail_commit_after = -1;
std::function<void()> after_commit;  // what is in force after each step of a change
bool missing_filter = false;
bool disabled_filter = false;
bool service_runtime = false;
std::set<void*> filter_queries;
std::set<void*> provider_queries;
int fail_filter_after = -1;
int fail_enum_after = -1;
std::function<void()> before_query;
// Persisted-intent read (unprivileged UI with no runtime): injected failures
// and a record of what the read asked the engine for.
bool can_manage = true;
DWORD open_status = ERROR_SUCCESS;
DWORD key_read_status = ERROR_SUCCESS;
UINT32 last_open_lock_wait_ms = 0;
bool last_open_dynamic = false;
unsigned transactions = 0;
// Descriptors of an existing provider and sublayer (L-WfpSD): 1.3.1 created
// them readable by every account.
bool provider_world_readable = false, layer_world_readable = false;
DWORD security_set_status = ERROR_SUCCESS;
unsigned security_sets = 0;
// Tunnel interfaces as the IP Helper reports them (M8 tunnel lifetime).
enum class Link { up, down, removed, unreadable };
std::map<UINT64, Link> links;
// The service's thread-pool timer, driven by hand.
PTP_TIMER_CALLBACK timer_callback = nullptr;
bool timer_armed = false;
unsigned char timer_object = 0;
// The split tunnel driver's address watch (a one-shot timer of its own).
PTP_TIMER_CALLBACK split_timer_callback = nullptr;
bool split_timer_armed = false;
int split_timer_failures = 0;
unsigned char split_timer_object = 0;
// A split tunnel driver that could not be reset keeps filters of its own in
// FuzeVPN's sublayer until Windows restarts: the sublayer and its provider
// are then in use.
bool split_sublayer_in_use = false;
// Sublayer deletions attempted: none while the driver's filters are visible.
unsigned sublayer_delete_calls = 0;
// The host's interfaces as IP Helper enumerates them (M1 host services).
struct HostInterface {
  UINT64 luid;
  ULONG type;
  bool hardware;
  bool up;
  bool default_route;
  std::vector<std::array<UINT8, 4>> ipv4;
};
std::vector<HostInterface> host_interfaces;
// A WFP that refuses boot-time filters at the forwarding layers.
bool refuse_boot_forwarding = false;
DWORD host_enumeration_status = NO_ERROR;
const wchar_t* ics_scope = nullptr;  // registry ScopeAddress, absent when null
std::set<void*> mib_tables;
// Installed images missing from the FuzeVPN folder.
std::set<std::wstring> absent_executables;
void Check(bool condition, const char* message) {
  if (!condition) { std::cerr << message << '\n'; std::exit(EXIT_FAILURE); }
}
void CheckManagementAcl(PSECURITY_DESCRIPTOR descriptor) {
  Check(descriptor != nullptr, "explicit management ACL is present");
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  Check(GetSecurityDescriptorControl(descriptor, &control, &revision) && (control & SE_DACL_PROTECTED),
        "WFP ACL does not inherit weaker rights");
  PACL acl = nullptr; BOOL present = FALSE, defaulted = FALSE;
  Check(GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) && present && acl,
        "WFP ACL contains explicit permissions");
  for (DWORD index = 0; index < acl->AceCount; ++index) {
    void* raw = nullptr;
    Check(GetAce(acl, index, &raw) != FALSE, "inspect every WFP ACL entry");
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    Check(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE, "known ACL entry type");
    if (ace->Mask & (GENERIC_ALL | GENERIC_WRITE | DELETE | WRITE_DAC | WRITE_OWNER)) {
      PSID sid = const_cast<DWORD*>(&ace->SidStart);
      Check(IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid),
            "only SYSTEM or elevated administrators may mutate protection");
    }
  }
}
// True when the descriptor lets every account read the object.
bool GrantsEveryoneRead(PSECURITY_DESCRIPTOR descriptor) {
  PACL acl = nullptr; BOOL present = FALSE, defaulted = FALSE;
  if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) || !present || !acl) return false;
  for (DWORD index = 0; index < acl->AceCount; ++index) {
    void* raw = nullptr;
    if (!GetAce(acl, index, &raw)) continue;
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    PSID sid = const_cast<DWORD*>(&ace->SidStart);
    if (IsWellKnownSid(sid, WinWorldSid) && (ace->Mask & (GENERIC_READ | GENERIC_ALL))) return true;
  }
  return false;
}
// The SIDs a user condition grants FWP_ACTRL_MATCH_FILTER, as BFE reads them:
// a self-relative descriptor with an owner, a group and a DACL.
std::vector<std::string> MatchedAccounts(const FWP_BYTE_BLOB* blob) {
  auto* descriptor = static_cast<PSECURITY_DESCRIPTOR>(blob->data);
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  PSID owner = nullptr, group = nullptr;
  PACL acl = nullptr; BOOL present = FALSE, defaulted = FALSE;
  Check(IsValidSecurityDescriptor(descriptor) && GetSecurityDescriptorLength(descriptor) == blob->size &&
        GetSecurityDescriptorControl(descriptor, &control, &revision) && (control & SE_SELF_RELATIVE) &&
        GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) && owner &&
        GetSecurityDescriptorGroup(descriptor, &group, &defaulted) && group &&
        GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) && present && acl,
        "a user condition carries a complete self-relative descriptor");
  std::vector<std::string> accounts;
  for (DWORD index = 0; index < acl->AceCount; ++index) {
    void* raw = nullptr;
    Check(GetAce(acl, index, &raw) != FALSE, "inspect every entry of a user condition");
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
    Check(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && (ace->Mask & FWP_ACTRL_MATCH_FILTER),
          "a user condition only grants the right to match");
    LPSTR text = nullptr;
    Check(ConvertSidToStringSidA(const_cast<DWORD*>(&ace->SidStart), &text) != FALSE, "readable account");
    accounts.emplace_back(text);
    LocalFree(text);
  }
  return accounts;
}
// Sessions the filtering engine forgot when it restarted.
std::set<HANDLE> lost_sessions;
bool Lost(HANDLE engine) { return lost_sessions.count(engine) != 0; }
}

bool CanManageNetworkProtection() { return capture::can_manage; }
bool IsVpnServiceRuntime() { return capture::service_runtime; }
LONG WINAPI FakeWinVerifyTrust(HWND, GUID*, LPVOID) { return ERROR_SUCCESS; }
DWORD WINAPI FakeGetModuleFileNameW(HMODULE, LPWSTR path, DWORD count) {
  const wchar_t fixed[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe";
  if (count < std::size(fixed)) return 0;
  std::memcpy(path, fixed, sizeof(fixed));
  return static_cast<DWORD>(std::size(fixed) - 1);
}
NETIO_STATUS WINAPI FakeConvertInterfaceLuidToIndex(const NET_LUID* luid, PNET_IFINDEX index) {
  const auto link = capture::links.find(luid->Value);
  if (link != capture::links.end() && link->second == capture::Link::removed) return ERROR_FILE_NOT_FOUND;
  *index = static_cast<NET_IFINDEX>(luid->Value);
  return *index ? NO_ERROR : ERROR_INVALID_PARAMETER;
}
NETIO_STATUS WINAPI FakeGetIfEntry2(PMIB_IF_ROW2 row) {
  const auto link = capture::links.find(row->InterfaceLuid.Value);
  const auto state = link == capture::links.end() ? capture::Link::up : link->second;
  if (state == capture::Link::removed) return ERROR_FILE_NOT_FOUND;
  if (state == capture::Link::unreadable) return ERROR_ACCESS_DENIED;
  row->OperStatus = state == capture::Link::up ? IfOperStatusUp : IfOperStatusDown;
  row->MediaConnectState = state == capture::Link::up ? MediaConnectStateConnected
                                                      : MediaConnectStateDisconnected;
  return NO_ERROR;
}
template <typename Table, typename Row>
Table* AllocateMibTable(ULONG entries) {
  const size_t bytes = sizeof(Table) + sizeof(Row) * (entries ? entries : 1);
  auto* table = static_cast<Table*>(std::calloc(1, bytes));
  table->NumEntries = entries;
  capture::mib_tables.insert(table);
  return table;
}
NETIO_STATUS WINAPI FakeGetIfTable2(PMIB_IF_TABLE2* table) {
  if (capture::host_enumeration_status != NO_ERROR) return capture::host_enumeration_status;
  const auto& source = capture::host_interfaces;
  *table = AllocateMibTable<MIB_IF_TABLE2, MIB_IF_ROW2>(static_cast<ULONG>(source.size()));
  for (size_t index = 0; index < source.size(); ++index) {
    auto& row = (*table)->Table[index];
    row.InterfaceLuid.Value = source[index].luid;
    row.Type = source[index].type;
    row.OperStatus = source[index].up ? IfOperStatusUp : IfOperStatusDown;
    row.InterfaceAndOperStatusFlags.HardwareInterface = source[index].hardware;
  }
  return NO_ERROR;
}
NETIO_STATUS WINAPI FakeGetIpForwardTable2(ADDRESS_FAMILY family, PMIB_IPFORWARD_TABLE2* table) {
  capture::Check(family == AF_UNSPEC, "default routes of both families are considered");
  std::vector<UINT64> upstream;
  for (const auto& entry : capture::host_interfaces)
    if (entry.default_route) upstream.push_back(entry.luid);
  // A non-default route on every interface, plus the default routes.
  const auto count = capture::host_interfaces.size() + upstream.size();
  *table = AllocateMibTable<MIB_IPFORWARD_TABLE2, MIB_IPFORWARD_ROW2>(static_cast<ULONG>(count));
  size_t row = 0;
  for (const auto& entry : capture::host_interfaces) {
    (*table)->Table[row].InterfaceLuid.Value = entry.luid;
    (*table)->Table[row++].DestinationPrefix.PrefixLength = 24;
  }
  for (const auto luid : upstream) {
    (*table)->Table[row].InterfaceLuid.Value = luid;
    (*table)->Table[row++].DestinationPrefix.PrefixLength = 0;
  }
  return NO_ERROR;
}
NETIO_STATUS WINAPI FakeGetUnicastIpAddressTable(ADDRESS_FAMILY family, PMIB_UNICASTIPADDRESS_TABLE* table) {
  capture::Check(family == AF_INET, "the internal interfaces are recognised by their IPv4 addresses");
  size_t count = 0;
  for (const auto& entry : capture::host_interfaces) count += entry.ipv4.size();
  *table = AllocateMibTable<MIB_UNICASTIPADDRESS_TABLE, MIB_UNICASTIPADDRESS_ROW>(static_cast<ULONG>(count));
  size_t row = 0;
  for (const auto& entry : capture::host_interfaces) {
    for (const auto& address : entry.ipv4) {
      auto& value = (*table)->Table[row++];
      value.InterfaceLuid.Value = entry.luid;
      value.Address.si_family = AF_INET;
      std::memcpy(&value.Address.Ipv4.sin_addr, address.data(), 4);
    }
  }
  return NO_ERROR;
}
VOID WINAPI FakeFreeMibTable(PVOID table) {
  capture::Check(capture::mib_tables.erase(table) == 1, "each IP Helper table is freed once");
  std::free(table);
}
LSTATUS WINAPI FakeRegGetValueW(HKEY root, LPCWSTR key, LPCWSTR value, DWORD flags, LPDWORD,
                                PVOID data, LPDWORD size) {
  capture::Check(root == HKEY_LOCAL_MACHINE && std::wstring(key).find(L"SharedAccess") != std::wstring::npos &&
                 std::wstring(value) == L"ScopeAddress" && flags == RRF_RT_REG_SZ,
                 "only the connection sharing scope address is read");
  if (!capture::ics_scope) return ERROR_FILE_NOT_FOUND;
  const auto bytes = (wcslen(capture::ics_scope) + 1) * sizeof(wchar_t);
  if (*size < bytes) return ERROR_MORE_DATA;
  std::memcpy(data, capture::ics_scope, bytes);
  *size = static_cast<DWORD>(bytes);
  return ERROR_SUCCESS;
}
// Defined after network_protection.cpp, whose split address watch callback
// they tell apart from the tunnel watch.
PTP_TIMER WINAPI FakeCreateThreadpoolTimer(PTP_TIMER_CALLBACK callback, PVOID, PTP_CALLBACK_ENVIRON);
VOID WINAPI FakeSetThreadpoolTimer(PTP_TIMER timer, PFILETIME due, DWORD period, DWORD);
VOID WINAPI FakeWaitForThreadpoolTimerCallbacks(PTP_TIMER, BOOL) {}
VOID WINAPI FakeCloseThreadpoolTimer(PTP_TIMER) {}
DWORD WINAPI FakeFwpmSecurityInfoByKey0(HANDLE engine, bool present, bool* world_readable,
                                        DWORD missing, SECURITY_INFORMATION information,
                                        const SID* owner, const SID* group, const ACL* dacl, const ACL* sacl) {
  capture::Check(!capture::sessions.at(engine).open_transaction,
                 "WFP refuses security changes inside a transaction");
  capture::Check(information == DACL_SECURITY_INFORMATION && !owner && !group && !sacl && dacl,
                 "only the DACL is replaced");
  ++capture::security_sets;
  if (capture::security_set_status != ERROR_SUCCESS) return capture::security_set_status;
  if (!present) return missing;
  SECURITY_DESCRIPTOR descriptor{};
  capture::Check(InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) &&
                 SetSecurityDescriptorDacl(&descriptor, TRUE, const_cast<ACL*>(dacl), FALSE),
                 "refreshed DACL is well formed");
  capture::Check(!capture::GrantsEveryoneRead(&descriptor), "refreshed DACL grants no read to every account");
  *world_readable = false;
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmProviderSetSecurityInfoByKey0(HANDLE engine, const GUID*, SECURITY_INFORMATION information,
                                                   const SID* owner, const SID* group, const ACL* dacl,
                                                   const ACL* sacl) {
  return FakeFwpmSecurityInfoByKey0(engine, capture::provider_present, &capture::provider_world_readable,
      static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND), information, owner, group, dacl, sacl);
}
DWORD WINAPI FakeFwpmSubLayerSetSecurityInfoByKey0(HANDLE engine, const GUID*, SECURITY_INFORMATION information,
                                                   const SID* owner, const SID* group, const ACL* dacl,
                                                   const ACL* sacl) {
  return FakeFwpmSecurityInfoByKey0(engine, capture::layer_present, &capture::layer_world_readable,
      static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND), information, owner, group, dacl, sacl);
}
DWORD WINAPI FakeFwpmEngineOpen0(const wchar_t*, UINT32, SEC_WINNT_AUTH_IDENTITY_W*,
                                const FWPM_SESSION0* session, HANDLE* out) {
  capture::Check(session == nullptr || session->flags == 0 || session->flags == FWPM_SESSION_FLAG_DYNAMIC,
                 "persistent baseline and transient exceptions have separate lifetimes");
  if (capture::open_status != ERROR_SUCCESS) return capture::open_status;
  capture::last_open_lock_wait_ms = session ? session->txnWaitTimeoutInMSec : 0;
  capture::last_open_dynamic = session && (session->flags & FWPM_SESSION_FLAG_DYNAMIC);
  *out = reinterpret_cast<HANDLE>(++capture::next_handle);
  capture::sessions[*out] = {};
  capture::sessions[*out].dynamic = session && (session->flags & FWPM_SESSION_FLAG_DYNAMIC);
  capture::events.emplace_back("open");
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmEngineClose0(HANDLE engine) {
  for (auto it = capture::active_filters.begin(); it != capture::active_filters.end();) {
    if (it->second.dynamic_owner == engine) it = capture::active_filters.erase(it);
    else ++it;
  }
  capture::Check(capture::sessions.erase(engine) == 1, "known WFP session closed once");
  capture::lost_sessions.erase(engine);
  capture::events.emplace_back("close");
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmTransactionBegin0(HANDLE engine, UINT32) {
  if (capture::Lost(engine)) return RPC_X_SS_CONTEXT_MISMATCH;
  ++capture::transactions;
  auto& session = capture::sessions.at(engine);
  session.filters.clear(); session.deleted.clear();
  session.add_provider = session.add_layer = session.remove_provider = false;
  session.open_transaction = true;
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmTransactionCommit0(HANDLE engine) {
  capture::events.emplace_back("commit");
  capture::sessions.at(engine).open_transaction = false;
  if (capture::fail_commit || capture::fail_commit_after == 0) return ERROR_ACCESS_DENIED;
  if (capture::fail_commit_after > 0) --capture::fail_commit_after;
  auto& session = capture::sessions.at(engine);
  // A dynamic session may delete filters of its own earlier transactions.
  for (const auto& filter : session.filters) capture::active_filters[filter.id] = filter;
  for (const auto id : session.deleted) capture::active_filters.erase(id);
  if (session.remove_provider) capture::provider_present = capture::layer_present = false;
  if (session.add_provider) { capture::provider_present = true; capture::disabled_provider = false; }
  if (session.add_layer) capture::layer_present = true;
  session.committed = true;
  if (capture::after_commit) capture::after_commit();
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmTransactionAbort0(HANDLE engine) {
  auto& session = capture::sessions.at(engine);
  session.filters.clear(); session.deleted.clear();
  session.add_provider = session.add_layer = session.remove_provider = false;
  session.open_transaction = false;
  capture::events.emplace_back("abort");
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmSubLayerAdd0(HANDLE engine, const FWPM_SUBLAYER0* layer, PSECURITY_DESCRIPTOR security) {
  capture::Check(security && (layer->flags & FWPM_SUBLAYER_FLAG_PERSISTENT), "persistent sublayer ACL supplied");
  capture::CheckManagementAcl(security);
  capture::Check(!capture::GrantsEveryoneRead(security), "the sublayer is not readable by every account");
  capture::Check(std::wstring(layer->displayData.description) == L"Network leak protection",
                 "AUDIT8516-386 Windows shows the description of the sublayer as it is written");
  if (capture::layer_present && !capture::sessions.at(engine).remove_provider) return static_cast<DWORD>(FWP_E_ALREADY_EXISTS);
  capture::sessions.at(engine).add_layer = true;
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmProviderAdd0(HANDLE engine, const FWPM_PROVIDER0* provider, PSECURITY_DESCRIPTOR security) {
  capture::Check(security && (provider->flags & FWPM_PROVIDER_FLAG_PERSISTENT), "persistent provider ACL supplied");
  capture::CheckManagementAcl(security);
  capture::Check(!capture::GrantsEveryoneRead(security), "the provider is not readable by every account");
  capture::Check(std::wstring(provider->displayData.name) == L"FuzeVPN - persistent protection",
                 "AUDIT8516-386 Windows shows the name of the provider as it is written");
  if (capture::provider_present && !capture::sessions.at(engine).remove_provider) return static_cast<DWORD>(FWP_E_ALREADY_EXISTS);
  capture::sessions.at(engine).add_provider = true;
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmProviderDeleteByKey0(HANDLE engine, const GUID*) {
  if (capture::split_sublayer_in_use && capture::provider_present) return static_cast<DWORD>(FWP_E_IN_USE);
  capture::sessions.at(engine).remove_provider = true;
  return capture::provider_present ? ERROR_SUCCESS : static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
}
DWORD WINAPI FakeFwpmProviderGetByKey0(HANDLE engine, const GUID*, FWPM_PROVIDER0** result) {
  if (capture::Lost(engine)) return RPC_X_SS_CONTEXT_MISMATCH;
  if (!capture::provider_present) return static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
  *result = new FWPM_PROVIDER0{};
  (*result)->flags = FWPM_PROVIDER_FLAG_PERSISTENT | (capture::disabled_provider ? FWPM_PROVIDER_FLAG_DISABLED : 0);
  capture::provider_queries.insert(*result);
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmSubLayerDeleteByKey0(HANDLE, const GUID*) {
  ++capture::sublayer_delete_calls;
  if (capture::split_sublayer_in_use && capture::layer_present) return static_cast<DWORD>(FWP_E_IN_USE);
  return capture::layer_present ? ERROR_SUCCESS : static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND);
}
DWORD WINAPI FakeFwpmFilterDeleteById0(HANDLE engine, UINT64 id) {
  const auto owner = capture::active_filters.at(id).dynamic_owner;
  capture::Check(owner == nullptr || owner == engine, "another session cannot delete a dynamic exception");
  if (capture::refuse_filter_delete) return ERROR_ACCESS_DENIED;
  capture::sessions.at(engine).deleted.push_back(id);
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmGetAppIdFromFileName0(PCWSTR path, FWP_BYTE_BLOB** out) {
  if (capture::absent_executables.count(std::filesystem::path(path).filename().wstring()))
    return ERROR_FILE_NOT_FOUND;  // as Windows for a missing file
  const auto bytes = (wcslen(path) + 1) * sizeof(wchar_t);
  auto* blob = new FWP_BYTE_BLOB{};
  blob->size = static_cast<UINT32>(bytes);
  blob->data = new UINT8[bytes];
  std::memcpy(blob->data, path, bytes);
  *out = blob;
  return ERROR_SUCCESS;
}
void WINAPI FakeFwpmFreeMemory0(void** memory) {
  if (capture::provider_queries.erase(*memory)) {
    delete static_cast<FWPM_PROVIDER0*>(*memory); *memory = nullptr; return;
  }
  if (capture::enum_allocations.erase(*memory)) {
    delete[] static_cast<FWPM_FILTER0**>(*memory); *memory = nullptr; return;
  }
  if (capture::filter_queries.erase(*memory) != 0) {
    capture::query_allocations.erase(*memory);
    *memory = nullptr;
    return;
  }
  auto* blob = static_cast<FWP_BYTE_BLOB*>(*memory);
  delete[] blob->data; delete blob; *memory = nullptr;
}
constexpr std::wstring_view kPrintableAscii =
    L" !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
    L"abcdefghijklmnopqrstuvwxyz{|}~";
DWORD WINAPI FakeFwpmFilterAdd0(HANDLE engine, const FWPM_FILTER0* filter,
                               PSECURITY_DESCRIPTOR security, UINT64* id) {
  capture::Check(security != nullptr, "each filter has an explicit management ACL");
  capture::CheckManagementAcl(security);
  capture::Check(filter->displayData.name != nullptr &&
                     fuzevpn_maintenance_policy::FuzeName(filter->displayData.name),
                 "a repair recognizes each filter by the start of its name");
  capture::Check(filter->displayData.name != nullptr &&
                     std::wstring_view(filter->displayData.name)
                             .find_first_not_of(kPrintableAscii) == std::wstring_view::npos,
                 "AUDIT8516-386 Windows tools can show the name of each filter");
  if (capture::fail_filter_after == 0) return ERROR_ACCESS_DENIED;
  if (capture::fail_filter_after > 0) --capture::fail_filter_after;
  if (capture::refuse_boot_forwarding && (filter->flags & FWPM_FILTER_FLAG_BOOTTIME) &&
      (filter->layerKey == FWPM_LAYER_IPFORWARD_V4 || filter->layerKey == FWPM_LAYER_IPFORWARD_V6))
    return static_cast<DWORD>(FWP_E_INVALID_FLAGS);
  int weight = -1;
  if (filter->weight.type == FWP_UINT8) weight = static_cast<int>(filter->weight.uint8);
  if (filter->weight.type == FWP_UINT64) {
    capture::Check(*filter->weight.uint64 == (std::numeric_limits<UINT64>::max)(),
                   "only maximum explicit filter weight is modelled");
    weight = 16;
  }
  capture::Filter copy{filter->layerKey, filter->action.type, weight, {}};
  copy.id = ++capture::next_filter_id;
  copy.flags = filter->flags;
  copy.key = filter->filterKey;
  copy.provider = *filter->providerKey;
  copy.sublayer = filter->subLayerKey;
  copy.world_readable = capture::GrantsEveryoneRead(security);
  if (filter->providerData.size) copy.metadata.assign(filter->providerData.data,
      filter->providerData.data + filter->providerData.size);
  const bool dynamic = capture::sessions.at(engine).dynamic;
  capture::Check(dynamic != ((filter->flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME)) != 0) &&
        ((filter->flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME)) !=
          (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME)),
                 "only runtime exceptions are dynamic; all baseline filters persist");
  if (dynamic) copy.dynamic_owner = engine;
  for (UINT32 i = 0; i < filter->numFilterConditions; ++i) {
    const auto& source = filter->filterCondition[i];
    const auto& value = source.conditionValue;
    capture::Condition condition{source.fieldKey, source.matchType, value.type};
    if (value.type == FWP_UINT8) condition.integer = value.uint8;
    else if (value.type == FWP_UINT16) condition.integer = value.uint16;
    else if (value.type == FWP_UINT32) condition.integer = value.uint32;
    else if (value.type == FWP_UINT64) condition.integer = *value.uint64;
    else if (value.type == FWP_BYTE_BLOB_TYPE)
      condition.app = reinterpret_cast<wchar_t*>(value.byteBlob->data);
    else if (value.type == FWP_BYTE_ARRAY16_TYPE)
      std::copy_n(value.byteArray16->byteArray16, 16, condition.address.begin());
    else if (value.type == FWP_V6_ADDR_MASK) {
      std::copy_n(value.v6AddrMask->addr, 16, condition.address.begin());
      condition.prefix = value.v6AddrMask->prefixLength;
    } else if (value.type == FWP_V4_ADDR_MASK) {
      // Host byte order, as WFP defines FWP_V4_ADDR_AND_MASK.
      const UINT32 address = value.v4AddrMask->addr, mask = value.v4AddrMask->mask;
      for (unsigned byte = 0; byte < 4; ++byte)
        condition.address[byte] = static_cast<UINT8>(address >> (24 - 8 * byte));
      UINT8 bits = 0;
      for (UINT32 rest = mask; rest & 0x80000000u; rest <<= 1) ++bits;
      capture::Check(mask == (bits ? ~UINT32(0) << (32 - bits) : 0u) && (address & ~mask) == 0,
                     "IPv4 address conditions use a contiguous mask and a canonical network");
      condition.prefix = bits;
    } else if (value.type == FWP_SECURITY_DESCRIPTOR_TYPE) {
      condition.accounts = capture::MatchedAccounts(value.sd);
    } else capture::Check(false, "unhandled condition type in test");
    copy.conditions.push_back(condition);
  }
  capture::sessions.at(engine).filters.push_back(copy);
  if (id) *id = copy.id;
  return ERROR_SUCCESS;
}
std::unique_ptr<capture::QueryAllocation> CopyQuery(const capture::Filter& source) {
  auto allocation = std::make_unique<capture::QueryAllocation>();
  allocation->filter.filterId = source.id;
  allocation->filter.filterKey = source.key;
  allocation->filter.flags = source.flags;
  allocation->filter.layerKey = source.layer;
  allocation->filter.subLayerKey = source.sublayer;
  allocation->provider = source.provider;
  allocation->filter.providerKey = &allocation->provider;
  allocation->metadata = source.metadata;
  allocation->filter.providerData = {static_cast<UINT32>(allocation->metadata.size()), allocation->metadata.data()};
  return allocation;
}
DWORD WINAPI FakeFwpmFilterGetById0(HANDLE engine, UINT64 id, FWPM_FILTER0** filter) {
  if (capture::before_query) {
    const auto callback = std::move(capture::before_query);
    capture::before_query = {};
    callback();
  }
  if (capture::missing_filter)
    return static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND);
  const auto found = capture::sessions.find(engine);
  if (found == capture::sessions.end()) return ERROR_INVALID_HANDLE;
  if (capture::Lost(engine)) return RPC_X_SS_CONTEXT_MISMATCH;
  const auto active = capture::active_filters.find(id);
  if (active == capture::active_filters.end()) return static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND);
  auto allocation = CopyQuery(active->second);
  if (capture::disabled_filter) allocation->filter.flags |= FWPM_FILTER_FLAG_DISABLED;
  *filter = &allocation->filter;
  capture::query_allocations[*filter] = std::move(allocation);
  capture::filter_queries.insert(*filter);
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmFilterGetByKey0(HANDLE engine, const GUID* key, FWPM_FILTER0** filter) {
  if (capture::key_read_status != ERROR_SUCCESS) return capture::key_read_status;
  for (const auto& [id, value] : capture::active_filters)
    if (IsEqualGUID(value.key, *key)) return FakeFwpmFilterGetById0(engine, id, filter);
  return static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND);
}
DWORD WINAPI FakeFwpmFilterCreateEnumHandle0(HANDLE engine, const FWPM_FILTER_ENUM_TEMPLATE0* specification, HANDLE* handle) {
  // Match the real API: a non-null template with GUID_NULL layer is invalid.
  if (specification && IsEqualGUID(specification->layerKey, GUID{}))
    return static_cast<DWORD>(FWP_E_LAYER_NOT_FOUND);
  if (specification && specification->providerKey &&
      !capture::provider_present && !capture::sessions.at(engine).add_provider)
    return static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
  *handle = reinterpret_cast<HANDLE>(++capture::next_handle);
  auto& state = capture::enumerations[*handle];
  for (const auto& [id, filter] : capture::active_filters)
    if ((!specification || !specification->providerKey || IsEqualGUID(filter.provider, *specification->providerKey)) &&
        std::find(capture::sessions.at(engine).deleted.begin(), capture::sessions.at(engine).deleted.end(), id) ==
            capture::sessions.at(engine).deleted.end()) state.first.push_back(id);
  return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmFilterDestroyEnumHandle0(HANDLE, HANDLE enumeration) {
  capture::enumerations.erase(enumeration); return ERROR_SUCCESS;
}
DWORD WINAPI FakeFwpmFilterEnum0(HANDLE, HANDLE enumeration, UINT32 requested, FWPM_FILTER0*** filters, UINT32* count) {
  if (capture::fail_enum_after == 0) return ERROR_ACCESS_DENIED;
  if (capture::fail_enum_after > 0) --capture::fail_enum_after;
  auto& [identifiers, offset] = capture::enumerations.at(enumeration);
  *count = static_cast<UINT32>((std::min)(size_t(requested), identifiers.size() - offset));
  if (!*count) { *filters = nullptr; return ERROR_SUCCESS; }
  *filters = new FWPM_FILTER0*[*count];
  auto& allocations = capture::enum_allocations[*filters];
  for (UINT32 i = 0; i < *count; ++i) {
    allocations.push_back(CopyQuery(capture::active_filters.at(identifiers[offset++])));
    (*filters)[i] = &allocations.back()->filter;
  }
  return ERROR_SUCCESS;
}

#define GetModuleFileNameW FakeGetModuleFileNameW
#define ConvertInterfaceLuidToIndex FakeConvertInterfaceLuidToIndex
#define GetIfEntry2 FakeGetIfEntry2
#define GetIfTable2 FakeGetIfTable2
#define GetIpForwardTable2 FakeGetIpForwardTable2
#define GetUnicastIpAddressTable FakeGetUnicastIpAddressTable
#define FreeMibTable FakeFreeMibTable
#define RegGetValueW FakeRegGetValueW
#define CreateThreadpoolTimer FakeCreateThreadpoolTimer
#define SetThreadpoolTimer FakeSetThreadpoolTimer
#define WaitForThreadpoolTimerCallbacks FakeWaitForThreadpoolTimerCallbacks
#define CloseThreadpoolTimer FakeCloseThreadpoolTimer
#define FwpmProviderSetSecurityInfoByKey0 FakeFwpmProviderSetSecurityInfoByKey0
#define FwpmSubLayerSetSecurityInfoByKey0 FakeFwpmSubLayerSetSecurityInfoByKey0
#define FwpmEngineOpen0 FakeFwpmEngineOpen0
#define FwpmEngineClose0 FakeFwpmEngineClose0
#define FwpmTransactionBegin0 FakeFwpmTransactionBegin0
#define FwpmTransactionCommit0 FakeFwpmTransactionCommit0
#define FwpmTransactionAbort0 FakeFwpmTransactionAbort0
#define FwpmSubLayerAdd0 FakeFwpmSubLayerAdd0
#define FwpmProviderAdd0 FakeFwpmProviderAdd0
#define FwpmProviderGetByKey0 FakeFwpmProviderGetByKey0
#define FwpmProviderDeleteByKey0 FakeFwpmProviderDeleteByKey0
#define FwpmSubLayerDeleteByKey0 FakeFwpmSubLayerDeleteByKey0
#define FwpmFilterDeleteById0 FakeFwpmFilterDeleteById0
#define FwpmFilterGetByKey0 FakeFwpmFilterGetByKey0
#define FwpmFilterCreateEnumHandle0 FakeFwpmFilterCreateEnumHandle0
#define FwpmFilterDestroyEnumHandle0 FakeFwpmFilterDestroyEnumHandle0
#define FwpmFilterEnum0 FakeFwpmFilterEnum0
#define FwpmGetAppIdFromFileName0 FakeFwpmGetAppIdFromFileName0
#define FwpmFreeMemory0 FakeFwpmFreeMemory0
#define FwpmFilterAdd0 FakeFwpmFilterAdd0
#define FwpmFilterGetById0 FakeFwpmFilterGetById0
#define WinVerifyTrust FakeWinVerifyTrust
#include "../runner/network_protection.cpp"

PTP_TIMER WINAPI FakeCreateThreadpoolTimer(PTP_TIMER_CALLBACK callback, PVOID, PTP_CALLBACK_ENVIRON) {
  if (callback == SplitAddressTick) {
    if (capture::split_timer_failures > 0) {
      --capture::split_timer_failures;
      return nullptr;
    }
    capture::Check(capture::split_timer_callback == nullptr, "the split address watch timer is created once");
    capture::split_timer_callback = callback;
    return reinterpret_cast<PTP_TIMER>(&capture::split_timer_object);
  }
  capture::Check(capture::timer_callback == nullptr, "the tunnel watch timer is created once");
  capture::timer_callback = callback;
  return reinterpret_cast<PTP_TIMER>(&capture::timer_object);
}
VOID WINAPI FakeSetThreadpoolTimer(PTP_TIMER timer, PFILETIME due, DWORD period, DWORD) {
  if (timer == reinterpret_cast<PTP_TIMER>(&capture::split_timer_object)) {
    capture::Check(due == nullptr || (period == 0 && static_cast<LONG>(due->dwHighDateTime) < 0),
                   "the split address watch settles with a relative one-shot delay");
    capture::split_timer_armed = due != nullptr;
    return;
  }
  capture::Check(timer == reinterpret_cast<PTP_TIMER>(&capture::timer_object), "known timer armed");
  capture::Check(due == nullptr || (period > 0 && period <= 5000 &&
                 static_cast<LONG>(due->dwHighDateTime) < 0), "relative, periodic and frequent tunnel checks");
  capture::timer_armed = due != nullptr;
}

namespace capture {
// The split tunnel driver, faked at its Windows boundary: the production
// controller (split_tunnel_driver.h) runs, and every driver call lands in
// `events` beside the WFP session calls.
struct SplitDriverFake {
  bool loaded = false;
  bool open = false;
  bool fail_reset = false;
  fuzevpn::split_tunnel_driver::State state = fuzevpn::split_tunnel_driver::State::none;
  GUID sublayer{};
  std::size_t configured = 0;
  fuzevpn::split_tunnel_driver::IpAddresses registered{};
  std::array<std::uint8_t, 4> internet_ipv4{192, 168, 1, 20};
  std::uint64_t tunnel_luid = 0;
  std::function<void()> changed;
  unsigned restart_marks = 0;
  // The filter a driver that could not be reset leaves in the sublayer.
  UINT64 held_filter = 0;
};
SplitDriverFake split_driver;

class FakeSplitTunnelDriverIo final : public fuzevpn::SplitTunnelDriverIo {
 public:
  bool Load(std::string*) override {
    split_driver.loaded = true;
    if (split_driver.state == fuzevpn::split_tunnel_driver::State::none)
      split_driver.state = fuzevpn::split_tunnel_driver::State::started;
    events.emplace_back("split_load");
    return true;
  }
  bool Unload() override {
    Check(split_driver.state == fuzevpn::split_tunnel_driver::State::started && !split_driver.open,
          "the split tunnel driver is only unloaded once reset and closed");
    split_driver.loaded = false;
    split_driver.state = fuzevpn::split_tunnel_driver::State::none;
    events.emplace_back("split_unload");
    return true;
  }
  bool Open(std::string*) override {
    Check(split_driver.loaded && !split_driver.open, "the device opens once loaded");
    split_driver.open = true;
    return true;
  }
  void Close() override { split_driver.open = false; }
  bool Control(DWORD code, const void* input, DWORD input_size, void* output, DWORD output_size) override {
    namespace driver = fuzevpn::split_tunnel_driver;
    Check(split_driver.open, "driver requests go through the open device");
    switch (code) {
      case driver::kGetState:
        Check(output && output_size == sizeof(std::uint64_t), "state read into a 64-bit value");
        *static_cast<std::uint64_t*>(output) = static_cast<std::uint64_t>(split_driver.state);
        return true;
      case driver::kInitialize: {
        Check(input_size == sizeof(driver::SublayerGuids), "initialization names the sublayers");
        const auto* guids = static_cast<const driver::SublayerGuids*>(input);
        Check(IsEqualGUID(guids->baseline, guids->dns), "one sublayer for baseline and DNS filters");
        split_driver.sublayer = guids->baseline;
        split_driver.state = driver::State::initialized;
        events.emplace_back("split_initialize");
        return true;
      }
      case driver::kRegisterProcesses:
        Check(split_driver.state == driver::State::initialized, "processes registered once initialized");
        split_driver.state = driver::State::ready;
        return true;
      case driver::kSetConfiguration: {
        Check(input_size > sizeof(driver::ListHeader), "a configuration is never empty");
        split_driver.configured = static_cast<std::size_t>(static_cast<const driver::ListHeader*>(input)->num_entries);
        events.emplace_back("split_configure");
        return true;
      }
      case driver::kClearConfiguration:
        split_driver.configured = 0;
        if (split_driver.state == driver::State::engaged) split_driver.state = driver::State::ready;
        events.emplace_back("split_clear");
        return true;
      case driver::kRegisterIpAddresses:
        Check(input_size == sizeof(driver::IpAddresses), "addresses use the driver layout");
        std::memcpy(&split_driver.registered, input, sizeof(driver::IpAddresses));
        split_driver.state = driver::TunnelActive(split_driver.registered) && split_driver.configured
            ? driver::State::engaged : driver::State::ready;
        events.emplace_back("split_addresses");
        return true;
      case driver::kReset:
        events.emplace_back("split_reset");
        if (split_driver.fail_reset) {
          split_driver.state = driver::State::zombie;
          split_sublayer_in_use = true;
          // Under the driver's own provider, on no layer the flows model.
          Filter held{};
          held.id = ++next_filter_id;
          held.weight = -2;
          held.provider.Data1 = 0x5eed0001;
          held.sublayer = split_driver.sublayer;
          active_filters[held.id] = held;
          split_driver.held_filter = held.id;
          return false;
        }
        split_driver.state = driver::State::started;
        split_driver.configured = 0;
        split_driver.registered = {};
        return true;
      default:
        Check(false, "unexpected split tunnel driver request");
        return false;
    }
  }
  bool Processes(std::vector<fuzevpn::split_tunnel_driver::ProcessRecord>* processes) override {
    processes->push_back({4, 0, 1, L"\\Device\\HarddiskVolume3\\Windows\\System32\\ntoskrnl.exe"});
    return true;
  }
  bool TunnelAddresses(std::uint64_t luid, fuzevpn::split_tunnel_driver::IpAddresses* addresses) override {
    split_driver.tunnel_luid = luid;
    addresses->tunnel_ipv4 = {10, 64, 0, 2};
    addresses->tunnel_ipv6 = {0xfd, 0x7d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    return true;
  }
  bool InternetAddresses(std::uint64_t, fuzevpn::split_tunnel_driver::IpAddresses* addresses) override {
    addresses->internet_ipv4 = split_driver.internet_ipv4;
    addresses->internet_ipv6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20};
    return true;
  }
  bool Watch(std::function<void()> changed) override {
    split_driver.changed = std::move(changed);
    return true;
  }
  Orphan UnloadOrphan() override { return Orphan::none; }
  void MarkRestartRequired() override { ++split_driver.restart_marks; }
};
}  // namespace capture

fuzevpn::SplitTunnelDriver& fuzevpn::SplitTunnelDriverForNetworkProtection() {
  static auto* driver = [] {
    auto* created = new SplitTunnelDriver(std::make_unique<capture::FakeSplitTunnelDriverIo>());
    created->SetSublayer(fuzevpn_network_persistence::kSublayer);
    return created;
  }();
  return *driver;
}

namespace capture {
const std::vector<std::string> kUserAccount{"S-1-5-21-123-456-789-1001", "S-1-5-32-545"};
const std::vector<std::string> kSystemAccount{"S-1-5-18", "S-1-5-32-544"};

// The fixed SID Windows gives to a service's name (NT SERVICE\<name>).
std::string ServiceSid(const wchar_t* name) {
  struct NativeString { USHORT length, maximum; const wchar_t* text; };
  using Create = LONG(NTAPI*)(NativeString*, PSID, PULONG);
  const auto create = reinterpret_cast<Create>(
      GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateServiceSid"));
  const auto bytes = static_cast<USHORT>(wcslen(name) * sizeof(wchar_t));
  NativeString native{bytes, bytes, name};
  BYTE sid[SECURITY_MAX_SID_SIZE]{};
  ULONG size = sizeof(sid);
  LPSTR text = nullptr;
  Check(create && create(&native, sid, &size) >= 0 && ConvertSidToStringSidA(sid, &text),
        "Windows derives the service SID");
  std::string result(text);
  LocalFree(text);
  return result;
}
// The accounts of a service hosted by svchost.exe under LocalService.
std::vector<std::string> ServiceAccount(const wchar_t* name) { return {"S-1-5-19", ServiceSid(name)}; }

struct Flow {
  GUID layer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
  std::wstring app = L"ordinary-app.exe";
  std::vector<std::string> accounts = kUserAccount;
  UINT64 luid = 11;
  UINT64 protocol = IPPROTO_UDP;
  UINT64 local_port = 12345;
  UINT64 remote_port = 53;
  std::array<UINT8, 16> local_address{}, remote_address{};
  bool loopback = false;
  // Forwarding layers: `luid` is the receiving interface, `forward_luid` the
  // sending one, local/remote_address the source/destination.
  UINT64 forward_luid = 0;
  UINT32 flags = 0;
  // ALE: the interface an inbound packet arrived on, or an outbound one
  // leaves through. Zero means `luid` (no weak-host routing).
  UINT64 arrival_luid = 0, nexthop_luid = 0;
};
bool AddressMatches(const std::array<UINT8, 16>& address, const Condition& condition) {
  if (condition.match == FWP_MATCH_LESS) return address < condition.address;
  if (condition.match == FWP_MATCH_GREATER) return address > condition.address;
  for (unsigned bit = 0; bit < condition.prefix; ++bit) {
    const UINT8 mask = static_cast<UINT8>(0x80 >> (bit % 8));
    if ((address[bit / 8] & mask) != (condition.address[bit / 8] & mask)) return false;
  }
  return true;
}
bool Permitted(const Flow& flow) {
  // This models only our own sublayer's priority and conditions. It does not
  // claim to emulate Windows packet classification or other providers.
    // Highest weight range first; automatic weights (range 0) last.
    for (int weight = 16; weight >= -1; --weight) {
      for (const auto& [id, filter] : active_filters) {
        (void)id;
        if (filter.weight != weight || filter.layer != flow.layer) continue;
        // Boot-time filters stop applying once BFE runs (it loads the
        // persistent policy instead); flows here model a running system.
        if (filter.flags & FWPM_FILTER_FLAG_BOOTTIME) continue;
        // WFP ORs conditions sharing a field and ANDs the fields.
        std::map<std::string, bool> fields;
        for (const auto& c : filter.conditions) {
          bool matches = true;
          if (c.field == FWPM_CONDITION_ALE_APP_ID) matches &= c.app == flow.app;
          else if (c.field == FWPM_CONDITION_ALE_USER_ID)
            matches &= c.match == FWP_MATCH_EQUAL &&
                std::any_of(flow.accounts.begin(), flow.accounts.end(), [&](const std::string& account) {
                  return std::find(c.accounts.begin(), c.accounts.end(), account) != c.accounts.end();
                });
          else if (c.field == FWPM_CONDITION_IP_LOCAL_INTERFACE) matches &= c.integer == flow.luid;
          else if (c.field == FWPM_CONDITION_IP_PROTOCOL) matches &= c.integer == flow.protocol;
          else if (c.field == FWPM_CONDITION_IP_REMOTE_PORT) matches &= c.integer == flow.remote_port;
          else if (c.field == FWPM_CONDITION_IP_LOCAL_PORT) matches &= c.integer == flow.local_port;
          else if (c.field == FWPM_CONDITION_IP_REMOTE_ADDRESS) matches &= AddressMatches(flow.remote_address, c);
          else if (c.field == FWPM_CONDITION_IP_LOCAL_ADDRESS) matches &= AddressMatches(flow.local_address, c);
          else if (c.field == FWPM_CONDITION_IP_FORWARD_INTERFACE) matches &= c.integer == flow.forward_luid;
          else if (c.field == FWPM_CONDITION_IP_ARRIVAL_INTERFACE)
            matches &= c.integer == (flow.arrival_luid ? flow.arrival_luid : flow.luid);
          else if (c.field == FWPM_CONDITION_IP_NEXTHOP_INTERFACE)
            matches &= c.integer == (flow.nexthop_luid ? flow.nexthop_luid : flow.luid);
          else if (c.field == FWPM_CONDITION_IP_SOURCE_ADDRESS) matches &= AddressMatches(flow.local_address, c);
          else if (c.field == FWPM_CONDITION_IP_DESTINATION_ADDRESS)
            matches &= AddressMatches(flow.remote_address, c);
          else if (c.field == FWPM_CONDITION_FLAGS) {
            const UINT64 flags = flow.flags | (flow.loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0u);
            matches &= c.match == FWP_MATCH_FLAGS_NONE_SET && (flags & c.integer) == 0;
          }
          else Check(false, "unhandled condition field in test");
          const std::string key(reinterpret_cast<const char*>(&c.field), sizeof(GUID));
          fields[key] = fields[key] || matches;
        }
        const bool matches = std::all_of(fields.begin(), fields.end(),
                                         [](const auto& field) { return field.second; });
        if (matches) {
          if (filter.action == FWP_ACTION_BLOCK) return false;
          return true;
        }
      }
    }
  return true;
}
void ControlTrafficAndDns() {
  wchar_t directory[MAX_PATH]{};
  GetSystemDirectoryW(directory, MAX_PATH);
  Flow flow;
  flow.app = std::wstring(directory) + L"\\svchost.exe";
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    flow.layer = layer;
    for (auto protocol : {IPPROTO_TCP, IPPROTO_UDP}) {
      flow.protocol = protocol;
      for (auto port : {53, 853}) {
        flow.remote_port = port;
        Check(!Permitted(flow), "shared DNS service cannot cross physical interface");
      }
    }
  }
  flow.accounts = ServiceAccount(L"Dhcp");
  flow.layer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
  flow.protocol = IPPROTO_UDP; flow.local_port = 68; flow.remote_port = 67;
  Check(Permitted(flow), "system DHCPv4 client permitted");
  flow.layer = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
  Check(Permitted(flow), "system DHCPv4 reply permitted");
  flow.local_port = 12345;
  Check(!Permitted(flow), "arbitrary UDP to DHCP server port rejected");
  flow.local_port = 68; flow.app = L"ordinary-app.exe";
  Check(!Permitted(flow), "another executable cannot use DHCP exception");
  flow.app = std::wstring(directory) + L"\\svchost.exe";
  flow.layer = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
  flow.local_port = 546; flow.remote_port = 547;
  flow.local_address[0] = 0xfe; flow.local_address[1] = 0x80;
  flow.remote_address[0] = 0xff; flow.remote_address[1] = 2;
  flow.remote_address[13] = 1; flow.remote_address[15] = 2;
  Check(Permitted(flow), "system DHCPv6 link-local discovery permitted");
  flow.remote_address[0] = 0x20;
  Check(!Permitted(flow), "DHCPv6 exception cannot contact global destination");
  flow.remote_address = {}; flow.remote_address[0] = 0xfe; flow.remote_address[1] = 0x80;
  Check(Permitted(flow), "DHCPv6 unicast renewal permitted");
  flow.layer = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
  Check(Permitted(flow), "DHCPv6 link-local reply permitted");
  flow.app = L"System"; flow.protocol = IPPROTO_ICMPV6; flow.remote_port = 0;
  flow.local_port = 134;
  Check(Permitted(flow), "link-local router advertisement permitted");
  flow.remote_address[0] = 0x20;
  Check(!Permitted(flow), "off-link router advertisement rejected");
  for (auto type : {135, 136}) {
    flow.local_port = type;
    Check(Permitted(flow), "neighbour discovery type/code permitted");
    flow.remote_port = 1;
    Check(!Permitted(flow), "wrong NDP code rejected");
    flow.remote_port = 0;
  }
  flow.local_port = 128;
  Check(!Permitted(flow), "general physical ICMPv6 echo remains blocked");
}

Flow To(const char* address, UINT16 port, UINT64 protocol = IPPROTO_TCP, bool inbound = false) {
  const auto prefix = fuzevpn::MakeIpPrefix(address);
  Flow flow;
  flow.layer = prefix.ipv6
      ? (inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V6)
      : (inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V4);
  flow.remote_address = prefix.bytes;
  flow.remote_port = port;
  flow.protocol = protocol;
  return flow;
}

NetworkProtectionOptions SplitOptions(bool kill_switch, const char* mode,
                                      std::vector<std::string> ranges, bool lan) {
  NetworkProtectionOptions options{kill_switch, true, true};
  Check(fuzevpn::DecodeSplitTunnelPolicy(mode, ranges, lan, &options.split) &&
        options.split.active(), "split-tunnel fixture is valid");
  return options;
}

bool SplitFiltersAreDynamic() {
  for (const auto& [id, filter] : active_filters) {
    (void)id;
    if ((filter.weight == 0xD || filter.weight == 0xE) && filter.dynamic_owner == nullptr) return false;
  }
  return true;
}

// Split-tunnel exceptions are modelled inside our own sublayer only. Routing,
// other providers and Windows classification are integration-test concerns.
void SplitTunnelPolicies() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "split fixture owner");

  // Exclusion with the kill switch: excluded ranges and the local network
  // bypass the block even while the tunnel is down; DNS never does.
  const auto exclude = SplitOptions(true, "exclude", {"203.0.113.0/24", "2001:db8::/32"}, true);
  Check(PrepareNetworkProtection(owner, exclude), "prepare exclusion policy");
  Check(SplitFiltersAreDynamic(), "split exceptions live only in the dynamic session");
  Check(Permitted(To("203.0.113.10", 443)), "excluded IPv4 range bypasses the kill switch while connecting");
  Check(Permitted(To("2001:db8::10", 443)), "excluded IPv6 range bypasses the mandatory IPv6 block");
  Check(!Permitted(To("198.51.100.1", 443)), "other destinations stay blocked");
  Check(!Permitted(To("2001:4860::1", 443)), "other IPv6 destinations stay blocked");
  for (const UINT16 port : {UINT16(53), UINT16(853)}) {
    Check(!Permitted(To("203.0.113.53", port, IPPROTO_UDP)), "DNS never leaves through an excluded range");
    Check(!Permitted(To("192.168.1.1", port, IPPROTO_TCP)), "DNS never leaves through the local network");
  }
  Check(Permitted(To("192.168.1.20", 445)) && Permitted(To("192.168.1.20", 50000, IPPROTO_TCP, true)),
        "local network reachable in both directions");
  Check(Permitted(To("224.0.0.251", 5353, IPPROTO_UDP)) && Permitted(To("fe80::1", 5353, IPPROTO_UDP)),
        "link-local discovery allowed with the local network");
  Check(!Permitted(To("100.64.0.1", 443)), "carrier-grade NAT is not treated as local");
  Check(PromoteNetworkProtection(owner, 42, exclude), "promote exclusion policy");
  Flow tunnel = To("10.64.0.1", 53, IPPROTO_UDP);
  tunnel.luid = 42;
  Check(Permitted(tunnel), "VPN DNS over the tunnel outranks the split DNS block");
  Check(Permitted(To("203.0.113.10", 443)) && !Permitted(To("198.51.100.1", 443)),
        "exclusion unchanged once the tunnel is up");
  const auto other = SplitOptions(true, "exclude", {"203.0.113.0/25"}, true);
  Check(!PromoteNetworkProtection(owner, 43, other), "promotion requires the prepared split policy");
  CloseEngine(&engine_handle); CloseEngine(&transient_engine_handle); protection_lifecycle.Clear();
  Check(!Permitted(To("203.0.113.10", 443)) && !Permitted(To("192.168.1.20", 445)),
        "a crash drops split exceptions and leaves the fail-closed baseline");
  std::string restored;
  Check(RestoreNetworkProtection(&restored) && !Permitted(To("203.0.113.10", 443)),
        "restored persistent policy carries no split exception");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "exclusion fixture removed");

  // Inclusion with the kill switch: only listed ranges are protected.
  const auto include = SplitOptions(true, "include", {"198.51.100.0/24", "2001:db8::/32"}, false);
  Check(PrepareNetworkProtection(owner, include), "prepare inclusion policy");
  Check(SplitFiltersAreDynamic(), "inclusion exceptions live only in the dynamic session");
  Check(!Permitted(To("198.51.100.10", 443)) && !Permitted(To("2001:db8::1", 443)),
        "included ranges stay blocked while the tunnel is down");
  Check(Permitted(To("203.0.113.10", 443)) && Permitted(To("2001:4860::1", 443)),
        "other destinations use the physical network");
  Check(!Permitted(To("203.0.113.53", 53, IPPROTO_UDP)), "DNS stays in the VPN in inclusion mode");
  Check(PromoteNetworkProtection(owner, 42, include), "promote inclusion policy");
  Flow included = To("198.51.100.10", 443);
  included.luid = 42;
  Check(Permitted(included), "included range permitted over the tunnel interface");
  Check(!Permitted(To("198.51.100.10", 443)), "included range never leaves outside the tunnel");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "inclusion fixture removed");

  // Without the kill switch, exclusions override WebRTC/IPv6 protections but
  // DNS protection still keeps resolution in the tunnel.
  const auto selective = SplitOptions(false, "exclude", {"203.0.113.0/24", "2001:db8::/32"}, false);
  Check(PrepareNetworkProtection(owner, selective) && sessions.empty(),
        "preparation remains a no-op without the kill switch");
  Check(PromoteNetworkProtection(owner, 42, selective), "promote selective exclusion");
  Check(Permitted(To("203.0.113.10", 3478, IPPROTO_UDP)), "excluded UDP bypasses WebRTC protection");
  Check(!Permitted(To("198.51.100.1", 3478, IPPROTO_UDP)), "WebRTC protection still applies elsewhere");
  Check(Permitted(To("2001:db8::10", 443)) && !Permitted(To("2001:4860::1", 443)),
        "only excluded IPv6 escapes the mandatory IPv6 block");
  Check(!Permitted(To("203.0.113.53", 53, IPPROTO_UDP)), "DNS protection covers excluded ranges");
  // Local network access switched off blocks it even without the kill switch,
  // whose absence otherwise leaves on-link routes reachable.
  Check(!Permitted(To("192.168.1.20", 445)) && !Permitted(To("192.168.1.20", 50000, IPPROTO_TCP, true)),
        "local network blocked in both directions when its access is off");
  Check(!Permitted(To("224.0.0.251", 5353, IPPROTO_UDP)) && !Permitted(To("fe80::1", 5353, IPPROTO_UDP)),
        "local discovery blocked when local network access is off");
  Check(Permitted(tunnel), "VPN DNS in a private range still reaches the tunnel");
  Flow dhcp = To("255.255.255.255", 67, IPPROTO_UDP);
  wchar_t system_directory[MAX_PATH]{};
  GetSystemDirectoryW(system_directory, MAX_PATH);
  dhcp.app = std::wstring(system_directory) + L"\\svchost.exe";
  dhcp.accounts = ServiceAccount(L"Dhcp");
  dhcp.local_port = 68;
  Check(Permitted(dhcp), "DHCP broadcast outranks the local network block");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "selective fixture removed");

  // A local range the user excluded explicitly stays reachable; local
  // network access switched on opens the rest, kill switch or not.
  const auto printer = SplitOptions(false, "exclude", {"192.168.1.0/24"}, false);
  Check(PromoteNetworkProtection(owner, 42, printer), "promote explicit local exclusion");
  Check(Permitted(To("192.168.1.20", 445)) && !Permitted(To("192.168.2.20", 445)),
        "an explicitly excluded local range survives the local network block");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "explicit local fixture removed");
  const auto lan_open = SplitOptions(false, "exclude", {"203.0.113.0/24"}, true);
  Check(PromoteNetworkProtection(owner, 42, lan_open), "promote open local network");
  Check(Permitted(To("192.168.1.20", 445)) && Permitted(To("224.0.0.251", 5353, IPPROTO_UDP)),
        "local network reachable when its access is on");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "open local network fixture removed");

  // Even with every selective protection off, split tunneling keeps DNS in
  // the VPN: WireGuard's own firewall is never armed without a /0.
  auto unprotected = SplitOptions(false, "include", {"198.51.100.0/24"}, false);
  unprotected.dns_protection = false;
  unprotected.web_rtc_protection = false;
  Check(PromoteNetworkProtection(owner, 42, unprotected), "promote unprotected inclusion");
  Check(!Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) && !Permitted(To("192.0.2.53", 853)),
        "split DNS block applies without kill switch or DNS protection");
  Check(Permitted(To("203.0.113.10", 443)), "non-included traffic uses the physical network");
  Flow self = To("198.51.100.20", 445);
  self.loopback = true;
  Check(Permitted(self), "the machine's own included address stays reachable over loopback");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "unprotected fixture removed");
}

// Excluded applications (split_tunnel_driver.h). The driver engages once
// FuzeVPN's sublayer holds the policy, follows the tunnel and the physical
// network, and is reset before FuzeVPN removes the sublayer. A driver that
// cannot be reset keeps the sublayer in use until Windows restarts: the
// removal of FuzeVPN's own filters then still succeeds.
NetworkProtectionOptions AppOptions(bool kill_switch) {
  NetworkProtectionOptions options{kill_switch, true, true};
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, {}, false, {L"C:\\Games\\game.exe"}, &options.split) &&
        options.split.active(), "excluded application fixture is valid");
  options.split.app_devices = {L"\\Device\\HarddiskVolume3\\Games\\game.exe"};
  return options;
}

std::size_t EventIndex(const std::string& name) {
  return static_cast<std::size_t>(std::find(events.begin(), events.end(), name) - events.begin());
}

void SplitTunnelApps() {
  namespace driver = fuzevpn::split_tunnel_driver;
  const auto owner = NetworkProtectionOwner::wire_guard;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "application fixture owner");
  const auto guarded = AppOptions(true);
  using Apps = fuzevpn::SplitAppsState;
  split_timer_failures = 3;
  Check(PrepareNetworkProtection(owner, guarded) && !split_driver.loaded &&
        GetSplitTunnelAppsState() == Apps::unavailable && split_timer_failures == 1,
        "failure to create the timer is reported after one retry");

  events.clear();
  Check(PrepareNetworkProtection(owner, guarded), "prepare with an excluded application");
  Check(split_driver.state == driver::State::engaged && split_driver.configured == 1 &&
        IsEqualGUID(split_driver.sublayer, fuzevpn_network_persistence::kSublayer),
        "a kill-switch preparation engages the driver in FuzeVPN's sublayer");
  Check(split_driver.registered.tunnel_ipv4 == driver::kPreparedTunnelIpv4 &&
        split_driver.registered.internet_ipv4 == split_driver.internet_ipv4,
        "a stand-in tunnel address engages the driver before the tunnel exists");
  Check(EventIndex("commit") < EventIndex("split_load"),
        "the driver engages only once FuzeVPN's policy is committed");
  Check(GetSplitTunnelAppsState() == Apps::applied, "the exclusion is applied");
  {
    // A listed application that could not be resolved stays in the tunnel,
    // and the reply says so, while the others are excluded.
    auto partial = guarded;
    partial.split.apps_incomplete = true;
    Check(PrepareNetworkProtection(owner, partial) && GetSplitTunnelAppsState() == Apps::partial &&
          split_driver.state == driver::State::engaged,
          "an unresolved application is reported while the others stay excluded");
    Check(PrepareNetworkProtection(owner, guarded) && GetSplitTunnelAppsState() == Apps::applied,
          "the next attempt starts without the notice");
  }
  Check(!Permitted(To("198.51.100.1", 443)), "FuzeVPN's own block is unchanged for other applications");

  events.clear();
  Check(PromoteNetworkProtection(owner, 42, guarded), "promote with an excluded application");
  Check(split_driver.tunnel_luid == 42 && split_driver.registered.tunnel_ipv4 == std::array<std::uint8_t, 4>{10, 64, 0, 2} &&
        split_driver.registered.tunnel_ipv6[0] == 0xfd,
        "the driver follows the tunnel's addresses");
  Check(EventIndex("split_load") == events.size() && EventIndex("split_configure") == events.size() &&
        EventIndex("split_addresses") < events.size(),
        "the held driver is neither reloaded nor reconfigured, only given the tunnel");

  Check(static_cast<bool>(split_driver.changed), "the driver watches the physical network");
  split_driver.internet_ipv4 = {192, 168, 50, 7};
  split_driver.changed();
  Check(split_timer_armed && split_timer_callback != nullptr, "an address change arms a settle delay");
  split_timer_callback(nullptr, nullptr, reinterpret_cast<PTP_TIMER>(&split_timer_object));
  Check(split_driver.registered.internet_ipv4 == split_driver.internet_ipv4 &&
        split_driver.state == driver::State::engaged,
        "the new physical address is registered");

  events.clear();
  Check(DisableNetworkProtection(owner) && sessions.empty() && !layer_present && !provider_present,
        "application fixture removed");
  Check(!split_driver.loaded && !split_driver.open && !split_driver.changed,
        "the driver is reset, closed and unloaded, and no longer watches the network");
  Check(EventIndex("split_reset") < EventIndex("commit") && EventIndex("split_unload") < EventIndex("commit"),
        "the driver leaves FuzeVPN's sublayer before FuzeVPN removes it");

  // Without the kill switch the excluded application has nothing to bypass
  // until the tunnel exists.
  const auto selective = AppOptions(false);
  Check(PrepareNetworkProtection(owner, selective) && !split_driver.loaded,
        "nothing is loaded for a connection prepared without the kill switch");
  Check(PromoteNetworkProtection(owner, 42, selective) && split_driver.state == driver::State::engaged &&
        split_driver.tunnel_luid == 42, "the tunnel engages the driver");
  Check(DisableNetworkProtection(owner) && sessions.empty() && !split_driver.loaded,
        "selective application fixture removed");

  // AUDIT: two synthetic changes between prepare and promotion.
  auto partial = guarded;
  partial.split.apps.push_back(L"C:\\Games\\other.exe");
  partial.split.apps_incomplete = true;
  auto complete = partial;
  complete.split.apps_incomplete = false;
  complete.split.app_devices.push_back(L"\\Device\\HarddiskVolume3\\Games\\other.exe");
  Check(PrepareNetworkProtection(owner, partial) && PromoteNetworkProtection(owner, 42, complete),
        "AUDIT: the second application becomes available");
  Check(split_driver.configured == 2 && split_driver.state == driver::State::engaged,
        "AUDIT: both applications are now excluded");
  Check(GetNetworkProtectionStatus(owner).apps == Apps::applied,
        "promotion replaces the partial preparation notice");
  Check(DisableNetworkProtection(owner), "AUDIT: remove the complete policy");

  auto v4 = guarded;
  v4.ipv4_only = true;
  const auto saved_ip = split_driver.internet_ipv4;
  split_driver.internet_ipv4 = {};
  Check(PrepareNetworkProtection(owner, v4) && PromoteNetworkProtection(owner, 42, v4),
        "AUDIT: tunnel can connect when the driver has no usable address");
  Check(split_driver.state == driver::State::ready, "AUDIT: driver is not engaged");
  Check(GetNetworkProtectionStatus(owner).apps == Apps::unavailable, "an inactive driver is reported");
  split_driver.internet_ipv4 = saved_ip;
  split_driver.changed();
  split_timer_callback(nullptr, nullptr, reinterpret_cast<PTP_TIMER>(&split_timer_object));
  Check(GetNetworkProtectionStatus(owner).apps == Apps::applied, "address recovery clears the warning");
  Check(DisableNetworkProtection(owner), "remove the IPv4 policy");
  partial.split.app_devices.clear();
  Check(PrepareNetworkProtection(owner, partial) && GetSplitTunnelAppsState() == Apps::unavailable &&
        !split_driver.loaded, "no application resolved");
  Check(DisableNetworkProtection(owner) && GetSplitTunnelAppsState() == Apps::none, "clear the policy");

  // A reset that fails leaves the driver's filters in the sublayer until
  // Windows restarts (unloading it then would bug-check the machine).
  split_driver.fail_reset = true;
  Check(PrepareNetworkProtection(owner, guarded) && split_driver.state == driver::State::engaged,
        "prepare before the failed reset");
  events.clear();
  sublayer_delete_calls = 0;
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.size() == 1 &&
        active_filters.count(split_driver.held_filter) == 1,
        "FuzeVPN's own filters go even though the driver could not be reset");
  Check(sublayer_delete_calls == 0,
        "no doomed sublayer deletion is issued inside the transaction while the driver's filters show");
  Check(split_driver.state == driver::State::zombie && split_driver.loaded && split_driver.restart_marks == 1 &&
        layer_present && provider_present,
        "the sublayer and its provider stay for the driver until Windows restarts");
  events.clear();
  Check(PrepareNetworkProtection(owner, guarded) && GetSplitTunnelAppsState() == Apps::unknown &&
        EventIndex("split_load") == events.size(),
        "the kill switch still arms, without the exclusion, and the reply says so");
  Check(!Permitted(To("198.51.100.1", 443)), "the block holds while the exclusion is unavailable");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "unavailable application fixture removed");

  // After the restart nothing holds the sublayer any longer.
  split_sublayer_in_use = false;
  active_filters.erase(split_driver.held_filter);
  Check(fuzevpn_network_persistence::RemoveForMaintenance(true) == ERROR_SUCCESS && !layer_present &&
        !provider_present && sessions.empty(), "the leftover sublayer is removed once free");
}

struct PersistedRead {
  PersistedNetworkProtection state = PersistedNetworkProtection::unknown;
  NetworkProtectionOwner owner = NetworkProtectionOwner::wire_guard;
  bool kill_switch = false;
  std::string user = "untouched";
  bool amneziawg = false;
};
// The read as the unprivileged UI performs it when no runtime exists: this
// process may not manage WFP. `seed` holds the caller's values before the
// call, which only a `present` answer may overwrite. Whatever the answer, the
// read must leave no session behind, open no transaction and change no filter.
PersistedRead ReadPersistedAsUi(PersistedRead seed = {}) {
  const auto sessions_before = sessions.size();
  const auto filters_before = active_filters.size();
  const auto last_filter_before = next_filter_id;
  const auto transactions_before = transactions;
  const auto events_before = events.size();
  last_open_lock_wait_ms = 0;
  last_open_dynamic = true;
  can_manage = false;
  SetLastError(ERROR_SUCCESS);
  seed.state = ReadPersistedNetworkProtection(&seed.owner, &seed.kill_switch, &seed.user, &seed.amneziawg);
  const DWORD read_error = GetLastError();
  can_manage = true;
  Check(sessions.size() == sessions_before, "persisted read leaves no WFP session behind");
  Check(transactions == transactions_before && active_filters.size() == filters_before &&
        next_filter_id == last_filter_before,
        "persisted read opens no transaction and adds or removes no filter");
  if (open_status == ERROR_SUCCESS) {
    Check(events.size() == events_before + 2 && events[events_before] == "open" &&
          events[events_before + 1] == "close",
          "persisted read uses exactly one query session of its own and closes it");
    Check(last_open_lock_wait_ms > 0 && last_open_lock_wait_ms <= 5000 && !last_open_dynamic,
          "persisted read bounds the BFE lock wait on a plain, non-dynamic session");
  } else {
    Check(events.size() == events_before, "a refused engine leaves nothing to close");
  }
  Check(seed.state != PersistedNetworkProtection::unknown || read_error != ERROR_SUCCESS,
        "an unknown persisted read reports the Windows status of the failed step");
  SetLastError(read_error);
  return seed;
}
bool Untouched(const PersistedRead& read) {
  return read.owner == NetworkProtectionOwner::wire_guard && !read.kill_switch &&
         read.user == "untouched";
}
UINT64 IntentFilterId() {
  for (const auto& [id, filter] : active_filters)
    if (IsEqualGUID(filter.key, fuzevpn_network_persistence::kIntentFilter)) return id;
  Check(false, "the persistent intent filter exists");
  return 0;
}

std::wstring SystemService() {
  wchar_t directory[MAX_PATH]{};
  GetSystemDirectoryW(directory, MAX_PATH);
  return std::wstring(directory) + L"\\svchost.exe";
}

const wchar_t kEngine[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe";
const wchar_t kTunnelImage[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe";
const wchar_t kInstalledUi[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe";

// The engine and the WireGuard host only ever run as SYSTEM (or elevated);
// everything else here belongs to the user, unless the flow says otherwise.
Flow From(const wchar_t* app, Flow flow) {
  flow.app = app;
  if (flow.app == kEngine || flow.app == kTunnelImage) flow.accounts = kSystemAccount;
  return flow;
}
Flow As(const std::vector<std::string>& accounts, Flow flow) {
  flow.accounts = accounts;
  return flow;
}

// BFE restarts while this process lives on: every session is lost with its
// dynamic filters, and the persistent policy is loaded again.
void RestartFilteringEngine() {
  for (auto it = active_filters.begin(); it != active_filters.end();)
    it = it->second.dynamic_owner ? active_filters.erase(it) : std::next(it);
  for (const auto& [handle, session] : sessions) lost_sessions.insert(handle);
}

void SimulateCrash() {
  CloseEngine(&engine_handle);
  CloseEngine(&transient_engine_handle);
  protection_lifecycle.Clear();
  protection_intent = {};
}

bool AnyPersistentFilter() {
  return std::any_of(active_filters.begin(), active_filters.end(), [](const auto& entry) {
    return (entry.second.flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME)) != 0;
  });
}

// What 1.3.1 and earlier persisted without the kill switch: the intent and
// DNS/UDP blocks that outlived the dynamic tunnel exception.
void PlantLegacySelectivePolicy(const std::string& user) {
  fuzevpn_network_persistence::Intent intent;
  intent.wireguard = true;
  intent.kill_switch = false;
  intent.user = user;
  const auto persistent = [](GUID layer, FWP_ACTION_TYPE action, int weight,
                             std::vector<Condition> conditions) {
    Filter filter{layer, action, weight, std::move(conditions)};
    filter.id = ++next_filter_id;
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.provider = fuzevpn_network_persistence::kProvider;
    filter.sublayer = fuzevpn_network_persistence::kSublayer;
    return filter;
  };
  const Condition not_loopback{FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_NONE_SET, FWP_UINT32,
                               FWP_CONDITION_FLAG_IS_LOOPBACK};
  auto marker = persistent(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 15,
      {Condition{FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, 0, SystemService()},
       Condition{FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, FWP_UINT16, 68},
       Condition{FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, 67}});
  marker.key = fuzevpn_network_persistence::kIntentFilter;
  marker.metadata = fuzevpn_network_persistence::Encode(intent);
  active_filters[marker.id] = marker;
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4}) {
    for (const UINT64 port : {UINT64(53), UINT64(853)}) {
      const auto dns = persistent(layer, FWP_ACTION_BLOCK, -1,
          {not_loopback, Condition{FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, port}});
      active_filters[dns.id] = dns;
    }
    const auto udp = persistent(layer, FWP_ACTION_BLOCK, -1,
        {not_loopback, Condition{FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, IPPROTO_UDP}});
    active_filters[udp.id] = udp;
  }
  for (const GUID& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    const auto ipv6 = persistent(layer, FWP_ACTION_BLOCK, -1, {not_loopback});
    active_filters[ipv6.id] = ipv6;
  }
  provider_present = layer_present = true;
}

// A packet routed by this host (WSL2/Hyper-V/Docker NAT, connection sharing).
Flow Forwarded(const char* source, const char* destination, UINT64 arrival, UINT64 departure) {
  const auto from = fuzevpn::MakeIpPrefix(source);
  const auto to = fuzevpn::MakeIpPrefix(destination);
  Check(from.ipv6 == to.ipv6, "forwarded fixture uses one family");
  Flow flow;
  flow.layer = to.ipv6 ? FWPM_LAYER_IPFORWARD_V6 : FWPM_LAYER_IPFORWARD_V4;
  flow.app.clear();
  flow.local_address = from.bytes;
  flow.remote_address = to.bytes;
  flow.luid = arrival;
  flow.forward_luid = departure;
  return flow;
}

constexpr UINT64 kPhysical = 11, kVirtualSwitch = 77, kTunnel = 42;

// M1: forwarded traffic never takes the ALE layers. It is confined to the
// tunnel by the same persistent/dynamic structure as local traffic.
void ForwardedTraffic() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "forwarding fixture owner");
  const NetworkProtectionOptions guarded;
  const auto vm_out = Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kPhysical);
  const auto vm_in = Forwarded("198.51.100.1", "172.20.0.2", kPhysical, kVirtualSwitch);
  const auto vm6_out = Forwarded("fd00::2", "2001:4860::1", kVirtualSwitch, kPhysical);
  const auto shared = Forwarded("192.168.137.5", "198.51.100.1", 88, kPhysical);
  const auto vm_tunnel = Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kTunnel);
  const auto tunnel_vm = Forwarded("198.51.100.1", "172.20.0.2", kTunnel, kVirtualSwitch);
  Check(Permitted(vm_out) && Permitted(shared), "fixture starts with no policy");
  Check(PrepareNetworkProtection(owner, guarded), "prepare kill switch with forwarding blocks");
  Check(std::count_if(active_filters.begin(), active_filters.end(), [](const auto& entry) {
          return IsForwardLayer(entry.second.layer) && entry.second.action == FWP_ACTION_BLOCK &&
                 (entry.second.flags & FWPM_FILTER_FLAG_PERSISTENT) && entry.second.dynamic_owner == nullptr;
        }) == 2, "one persistent forwarding block per family");
  Check(!Permitted(vm_out) && !Permitted(vm_in) && !Permitted(vm6_out) && !Permitted(shared),
        "while connecting, VM, WSL2 and shared-connection traffic cannot leave with the real address");
  Flow pass_through = vm_out;
  pass_through.flags = FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU;
  Check(Permitted(pass_through), "weak-host pass-through is this host's own traffic, left to the ALE policy");
  Check(PromoteNetworkProtection(owner, kTunnel, guarded), "promote with forwarding exceptions");
  Check(Permitted(vm_tunnel) && Permitted(tunnel_vm), "forwarded traffic through the tunnel flows both ways");
  Check(!Permitted(vm_out) && !Permitted(vm_in) && !Permitted(vm6_out),
        "forwarded traffic steered off the tunnel stays blocked once connected");
  SimulateCrash();
  Check(!Permitted(vm_out) && !Permitted(vm_tunnel) && !Permitted(tunnel_vm),
        "a crash keeps forwarding blocked and drops the tunnel exception");
  std::string restored;
  Check(RestoreNetworkProtection(&restored) && !Permitted(vm_out) && !Permitted(vm_tunnel),
        "restored baseline still blocks forwarding");
  Check(DisableNetworkProtection(owner) && sessions.empty() && Permitted(vm_out),
        "Disconnect removes the forwarding blocks");

  // Split policy mirrored on the forwarding layers.
  const auto exclude = SplitOptions(true, "exclude", {"203.0.113.0/24"}, true);
  Check(PrepareNetworkProtection(owner, exclude) && PromoteNetworkProtection(owner, kTunnel, exclude),
        "promote forwarded exclusion");
  Check(Permitted(Forwarded("172.20.0.2", "203.0.113.10", kVirtualSwitch, kPhysical)) &&
        Permitted(Forwarded("203.0.113.10", "172.20.0.2", kPhysical, kVirtualSwitch)),
        "an excluded range is reachable from a VM, replies included");
  Check(Permitted(Forwarded("172.20.0.2", "192.168.1.20", kVirtualSwitch, kPhysical)),
        "local network access applies to forwarded traffic");
  Check(!Permitted(vm_out), "other forwarded destinations stay in the tunnel");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "forwarded exclusion removed");
  const auto include = SplitOptions(false, "include", {"198.51.100.0/24", "2001:db8::/32"}, false);
  Check(PromoteNetworkProtection(owner, kTunnel, include), "promote forwarded inclusion without kill switch");
  Check(!Permitted(vm_out) && Permitted(vm_tunnel), "an included range leaves a VM only through the tunnel");
  Check(!Permitted(Forwarded("fd00::2", "2001:db8::1", kVirtualSwitch, kPhysical)),
        "an included IPv6 range is never forwarded in clear");
  Check(Permitted(Forwarded("172.20.0.2", "203.0.113.10", kVirtualSwitch, kPhysical)),
        "non-included forwarded traffic uses the physical network, as for the host");
  Check(DisableNetworkProtection(owner) && sessions.empty() && Permitted(vm_out),
        "forwarded inclusion removed");

  // Boot-time forwarding blocks are extra coverage: a WFP that refuses them
  // still gets the complete persistent policy, and no failure is reported.
  const auto boot_forwarding = [] {
    return std::count_if(active_filters.begin(), active_filters.end(), [](const auto& entry) {
      return IsForwardLayer(entry.second.layer) && (entry.second.flags & FWPM_FILTER_FLAG_BOOTTIME);
    });
  };
  Check(PrepareNetworkProtection(owner, guarded) && boot_forwarding() == 2, "boot-time forwarding blocks added");
  Check(PromoteNetworkProtection(owner, kTunnel, guarded) && boot_forwarding() == 2 && Permitted(vm_tunnel) &&
        IsNetworkProtectionStateKnown(), "the boot-time blocks never apply while BFE runs");
  refuse_boot_forwarding = true;
  Check(PrepareNetworkProtection(owner, guarded) && boot_forwarding() == 0 && !Permitted(vm_out) &&
        IsNetworkProtectionStateKnown() && fuzevpn_network_failure::Read().status == 0,
        "a refused boot-time forwarding block neither fails nor weakens the policy");
  refuse_boot_forwarding = false;
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(),
        "boot-time forwarding fixture removed");
  const NetworkProtectionOptions off{false, true, true};
  Check(PromoteNetworkProtection(owner, kTunnel, off) && boot_forwarding() == 0,
        "without kill switch nothing persists, at boot time either");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "kill-switch-off forwarding fixture removed");
}

// M8/M10: without the kill switch nothing is persistent and nothing guards a
// connection attempt, but a promoted tunnel confines IPv4, IPv6 and forwarded
// traffic (TunnelVision: DHCP option 121, on-link routes) in the dynamic
// session only, which vanishes with the runtime.
void KillSwitchOffConfinement() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "kill-switch-off fixture owner");
  const NetworkProtectionOptions off{false, true, true};
  Check(PrepareNetworkProtection(owner, off) && sessions.empty() && active_filters.empty(),
        "no kill switch: a connection attempt installs nothing");
  Check(PromoteNetworkProtection(owner, kTunnel, off), "promote without kill switch");
  Check(!AnyPersistentFilter() && sessions.size() == 2, "without kill switch every filter is dynamic");
  Check(ReadPersistedAsUi().state == PersistedNetworkProtection::absent,
        "no intent persists that would outlive the tunnel");
  Check(IsNetworkProtectionStateKnown() && IsNetworkProtectionActive(owner) &&
        IsTunnelNetworkProtectionActive(owner) && ObserveNetworkProtection().known,
        "a dynamic-only policy is verified and observable");
  const auto status = GetNetworkProtectionStatus(owner);
  Check(status.active && !status.kill_switch && status.phase == NetworkProtectionStatus::Phase::tunnel,
        "status reports the tunnel phase without kill switch");
  Check(!Permitted(To("198.51.100.1", 443)) && !Permitted(To("198.51.100.1", 50000, IPPROTO_TCP, true)),
        "IPv4 steered off the tunnel is blocked in both directions (TunnelVision)");
  Check(!Permitted(To("192.168.1.20", 445)), "an on-link network is not reachable unless excluded");
  Check(!Permitted(To("2001:4860::1", 443)), "IPv6 outside the tunnel stays blocked");
  Check(!Permitted(To("192.0.2.53", 53, IPPROTO_UDP)), "DNS outside the tunnel is blocked");
  Flow tunnel = To("198.51.100.1", 443);
  tunnel.luid = kTunnel;
  Check(Permitted(tunnel), "the tunnel interface carries everything");
  Flow dhcp = From(SystemService().c_str(), To("255.255.255.255", 67, IPPROTO_UDP));
  dhcp.accounts = ServiceAccount(L"Dhcp");
  dhcp.local_port = 68;
  Check(Permitted(dhcp), "DHCP survives the confinement");
  Check(Permitted(From(kEngine, To("198.51.100.7", 51820, IPPROTO_UDP))), "the engine reaches its endpoint");
  Flow self = To("198.51.100.20", 445);
  self.loopback = true;
  Check(Permitted(self), "loopback is never confined");
  Check(!Permitted(Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kPhysical)) &&
        Permitted(Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kTunnel)),
        "forwarded traffic is confined to the tunnel too");

  // A runtime crash or reboot: the confinement vanishes with the dynamic
  // session; DNS, UDP and IPv6 are never left cut (M10).
  SimulateCrash();
  Check(active_filters.empty() && Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) &&
        Permitted(To("198.51.100.1", 3478, IPPROTO_UDP)) && Permitted(To("2001:4860::1", 443)) &&
        Permitted(Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kPhysical)),
        "after a crash without kill switch nothing stays blocked");
  std::string restored = "untouched";
  Check(RestoreNetworkProtection(&restored) && restored.empty() && engine_handle == nullptr &&
        active_filters.empty(), "the next start arms nothing");

  // The next connection attempt replaces the tunnel: its confinement goes.
  // (The broker binds the authorized account before each request.)
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") &&
        PromoteNetworkProtection(owner, kTunnel, off) && !Permitted(To("198.51.100.1", 443)),
        "promote again");
  Check(!SetNetworkProtectionUser("S-1-5-21-123-456-789-1002"),
        "another account cannot take over a live kill-switch-off policy");
  Check(PrepareNetworkProtection(NetworkProtectionOwner::open_vpn, off) && sessions.size() == 2 &&
        !Permitted(To("198.51.100.1", 443)), "another protocol's attempt does not release this tunnel's policy");
  Check(PrepareNetworkProtection(owner, off) && sessions.empty() && active_filters.empty() &&
        !IsNetworkProtectionActive(owner) && Permitted(To("198.51.100.1", 443)),
        "this owner's next attempt releases the previous tunnel's confinement");

  // Engine shutdown keeps the confinement while tunnels stop; the process
  // exit then removes it.
  Check(PromoteNetworkProtection(owner, kTunnel, off), "promote before an internal stop");
  events.clear();
  Check(PrepareNetworkProtectionForInternalStop() && events.empty() && !Permitted(To("198.51.100.1", 443)),
        "an internal stop rebuilds nothing and keeps confining while tunnels stop");
  {
    ScopedNetworkProtectionRetention drain;
    Check(DisableNetworkProtection(owner) && sessions.size() == 2, "the drain's tunnel stop keeps it");
  }
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty() && !provider_present,
        "Disconnect removes the kill-switch-off policy");

  // A failed dynamic installation claims nothing: no empty persistent session
  // is published as a retained policy.
  fail_filter_after = 0;
  Check(!PromoteNetworkProtection(owner, kTunnel, off) && engine_handle == nullptr && sessions.empty() &&
        !IsNetworkProtectionActive(owner) && IsNetworkProtectionStateKnown(),
        "a failed promotion without kill switch leaves a clean, known absence");
  fail_filter_after = -1;

  // Switching the kill switch on for the next attempt arms the persistent
  // baseline in one replacement.
  Check(PromoteNetworkProtection(owner, kTunnel, off), "kill-switch-off tunnel before a guarded attempt");
  const NetworkProtectionOptions on;
  Check(PrepareNetworkProtection(owner, on) && AnyPersistentFilter() && sessions.size() == 2 &&
        !Permitted(tunnel) && !Permitted(To("198.51.100.1", 443)),
        "a guarded attempt replaces the old tunnel's dynamic policy with the persistent baseline");
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(), "guarded attempt removed");

  // M9 and TunnelCrack ServerIP: listed ranges never leave in clear, kill
  // switch or not.
  const auto include = SplitOptions(false, "include", {"198.51.100.0/24", "2001:db8::/32"}, false);
  Check(PromoteNetworkProtection(owner, kTunnel, include), "promote inclusion without kill switch");
  Check(!Permitted(To("2001:db8::1", 443)),
        "an included IPv6 range the IPv4-only tunnel cannot route is blocked, not sent in clear");
  Check(!Permitted(To("198.51.100.10", 443)), "an included IPv4 range never leaves outside the tunnel");
  Check(!Permitted(To("198.51.100.7", 443)) && Permitted(From(kEngine, To("198.51.100.7", 51820, IPPROTO_UDP))),
        "an endpoint carved out of the routes is reachable in clear only by the engine (ServerIP)");
  Check(Permitted(To("203.0.113.10", 443)) && Permitted(To("2001:4860::1", 443)),
        "non-included destinations keep using the physical network");
  Flow included = To("2001:db8::1", 443);
  included.luid = kTunnel;
  Check(Permitted(included), "an included range is permitted over the tunnel interface");
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(),
        "inclusion fixture removed");
}

void TunnelWatchTick() {
  Check(timer_callback != nullptr, "the tunnel watch timer exists");
  timer_callback(nullptr, nullptr, reinterpret_cast<PTP_TIMER>(&timer_object));
}

// M8: without the kill switch the confinement belongs to its tunnel. A tunnel
// that drops without a Disconnect (tunnel service crash, adapter removed,
// fatal OpenVPN event) must not leave the machine cut off: the next manual
// Connect first calls the API outside any tunnel.
void TunnelLifetime() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const NetworkProtectionOptions off{false, true, true};
  const auto ordinary = To("198.51.100.1", 443);
  const auto api = From(kInstalledUi, To("203.0.113.80", 443));
  links.clear();
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PromoteNetworkProtection(owner, kTunnel, off) &&
        timer_armed && !Permitted(ordinary), "a kill-switch-off tunnel arms the tunnel watch");

  // ovpn-dco keeps its adapter: a link that stays down releases the policy,
  // a short flap does not.
  links[kTunnel] = Link::down;
  TunnelWatchTick();
  TunnelWatchTick();
  links[kTunnel] = Link::up;
  TunnelWatchTick();
  links[kTunnel] = Link::down;
  TunnelWatchTick();
  TunnelWatchTick();
  Check(IsTunnelNetworkProtectionActive(owner) && !Permitted(ordinary),
        "a link flap shorter than the grace period keeps the confinement");
  Check(GetNetworkProtectionStatus(owner).phase == NetworkProtectionStatus::Phase::tunnel,
        "a status query never releases a tunnel whose link is merely down");
  TunnelWatchTick();
  Check(engine_handle == nullptr && sessions.empty() && active_filters.empty() && !timer_armed &&
        Permitted(ordinary) && Permitted(api) && !GetNetworkProtectionStatus(owner).active &&
        IsNetworkProtectionStateKnown(),
        "a link down for the whole grace period releases the confinement: the next Connect reaches the API");
  links.clear();

  // A removed adapter (WireGuard tunnel service gone) is released at once,
  // by the next tick or by the next status query.
  Check(PromoteNetworkProtection(owner, kTunnel, off), "promote again");
  links[kTunnel] = Link::removed;
  TunnelWatchTick();
  Check(engine_handle == nullptr && sessions.empty() && Permitted(ordinary) && !timer_armed,
        "a removed tunnel interface releases the confinement on the next check");
  links.clear();
  Check(PromoteNetworkProtection(owner, kTunnel, off), "promote once more");
  links[kTunnel] = Link::removed;
  Check(!GetNetworkProtectionStatus(owner).active && engine_handle == nullptr && Permitted(ordinary),
        "a status query releases a removed tunnel even without the timer");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "Disconnect after the release succeeds");
  links.clear();

  // An interface whose state cannot be read keeps the confinement.
  Check(PromoteNetworkProtection(owner, kTunnel, off), "promote with an unreadable interface");
  links[kTunnel] = Link::unreadable;
  for (unsigned tick = 0; tick < 10; ++tick) TunnelWatchTick();
  Check(IsTunnelNetworkProtectionActive(owner) && !Permitted(ordinary),
        "an unreadable interface state keeps the confinement (fail closed)");
  links.clear();

  // The tick never waits for the policy lock.
  links[kTunnel] = Link::removed;
  {
    std::lock_guard<std::mutex> lock(protection_mutex);
    std::async(std::launch::async, [] { TunnelWatchTick(); }).get();
    Check(engine_handle != nullptr, "a busy policy lock skips the tick instead of blocking");
  }
  // A failed release is retried by the next tick.
  fail_commit = true;
  TunnelWatchTick();
  Check(engine_handle != nullptr && timer_armed && Permitted(ordinary) && !IsNetworkProtectionStateKnown(),
        "a failed release drops the dynamic confinement and keeps retrying the cleanup");
  fail_commit = false;
  TunnelWatchTick();
  Check(engine_handle == nullptr && sessions.empty() && !provider_present && !timer_armed &&
        IsNetworkProtectionStateKnown(), "the retry completes the release");
  links.clear();

  // A new tunnel replaces the old one: only the protected interface counts.
  Check(PromoteNetworkProtection(owner, kTunnel, off), "first tunnel");
  Check(PromoteNetworkProtection(owner, kTunnel + 1, off), "reconnected tunnel on a new adapter");
  links[kTunnel] = Link::removed;
  for (unsigned tick = 0; tick < 5; ++tick) TunnelWatchTick();
  Check(IsTunnelNetworkProtectionActive(owner) && !Permitted(ordinary),
        "the removal of a replaced adapter releases nothing");
  Check(DisableNetworkProtection(owner) && sessions.empty() && !timer_armed, "kill-switch-off fixture removed");
  links.clear();

  // With the kill switch, blocking after a drop is the point: never released.
  const NetworkProtectionOptions on;
  Check(PrepareNetworkProtection(owner, on) && PromoteNetworkProtection(owner, kTunnel, on) && !timer_armed,
        "a kill-switch policy arms no tunnel watch");
  links[kTunnel] = Link::removed;
  TunnelWatchTick();
  Check(IsTunnelNetworkProtectionActive(owner) && GetNetworkProtectionStatus(owner).active &&
        !Permitted(ordinary), "the kill switch keeps blocking after its tunnel is gone");
  links.clear();
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(), "kill-switch fixture removed");
}

void Ipv4OnlyPolicy() {
  const std::string user = "S-1-5-21-123-456-789-1001";
  auto options = SplitOptions(false, "exclude", {"203.0.113.0/24", "2001:db8::/32"}, true);
  options.ipv4_only = true;
  options.split.domains = {"example.test"};
  const auto ordinary_v4 = To("198.51.100.1", 443);
  const auto excluded_v4 = To("203.0.113.10", 443);
  const auto excluded_v6 = To("2001:db8::10", 443);
  const auto learned_v6 = To("2001:db9::10", 443);
  auto tunnel_v4 = ordinary_v4;
  tunnel_v4.luid = kTunnel;
  auto tunnel_v6 = To("2001:4860::1", 443, IPPROTO_TCP, true);
  tunnel_v6.luid = kTunnel;
  auto ipv6_packet = tunnel_v6;
  ipv6_packet.layer = FWPM_LAYER_OUTBOUND_IPPACKET_V6;
  auto forwarded_v6 = Forwarded("fd00::10", "2001:db8::10", kVirtualSwitch, kTunnel);
  forwarded_v6.flags = FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU;
  const auto forwarded_v4 = Forwarded("192.168.137.10", "198.51.100.1", kVirtualSwitch, kTunnel);
  auto loopback = To("::1", 443);
  loopback.loopback = true;

  for (const auto owner : {NetworkProtectionOwner::wire_guard, NetworkProtectionOwner::open_vpn}) {
    Check(SetNetworkProtectionUser(user) && !PromoteNetworkProtection(owner, kTunnel, options) &&
          PrepareNetworkProtection(owner, options),
          "IPv4-only requires a prepared policy even without a kill switch");
    bool bootstrap_ipv4_only = false;
    Check(NetworkProtectionBootstrapTunnelLuid(&bootstrap_ipv4_only) == 0 && bootstrap_ipv4_only &&
          !AnyPersistentFilter() && !timer_armed && Permitted(ordinary_v4) && !Permitted(excluded_v6),
          "IPv4-only preparation confines just IPv6 and never persists without a kill switch");
    Check(Permitted(To("::ffff:0:0", 443)) && Permitted(To("::ffff:ffff:ffff", 443, IPPROTO_TCP, true)) &&
          !Permitted(To("::fffe:ffff:ffff", 443)) && !Permitted(To("::1:0:0:0", 443)),
          "ALE blocks both sides of the mapped IPv4 address range and preserves its edges");
    Check(Permitted(loopback) && !Permitted(To("fe80::1", 5353, IPPROTO_UDP)) &&
          !Permitted(From(kInstalledUi, excluded_v6)) && !Permitted(forwarded_v6),
          "IPv6 blocking overrides bootstrap, LAN and forwarding exceptions and preserves loopback");
    for (const GUID& layer : {FWPM_LAYER_INBOUND_IPPACKET_V6, FWPM_LAYER_OUTBOUND_IPPACKET_V6}) {
      auto packet = excluded_v6;
      packet.layer = layer;
      Check(!Permitted(packet), "native IPv6 packets are blocked at the IP packet layers");
      packet.loopback = true;
      Check(Permitted(packet), "local loopback is unaffected at the IP packet layers");
    }
    Check(AddSplitTunnelDomainAddresses(options.split, {fuzevpn::MakeIpPrefix("2001:db9::10")}) &&
          !Permitted(learned_v6), "a learned domain exclusion cannot open IPv6");
    const auto other_owner = owner == NetworkProtectionOwner::wire_guard
        ? NetworkProtectionOwner::open_vpn : NetworkProtectionOwner::wire_guard;
    fail_commit_after = 1;
    Check(!PrepareNetworkProtection(other_owner, options) && IsNetworkProtectionActive(owner) &&
          !IsNetworkProtectionActive(other_owner) && !Permitted(ipv6_packet),
          "a failed protocol handoff without the kill switch retains the previous strict guard");
    fail_commit_after = 1;
    Check(!PromoteNetworkProtection(owner, kTunnel, options) && IsNetworkProtectionActive(owner) &&
          !IsTunnelNetworkProtectionActive(owner) && !Permitted(excluded_v6),
          "failure of the dynamic promotion keeps IPv6 blocked for the next attempt");
    fail_commit_after = -1;
    Check(PromoteNetworkProtection(owner, kTunnel, options) && timer_armed &&
          Permitted(tunnel_v4) && Permitted(excluded_v4) && Permitted(forwarded_v4) &&
          !Permitted(tunnel_v6) && !Permitted(forwarded_v6) && !Permitted(learned_v6),
          "IPv6 blocking overrides promoted tunnel permits without altering IPv4 split traffic");

    links[kTunnel] = Link::removed;
    fail_commit = true;
    TunnelWatchTick();
    Check(timer_armed && !Permitted(excluded_v6), "failed tunnel-loss replacement keeps the strict block");
    fail_commit = false;
    TunnelWatchTick();
    Check(GetNetworkProtectionStatus(owner).phase == NetworkProtectionStatus::Phase::prepared &&
          !timer_armed && Permitted(ordinary_v4) && !Permitted(excluded_v6),
          "tunnel loss returns to IPv4-only preparation for retries");
    links.clear();
    Check(PromoteNetworkProtection(owner, kTunnel + 1, options) && !Permitted(excluded_v6) &&
          DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty() &&
          Permitted(excluded_v6), "reconnection retains the block until explicit Disconnect");
  }

  const auto owner = NetworkProtectionOwner::wire_guard;
  auto included = SplitOptions(false, "include", {"198.51.100.0/24"}, false);
  included.ipv4_only = true;
  Check(PrepareNetworkProtection(owner, included) && PromoteNetworkProtection(owner, kTunnel, included) &&
        Permitted(excluded_v4) && !Permitted(excluded_v6) && DisableNetworkProtection(owner),
        "IPv6 blocking also overrides the broad split inclusion bypass");

  NetworkProtectionOptions amneziawg;
  amneziawg.amneziawg = true;
  amneziawg.amneziawg_ipv6 = true;
  amneziawg.ipv4_only = true;
  const wchar_t helper[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-amneziawg.exe";
  const auto transport = From(helper, To("198.51.100.7", 51821, IPPROTO_UDP));
  Check(DeclareNetworkProtectionEngineEndpoints(owner, {"198.51.100.7:51821"}, true) &&
        PrepareNetworkProtection(owner, amneziawg) && PromoteNetworkProtection(owner, kTunnel, amneziawg) &&
        Permitted(transport) && Permitted(tunnel_v4) && !Permitted(tunnel_v6),
        "a dual-stack AmneziaWG profile uses its unchanged IPv4 endpoint and a blocked IPv6 tunnel");
  SimulateCrash();
  std::string restored_user;
  bool bootstrap_ipv4_only = false;
  Check(!Permitted(ipv6_packet) && RestoreNetworkProtection(&restored_user) && restored_user == user &&
        NetworkProtectionBootstrapTunnelLuid(&bootstrap_ipv4_only) == 0 && bootstrap_ipv4_only &&
        !Permitted(ipv6_packet) && !Permitted(ordinary_v4),
        "the kill switch retains strict IPv6 packet filtering across runtime recovery");
  auto next = NetworkProtectionOptions{};
  next.ipv4_only = true;
  const auto openvpn = NetworkProtectionOwner::open_vpn;
  fail_commit_after = 1;
  Check(!PrepareNetworkProtection(openvpn, next) && IsNetworkProtectionActive(openvpn) &&
        !Permitted(ipv6_packet) && !Permitted(ordinary_v4),
        "a failed kill-switch protocol handoff retains the strict persistent baseline");
  fail_commit_after = -1;
  Check(DisableNetworkProtection(openvpn) && active_filters.empty(),
        "disconnect removes a retained IPv4-only policy");
}

// Per-application exceptions admit only what each process sends outside the
// tunnel (L-AppPermits).
void ApplicationExceptions() {
  const auto owner = NetworkProtectionOwner::open_vpn;
  const NetworkProtectionOptions guarded;
  api_bootstrap_hosts.clear();
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, guarded),
        "prepare application exception fixture");
  Check(Permitted(From(kEngine, To("198.51.100.7", 1194, IPPROTO_UDP))) &&
        Permitted(From(kEngine, To("2001:db8::7", 51820, IPPROTO_UDP))),
        "the engine reaches VPN endpoints over UDP");
  Check(Permitted(From(kEngine, To("192.0.2.53", 53, IPPROTO_UDP))) &&
        Permitted(From(kEngine, To("192.0.2.53", 53, IPPROTO_TCP))),
        "the engine's bootstrap resolver uses UDP with a TCP fallback");
  Check(!Permitted(From(kEngine, To("198.51.100.7", 443))) && !Permitted(From(kEngine, To("198.51.100.7", 80))),
        "the engine has no other TCP exception");
  Check(!Permitted(From(kEngine, To("198.51.100.7", 50000, IPPROTO_TCP, true))) &&
        Permitted(From(kEngine, To("198.51.100.7", 51820, IPPROTO_UDP, true))),
        "the engine accepts no TCP connection; inbound UDP stays for the VPN transport");
  Flow icmp = From(kEngine, To("198.51.100.7", 0, IPPROTO_ICMP));
  Check(!Permitted(icmp), "the engine has no ICMP exception");
  Check(Permitted(From(kInstalledUi, To("203.0.113.80", 443))) &&
        Permitted(From(kInstalledUi, To("2001:db8::80", 443))),
        "before any API address is known, the UI may reach HTTPS");
  Check(!Permitted(From(kInstalledUi, To("192.0.2.53", 53, IPPROTO_UDP))) &&
        !Permitted(From(kInstalledUi, To("192.0.2.53", 53, IPPROTO_TCP))),
        "the UI resolves nothing itself");
  Check(!Permitted(From(kInstalledUi, To("203.0.113.80", 80))) &&
        !Permitted(From(kInstalledUi, To("203.0.113.80", 443, IPPROTO_UDP))),
        "the UI has no plain-HTTP or UDP exception");
  Check(!Permitted(From(kInstalledUi, To("203.0.113.80", 443, IPPROTO_TCP, true))),
        "the UI accepts no inbound connection");

  // The engine reports the API addresses it resolved for the UI.
  std::vector<std::string> permitted;
  Check(RecordNetworkProtectionApiAddresses({"203.0.113.80", "2001:db8::80", "bogus", "127.0.0.1", "10.0.0.0/8"},
                                            &permitted) && permitted.size() == 5,
        "record bootstrap addresses; a generic exception lets the UI use them all");
  Check(api_bootstrap_hosts.size() == 2, "only literal, routable host addresses are recorded");
  Check(Permitted(From(kInstalledUi, To("198.51.100.9", 443))),
        "a generic exception already installed is not narrowed mid-preparation");
  Check(PrepareNetworkProtection(owner, guarded), "prepare again with known API addresses");
  Check(Permitted(From(kInstalledUi, To("203.0.113.80", 443))) &&
        Permitted(From(kInstalledUi, To("2001:db8::80", 443))),
        "the UI reaches the recorded API addresses");
  Check(!Permitted(From(kInstalledUi, To("198.51.100.9", 443))) &&
        !Permitted(From(kInstalledUi, To("2001:4860::1", 443))),
        "the UI exception is limited to the recorded API addresses");
  const auto sessions_before = sessions.size();
  Check(RecordNetworkProtectionApiAddresses({"203.0.113.81"}) && sessions.size() == sessions_before &&
        Permitted(From(kInstalledUi, To("203.0.113.81", 443))) &&
        Permitted(From(kInstalledUi, To("203.0.113.80", 443))),
        "a new API address extends the live exception in place, keeping the previous ones");
  Check(RecordNetworkProtectionApiAddresses({"203.0.113.81", "203.0.113.80"}, &permitted) &&
        permitted == std::vector<std::string>{"203.0.113.81", "203.0.113.80"},
        "addresses the live exception admits are all handed to the UI");
  fail_commit = true;
  Check(!RecordNetworkProtectionApiAddresses({"203.0.113.82", "203.0.113.81"}, &permitted) &&
        !Permitted(From(kInstalledUi, To("203.0.113.82", 443))) &&
        Permitted(From(kInstalledUi, To("203.0.113.81", 443))) && IsNetworkProtectionStateKnown(),
        "a failed extension keeps the committed exception and verified state");
  Check(permitted == std::vector<std::string>{"203.0.113.81"},
        "after a failed extension only the addresses the UI can reach are handed to it");
  Check(!RecordNetworkProtectionApiAddresses({"203.0.113.82"}, &permitted) && permitted.empty(),
        "nothing reachable: the caller fails the request instead of handing out a blocked address");
  fail_commit = false;
  Check(PromoteNetworkProtection(owner, kTunnel, guarded), "promote application exception fixture");
  Check(!Permitted(From(kInstalledUi, To("203.0.113.80", 443))),
        "the tunnel phase has no UI exception outside the tunnel");
  Check(RecordNetworkProtectionApiAddresses({"203.0.113.83"}, &permitted) &&
        !Permitted(From(kInstalledUi, To("203.0.113.83", 443))) &&
        permitted == std::vector<std::string>{"203.0.113.83"},
        "recording during the tunnel phase adds no exception; the UI goes through the tunnel");
  for (unsigned index = 0; index < 40; ++index)
    RecordNetworkProtectionApiAddresses({"198.18.0." + std::to_string(index + 1)});
  Check(api_bootstrap_hosts.size() == kMaxApiBootstrapHosts &&
        fuzevpn::SameIpPrefix(api_bootstrap_hosts.back(), fuzevpn::MakeIpPrefix("198.18.0.40")),
        "the recorded set is bounded, most recent kept");
  can_manage = false;
  Check(!RecordNetworkProtectionApiAddresses({"203.0.113.84"}), "only the privileged engine records addresses");
  can_manage = true;
  Check(DisableNetworkProtection(owner) && sessions.empty(), "application exception fixture removed");
  api_bootstrap_hosts.clear();
}

// W-CET: tunnel.dll runs in the WireGuard tunnel service image beside the
// engine, fuzevpn-tunnel.exe, never in the CET-compatible engine. WireGuardNT
// sockets belong to that process: a WireGuard policy admits its UDP, and only
// its UDP; an OpenVPN policy does not admit it at all.
void WireGuardTunnelHost() {
  const wchar_t kTunnelHost[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe";
  const auto endpoint = [&](const char* address, bool inbound = false) {
    return From(kTunnelHost, To(address, 51820, IPPROTO_UDP, inbound));
  };
  const NetworkProtectionOptions guarded;
  api_bootstrap_hosts.clear();
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") &&
        PrepareNetworkProtection(NetworkProtectionOwner::wire_guard, guarded),
        "prepare WireGuard tunnel host fixture");
  Check(Permitted(endpoint("198.51.100.7")) && Permitted(endpoint("2001:db8::7")) &&
        Permitted(endpoint("198.51.100.7", true)),
        "the WireGuard tunnel host reaches its endpoint over UDP, both families, both directions");
  Check(!Permitted(From(kTunnelHost, To("192.0.2.53", 53, IPPROTO_TCP))) &&
        !Permitted(From(kTunnelHost, To("198.51.100.7", 443))) &&
        !Permitted(From(kTunnelHost, To("198.51.100.7", 50000, IPPROTO_TCP, true))),
        "the WireGuard tunnel host has no TCP exception");
  Check(!Permitted(From(L"C:\\Users\\Public\\fuzevpn-tunnel.exe", To("198.51.100.7", 51820, IPPROTO_UDP))),
        "only the host beside the engine is admitted");
  Check(DisableNetworkProtection(NetworkProtectionOwner::wire_guard) && active_filters.empty(),
        "WireGuard tunnel host fixture removed");

  const NetworkProtectionOptions off{false, true, true};
  Check(PrepareNetworkProtection(NetworkProtectionOwner::wire_guard, off) &&
        PromoteNetworkProtection(NetworkProtectionOwner::wire_guard, kTunnel, off),
        "promote WireGuard without kill switch");
  Check(Permitted(endpoint("198.51.100.7")), "the confined tunnel keeps its own transport without kill switch");
  Check(DisableNetworkProtection(NetworkProtectionOwner::wire_guard) && active_filters.empty(),
        "kill-switch-off tunnel host fixture removed");

  Check(PrepareNetworkProtection(NetworkProtectionOwner::open_vpn, guarded), "prepare OpenVPN fixture");
  Check(!Permitted(endpoint("198.51.100.7")) && Permitted(From(kEngine, To("198.51.100.7", 1194, IPPROTO_UDP))),
        "an OpenVPN policy admits the engine but not the WireGuard tunnel host");
  Check(DisableNetworkProtection(NetworkProtectionOwner::open_vpn) && active_filters.empty(),
        "OpenVPN tunnel host fixture removed");
}

// L-WfpSD: only the intent filter is readable by every account.
void DescriptorScope() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") &&
        PrepareNetworkProtection(owner, SplitOptions(true, "exclude", {"203.0.113.0/24"}, true)) &&
        PromoteNetworkProtection(owner, kTunnel, SplitOptions(true, "exclude", {"203.0.113.0/24"}, true)),
        "descriptor fixture");
  std::size_t readable = 0;
  for (const auto& [id, filter] : active_filters) {
    (void)id;
    if (!filter.world_readable) continue;
    ++readable;
    Check(IsEqualGUID(filter.key, fuzevpn_network_persistence::kIntentFilter),
          "no enforcing filter is readable by every account");
  }
  Check(readable == 1, "the intent filter alone carries the read-for-everyone descriptor");
  Check(DisableNetworkProtection(owner) && PromoteNetworkProtection(owner, kTunnel, NetworkProtectionOptions{false, true, true}) &&
        std::none_of(active_filters.begin(), active_filters.end(),
                     [](const auto& entry) { return entry.second.world_readable; }),
        "a kill-switch-off policy exposes nothing");
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(), "descriptor fixture removed");

  // A provider and sublayer created by 1.3.1 kept their read-for-everyone
  // descriptor, and creation leaves an existing object alone.
  provider_present = layer_present = true;
  provider_world_readable = layer_world_readable = true;
  security_set_status = ERROR_ACCESS_DENIED;
  const NetworkProtectionOptions guarded;
  Check(!PrepareNetworkProtection(owner, guarded) && sessions.empty() && active_filters.empty() &&
        provider_world_readable && engine_handle == nullptr,
        "a descriptor that cannot be tightened installs nothing");
  Check(std::string(fuzevpn_network_failure::Read().stage) == "wfp_provider_add" &&
        fuzevpn_network_failure::Read().status == ERROR_ACCESS_DENIED,
        "the descriptor failure reports its Windows status");
  security_set_status = ERROR_SUCCESS;
  security_sets = 0;
  Check(PrepareNetworkProtection(owner, guarded) && !provider_world_readable && !layer_world_readable &&
        security_sets == 2, "an existing provider and sublayer get the management descriptor back");
  Check(DisableNetworkProtection(owner) && sessions.empty() && !provider_present, "legacy descriptor fixture removed");
  security_sets = 0;
  Check(PrepareNetworkProtection(owner, guarded) && security_sets == 2 && provider_present,
        "absent objects are not an error: the transaction creates them with the management descriptor");
  Check(DisableNetworkProtection(owner) && sessions.empty(), "descriptor refresh fixture removed");
}
}

namespace capture {
fuzevpn_network_persistence::Intent PersistedIntent() {
  const auto& marker = active_filters.at(IntentFilterId());
  FWP_BYTE_BLOB blob{static_cast<UINT32>(marker.metadata.size()),
                     const_cast<UINT8*>(marker.metadata.data())};
  fuzevpn_network_persistence::Intent intent;
  Check(fuzevpn_network_persistence::Decode(blob, &intent), "the persisted intent decodes");
  return intent;
}

void AmneziaWgTransport() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const wchar_t helper[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-amneziawg.exe";
  const wchar_t wireguard[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe";
  const std::string user = "S-1-5-21-123-456-789-1001";
  const std::vector<std::string> endpoint{"198.51.100.7:51821"};
  const auto outgoing = To("198.51.100.7", 51821, IPPROTO_UDP);
  const auto incoming = To("198.51.100.7", 51821, IPPROTO_UDP, true);
  auto tunnel_ipv4 = To("198.51.100.1", 443);
  auto tunnel_ipv6 = To("2001:db8::1", 443);
  tunnel_ipv4.luid = tunnel_ipv6.luid = kTunnel;

  for (const bool kill_switch : {false, true}) {
    pending_transport = attempt_transport = established_transport = {};
    NetworkProtectionOptions options;
    options.kill_switch = kill_switch;
    options.amneziawg = true;
    Check(SetNetworkProtectionUser(user) &&
          DeclareNetworkProtectionEngineEndpoints(owner, endpoint) &&
          PrepareNetworkProtection(owner, options),
          "AmneziaWG arms confinement before its own endpoint is available");
    Check(IsAmneziaWgNetworkProtection() && !timer_armed &&
          !Permitted(From(helper, outgoing)) && !Permitted(From(wireguard, outgoing)) &&
          !Permitted(To("198.51.100.1", 443)) && !Permitted(To("2001:db8::1", 443)) &&
          !PromoteNetworkProtection(owner, kTunnel, options, false),
          "preparation has no wildcard or legacy WireGuard transport exceptions");
    for (const auto& invalid : std::vector<std::vector<std::string>>{
             {}, {"vpn.example.net:51821"}, {"[2001:db8::7]:51821"}, {"198.51.100.7:51820"},
             {"198.51.100.7:51821", "198.51.100.8:51821"}}) {
      Check(!DeclareNetworkProtectionEngineEndpoints(owner, invalid, true) &&
            !ApplyNetworkProtectionEngineEndpoints(owner, invalid, true),
            "AmneziaWG only accepts a single IPv4 endpoint on UDP 51821");
    }
    Check(DeclareNetworkProtectionEngineEndpoints(owner, endpoint, true) &&
          PrepareNetworkProtection(owner, options),
          "bind the helper transport in the prepared policy");
    Check(Permitted(From(helper, outgoing)) && Permitted(From(helper, incoming)) &&
          !Permitted(From(helper, To("198.51.100.8", 51821, IPPROTO_UDP))) &&
          !Permitted(From(helper, To("198.51.100.7", 53, IPPROTO_UDP))) &&
          !Permitted(From(helper, To("198.51.100.7", 51821))) &&
          !Permitted(From(kEngine, outgoing)) && !Permitted(From(wireguard, outgoing)),
          "only the helper may send or receive outer UDP at the pinned endpoint");
    if (!kill_switch) {
      fail_commit_after = 1;
      Check(!PromoteNetworkProtection(owner, kTunnel, options, false) &&
            IsAmneziaWgNetworkProtection() && !Permitted(tunnel_ipv4) &&
            !Permitted(To("2001:db8::1", 443)),
            "a failed promotion keeps dynamic confinement until the adapter stops");
      fail_commit_after = -1;
    }
    Check(PromoteNetworkProtection(owner, kTunnel, options, false) &&
          Permitted(tunnel_ipv4) && !Permitted(tunnel_ipv6) &&
          !Permitted(Forwarded("fd00::2", "2001:db8::1", kVirtualSwitch, kTunnel)) &&
          !Permitted(From(kEngine, To("192.0.2.53", 53, IPPROTO_UDP))) &&
          !ConfirmAmneziaWgNetworkProtection(kTunnel + 1),
          "provisional tunnel confines IPv4, blocks IPv6 and requires its own interface");
    if (kill_switch) {
      Check(!PersistedIntent().established && ReadPersistedAsUi().amneziawg,
            "before peer qualification the retained AmneziaWG block has no durable owner");
    }
    Check(ConfirmAmneziaWgNetworkProtection(kTunnel) && IsAmneziaWgNetworkProtection(),
          "confirm the verified tunnel on its own interface");
    if (kill_switch) {
      Check(PersistedIntent().established && PersistedIntent().amneziawg,
            "after qualification the AmneziaWG owner is durable");
      SimulateCrash();
      std::string restored_user;
      Check(RestoreNetworkProtection(&restored_user) && restored_user == user &&
            IsAmneziaWgNetworkProtection() && !Permitted(From(helper, outgoing)) &&
            !Permitted(tunnel_ipv4),
            "restart restores the AmneziaWG kill switch without an old helper or adapter permit");
    } else {
      Check(ReadPersistedAsUi().state == PersistedNetworkProtection::absent && timer_armed,
            "kill switch off leaves no durable intent and observes adapter shutdown");
    }
    Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(),
          "explicit disconnect releases the AmneziaWG policy");
  }
  pending_transport = attempt_transport = established_transport = {};

  // A dual-stack profile opens its own interface to IPv6, and nothing else:
  // the transport, the engine and every other interface stay as for IPv4.
  auto other_ipv6 = To("2001:db8::1", 443);
  other_ipv6.luid = kTunnel + 1;
  for (const bool kill_switch : {false, true}) {
    NetworkProtectionOptions options;
    options.kill_switch = kill_switch;
    options.amneziawg = true;
    options.amneziawg_ipv6 = true;
    Check(SetNetworkProtectionUser(user) &&
          DeclareNetworkProtectionEngineEndpoints(owner, endpoint, true) &&
          PrepareNetworkProtection(owner, options) &&
          !Permitted(tunnel_ipv4) && !Permitted(tunnel_ipv6) && !Permitted(other_ipv6),
          "a dual-stack preparation still admits no tunnel traffic");
    auto ipv4_profile = options;
    ipv4_profile.amneziawg_ipv6 = false;
    Check(!PromoteNetworkProtection(owner, kTunnel, ipv4_profile, false) &&
          !Permitted(tunnel_ipv4) && !Permitted(tunnel_ipv6),
          "a promotion must name the families its preparation armed");
    Check(PromoteNetworkProtection(owner, kTunnel, options, false) &&
          Permitted(tunnel_ipv4) && Permitted(tunnel_ipv6) &&
          Permitted(Forwarded("fd00::2", "2001:db8::1", kVirtualSwitch, kTunnel)) &&
          !Permitted(other_ipv6) && !Permitted(To("2001:db8::1", 443)) &&
          !Permitted(From(helper, To("2001:db8::7", 51821, IPPROTO_UDP))) &&
          !Permitted(From(kEngine, To("2001:db8::53", 53, IPPROTO_UDP))) &&
          Permitted(From(helper, outgoing)),
          "dual stack confines IPv6 to the tunnel interface and keeps the IPv4 transport");
    Check(ConfirmAmneziaWgNetworkProtection(kTunnel) && Permitted(tunnel_ipv6) &&
          !Permitted(other_ipv6),
          "confirmation keeps the dual-stack tunnel exception");
    if (kill_switch) {
      SimulateCrash();
      std::string restored_user;
      Check(RestoreNetworkProtection(&restored_user) && restored_user == user &&
            IsAmneziaWgNetworkProtection() && !Permitted(tunnel_ipv4) && !Permitted(tunnel_ipv6),
            "restart restores the block without the dual-stack tunnel exception");
    }
    Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(),
          "explicit disconnect releases the dual-stack AmneziaWG policy");
    pending_transport = attempt_transport = established_transport = {};
  }
  NetworkProtectionOptions legacy_ipv6;
  legacy_ipv6.amneziawg_ipv6 = true;
  Check(SetNetworkProtectionUser(user) && !PrepareNetworkProtection(owner, legacy_ipv6) &&
        DisableNetworkProtection(owner) && active_filters.empty(),
        "the dual-stack exception exists only for an AmneziaWG policy");
  pending_transport = attempt_transport = established_transport = {};
}

void StealthTransport() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const wchar_t helper[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-amneziawg.exe";
  const wchar_t host[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe";
  const std::string user = "S-1-5-21-123-456-789-1001";
  const auto relay4 = From(helper, To("198.51.100.7", 443));
  const auto relay6 = From(helper, To("2001:db8::7", 8443));
  const auto direct = To("203.0.113.8", 51820, IPPROTO_UDP);
  auto loopback = To("127.0.0.1", 43112, IPPROTO_UDP);
  loopback.loopback = true;
  auto tunnel = To("203.0.113.53", 53, IPPROTO_UDP);
  tunnel.luid = kTunnel;
  pending_transport = attempt_transport = established_transport = {};
  NetworkProtectionOptions options;
  options.stealth = true;
  Check(SetNetworkProtectionUser(user) && !DeclareStealthTransport("198.51.100.7", 0),
        "a stealth relay needs a nonzero port");
  for (const char* invalid : {"", "vpn.example.net", "198.51.100.7:443", "198.51.100.7/32",
                              "0.0.0.0", "127.0.0.1", "169.254.1.1", "224.1.2.3", "::", "::1",
                              "ff02::1", "fe80::a", "::ffff:c633:6407", "[2001:db8::7]"}) {
    Check(DeclareStealthTransport("198.51.100.7", 443) &&
          !DeclareStealthTransport(invalid, 443) && !pending_transport.declared,
          "a malformed or non-unicast relay cannot leave a previous declaration armed");
  }
  auto ipv4 = options;
  ipv4.ipv4_only = true;
  Check(DeclareStealthTransport("2001:db8::7", 8443) && !PrepareNetworkProtection(owner, ipv4) &&
        !pending_transport.declared && sessions.empty(), "IPv4-only protection refuses an IPv6 relay");
  Check(DeclareStealthTransport("10.16.0.7", 9443) && PrepareNetworkProtection(owner, ipv4) &&
        PromoteNetworkProtection(owner, kTunnel, ipv4) &&
        Permitted(From(helper, To("10.16.0.7", 9443))) &&
        !Permitted(To("10.16.0.7", 9443)) && !Permitted(relay6) && !Permitted(From(host, direct)),
        "a private IPv4 relay is scoped to the helper and does not widen IPv6 access");

  for (const bool kill_switch : {true, false}) {
    options.kill_switch = kill_switch;
    Check(SetNetworkProtectionUser(user) && PrepareNetworkProtection(owner, options) &&
          !PromoteNetworkProtection(owner, kTunnel, options),
          "preflight alone cannot promote a stealth tunnel");
    if (kill_switch)
      Check(!Permitted(relay4) && !Permitted(relay6) && !Permitted(From(host, direct)) &&
            !Permitted(From(helper, To("10.16.0.7", 9443))),
            "preflight does not inherit WireGuard's UDP or a previous helper destination");
    Check(DeclareStealthTransport("198.51.100.7", 443) && PrepareNetworkProtection(owner, options),
          "start a stealth attempt");
    if (kill_switch) {
      Check(Permitted(relay4) && !Permitted(relay6) && !Permitted(From(host, direct)) &&
            !Permitted(From(kEngine, direct)) && !Permitted(tunnel) && Permitted(From(host, loopback)),
            "the prepared tunnel reaches only loopback and the helper reaches only its relay");
      fail_commit = true;
      Check(DeclareStealthTransport("2001:db8::7", 8443) && !PrepareNetworkProtection(owner, options) &&
            Permitted(relay4) && !Permitted(relay6) && !Permitted(From(host, direct)),
            "a rejected replacement keeps the previous protection and its one pinned relay");
      fail_commit = false;
      WithdrawNetworkProtectionEngineEndpoints();
      Check(!Permitted(relay4) && !Permitted(From(host, direct)) && IsStealthNetworkProtection() &&
            !PromoteNetworkProtection(owner, kTunnel, options),
            "a cancelled attempt removes the helper exception without lifting the block");
    }
    Check(DeclareStealthTransport("2001:db8::7", 8443) && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "try the next relay under the same policy");
    WithdrawNetworkProtectionEngineEndpoints();
    Check(IsStealthNetworkProtection() && !IsAmneziaWgNetworkProtection() &&
          Permitted(relay6) && !Permitted(relay4) &&
          Permitted(tunnel) && Permitted(From(host, loopback)) && Permitted(From(helper, loopback)) &&
          !Permitted(From(host, direct)) && !Permitted(From(kEngine, direct)) &&
          !Permitted(From(helper, To("2001:db8::8", 8443))) &&
          !Permitted(From(helper, To("2001:db8::7", 443))) &&
          !Permitted(From(helper, To("2001:db8::7", 8443, IPPROTO_UDP))) &&
          !Permitted(From(helper, To("2001:db8::7", 8443, IPPROTO_TCP, true))) &&
          !Permitted(From(kEngine, To("2001:db8::7", 8443))) && !Permitted(To("2001:db8::7", 8443)),
          "the sole external transport exception matches helper, TCP, outbound, IP and port");
    Check(!ApplyNetworkProtectionEngineEndpoints(owner, {"203.0.113.8:51820"}) &&
          Permitted(relay6) && !Permitted(From(host, direct)),
          "an ordinary WireGuard endpoint update cannot replace the stealth relay");
    if (kill_switch) {
      Check(PersistedIntent().wireguard && !PersistedIntent().amneziawg && PersistedIntent().established,
            "the durable owner is WireGuard");
      SimulateCrash();
      std::string restored;
      Check(RestoreNetworkProtection(&restored) && restored == user && !IsStealthNetworkProtection() &&
            !Permitted(relay6) && !Permitted(tunnel) && !Permitted(From(host, direct)),
            "after a crash the block survives without the relay or the tunnel permit");
    } else {
      Check(!AnyPersistentFilter(), "a stealth connection without kill switch is fully dynamic");
    }
    Check(DeclareNetworkProtectionEngineEndpoints(owner, {"203.0.113.8:51820"}) &&
          PrepareNetworkProtection(owner, {}) && Permitted(From(host, direct)) && !Permitted(relay6),
          "switching to plain WireGuard replaces the helper permit with the direct endpoint");
    Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(),
          "disconnect releases the stealth fixture");
  }
  auto split = SplitOptions(true, "exclude", {"203.0.113.0/28"}, false);
  split.stealth = true;
  Check(DeclareStealthTransport("198.51.100.7", 443) && PrepareNetworkProtection(owner, split) &&
        PromoteNetworkProtection(owner, kTunnel, split) && Permitted(relay4) &&
        Permitted(To("203.0.113.3", 443)) && !Permitted(To("203.0.113.3", 53, IPPROTO_UDP)) &&
        !Permitted(To("203.0.113.17", 443)) && !Permitted(To("198.51.100.7", 443)),
        "stealth preserves split exceptions and DNS protection without opening the relay to other apps");
  Check(DisableNetworkProtection(owner) && !attempt_transport.declared &&
        sessions.empty() && active_filters.empty(), "disconnect forgets the stealth relay");
  pending_transport = attempt_transport = established_transport = {};
}

// W-EnginePermit: the VPN transport exception admits only the endpoints of the
// connection being established or kept, updated with the other runtime
// exceptions; bootstrap DNS stays apart.
void EngineTransport(const std::filesystem::path& module_path) {
  const wchar_t kTunnelHost[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe";
  const auto udp = [](const wchar_t* app, const char* address, UINT16 port, bool inbound = false) {
    return From(app, To(address, port, IPPROTO_UDP, inbound));
  };
  const NetworkProtectionOptions guarded;
  const auto openvpn = NetworkProtectionOwner::open_vpn;
  const auto wireguard = NetworkProtectionOwner::wire_guard;
  pending_transport = attempt_transport = established_transport = {};
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "transport fixture owner");

  // OpenVPN: one literal endpoint with the profile's fixed port.
  Check(DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.7:" + std::to_string(kOpenVpnTransportPort)}) &&
        PrepareNetworkProtection(openvpn, guarded), "prepare with a declared OpenVPN endpoint");
  const auto check_openvpn = [&](const char* phase) {
    Check(Permitted(udp(kEngine, "198.51.100.7", 1194)) && Permitted(udp(kEngine, "198.51.100.7", 1194, true)), phase);
    Check(!Permitted(udp(kEngine, "198.51.100.8", 1194)) && !Permitted(udp(kEngine, "198.51.100.7", 1195)) &&
          !Permitted(udp(kEngine, "198.51.100.8", 1194, true)) && !Permitted(udp(kEngine, "2001:db8::7", 1194)) &&
          !Permitted(udp(kEngine, "198.51.100.8", 3478)),
          "the engine sends and accepts no other UDP outside the tunnel");
    Check(Permitted(udp(kEngine, "192.0.2.53", 53)) && Permitted(From(kEngine, To("192.0.2.53", 53, IPPROTO_TCP))) &&
          Permitted(udp(kEngine, "2001:db8::53", 53)), "bootstrap DNS stays available to any resolver");
    Check(!Permitted(udp(kTunnelHost, "198.51.100.7", 1194)), "an OpenVPN policy admits no tunnel service host");
  };
  check_openvpn("the engine reaches and hears only the declared endpoint");
  // WireGuard keeps its own /0 firewall only for as long as these permits
  // admit any account that runs the engine's executable.
  std::size_t dns_permits = 0, bound_permits = 0;
  for (const auto& [id, filter] : active_filters) {
    const auto has = [&filter](const auto& matches) {
      return std::any_of(filter.conditions.begin(), filter.conditions.end(), matches);
    };
    if (filter.action != FWP_ACTION_PERMIT || !has([](const auto& item) { return item.app == kEngine; }) ||
        !has([](const auto& item) { return item.field == FWPM_CONDITION_IP_REMOTE_PORT && item.integer == 53; }))
      continue;
    ++dns_permits;
    bound_permits += has([](const auto& item) { return item.field == FWPM_CONDITION_ALE_USER_ID; });
  }
  Check(dns_permits != 0 && bound_permits == (kEngineDnsPermitsBoundToAccount ? dns_permits : 0),
        "AUDIT8516-119 kEngineDnsPermitsBoundToAccount must be true exactly when every engine DNS permit names its account");
  Check(std::none_of(active_filters.begin(), active_filters.end(), [](const auto& entry) {
          const auto& c = entry.second.conditions;
          const bool engine = std::any_of(c.begin(), c.end(), [](const auto& item) { return item.app == kEngine; });
          const bool dns = std::any_of(c.begin(), c.end(), [](const auto& item) {
            return item.field == FWPM_CONDITION_IP_REMOTE_PORT && item.integer == 53;
          });
          return engine && !dns && entry.second.dynamic_owner == nullptr;
        }), "the transport exception is runtime-only: nothing but bootstrap DNS persists for the engine");
  Check(PromoteNetworkProtection(openvpn, kTunnel, guarded), "promote with the declared endpoint");
  check_openvpn("the tunnel phase keeps the same transport exception");
  SimulateCrash();
  Check(!Permitted(udp(kEngine, "198.51.100.7", 1194)) && Permitted(udp(kEngine, "192.0.2.53", 53)),
        "after a crash only bootstrap DNS remains for the engine");
  std::string restored;
  Check(RestoreNetworkProtection(&restored) && SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") &&
        DisableNetworkProtection(openvpn) && sessions.empty() && active_filters.empty(), "OpenVPN transport removed");
  const NetworkProtectionOptions off{false, true, true};
  Check(PromoteNetworkProtection(openvpn, kTunnel, off), "promote without kill switch");
  Check(Permitted(udp(kEngine, "198.51.100.7", 1194)) && !Permitted(udp(kEngine, "198.51.100.8", 1194)),
        "the confined tunnel admits only its own transport without kill switch");
  Check(DisableNetworkProtection(openvpn) && sessions.empty(), "kill-switch-off transport removed");

  // WireGuard host name: only its port until the engine narrows it live.
  Check(DeclareNetworkProtectionEngineEndpoints(wireguard, {"vpn.example.net:51820"}) &&
        PrepareNetworkProtection(wireguard, guarded), "prepare with a WireGuard host name");
  Check(Permitted(udp(kTunnelHost, "198.51.100.20", 51820)) && Permitted(udp(kTunnelHost, "2001:db8::20", 51820)) &&
        Permitted(udp(kEngine, "198.51.100.21", 51820)) && !Permitted(udp(kTunnelHost, "198.51.100.20", 51821)) &&
        !Permitted(udp(kTunnelHost, "198.51.100.20", 53)),
        "a host name admits its port at any address, and nothing else");
  // A program of the user can run its code in FuzeVPN's own executables.
  for (const wchar_t* image : {kTunnelHost, kEngine}) {
    for (const char* address : {"198.51.100.20", "2001:db8::20"}) {
      const auto inbound = From(image, To(address, 51820, IPPROTO_UDP, true));
      Check(!Permitted(As(kUserAccount, udp(image, address, 51820))) && !Permitted(As(kUserAccount, inbound)),
            "AUDIT8516-75 only the engine's account reaches the port of an unresolved name");
      Check(Permitted(udp(image, address, 51820)) && Permitted(inbound), "the engine keeps that port");
    }
  }
  Check(Permitted(udp(kEngine, "192.0.2.53", 53)), "the engine still resolves the name");
  const auto sessions_before = sessions.size();
  Check(ApplyNetworkProtectionEngineEndpoints(wireguard, {"198.51.100.20:51820", "[2001:db8::20]:51820"}) &&
        sessions.size() == sessions_before && GetNetworkProtectionStatus(wireguard).phase ==
            NetworkProtectionStatus::Phase::prepared,
        "the resolved candidates replace the live exception in the same phase");
  Check(Permitted(udp(kTunnelHost, "198.51.100.20", 51820)) && Permitted(udp(kTunnelHost, "2001:db8::20", 51820)) &&
        !Permitted(udp(kTunnelHost, "198.51.100.21", 51820)) && !Permitted(udp(kEngine, "198.51.100.21", 51820)) &&
        !Permitted(To("198.51.100.20", 443)), "only the resolved candidates remain reachable");
  fail_commit = true;
  Check(!ApplyNetworkProtectionEngineEndpoints(wireguard, {"198.51.100.30:51820"}) &&
        Permitted(udp(kTunnelHost, "198.51.100.20", 51820)) && !Permitted(udp(kTunnelHost, "198.51.100.30", 51820)) &&
        IsNetworkProtectionStateKnown(), "a failed live update keeps the previous exception");
  fail_commit = false;
  Check(attempt_transport.endpoints.size() == 2, "and the previous endpoints");
  const auto in_tunnel = [&] { Flow flow = To("198.51.100.1", 443); flow.luid = kTunnel; return flow; };
  Check(PromoteNetworkProtection(wireguard, kTunnel, guarded), "promote the resolved WireGuard attempt");
  const UINT64 persistent_intent = IntentFilterId();
  const auto commits_before = std::count(events.begin(), events.end(), "commit");
  Check(ApplyNetworkProtectionEngineEndpoints(wireguard, {"198.51.100.20:51820"}) &&
        GetNetworkProtectionStatus(wireguard).phase == NetworkProtectionStatus::Phase::tunnel &&
        Permitted(in_tunnel()) &&
        !Permitted(udp(kTunnelHost, "2001:db8::20", 51820)), "a live update keeps the tunnel phase and its interface");
  Check(IntentFilterId() == persistent_intent &&
        std::count(events.begin(), events.end(), "commit") == commits_before + 1,
        "a live update rebuilds the dynamic session alone, in one transaction");
  // The dynamic session alone is rebuilt: a failed commit keeps the previous
  // session, with the tunnel's interface, transport and other exceptions.
  fail_commit = true;
  Check(!ApplyNetworkProtectionEngineEndpoints(wireguard, {"198.51.100.30:51820"}) &&
        GetNetworkProtectionStatus(wireguard).phase == NetworkProtectionStatus::Phase::tunnel &&
        Permitted(in_tunnel()) && Permitted(udp(kTunnelHost, "198.51.100.20", 51820)) &&
        !Permitted(udp(kTunnelHost, "198.51.100.30", 51820)) && !Permitted(To("198.51.100.1", 443)) &&
        IsNetworkProtectionStateKnown() && IsTunnelNetworkProtectionActive(wireguard),
        "a failed live update of a tunnel keeps the tunnel and every exception it had");
  fail_commit = false;
  for (const std::vector<std::string>& malformed : std::vector<std::vector<std::string>>{
           {"bogus"}, {"198.51.100.1"}, {"198.51.100.1:0"}, {"198.51.100.1:70000"}, {"[198.51.100.1]:5"},
           {"2001:db8::1:51820"}, {"198.51.100.0/24:5"}, {"host name:5"}, {"..:5"}, {"1.2.3:5"},
           std::vector<std::string>(17, "198.51.100.1:5")}) {
    Check(!DeclareNetworkProtectionEngineEndpoints(wireguard, malformed) &&
          !ApplyNetworkProtectionEngineEndpoints(wireguard, malformed) &&
          attempt_transport.endpoints.size() == 1 && !pending_transport.declared,
          "a malformed endpoint list changes nothing live and leaves nothing declared");
  }
  Check(DisableNetworkProtection(wireguard) && sessions.empty(), "WireGuard transport removed");
  Check(ApplyNetworkProtectionEngineEndpoints(wireguard, {"198.51.100.40:51820"}) && sessions.empty(),
        "without a live policy an update is only recorded");

  // Endpoints declared for the other protocol, or never bound for this one,
  // leave the former transport exception (any UDP).
  attempt_transport = established_transport = {};
  Check(DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.7:1194"}) &&
        PrepareNetworkProtection(wireguard, guarded) && Permitted(udp(kTunnelHost, "203.0.113.9", 4500)),
        "endpoints of another protocol never restrict this one");
  Check(DisableNetworkProtection(wireguard) && sessions.empty(), "mismatch fixture removed");

  // A declaration reaches only the attempt its own request arms; a cached
  // reconnect goes back to the endpoints of the attempt that last connected.
  pending_transport = attempt_transport = established_transport = {};
  const auto reaches = [&](const char* address) {
    return Permitted(udp(kEngine, address, 1194)) && Permitted(udp(kEngine, address, 1194, true));
  };
  Check(DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.7:1194"}) &&
        PrepareNetworkProtection(openvpn, guarded) && PromoteNetworkProtection(openvpn, kTunnel, guarded) &&
        reaches("198.51.100.7"), "server A connected");
  WithdrawNetworkProtectionEngineEndpoints();
  // A connect to server B ended before its Prepare (cancelled, broker not
  // ready): the broker withdraws its declaration with the request.
  Check(DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.8:1194"}), "server B declared");
  WithdrawNetworkProtectionEngineEndpoints();
  Check(PrepareNetworkProtection(openvpn, guarded) && reaches("198.51.100.7") && !reaches("198.51.100.8"),
        "a cached reconnect after a connect that never reached its Prepare still reaches server A");
  // A connect to server B that reached its Prepare but not its tunnel.
  Check(DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.8:1194"}) &&
        PrepareNetworkProtection(openvpn, guarded) && reaches("198.51.100.8") && !reaches("198.51.100.7"),
        "the attempt to server B admits server B only");
  WithdrawNetworkProtectionEngineEndpoints();
  Check(PrepareNetworkProtection(openvpn, guarded) && reaches("198.51.100.7") && !reaches("198.51.100.8"),
        "a cached reconnect after that failed attempt goes back to the server that last connected");
  // A refused declaration replaces an earlier one with nothing.
  Check(DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.9:1194"}) &&
        !DeclareNetworkProtectionEngineEndpoints(openvpn, {"bogus"}) &&
        PrepareNetworkProtection(openvpn, guarded) && reaches("198.51.100.7") && !reaches("198.51.100.9"),
        "a malformed declaration leaves nothing declared");
  // The UI's prepareConnection (nothing declared) precedes its connect request.
  Check(PrepareNetworkProtection(openvpn, guarded) &&
        DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.9:1194"}) &&
        PrepareNetworkProtection(openvpn, guarded) && reaches("198.51.100.9") && !reaches("198.51.100.7") &&
        PromoteNetworkProtection(openvpn, kTunnel, guarded) && reaches("198.51.100.9"),
        "the connect request's own Prepare binds its server");
  WithdrawNetworkProtectionEngineEndpoints();
  Check(PrepareNetworkProtection(openvpn, guarded) && reaches("198.51.100.9") && !reaches("198.51.100.7"),
        "the server that last connected is the one a cached reconnect reaches");
  Check(DisableNetworkProtection(openvpn) && sessions.empty(), "binding fixture removed");

  can_manage = false;
  Check(!DeclareNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.7:1194"}) &&
        !ApplyNetworkProtectionEngineEndpoints(openvpn, {"198.51.100.7:1194"}),
        "only the privileged engine declares endpoints");
  can_manage = true;
  pending_transport = attempt_transport = established_transport = {};

  // The OpenVPN profile the core receives uses that single remote and port.
  std::ifstream source(module_path);
  Check(source.good(), "openvpn_core_module.cpp not found");
  const std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  Check(text.find("proto udp4\\nremote \" + a.endpoint + \" " + std::to_string(kOpenVpnTransportPort) + "\\n") !=
            std::string::npos && text.find("remote-random") == std::string::npos,
        "the generated OpenVPN profile has one remote on the declared port");
}

// Audit M1 regression: the confinement blocked the DHCP server and DNS proxy
// this host runs for Hyper-V/WSL2 NAT switches, connection sharing and the
// hotspot. Exactly those services are permitted again, inbound from the
// internal interfaces only, never from the physical network, and nothing more
// is forwarded.
void HostInternalServices() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  constexpr UINT64 kDefaultSwitch = 90, kHotspot = 91, kSharedPort = 92, kExternalSwitch = 93,
                   kOtherVpn = 94, kStoppedSwitch = 95, kLookalike = 96;
  host_interfaces = {
      {kPhysical, 6, true, true, true, {{192, 168, 1, 20}}},
      {kDefaultSwitch, 6, false, true, false, {{172, 20, 16, 1}}},
      {kHotspot, 71, false, true, false, {{192, 168, 137, 1}}},
      // Connection sharing to a physical port, scope address configured.
      {kSharedPort, 6, true, true, false, {{192, 168, 50, 1}}},
      // The host adapter of an external switch carries the physical network.
      {kExternalSwitch, 6, false, true, true, {{10, 0, 0, 5}}},
      {kOtherVpn, 53, false, true, false, {{10, 8, 0, 2}}},
      {kStoppedSwitch, 6, false, false, false, {{172, 21, 0, 1}}},
      // A physical LAN without gateway that is not the sharing scope.
      {kLookalike, 6, true, true, false, {{192, 168, 137, 1}}},
      {kTunnel, 53, false, true, false, {{10, 64, 0, 2}}},
  };
  ics_scope = L"192.168.50.1";
  const auto service = [](GUID layer, UINT64 luid, UINT64 local_port, UINT64 remote_port,
                          UINT64 protocol = IPPROTO_UDP) {
    Flow flow;
    flow.app = SystemService();
    flow.layer = layer;
    flow.luid = luid;
    flow.protocol = protocol;
    flow.local_port = local_port;
    flow.remote_port = remote_port;
    return flow;
  };
  const auto dhcp_request = [&](UINT64 luid) {
    return service(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, luid, 67, 68);
  };
  const auto dhcp_answer = [&](UINT64 luid) {
    return service(FWPM_LAYER_ALE_AUTH_CONNECT_V4, luid, 67, 68);
  };
  const auto dns_query = [&](UINT64 luid, UINT64 protocol = IPPROTO_UDP) {
    return service(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, luid, 53, 50000, protocol);
  };
  const auto internal_served = [&](UINT64 luid) {
    return Permitted(dhcp_request(luid)) && Permitted(dhcp_answer(luid)) && Permitted(dns_query(luid)) &&
           Permitted(dns_query(luid, IPPROTO_TCP));
  };
  const auto none_served = [&](UINT64 luid) {
    return !Permitted(dhcp_request(luid)) && !Permitted(dhcp_answer(luid)) && !Permitted(dns_query(luid)) &&
           !Permitted(dns_query(luid, IPPROTO_TCP));
  };
  const auto check_scope = [&](const char* phase) {
    Check(internal_served(kDefaultSwitch) && internal_served(kHotspot) && internal_served(kSharedPort), phase);
    Check(none_served(kPhysical) && none_served(kExternalSwitch) && none_served(kOtherVpn) &&
          none_served(kStoppedSwitch) && none_served(kLookalike),
          "no host service is reachable from the physical network, an external switch or another adapter");
    Flow other = dns_query(kDefaultSwitch);
    other.app = L"ordinary-app.exe";
    Check(!Permitted(other), "only the system service host may answer on the internal interfaces");
    // Weak host: forwarding makes the host accept, on the physical NIC, a
    // packet for an internal address. Such a packet reaches no host service.
    const auto through_physical = [&](Flow flow, bool inbound) {
      (inbound ? flow.arrival_luid : flow.nexthop_luid) = kPhysical;
      return flow;
    };
    Check(!Permitted(through_physical(dns_query(kDefaultSwitch), true)) &&
          !Permitted(through_physical(dns_query(kHotspot, IPPROTO_TCP), true)) &&
          !Permitted(through_physical(dhcp_request(kSharedPort), true)) &&
          !Permitted(through_physical(dhcp_answer(kDefaultSwitch), false)),
          "a LAN host routing to an internal address through the physical NIC reaches no host service");
    Flow between = dns_query(kDefaultSwitch);
    between.arrival_luid = kHotspot;
    Check(Permitted(between), "a query arriving on another internal network is still served");
    Check(!Permitted(service(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, kDefaultSwitch, 445, 50000, IPPROTO_TCP)) &&
          !Permitted(service(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, kDefaultSwitch, 67, 50000)) &&
          !Permitted(service(FWPM_LAYER_ALE_AUTH_CONNECT_V4, kDefaultSwitch, 50000, 53)) &&
          !Permitted(service(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, kDefaultSwitch, 53, 50000)),
          "no other port, no outbound DNS and no IPv6 service is opened");
    Check(!Permitted(Forwarded("172.20.16.5", "198.51.100.1", kDefaultSwitch, kPhysical)) &&
          !Permitted(Forwarded("192.168.137.5", "192.0.2.53", kHotspot, kPhysical)),
          "guests are still never forwarded to the physical network");
    Check(mib_tables.empty(), "every IP Helper table is released");
  };
  const NetworkProtectionOptions guarded;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, guarded),
        "prepare host services fixture");
  check_scope("while connecting, internal networks keep their host DHCP server and DNS proxy");
  Check(PromoteNetworkProtection(owner, kTunnel, guarded), "promote host services fixture");
  check_scope("with the tunnel up, internal networks keep their host DHCP server and DNS proxy");
  Check(Permitted(Forwarded("172.20.16.5", "198.51.100.1", kDefaultSwitch, kTunnel)),
        "guests keep reaching the tunnel");
  Check(std::none_of(active_filters.begin(), active_filters.end(), [](const auto& entry) {
          return entry.second.dynamic_owner == nullptr &&
                 std::any_of(entry.second.conditions.begin(), entry.second.conditions.end(), [](const auto& c) {
                   return c.field == FWPM_CONDITION_IP_LOCAL_INTERFACE;
                 });
        }), "interface-bound permits are runtime-only, never persistent");
  SimulateCrash();
  Check(none_served(kDefaultSwitch) && none_served(kHotspot),
        "a crash falls back to blocking them: interface identifiers are never trusted across a restart");
  std::string restored;
  Check(RestoreNetworkProtection(&restored) && none_served(kDefaultSwitch), "nor after a restart");
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && DisableNetworkProtection(owner) &&
        sessions.empty() && active_filters.empty(), "host services fixture removed");

  const NetworkProtectionOptions off{false, true, true};
  Check(PrepareNetworkProtection(owner, off) && PromoteNetworkProtection(owner, kTunnel, off),
        "promote without kill switch");
  check_scope("without kill switch, the tunnel's confinement leaves the internal services reachable");
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty(),
        "kill-switch-off host services fixture removed");

  // The default scope address applies when none is configured; an
  // unreadable interface list opens nothing.
  ics_scope = nullptr;
  Check(PrepareNetworkProtection(owner, guarded) && Permitted(dhcp_request(kLookalike)) &&
        none_served(kSharedPort) && internal_served(kDefaultSwitch),
        "without a configured scope, the default sharing address identifies the shared adapter");
  host_enumeration_status = ERROR_ACCESS_DENIED;
  Check(PrepareNetworkProtection(owner, guarded) && none_served(kDefaultSwitch) && none_served(kHotspot) &&
        IsNetworkProtectionStateKnown(), "an unreadable interface list installs the policy without these permits");
  host_enumeration_status = NO_ERROR;
  Check(DisableNetworkProtection(owner) && sessions.empty(), "enumeration fixture removed");

  // Selection rules on their own.
  std::vector<fuzevpn_host_services::InterfaceFacts> many;
  for (UINT64 luid = 1; luid <= 40; ++luid) many.push_back({luid, 6, true, false, false, {{172, 30, 0, 1}}});
  Check(fuzevpn_host_services::SelectInternalInterfaces(many, 0, {192, 168, 137, 1}).size() ==
            fuzevpn_host_services::kMaxInternalInterfaces,
        "the internal interface list is bounded");
  for (const wchar_t* malformed : {L"", L"192.168.1", L"192.168.1.1.1", L"256.1.1.1", L"a.b.c.d", L"1..1.1",
                                   L"0001.1.1.1"}) {
    const std::array<std::uint8_t, 4> fallback{192, 168, 137, 1};
    Check(fuzevpn_host_services::ParseScopeAddress(malformed) == fallback,
          "a malformed scope address falls back to the Windows default");
  }
  Check((fuzevpn_host_services::ParseScopeAddress(L"10.1.2.3") == std::array<std::uint8_t, 4>{10, 1, 2, 3}),
        "a configured scope address is parsed");
  host_interfaces.clear();
}

// Audit M6 (remedy 3): a connection attempt that never reached its tunnel
// persists no owner, so a restart restores its fail-closed block without an
// ownership lock; tunnel-up makes the owner durable; a new attempt drops it.
void PendingOwnership() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const NetworkProtectionOptions guarded;
  const std::string account_a = "S-1-5-21-123-456-789-1001", account_b = "S-1-5-21-123-456-789-1002";
  const auto ordinary = To("198.51.100.1", 443);
  std::string reader;
  Check(CurrentProcessAccount(&reader) == ERROR_SUCCESS && reader != account_a && reader != account_b,
        "the reading process has its own account");
  SimulateCrash();
  Check(sessions.empty() && active_filters.empty() && !PrepareNetworkProtection(owner, guarded) &&
        sessions.empty(), "an attempt needs the account the broker bound for it");

  Check(SetNetworkProtectionUser(account_a) && PrepareNetworkProtection(owner, guarded), "attempt by account A");
  auto intent = PersistedIntent();
  Check(!intent.established && intent.user.empty() && intent.kill_switch && intent.wireguard,
        "a connection attempt persists its fail-closed policy but no owner");
  Check(!IsRetainedNetworkProtectionUnowned() && !SetNetworkProtectionUser(account_b),
        "the live attempt belongs to its account while the runtime lives");

  SimulateCrash();
  std::string recovered = "untouched";
  Check(RestoreNetworkProtection(&recovered) && recovered.empty() && IsRetainedNetworkProtectionUnowned() &&
        !Permitted(ordinary) && GetNetworkProtectionStatus(owner).phase == NetworkProtectionStatus::Phase::prepared,
        "a restart keeps the pending block fail-closed and restores no ownership lock");
  Check(ReadPersistedAsUi().user == reader, "with no runtime, any account reads that it may release the block");
  events.clear();
  Check(PrepareNetworkProtectionForInternalStop() && IsRetainedNetworkProtectionUnowned() &&
        !PersistedIntent().established, "an internal stop retains the block, still unowned");
  Check(SetNetworkProtectionUser(account_b) && IsRetainedNetworkProtectionUnowned(),
        "binding an account for a borrowed request does not claim the block");
  Check(PrepareNetworkProtection(owner, guarded) && !IsRetainedNetworkProtectionUnowned() &&
        !SetNetworkProtectionUser(account_a) && !PersistedIntent().established,
        "another account's new attempt replaces the block and owns it while it runs");

  // The owner becomes durable only once the tunnel's exceptions committed.
  // Promotion commits the persistent policy, its boot-time blocks, the
  // tunnel's dynamic exceptions, then rewrites the persistent record.
  fail_commit_after = 2;
  Check(!PromoteNetworkProtection(owner, kTunnel, guarded) && !PersistedIntent().established &&
        PersistedIntent().user.empty() && !Permitted(ordinary),
        "a promotion whose tunnel exceptions fail to commit leaves the record pending");
  fail_commit_after = -1;
  SimulateCrash();
  Check(RestoreNetworkProtection(&recovered) && recovered.empty() && IsRetainedNetworkProtectionUnowned(),
        "so a restart after it restores no ownership lock");
  Check(SetNetworkProtectionUser(account_b) && PrepareNetworkProtection(owner, guarded), "account B retries");
  fail_commit_after = 3;
  Check(PromoteNetworkProtection(owner, kTunnel, guarded) && IsTunnelNetworkProtectionActive(owner) &&
        !PersistedIntent().established && PersistedIntent().user.empty(),
        "a tunnel whose owner could not be recorded keeps working; its record stays pending");
  fail_commit_after = -1;
  Check(PrepareNetworkProtectionForInternalStop() && !PersistedIntent().established,
        "and an internal stop keeps it pending");
  Check(PrepareNetworkProtection(owner, guarded), "account B reconnects");

  Check(PromoteNetworkProtection(owner, kTunnel, guarded), "account B's tunnel comes up");
  intent = PersistedIntent();
  Check(intent.established && intent.user == account_b, "tunnel-up makes the owner durable");
  Check(PrepareNetworkProtectionForInternalStop() && PersistedIntent().established &&
        PersistedIntent().user == account_b, "an internal stop of a tunnel keeps its durable owner");
  SimulateCrash();
  Check(RestoreNetworkProtection(&recovered) && recovered == account_b && !IsRetainedNetworkProtectionUnowned() &&
        !SetNetworkProtectionUser(account_a) && ReadPersistedAsUi().user == account_b && !Permitted(ordinary),
        "after a restart an established policy brings its owner back");
  Check(SetNetworkProtectionUser(account_b) && PrepareNetworkProtection(owner, guarded) &&
        !PersistedIntent().established && PersistedIntent().user.empty(),
        "the owner's next attempt is again a pending one");
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty() && !provider_present,
        "pending ownership fixture removed");

  // The owner's window is shown in the session of another account.
  Check(SetNetworkProtectionUser(account_a, account_b) && PrepareNetworkProtection(owner, guarded) &&
        PersistedIntent().session_user.empty() && PromoteNetworkProtection(owner, kTunnel, guarded) &&
        PersistedIntent().user == account_a && PersistedIntent().session_user == account_b,
        "AUDIT8516-294 the account of the session is persisted with the durable owner only");
  SimulateCrash();
  std::string recovered_session;
  Check(RestoreNetworkProtection(&recovered, &recovered_session) && recovered == account_a &&
        recovered_session == account_b && ReadPersistedAsUi().user == account_a && !Permitted(ordinary),
        "AUDIT8516-294 a restart brings both back");
  Check(DisableNetworkProtection(owner) && sessions.empty() && active_filters.empty() && !provider_present,
        "session account fixture removed");

  // Format: a pending record never names an account; an established one must.
  fuzevpn_network_persistence::Intent established;
  established.user = account_a;
  auto bytes = fuzevpn_network_persistence::Encode(established);
  Check(!bytes.empty() && !(bytes[6] & fuzevpn_network_persistence::kPendingFlag), "established encoding");
  bytes[6] |= fuzevpn_network_persistence::kPendingFlag;
  FWP_BYTE_BLOB blob{static_cast<UINT32>(bytes.size()), bytes.data()};
  fuzevpn_network_persistence::Intent decoded;
  Check(!fuzevpn_network_persistence::Decode(blob, &decoded), "a pending record that names an account is damaged");
  established.user.clear();
  Check(fuzevpn_network_persistence::Encode(established).empty(), "an established record needs an owner");
  auto pending = established;
  pending.established = false;
  pending.user = account_a;
  bytes = fuzevpn_network_persistence::Encode(pending);
  blob = {static_cast<UINT32>(bytes.size()), bytes.data()};
  Check(bytes.size() == 8 && fuzevpn_network_persistence::Decode(blob, &decoded) && !decoded.established &&
        decoded.user.empty(), "a pending record round-trips without its live owner");
  pending.session_user = account_b;
  Check(fuzevpn_network_persistence::Encode(pending) == bytes, "a pending record names no session either");
  established.user = established.session_user = account_a;
  const auto alone = fuzevpn_network_persistence::Encode(established);
  Check(alone.size() == 8 + account_a.size() && !(alone[6] & fuzevpn_network_persistence::kSessionUserFlag),
        "an owner in its own session keeps the format earlier builds read");
  established.session_user = account_b;
  bytes = fuzevpn_network_persistence::Encode(established);
  blob = {static_cast<UINT32>(bytes.size()), bytes.data()};
  Check(fuzevpn_network_persistence::Decode(blob, &decoded) && decoded.user == account_a &&
        decoded.session_user == account_b, "AUDIT8516-294 the account of the session round-trips");
  for (UINT32 size = 0; size < bytes.size(); ++size) {
    blob.size = size;
    Check(!fuzevpn_network_persistence::Decode(blob, &decoded), "a truncated record is damaged");
  }
  bytes.push_back('1');
  blob = {static_cast<UINT32>(bytes.size()), bytes.data()};
  Check(!fuzevpn_network_persistence::Decode(blob, &decoded), "trailing bytes are damaged");
  bytes = alone;
  bytes[6] |= fuzevpn_network_persistence::kSessionUserFlag;
  bytes.push_back(static_cast<UINT8>(account_a.size()));
  bytes.insert(bytes.end(), account_a.begin(), account_a.end());
  blob = {static_cast<UINT32>(bytes.size()), bytes.data()};
  Check(!fuzevpn_network_persistence::Decode(blob, &decoded), "a session account equal to the owner is damaged");
}
}  // namespace capture

// ---- Domain resolver ------------------------------------------------------
// The production resolver over the captured filters: its registry, route and
// service calls are doubled below, its loopback listeners are never opened.
#include <mstcpip.h>
#include <bcrypt.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <optional>
#include <shared_mutex>
#include <thread>
#include "../runner/openvpn_dco_reclaim.h"
#include "../runner/split_tunnel_dns.h"
#include "../runner/split_tunnel_domain_state.h"
#include "../runner/split_tunnel_domains.h"
#include "../runner/split_tunnel_sockets.h"
#pragma comment(lib, "bcrypt.lib")

// The only symbol of privileged_broker.h the resolver uses; that header needs
// Flutter, which this target does not have.
#define RUNNER_PRIVILEGED_BROKER_H_
inline std::string FormatNativeDiagnosticTimestamp(const SYSTEMTIME&) { return "test"; }
bool WriteUserDiagnostic(const std::string&, const std::string&, bool) { return true; }

namespace resolver {
// Routes and NRPT rules exactly as split_tunnel_domains.cpp asks for them.
std::vector<MIB_IPFORWARD_ROW2> routes;
using Rules = std::map<std::wstring, std::wstring>;  // rule name -> DNS server
Rules nrpt_rules;   // in the DNS client's own table
Rules group_rules;  // in Group Policy's, which replaces it as long as it exists
bool group_policy = false;
struct OpenedKey { Rules* table; std::wstring rule; };  // no rule: the table itself
std::map<HKEY, OpenedKey> open_keys;
ULONG_PTR next_key = 0x1000;

bool SameHostRoute(const MIB_IPFORWARD_ROW2& left, const MIB_IPFORWARD_ROW2& right) {
  return left.InterfaceLuid.Value == right.InterfaceLuid.Value &&
         left.DestinationPrefix.PrefixLength == right.DestinationPrefix.PrefixLength &&
         left.DestinationPrefix.Prefix.si_family == right.DestinationPrefix.Prefix.si_family &&
         std::memcmp(&left.DestinationPrefix.Prefix.Ipv4.sin_addr,
                     &right.DestinationPrefix.Prefix.Ipv4.sin_addr, 4) == 0;
}
bool HasHostRoute(const char* address, UINT64 luid) {
  const auto prefix = fuzevpn::MakeIpPrefix(address);
  return std::any_of(routes.begin(), routes.end(), [&](const MIB_IPFORWARD_ROW2& row) {
    return row.InterfaceLuid.Value == luid && row.DestinationPrefix.PrefixLength == 32 &&
           std::memcmp(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, prefix.bytes.data(), 4) == 0;
  });
}
// What the machine routes through its other adapters.
std::vector<MIB_IPFORWARD_ROW2> other_routes;
MIB_IPFORWARD_ROW2 OtherRoute(const char* destination, UINT64 luid, const char* gateway, ULONG metric) {
  const auto prefix = fuzevpn::MakeIpPrefix(destination);
  MIB_IPFORWARD_ROW2 row{};
  row.InterfaceLuid.Value = luid;
  row.DestinationPrefix.Prefix.si_family = AF_INET;
  std::memcpy(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, prefix.bytes.data(), 4);
  row.DestinationPrefix.PrefixLength = prefix.length;
  row.NextHop.Ipv4.sin_family = AF_INET;
  InetPtonA(AF_INET, gateway, &row.NextHop.Ipv4.sin_addr);
  row.Metric = metric;
  return row;
}
// "adapter gateway" of the only host route to an address.
std::string HostRouteTo(const char* address) {
  const auto prefix = fuzevpn::MakeIpPrefix(address);
  std::string found;
  for (const auto& row : routes) {
    if (row.DestinationPrefix.PrefixLength != 32 ||
        std::memcmp(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, prefix.bytes.data(), 4) != 0) continue;
    char gateway[INET_ADDRSTRLEN]{};
    InetNtopA(AF_INET, &row.NextHop.Ipv4.sin_addr, gateway, sizeof(gateway));
    found += (found.empty() ? "" : " + ") + std::to_string(row.InterfaceLuid.Value) + " " + gateway;
  }
  return found;
}
NETIO_STATUS WINAPI GetTable(ADDRESS_FAMILY, PMIB_IPFORWARD_TABLE2* table) {
  *table = AllocateMibTable<MIB_IPFORWARD_TABLE2, MIB_IPFORWARD_ROW2>(
      static_cast<ULONG>(routes.size() + other_routes.size() + 1));
  auto& gateway = (*table)->Table[0];
  gateway.InterfaceLuid.Value = capture::kPhysical;
  gateway.DestinationPrefix.Prefix.si_family = AF_INET;
  gateway.NextHop.Ipv4.sin_family = AF_INET;
  gateway.NextHop.Ipv4.sin_addr.s_addr = htonl(0xC0A80101);  // 192.168.1.1
  std::copy(other_routes.begin(), other_routes.end(),
            std::copy(routes.begin(), routes.end(), (*table)->Table + 1));
  return NO_ERROR;
}
NETIO_STATUS WINAPI GetInterface(PMIB_IPINTERFACE_ROW row) {
  row->Connected = TRUE;
  row->Metric = 10;
  return NO_ERROR;
}
NETIO_STATUS WINAPI GetRoute(PMIB_IPFORWARD_ROW2 row) {
  for (const auto& known : routes)
    if (SameHostRoute(known, *row)) { *row = known; return NO_ERROR; }
  return ERROR_NOT_FOUND;
}
NETIO_STATUS WINAPI CreateRoute(const MIB_IPFORWARD_ROW2* row) {
  auto copy = *row;
  if (GetRoute(&copy) == NO_ERROR) return ERROR_OBJECT_ALREADY_EXISTS;
  routes.push_back(*row);
  return NO_ERROR;
}
DWORD route_delete_status = NO_ERROR;
NETIO_STATUS WINAPI DeleteRoute(const MIB_IPFORWARD_ROW2* row) {
  if (route_delete_status != NO_ERROR) return route_delete_status;
  for (auto it = routes.begin(); it != routes.end(); ++it)
    if (SameHostRoute(*it, *row)) { routes.erase(it); return NO_ERROR; }
  return ERROR_NOT_FOUND;
}
LSTATUS OpenKey(Rules* table, const std::wstring& rule, HKEY* key) {
  *key = reinterpret_cast<HKEY>(++next_key);
  open_keys[*key] = {table, rule};
  return ERROR_SUCCESS;
}
LSTATUS WINAPI RegOpen(HKEY root, LPCWSTR name, DWORD, REGSAM, PHKEY key) {
  const std::wstring path = name, table_name = L"\\DnsPolicyConfig";
  if (root == HKEY_LOCAL_MACHINE && path == L"SOFTWARE\\Policies") return OpenKey(nullptr, L"", key);
  const auto table_end = path.find(table_name);
  if (root != HKEY_LOCAL_MACHINE || table_end == std::wstring::npos) return ERROR_FILE_NOT_FOUND;
  const bool local = path.find(L"Dnscache") != std::wstring::npos;
  if (!local && !group_policy) return ERROR_FILE_NOT_FOUND;
  Rules* table = local ? &nrpt_rules : &group_rules;
  const auto rule = path.substr(table_end + table_name.size());
  if (rule.empty()) return OpenKey(table, L"", key);
  return table->count(rule.substr(1)) ? OpenKey(table, rule.substr(1), key) : ERROR_FILE_NOT_FOUND;
}
LSTATUS WINAPI RegCreate(HKEY parent, LPCWSTR name, DWORD, LPWSTR, DWORD, REGSAM,
                         const LPSECURITY_ATTRIBUTES, PHKEY key, LPDWORD) {
  if (parent == HKEY_LOCAL_MACHINE) return RegOpen(parent, name, 0, 0, key);
  capture::Check(open_keys.count(parent) == 1 && open_keys[parent].table, "a rule is created in the policy table");
  Rules* table = open_keys[parent].table;
  (*table)[name];
  return OpenKey(table, name, key);
}
LSTATUS WINAPI RegSet(HKEY key, LPCWSTR value, DWORD, DWORD, const BYTE* data, DWORD) {
  const auto& opened = open_keys.at(key);
  if (std::wstring(value) == L"GenericDNSServers")
    opened.table->at(opened.rule) = reinterpret_cast<const wchar_t*>(data);
  return ERROR_SUCCESS;
}
LSTATUS WINAPI RegEnum(HKEY key, DWORD index, LPWSTR name, LPDWORD length, LPDWORD, LPWSTR, LPDWORD, PFILETIME) {
  const auto& rules = *open_keys.at(key).table;
  if (index >= rules.size()) return ERROR_NO_MORE_ITEMS;
  const auto& rule = std::next(rules.begin(), index)->first;
  wcscpy_s(name, *length, rule.c_str());
  *length = static_cast<DWORD>(rule.size());
  return ERROR_SUCCESS;
}
LSTATUS delete_status = ERROR_SUCCESS;
std::function<void()> before_delete;
LSTATUS WINAPI RegDelete(HKEY key, LPCWSTR name) {
  if (before_delete) before_delete();
  if (delete_status != ERROR_SUCCESS) return delete_status;
  return open_keys.at(key).table->erase(name) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
}
// The resolver's watch over the machine's policies: what Windows would signal.
std::atomic<HANDLE> policy_event{nullptr};
std::atomic<int> policy_watches{0};
LSTATUS watch_status = ERROR_SUCCESS;
LSTATUS WINAPI RegNotify(HKEY, BOOL subtree, DWORD filter, HANDLE event, BOOL asynchronous) {
  capture::Check(subtree && asynchronous && event &&
                 filter == (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC),
                 "policies are watched for new or removed keys, whichever thread asks");
  if (watch_status != ERROR_SUCCESS) return watch_status;
  policy_event = event;
  ++policy_watches;
  return ERROR_SUCCESS;
}
// Shortens the resolver's intervals; a wait without a limit stays one.
std::atomic<DWORD> wait_divisor{1};
DWORD WINAPI Wait(DWORD count, const HANDLE* handles, BOOL all, DWORD milliseconds) {
  return WaitForMultipleObjects(count, handles, all,
                                milliseconds == INFINITE ? INFINITE : milliseconds / wait_divisor);
}
LSTATUS WINAPI RegClose(HKEY key) { open_keys.erase(key); return ERROR_SUCCESS; }
SC_HANDLE WINAPI OpenManager(LPCWSTR, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(ULONG_PTR(1)); }
SC_HANDLE WINAPI OpenDnsClient(SC_HANDLE, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(ULONG_PTR(2)); }
bool dns_client_answers = true;
DWORD dns_client_error = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
BOOL WINAPI Control(SC_HANDLE, DWORD, LPSERVICE_STATUS) {
  if (!dns_client_answers) SetLastError(dns_client_error);
  return dns_client_answers;
}
BOOL WINAPI CloseService(SC_HANDLE) { return TRUE; }
// Open TCP connections of the machine: remote IPv4 address -> state.
std::map<std::string, DWORD> connections;
bool connections_readable = true;
ULONG WINAPI TcpTable(PMIB_TCPTABLE2 table, PULONG size, BOOL) {
  if (!connections_readable) return ERROR_ACCESS_DENIED;
  const auto needed = static_cast<ULONG>(offsetof(MIB_TCPTABLE2, table) + connections.size() * sizeof(MIB_TCPROW2));
  const bool fits = table && *size >= needed;
  *size = needed;
  if (!fits) return ERROR_INSUFFICIENT_BUFFER;
  table->dwNumEntries = static_cast<DWORD>(connections.size());
  auto* row = table->table;
  for (const auto& [address, state] : connections) {
    *row = {};
    row->dwState = state;
    std::memcpy(&row->dwRemoteAddr, fuzevpn::MakeIpPrefix(address.c_str()).bytes.data(), 4);
    ++row;
  }
  return NO_ERROR;
}
ULONG WINAPI Tcp6Table(PMIB_TCP6TABLE2, PULONG, BOOL) { return ERROR_NOT_SUPPORTED; }
HMODULE WINAPI NoLibrary(LPCWSTR, HANDLE, DWORD) { return nullptr; }
// The announcement of a changed policy never leaves the test.
std::atomic<int> policy_announcements{0};
LONG NTAPI Announce(__int64, __int64, __int64, unsigned int, __int64) {
  ++policy_announcements;
  return 0;
}
FARPROC WINAPI Export(HMODULE, LPCSTR name) {
  capture::Check(std::string(name) == "RtlPublishWnfStateData", "resolver fixture: unexpected system call");
  return reinterpret_cast<FARPROC>(&Announce);
}

// The upstream sockets are real; only the destination of connect() is
// replaced, by a UDP server of this test on 127.0.0.1 that stands for whoever
// answers. Off, every opening fails.
struct Upstream {
  bool enabled = false;
  SOCKET server = INVALID_SOCKET;
  sockaddr_in address{};
  // What the resolver did since the last question.
  int sent = 0, tcp_connects = 0;
  bool held = true;  // every connected socket was held to the tunnel
  std::string destination;
  // What the server answers, and what happens before it does.
  std::string answer = "198.51.100.20";
  bool truncated = false;
  // Set, they replace that answer: the three record counts, then the records.
  std::vector<std::uint8_t> sections;
  std::function<void()> before_answer;
};
Upstream upstream;

// The loopback index stands for the tunnel's: setsockopt() refuses an index
// that no interface has.
constexpr NET_IFINDEX kTunnelIndex = 1;
NETIO_STATUS WINAPI LuidToIndex(const NET_LUID* luid, PNET_IFINDEX index) {
  const auto link = capture::links.find(luid->Value);
  if (luid->Value != capture::kTunnel ||
      (link != capture::links.end() && link->second == capture::Link::removed)) return ERROR_FILE_NOT_FOUND;
  *index = kTunnelIndex;
  return NO_ERROR;
}
SOCKET OpenSocket(int family, int type, int protocol) {
  return upstream.enabled ? fuzevpn::OpenSplitTunnelSocket(family, type, protocol) : INVALID_SOCKET;
}
int WSAAPI Connect(SOCKET socket, const sockaddr* address, int) {
  const auto* target = reinterpret_cast<const sockaddr_in*>(address);
  char text[INET_ADDRSTRLEN]{};
  DWORD held = 0;
  int type = 0, size = sizeof(held);
  capture::Check(target->sin_family == AF_INET && InetNtopA(AF_INET, &target->sin_addr, text, sizeof(text)) &&
                 getsockopt(socket, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<char*>(&held), &size) == 0,
                 "resolver fixture: unexpected VPN DNS server");
  size = sizeof(type);
  getsockopt(socket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size);
  // As Windows does: a held socket never leaves its interface, which has no
  // route once its link is down. Any other one takes the default route.
  const auto link = capture::links.find(capture::kTunnel);
  if (held != 0 && link != capture::links.end() && link->second != capture::Link::up) {
    WSASetLastError(WSAENETUNREACH);
    return SOCKET_ERROR;
  }
  upstream.held = upstream.held && held != 0;
  upstream.destination = std::string(text) + ":" + std::to_string(ntohs(target->sin_port));
  if (type == SOCK_STREAM) {  // counted, never opened
    ++upstream.tcp_connects;
    WSASetLastError(WSAECONNREFUSED);
    return SOCKET_ERROR;
  }
  // The held socket still reaches the test's server: the index is loopback's.
  return connect(socket, reinterpret_cast<const sockaddr*>(&upstream.address), sizeof(upstream.address));
}
int WSAAPI Send(SOCKET socket, const char* bytes, int size, int flags) {
  if (send(socket, bytes, size, flags) != size) return SOCKET_ERROR;
  ++upstream.sent;
  std::vector<std::uint8_t> reply(512);
  sockaddr_in client{};
  int client_size = sizeof(client);
  capture::Check(recvfrom(upstream.server, reinterpret_cast<char*>(reply.data()), static_cast<int>(reply.size()), 0,
                          reinterpret_cast<sockaddr*>(&client), &client_size) == size,
                 "resolver fixture: the question crosses the loopback");
  reply.resize(static_cast<std::size_t>(size));
  // One A record for the name of the question, or an empty truncated answer.
  reply[2] = upstream.truncated ? 0x83 : 0x81;
  reply[3] = 0x80;
  if (!upstream.sections.empty()) {
    std::copy_n(upstream.sections.begin(), 6, reply.begin() + 6);
    reply.insert(reply.end(), upstream.sections.begin() + 6, upstream.sections.end());
  } else if (!upstream.truncated) {
    reply[7] = 1;
    reply.insert(reply.end(), {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4});
    const auto address = fuzevpn::MakeIpPrefix(upstream.answer);
    reply.insert(reply.end(), address.bytes.begin(), address.bytes.begin() + 4);
  }
  if (upstream.before_answer) upstream.before_answer();
  capture::Check(sendto(upstream.server, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()), 0,
                        reinterpret_cast<const sockaddr*>(&client), client_size) == static_cast<int>(reply.size()),
                 "resolver fixture: the answer crosses the loopback");
  return size;
}
// The resolver's own address is never bound: a free port of 127.0.0.1 stands
// for it, or a refusal.
int bind_error = 0;
int WSAAPI Bind(SOCKET socket, const sockaddr* address, int) {
  const auto* wanted = reinterpret_cast<const sockaddr_in*>(address);
  capture::Check(ntohl(wanted->sin_addr.s_addr) == 0x7F412B15 && ntohs(wanted->sin_port) == 53,
                 "resolver fixture: the resolver listens on 127.65.43.21:53");
  if (bind_error != 0) {
    WSASetLastError(bind_error);
    return SOCKET_ERROR;
  }
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return bind(socket, reinterpret_cast<const sockaddr*>(&local), sizeof(local));
}
}  // namespace resolver

#undef GetIpForwardTable2
#define GetIpForwardTable2 resolver::GetTable
#undef ConvertInterfaceLuidToIndex
#define ConvertInterfaceLuidToIndex resolver::LuidToIndex
#define GetIpInterfaceEntry resolver::GetInterface
#define GetIpForwardEntry2 resolver::GetRoute
#define CreateIpForwardEntry2 resolver::CreateRoute
#define DeleteIpForwardEntry2 resolver::DeleteRoute
#define RegOpenKeyExW resolver::RegOpen
#define RegCreateKeyExW resolver::RegCreate
#define RegSetValueExW resolver::RegSet
#define RegEnumKeyExW resolver::RegEnum
#define RegDeleteTreeW resolver::RegDelete
#define RegCloseKey resolver::RegClose
#define RegNotifyChangeKeyValue resolver::RegNotify
#define WaitForMultipleObjects resolver::Wait
#define OpenSCManagerW resolver::OpenManager
#define OpenServiceW resolver::OpenDnsClient
#define ControlService resolver::Control
#define CloseServiceHandle resolver::CloseService
#define LoadLibraryExW resolver::NoLibrary
#define GetProcAddress resolver::Export
#define GetTcpTable2 ::resolver::TcpTable
#define GetTcp6Table2 ::resolver::Tcp6Table
#define OpenSplitTunnelSocket ::resolver::OpenSocket
#define bind ::resolver::Bind
#define connect ::resolver::Connect
#define send ::resolver::Send
#pragma include_alias(<openvpn/win/fuze_network_journal.hpp>, <../tests/network_journal_stub.h>)
#define private public
#include "../runner/split_tunnel_domains.cpp"
#undef private
#undef GetProcAddress
#undef bind
#undef connect
#undef send

namespace capture {
// The production router without its loopback listeners: marking the session as
// already running makes Attach skip StartListeners (sockets), nothing else.
fuzevpn::Router& AttachRouter(const fuzevpn::SplitTunnelDomainSession& session) {
  auto& router = fuzevpn::TheRouter();
  if (!router.state_.running) {
    router.rule_name_ = L"FuzeVPNSplitDomainV1-1-1";
    router.state_.session = session;
    router.state_.running = true;
    router.stopping_ = false;  // StartListeners clears what the last stop set
  }
  Check(fuzevpn::AttachSplitTunnelDomains(session) && router.attached_,
        "the domain resolver attaches to the promoted tunnel");
  return router;
}

NetworkProtectionOptions DomainOptions(bool kill_switch, const char* mode) {
  auto options = SplitOptions(kill_switch, mode, {"203.0.113.0/24"}, false);
  options.split.domains = {"example.test"};
  return options;
}

void ResetTransports() { pending_transport = attempt_transport = established_transport = {}; }

// The service restarts, finds the account's AmneziaWG policy, then the UI
// prepares the protection before it resumes. The stored profile is opened
// only for the account IsNetworkProtectionUser still names at that point.
void ReconnectOwnerAfterRestart() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const std::string person = "S-1-5-21-123-456-789-1001", other = "S-1-5-21-123-456-789-1002";
  const std::vector<std::string> endpoint{"198.51.100.7:51821"};
  NetworkProtectionOptions options;
  options.amneziawg = true;
  std::string service, recovered;
  Check(CurrentProcessAccount(&service) == ERROR_SUCCESS && service != person, "the service has its own account");
  ResetTransports();
  service_runtime = true;
  Check(!IsNetworkProtectionUser(person), "no policy, no owner");
  Check(SetNetworkProtectionUser(person) && !IsNetworkProtectionUser(person) &&
        DeclareNetworkProtectionEngineEndpoints(owner, endpoint, true) &&
        PrepareNetworkProtection(owner, options) && PromoteNetworkProtection(owner, kTunnel, options, false) &&
        ConfirmAmneziaWgNetworkProtection(kTunnel) && PersistedIntent().user == person,
        "an established AmneziaWG tunnel records its account");
  SimulateCrash();
  ResetTransports();
  Check(RestoreNetworkProtection(&recovered) && recovered == person && IsNetworkProtectionUser(person) &&
        SetNetworkProtectionUser(person) && IsAmneziaWgNetworkProtection(),
        "a restart brings the policy and its account back");
  std::string persisted;
  Check(PrepareNetworkProtection(owner, options) && IsAmneziaWgNetworkProtection() &&
        ReadPersistedNetworkProtection(nullptr, nullptr, &persisted) == PersistedNetworkProtection::present &&
        persisted == service && IsNetworkProtectionUser(person),
        "AUDIT8516-108 the prepared reconnect still belongs to the account its record no longer names");
  Check(!IsNetworkProtectionUser(other) && !IsNetworkProtectionUser(service) && !IsNetworkProtectionUser(""),
        "no other account may resume it");
  SimulateCrash();
  Check(RestoreNetworkProtection(&recovered) && recovered.empty() && SetNetworkProtectionUser(person) &&
        !IsNetworkProtectionUser(person), "a restored block that lost its owner is nobody's");
  service_runtime = false;
  Check(DisableNetworkProtection(owner) && active_filters.empty(), "reconnect owner fixture removed");
  ResetTransports();
}

// A missing WireGuard host (quarantine, damaged disk) never keeps the service
// from restoring a retained kill switch, nor Disconnect from removing it.
void MissingTunnelHost() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const std::string user = "S-1-5-21-123-456-789-1001";
  const auto ordinary = To("198.51.100.1", 443);
  const NetworkProtectionOptions guarded;
  std::string restored;
  ResetTransports();
  links.clear();
  Check(SetNetworkProtectionUser(user) && PrepareNetworkProtection(owner, guarded) &&
        PromoteNetworkProtection(owner, kTunnel, guarded), "missing host: WireGuard kill switch");
  absent_executables = {L"fuzevpn-tunnel.exe"};
  Check(PrepareNetworkProtectionForInternalStop(), "missing host: a service stop keeps the block");
  SimulateCrash();
  Check(!Permitted(ordinary), "missing host: the block survives the service");
  Check(RestoreNetworkProtection(&restored) && restored == user && !Permitted(ordinary),
        "missing host: the service restores the retained kill switch");
  Check(!PrepareNetworkProtection(owner, guarded) && !Permitted(ordinary),
        "missing host: a new connection is still refused, and stays blocked");
  Check(DisableNetworkProtection(owner) && active_filters.empty() && Permitted(ordinary),
        "missing host: Disconnect removes the block");
  absent_executables.clear();
  ResetTransports();
}

// AUDIT151-90 and AUDIT8516-263: the filtering engine restarted while this
// process lives. Its sessions are lost, the persistent block is not.
void FilteringEngineRestart() {
  const auto ordinary = To("198.51.100.1", 443);
  const std::string user = "S-1-5-21-123-456-789-1001";
  for (const auto owner : {NetworkProtectionOwner::wire_guard, NetworkProtectionOwner::open_vpn}) {
    for (const bool kill_switch : {true, false}) {
      const NetworkProtectionOptions options{kill_switch, true, true};
      ResetTransports();
      Check(SetNetworkProtectionUser(user) && PrepareNetworkProtection(owner, options) &&
            PromoteNetworkProtection(owner, kTunnel, options), "AUDIT151-90: a tunnel is up");
      RestartFilteringEngine();
      Check(Permitted(ordinary) == !kill_switch, "AUDIT151-90: only the kill switch survives the engine");
      if (kill_switch) {
        open_status = RPC_S_SERVER_UNAVAILABLE;
        Check(!DisableNetworkProtection(owner) && !Permitted(ordinary) && !IsNetworkProtectionActive(owner) &&
              protection_lifecycle.IsActive(owner),
              "AUDIT151-90: an engine still stopped keeps the block for a later Disconnect");
        open_status = ERROR_SUCCESS;
        fail_commit = true;
        Check(!DisableNetworkProtection(owner) && !Permitted(ordinary) && protection_lifecycle.IsActive(owner),
              "AUDIT151-90: a refused removal is still a failure");
        fail_commit = false;
      }
      Check(DisableNetworkProtection(owner) && active_filters.empty() && !provider_present && sessions.empty() &&
            Permitted(ordinary), "AUDIT151-90: Disconnect removes the block without restarting the service");
    }
  }

  // The retained block of a restarted service, already prepared.
  const auto owner = NetworkProtectionOwner::wire_guard;
  const NetworkProtectionOptions guarded;
  for (const bool established : {false, true}) {
    Check(SetNetworkProtectionUser(user) && PrepareNetworkProtection(owner, guarded) &&
          (!established || PromoteNetworkProtection(owner, kTunnel, guarded)), "AUDIT8516-263: a connection");
    SimulateCrash();
    std::string recovered;
    Check(RestoreNetworkProtection(&recovered) && !Permitted(ordinary), "AUDIT8516-263: the block is restored");
    events.clear();
    Check(PrepareNetworkProtectionForInternalStop() && events.empty(),
          "AUDIT8516-263: a verified block is left alone");
    RestartFilteringEngine();
    open_status = RPC_S_SERVER_UNAVAILABLE;
    Check(!PrepareNetworkProtectionForInternalStop() && !Permitted(ordinary),
          "AUDIT8516-263: nothing is confirmed while the engine is stopped");
    open_status = ERROR_SUCCESS;
    Check(PrepareNetworkProtectionForInternalStop() && !Permitted(ordinary) && IsNetworkProtectionStateKnown(),
          "AUDIT8516-263: the internal stop installs the block again instead of never ending");
    // A single filter removed by another tool, then the provider disabled.
    active_filters.erase(std::find_if(active_filters.begin(), active_filters.end(), [](const auto& entry) {
      return entry.second.action == FWP_ACTION_BLOCK && !(entry.second.flags & FWPM_FILTER_FLAG_BOOTTIME) &&
             entry.second.layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    }));
    Check(!IsNetworkProtectionStateKnown() && PrepareNetworkProtectionForInternalStop() && !Permitted(ordinary),
          "AUDIT8516-263: a removed filter is put back");
    disabled_provider = true;
    Check(!IsNetworkProtectionStateKnown() && PrepareNetworkProtectionForInternalStop() &&
          IsNetworkProtectionStateKnown(), "AUDIT8516-263: a disabled provider is replaced");
    Check(PersistedIntent().established == established && IsRetainedNetworkProtectionUnowned() == !established &&
          PersistedIntent().user == (established ? user : std::string()),
          "AUDIT8516-263: the block keeps its owner, or its absence of owner");
    Check(SetNetworkProtectionUser(user) && DisableNetworkProtection(owner) && active_filters.empty(),
          "AUDIT8516-263: fixture removed");
  }
  ResetTransports();
}

// AUDIT8516-237: only the connect reply named the included ranges without a
// route. The state repeats them while their tunnel is up.
void UnroutedRangesInStatus() {
  constexpr auto open_vpn = NetworkProtectionOwner::open_vpn, wire_guard = NetworkProtectionOwner::wire_guard;
  const std::vector<fuzevpn::IpPrefix> ranges{fuzevpn::MakeIpPrefix("2001:db8::/32")};
  const auto reports = [&](NetworkProtectionOwner owner) {
    const auto status = GetNetworkProtectionStatus(owner);
    return status.unrouted && status.unrouted->size() == 1 &&
           fuzevpn::SameIpPrefix(status.unrouted->front(), ranges.front());
  };
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "AUDIT8516-237 fixture owner");
  for (const bool kill_switch : {true, false}) {
    ResetTransports();
    const NetworkProtectionOptions options{kill_switch, true, true};
    Check(PrepareNetworkProtection(open_vpn, options) && PromoteNetworkProtection(open_vpn, kTunnel, options) &&
          !GetNetworkProtectionStatus(open_vpn).unrouted, "AUDIT8516-237 nothing is claimed before the engine says so");
    SetSplitTunnelUnroutedRanges(open_vpn, ranges);
    Check(reports(open_vpn) && !GetNetworkProtectionStatus(wire_guard).unrouted,
          "AUDIT8516-237 the state of the tunnel repeats its ranges without a route");
    // OpenVPN reconnects by itself, on another adapter: the same tunnel.
    Check(PromoteNetworkProtection(open_vpn, 43, options) && reports(open_vpn),
          "AUDIT8516-237 a tunnel that reconnects keeps them");
    SetSplitTunnelUnroutedRanges(open_vpn, {});
    const auto none = GetNetworkProtectionStatus(open_vpn);
    Check(none.unrouted && none.unrouted->empty(), "AUDIT8516-237 every range having a route is said as well");
    SetSplitTunnelUnroutedRanges(open_vpn, ranges);
    // The next attempt is another tunnel, whatever its protocol.
    Check(PrepareNetworkProtection(open_vpn, options) && !GetNetworkProtectionStatus(open_vpn).unrouted &&
          PromoteNetworkProtection(open_vpn, kTunnel, options) && !GetNetworkProtectionStatus(open_vpn).unrouted,
          "AUDIT8516-237 a new attempt forgets them");
    SetSplitTunnelUnroutedRanges(open_vpn, ranges);
    Check(DisableNetworkProtection(open_vpn) && !GetNetworkProtectionStatus(open_vpn).unrouted &&
          active_filters.empty(), "AUDIT8516-237 no tunnel, no range");
  }
  ResetTransports();
}

// AUDIT8516-140: an OpenVPN session without the kill switch, lost and still
// retrying in the service, comes back once a newer connection has its policy.
void SessionComingBackByItself() {
  constexpr auto wire_guard = NetworkProtectionOwner::wire_guard, open_vpn = NetworkProtectionOwner::open_vpn;
  const NetworkProtectionOptions armed, off{false, true, true};
  const auto ordinary = To("198.51.100.1", 443);
  auto old_tunnel = ordinary, new_tunnel = ordinary;
  old_tunnel.luid = 43;
  new_tunnel.luid = kTunnel;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "AUDIT8516-140 fixture owner");
  for (const auto preparing : {wire_guard, open_vpn}) {
    ResetTransports();
    Check(PrepareNetworkProtection(preparing, armed), "AUDIT8516-140 a new connection arms the kill switch");
    Check(!PromoteNetworkProtection(open_vpn, 43, off),
          "AUDIT8516-140 the old session must not replace the kill switch that was just armed");
    const auto status = GetNetworkProtectionStatus(preparing);
    Check(!Permitted(ordinary) && !Permitted(old_tunnel) && PersistedIntent().kill_switch && status.kill_switch &&
              status.phase == NetworkProtectionStatus::Phase::prepared,
          "AUDIT8516-140 the prepared block stays whole");
    Check(DisableNetworkProtection(preparing) && active_filters.empty(), "AUDIT8516-140 fixture removed");
  }
  ResetTransports();
  Check(PrepareNetworkProtection(wire_guard, off) && PromoteNetworkProtection(wire_guard, kTunnel, off),
        "AUDIT8516-140 a WireGuard tunnel without the kill switch");
  Check(!PromoteNetworkProtection(open_vpn, 43, off) && Permitted(new_tunnel) && !Permitted(old_tunnel) &&
            IsTunnelNetworkProtectionActive(wire_guard),
        "AUDIT8516-140 the old session must not take the confinement of the new tunnel");
  Check(DisableNetworkProtection(wire_guard) && active_filters.empty(), "AUDIT8516-140 fixture removed");
  ResetTransports();
}

// AUDIT8516-524: with the kill switch, a connection prepares its block while the
// former tunnel still runs. If it goes no further, that tunnel carries nothing
// more: both engines answer isConnected with the state checked here, so that no
// window shows a connection the block holds.
void PreparedOverRunningTunnel() {
  constexpr auto wire_guard = NetworkProtectionOwner::wire_guard, open_vpn = NetworkProtectionOwner::open_vpn;
  const NetworkProtectionOptions armed;
  const auto ordinary = To("198.51.100.1", 443);
  auto through = ordinary;
  through.luid = kTunnel;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "AUDIT8516-524 fixture owner");
  for (const auto running : {wire_guard, open_vpn}) {
    for (const auto preparing : {wire_guard, open_vpn}) {
      ResetTransports();
      Check(PrepareNetworkProtection(running, armed) && PromoteNetworkProtection(running, kTunnel, armed) &&
                Permitted(through) && IsTunnelNetworkProtectionActive(running),
            "AUDIT8516-524 a tunnel carries the traffic");
      Check(PrepareNetworkProtection(preparing, armed), "AUDIT8516-524 another connection prepares its block");
      const auto status = GetNetworkProtectionStatus(preparing);
      Check(!Permitted(through) && !Permitted(ordinary) && status.active && status.kill_switch &&
                status.phase == NetworkProtectionStatus::Phase::prepared,
            "AUDIT8516-524 the prepared block holds the former tunnel too");
      Check(!IsTunnelNetworkProtectionActive(wire_guard) && !IsTunnelNetworkProtectionActive(open_vpn),
            "AUDIT8516-524 no engine says that it is connected");
      Check(DisableNetworkProtection(preparing) && active_filters.empty(), "AUDIT8516-524 fixture removed");
    }
  }
  ResetTransports();
}

// AUDIT8516-261: the block left by an account's interrupted attempt admits the
// attempt of another account that armed no kill switch, and yields to its tunnel.
void RetainedBlockWithoutKillSwitch() {
  enum class Kind { ordinary, stealth, amneziawg };
  const std::string account_a = "S-1-5-21-123-456-789-1001", account_b = "S-1-5-21-123-456-789-1002";
  const auto ordinary = To("198.51.100.1", 443);
  const auto ordinary_v6 = To("2001:4860::1", 443);
  const auto ui = From(kInstalledUi, To("203.0.113.80", 443));
  const wchar_t helper[] = L"C:\\Program Files\\FuzeVPN\\fuzevpn-amneziawg.exe";
  auto tunnel = ordinary;
  tunnel.luid = kTunnel;
  std::string recovered;
  const auto closed = [&] {
    return !Permitted(ordinary) && !Permitted(ordinary_v6) && !Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) &&
           !Permitted(To("192.168.1.20", 445)) &&
           !Permitted(Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kPhysical));
  };
  const auto each = [&](NetworkProtectionOwner left_by, bool left_ipv4_only, NetworkProtectionOwner owner, Kind kind,
                        bool ipv4_only) {
    const bool stealth = kind == Kind::stealth, amneziawg = kind == Kind::amneziawg;
    NetworkProtectionOptions guarded;
    guarded.ipv4_only = left_ipv4_only;
    NetworkProtectionOptions open{false, true, true};
    open.stealth = stealth;
    open.amneziawg = amneziawg;
    open.ipv4_only = ipv4_only;
    const auto transport = stealth ? From(helper, To("198.51.100.7", 443))
                           : amneziawg ? From(helper, To("198.51.100.7", 51821, IPPROTO_UDP))
                                       : From(kEngine, To("198.51.100.7", 51820, IPPROTO_UDP));
    const auto declare = [&] {
      return stealth ? DeclareStealthTransport("198.51.100.7", 443)
             : amneziawg ? DeclareNetworkProtectionEngineEndpoints(owner, {"198.51.100.7:51821"}, true)
                         : DeclareNetworkProtectionEngineEndpoints(owner, {"198.51.100.7:51820"});
    };
    // The same block, on disk as well, and still nobody's.
    const auto holds = [&] {
      return closed() && PersistedIntent().kill_switch && !PersistedIntent().established &&
             IsRetainedNetworkProtectionUnowned() && GetNetworkProtectionStatus(owner).kill_switch;
    };
    ResetTransports();
    links.clear();
    Check(SetNetworkProtectionUser(account_a) && PrepareNetworkProtection(left_by, guarded),
          "AUDIT8516-261: an attempt with the kill switch");
    SimulateCrash();
    ResetTransports();
    Check(RestoreNetworkProtection(&recovered) && IsRetainedNetworkProtectionUnowned() &&
          closed() && !Permitted(transport) && !Permitted(ui),
          "AUDIT8516-261: after a restart its block is nobody's and closed");

    // An attempt that fails leaves the same block, still nobody's.
    Check(SetNetworkProtectionUser(account_b) && declare() && PrepareNetworkProtection(owner, open),
          "AUDIT8516-261: another account connects without the kill switch");
    Check(Permitted(transport) && Permitted(ui), "AUDIT8516-261: its attempt goes through the block");
    Check(holds(), "AUDIT8516-261: the block holds until the tunnel is up, neither claimed nor hidden");
    fail_commit_after = 2;
    Check(declare() && !PrepareNetworkProtection(owner, open) && holds(),
          "AUDIT8516-261: a failed preparation keeps it too");
    fail_commit_after = -1;
    SimulateCrash();
    ResetTransports();
    Check(closed() && !Permitted(transport) && RestoreNetworkProtection(&recovered) &&
          recovered.empty() && IsRetainedNetworkProtectionUnowned(),
          "AUDIT8516-261: a restart brings back a block without owner");

    Check(SetNetworkProtectionUser(account_b) && declare() && PrepareNetworkProtection(owner, open),
          "AUDIT8516-261: the account tries again");
    if (amneziawg) {
      // Its tunnel opens before the server has answered through it.
      Check(PromoteNetworkProtection(owner, kTunnel, open, false) && Permitted(tunnel) && holds(),
            "AUDIT8516-261: an unverified tunnel does not lift the block");
      Check(PrepareNetworkProtection(owner, open) && !Permitted(tunnel) && Permitted(transport) && holds(),
            "AUDIT8516-261: nor does its failure");
      Check(PromoteNetworkProtection(owner, kTunnel, open, false), "AUDIT8516-261: the tunnel opens again");
    }
    const auto connect = [&] {
      return amneziawg ? ConfirmAmneziaWgNetworkProtection(kTunnel) : PromoteNetworkProtection(owner, kTunnel, open);
    };
    for (const int committed : {0, 1}) {
      fail_commit_after = committed;
      Check(!connect() && Permitted(transport) && holds(),
            "AUDIT8516-261: a replacement Windows refuses, at any step, leaves the block");
      fail_commit_after = -1;
    }
    int commits = 0;
    after_commit = [&] {
      ++commits;
      Check(closed(), "AUDIT8516-261: nothing passes while the block is replaced");
    };
    Check(connect() && commits == 2, "AUDIT8516-261: the tunnel comes up");
    after_commit = nullptr;
    Check(Permitted(tunnel) && Permitted(transport) && closed() && !AnyPersistentFilter() && timer_armed &&
          IsTunnelNetworkProtectionActive(owner) && IsAmneziaWgNetworkProtection() == amneziawg &&
          !GetNetworkProtectionStatus(owner).kill_switch && !IsRetainedNetworkProtectionUnowned(),
          "AUDIT8516-261: it replaces the block with this account's own settings");
    Check(DisableNetworkProtection(owner) && active_filters.empty() && Permitted(ordinary),
          "AUDIT8516-261: Disconnect leaves nothing behind");

    // Disconnect during the attempt releases the block, whoever armed it.
    Check(SetNetworkProtectionUser(account_a) && PrepareNetworkProtection(left_by, guarded), "AUDIT8516-261: again");
    SimulateCrash();
    ResetTransports();
    Check(RestoreNetworkProtection(&recovered) && SetNetworkProtectionUser(account_b) && declare() &&
          PrepareNetworkProtection(owner, open) && DisableNetworkProtection(owner) && active_filters.empty() &&
          Permitted(ordinary), "AUDIT8516-261: Disconnect still releases it during an attempt");
  };
  constexpr auto wire_guard = NetworkProtectionOwner::wire_guard, open_vpn = NetworkProtectionOwner::open_vpn;
  for (const auto left_by : {wire_guard, open_vpn}) {
    for (const bool left_ipv4_only : {false, true}) {
      for (const bool ipv4_only : {false, true}) {
        each(left_by, left_ipv4_only, open_vpn, Kind::ordinary, ipv4_only);
        for (const auto kind : {Kind::ordinary, Kind::stealth, Kind::amneziawg})
          each(left_by, left_ipv4_only, wire_guard, kind, ipv4_only);
      }
    }
  }
  // The block of an established tunnel keeps its owner across such an attempt.
  const NetworkProtectionOptions guarded;
  for (const bool amneziawg : {false, true}) {
    for (const bool ipv4_only : {false, true}) {
      NetworkProtectionOptions open{false, true, true};
      open.amneziawg = amneziawg;
      open.ipv4_only = ipv4_only;
      ResetTransports();
      Check(SetNetworkProtectionUser(account_a) && PrepareNetworkProtection(wire_guard, guarded) &&
            PromoteNetworkProtection(wire_guard, kTunnel, guarded), "AUDIT8516-261: an established tunnel");
      SimulateCrash();
      Check(RestoreNetworkProtection(&recovered) && recovered == account_a &&
            !SetNetworkProtectionUser(account_b) && PrepareNetworkProtection(wire_guard, open) && closed() &&
            PersistedIntent().established && PersistedIntent().user == account_a &&
            !SetNetworkProtectionUser(account_b), "AUDIT8516-261: its owner still owns the block");
      Check(DisableNetworkProtection(wire_guard) && active_filters.empty(), "AUDIT8516-261: fixture removed");
    }
  }
  ResetTransports();
}

// AUDIT8516-265 and AUDIT151-75: the image alone names neither the DHCP client
// nor the engine. Any account can start svchost.exe or the service's own
// executable and have it carry its code.
void AccountBoundExceptions() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  auto dhcp4 = From(SystemService().c_str(), To("203.0.113.67", 67, IPPROTO_UDP));
  dhcp4.local_port = 68;
  auto dhcp6 = From(SystemService().c_str(), To("fe80::67", 547, IPPROTO_UDP));
  dhcp6.local_port = 546;
  dhcp6.local_address[0] = 0xfe; dhcp6.local_address[1] = 0x80;
  const auto inbound = [](Flow flow, const GUID& layer) { flow.layer = layer; return flow; };
  for (const bool kill_switch : {true, false}) {
    const NetworkProtectionOptions options{kill_switch, true, true};
    ResetTransports();
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "AUDIT8516-265: a confined tunnel");
    for (const auto& flow : {dhcp4, inbound(dhcp4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4), dhcp6,
                             inbound(dhcp6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)}) {
      Check(Permitted(As(ServiceAccount(L"Dhcp"), flow)), "AUDIT8516-265: the DHCP client keeps its lease");
      Check(!Permitted(flow) && !Permitted(As(kSystemAccount, flow)) &&
            !Permitted(As(ServiceAccount(L"Dnscache"), flow)),
            "AUDIT8516-265: another program inside svchost.exe has no DHCP exception");
    }
    for (const char* resolver : {"203.0.113.53", "2001:db8::53"}) {
      for (const UINT64 protocol : {UINT64(IPPROTO_UDP), UINT64(IPPROTO_TCP)}) {
        const auto query = From(kEngine, To(resolver, 53, protocol));
        Check(Permitted(query) && Permitted(As({"S-1-5-32-544"}, query)),
              "AUDIT151-75: the engine resolves as SYSTEM or elevated");
        Check(!Permitted(As(kUserAccount, query)) && !Permitted(As(ServiceAccount(L"Dnscache"), query)),
              "AUDIT151-75: a user's copy of the engine's process has no DNS exception");
      }
    }
    // No endpoint is declared yet: the transport may use any UDP port.
    for (const wchar_t* image : {kEngine, kTunnelImage}) {
      const auto transport = From(image, To("198.51.100.7", 51820, IPPROTO_UDP));
      Check(Permitted(transport) && !Permitted(As(kUserAccount, transport)),
            "AUDIT151-75: nor the transport exception of a connection being prepared");
    }
    Check(DisableNetworkProtection(owner) && active_filters.empty(), "AUDIT8516-265: fixture removed");
  }
  ResetTransports();
}

// AUDIT8516-264: an encrypted resolver set on an adapter answers on port 443.
// With split tunneling the DNS Client does not reach it outside the VPN either.
void EncryptedDnsInTheVpn() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const auto dns_client = [](Flow flow) {
    return As(ServiceAccount(L"Dnscache"), From(SystemService().c_str(), flow));
  };
  for (const bool kill_switch : {true, false}) {
    for (const auto& options : {SplitOptions(kill_switch, "exclude", {"203.0.113.0/24", "2001:db8::/32"}, true),
                                SplitOptions(kill_switch, "include", {"198.51.100.0/24"}, false)}) {
      const bool exclude = options.split.mode == fuzevpn::SplitTunnelMode::exclude;
      ResetTransports();
      Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
            PromoteNetworkProtection(owner, kTunnel, options), "AUDIT8516-264: a split tunnel");
      for (const char* resolver : {"203.0.113.53", "2001:db8::53", "192.168.1.1"}) {
        for (const UINT64 protocol : {UINT64(IPPROTO_TCP), UINT64(IPPROTO_UDP)}) {
          const auto https = To(resolver, 443, protocol);
          Check(Permitted(https) && Permitted(From(SystemService().c_str(), https)),
                "AUDIT8516-264: applications and other services keep these addresses");
          Check(!Permitted(dns_client(https)), "AUDIT8516-264: the DNS Client's encrypted queries stay in the VPN");
          auto inside = dns_client(https);
          inside.luid = kTunnel;
          Check(Permitted(inside), "AUDIT8516-264: through the VPN they pass");
        }
      }
      Check(SplitFiltersAreDynamic(), "AUDIT8516-264: this block never outlives the runtime");
      Check(exclude == !Permitted(To("192.0.2.80", 443)), "AUDIT8516-264: the mode is unchanged");
      Check(DisableNetworkProtection(owner) && active_filters.empty(), "AUDIT8516-264: fixture removed");
    }
  }
  // The IPv4-only guard of a lost tunnel leaves DNS alone (AUDIT8516-121).
  auto guard = SplitOptions(false, "exclude", {"203.0.113.0/24"}, false);
  guard.ipv4_only = true;
  Check(PrepareNetworkProtection(owner, guard) && Permitted(dns_client(To("203.0.113.53", 443))) &&
        DisableNetworkProtection(owner) && active_filters.empty(),
        "AUDIT8516-264: without tunnel nor kill switch nothing cuts resolution");
  ResetTransports();
}

// AUDIT151-12: the IPv4-only guard kept without the kill switch, while
// connecting or once the tunnel is lost, blocks IPv6 only.
void Ipv4OnlyGuardWithoutKillSwitch() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const auto ordinary_v4 = To("198.51.100.1", 443);
  const auto ordinary_v6 = To("2001:4860::1", 443);
  const auto forwarded_v4 = Forwarded("172.20.0.2", "198.51.100.1", kVirtualSwitch, kPhysical);
  const auto forwarded_v6 = Forwarded("fd00::2", "2001:4860::1", kVirtualSwitch, kPhysical);
  for (const bool amneziawg : {false, true}) {
    ResetTransports();
    links.clear();
    NetworkProtectionOptions options{false, true, true};
    options.amneziawg = amneziawg;
    options.ipv4_only = true;
    const auto only_ipv6_blocked = [&](const char* message) {
      const auto status = GetNetworkProtectionStatus(owner);
      Check(status.active && !status.kill_switch && !timer_armed && !AnyPersistentFilter() &&
            status.phase == NetworkProtectionStatus::Phase::prepared &&
            !Permitted(ordinary_v6) && !Permitted(forwarded_v6), "AUDIT151-12: the IPv6 guard is in place");
      Check(Permitted(ordinary_v4) && Permitted(forwarded_v4) && Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) &&
            Permitted(To("192.168.1.20", 445)), message);
    };
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") &&
          (!amneziawg || DeclareNetworkProtectionEngineEndpoints(owner, {"198.51.100.7:51821"}, true)) &&
          PrepareNetworkProtection(owner, options), "AUDIT151-12: IPv4-only preparation");
    only_ipv6_blocked("AUDIT151-12: preparation without the kill switch leaves IPv4 alone");
    Check(PromoteNetworkProtection(owner, kTunnel, options, !amneziawg) &&
          (!amneziawg || ConfirmAmneziaWgNetworkProtection(kTunnel)) && timer_armed &&
          !Permitted(ordinary_v4) && !Permitted(forwarded_v4), "AUDIT151-12: the live tunnel confines IPv4");
    links[kTunnel] = Link::removed;
    TunnelWatchTick();
    only_ipv6_blocked("AUDIT151-12: a lost tunnel without the kill switch leaves IPv4 alone");
    // A failed retry arms the same guard again (ConnectAmneziaWg).
    Check(PrepareNetworkProtection(owner, options), "AUDIT151-12: the next attempt prepares again");
    only_ipv6_blocked("AUDIT151-12: a failed retry leaves IPv4 alone");
    Check(DisableNetworkProtection(owner) && active_filters.empty(), "AUDIT151-12: Disconnect releases the guard");
    links.clear();
  }
  ResetTransports();
}

// AUDIT8516-121: with split tunneling as well, that guard keeps blocking the
// ranges reserved to the VPN, but neither DNS nor the local network.
void Ipv4OnlySplitGuardWithoutKillSwitch() {
  const auto lan = To("192.168.1.20", 445);
  for (const auto owner : {NetworkProtectionOwner::wire_guard, NetworkProtectionOwner::open_vpn}) {
    for (const char* mode : {"exclude", "include"}) {
      const bool include = std::string(mode) == "include";
      ResetTransports();
      links.clear();
      auto options = SplitOptions(false, mode, {"203.0.113.0/24"}, false);
      options.ipv4_only = true;
      const auto unconfined = [&](const char* message) {
        for (const UINT16 port : {UINT16(53), UINT16(853)})
          for (const UINT64 protocol : {UINT64(IPPROTO_UDP), UINT64(IPPROTO_TCP)})
            Check(Permitted(To("192.0.2.53", port, protocol)), message);
        Check(Permitted(lan) && Permitted(To("198.51.100.1", 443)), message);
        Check(!Permitted(To("2001:4860::1", 443)) && !Permitted(To("2001:4860::53", 53, IPPROTO_UDP)),
              "AUDIT8516-121: IPv6 stays blocked, its DNS included");
        Check(Permitted(To("203.0.113.10", 443)) == !include &&
              Permitted(Forwarded("172.20.0.2", "203.0.113.10", kVirtualSwitch, kPhysical)) == !include,
              "AUDIT8516-121: only the ranges reserved to the VPN stay blocked");
      };
      Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options),
            "AUDIT8516-121: IPv4-only preparation with split tunneling");
      unconfined("AUDIT8516-121: preparation blocks neither DNS nor the local network");
      Check(PromoteNetworkProtection(owner, kTunnel, options) && !Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) &&
            !Permitted(To("192.0.2.53", 853)) && Permitted(lan) == include,
            "AUDIT8516-121: the live tunnel keeps DNS, and the local network of an exclusion, confined");
      links[kTunnel] = Link::removed;
      TunnelWatchTick();
      unconfined("AUDIT8516-121: a lost tunnel blocks neither DNS nor the local network");
      Check(DisableNetworkProtection(owner) && active_filters.empty(), "AUDIT8516-121: fixture removed");

      // The kill switch keeps both blocks in every phase.
      options.kill_switch = true;
      Check(PrepareNetworkProtection(owner, options) && !Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) &&
            !Permitted(To("192.0.2.53", 853)) && Permitted(lan) == include &&
            DisableNetworkProtection(owner) && active_filters.empty(),
            "AUDIT8516-121: the kill switch still blocks DNS and the local network while connecting");
      links.clear();
    }
  }
  ResetTransports();
}

// AUDIT151-32: forwarded traffic follows the domain rules, like the ranges.
void ForwardedDomains() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const auto vm_out = Forwarded("172.20.0.2", "198.51.100.20", kVirtualSwitch, kPhysical);
  const auto vm_in = Forwarded("198.51.100.20", "172.20.0.2", kPhysical, kVirtualSwitch);
  const auto vm_tunnel = Forwarded("172.20.0.2", "198.51.100.20", kVirtualSwitch, kTunnel);
  const auto vm6_out = Forwarded("fd00::2", "2001:db8:1::20", kVirtualSwitch, kPhysical);
  const std::vector<fuzevpn::IpPrefix> learned{fuzevpn::MakeIpPrefix("198.51.100.20"),
                                               fuzevpn::MakeIpPrefix("2001:db8:1::20")};
  ResetTransports();
  links.clear();
  // Learned while the tunnel is up, then carried by every later session.
  for (const bool rebuilt : {false, true}) {
    const auto include = DomainOptions(true, "include");
    const auto exclude = DomainOptions(true, "exclude");
    for (const auto& options : {include, exclude}) {
      const bool excluded = options.split.mode == fuzevpn::SplitTunnelMode::exclude;
      Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
            PromoteNetworkProtection(owner, kTunnel, options) &&
            AddSplitTunnelDomainAddresses(options.split, learned) &&
            (!rebuilt || (PrepareNetworkProtection(owner, options) &&
                          PromoteNetworkProtection(owner, kTunnel, options))),
            "AUDIT151-32: a resolved domain");
      Check(Permitted(To("198.51.100.20", 443)) == excluded && Permitted(vm_tunnel) &&
            Permitted(Forwarded("172.20.0.2", "198.51.100.21", kVirtualSwitch, kPhysical)) == !excluded,
            "AUDIT151-32: the host follows the domain rule, other addresses the mode");
      Check(Permitted(vm_out) == excluded && Permitted(vm6_out) == excluded,
            "AUDIT151-32: a VM reaches the domain outside the tunnel only when it is excluded");
      Check(!excluded || (Permitted(vm_in) &&
            !Permitted(Forwarded("198.51.100.20", "198.51.100.99", kPhysical, kVirtualSwitch))),
            "AUDIT151-32: the answers of an excluded domain reach the VM, and nothing else");
      Check(PrepareNetworkProtection(owner, options) && Permitted(vm_out) == excluded,
            "AUDIT151-32: the same rule holds while the tunnel is down");
      Check(DisableNetworkProtection(owner) && active_filters.empty(), "AUDIT151-32: fixture removed");
      ClearSplitTunnelDomainAddresses();
    }
  }
  // Without the kill switch an included domain has no block of its own.
  const auto open = DomainOptions(false, "include");
  Check(PromoteNetworkProtection(owner, kTunnel, open) && AddSplitTunnelDomainAddresses(open.split, learned) &&
        Permitted(To("198.51.100.20", 443)) && Permitted(vm_out) && DisableNetworkProtection(owner),
        "AUDIT151-32: the host and a VM share the kill-switch-off exception");
  ClearSplitTunnelDomainAddresses();
  ResetTransports();
}

// AUDIT151-34: an excluded domain stays reachable after a reconnection.
void DomainReconnect() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  const auto learned = fuzevpn::MakeIpPrefix("198.51.100.20");
  links.clear();
  for (const bool kill_switch : {true, false}) {
    ResetTransports();
    const auto options = DomainOptions(kill_switch, "exclude");
    fuzevpn::SplitTunnelDomainSession session;
    session.owner = owner;
    session.policy = options.split;
    session.vpn_dns = {"10.64.0.1"};
    session.endpoints = {"198.51.100.7"};
    session.tunnel_luid = kTunnel;
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "AUDIT151-34: first connection");
    auto& router = AttachRouter(session);
    Check(!Permitted(To("198.51.100.20", 443)) && router.Apply(router.generation_, {learned}) &&
          Permitted(To("198.51.100.20", 443)) && resolver::HasHostRoute("198.51.100.20", kPhysical),
          "AUDIT151-34: a resolved excluded address leaves outside the tunnel");
    // ConnectTunnel, in its order, without a Disconnect.
    fuzevpn::DetachSplitTunnelDomains(owner);
    Check(PrepareNetworkProtection(owner, options) && PromoteNetworkProtection(owner, kTunnel, options),
          "AUDIT151-34: reconnection");
    AttachRouter(session);
    Check(resolver::HasHostRoute("198.51.100.20", kPhysical) && Permitted(To("198.51.100.20", 443)),
          "AUDIT151-34: the address learned before the reconnection keeps its route and its permit");
    // Released behind the resolver's back: the next answer restores it.
    Check(PromoteNetworkProtection(owner, kTunnel, options), "AUDIT151-34: rebuilt session");
    ClearSplitTunnelDomainAddresses();
    Check(PromoteNetworkProtection(owner, kTunnel, options) && !Permitted(To("198.51.100.20", 443)) &&
          router.Apply(router.generation_, {learned}) && Permitted(To("198.51.100.20", 443)),
          "AUDIT151-34: resolving a known address again restores its permit");
    Check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && resolver::nrpt_rules.empty() &&
          DisableNetworkProtection(owner) && active_filters.empty(), "AUDIT151-34: Disconnect cleans up");
  }
  ResetTransports();
}

// The VPN's DNS server, on a free port of 127.0.0.1.
class UpstreamServer {
 public:
  UpstreamServer() {
    auto& upstream = resolver::upstream;
    WSADATA data{};
    Check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "resolver fixture: Winsock");
    upstream = {};
    upstream.server = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    upstream.address.sin_family = AF_INET;
    upstream.address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(upstream.address);
    const DWORD timeout = 2000;
    Check(upstream.server != INVALID_SOCKET &&
          bind(upstream.server, reinterpret_cast<const sockaddr*>(&upstream.address), size) == 0 &&
          getsockname(upstream.server, reinterpret_cast<sockaddr*>(&upstream.address), &size) == 0 &&
          setsockopt(upstream.server, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                     sizeof(timeout)) == 0, "resolver fixture: loopback DNS server");
    upstream.enabled = true;
  }
  ~UpstreamServer() {
    closesocket(resolver::upstream.server);
    resolver::upstream = {};
    WSACleanup();
  }
};

std::vector<std::uint8_t> DnsQuestion(std::uint8_t type) {
  std::vector<std::uint8_t> query{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
  for (const char* label : {"example", "test"}) {
    query.push_back(static_cast<std::uint8_t>(std::strlen(label)));
    query.insert(query.end(), label, label + std::strlen(label));
  }
  query.insert(query.end(), {0, 0, type, 0, 1});
  return query;
}

// The engine may send DNS over any interface, so the kill switch does not stop
// its resolver: once the tunnel is gone, the resolver must send nothing.
void ResolverAfterTunnelLoss() {
  using resolver::upstream;
  const auto query = DnsQuestion(1);
  UpstreamServer server;
  const auto off_tunnel = [](Flow flow) { flow.luid = kPhysical; return flow; };
  for (const auto owner : {NetworkProtectionOwner::wire_guard, NetworkProtectionOwner::open_vpn}) {
    for (const char* mode : {"include", "exclude"}) {
      const bool wireguard = owner == NetworkProtectionOwner::wire_guard;
      const bool exclude = std::string(mode) == "exclude";
      const std::string name = std::string("lost tunnel, ") + (wireguard ? "WireGuard, " : "OpenVPN, ") + mode + ": ";
      const auto check = [&](bool condition, const char* message) { Check(condition, (name + message).c_str()); };
      ResetTransports();
      links.clear();
      const auto options = DomainOptions(true, mode);
      fuzevpn::SplitTunnelDomainSession session;
      session.owner = owner;
      session.policy = options.split;
      session.vpn_dns = {"10.64.0.1", "10.64.0.2"};
      session.endpoints = {"198.51.100.7"};
      session.tunnel_luid = kTunnel;
      check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
            PromoteNetworkProtection(owner, kTunnel, options), "connection with the kill switch");
      auto& router = AttachRouter(session);
      const auto ask = [&](const char* answer, bool truncated = false) {
        upstream.sent = upstream.tcp_connects = 0;
        upstream.held = true;
        upstream.answer = answer;
        upstream.truncated = truncated;
        const auto reply = router.Resolve(query.data(), query.size(), false);
        check(reply.size() >= 12, "the resolver always answers the application");
        return reply[3] & 0xf;
      };
      const auto learned = [&](const char* address) {
        return router.state_.learned.count(fuzevpn::FormatIpPrefix(fuzevpn::MakeIpPrefix(address))) != 0 ||
               resolver::HasHostRoute(address, kPhysical) || resolver::HasHostRoute(address, kTunnel) ||
               (exclude && Permitted(off_tunnel(To(address, 443))));
      };
      check(ask("198.51.100.20") == 0 && upstream.sent == 1 && upstream.held &&
            upstream.destination == "10.64.0.1:53" && learned("198.51.100.20"),
            "with the tunnel up, a listed name is asked through it");
      const auto unused_after = router.state_.learned.begin()->second.unused_after;
      const auto cached = GetTickCount64() + 60000 + fuzevpn::kUnusedAddressDelayMs;
      check(unused_after <= cached && unused_after > cached - 30000,
            "AUDIT8516-123: an address is kept past the lifetime of its answer");
      check(ask("192.168.1.50") == 0 && !learned("192.168.1.50"),
            "AUDIT8516-262: a name leading to the closed local network gets no route or exception");
      ask("198.51.100.20", true);
      check(upstream.tcp_connects == 2 && upstream.held, "a truncated answer is asked again through the tunnel");

      // The tunnel goes away and another one is attached while a question
      // waits: its answer is dropped and the next server is not asked.
      upstream.before_answer = [&] {
        fuzevpn::DetachSplitTunnelDomains(owner);
        AttachRouter(session);
      };
      check(ask("198.51.100.30") == 2 && upstream.sent == 1 && !learned("198.51.100.30"),
            "an answer of the previous tunnel is not used");
      check(ask("198.51.100.30", true) == 2 && upstream.sent == 1 && upstream.tcp_connects == 0,
            "nor is its question asked again");
      upstream.before_answer = nullptr;
      check(ask("198.51.100.20") == 0, "the next question uses the new tunnel");

      // WireGuard: the tunnel service stopped and its adapter is gone.
      // OpenVPN: the adapter stays, without address or route.
      links[kTunnel] = wireguard ? Link::removed : Link::down;
      for (int tick = 0; tick < 4; ++tick) TunnelWatchTick();
      check(GetNetworkProtectionStatus(owner).kill_switch && router.attached_ &&
            Permitted(off_tunnel(From(kEngine, To("10.64.0.1", 53, IPPROTO_UDP)))) &&
            Permitted(off_tunnel(From(kEngine, To("10.64.0.1", 53, IPPROTO_TCP)))) &&
            !Permitted(off_tunnel(To("10.64.0.1", 53, IPPROTO_UDP))),
            "nothing but the resolver itself stops its question");
      check(ask("198.51.100.66") == 2 && upstream.sent == 0 && upstream.tcp_connects == 0,
            "a listed name never leaves through the physical interface");
      check(!learned("198.51.100.66"), "no address is learned outside the tunnel");

      links.clear();
      fuzevpn::DetachSplitTunnelDomains(owner);
      check(ask("198.51.100.66") == 2 && upstream.sent == 0, "a detached resolver sends nothing");
      check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && resolver::nrpt_rules.empty() &&
            DisableNetworkProtection(owner) && active_filters.empty(), "Disconnect cleans up");
    }
  }
  links.clear();
  ResetTransports();
}

// AUDIT151-31: without the kill switch, a tunnel lost for good must not leave
// the listed names unresolvable until Disconnect.
void NamesReleasedAfterTunnelLoss() {
  const auto now = [] { return static_cast<std::uint64_t>(GetTickCount64()); };
  const auto prefix = fuzevpn::MakeIpPrefix("198.51.100.20");
  for (const auto owner : {NetworkProtectionOwner::wire_guard, NetworkProtectionOwner::open_vpn}) {
    for (const char* mode : {"include", "exclude"}) {
      const bool wireguard = owner == NetworkProtectionOwner::wire_guard;
      const bool include = std::string(mode) == "include";
      const auto grace = include ? fuzevpn::kInclusionReleaseDelayMs : fuzevpn::kExclusionReleaseDelayMs;
      const auto path = include ? kTunnel : kPhysical;
      const std::string name = std::string("AUDIT151-31: ") + (wireguard ? "WireGuard, " : "OpenVPN, ") + mode + ": ";
      const auto check = [&](bool condition, const char* message) { Check(condition, (name + message).c_str()); };
      ResetTransports();
      links.clear();
      for (const bool ipv4_only : {false, true}) {
        auto options = DomainOptions(false, mode);
        options.ipv4_only = ipv4_only;
        fuzevpn::SplitTunnelDomainSession session;
        session.owner = owner;
        session.policy = options.split;
        session.vpn_dns = {"10.64.0.1"};
        session.endpoints = {"198.51.100.7"};
        session.tunnel_luid = kTunnel;
        const auto connected = [&] {
          return PrepareNetworkProtection(owner, options) && PromoteNetworkProtection(owner, kTunnel, options);
        };
        check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && connected(), "connection");
        auto& router = AttachRouter(session);
        const auto settle = [&](std::uint64_t time) {
          std::lock_guard<std::mutex> lock(router.mutex_);
          return router.SettleLossLocked(time);
        };
        const auto ruled = [] { return resolver::nrpt_rules.size() == 1; };
        check(router.Apply(router.generation_, {prefix}) && resolver::HasHostRoute("198.51.100.20", path) &&
              settle(now()) == INFINITE && ruled(), "an established tunnel keeps the rule");

        // WireGuard: the adapter is gone. OpenVPN: the engine detaches, the
        // adapter stays without a link.
        const auto lose = [&] {
          links[kTunnel] = wireguard ? Link::removed : Link::down;
          if (!wireguard) fuzevpn::DetachSplitTunnelDomains(owner);
          for (int tick = 0; tick < 4; ++tick) TunnelWatchTick();
        };
        lose();
        check(Permitted(To("192.0.2.53", 53, IPPROTO_UDP)), "nothing else keeps DNS from working");
        check(settle(now()) <= grace && settle(now() + grace - 2000) <= 2000 && ruled(),
              "a reconnection may still bring the tunnel back");
        router.lost_at_ = 1;
        fuzevpn::DetachSplitTunnelDomains(owner);
        check(settle(now()) > grace - 2000 && settle(now()) != INFINITE && ruled(), "each attempt restarts the delay");
        check(settle(now() + grace) == INFINITE && resolver::nrpt_rules.empty() && resolver::routes.empty(),
              "then the names resolve as without the VPN");
        check(settle(now() + 2 * grace) == INFINITE && router.state_.learned.size() == 1,
              "what was learned stays for the next tunnel");

        links.clear();
        fuzevpn::DetachSplitTunnelDomains(owner);
        check(connected(), "reconnection");
        check(settle(now() + grace) == INFINITE && resolver::nrpt_rules.empty(), "nothing is written before the attach");
        AttachRouter(session);
        check(ruled() && resolver::HasHostRoute("198.51.100.20", path) && settle(now() + grace) == INFINITE && ruled(),
              "the next tunnel gets the rule and the routes back");

        // A promoted tunnel that the engine has yet to attach keeps the rule.
        fuzevpn::DetachSplitTunnelDomains(owner);
        check(connected() && settle(now() + grace) == fuzevpn::kReleaseRetryMs && ruled(),
              "a protected tunnel keeps the rule until its attach");
        AttachRouter(session);

        // The DNS client refuses to reload: the removal is retried, and the
        // next tunnel writes the rule again whatever is left of it.
        lose();
        resolver::dns_client_answers = false;
        settle(now());
        check(settle(now() + grace) == fuzevpn::kReleaseRetryMs, "a failed release is retried");
        resolver::dns_client_answers = true;
        links.clear();
        check(connected(), "reconnection after a failed release");
        AttachRouter(session);
        check(ruled(), "a rule removed halfway is written again");

        // AUDIT8516-268: so is the removal of a route.
        resolver::route_delete_status = ERROR_ACCESS_DENIED;
        lose();
        settle(now());
        check(settle(now() + grace) == fuzevpn::kReleaseRetryMs && resolver::nrpt_rules.empty() &&
              resolver::HasHostRoute("198.51.100.20", path), "a route Windows keeps is tried again");
        resolver::route_delete_status = NO_ERROR;
        check(settle(now() + grace) == INFINITE && resolver::routes.empty(), "until it is gone");
        links.clear();
        check(connected(), "reconnection after a kept route");
        AttachRouter(session);
        check(ruled() && resolver::HasHostRoute("198.51.100.20", path), "the names follow the new tunnel");

        if (wireguard) {  // the adapter comes back by itself, still attached
          links[kTunnel] = Link::removed;
          TunnelWatchTick();
          settle(now());
          check(settle(now() + grace) == INFINITE && resolver::nrpt_rules.empty(), "a second loss");
          links.clear();
          check(settle(now()) == INFINITE && ruled(), "an interface that comes back serves the names again");
        }
        check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && resolver::nrpt_rules.empty() &&
              !router.state_.HasWork() && DisableNetworkProtection(owner) && active_filters.empty(),
              "Disconnect cleans up");
      }

      // The kill switch keeps the names in the VPN until Disconnect.
      const auto guarded = DomainOptions(true, mode);
      fuzevpn::SplitTunnelDomainSession session;
      session.owner = owner;
      session.policy = guarded.split;
      session.vpn_dns = {"10.64.0.1"};
      session.tunnel_luid = kTunnel;
      check(PrepareNetworkProtection(owner, guarded) && PromoteNetworkProtection(owner, kTunnel, guarded),
            "connection with the kill switch");
      auto& router = AttachRouter(session);
      links[kTunnel] = wireguard ? Link::removed : Link::down;
      fuzevpn::DetachSplitTunnelDomains(owner);
      {
        std::lock_guard<std::mutex> lock(router.mutex_);
        check(router.SettleLossLocked(now() + 10 * grace) == fuzevpn::kReleaseRetryMs &&
              resolver::nrpt_rules.size() == 1, "the kill switch keeps the rule");
      }
      check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::nrpt_rules.empty() &&
            DisableNetworkProtection(owner) && active_filters.empty(), "Disconnect cleans up the kill switch");
      links.clear();
    }
  }
  ResetTransports();
}

// AUDIT8516-123: a wide domain whose addresses keep changing stays served, for
// as long as the connection lasts.
void LearnedAddressesReplaced() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  constexpr std::size_t kUsual = 1024, kLimit = fuzevpn::kMaxSplitTunnelDomainAddresses;
  const auto text = [](unsigned number) {
    return "198.18." + std::to_string(number / 128) + "." + std::to_string(number % 128 + 1);
  };
  const auto address = [&](unsigned number) { return fuzevpn::MakeIpPrefix(text(number).c_str()); };
  for (const char* mode : {"include", "exclude"}) {
    const bool include = std::string(mode) == "include";
    const auto path = include ? kTunnel : kPhysical;
    const std::string name = std::string("AUDIT8516-123: ") + mode + ": ";
    const auto check = [&](bool condition, const char* message) { Check(condition, (name + message).c_str()); };
    ResetTransports();
    links.clear();
    const auto options = DomainOptions(true, mode);
    std::set<std::string> admitted;
    bool release_works = true;
    fuzevpn::SplitTunnelDomainSession session;
    session.owner = owner;
    session.policy = options.split;
    session.vpn_dns = {"10.64.0.1"};
    session.endpoints = {"198.51.100.7"};
    session.tunnel_luid = kTunnel;
    session.admit_in_tunnel = [&](const std::vector<fuzevpn::IpPrefix>& prefixes) {
      for (const auto& prefix : prefixes) admitted.insert(fuzevpn::FormatIpPrefix(prefix));
      return true;
    };
    session.release_from_tunnel = [&](const std::vector<fuzevpn::IpPrefix>& prefixes) {
      if (!release_works) return false;
      for (const auto& prefix : prefixes) check(admitted.erase(fuzevpn::FormatIpPrefix(prefix)) == 1, "released once");
      return true;
    };
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "AUDIT8516-123: connection");
    auto& router = AttachRouter(session);
    const auto baseline = active_filters.size();
    const std::size_t each = include ? 3 : 4;  // both ALE layers, then the forwarding ones
    std::uint64_t now = 1000000;
    const auto learn = [&](unsigned first, unsigned count) {
      bool learned = true;
      for (unsigned done = 0; done < count; done += 32) {
        std::vector<fuzevpn::IpPrefix> answer;
        for (unsigned index = done; index < count && index < done + 32; ++index) answer.push_back(address(first + index));
        learned = router.Apply(router.generation_, answer, 60, now) && learned;
      }
      return learned;
    };
    const auto known = [&](unsigned number) {
      return router.state_.learned.count(fuzevpn::FormatIpPrefix(address(number))) != 0;
    };
    // Every table agrees, and the policy is still the one that is verified.
    const auto consistent = [&](std::size_t count) {
      return router.state_.learned.size() == count && resolver::routes.size() == count &&
             active_filters.size() == baseline + count * each && GetNetworkProtectionStatus(owner).active &&
             (!include || admitted.size() == count);
    };
    const auto served = [&](unsigned number) {
      return known(number) && resolver::HasHostRoute(text(number).c_str(), path) &&
             Permitted(To(text(number).c_str(), 443)) == !include;
    };

    // One of them is also in the listed range: the peer keeps it.
    check(router.Apply(router.generation_, {fuzevpn::MakeIpPrefix("203.0.113.9")}, 60, now) &&
          learn(0, static_cast<unsigned>(kUsual) - 1) && consistent(kUsual), "the usual number is learned");
    check(learn(2000, 1) && consistent(kUsual + 1) && served(2000) && served(0), "one more is served at once");
    check(learn(2001, static_cast<unsigned>(kLimit - kUsual) - 1) && consistent(kLimit), "the table grows up to its limit");
    check(!learn(6000, 1) && consistent(kLimit) && learn(0, 1),
          "addresses an application may still hold are never replaced");

    // Half an hour later. 1: answered again meanwhile. 2: open connection. 3: closed one.
    now += 1500000;
    check(learn(1, 1), "a known address is answered again");
    now += 300000;
    resolver::connections = {{text(2), MIB_TCP_STATE_ESTAB}, {text(3), MIB_TCP_STATE_TIME_WAIT}};
    resolver::connections_readable = false;
    check(!learn(6000, 1) && consistent(kLimit), "nothing is replaced when connections cannot be read");
    resolver::connections_readable = true;
    refuse_filter_delete = true;
    check(!learn(6000, 1) && router.state_.learned.size() == kLimit && GetNetworkProtectionStatus(owner).active,
          "nothing is replaced when Windows keeps the filters");
    refuse_filter_delete = false;
    if (include) {
      release_works = false;
      check(!learn(6000, 1) && router.state_.learned.size() == kLimit, "nor when the peer keeps the addresses");
      release_works = true;
    }
    if (include) {
      std::lock_guard<std::mutex> lock(router.mutex_);
      router.ReapplyLocked();
    }
    check(learn(6000, 1) && served(6000) && served(1) && served(2) && !known(3),
          "a new address replaces those no application uses any more");
    check(router.state_.learned.size() <= kUsual && router.state_.learned.size() > kUsual - 256 &&
          resolver::routes.size() == router.state_.learned.size() &&
          active_filters.size() == baseline + router.state_.learned.size() * each &&
          GetNetworkProtectionStatus(owner).active, "routes and filters go with the addresses");
    check(!resolver::HasHostRoute(text(3).c_str(), path) && Permitted(To(text(3).c_str(), 443)) == include,
          "a replaced address follows the ordinary traffic again");
    check(!include || (admitted.count("203.0.113.9/32") + admitted.count("203.0.113.9") == 1 &&
                       admitted.size() <= router.state_.learned.size() + 1),
          "the peer forgets them, except in the listed ranges");
    check(learn(3, 1) && served(3), "a replaced address is learned again");

    // The next session is built without the replaced ones.
    fuzevpn::DetachSplitTunnelDomains(owner);
    check(PrepareNetworkProtection(owner, options) && PromoteNetworkProtection(owner, kTunnel, options) &&
          active_filters.size() == baseline + router.state_.learned.size() * each, "reconnection");
    AttachRouter(session);
    check(served(3) && served(1) && Permitted(To(text(4).c_str(), 443)) == include, "the reconnection keeps the others");
    resolver::connections.clear();
    check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && resolver::nrpt_rules.empty() &&
          DisableNetworkProtection(owner) && active_filters.empty(), "Disconnect cleans up");
  }
  ResetTransports();
}

// AUDIT8516-266: an excluded address takes the route Windows would give it
// without the VPN, which may belong to another adapter than the Internet's.
void ExcludedAddressOnAnotherAdapter() {
  const auto owner = NetworkProtectionOwner::wire_guard;
  constexpr UINT64 kWired = 12, kOtherVpn = 13, kUnplugged = 14;
  const auto address = [](const char* text) { return fuzevpn::MakeIpPrefix(text); };
  ResetTransports();
  links.clear();
  auto options = SplitOptions(true, "exclude", {}, true);
  options.split.domains = {"example.test"};
  fuzevpn::SplitTunnelDomainSession session;
  session.owner = owner;
  session.policy = options.split;
  session.vpn_dns = {"10.64.0.1"};
  session.endpoints = {"198.51.100.7"};
  session.tunnel_luid = kTunnel;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
        PromoteNetworkProtection(owner, kTunnel, options), "AUDIT8516-266: connection");
  resolver::other_routes = {resolver::OtherRoute("10.20.0.0/16", kWired, "0.0.0.0", 256),
                            resolver::OtherRoute("198.51.100.0/24", kOtherVpn, "10.99.0.1", 5),
                            resolver::OtherRoute("198.51.100.0/24", kWired, "10.20.0.254", 6),
                            resolver::OtherRoute("198.51.100.0/25", kTunnel, "0.0.0.0", 0),
                            resolver::OtherRoute("198.51.100.0/26", kUnplugged, "0.0.0.0", 0)};
  links[kUnplugged] = Link::down;
  auto& router = AttachRouter(session);
  Check(router.Apply(router.generation_, {address("10.20.0.5"), address("198.51.100.20"), address("192.0.2.80")}) &&
        Permitted(To("10.20.0.5", 443)) && Permitted(To("198.51.100.20", 443)),
        "AUDIT8516-266: three excluded addresses");
  Check(resolver::HostRouteTo("10.20.0.5") == "12 0.0.0.0",
        "AUDIT8516-266: a device on another local network is reached directly");
  Check(resolver::HostRouteTo("198.51.100.20") == "13 10.99.0.1",
        "AUDIT8516-266: a range of another VPN keeps the best of its routes, never the tunnel's nor an unplugged one's");
  Check(resolver::HostRouteTo("192.0.2.80") == "11 192.168.1.1",
        "AUDIT8516-266: any other address leaves through the Internet gateway");

  // That adapter goes away, then comes back.
  const auto reapply = [&] {
    std::lock_guard<std::mutex> lock(router.mutex_);
    router.ReapplyLocked();
  };
  links[kOtherVpn] = Link::down;
  reapply();
  Check(resolver::HostRouteTo("198.51.100.20") == "12 10.20.0.254", "AUDIT8516-266: the next best route takes over");
  links[kWired] = Link::down;
  reapply();
  Check(resolver::HostRouteTo("198.51.100.20") == "11 192.168.1.1" &&
        resolver::HostRouteTo("10.20.0.5") == "11 192.168.1.1", "AUDIT8516-266: then the Internet gateway");
  links.erase(kOtherVpn);
  links.erase(kWired);
  reapply();
  Check(resolver::HostRouteTo("198.51.100.20") == "13 10.99.0.1" && resolver::HostRouteTo("10.20.0.5") == "12 0.0.0.0",
        "AUDIT8516-266: a returning adapter gets its addresses back");

  // Which is noticed without waiting for the next question.
  const HANDLE changed = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  router.resync_event_ = changed;
  const auto noticed = [&](const MIB_IPFORWARD_ROW2& row) {
    auto copy = row;
    fuzevpn::Router::OnRouteChange(&router, &copy, MibAddInstance);
    return WaitForSingleObject(changed, 0) == WAIT_OBJECT_0;
  };
  Check(noticed(resolver::OtherRoute("10.20.0.0/16", kWired, "0.0.0.0", 256)) &&
        noticed(resolver::OtherRoute("0.0.0.0/0", kPhysical, "192.168.1.1", 0)),
        "AUDIT8516-266: a new route of any adapter is applied");
  Check(!noticed(resolver::OtherRoute("10.20.0.5/32", kWired, "0.0.0.0", 0)) &&
        !noticed(resolver::OtherRoute("128.0.0.0/1", kTunnel, "0.0.0.0", 0)),
        "AUDIT8516-266: not the host routes, nor the tunnel's own");
  router.resync_event_ = nullptr;
  CloseHandle(changed);
  resolver::other_routes.clear();
  links.clear();
  Check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && DisableNetworkProtection(owner) &&
        active_filters.empty(), "AUDIT8516-266: Disconnect cleans up");
  ResetTransports();
}

// AUDIT8516-269: in inclusion, an application must not learn from an answer an
// address, or another name, that nothing steers into the VPN.
void AnswersWithoutUnsteeredAddresses() {
  using resolver::upstream;
  const auto owner = NetworkProtectionOwner::wire_guard;
  const std::vector<std::uint8_t> joined{198, 51, 100, 77}, server{7, 's', 'e', 'r', 'v', 'i', 'c', 'e', 0xC0, 0x0C};
  std::vector<std::uint8_t> sections{0, 1, 0, 0, 0, 2};
  const auto add = [&](std::initializer_list<std::uint8_t> bytes) { sections.insert(sections.end(), bytes); };
  add({0xC0, 0x0C, 0, 33, 0, 1, 0, 0, 0, 60, 0, 16, 0, 1, 0, 1, 0x13, 0xC4});  // SRV, port 5060
  sections.insert(sections.end(), server.begin(), server.end());
  const auto target = static_cast<std::uint8_t>(DnsQuestion(33).size() + 18);
  add({0xC0, target, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4});
  sections.insert(sections.end(), joined.begin(), joined.end());
  add({0, 0, 41, 4, 0xD0, 0, 0, 0, 0, 0, 0});  // OPT
  UpstreamServer fixture;
  links.clear();
  for (const char* mode : {"include", "exclude"}) {
    const bool include = std::string(mode) == "include";
    ResetTransports();
    const auto options = DomainOptions(true, mode);
    fuzevpn::SplitTunnelDomainSession session;
    session.owner = owner;
    session.policy = options.split;
    session.vpn_dns = {"10.64.0.1"};
    session.tunnel_luid = kTunnel;
    session.tunnel_ipv6 = true;
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "AUDIT8516-269: connection");
    auto& router = AttachRouter(session);
    const auto ask = [&](std::uint8_t type) {
      const auto query = DnsQuestion(type);
      upstream.sent = 0;
      const auto reply = router.Resolve(query.data(), query.size(), false);
      Check(reply.size() >= query.size() && (reply[3] & 0xf) == 0, "AUDIT8516-269: the question is answered");
      return reply;
    };
    const auto holds = [](const std::vector<std::uint8_t>& reply, const std::vector<std::uint8_t>& bytes) {
      return std::search(reply.begin(), reply.end(), bytes.begin(), bytes.end()) != reply.end();
    };
    upstream.sections = sections;
    const auto service = ask(33);
    Check(upstream.sent == 1 && service[7] == 1 && holds(service, server), "AUDIT8516-269: the server's name is given");
    Check(holds(service, joined) == !include && service[11] == (include ? 1 : 2),
          "AUDIT8516-269: an included name comes without the address joined to it");
    Check(std::equal(sections.end() - 11, sections.end(), service.end() - 11), "AUDIT8516-269: EDNS is kept");
    Check(router.state_.learned.empty() && resolver::routes.empty(), "AUDIT8516-269: nothing is steered for it");
    // Its own question gets the address steered as any other.
    upstream.sections.clear();
    ask(1);
    Check(resolver::HasHostRoute("198.51.100.20", include ? kTunnel : kPhysical), "AUDIT8516-269: ordinary answer");
    for (const std::uint8_t type : {std::uint8_t(64), std::uint8_t(65)}) {
      const auto alias = ask(type);
      Check(upstream.sent == (include ? 0 : 1) && (!include || alias[7] == 0),
            "AUDIT8516-269: an included name never leads to another one through SVCB or HTTPS");
    }
    Check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && DisableNetworkProtection(owner) &&
          active_filters.empty(), "AUDIT8516-269: Disconnect cleans up");
  }
  ResetTransports();
}

// AUDIT151-36: an answer with more addresses than the resolver steers must not
// reach an application whose names belong in the VPN.
void AnswersWithTooManyAddresses() {
  using resolver::upstream;
  const auto owner = NetworkProtectionOwner::wire_guard;
  const auto query = DnsQuestion(1);
  UpstreamServer fixture;
  links.clear();
  for (const char* mode : {"include", "exclude"}) {
    const bool include = std::string(mode) == "include";
    ResetTransports();
    const auto options = DomainOptions(true, mode);
    fuzevpn::SplitTunnelDomainSession session;
    session.owner = owner;
    session.policy = options.split;
    session.vpn_dns = {"10.64.0.1"};
    session.tunnel_luid = kTunnel;
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "AUDIT151-36: connection");
    auto& router = AttachRouter(session);
    const auto ask = [&](std::uint8_t addresses) {
      upstream.sections = {0, addresses, 0, 0, 0, 0};
      for (std::uint8_t last = 1; last <= addresses; ++last) {
        const std::uint8_t record[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, last};
        upstream.sections.insert(upstream.sections.end(), std::begin(record), std::end(record));
      }
      return router.Resolve(query.data(), query.size(), true);
    };
    constexpr std::uint8_t limit = static_cast<std::uint8_t>(fuzevpn::split_dns::kMaxAddressesPerAnswer);
    const auto full = ask(limit);
    Check((full[3] & 0xf) == 0 && full[7] == limit && router.state_.learned.size() == limit,
          "AUDIT151-36: an answer within the limit is steered and given");
    const auto over = ask(limit + 1);
    Check((over[3] & 0xf) == (include ? 2 : 0) && over[7] == (include ? 0 : limit + 1),
          "AUDIT151-36: past the limit, an included name fails and an excluded one is answered");
    Check(!resolver::HasHostRoute("198.51.100.33", include ? kTunnel : kPhysical),
          "AUDIT151-36: the address past the limit is not steered");
    Check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::routes.empty() && DisableNetworkProtection(owner) &&
          active_filters.empty(), "AUDIT151-36: Disconnect cleans up");
  }
  ResetTransports();
}

// The resolver with its listeners, on free ports of 127.0.0.1.
struct ListeningRouter {
  NetworkProtectionOwner owner = NetworkProtectionOwner::wire_guard;
  fuzevpn::SplitTunnelDomainSession session, without_domains;
  fuzevpn::Router& router = fuzevpn::TheRouter();
  UpstreamServer server;

  explicit ListeningRouter(const char* mode) {
    const auto options = DomainOptions(true, mode);
    session.owner = without_domains.owner = owner;
    session.policy = options.split;
    session.vpn_dns = {"10.64.0.1"};
    session.tunnel_luid = without_domains.tunnel_luid = kTunnel;
    ResetTransports();
    links.clear();
    Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options) &&
          PromoteNetworkProtection(owner, kTunnel, options), "resolver fixture: connection");
  }
  ~ListeningRouter() {
    Check(DisableNetworkProtection(owner) && active_filters.empty(), "resolver fixture: disconnection");
    ResetTransports();
  }
  bool Listening() const { return router.udp_ != INVALID_SOCKET && router.tcp_ != INVALID_SOCKET; }
  bool Closed() const {
    return router.udp_ == INVALID_SOCKET && router.tcp_ == INVALID_SOCKET && !router.udp_thread_.joinable();
  }
  // The answer code of the resolver's own port, -1 without an answer.
  int Ask() const {
    sockaddr_in port{};
    int size = sizeof(port);
    const DWORD timeout = 2000;
    const auto query = DnsQuestion(1);
    std::vector<char> reply(512);
    const SOCKET client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    const bool answered = getsockname(router.udp_, reinterpret_cast<sockaddr*>(&port), &size) == 0 &&
        sendto(client, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0,
               reinterpret_cast<const sockaddr*>(&port), size) > 0 &&
        recv(client, reply.data(), static_cast<int>(reply.size()), 0) >= 12;
    closesocket(client);
    return answered ? reply[3] & 0xf : -1;
  }
};

// AUDIT8516-270: while Windows may still send the listed names to the
// resolver's address, no other program can take its port.
void PortsOutliveTheRule() {
  for (const char* mode : {"include", "exclude"}) {
    ListeningRouter fixture(mode);
    const auto owner = fixture.owner;
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && fixture.Listening() &&
          resolver::nrpt_rules.size() == 1 && fixture.Ask() == 0, "AUDIT8516-270: the resolver listens");
    int removals = 0;
    resolver::before_delete = [&] {
      ++removals;
      Check(fixture.Listening(), "AUDIT8516-270: the rule goes before the ports");
    };
    // Another list of domains, then a refused removal.
    auto changed = fixture.session;
    changed.policy.domains = {"example.test", "other.test"};
    Check(fuzevpn::AttachSplitTunnelDomains(changed) && removals == 1 && fixture.Listening() && fixture.Ask() == 0,
          "AUDIT8516-270: a changed list of domains");
    resolver::delete_status = ERROR_ACCESS_DENIED;
    Check(!fuzevpn::StopSplitTunnelDomains(owner) && removals == 2 && resolver::nrpt_rules.size() == 1,
          "AUDIT8516-270: a rule that cannot be removed is reported");
    resolver::upstream.sent = 0;
    Check(fixture.Listening() && fixture.Ask() == fuzevpn::split_dns::kRcodeRefused && resolver::upstream.sent == 0,
          "AUDIT8516-270: its port stays held, without an answer for these names");
    Check(!fuzevpn::AttachSplitTunnelDomains(fixture.session) && fixture.Listening(),
          "AUDIT8516-270: the next list waits for the old rule");
    resolver::delete_status = ERROR_SUCCESS;
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && fixture.Listening() && fixture.Ask() == 0,
          "AUDIT8516-270: once it is gone, the resolver serves again");
    Check(fuzevpn::StopSplitTunnelDomains(owner) && resolver::nrpt_rules.empty() && fixture.Closed(),
          "AUDIT8516-270: Disconnect closes the ports last");
    resolver::before_delete = nullptr;
  }
}

// AUDIT151-91: as long as Group Policy has a rule table, Windows ignores the
// other one. A policy that arrives, is refreshed or goes during a connection
// must not leave the listed names without their rule.
void GroupPolicyDuringTheConnection() {
  const std::wstring server = fuzevpn::kSplitTunnelResolverAddress;
  for (const char* mode : {"include", "exclude"}) {
    ListeningRouter fixture(mode);
    auto& router = fixture.router;
    // What a policy refresh does, then what the resolver makes of it.
    const auto change = [&](const std::function<void()>& refresh) {
      const int watches = resolver::policy_watches;
      std::unique_lock<std::mutex> lock(router.mutex_);
      refresh();
      lock.unlock();
      SetEvent(resolver::policy_event);
      for (int tick = 0; tick < 200; ++tick) {
        Sleep(20);
        lock.lock();
        const auto& rules = resolver::group_policy ? resolver::group_rules : resolver::nrpt_rules;
        const bool ruled = rules.size() == 1 && rules.begin()->second == server;
        lock.unlock();
        if (ruled && resolver::policy_watches > watches) return true;
      }
      return false;
    };
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && resolver::nrpt_rules.size() == 1 &&
          resolver::group_rules.empty(), "AUDIT151-91: without Group Policy, the DNS client's own table");
    const int announcements = resolver::policy_announcements;
    Check(change([] { resolver::group_policy = true; }), "AUDIT151-91: a policy that arrives gets the rule");
    Check(resolver::policy_announcements > announcements, "AUDIT151-91: Windows is told to read it");
    Check(change([] { resolver::group_rules.clear(); }), "AUDIT151-91: a refresh that drops the rule gets it again");
    Check(change([] {
            resolver::group_policy = false;
            resolver::group_rules.clear();
            resolver::nrpt_rules.clear();
          }), "AUDIT151-91: once the policy is gone, the rule is back in the other table");
    // Written, but not loaded by the DNS client: not a rule yet.
    const auto settle = [&](bool answers) {
      std::lock_guard<std::mutex> lock(router.mutex_);
      resolver::dns_client_answers = answers;
      return router.SettleLossLocked(GetTickCount64());
    };
    Check(change([] {
            resolver::dns_client_answers = false;
            resolver::nrpt_rules.clear();
          }) && settle(false) == fuzevpn::kReleaseRetryMs && settle(true) == INFINITE,
          "AUDIT151-91: a rule the DNS client did not load is written again");
    // While the tunnel is replaced, the names still wait for it.
    fuzevpn::DetachSplitTunnelDomains(fixture.owner);
    Check(change([] { resolver::group_policy = true; }), "AUDIT151-91: a policy that arrives during a reconnection");
    // Missed by the watch, a change is found by the next attach.
    {
      std::lock_guard<std::mutex> lock(router.mutex_);
      resolver::group_rules.clear();
    }
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && resolver::group_rules.size() == 1,
          "AUDIT151-91: an attach checks the rule it reuses");
    Check(fixture.Ask() == 0, "AUDIT151-91: the names are answered throughout");
    Check(fuzevpn::StopSplitTunnelDomains(fixture.owner) && resolver::nrpt_rules.empty() &&
          resolver::group_rules.empty() && fixture.Closed(), "AUDIT151-91: Disconnect empties both tables");
    resolver::group_policy = false;
  }
  fuzevpn::PolicyWatch watch;
  resolver::watch_status = ERROR_NOT_ENOUGH_MEMORY;
  watch.Start();
  Check(!watch.Arm(), "AUDIT151-91: a refused watch is known, and made up for by its caller");
  resolver::watch_status = ERROR_SUCCESS;
  const int watches = resolver::policy_watches;
  Check(watch.Arm() && watch.Arm() && resolver::policy_watches == watches + 1, "AUDIT151-91: one watch at a time");
  watch.Signaled();
  Check(watch.Arm() && resolver::policy_watches == watches + 2, "AUDIT151-91: each one only serves once");
  watch.Stop();
  Check(resolver::open_keys.empty(), "AUDIT151-91: every key is closed");
}

// AUDIT151-91: Windows may refuse that watch from the start. The place of the
// rule is then checked at intervals, whether or not anything else happens.
void GroupPolicyWithoutAWatch() {
  ListeningRouter fixture("exclude");
  auto& router = fixture.router;
  resolver::watch_status = ERROR_NOT_ENOUGH_MEMORY;
  resolver::wait_divisor = 50;
  Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && resolver::nrpt_rules.size() == 1,
        "AUDIT151-91: a refused watch does not fail the connection");
  std::unique_lock<std::mutex> lock(router.mutex_);
  resolver::group_policy = true;
  bool ruled = false;
  for (int tick = 0; !ruled && tick < 250; ++tick) {
    lock.unlock();
    Sleep(20);
    lock.lock();
    ruled = resolver::group_rules.size() == 1;
  }
  lock.unlock();
  Check(ruled, "AUDIT151-91: without a watch, a policy that arrives still gets the rule");
  Check(fuzevpn::StopSplitTunnelDomains(fixture.owner) && resolver::nrpt_rules.empty() &&
        resolver::group_rules.empty() && fixture.Closed(), "AUDIT151-91: Disconnect empties both tables");
  resolver::watch_status = ERROR_SUCCESS;
  resolver::wait_divisor = 1;
  resolver::group_policy = false;
}

// AUDIT8516-268: what Windows has not reloaded yet must not fail a connection
// that has no domain left.
void ConnectionAfterAFailedRule() {
  using Failure = fuzevpn::SplitTunnelDomainFailure;
  for (const DWORD error : {DWORD(ERROR_SERVICE_NOT_ACTIVE), DWORD(ERROR_SERVICE_CANNOT_ACCEPT_CTRL)}) {
    const bool stopped = error == ERROR_SERVICE_NOT_ACTIVE;
    ListeningRouter fixture("exclude");
    resolver::dns_client_answers = false;
    resolver::dns_client_error = error;
    auto failure = Failure::other;
    Check(!fuzevpn::AttachSplitTunnelDomains(fixture.session, &failure) && resolver::nrpt_rules.empty(),
          "AUDIT8516-268: a rule the DNS Client does not load fails the connection and leaves");
    Check(failure == (stopped ? Failure::dns_client_stopped : Failure::other),
          "AUDIT8516-271: a stopped DNS Client is told apart");
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.without_domains),
          "AUDIT8516-268: without domains, the next connection succeeds");
    // A DNS Client that is not running holds no rule. Another one may still
    // send it the names, until it confirms the removal.
    Check(stopped ? fixture.Closed() : fixture.Listening() && fixture.Ask() == fuzevpn::split_dns::kRcodeRefused,
          "AUDIT8516-268: the ports stay held only for a DNS Client that may still use them");
    const auto settle = [&] {
      std::lock_guard<std::mutex> lock(fixture.router.mutex_);
      return fixture.router.SettleLossLocked(GetTickCount64());
    };
    Check(settle() == (stopped ? INFINITE : fuzevpn::kReleaseRetryMs), "AUDIT8516-268: the reload is retried");
    resolver::dns_client_answers = true;
    Check(settle() == INFINITE && !fixture.router.state_.notification.pending, "AUDIT8516-268: until Windows accepts it");
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && fixture.Listening() && fixture.Ask() == 0,
          "AUDIT8516-268: domains work again");
    Check(fuzevpn::StopSplitTunnelDomains(fixture.owner) && resolver::nrpt_rules.empty() && fixture.Closed(),
          "AUDIT8516-268: Disconnect cleans up");
  }
  resolver::dns_client_error = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
}

// AUDIT8516-268: nor must a route Windows kept. The next tunnel's filters
// block its address, so the removal is retried without another request.
void RouteKeptByWindows() {
  for (const bool disconnect : {false, true}) {
    ListeningRouter fixture(disconnect ? "include" : "exclude");
    auto& router = fixture.router;
    const auto refuse = [&](DWORD status) {
      std::lock_guard<std::mutex> lock(router.mutex_);
      resolver::route_delete_status = status;
    };
    const auto kept = [&] {
      std::lock_guard<std::mutex> lock(router.mutex_);
      return !resolver::routes.empty();
    };
    const auto settle = [&] {
      std::lock_guard<std::mutex> lock(router.mutex_);
      return router.SettleLossLocked(GetTickCount64());
    };
    const auto removed = [&] {
      for (int tick = 0; kept() && tick < 250; ++tick) Sleep(20);
      return !kept() && settle() == INFINITE;
    };
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session) && fixture.Ask() == 0 && kept(),
          "AUDIT8516-268: an address is routed");
    refuse(ERROR_ACCESS_DENIED);
    Check(disconnect ? !fuzevpn::StopSplitTunnelDomains(fixture.owner)
                     : fuzevpn::AttachSplitTunnelDomains(fixture.without_domains),
          "AUDIT8516-268: a kept route is reported by Disconnect and never fails a connection without domains");
    Check(kept() && resolver::nrpt_rules.empty() && settle() == fuzevpn::kReleaseRetryMs,
          "AUDIT8516-268: its removal is retried");
    refuse(NO_ERROR);
    Check(removed(), "AUDIT8516-268: until Windows accepts it, without another request");
    Check(fuzevpn::StopSplitTunnelDomains(fixture.owner) && fixture.Closed(), "AUDIT8516-268: nothing is left");
  }
}

// AUDIT8516-271: a port held by another program is told apart, on this address
// (10048) or on every one (10013), and installs nothing.
void PortHeldByAnotherProgram() {
  using Failure = fuzevpn::SplitTunnelDomainFailure;
  ListeningRouter fixture("exclude");
  for (const auto& [error, expected] : {std::pair{WSAEADDRINUSE, Failure::port_in_use},
                                        std::pair{WSAEACCES, Failure::port_in_use},
                                        std::pair{WSAENOBUFS, Failure::other}}) {
    auto failure = Failure::other;
    resolver::bind_error = error;
    Check(!fuzevpn::AttachSplitTunnelDomains(fixture.session, &failure) && failure == expected,
          "AUDIT8516-271: why the port is not available");
    Check(resolver::nrpt_rules.empty() && fixture.Closed(), "AUDIT8516-271: no rule without the port");
    resolver::bind_error = 0;
    Check(fuzevpn::AttachSplitTunnelDomains(fixture.session, &failure) && fixture.Listening() &&
          fuzevpn::StopSplitTunnelDomains(fixture.owner) && fixture.Closed(),
          "AUDIT8516-271: once the program is closed, the next attempt works");
  }
}
}  // namespace capture

int wmain(int argc, wchar_t** argv) {
  using namespace capture;
  Check(argc == 2, "expected path to openvpn_core_module.cpp");
  fuzevpn_network_failure::Clear();
  std::thread diagnostic_worker([] {
    fuzevpn_network_failure::Capture(fuzevpn_network_failure::Stage::filter_enum_create,
        static_cast<DWORD>(FWP_E_LAYER_NOT_FOUND));
  });
  diagnostic_worker.join();
  fuzevpn_network_failure::Capture(fuzevpn_network_failure::Stage::transaction_commit, ERROR_ACCESS_DENIED);
  Check(std::string(fuzevpn_network_failure::Read().stage) == "wfp_filter_enum_create" &&
      fuzevpn_network_failure::Read().status == static_cast<DWORD>(FWP_E_LAYER_NOT_FOUND),
      "broker receives the worker's exact first WFP API error without cleanup replacing it");
  fuzevpn_network_failure::Clear();
  {
    HANDLE inspection = nullptr;
    Check(FakeFwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &inspection) == ERROR_SUCCESS,
          "open isolated cleanup fixture");
    FWPM_FILTER_ENUM_TEMPLATE0 invalid{};
    invalid.providerKey = const_cast<GUID*>(&fuzevpn_network_persistence::kProvider);
    HANDLE enumeration = nullptr;
    Check(FakeFwpmFilterCreateEnumHandle0(inspection, &invalid, &enumeration) ==
              static_cast<DWORD>(FWP_E_LAYER_NOT_FOUND),
          "the regression double rejects a null layer exactly like Windows");
    std::vector<UINT64> fixture_ids;
    for (unsigned kind = 0; kind < 5; ++kind) {
      Filter filter{};
      filter.id = ++next_filter_id;
      filter.layer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
      filter.provider = fuzevpn_network_persistence::kProvider;
      filter.sublayer = fuzevpn_network_persistence::kSublayer;
      filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
      if (kind == 0) filter.flags = FWPM_FILTER_FLAG_BOOTTIME;
      if (kind == 1) filter.flags |= FWPM_FILTER_FLAG_DISABLED;
      if (kind == 2) filter.provider.Data1 ^= 1;
      if (kind == 3) filter.sublayer.Data1 ^= 1;
      if (kind == 4) filter.flags = 0;
      fixture_ids.push_back(filter.id);
      active_filters[filter.id] = filter;
    }
    fail_enum_after = 1;
    Check(fuzevpn_network_persistence::RemoveInTransaction(inspection, true) == ERROR_ACCESS_DENIED &&
        sessions.at(inspection).deleted.empty() && enumerations.empty() && enum_allocations.empty(),
        "incomplete enumeration frees resources and deletes no filter");
    Check(std::string(fuzevpn_network_failure::Read().stage) == "wfp_filter_enum" &&
        fuzevpn_network_failure::Read().status == ERROR_ACCESS_DENIED,
        "enumeration failure preserves the exact API and returned Windows status");
    fail_enum_after = -1;
    fuzevpn_network_failure::Clear();
    Check(fuzevpn_network_persistence::RemoveInTransaction(inspection, true) == ERROR_SUCCESS,
          "global enumeration succeeds without an invalid layer template");
    Check(sessions.at(inspection).deleted == std::vector<UINT64>{fixture_ids[0], fixture_ids[1]},
          "only owned persistent/boot filters selected: foreign providers, sublayers and transient filters survive");
    Check(enumerations.empty() && enum_allocations.empty(), "cleanup enumeration resources released");
    FakeFwpmEngineClose0(inspection);
    for (const auto id : fixture_ids) active_filters.erase(id);
  }
  {
    // A machine FuzeVPN never armed: the UI positively reads "absent".
    const auto never_armed = ReadPersistedAsUi();
    Check(never_armed.state == PersistedNetworkProtection::absent && Untouched(never_armed),
          "no intent filter in BFE is a confirmed absence that writes no output");
    // BFE refusing the session (stopped service, denied account) proves
    // nothing about the filters: never a guessed absence.
    for (const DWORD refused : {DWORD(ERROR_ACCESS_DENIED), DWORD(EPT_S_NOT_REGISTERED)}) {
      open_status = refused;
      const auto closed_engine = ReadPersistedAsUi();
      Check(closed_engine.state == PersistedNetworkProtection::unknown && Untouched(closed_engine) &&
            GetLastError() == refused, "an engine that cannot be opened yields unknown, not absent");
    }
    open_status = ERROR_SUCCESS;
  }
  const auto owner = NetworkProtectionOwner::open_vpn;
  const NetworkProtectionOptions options;
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"), "authenticated Windows owner bound before persistence");
  Check(PrepareNetworkProtection(owner, options), "prepare production filters");
  Check(sessions.size() == 2, "persistent baseline and dynamic prepared exceptions committed");
  Check(std::count_if(active_filters.begin(), active_filters.end(), [](const auto& entry) {
      return (entry.second.flags & FWPM_FILTER_FLAG_BOOTTIME) && entry.second.action == FWP_ACTION_BLOCK &&
             !IsForwardLayer(entry.second.layer);
    }) == 4, "four boot-time packet blocks cover IPv4 IPv6 inbound and outbound before BFE initializes");
  Check(std::count_if(active_filters.begin(), active_filters.end(), [](const auto& entry) {
      return (entry.second.flags & FWPM_FILTER_FLAG_BOOTTIME) && entry.second.action == FWP_ACTION_BLOCK &&
             IsForwardLayer(entry.second.layer) && entry.second.conditions.empty() &&
             IsEqualGUID(entry.second.provider, fuzevpn_network_persistence::kProvider);
    }) == 2, "boot-time blocks cover forwarded traffic of both families before BFE initializes (M1)");
  ControlTrafficAndDns();
  Flow engine;
  engine.app = L"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe";
  engine.accounts = kSystemAccount;
  Check(Permitted(engine), "native API resolver can send fixed bootstrap question");
  const auto original = sessions.begin()->first;
  fail_filter_after = 2;
  Check(!PromoteNetworkProtection(owner, 42, options), "injected filter failure rejects candidate");
  Check(std::string(fuzevpn_network_failure::Read().stage) == "wfp_filter_add" &&
      fuzevpn_network_failure::Read().status == ERROR_ACCESS_DENIED,
      "filter setup preserves its first Windows failure through transaction abort");
  Check(sessions.size() == 2 && sessions.begin()->first == original &&
        GetNetworkProtectionStatus(owner).phase == NetworkProtectionStatus::Phase::prepared,
        "failed filter candidate preserves previous prepared policy");
  fail_filter_after = -1; fail_commit = true;
  Check(!PromoteNetworkProtection(owner, 42, options), "injected commit failure rejects candidate");
  Check(std::string(fuzevpn_network_failure::Read().stage) == "wfp_transaction_commit" &&
      fuzevpn_network_failure::Read().status == ERROR_ACCESS_DENIED,
      "next attempt resets previous failure and preserves its own commit status");
  Check(sessions.size() == 2 && sessions.begin()->first == original,
        "failed commit preserves previous session");
  fail_commit = false; events.clear();
  Check(PromoteNetworkProtection(owner, 42, options), "initial promotion succeeds");
  // Then, the tunnel's exceptions committed, the persistent part is rewritten
  // once to name its owner as established (audit M6), keeping that session.
  Check(events == std::vector<std::string>{"open", "commit", "commit", "open", "commit", "close", "close",
                                           "open", "commit", "commit", "close"},
        "actual production replacement commits candidate before closing old session");
  ControlTrafficAndDns();
  Flow tunnel;
  tunnel.luid = 42;
  Check(Permitted(tunnel), "ordinary DNS allowed over tunnel interface");
  events.clear();
  Check(PromoteNetworkProtection(owner, 43, options), "internal OpenVPN reconnect may repromote");
  Check(events == std::vector<std::string>{"open", "commit", "commit", "open", "commit", "close", "close"},
        "repeat promotion preserves replacement ordering");
  Check(!Permitted(tunnel), "old interface loses permit after reconnect");
  tunnel.luid = 43;
  Check(Permitted(tunnel), "replacement interface receives permit");
  Check(!PromoteNetworkProtection(NetworkProtectionOwner::wire_guard, 44, options),
        "another protocol cannot steal active prepared policy");
  Check(IsNetworkProtectionStateKnown() && IsNetworkProtectionActive(owner),
        "committed filter IDs are verified against the engine");
  const auto observation = ObserveNetworkProtection();
  Check(observation.known && observation.openvpn.active && !observation.wireguard.active &&
        IsNetworkProtectionObservationCurrent(observation) && sessions.size() == 2,
        "passive observation verifies IDs through an independent query session and closes it");
  {
    std::lock_guard<std::mutex> lock(protection_mutex);
    const auto contended = std::async(std::launch::async, [] { return ObserveNetworkProtection(); }).get();
    Check(!contended.known && contended.generation == 0,
          "passive observation returns unknown immediately when policy lock is busy");
  }
  missing_filter = true;
  Check(!ObserveNetworkProtection().known && sessions.size() == 2,
        "missing BFE filter yields unknown without closing the owning protection session");
  Check(!IsNetworkProtectionStateKnown() && !IsNetworkProtectionActive(owner) &&
        !IsTunnelNetworkProtectionActive(owner) && NetworkProtectionBootstrapTunnelLuid() == 0,
        "lost BFE filters cannot be reported active from retained metadata");
  Check(!PromoteNetworkProtection(owner, 44, options),
        "promotion cannot trust a prepared policy that BFE has lost");
  missing_filter = false;
  Check(IsNetworkProtectionStateKnown(), "transient inspection failure preserves retryable metadata");
  disabled_filter = true;
  Check(!IsNetworkProtectionStateKnown() && !ObserveNetworkProtection().known && !IsNetworkProtectionActive(owner),
        "existing disabled filters cannot be reported as enforced protection");
  disabled_filter = false;
  disabled_provider = true;
  Check(!IsNetworkProtectionStateKnown() && !ObserveNetworkProtection().known && !IsNetworkProtectionActive(owner),
        "disabled provider cannot be reported as enforced even if filter IDs still exist");
  Check(protection_lifecycle.IsActive(owner), "unavailable enforcement preserves the Windows owner's retained policy metadata");
  disabled_provider = false;
  Check(filter_queries.empty(), "filter inspection releases every queried WFP allocation");
  DisableNetworkProtection(owner);
  Check(sessions.empty(), "explicit disconnect closes final dynamic session");
  Check(!IsNetworkProtectionObservationCurrent(observation) && ObserveNetworkProtection().known,
        "disconnect invalidates old samples while confirmed local absence is observable");
  Check(PrepareNetworkProtection(owner, options), "prepare concurrent diagnostic fixture");
  before_query = [&] {
    // This would deadlock if the observer held the policy mutex across the WFP
    // call; it models a disconnect completing while the system call is pending.
    DisableNetworkProtection(owner);
  };
  const auto interrupted = ObserveNetworkProtection();
  Check(!interrupted.known && !IsNetworkProtectionObservationCurrent(interrupted) && sessions.empty(),
        "concurrent disconnect is not blocked and invalidates the diagnostic result");
  const std::wstring portable_ui = L"D:\\Portable FuzeVPN\\fuzevpn_windows.exe";
  Check(!SetAuthenticatedBrokerUiPath(L"relative\\fuzevpn_windows.exe") &&
        !SetAuthenticatedBrokerUiPath(L"D:\\Portable FuzeVPN\\other.exe"),
        "broker frontend override requires a canonical GUI executable path");
  Check(SetAuthenticatedBrokerUiPath(portable_ui), "authenticated portable frontend path accepted before filters");
  Check(PrepareNetworkProtection(owner, options), "portable preparation keeps production filtering");
  Flow frontend; frontend.app = portable_ui;
  frontend.protocol = IPPROTO_TCP; frontend.remote_port = 443;
  Check(Permitted(frontend), "prepared broker policy permits the authenticated portable GUI");
  frontend.app = L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe";
  Check(!Permitted(frontend), "portable broker does not grant an obsolete sibling GUI exception");
  Check(!SetAuthenticatedBrokerUiPath(L"D:\\Another\\fuzevpn_windows.exe"),
        "active policy cannot change its pinned frontend identity");
  ClearAuthenticatedBrokerUiPath();
  std::wstring retained;
  Check(PreConnectUiPath(engine.app, &retained) && retained == portable_ui,
        "cleanup cannot clear the authenticated path while filters remain active");
  ControlTrafficAndDns();
  DisableNetworkProtection(owner);
  ClearAuthenticatedBrokerUiPath();
  Check(SetAuthenticatedBrokerUiPath(portable_ui), "broker path can be set for another isolated runtime");
  service_runtime = true;
  Check(!SetAuthenticatedBrokerUiPath(portable_ui), "persistent service cannot take a portable path override");
  Check(PrepareNetworkProtection(owner, options), "installed service preparation still succeeds");
  Check(Permitted(frontend), "installed service retains its installed sibling GUI");
  frontend.app = portable_ui;
  Check(!Permitted(frontend), "installed service ignores a broker-only frontend path");
  DisableNetworkProtection(owner);
  service_runtime = false;
  ClearAuthenticatedBrokerUiPath();
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options),
        "prepare persistent crash fixture");
  Flow physical;
  physical.protocol = IPPROTO_TCP; physical.remote_port = 443;
  Flow permitted_ui = physical;
  permitted_ui.app = L"C:\\Program Files\\FuzeVPN\\fuzevpn_windows.exe";
  Check(Permitted(permitted_ui), "prepared UI exception exists only while runtime lives");
  {
    // The same query beside a live runtime neither borrows nor disturbs it.
    const auto live = ReadPersistedAsUi();
    Check(live.state == PersistedNetworkProtection::present &&
          live.owner == NetworkProtectionOwner::open_vpn && live.kill_switch &&
          sessions.size() == 2 && IsNetworkProtectionActive(owner),
          "persisted read beside a live runtime leaves its two sessions and policy alone");
  }
  // Simulate all process handles disappearing. Persistent BFE objects are a
  // separate database; only the dynamic UI/tunnel exceptions disappear.
  CloseEngine(&engine_handle);
  CloseEngine(&transient_engine_handle);
  protection_lifecycle.Clear();
  protection_intent = {};
  Check(sessions.empty() && !active_filters.empty() && provider_present &&
        !Permitted(physical) && !Permitted(permitted_ui),
        "crash preserves fail-closed baseline and removes the UI exception");
  {
    // No runtime process is left (portable relaunch, reboot before the delayed
    // service starts, stopped service). The process-local status functions of
    // a UI that may not manage WFP see nothing at all...
    can_manage = false;
    Check(!GetNetworkProtectionStatus(owner).active && !IsNetworkProtectionActive(owner),
          "an unprivileged process reports no policy of its own while BFE still blocks");
    can_manage = true;
    // ...while the durable intent names the protocol and the kill switch. A
    // connection attempt that never reached its tunnel persisted no owner
    // (audit M6): the account allowed to release it is the reader's own.
    const auto orphaned = ReadPersistedAsUi();
    std::string reader;
    Check(CurrentProcessAccount(&reader) == ERROR_SUCCESS, "the test process has an account");
    Check(orphaned.state == PersistedNetworkProtection::present &&
          orphaned.owner == NetworkProtectionOwner::open_vpn && orphaned.kill_switch &&
          orphaned.user == reader && !Permitted(physical),
          "with no runtime the UI reads the persisted protocol and kill switch, and may release a pending block");
    // Optional outputs: a caller interested only in presence passes none.
    can_manage = false;
    Check(ReadPersistedNetworkProtection(nullptr, nullptr) == PersistedNetworkProtection::present &&
          sessions.empty(), "persisted read accepts absent output pointers");
    can_manage = true;
    // A lock timeout or a denied read of an existing filter is not an absence.
    for (const DWORD failed : {DWORD(FWP_E_TIMEOUT), DWORD(ERROR_ACCESS_DENIED)}) {
      key_read_status = failed;
      const auto unreadable = ReadPersistedAsUi();
      Check(unreadable.state == PersistedNetworkProtection::unknown && Untouched(unreadable) &&
            GetLastError() == failed, "an unreadable intent filter yields unknown, never absent");
    }
    key_read_status = ERROR_SUCCESS;
  }
  for (const auto& layer : {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                           FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6}) {
    for (const auto protocol : {IPPROTO_TCP, IPPROTO_UDP}) {
      for (const UINT64 port : {UINT64(53), UINT64(853), UINT64(443)}) {
        Flow rejected = physical; rejected.layer = layer; rejected.protocol = protocol; rejected.remote_port = port;
        Check(!Permitted(rejected), "crash baseline blocks both families, directions and DNS/HTTPS transports");
      }
    }
  }
  std::string restored_user;
  fail_commit = true;
  Check(!RestoreNetworkProtection(&restored_user) && !Permitted(physical),
        "failed startup restoration never removes surviving baseline");
  fail_commit = false;
  disabled_provider = true;
  Check(RestoreNetworkProtection(&restored_user) && restored_user.empty() &&
        IsRetainedNetworkProtectionUnowned() &&
        GetNetworkProtectionStatus(owner).phase == NetworkProtectionStatus::Phase::prepared &&
        !Permitted(permitted_ui) && !Permitted(physical) && !disabled_provider &&
        NetworkProtectionBootstrapTunnelLuid() == 0,
        "startup keeps the pending block fail-closed, without owner, stale UI or tunnel permission");
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1002") &&
        SetNetworkProtectionUser("S-1-5-21-123-456-789-1001"),
        "no account owns a restored pending block: any account may bind it");
  // Commits: the policy, its boot-time forwarding blocks, then the dynamic part.
  fail_commit_after = 2;
  Check(!PromoteNetworkProtection(owner, 70, options) && IsNetworkProtectionActive(owner) &&
        GetNetworkProtectionStatus(owner).phase == NetworkProtectionStatus::Phase::prepared && !Permitted(physical),
        "failed dynamic exception commit publishes only the committed conservative baseline");
  fail_commit_after = -1;
  Check(PromoteNetworkProtection(owner, 71, options), "restore may reconnect under same intent");
  Flow restored_tunnel = physical; restored_tunnel.luid = 71;
  Check(Permitted(restored_tunnel), "live tunnel exception is dynamic");
  CloseEngine(&engine_handle); CloseEngine(&transient_engine_handle); protection_lifecycle.Clear();
  Check(!Permitted(restored_tunnel) && !Permitted(physical),
        "crash cannot retain a tunnel LUID permit that might be reused after reboot");
  Check(RestoreNetworkProtection(&restored_user) && restored_user == "S-1-5-21-123-456-789-1001" &&
        !IsRetainedNetworkProtectionUnowned(),
        "restore after a tunnel crash recovers the owner its tunnel made durable");
  Check(!SetNetworkProtectionUser("S-1-5-21-123-456-789-1002"),
        "another Windows user cannot take over an established retained protection");
  {
    ScopedNetworkProtectionRetention retain_policy;
    Check(DisableNetworkProtection(owner) && IsNetworkProtectionActive(owner),
          "internal runtime stop cannot erase persistent intent");
    Check(ReadPersistedAsUi().state == PersistedNetworkProtection::present,
          "the intent an internal runtime stop retained stays readable by the UI");
  }
  fail_commit = true;
  Check(!DisableNetworkProtection(owner) && !Permitted(physical),
        "failed explicit cleanup retains fail-closed policy and reports failure");
  Check(ReadPersistedAsUi().state == PersistedNetworkProtection::present,
        "a failed explicit cleanup is still reported as a persisted policy");
  fail_commit = false;
  Check(DisableNetworkProtection(owner) && active_filters.empty() && !provider_present,
        "successful explicit disconnect atomically removes policy and durable intent");
  {
    const auto released = ReadPersistedAsUi();
    Check(released.state == PersistedNetworkProtection::absent && Untouched(released),
          "after an explicit disconnect the UI reads a confirmed absence");
    // Portable Quit after an explicit Disconnect: the engine then drains with
    // the same internal stop as any exit. With nothing left to retain it must
    // not install a baseline again; the protections stay released.
    events.clear();
    Check(PrepareNetworkProtectionForInternalStop() && events.empty(),
          "an internal stop after an explicit disconnect opens no WFP session");
    {
      ScopedNetworkProtectionRetention drain;
      Check(DisableNetworkProtection(NetworkProtectionOwner::wire_guard) &&
            DisableNetworkProtection(NetworkProtectionOwner::open_vpn) && events.empty(),
            "the drain's own tunnel stops touch no WFP object");
    }
    Check(active_filters.empty() && !provider_present && sessions.empty() &&
          !IsNetworkProtectionActive(owner) && Permitted(physical) &&
          ReadPersistedAsUi().state == PersistedNetworkProtection::absent,
          "draining the engine after an explicit disconnect re-applies no protection");
  }
  Check(RestoreNetworkProtection(&restored_user) && restored_user.empty() && active_filters.empty(),
        "a later startup never rearms protection deliberately disconnected");
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options),
        "prepare explicit administrator recovery fixture");
  CloseEngine(&engine_handle); CloseEngine(&transient_engine_handle); protection_lifecycle.Clear();
  fail_commit = true;
  Check(fuzevpn_network_persistence::RemoveForMaintenance() == ERROR_ACCESS_DENIED && !active_filters.empty() &&
        !Permitted(physical), "failed maintenance transaction leaves orphaned guard intact");
  fail_commit = false;
  Filter unrelated{};
  unrelated.id = ++next_filter_id;
  unrelated.flags = FWPM_FILTER_FLAG_PERSISTENT;
  unrelated.provider.Data1 = 0x87654321;
  active_filters[unrelated.id] = unrelated;
  Check(fuzevpn_network_persistence::RemoveForMaintenance() == ERROR_SUCCESS && active_filters.size() == 1 &&
        active_filters.count(unrelated.id) == 1 &&
        !provider_present, "authorized maintenance can recover an orphaned portable guard");
  active_filters.erase(unrelated.id);
  Check(SetNetworkProtectionUser("S-1-5-21-123-456-789-1001") && PrepareNetworkProtection(owner, options),
        "prepare unknown future metadata fixture");
  for (auto& [id, filter] : active_filters) {
    (void)id;
    if (!filter.metadata.empty()) filter.metadata[4] = 99;
  }
  CloseEngine(&engine_handle); CloseEngine(&transient_engine_handle); protection_lifecycle.Clear();
  Check(!RestoreNetworkProtection(&restored_user) && !Permitted(physical),
        "unsupported persistent intent version stays fail-closed instead of inventing an owner");
  {
    const auto unsupported = ReadPersistedAsUi();
    Check(unsupported.state == PersistedNetworkProtection::unknown && Untouched(unsupported) &&
          GetLastError() == ERROR_INVALID_DATA,
          "the UI reads an unsupported intent as unknown: neither an owner nor an absence is invented");
  }
  Check(fuzevpn_network_persistence::RemoveForMaintenance() == ERROR_SUCCESS && active_filters.empty(),
        "administrator recovery remains available for unsupported or damaged intent metadata");
  Check(ReadPersistedAsUi().state == PersistedNetworkProtection::absent,
        "administrator recovery leaves a confirmed absence");

  // A kill-switch-off policy left by 1.3.1 or earlier, armed by the other
  // protocol: the read must report that owner and flag, not defaults. The seed
  // holds the opposite values so that an unwritten output cannot pass.
  PlantLegacySelectivePolicy("S-1-5-21-123-456-789-1002");
  Check(!Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) && !Permitted(To("198.51.100.1", 3478, IPPROTO_UDP)),
        "the legacy fixture reproduces DNS and UDP cut with no tunnel");
  const PersistedRead opposite{PersistedNetworkProtection::unknown, NetworkProtectionOwner::open_vpn, true,
                               "untouched"};
  {
    const auto wireguard = ReadPersistedAsUi(opposite);
    Check(wireguard.state == PersistedNetworkProtection::present &&
          wireguard.owner == NetworkProtectionOwner::wire_guard && !wireguard.kill_switch &&
          wireguard.user == "S-1-5-21-123-456-789-1002",
          "persisted read reports the WireGuard owner, a disabled kill switch and its account");
  }
  // Every way the intent filter can be damaged is unknown, with the caller's
  // values left alone: a wrong owner must never be shown or acted upon.
  const UINT64 intent_id = IntentFilterId();
  const Filter intact = active_filters.at(intent_id);
  const auto damaged = [&](const char* message) {
    const auto read = ReadPersistedAsUi(opposite);
    Check(read.state == PersistedNetworkProtection::unknown &&
          read.owner == NetworkProtectionOwner::open_vpn && read.kill_switch && read.user == "untouched" &&
          GetLastError() == ERROR_INVALID_DATA, message);
    active_filters[intent_id] = intact;
  };
  active_filters[intent_id].flags &= ~static_cast<UINT32>(FWPM_FILTER_FLAG_PERSISTENT);
  damaged("an intent filter that is not persistent is unknown");
  active_filters[intent_id].provider.Data1 ^= 1;
  damaged("an intent filter of a foreign provider is unknown");
  active_filters[intent_id].metadata.pop_back();
  damaged("a truncated intent is unknown");
  active_filters[intent_id].metadata.clear();
  damaged("an empty intent is unknown");
  active_filters[intent_id].metadata[0] = 'X';
  damaged("an intent with a foreign signature is unknown");
  active_filters[intent_id].metadata[5] = 2;
  damaged("an intent naming an unknown protocol is unknown");
  active_filters[intent_id].metadata[6] |= 0x80;
  damaged("an intent with unknown option bits is unknown");
  active_filters[intent_id].metadata[8] = 'X';
  damaged("an intent whose account is not a SID is unknown");
  Check(ReadPersistedAsUi(opposite).state == PersistedNetworkProtection::present,
        "the restored intent is readable again");
  // M10: the next runtime start removes it before any request, whatever the
  // reason it starts (reboot, crash recovery, an explicit Disconnect).
  fail_commit = true;
  Check(!RestoreNetworkProtection(&restored_user) && !Permitted(To("192.0.2.53", 53, IPPROTO_UDP)),
        "a failed legacy cleanup keeps the policy and fails startup");
  fail_commit = false;
  Check(RestoreNetworkProtection(&restored_user) && restored_user.empty() && active_filters.empty() &&
        !provider_present && sessions.empty() && engine_handle == nullptr &&
        DisableNetworkProtection(NetworkProtectionOwner::wire_guard),
        "startup removes a legacy kill-switch-off policy: no tunnel exists to protect");
  Check(Permitted(To("192.0.2.53", 53, IPPROTO_UDP)) && Permitted(To("198.51.100.1", 3478, IPPROTO_UDP)) &&
        Permitted(To("2001:4860::1", 443)), "DNS, UDP and IPv6 work again without a Disconnect");
  Check(ReadPersistedAsUi().state == PersistedNetworkProtection::absent,
        "the UI then reads a confirmed absence");
  SplitTunnelPolicies();
  ForwardedTraffic();
  KillSwitchOffConfinement();
  TunnelLifetime();
  Ipv4OnlyPolicy();
  ApplicationExceptions();
  WireGuardTunnelHost();
  DescriptorScope();
  PendingOwnership();
  ReconnectOwnerAfterRestart();
  HostInternalServices();
  EngineTransport(argv[1]);
  AmneziaWgTransport();
  StealthTransport();
  MissingTunnelHost();
  FilteringEngineRestart();
  UnroutedRangesInStatus();
  SessionComingBackByItself();
  PreparedOverRunningTunnel();
  RetainedBlockWithoutKillSwitch();
  AccountBoundExceptions();
  EncryptedDnsInTheVpn();
  Ipv4OnlyGuardWithoutKillSwitch();
  Ipv4OnlySplitGuardWithoutKillSwitch();
  ForwardedDomains();
  DomainReconnect();
  ResolverAfterTunnelLoss();
  NamesReleasedAfterTunnelLoss();
  LearnedAddressesReplaced();
  ExcludedAddressOnAnotherAdapter();
  AnswersWithoutUnsteeredAddresses();
  AnswersWithTooManyAddresses();
  PortsOutliveTheRule();
  GroupPolicyDuringTheConnection();
  GroupPolicyWithoutAWatch();
  ConnectionAfterAFailedRule();
  RouteKeptByWindows();
  PortHeldByAnotherProgram();
  // Last: leaves the process-wide driver controller unable to engage again.
  SplitTunnelApps();
  std::cout << "Production network filter construction tests passed (loopback only, no WFP changes)\n";
  return EXIT_SUCCESS;
}
