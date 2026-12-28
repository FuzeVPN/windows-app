// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_NETWORK_PROTECTION_PERSISTENCE_H_
#define RUNNER_NETWORK_PROTECTION_PERSISTENCE_H_

#include <windows.h>
#include <fwpmu.h>
#include <sddl.h>
#include <cstdint>
#include <string>
#include <vector>
#include "network_protection_failure.h"

// Shared with the elevated installer recovery path. Ownership is identified by
// stable GUIDs, never display names or an executable path which an update moves.
namespace fuzevpn_network_persistence {
// Two descriptors, both protected from inheritance and writable only by
// SYSTEM and elevated administrators:
// - management (default): provider, sublayer and every enforcing filter.
//   Nobody else may read them;
// - intent: the single intent filter (kIntentFilter) additionally grants
//   read access to every account, so that the unprivileged UI can learn that
//   a policy survives with no runtime (ReadPersistedNetworkProtection).
inline constexpr wchar_t kManagementSddl[] = L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";
inline constexpr wchar_t kIntentSddl[] = L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;WD)";
struct SecurityDescriptor {
  PSECURITY_DESCRIPTOR value = nullptr;
  explicit SecurityDescriptor(bool readable_intent = false) {
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        readable_intent ? kIntentSddl : kManagementSddl,
        SDDL_REVISION_1, &value, nullptr);
  }
  ~SecurityDescriptor() { if (value) LocalFree(value); }
  SecurityDescriptor(const SecurityDescriptor&) = delete;
  SecurityDescriptor& operator=(const SecurityDescriptor&) = delete;
};
inline constexpr GUID kProvider = {0x455a55a4, 0xba48, 0x4a67,
    {0xa0, 0x1b, 0x97, 0x96, 0x26, 0x19, 0x70, 0x41}};
inline constexpr GUID kSublayer = {0xe8641624, 0x3149, 0x4f84,
    {0x99, 0xb1, 0xa2, 0x2b, 0x51, 0x84, 0x25, 0xce}};
inline constexpr GUID kIntentFilter = {0x38c16e47, 0x0883, 0x4bf9,
    {0x87, 0xcf, 0x8a, 0x65, 0x0a, 0x42, 0x6c, 0x27}};

struct Intent {
  bool wireguard = true;
  bool kill_switch = true;
  bool dns = true;
  bool web_rtc = true;
  // Whether the owner's tunnel came up under this policy. Only an
  // established policy makes its owner durable: the persisted record of a
  // connection attempt that never reached its tunnel names no account, so a
  // restart restores its fail-closed block without an ownership lock.
  bool established = true;
  // The live owner. Persisted only while `established`.
  std::string user;
  // Same releasing channel as WireGuard, with the AmneziaWG tunnel backend.
  // Whether its profile is dual stack is not persisted: a restored policy
  // holds no tunnel exception, and the next attempt names its own families.
  bool amneziawg = false;
  // With the kill switch, retained IPv6 blocking also survives the runtime.
  bool ipv4_only = false;
  // The account whose Windows session showed the owner's UI, when it is not
  // the owner (runtime_ownership.h). Persisted with the owner only.
  std::string session_user;
};

// Builds up to 1.3.1 do not know the first three bits below and treat a record
// that carries one as damaged (unknown, fail closed). A downgrade meets it after
// an interrupted connection attempt, and after an established AmneziaWG or
// IPv4-only tunnel. A build that knows them reads the same record again.
// Option bit of a policy whose tunnel never came up (no persisted owner).
inline constexpr UINT8 kPendingFlag = 8;
inline constexpr UINT8 kAmneziaWgFlag = 16;
inline constexpr UINT8 kIpv4OnlyFlag = 32;
// The owner is followed by a length byte and `session_user`. Builds up to
// 1.5.1 treat such a record as damaged too: only a UI run with another
// account's credentials writes one.
inline constexpr UINT8 kSessionUserFlag = 64;

inline bool ValidUser(const std::string& user) {
  if (user.size() < 5 || user.size() > 184 || user.rfind("S-1-", 0) != 0) return false;
  bool digit = false;
  for (size_t i = 4; i < user.size(); ++i) {
    if (user[i] >= '0' && user[i] <= '9') digit = true;
    else if (user[i] == '-' && digit) digit = false;
    else return false;
  }
  return digit;
}

// An established intent requires a valid owner. A pending one never writes
// its owner, which may be empty (a pending policy restored after a restart).
inline std::vector<UINT8> Encode(const Intent& intent) {
  if (intent.amneziawg && !intent.wireguard) return {};
  if (intent.established ? !ValidUser(intent.user)
                         : !intent.user.empty() && !ValidUser(intent.user)) return {};
  const std::string owner = intent.established ? intent.user : std::string();
  const bool with_session = intent.established && ValidUser(intent.session_user) &&
      intent.session_user != intent.user;
  std::vector<UINT8> bytes{'F', 'Z', 'N', 'P', 1,
      static_cast<UINT8>(intent.wireguard ? 0 : 1),
      static_cast<UINT8>((intent.kill_switch ? 1 : 0) |
          (intent.dns ? 2 : 0) | (intent.web_rtc ? 4 : 0) |
          (intent.established ? 0 : kPendingFlag) |
          (intent.amneziawg ? kAmneziaWgFlag : 0) |
          (intent.ipv4_only ? kIpv4OnlyFlag : 0) |
          (with_session ? kSessionUserFlag : 0)),
      static_cast<UINT8>(owner.size())};
  bytes.insert(bytes.end(), owner.begin(), owner.end());
  if (with_session) {
    bytes.push_back(static_cast<UINT8>(intent.session_user.size()));
    bytes.insert(bytes.end(), intent.session_user.begin(), intent.session_user.end());
  }
  return bytes;
}

inline bool Decode(const FWP_BYTE_BLOB& blob, Intent* intent) {
  if (!blob.data || blob.size < 8 || blob.size > 8 + 184 + 1 + 184 ||
      blob.data[0] != 'F' || blob.data[1] != 'Z' || blob.data[2] != 'N' ||
      blob.data[3] != 'P' || blob.data[4] != 1 || blob.data[5] > 1 ||
      (blob.data[6] & ~(15U | kAmneziaWgFlag | kIpv4OnlyFlag | kSessionUserFlag))) return false;
  const UINT32 owner_end = 8U + blob.data[7];
  const bool with_session = (blob.data[6] & kSessionUserFlag) != 0;
  if (with_session ? blob.size <= owner_end || blob.size != owner_end + 1U + blob.data[owner_end]
                   : blob.size != owner_end) return false;
  Intent candidate;
  candidate.wireguard = blob.data[5] == 0;
  candidate.kill_switch = (blob.data[6] & 1) != 0;
  candidate.dns = (blob.data[6] & 2) != 0;
  candidate.web_rtc = (blob.data[6] & 4) != 0;
  candidate.established = (blob.data[6] & kPendingFlag) == 0;
  candidate.amneziawg = (blob.data[6] & kAmneziaWgFlag) != 0;
  candidate.ipv4_only = (blob.data[6] & kIpv4OnlyFlag) != 0;
  if (candidate.amneziawg && !candidate.wireguard) return false;
  candidate.user.assign(reinterpret_cast<const char*>(blob.data + 8), blob.data[7]);
  // A pending record names nobody; an established one names a valid account.
  if (candidate.established ? !ValidUser(candidate.user) : !candidate.user.empty()) return false;
  if (with_session) {
    candidate.session_user.assign(reinterpret_cast<const char*>(blob.data + owner_end + 1),
                                  blob.data[owner_end]);
    // Encode never writes the owner twice: such a record is damaged.
    if (!candidate.established || !ValidUser(candidate.session_user) ||
        candidate.session_user == candidate.user) return false;
  }
  *intent = std::move(candidate);
  return true;
}

// Caller owns the engine and, for writes, an active WFP transaction.
inline DWORD Read(HANDLE engine, Intent* intent, bool* present) {
  *present = false;
  FWPM_FILTER0* filter = nullptr;
  const DWORD status = FwpmFilterGetByKey0(engine, &kIntentFilter, &filter);
  if (status == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) return ERROR_SUCCESS;
  if (status != ERROR_SUCCESS) return status;
  const bool valid = filter && (filter->flags & FWPM_FILTER_FLAG_PERSISTENT) &&
      filter->providerKey && IsEqualGUID(*filter->providerKey, kProvider) &&
      Decode(filter->providerData, intent);
  if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
  if (!valid) return ERROR_INVALID_DATA;
  *present = true;
  return ERROR_SUCCESS;
}

inline bool ProviderEnforced(HANDLE engine) {
  FWPM_PROVIDER0* provider = nullptr;
  const DWORD status = FwpmProviderGetByKey0(engine, &kProvider, &provider);
  const bool enforced = status == ERROR_SUCCESS && provider &&
      !(provider->flags & FWPM_PROVIDER_FLAG_DISABLED);
  if (provider) FwpmFreeMemory0(reinterpret_cast<void**>(&provider));
  return enforced;
}

// `shared_sublayer`: the split tunnel driver could not be reset and still
// holds filters of its own in kSublayer until Windows restarts
// (split_tunnel_driver.h). The sublayer, and the provider it names, then
// stay in use: FuzeVPN's own filters are removed and both are left in place.
inline DWORD RemoveInTransaction(HANDLE engine, bool persistent_only = false,
                                 bool shared_sublayer = false) {
  using fuzevpn_network_failure::Capture;
  using fuzevpn_network_failure::Stage;
  // A non-null template requires an actual layer GUID. GUID_NULL is not an
  // all-layers selector (Windows returns FWP_E_LAYER_NOT_FOUND). The documented
  // null template returns all filters, including boot-time/disabled objects.
  // Restrict ownership explicitly below, BEFORE collecting any deletion IDs.
  HANDLE enumeration = nullptr;
  DWORD status = FwpmFilterCreateEnumHandle0(engine, nullptr, &enumeration);
  if (status == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) return ERROR_SUCCESS;
  if (status != ERROR_SUCCESS) return Capture(Stage::filter_enum_create, status);
  std::vector<UINT64> identifiers;
  // Filters of another provider (the split tunnel driver's) in the sublayer.
  bool foreign_in_sublayer = false;
  for (;;) {
    FWPM_FILTER0** filters = nullptr;
    UINT32 count = 0;
    status = FwpmFilterEnum0(engine, enumeration, 256, &filters, &count);
    if (status == ERROR_SUCCESS) {
      for (UINT32 i = 0; i < count; ++i) {
        const auto* filter = filters[i];
        if (!filter || !IsEqualGUID(filter->subLayerKey, kSublayer)) continue;
        if (!filter->providerKey || !IsEqualGUID(*filter->providerKey, kProvider)) {
          foreign_in_sublayer = true;
          continue;
        }
        if (!persistent_only || (filter->flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME)))
          identifiers.push_back(filter->filterId);
      }
    }
    if (filters) FwpmFreeMemory0(reinterpret_cast<void**>(&filters));
    if (status != ERROR_SUCCESS || count == 0) break;
  }
  const DWORD destroyed = FwpmFilterDestroyEnumHandle0(engine, enumeration);
  if (status != ERROR_SUCCESS) return Capture(Stage::filter_enum, status);
  if (destroyed != ERROR_SUCCESS) return Capture(Stage::filter_enum_destroy, destroyed);
  for (const auto id : identifiers) {
    status = FwpmFilterDeleteById0(engine, id);
    if (status != ERROR_SUCCESS) return Capture(Stage::filter_delete, status);
  }
  if (persistent_only) return ERROR_SUCCESS;
  // The driver's filters still fill the sublayer: deleting it (or the
  // provider it names) can only fail, so the call is not made inside the
  // caller's transaction. FWP_E_IN_USE stays accepted below in case the
  // enumeration did not show them.
  if (shared_sublayer && foreign_in_sublayer) return ERROR_SUCCESS;
  status = FwpmSubLayerDeleteByKey0(engine, &kSublayer);
  if (shared_sublayer && status == static_cast<DWORD>(FWP_E_IN_USE)) return ERROR_SUCCESS;
  if (status != ERROR_SUCCESS && status != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND))
    return Capture(Stage::sublayer_delete, status);
  status = FwpmProviderDeleteByKey0(engine, &kProvider);
  if (shared_sublayer && status == static_cast<DWORD>(FWP_E_IN_USE)) return ERROR_SUCCESS;
  return status == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND) ? ERROR_SUCCESS :
      Capture(Stage::provider_delete, status);
}

inline DWORD EnsureProvider(HANDLE engine) {
  SecurityDescriptor security;
  if (!security.value) return ERROR_ACCESS_DENIED;
  FWPM_PROVIDER0 provider{};
  provider.providerKey = kProvider;
  provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
  provider.displayData.name = const_cast<wchar_t*>(L"FuzeVPN - persistent protection");
  const DWORD status = FwpmProviderAdd0(engine, &provider, security.value);
  return status == static_cast<DWORD>(FWP_E_ALREADY_EXISTS) ? ERROR_SUCCESS : status;
}

// EnsureProvider and the sublayer creation keep an existing object as it is.
// Builds up to 1.3.1 gave the provider and the sublayer the read-for-everyone
// descriptor; re-apply the management DACL to whichever already exists. WFP
// refuses security changes inside a transaction: call this before beginning
// one. A missing object is not an error (the transaction creates it with the
// management descriptor).
inline DWORD RefreshManagementDescriptors(HANDLE engine) {
  SecurityDescriptor security;
  if (!security.value) return ERROR_ACCESS_DENIED;
  PACL dacl = nullptr;
  BOOL present = FALSE, defaulted = FALSE;
  if (!GetSecurityDescriptorDacl(security.value, &present, &dacl, &defaulted) || !present || !dacl)
    return ERROR_INVALID_SECURITY_DESCR;
  DWORD status = FwpmProviderSetSecurityInfoByKey0(engine, &kProvider, DACL_SECURITY_INFORMATION,
                                                   nullptr, nullptr, dacl, nullptr);
  if (status != ERROR_SUCCESS && status != static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) return status;
  status = FwpmSubLayerSetSecurityInfoByKey0(engine, &kSublayer, DACL_SECURITY_INFORMATION,
                                             nullptr, nullptr, dacl, nullptr);
  return status == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) ? ERROR_SUCCESS : status;
}

// Only call after the installer has acquired its protected maintenance gate,
// stopped every runtime, and acquired the machine runtime mutex. This is also
// the recovery route if the previous portable copy was moved or deleted.
inline DWORD RemoveForMaintenance(bool shared_sublayer = false) {
  HANDLE engine = nullptr;
  DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
  if (status != ERROR_SUCCESS) return status;
  status = FwpmTransactionBegin0(engine, 0);
  if (status == ERROR_SUCCESS) {
    status = RemoveInTransaction(engine, false, shared_sublayer);
    if (status == ERROR_SUCCESS) status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) FwpmTransactionAbort0(engine);
  }
  FwpmEngineClose0(engine);
  return status;
}
}  // namespace fuzevpn_network_persistence
#endif  // RUNNER_NETWORK_PROTECTION_PERSISTENCE_H_
