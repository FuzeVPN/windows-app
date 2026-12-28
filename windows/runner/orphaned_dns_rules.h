// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_ORPHANED_DNS_RULES_H_
#define RUNNER_ORPHANED_DNS_RULES_H_

// Removes the NRPT rules of a FuzeVPN engine that ended abruptly. The next
// engine does it when it starts; the administrator recovery and a full
// uninstall have no next engine. Such a rule sends its names to a DNS server
// that disappeared with the engine.

#include <windows.h>
#include <winsvc.h>

#include <cstdint>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "openvpn_nrpt_owner.h"

namespace fuzevpn_dns_rules {

struct Owner {
  DWORD pid = 0;
  std::uint64_t created = 0;
};

// "<prefix><PID>-<creation time>", as written by split_tunnel_domains.cpp and
// by the OpenVPN overlay (nrpt_session.hpp), whose exclusions add "-X<n>".
// Any other rule, including OpenVPN's own "OpenVPNDNSRouting", is not ours.
inline std::optional<Owner> RuleOwner(std::wstring_view name) {
  constexpr std::wstring_view kOpenVpn = L"FuzeVPNDNSRoutingV1-";
  constexpr std::wstring_view kSplitDomains = L"FuzeVPNSplitDomainV1-";
  const bool openvpn = name.starts_with(kOpenVpn);
  if (!openvpn && !name.starts_with(kSplitDomains)) return std::nullopt;
  name.remove_prefix(openvpn ? kOpenVpn.size() : kSplitDomains.size());
  // Consumes a decimal number; zero when absent, padded or too large.
  const auto number = [&name](std::uint64_t limit) {
    std::uint64_t value = 0;
    std::size_t digits = 0;
    for (; digits < name.size() && name[digits] >= L'0' && name[digits] <= L'9'; ++digits) {
      const std::uint64_t digit = name[digits] - L'0';
      if (value == 0 && digits > 0) return std::uint64_t{0};
      if (value > (limit - digit) / 10) return std::uint64_t{0};
      value = value * 10 + digit;
    }
    name.remove_prefix(digits);
    return value;
  };
  Owner owner;
  owner.pid = static_cast<DWORD>(number(MAXDWORD));
  if (owner.pid == 0 || !name.starts_with(L'-')) return std::nullopt;
  name.remove_prefix(1);
  owner.created = number(MAXULONGLONG);
  if (owner.created == 0) return std::nullopt;
  if (openvpn && name.starts_with(L"-X")) {
    name.remove_prefix(2);
    if (name.empty() || name.find_first_not_of(L"0123456789") != std::wstring_view::npos)
      return std::nullopt;
    return owner;
  }
  return name.empty() ? std::optional<Owner>(owner) : std::nullopt;
}

// Same notifications as split_tunnel_domains.cpp: the DNS client reloads its
// policy table, and Group Policy listeners hear about a policy key change.
inline bool NotifyDnsClient(bool group_policy) {
  bool success = true;
  if (group_policy) {
    using Publish = LONG(NTAPI*)(__int64, __int64, __int64, unsigned int, __int64);
    constexpr __int64 kGroupPolicySystemChanges = 0x0D891E2AA3BC0875;
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto publish = ntdll ? reinterpret_cast<Publish>(
        reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlPublishWnfStateData"))) : nullptr;
    success = publish && publish(kGroupPolicySystemChanges, 0, 0, 0, 0) == 0;
  }
  const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  const SC_HANDLE service = manager ? OpenServiceW(manager, L"Dnscache", SERVICE_PAUSE_CONTINUE) : nullptr;
  SERVICE_STATUS status{};
  if (!service || !ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &status)) success = false;
  if (service) CloseServiceHandle(service);
  if (manager) CloseServiceHandle(manager);
  if (const HMODULE dnsapi = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
    using Flush = BOOL(WINAPI*)();
    if (const auto flush = reinterpret_cast<Flush>(
            reinterpret_cast<void*>(GetProcAddress(dnsapi, "DnsFlushResolverCache")))) flush();
    FreeLibrary(dnsapi);
  }
  return success;
}

// The caller holds the machine runtime and administrator rights. A rule stays
// when its engine still runs, or when that cannot be told. Best effort: false
// means that a rule may remain, or that the DNS client was not told.
inline bool RemoveOrphaned() noexcept {
  try {
    struct Key {
      HKEY value = nullptr;
      ~Key() { if (value) RegCloseKey(value); }
    };
    fuzevpn::NrptOwnerProber probe;
    bool complete = true, changed = false, group_policy = false;
    for (const bool policy : {true, false}) {
      Key key;
      const LSTATUS opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
          policy ? L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig"
                 : L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig",
          0, KEY_READ | KEY_WRITE | DELETE | KEY_WOW64_64KEY, &key.value);
      if (opened == ERROR_FILE_NOT_FOUND || opened == ERROR_PATH_NOT_FOUND) continue;
      if (opened != ERROR_SUCCESS) {
        complete = false;
        continue;
      }
      std::vector<std::wstring> orphans;
      for (DWORD index = 0;; ++index) {
        wchar_t name[256]{};
        DWORD length = static_cast<DWORD>(std::size(name));
        const LSTATUS status =
            RegEnumKeyExW(key.value, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS) {
          complete = false;
          break;
        }
        const auto owner = RuleOwner(std::wstring_view(name, length));
        if (!owner) continue;
        const auto state = probe(owner->pid, owner->created);
        if (state == fuzevpn::NrptOwnerState::orphaned) orphans.emplace_back(name, length);
        else if (state == fuzevpn::NrptOwnerState::unavailable) complete = false;
      }
      for (const auto& name : orphans) {
        const LSTATUS status = RegDeleteTreeW(key.value, name.c_str());
        if (status == ERROR_SUCCESS) {
          changed = true;
          group_policy = group_policy || policy;
        } else if (status != ERROR_FILE_NOT_FOUND) {
          complete = false;
        }
      }
    }
    return (!changed || NotifyDnsClient(group_policy)) && complete;
  } catch (...) {
    return false;
  }
}

}  // namespace fuzevpn_dns_rules
#endif  // RUNNER_ORPHANED_DNS_RULES_H_
