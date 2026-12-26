// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_ARGUMENTS_H_
#define RUNNER_SPLIT_TUNNEL_ARGUMENTS_H_

#include <flutter/encodable_value.h>

#include <string>
#include <vector>

#include "network_protection.h"
#include "split_tunnel_apps.h"
#include "split_tunnel_policy.h"

namespace fuzevpn {

// Reads the optional split-tunnel arguments shared by both engines. Absent
// keys mean "off" (older UI). A present but malformed value rejects the
// whole request instead of silently widening or narrowing the tunnel.
inline bool DecodeSplitTunnelArguments(const flutter::EncodableMap& arguments,
                                       SplitTunnelPolicy* policy) {
  if (!policy) return false;
  std::string mode;
  std::vector<std::string> ranges;
  std::vector<std::string> domains;
  bool allow_lan = false;
  if (const auto it = arguments.find(flutter::EncodableValue("splitTunnelMode"));
      it != arguments.end()) {
    const auto* value = std::get_if<std::string>(&it->second);
    if (!value) return false;
    mode = *value;
  }
  if (const auto it = arguments.find(flutter::EncodableValue("splitTunnelRoutes"));
      it != arguments.end()) {
    const auto* list = std::get_if<flutter::EncodableList>(&it->second);
    if (!list || list->size() > kMaxSplitTunnelPrefixes) return false;
    for (const auto& item : *list) {
      const auto* value = std::get_if<std::string>(&item);
      if (!value) return false;
      ranges.push_back(*value);
    }
  }
  if (const auto it = arguments.find(flutter::EncodableValue("splitTunnelDomains"));
      it != arguments.end()) {
    const auto* list = std::get_if<flutter::EncodableList>(&it->second);
    if (!list || list->size() > kMaxSplitTunnelDomains) return false;
    for (const auto& item : *list) {
      const auto* value = std::get_if<std::string>(&item);
      if (!value) return false;
      domains.push_back(*value);
    }
  }
  if (const auto it = arguments.find(flutter::EncodableValue("splitTunnelLan"));
      it != arguments.end()) {
    const auto* value = std::get_if<bool>(&it->second);
    if (!value) return false;
    allow_lan = *value;
  }
  // Excluded applications: absolute paths of executables. The service
  // resolves them to the driver's device form afterwards (wireguard_tunnel.cpp
  // and openvpn_tunnel.cpp, DecodeProtectionOptions).
  std::vector<std::string> app_entries;
  if (const auto it = arguments.find(flutter::EncodableValue("splitTunnelApps"));
      it != arguments.end()) {
    const auto* list = std::get_if<flutter::EncodableList>(&it->second);
    if (!list || list->size() > kMaxSplitTunnelApps) return false;
    for (const auto& item : *list) {
      const auto* value = std::get_if<std::string>(&item);
      if (!value) return false;
      app_entries.push_back(*value);
    }
  }
  std::vector<std::wstring> apps;
  if (!DecodeSplitTunnelApps(app_entries, &apps)) return false;
  return DecodeSplitTunnelPolicy(mode, ranges, domains, allow_lan, std::move(apps), policy);
}

// The protections of a "reconnect" request. The UI omits the split-tunnel
// keys when the setting is off: only a request that carries the kill switch
// is complete, and may turn a cached policy off. False when malformed.
inline bool DecodeReconnectProtection(const flutter::EncodableMap& arguments,
                                      ReconnectProtection* requested) {
  const auto flag = [&](const char* name, std::optional<bool>* value) {
    const auto it = arguments.find(flutter::EncodableValue(name));
    if (it == arguments.end()) return true;
    const auto* received = std::get_if<bool>(&it->second);
    if (received) *value = *received;
    return received != nullptr;
  };
  if (!flag("killSwitch", &requested->kill_switch) ||
      !flag("dnsProtection", &requested->dns_protection) ||
      !flag("webRtcProtection", &requested->web_rtc_protection) ||
      !flag("ipv4Only", &requested->ipv4_only)) return false;
  if (!requested->kill_switch) return true;
  requested->split.emplace();
  return DecodeSplitTunnelArguments(arguments, &*requested->split);
}

// The reply to a successful connect. Null when there is nothing to report;
// otherwise a map with, independently:
// - code kSplitTunnelUnroutedRangesCode and splitTunnelUnroutedRanges;
// - the effective app state and the legacy warning flag.
// Reconnect keeps its boolean result when there is no split policy to report.
inline flutter::EncodableValue SplitTunnelConnectReply(const std::vector<IpPrefix>& unrouted,
                                                       SplitAppsState apps, bool reconnect = false) {
  if (unrouted.empty() && apps == SplitAppsState::none)
    return reconnect ? flutter::EncodableValue(true) : flutter::EncodableValue();
  flutter::EncodableMap reply;
  if (!unrouted.empty()) {
    flutter::EncodableList ranges;
    for (const auto& prefix : unrouted) ranges.emplace_back(FormatIpPrefix(prefix));
    reply[flutter::EncodableValue("code")] =
        flutter::EncodableValue(std::string(kSplitTunnelUnroutedRangesCode));
    reply[flutter::EncodableValue(kSplitTunnelUnroutedRangesKey)] = flutter::EncodableValue(std::move(ranges));
  }
  if (apps != SplitAppsState::none)
    reply[flutter::EncodableValue("splitTunnelAppsState")] = flutter::EncodableValue(SplitAppsStateName(apps));
  if (reconnect) reply[flutter::EncodableValue("connected")] = flutter::EncodableValue(true);
  if (SplitAppsNeedNotice(apps))
    reply[flutter::EncodableValue("splitTunnelAppsUnavailable")] = flutter::EncodableValue(true);
  return flutter::EncodableValue(std::move(reply));
}

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_ARGUMENTS_H_
