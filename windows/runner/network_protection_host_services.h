// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_NETWORK_PROTECTION_HOST_SERVICES_H_
#define RUNNER_NETWORK_PROTECTION_HOST_SERVICES_H_

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// Host-local services that internal virtual networks need from this host
// while the confinement blocks everything else outside the tunnel (audit M1
// regression): the DHCP server and the DNS proxy that Internet Connection
// Sharing and the Host Network Service run for the Hyper-V "Default Switch",
// WSL2 in NAT mode, other internal/NAT switches and the mobile hotspot.
//
// The permits apply only to interfaces chosen here, never to the physical
// network: an interface qualifies when it is up, is neither loopback nor the
// tunnel, carries no default route (it is not an upstream network), holds an
// IPv4 address, and either
// - is a virtual (non-hardware) Ethernet or 802.11 adapter: the host side of
//   an internal Hyper-V switch (vEthernet), or the hotspot's Wi-Fi Direct
//   adapter; the host adapter of an external switch carries the default
//   route of the physical network and is therefore excluded; or
// - holds the Internet Connection Sharing scope address (192.168.137.1 unless
//   configured otherwise), which ICS assigns to its private adapter only.
// They are local (ALE) permits: forwarding to the physical network stays
// blocked at the IPFORWARD layers.
namespace fuzevpn_host_services {

// IANA ifType values used by IP Helper (ipifcons.h).
inline constexpr std::uint32_t kEthernetType = 6;   // IF_TYPE_ETHERNET_CSMACD
inline constexpr std::uint32_t kWirelessType = 71;  // IF_TYPE_IEEE80211
inline constexpr std::uint32_t kLoopbackType = 24;  // IF_TYPE_SOFTWARE_LOOPBACK
// More internal adapters than this is not a plausible host: keep the
// condition list bounded and fail towards fewer permits.
inline constexpr std::size_t kMaxInternalInterfaces = 16;

struct InterfaceFacts {
  std::uint64_t luid = 0;
  std::uint32_t type = 0;
  bool up = false;
  bool hardware = true;
  bool default_route = false;
  std::vector<std::array<std::uint8_t, 4>> ipv4;
};

inline std::vector<std::uint64_t> SelectInternalInterfaces(
    const std::vector<InterfaceFacts>& interfaces, std::uint64_t tunnel_luid,
    const std::array<std::uint8_t, 4>& ics_scope) {
  std::vector<std::uint64_t> selected;
  for (const auto& facts : interfaces) {
    if (facts.luid == 0 || facts.luid == tunnel_luid || !facts.up || facts.type == kLoopbackType ||
        facts.default_route || facts.ipv4.empty()) continue;
    const bool virtual_adapter =
        !facts.hardware && (facts.type == kEthernetType || facts.type == kWirelessType);
    const bool sharing_adapter =
        std::find(facts.ipv4.begin(), facts.ipv4.end(), ics_scope) != facts.ipv4.end();
    if (!virtual_adapter && !sharing_adapter) continue;
    if (std::find(selected.begin(), selected.end(), facts.luid) != selected.end()) continue;
    if (selected.size() == kMaxInternalInterfaces) break;
    selected.push_back(facts.luid);
  }
  return selected;
}

// The ICS scope address as stored in the registry (REG_SZ dotted IPv4).
// Anything else yields the Windows default.
inline std::array<std::uint8_t, 4> ParseScopeAddress(const wchar_t* text) {
  const std::array<std::uint8_t, 4> fallback{192, 168, 137, 1};
  if (text == nullptr) return fallback;
  std::array<std::uint8_t, 4> address{};
  std::size_t part = 0;
  unsigned value = 0, digits = 0;
  for (const wchar_t* cursor = text;; ++cursor) {
    if (*cursor >= L'0' && *cursor <= L'9') {
      value = value * 10 + static_cast<unsigned>(*cursor - L'0');
      if (++digits > 3 || value > 255) return fallback;
    } else if (*cursor == L'.' || *cursor == L'\0') {
      if (digits == 0 || part == 4) return fallback;
      address[part++] = static_cast<std::uint8_t>(value);
      value = digits = 0;
      if (*cursor == L'\0') break;
    } else {
      return fallback;
    }
  }
  return part == 4 ? address : fallback;
}

}  // namespace fuzevpn_host_services

#endif  // RUNNER_NETWORK_PROTECTION_HOST_SERVICES_H_
