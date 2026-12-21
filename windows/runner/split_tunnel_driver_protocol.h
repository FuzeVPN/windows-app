// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DRIVER_PROTOCOL_H_
#define RUNNER_SPLIT_TUNNEL_DRIVER_PROTOCOL_H_

#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

// Wire format of the Mullvad split tunnel driver 1.3.1.0, from its public
// headers (third_party/mullvad-split-tunnel/1.3.1.0/source-1.3.1.0.zip,
// src/defs/*.h and src/ipaddr.h). Pure: no device is opened here.
//
// The driver is 64-bit only (win64guard.h): SIZE_T and HANDLE fields are 8
// bytes, and the structures use the compiler's natural alignment.
static_assert(sizeof(void*) == 8, "The split tunnel driver protocol is 64-bit only.");

namespace fuzevpn::split_tunnel_driver {

inline constexpr wchar_t kDevicePath[] = L"\\\\.\\MULLVADSPLITTUNNEL";
inline constexpr DWORD kDeviceType = 0x8000;

inline constexpr DWORD Code(DWORD function, DWORD method) {
  return CTL_CODE(kDeviceType, function, method, FILE_ANY_ACCESS);
}
inline constexpr DWORD kInitialize = Code(1, METHOD_BUFFERED);
inline constexpr DWORD kDequeueEvent = Code(2, METHOD_BUFFERED);
inline constexpr DWORD kRegisterProcesses = Code(3, METHOD_BUFFERED);
inline constexpr DWORD kRegisterIpAddresses = Code(4, METHOD_BUFFERED);
inline constexpr DWORD kGetIpAddresses = Code(5, METHOD_BUFFERED);
inline constexpr DWORD kSetConfiguration = Code(6, METHOD_BUFFERED);
inline constexpr DWORD kGetConfiguration = Code(7, METHOD_BUFFERED);
inline constexpr DWORD kClearConfiguration = Code(8, METHOD_NEITHER);
inline constexpr DWORD kGetState = Code(9, METHOD_BUFFERED);
inline constexpr DWORD kQueryProcess = Code(10, METHOD_BUFFERED);
inline constexpr DWORD kReset = Code(11, METHOD_NEITHER);

// ST_DRIVER_STATE. RESET returns the driver to `started` on success and
// leaves it a `zombie` when its filters or callouts could not be removed: the
// driver can then never unload, and only a Windows restart clears it.
enum class State : std::uint64_t {
  none = 0,
  started = 1,
  initialized = 2,
  ready = 3,
  engaged = 4,
  zombie = 5,
};

// ST_SUBLAYER_GUIDS: where the driver registers its filters.
struct SublayerGuids {
  GUID baseline;
  GUID dns;
};
static_assert(sizeof(SublayerGuids) == 32);

// ST_CONFIGURATION_HEADER and ST_PROCESS_DISCOVERY_HEADER.
struct ListHeader {
  std::uint64_t num_entries;
  // Header, entries and string area.
  std::uint64_t total_length;
};
static_assert(sizeof(ListHeader) == 16);

// ST_CONFIGURATION_ENTRY. Offsets count from the start of the string area;
// lengths are in bytes, for strings without a terminating null.
struct ConfigurationEntry {
  std::uint64_t name_offset;
  std::uint16_t name_length;
};
static_assert(sizeof(ConfigurationEntry) == 16);
static_assert(offsetof(ConfigurationEntry, name_length) == 8);

// ST_PROCESS_DISCOVERY_ENTRY.
struct ProcessEntry {
  std::uint64_t process_id;
  std::uint64_t parent_process_id;
  std::uint64_t name_offset;
  std::uint16_t name_length;
};
static_assert(sizeof(ProcessEntry) == 32);
static_assert(offsetof(ProcessEntry, name_length) == 24);

// ST_IP_ADDRESSES, network byte order. A zero address is "absent".
struct IpAddresses {
  std::array<std::uint8_t, 4> tunnel_ipv4{};
  std::array<std::uint8_t, 4> internet_ipv4{};
  std::array<std::uint8_t, 16> tunnel_ipv6{};
  std::array<std::uint8_t, 16> internet_ipv6{};
};
static_assert(sizeof(IpAddresses) == 40);
static_assert(offsetof(IpAddresses, tunnel_ipv6) == 8);

inline bool operator==(const IpAddresses& left, const IpAddresses& right) {
  return left.tunnel_ipv4 == right.tunnel_ipv4 && left.internet_ipv4 == right.internet_ipv4 &&
         left.tunnel_ipv6 == right.tunnel_ipv6 && left.internet_ipv6 == right.internet_ipv6;
}
inline bool operator!=(const IpAddresses& left, const IpAddresses& right) { return !(left == right); }

template <std::size_t N>
inline bool IsZeroAddress(const std::array<std::uint8_t, N>& address) {
  return std::all_of(address.begin(), address.end(), [](std::uint8_t byte) { return byte == 0; });
}

// The driver engages when a tunnel address is present (ioctl.cpp VpnActive).
inline bool TunnelActive(const IpAddresses& addresses) {
  return !IsZeroAddress(addresses.tunnel_ipv4) || !IsZeroAddress(addresses.tunnel_ipv6);
}

// Stands for the tunnel while a connection is prepared (RFC 5737
// TEST-NET-1, never assigned to an interface): the driver engages, so the
// excluded applications already bypass the kill switch, and nothing is ever
// bound to this address.
inline constexpr std::array<std::uint8_t, 4> kPreparedTunnelIpv4 = {192, 0, 2, 123};

// The addresses to register. A family with a tunnel address but no internet
// address stays registered: the driver then blocks the excluded applications'
// traffic of that family in the tunnel (firewall/mode.cpp, modes 4 and 7 to
// 9) instead of letting it through, and they fall back to the other family.
// Without any internet address there is no valid mode: the tunnel fields are
// cleared and the driver stays disengaged. IPv6 is dropped altogether when the
// policy blocks it (IPv4-only).
inline IpAddresses ComposeIpAddresses(const IpAddresses& tunnel, const IpAddresses& internet,
                                      bool ipv6_allowed) {
  IpAddresses result;
  result.internet_ipv4 = internet.internet_ipv4;
  result.tunnel_ipv4 = tunnel.tunnel_ipv4;
  if (ipv6_allowed) {
    result.internet_ipv6 = internet.internet_ipv6;
    result.tunnel_ipv6 = tunnel.tunnel_ipv6;
  }
  if (IsZeroAddress(result.internet_ipv4) && IsZeroAddress(result.internet_ipv6)) {
    result.tunnel_ipv4 = {};
    result.tunnel_ipv6 = {};
  }
  return result;
}

template <typename T>
inline void AppendBytes(std::vector<std::uint8_t>* buffer, const T& value) {
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(&value);
  buffer->insert(buffer->end(), bytes, bytes + sizeof(T));
}

inline bool ValidDevicePath(const std::wstring& path) {
  // USHORT byte lengths, as the driver's UNICODE_STRING requires.
  return !path.empty() && path.size() <= 32767 && path.front() == L'\\';
}

// IOCTL_ST_SET_CONFIGURATION: the device paths of the excluded images.
// Empty on invalid input (the driver refuses an empty configuration; clear
// one with kClearConfiguration instead).
inline std::vector<std::uint8_t> EncodeConfiguration(const std::vector<std::wstring>& device_paths) {
  if (device_paths.empty()) return {};
  std::size_t strings = 0;
  for (const auto& path : device_paths) {
    if (!ValidDevicePath(path)) return {};
    strings += path.size() * sizeof(wchar_t);
  }
  const std::size_t total = sizeof(ListHeader) + device_paths.size() * sizeof(ConfigurationEntry) + strings;
  std::vector<std::uint8_t> buffer;
  buffer.reserve(total);
  AppendBytes(&buffer, ListHeader{device_paths.size(), total});
  std::uint64_t offset = 0;
  for (const auto& path : device_paths) {
    ConfigurationEntry entry{};
    entry.name_offset = offset;
    entry.name_length = static_cast<std::uint16_t>(path.size() * sizeof(wchar_t));
    AppendBytes(&buffer, entry);
    offset += entry.name_length;
  }
  for (const auto& path : device_paths) {
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(path.data());
    buffer.insert(buffer.end(), bytes, bytes + path.size() * sizeof(wchar_t));
  }
  return buffer;
}

struct ProcessRecord {
  std::uint64_t process_id = 0;
  std::uint64_t parent_process_id = 0;
  // FILETIME of the creation, 0 when unknown.
  std::uint64_t creation_time = 0;
  // Device path ("\Device\HarddiskVolume3\..."); empty when unknown.
  std::wstring image;
};

// IOCTL_ST_REGISTER_PROCESSES: every process present, so that the driver
// can propagate an exclusion to the children of an excluded parent. A parent
// is kept only when it is in the snapshot and was created strictly before its
// child (the driver's own client, testing/proc.cpp). Otherwise the identifier
// names an exited parent, or a recycled one: the driver would keep it and, once
// an excluded process reuses it, exclude the child and everything it starts.
// Empty on invalid input.
inline std::vector<std::uint8_t> EncodeProcesses(std::vector<ProcessRecord> processes) {
  std::map<std::uint64_t, std::uint64_t> created;
  for (const auto& process : processes) created[process.process_id] = process.creation_time;
  std::size_t strings = 0;
  for (auto& process : processes) {
    if (process.parent_process_id != 0) {
      const auto parent = created.find(process.parent_process_id);
      if (parent == created.end() || parent->second == 0 || parent->second >= process.creation_time)
        process.parent_process_id = 0;
    }
    if (!process.image.empty() && !ValidDevicePath(process.image)) process.image.clear();
    strings += process.image.size() * sizeof(wchar_t);
  }
  // The driver refuses a buffer whose string area is empty.
  if (processes.empty() || strings == 0) return {};
  const std::size_t total = sizeof(ListHeader) + processes.size() * sizeof(ProcessEntry) + strings;
  std::vector<std::uint8_t> buffer;
  buffer.reserve(total);
  AppendBytes(&buffer, ListHeader{processes.size(), total});
  std::uint64_t offset = 0;
  for (const auto& process : processes) {
    ProcessEntry entry{};
    entry.process_id = process.process_id;
    entry.parent_process_id = process.parent_process_id;
    if (!process.image.empty()) {
      entry.name_offset = offset;
      entry.name_length = static_cast<std::uint16_t>(process.image.size() * sizeof(wchar_t));
      offset += entry.name_length;
    }
    AppendBytes(&buffer, entry);
  }
  for (const auto& process : processes) {
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(process.image.data());
    buffer.insert(buffer.end(), bytes, bytes + process.image.size() * sizeof(wchar_t));
  }
  return buffer;
}

}  // namespace fuzevpn::split_tunnel_driver

#endif  // RUNNER_SPLIT_TUNNEL_DRIVER_PROTOCOL_H_
