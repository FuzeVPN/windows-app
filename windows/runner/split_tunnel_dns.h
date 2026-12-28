// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DNS_H_
#define RUNNER_SPLIT_TUNNEL_DNS_H_

// Pure DNS message handling for the split-tunnel domain resolver: no socket,
// route, registry or WFP access, so isolated tests exercise every branch.
// Every read is bounded by the message size; compression pointers may only
// point backwards and are followed a bounded number of times.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "split_tunnel_policy.h"

namespace fuzevpn::split_dns {

constexpr std::uint16_t kTypeA = 1;
constexpr std::uint16_t kTypeCname = 5;
constexpr std::uint16_t kTypeAaaa = 28;
constexpr std::uint16_t kTypeOpt = 41;
constexpr std::uint16_t kTypeSvcb = 64;
constexpr std::uint16_t kTypeHttps = 65;
constexpr std::uint16_t kClassIn = 1;

constexpr std::uint8_t kRcodeNoError = 0;
constexpr std::uint8_t kRcodeServerFailure = 2;
constexpr std::uint8_t kRcodeRefused = 5;

constexpr std::size_t kHeaderSize = 12;
// Queries from the Windows DNS client are small; a larger one is refused.
constexpr std::size_t kMaxQuerySize = 4096;
constexpr std::size_t kMaxMessageSize = 65535;
constexpr std::size_t kMaxRecords = 256;
constexpr std::size_t kMaxAliasDepth = 16;
// One answer may add at most this many addresses to the split policy.
constexpr std::size_t kMaxAddressesPerAnswer = 32;

inline std::uint16_t Read16(const std::uint8_t* bytes) {
  return static_cast<std::uint16_t>((bytes[0] << 8) | bytes[1]);
}

inline void Write16(std::uint8_t* bytes, std::uint16_t value) {
  bytes[0] = static_cast<std::uint8_t>(value >> 8);
  bytes[1] = static_cast<std::uint8_t>(value & 0xff);
}

// Reads the name at *offset into lowercase dotted text without a trailing
// dot ("" for the root) and advances *offset past its in-place encoding.
inline bool ReadName(const std::uint8_t* message, std::size_t size, std::size_t* offset,
                     std::string* name) {
  if (!message || !offset || !name) return false;
  std::string result;
  std::size_t position = *offset;
  std::size_t resume = 0;
  bool jumped = false;
  unsigned jumps = 0;
  while (true) {
    if (position >= size) return false;
    const std::uint8_t length = message[position];
    if ((length & 0xc0) == 0xc0) {
      if (position + 1 >= size || ++jumps > 32) return false;
      const std::size_t target = (static_cast<std::size_t>(length & 0x3f) << 8) | message[position + 1];
      // Only backwards: a forward or self pointer could loop or read ahead.
      if (target >= position) return false;
      if (!jumped) resume = position + 2;
      jumped = true;
      position = target;
      continue;
    }
    if ((length & 0xc0) != 0) return false;
    if (length == 0) {
      ++position;
      break;
    }
    if (length > 63 || position + 1 + length > size) return false;
    if (!result.empty()) result += '.';
    for (std::size_t index = 0; index < length; ++index) {
      char character = static_cast<char>(message[position + 1 + index]);
      if (character >= 'A' && character <= 'Z') character = static_cast<char>(character - 'A' + 'a');
      // A dot or NUL inside a label would make two names compare equal.
      if (character == '.' || character == '\0') return false;
      result += character;
    }
    if (result.size() > 253) return false;
    position += 1 + length;
  }
  *offset = jumped ? resume : position;
  *name = std::move(result);
  return true;
}

struct Question {
  std::string name;
  std::uint16_t type = 0;
  std::uint16_t klass = 0;
};

struct Query {
  std::uint16_t id = 0;
  Question question;
  // End of the question section: header plus question, reused for replies.
  std::size_t question_end = 0;
  // UDP payload the client accepts (512 without EDNS).
  std::size_t udp_limit = 512;
};

// A standard query with exactly one question. An EDNS OPT record is the only
// additional data accepted.
inline bool ParseQuery(const std::uint8_t* message, std::size_t size, Query* query) {
  if (!message || !query || size < kHeaderSize || size > kMaxQuerySize) return false;
  const std::uint16_t flags = Read16(message + 2);
  if ((flags & 0x8000) != 0 || ((flags >> 11) & 0xf) != 0) return false;
  if (Read16(message + 4) != 1 || Read16(message + 6) != 0 || Read16(message + 8) != 0)
    return false;
  const std::uint16_t additional = Read16(message + 10);
  if (additional > 1) return false;
  Query result;
  result.id = Read16(message);
  std::size_t offset = kHeaderSize;
  if (!ReadName(message, size, &offset, &result.question.name) || offset + 4 > size) return false;
  result.question.type = Read16(message + offset);
  result.question.klass = Read16(message + offset + 2);
  offset += 4;
  result.question_end = offset;
  if (additional == 1) {
    std::string owner;
    if (!ReadName(message, size, &offset, &owner) || offset + 10 > size) return false;
    const std::uint16_t type = Read16(message + offset);
    const std::uint16_t payload = Read16(message + offset + 2);
    const std::uint16_t length = Read16(message + offset + 8);
    if (type != kTypeOpt || !owner.empty() || offset + 10 + length > size) return false;
    offset += 10 + length;
    result.udp_limit = std::clamp<std::size_t>(payload, 512, 4096);
  }
  if (offset != size) return false;
  *query = std::move(result);
  return true;
}

struct Answer {
  std::uint8_t rcode = 0;
  bool truncated = false;
  // Host prefixes (/32, /128) of the question's name and its aliases.
  std::vector<IpPrefix> addresses;
  // The answer section holds others: past the limit, or under another name.
  bool incomplete = false;
  bool has_ipv6 = false;
  // Seconds an application may keep the last of these addresses in a cache.
  std::uint32_t lifetime = 0;
  // Where the answer section ends in the message.
  std::size_t end = 0;
};

namespace detail {

struct Record {
  std::string owner;
  std::uint16_t type = 0;
  std::uint16_t klass = 0;
  std::uint32_t lifetime = 0;
  std::size_t data = 0;
  std::size_t length = 0;
};

inline bool ReadRecord(const std::uint8_t* message, std::size_t size, std::size_t* offset,
                       Record* record) {
  if (!ReadName(message, size, offset, &record->owner) || *offset + 10 > size) return false;
  record->type = Read16(message + *offset);
  record->klass = Read16(message + *offset + 2);
  record->lifetime = (static_cast<std::uint32_t>(Read16(message + *offset + 4)) << 16) |
                     Read16(message + *offset + 6);
  record->length = Read16(message + *offset + 8);
  record->data = *offset + 10;
  if (record->data + record->length > size) return false;
  *offset = record->data + record->length;
  return true;
}

inline IpPrefix HostPrefix(const std::uint8_t* bytes, bool ipv6) {
  IpPrefix prefix;
  prefix.ipv6 = ipv6;
  prefix.length = static_cast<std::uint8_t>(ipv6 ? 128 : 32);
  std::copy(bytes, bytes + (ipv6 ? 16 : 4), prefix.bytes.begin());
  return prefix;
}

inline void AddAddress(Answer* answer, const IpPrefix& prefix) {
  for (const auto& known : answer->addresses)
    if (SameIpPrefix(known, prefix)) return;
  if (answer->addresses.size() >= kMaxAddressesPerAnswer) {
    answer->incomplete = true;
    return;
  }
  answer->addresses.push_back(prefix);
  if (prefix.ipv6) answer->has_ipv6 = true;
}

// SVCB/HTTPS (RFC 9460) carry address hints a client may connect to without
// an A or AAAA query: keys 4 (ipv4hint) and 6 (ipv6hint).
inline bool AddServiceHints(const std::uint8_t* message, std::size_t size, const Record& record,
                            Answer* answer) {
  std::size_t offset = record.data;
  const std::size_t end = record.data + record.length;
  if (offset + 2 > end) return false;
  offset += 2;  // SvcPriority
  std::string target;
  if (!ReadName(message, end, &offset, &target)) return false;
  while (offset < end) {
    if (offset + 4 > end) return false;
    const std::uint16_t key = Read16(message + offset);
    const std::uint16_t length = Read16(message + offset + 2);
    offset += 4;
    if (offset + length > end) return false;
    if (key == 4 || key == 6) {
      const std::size_t width = key == 4 ? 4 : 16;
      if (length % width != 0) return false;
      for (std::size_t item = 0; item < length; item += width)
        AddAddress(answer, HostPrefix(message + offset + item, key == 6));
    }
    offset += length;
  }
  (void)size;
  return true;
}

}  // namespace detail

// Validates an upstream reply against the forwarded question and collects
// the addresses reached through it. Only records owned by the question's
// name, or by an alias chain starting from it, are used: anything else in the
// answer section is ignored rather than trusted.
inline bool ParseResponse(const std::uint8_t* message, std::size_t size, std::uint16_t id,
                          const Question& question, Answer* answer) {
  if (!message || !answer || size < kHeaderSize || size > kMaxMessageSize) return false;
  const std::uint16_t flags = Read16(message + 2);
  if (Read16(message) != id || (flags & 0x8000) == 0 || ((flags >> 11) & 0xf) != 0) return false;
  if (Read16(message + 4) != 1) return false;
  Answer result;
  result.rcode = static_cast<std::uint8_t>(flags & 0xf);
  result.truncated = (flags & 0x0200) != 0;
  std::size_t offset = kHeaderSize;
  Question echoed;
  if (!ReadName(message, size, &offset, &echoed.name) || offset + 4 > size) return false;
  echoed.type = Read16(message + offset);
  echoed.klass = Read16(message + offset + 2);
  offset += 4;
  if (echoed.name != question.name || echoed.type != question.type ||
      echoed.klass != question.klass) return false;
  const std::size_t answers = Read16(message + 6);
  if (result.truncated) {
    // The client retries over TCP; nothing from a partial answer is used.
    *answer = std::move(result);
    return true;
  }
  if (answers > kMaxRecords) return false;
  std::vector<detail::Record> records;
  records.reserve(answers);
  for (std::size_t index = 0; index < answers; ++index) {
    detail::Record record;
    if (!detail::ReadRecord(message, size, &offset, &record)) return false;
    records.push_back(std::move(record));
  }
  result.end = offset;
  std::vector<std::string> names{question.name};
  const auto known = [&](const std::string& name) {
    return std::find(names.begin(), names.end(), name) != names.end();
  };
  for (std::size_t round = 0; round < kMaxAliasDepth; ++round) {
    bool added = false;
    for (const auto& record : records) {
      if (record.type != kTypeCname || record.klass != kClassIn || !known(record.owner)) continue;
      std::size_t data = record.data;
      std::string target;
      if (!ReadName(message, record.data + record.length, &data, &target) ||
          data != record.data + record.length) return false;
      if (!target.empty() && !known(target)) {
        names.push_back(std::move(target));
        added = true;
      }
    }
    if (!added) break;
  }
  for (const auto& record : records) {
    if (record.klass != kClassIn) continue;
    if (!known(record.owner)) {
      if (record.type == kTypeA || record.type == kTypeAaaa) result.incomplete = true;
      continue;
    }
    if (record.type == kTypeA) {
      if (record.length != 4) return false;
      detail::AddAddress(&result, detail::HostPrefix(message + record.data, false));
    } else if (record.type == kTypeAaaa) {
      if (record.length != 16) return false;
      detail::AddAddress(&result, detail::HostPrefix(message + record.data, true));
    } else if (record.type == kTypeSvcb || record.type == kTypeHttps) {
      if (!detail::AddServiceHints(message, size, record, &result)) return false;
    } else {
      continue;
    }
    result.lifetime = std::max(result.lifetime, record.lifetime);
  }
  *answer = std::move(result);
  return true;
}

// Only the addresses of the answer section are steered. Those a server joins to
// an SRV or MX answer, or to its list of name servers, are removed: used
// without a question of their own, they would be reached outside the VPN.
// EDNS stays, and so does an authority section without address: its SOA
// bounds how long a negative answer is cached. Compressed names only point
// backwards, so what is kept remains valid.
inline void KeepSteeredSections(std::vector<std::uint8_t>* reply, const Answer& answer) {
  if (answer.end < kHeaderSize || answer.end > reply->size()) return;
  const std::uint8_t* message = reply->data();
  const std::uint16_t authorities = Read16(message + 8), additional = Read16(message + 10);
  std::size_t offset = answer.end;
  detail::Record record;
  bool readable = true, addresses = false;
  for (unsigned index = 0; readable && index < authorities; ++index) {
    readable = detail::ReadRecord(message, reply->size(), &offset, &record);
    addresses = addresses || record.type == kTypeA || record.type == kTypeAaaa ||
                record.type == kTypeSvcb || record.type == kTypeHttps;
  }
  const bool keep_authority = readable && !addresses;
  const std::size_t end = keep_authority ? offset : answer.end;
  std::vector<std::uint8_t> edns;
  for (unsigned index = 0; readable && index < additional && edns.empty(); ++index) {
    const std::size_t start = offset;
    readable = detail::ReadRecord(message, reply->size(), &offset, &record);
    if (readable && record.type == kTypeOpt && message[start] == 0)
      edns.assign(message + start, message + offset);
  }
  reply->resize(end);
  reply->insert(reply->end(), edns.begin(), edns.end());
  Write16(reply->data() + 8, keep_authority ? authorities : 0);
  Write16(reply->data() + 10, edns.empty() ? 0 : 1);
}

// Try only the configured tunnel resolvers, sharing one deadline. SERVFAIL
// is transient. A definitive negative answer (NXDOMAIN, NODATA) or an
// explicit refusal is returned unchanged. TC retries on that server via TCP.
template <typename Server, typename Clock, typename TransactionId, typename Exchange>
bool ForwardQuestion(const std::vector<Server>& servers, std::vector<std::uint8_t> query,
                     const Question& question, std::uint64_t deadline, Clock now,
                     TransactionId transaction_id, Exchange exchange,
                     std::vector<std::uint8_t>* reply, Answer* answer) {
  if (!reply || !answer || query.size() < kHeaderSize) return false;
  for (const auto& server : servers) {
    std::uint16_t id = 0;
    if (now() >= deadline || !transaction_id(&id)) break;
    Write16(query.data(), id);
    for (bool tcp : {false, true}) {
      if (now() >= deadline ||
          !exchange(server, query, id, tcp, deadline, reply) ||
          !ParseResponse(reply->data(), reply->size(), id, question, answer)) break;
      if (answer->truncated) continue;
      if (answer->rcode == kRcodeServerFailure) break;
      return true;
    }
  }
  return false;
}

// A reply carrying only the client's question: SERVFAIL, REFUSED, or an
// empty NOERROR answer. With `truncated`, it asks the client to retry over TCP.
inline std::vector<std::uint8_t> BuildReply(const std::uint8_t* query, const Query& parsed,
                                            std::uint8_t rcode, bool truncated = false) {
  std::vector<std::uint8_t> reply(query, query + parsed.question_end);
  const std::uint16_t request_flags = Read16(query + 2);
  std::uint16_t flags = 0x8000 | 0x0080 | (request_flags & 0x0100) | (rcode & 0xf);
  if (truncated) flags |= 0x0200;
  Write16(reply.data() + 2, flags);
  Write16(reply.data() + 4, 1);
  Write16(reply.data() + 6, 0);
  Write16(reply.data() + 8, 0);
  Write16(reply.data() + 10, 0);
  return reply;
}

// Matches the question against the configured domains (already canonical).
inline bool MatchesSplitTunnelDomain(const std::vector<std::string>& domains,
                                     std::string_view name) {
  return std::any_of(domains.begin(), domains.end(), [&](const std::string& domain) {
    return SplitTunnelDomainCovers(domain, name);
  });
}

// Addresses a resolved domain may steer. `routing` mirrors the policy: in
// inclusion, local and link-local addresses never enter the tunnel and the
// VPN server stays outside it; in exclusion, the VPN DNS servers stay inside,
// and `blocked_local` (BlockedLocalNetworkPrefixes) gets no exception: an
// answer of the VPN's DNS never opens a local network the user left closed.
inline std::vector<IpPrefix> SteerableSplitTunnelAddresses(
    const std::vector<IpPrefix>& addresses, SplitTunnelMode mode, bool ipv6_allowed,
    const std::vector<IpPrefix>& vpn_dns, const std::vector<IpPrefix>& endpoints,
    const std::vector<IpPrefix>& blocked_local) {
  static const IpPrefix link_local_v4 = MakeIpPrefix("169.254.0.0/16");
  static const IpPrefix link_local_v6 = MakeIpPrefix("fe80::/10");
  std::vector<IpPrefix> result;
  for (const auto& address : addresses) {
    if (address.ipv6 && !ipv6_allowed) continue;
    if (!IsAllowedSplitTunnelPrefix(address) || IpPrefixContains(link_local_v4, address) ||
        IpPrefixContains(link_local_v6, address)) continue;
    const auto& protected_list = mode == SplitTunnelMode::include ? endpoints : vpn_dns;
    if (std::any_of(protected_list.begin(), protected_list.end(),
                    [&](const IpPrefix& kept) { return IpPrefixesOverlap(kept, address); }))
      continue;
    const auto& local = mode == SplitTunnelMode::include ? LocalNetworkPrefixes() : blocked_local;
    if (std::any_of(local.begin(), local.end(),
                    [&](const IpPrefix& range) { return IpPrefixContains(range, address); }))
      continue;
    result.push_back(address);
  }
  return result;
}

}  // namespace fuzevpn::split_dns

#endif  // RUNNER_SPLIT_TUNNEL_DNS_H_
