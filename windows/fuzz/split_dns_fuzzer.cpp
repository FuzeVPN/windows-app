// SPDX-License-Identifier: MPL-2.0
// Hand-written DNS parser of the split-tunnel resolver (split_tunnel_dns.h).
// The privileged engine reads queries from every local program on a loopback
// address, and replies that come from the network.
#include "split_tunnel_dns.h"

#include "fuzz_support.h"

namespace {
namespace dns = fuzevpn::split_dns;
using fuzevpn::IpPrefix;

void CheckName(const std::string& name) {
  FUZEVPN_FUZZ_CHECK(name.size() <= 253, "DNS name longer than 253 characters");
  for (const char c : name)
    FUZEVPN_FUZZ_CHECK(c != '\0' && !(c >= 'A' && c <= 'Z'), "DNS name keeps a NUL or an uppercase letter");
}

void CheckAnswer(const dns::Answer& answer) {
  FUZEVPN_FUZZ_CHECK(answer.addresses.size() <= dns::kMaxAddressesPerAnswer, "answer address budget exceeded");
  FUZEVPN_FUZZ_CHECK(!answer.truncated || answer.addresses.empty(), "addresses taken from a partial answer");
  bool ipv6 = false;
  for (size_t index = 0; index < answer.addresses.size(); ++index) {
    const auto& address = answer.addresses[index];
    FUZEVPN_FUZZ_CHECK(address.length == (address.ipv6 ? 128 : 32), "an answer contributed more than one host");
    ipv6 |= address.ipv6;
    for (size_t other = 0; other < index; ++other)
      FUZEVPN_FUZZ_CHECK(!fuzevpn::SameIpPrefix(answer.addresses[other], address), "duplicate address returned");
  }
  FUZEVPN_FUZZ_CHECK(answer.has_ipv6 == ipv6, "IPv6 flag differs from the addresses");
}

void Query(fuzevpn_fuzz::Input* input) {
  const uint8_t rcode = input->Byte() & 0xf;
  const auto packet = input->Rest();
  dns::Query query;
  query.question_end = 1;
  if (!dns::ParseQuery(packet.data(), packet.size(), &query)) {
    FUZEVPN_FUZZ_CHECK(query.question_end == 1, "a refused query changed the result");
    return;
  }
  CheckName(query.question.name);
  FUZEVPN_FUZZ_CHECK(query.question_end > dns::kHeaderSize + 4 && query.question_end <= packet.size(),
                     "question ends outside the query");
  FUZEVPN_FUZZ_CHECK(query.udp_limit >= 512 && query.udp_limit <= 4096, "UDP limit out of range");
  const auto reply = dns::BuildReply(packet.data(), query, rcode);
  FUZEVPN_FUZZ_CHECK(reply.size() == query.question_end, "a reply without records carries other bytes");
  // A compressed question may point into the header, which the reply rewrites.
  const auto& name = query.question.name;
  if (query.question_end != dns::kHeaderSize + (name.empty() ? 1 : name.size() + 2) + 4) return;
  dns::Answer answer;
  FUZEVPN_FUZZ_CHECK(dns::ParseResponse(reply.data(), reply.size(), query.id, query.question, &answer) &&
                         answer.rcode == rcode && !answer.truncated && answer.addresses.empty(),
                     "the parser refuses the resolver's own reply");
}

void Reply(fuzevpn_fuzz::Input* input) {
  const bool forged = (input->Byte() & 7) == 7;
  const auto mode = input->Bool() ? fuzevpn::SplitTunnelMode::include : fuzevpn::SplitTunnelMode::exclude;
  const bool ipv6_allowed = input->Bool();
  const auto packet = input->Rest();
  if (packet.size() < dns::kHeaderSize) return;
  // Usually adopt the packet's own id and question, so that the records are
  // reached; a forged reply keeps another question.
  const uint16_t id = dns::Read16(packet.data());
  dns::Question question{"example.com", dns::kTypeA, dns::kClassIn};
  size_t offset = dns::kHeaderSize;
  if (!forged && dns::ReadName(packet.data(), packet.size(), &offset, &question.name)) {
    CheckName(question.name);
    FUZEVPN_FUZZ_CHECK(offset > dns::kHeaderSize && offset <= packet.size(), "name ends outside the message");
    if (offset + 4 <= packet.size()) {
      question.type = dns::Read16(packet.data() + offset);
      question.klass = dns::Read16(packet.data() + offset + 2);
    }
  }
  dns::Answer answer;
  answer.rcode = 0xff;
  if (!dns::ParseResponse(packet.data(), packet.size(), id, question, &answer)) {
    FUZEVPN_FUZZ_CHECK(answer.rcode == 0xff && answer.addresses.empty(), "a refused reply changed the result");
    return;
  }
  CheckAnswer(answer);
  const std::vector<IpPrefix> resolvers{fuzevpn::MakeIpPrefix("10.64.0.1/32"), fuzevpn::MakeIpPrefix("fd00::1/128")};
  const std::vector<IpPrefix> endpoints{fuzevpn::MakeIpPrefix("203.0.113.7/32")};
  const auto& kept = mode == fuzevpn::SplitTunnelMode::include ? endpoints : resolvers;
  // The local network stays closed: neither mode may then steer one of its addresses.
  fuzevpn::SplitTunnelPolicy closed;
  closed.mode = fuzevpn::SplitTunnelMode::exclude;
  const auto local = fuzevpn::BlockedLocalNetworkPrefixes(closed);
  for (const auto& address :
       dns::SteerableSplitTunnelAddresses(answer.addresses, mode, ipv6_allowed, resolvers, endpoints, local)) {
    FUZEVPN_FUZZ_CHECK(ipv6_allowed || !address.ipv6, "an IPv6 address was steered while IPv6 is off");
    FUZEVPN_FUZZ_CHECK(fuzevpn::IsAllowedSplitTunnelPrefix(address), "a reserved address was steered");
    for (const auto& server : kept)
      FUZEVPN_FUZZ_CHECK(!fuzevpn::IpPrefixesOverlap(server, address), "a DNS answer moved a VPN server");
    for (const auto& range : local)
      FUZEVPN_FUZZ_CHECK(!fuzevpn::IpPrefixContains(range, address), "a DNS answer opened a closed local network");
  }
}

void Forward(fuzevpn_fuzz::Input* input) {
  const std::vector<int> servers(input->Pick(4));
  std::vector<std::vector<uint8_t>> packets;
  while (input->remaining() > 8 && packets.size() < 8) {
    const size_t length = input->U16() % 1024;
    packets.push_back(input->Bytes(length));
  }
  const dns::Question question{"example.com", dns::kTypeA, dns::kClassIn};
  uint64_t clock = 0;
  uint16_t next_id = 0x1234;
  size_t exchanges = 0;
  std::vector<uint8_t> reply;
  dns::Answer answer;
  const bool forwarded = dns::ForwardQuestion(
      servers, std::vector<uint8_t>(dns::kHeaderSize), question, 1000, [&] { return clock += 10; },
      [&](uint16_t* id) { *id = next_id++; return true; },
      [&](int, const std::vector<uint8_t>& query, uint16_t id, bool, uint64_t, std::vector<uint8_t>* received) {
        FUZEVPN_FUZZ_CHECK(dns::Read16(query.data()) == id, "query sent without its transaction id");
        if (exchanges >= packets.size()) return false;
        *received = packets[exchanges++];
        if (received->size() >= 2) dns::Write16(received->data(), id);
        return true;
      },
      &reply, &answer);
  FUZEVPN_FUZZ_CHECK(exchanges <= 2 * servers.size(), "more than one UDP and one TCP exchange per server");
  if (!forwarded) return;
  CheckAnswer(answer);
  FUZEVPN_FUZZ_CHECK(!answer.truncated && answer.rcode != dns::kRcodeServerFailure, "a temporary failure was forwarded");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzevpn_fuzz::Input input(data, size);
  switch (input.Byte() % 3) {
    case 0: Query(&input); break;
    case 1: Reply(&input); break;
    default: Forward(&input); break;
  }
  return 0;
}
