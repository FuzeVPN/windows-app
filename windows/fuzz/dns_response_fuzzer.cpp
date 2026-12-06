// SPDX-License-Identifier: MPL-2.0
// Hand-written DNS response parser (api_bootstrap_dns.h) and the bounded
// lookup state machine (direct_dns_lookup.h). Responses come from the network,
// before any TLS, and are parsed in the privileged runtime for VPN endpoints.
#include "direct_dns_lookup.h"

#include "fuzz_support.h"

namespace {
using fuzevpn::bootstrap::Address;
using fuzevpn::bootstrap::Response;

const char* const kHosts[] = {"api.fuzevpn.com", "vpn.example.net", "a.b", "x"};

void CheckAddresses(const std::vector<Address>& addresses, bool ipv6, bool public_only) {
  FUZEVPN_FUZZ_CHECK(addresses.size() <= fuzevpn::bootstrap::kMaximumAddresses,
                     "address budget exceeded");
  for (size_t index = 0; index < addresses.size(); ++index) {
    const auto& address = addresses[index];
    FUZEVPN_FUZZ_CHECK(address.ipv6 == ipv6, "address family differs from the question");
    FUZEVPN_FUZZ_CHECK(public_only ? fuzevpn::bootstrap::PublicAddress(address)
                                   : fuzevpn::bootstrap::EndpointAddress(address),
                       "address outside the requested policy returned");
    for (size_t other = 0; other < index; ++other)
      FUZEVPN_FUZZ_CHECK(!(addresses[other] == address), "duplicate address returned");
  }
}

void ParseOne(fuzevpn_fuzz::Input* input, const std::vector<uint8_t>& packet) {
  const bool ipv6 = input->Bool();
  const bool public_only = input->Bool();
  const bool with_alias = input->Bool();
  const std::string host = kHosts[input->Pick(std::size(kHosts))];
  // Usually adopt the packet's own transaction id so the parser goes deeper.
  const uint16_t id = input->Bool() || packet.size() < 2
                          ? input->U16()
                          : static_cast<uint16_t>(packet[0] << 8 | packet[1]);
  std::vector<Address> addresses;
  std::string alias = "stale";
  const auto parsed = fuzevpn::bootstrap::ParseForHost(packet, id, ipv6, host, public_only,
                                                       &addresses, with_alias ? &alias : nullptr);
  CheckAddresses(addresses, ipv6, public_only);
  if (parsed != Response::valid) {
    FUZEVPN_FUZZ_CHECK(addresses.empty(), "addresses returned from a rejected response");
  }
  if (with_alias) {
    if (parsed == Response::invalid) return;
    if (!alias.empty()) {
      std::string canonical;
      FUZEVPN_FUZZ_CHECK(fuzevpn::bootstrap::CanonicalHost(alias, &canonical) && canonical == alias,
                         "CNAME target is not a canonical host name");
      FUZEVPN_FUZZ_CHECK(addresses.empty(), "alias reported alongside final addresses");
    }
  }
  if (public_only && host == fuzevpn::bootstrap::kHost && !ipv6 && !with_alias) {
    std::vector<Address> fixed;
    FUZEVPN_FUZZ_CHECK(fuzevpn::bootstrap::Parse(packet, id, false, &fixed) == parsed && fixed == addresses,
                       "fixed API parser differs from the generic parser");
  }
}

void Lookup(fuzevpn_fuzz::Input* input, std::vector<std::vector<uint8_t>> packets) {
  const bool public_only = input->Bool();
  const std::string host = kHosts[input->Pick(std::size(kHosts))];
  uint64_t clock = 0;
  size_t next_packet = 0, exchanges = 0;
  uint16_t last_id = 0;
  std::vector<Address> addresses;
  const bool completed = fuzevpn::bootstrap::LookupServer(
      host, public_only, 100000,
      [&] { return clock += 10; },
      [&](uint16_t* id) { *id = last_id = static_cast<uint16_t>(0x1234 + exchanges); return true; },
      [&](const std::vector<uint8_t>& query, bool tcp, uint64_t deadline, std::vector<uint8_t>* response) {
        FUZEVPN_FUZZ_CHECK(!query.empty() && query.size() <= 512 && deadline <= 100000,
                           "lookup produced an unbounded query or deadline");
        (void)tcp;
        ++exchanges;
        FUZEVPN_FUZZ_CHECK(exchanges <= 64, "lookup did not terminate within its hop budget");
        if (next_packet >= packets.size()) return false;
        *response = std::move(packets[next_packet++]);
        // Echo the query's id (and usually its question) so CNAME chains and
        // truncation retries are actually explored.
        if (response->size() >= 2) {
          (*response)[0] = static_cast<uint8_t>(last_id >> 8);
          (*response)[1] = static_cast<uint8_t>(last_id);
        }
        return true;
      },
      &addresses);
  FUZEVPN_FUZZ_CHECK(completed, "lookup failed with a valid host and id source");
  FUZEVPN_FUZZ_CHECK(addresses.size() <= fuzevpn::bootstrap::kMaximumAddresses, "lookup address budget exceeded");
  for (const auto& address : addresses)
    FUZEVPN_FUZZ_CHECK(public_only ? fuzevpn::bootstrap::PublicAddress(address)
                                   : fuzevpn::bootstrap::EndpointAddress(address),
                       "lookup returned an address outside the requested policy");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzevpn_fuzz::Input input(data, size);
  const uint8_t mode = input.Byte();
  if ((mode & 1) == 0) {
    // One packet: the whole remaining front of the input, exact-size buffer.
    const auto packet = input.Bytes(input.remaining() > 16 ? input.remaining() - 16 : input.remaining());
    ParseOne(&input, packet);
    return 0;
  }
  // Several packets for the lookup state machine: 16-bit length-prefixed.
  std::vector<std::vector<uint8_t>> packets;
  while (input.remaining() > 8 && packets.size() < 32) {
    const size_t length = input.U16() % 1024;
    packets.push_back(input.Bytes(length));
  }
  Lookup(&input, std::move(packets));
  return 0;
}
