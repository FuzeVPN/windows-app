// SPDX-License-Identifier: MPL-2.0
// Text the privileged runtime receives from the (less trusted) UI process or
// the API and turns into routes, profile directives, filters or DNS queries:
//   0: IP prefixes (split_tunnel_policy.h: ParseIpPrefix), cross-checked with
//      the Windows address parser
//   1: split-tunnel policy, WireGuard routes and OpenVPN profile directives
//   2: WireGuard endpoint "host:port" (wireguard_endpoint.h)
//   3: DNS host names (api_bootstrap_dns.h: CanonicalHost / QueryForHost)
//   4: numeric DNS/address validators used for WireGuard and OpenVPN
#include "wireguard_endpoint.h"
#include "openvpn_ip_validation.h"
#include "split_tunnel_policy.h"
#include "wireguard_address_validation.h"

#include "fuzz_support.h"

namespace {
using fuzevpn::IpPrefix;

void Prefix(const std::string& text) {
  IpPrefix prefix;
  if (!fuzevpn::ParseIpPrefix(text, &prefix)) return;
  FUZEVPN_FUZZ_CHECK(fuzevpn::IsCanonicalIpPrefix(prefix), "parsed prefix keeps host bits");
  IpPrefix reparsed;
  FUZEVPN_FUZZ_CHECK(fuzevpn::ParseIpPrefix(fuzevpn::FormatIpPrefix(prefix), &reparsed) &&
                         fuzevpn::SameIpPrefix(prefix, reparsed),
                     "formatted prefix does not parse back to the same value");
  // Our parser must never accept an address Windows reads differently: the
  // OS installs the routes and filters built from it.
  const auto slash = text.find('/');
  const std::string address = slash == std::string::npos ? text : text.substr(0, slash);
  IN6_ADDR os{};
  FUZEVPN_FUZZ_CHECK(InetPtonA(prefix.ipv6 ? AF_INET6 : AF_INET, address.c_str(), &os) == 1 &&
                         std::equal(os.u.Byte, os.u.Byte + (prefix.ipv6 ? 16 : 4), prefix.bytes.begin()),
                     "prefix parser and Windows disagree on an address");
}

bool ProfileLine(const std::string& line) {
  static const char* const kStarts[] = {"route ", "route-ipv6 "};
  static const char* const kFilters[] = {
      "pull-filter ignore \"redirect-gateway\"", "pull-filter ignore \"redirect-private\"",
      "pull-filter accept \"route-gateway\"",
      "pull-filter accept \"route-metric\"", "pull-filter ignore \"route\""};
  for (const char* filter : kFilters)
    if (line == filter) return true;
  for (const char* start : kStarts) {
    if (line.rfind(start, 0) != 0) continue;
    for (char c : line.substr(std::strlen(start)))
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '.' || c == ':' || c == '/' ||
            c == ' ' || c == '_' || c == 'n' || c == 't' || c == 'g' || c == 'w' || c == 'y'))
        return false;
    return true;
  }
  return false;
}

void Policy(fuzevpn_fuzz::Input* input) {
  static const char* const kModes[] = {"", "off", "exclude", "include", "Include", "exclude\n"};
  const std::string mode = kModes[input->Pick(std::size(kModes))];
  const bool allow_lan = input->Bool();
  const bool ipv6_enabled = input->Bool();
  std::vector<std::string> ranges;
  const size_t count = input->Pick(19);
  for (size_t index = 0; index < count; ++index) ranges.push_back(input->RandomLengthText(70));
  std::vector<IpPrefix> dns, endpoint;
  for (const char* text : {"10.64.0.1/32", "fd00::1/128"}) dns.push_back(fuzevpn::MakeIpPrefix(text));
  IpPrefix server;
  if (fuzevpn::ParseIpPrefix(input->RandomLengthText(64), &server)) endpoint.push_back(server);

  fuzevpn::SplitTunnelPolicy policy;
  if (!fuzevpn::DecodeSplitTunnelPolicy(mode, ranges, allow_lan, &policy)) return;
  FUZEVPN_FUZZ_CHECK(policy.prefixes.size() <= fuzevpn::kMaxSplitTunnelPrefixes, "policy prefix budget exceeded");
  FUZEVPN_FUZZ_CHECK(policy.active() || (policy.mode == fuzevpn::SplitTunnelMode::off && policy.prefixes.empty() &&
                                         !policy.allow_lan),
                     "inert policy not normalized to off");
  FUZEVPN_FUZZ_CHECK(!policy.allow_lan || policy.mode == fuzevpn::SplitTunnelMode::exclude,
                     "local-network bypass outside exclusion mode");
  for (const auto& prefix : policy.prefixes)
    FUZEVPN_FUZZ_CHECK(fuzevpn::IsAllowedSplitTunnelPrefix(prefix), "forbidden range reached the policy");

  const std::vector<std::string> full_tunnel{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"};
  const auto routes = fuzevpn::SplitTunnelRoutes(full_tunnel, policy, dns, endpoint);
  std::vector<IpPrefix> parsed_routes;
  for (const auto& route : routes) {
    IpPrefix parsed;
    FUZEVPN_FUZZ_CHECK(fuzevpn::ParseIpPrefix(route, &parsed), "generated route does not parse");
    FUZEVPN_FUZZ_CHECK(parsed.length != 0, "generated route is a default route");
    parsed_routes.push_back(parsed);
  }
  // VPN DNS servers always stay inside the tunnel.
  for (const auto& server_dns : dns) {
    const bool covered = std::any_of(parsed_routes.begin(), parsed_routes.end(), [&](const IpPrefix& route) {
      return fuzevpn::IpPrefixContains(route, server_dns);
    });
    FUZEVPN_FUZZ_CHECK(covered, "VPN DNS server left outside the tunnel routes");
  }
  // In inclusion mode the VPN endpoint itself never enters the tunnel
  // (unless it is literally one of the VPN DNS servers).
  if (policy.mode == fuzevpn::SplitTunnelMode::include) {
    for (const auto& peer : endpoint) {
      const bool is_dns = std::any_of(dns.begin(), dns.end(),
                                      [&](const IpPrefix& d) { return fuzevpn::IpPrefixesOverlap(d, peer); });
      if (is_dns) continue;
      for (const auto& route : parsed_routes)
        FUZEVPN_FUZZ_CHECK(!fuzevpn::IpPrefixesOverlap(route, peer), "VPN endpoint routed into the tunnel");
    }
  }
  std::vector<std::string> profile_routes;
  const auto profile = fuzevpn::OpenVpnSplitTunnelDirectives(policy, dns, endpoint, ipv6_enabled, &profile_routes);
  // Directives are generated from parsed bytes only: no user text can inject
  // another OpenVPN option.
  for (size_t start = 0; start < profile.size();) {
    const auto newline = profile.find('\n', start);
    FUZEVPN_FUZZ_CHECK(newline != std::string::npos, "profile directive not newline-terminated");
    FUZEVPN_FUZZ_CHECK(ProfileLine(profile.substr(start, newline - start)), "unexpected OpenVPN directive generated");
    start = newline + 1;
  }
}

void Endpoint(const std::string& text) {
  fuzevpn::WireGuardEndpoint endpoint;
  if (!fuzevpn::ParseWireGuardEndpoint(text, &endpoint)) return;
  FUZEVPN_FUZZ_CHECK(!endpoint.port.empty() && endpoint.port.size() <= 5, "endpoint port text unbounded");
  unsigned port = 0;
  for (char c : endpoint.port) port = port * 10 + static_cast<unsigned>(c - '0');
  FUZEVPN_FUZZ_CHECK(port >= 1 && port <= 65535, "endpoint port out of range");
  if (endpoint.numeric) {
    IN6_ADDR address{};
    FUZEVPN_FUZZ_CHECK(InetPtonA(endpoint.ipv6 ? AF_INET6 : AF_INET, endpoint.host.c_str(), &address) == 1,
                       "numeric endpoint host is not an address");
  } else {
    std::string canonical;
    FUZEVPN_FUZZ_CHECK(fuzevpn::bootstrap::CanonicalHost(endpoint.host, &canonical) && canonical == endpoint.host,
                       "endpoint host name is not canonical");
    FUZEVPN_FUZZ_CHECK(!std::all_of(endpoint.host.begin(), endpoint.host.end(),
                                    [](char c) { return (c >= '0' && c <= '9') || c == '.'; }),
                       "malformed numeric endpoint reinterpreted as a DNS name");
  }
}

void HostName(const std::string& text, uint16_t id, bool ipv6) {
  std::string canonical;
  if (!fuzevpn::bootstrap::CanonicalHost(text, &canonical)) {
    FUZEVPN_FUZZ_CHECK(fuzevpn::bootstrap::QueryForHost(id, ipv6, text).empty(), "query built for an invalid host");
    return;
  }
  std::string again;
  FUZEVPN_FUZZ_CHECK(fuzevpn::bootstrap::CanonicalHost(canonical, &again) && again == canonical,
                     "host canonicalization is not idempotent");
  auto packet = fuzevpn::bootstrap::QueryForHost(id, ipv6, text);
  FUZEVPN_FUZZ_CHECK(!packet.empty() && packet.size() <= 12 + 255 + 4, "query size outside the DNS limit");
  // Turn the query into an empty authoritative answer: the parser must read
  // its own question back.
  packet[2] = 0x81;
  packet[3] = 0x80;
  std::vector<fuzevpn::bootstrap::Address> addresses;
  FUZEVPN_FUZZ_CHECK(fuzevpn::bootstrap::ParseForHost(packet, id, ipv6, canonical, false, &addresses) ==
                             fuzevpn::bootstrap::Response::valid &&
                         addresses.empty(),
                     "parser rejects the question of its own query");
}

void Validators(const std::string& text) {
  if (fuzevpn::IsStrictOpenVpnIPv4(text))
    FUZEVPN_FUZZ_CHECK(fuzevpn::IsWireGuardDnsAddress(text), "IPv4 validators disagree");
  if (fuzevpn::IsWireGuardUlaHostCidr(text)) {
    IpPrefix prefix;
    if (fuzevpn::ParseIpPrefix(text, &prefix))
      FUZEVPN_FUZZ_CHECK(prefix.ipv6 && prefix.length == 128 && (prefix.bytes[0] & 0xfe) == 0xfc,
                         "ULA host validator accepted a non-ULA host");
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzevpn_fuzz::Input input(data, size);
  const uint8_t mode = input.Byte();
  switch (mode % 5) {
    case 0: Prefix(input.RandomLengthText(80)); break;
    case 1: Policy(&input); break;
    case 2: Endpoint(input.RandomLengthText(300)); break;
    case 3: {
      const uint16_t id = input.U16();
      const bool ipv6 = input.Bool();
      HostName(input.RandomLengthText(300), id, ipv6);
      break;
    }
    default: Validators(input.RandomLengthText(80)); break;
  }
  return 0;
}
