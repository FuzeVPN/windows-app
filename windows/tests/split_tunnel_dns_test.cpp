// SPDX-License-Identifier: MPL-2.0
// Pure split-tunnel domain policy and DNS message handling: no socket,
// registry, route or WFP access.
#include "split_tunnel_dns.h"
#include "split_tunnel_domain_state.h"
#include "split_tunnel_policy.h"

#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <string>
#include <vector>

namespace {
void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

using fuzevpn::IpPrefix;
using fuzevpn::SplitTunnelMode;
using fuzevpn::SplitTunnelPolicy;
namespace dns = fuzevpn::split_dns;
using Bytes = std::vector<std::uint8_t>;

IpPrefix P(const char* text) {
  IpPrefix prefix;
  Check(fuzevpn::ParseIpPrefix(text, &prefix), std::string("fixture rejected: ") + text);
  return prefix;
}

void Put16(Bytes* bytes, std::uint16_t value) {
  bytes->push_back(static_cast<std::uint8_t>(value >> 8));
  bytes->push_back(static_cast<std::uint8_t>(value & 0xff));
}

void PutName(Bytes* bytes, const std::string& name) {
  std::size_t start = 0;
  while (start < name.size()) {
    const auto dot = name.find('.', start);
    const auto label = name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
    bytes->push_back(static_cast<std::uint8_t>(label.size()));
    bytes->insert(bytes->end(), label.begin(), label.end());
    if (dot == std::string::npos) break;
    start = dot + 1;
  }
  bytes->push_back(0);
}

Bytes Header(std::uint16_t id, std::uint16_t flags, std::uint16_t questions, std::uint16_t answers,
             std::uint16_t additional = 0) {
  Bytes bytes;
  Put16(&bytes, id);
  Put16(&bytes, flags);
  Put16(&bytes, questions);
  Put16(&bytes, answers);
  Put16(&bytes, 0);
  Put16(&bytes, additional);
  return bytes;
}

Bytes Query(const std::string& name, std::uint16_t type, bool edns = false) {
  auto bytes = Header(0x1234, 0x0100, 1, 0, edns ? 1 : 0);
  PutName(&bytes, name);
  Put16(&bytes, type);
  Put16(&bytes, dns::kClassIn);
  if (edns) {
    bytes.push_back(0);
    Put16(&bytes, dns::kTypeOpt);
    Put16(&bytes, 1232);
    Put16(&bytes, 0);
    Put16(&bytes, 0);
    Put16(&bytes, 0);
  }
  return bytes;
}

struct Record {
  std::string owner;
  std::uint16_t type;
  Bytes data;
};

Bytes Response(std::uint16_t id, const std::string& name, std::uint16_t type,
               const std::vector<Record>& records, std::uint16_t flags = 0x8180) {
  auto bytes = Header(id, flags, 1, static_cast<std::uint16_t>(records.size()));
  PutName(&bytes, name);
  Put16(&bytes, type);
  Put16(&bytes, dns::kClassIn);
  for (const auto& record : records) {
    PutName(&bytes, record.owner);
    Put16(&bytes, record.type);
    Put16(&bytes, dns::kClassIn);
    Put16(&bytes, 0);
    Put16(&bytes, 60);
    Put16(&bytes, static_cast<std::uint16_t>(record.data.size()));
    bytes.insert(bytes.end(), record.data.begin(), record.data.end());
  }
  return bytes;
}

Bytes NameData(const std::string& name) {
  Bytes bytes;
  PutName(&bytes, name);
  return bytes;
}

dns::Question Q(const std::string& name, std::uint16_t type) {
  dns::Question question;
  question.name = name;
  question.type = type;
  question.klass = dns::kClassIn;
  return question;
}

bool HasAddress(const dns::Answer& answer, const char* text) {
  const auto expected = P(text);
  for (const auto& address : answer.addresses)
    if (fuzevpn::SameIpPrefix(address, expected)) return true;
  return false;
}

void DomainValidation() {
  for (const char* valid : {"example.com", "a.b.c.example.org", "xn--bcher-kva.example",
                            "_service.example.com", "1password.com", "a-b.co.uk"})
    Check(fuzevpn::IsCanonicalSplitTunnelDomain(valid), std::string("domain refused: ") + valid);
  for (const char* invalid : {"", "com", "Example.com", "example.com.", ".example.com",
                              "exa mple.com", "-example.com", "example-.com", "example..com",
                              "192.168.1.1", "*.example.com", "exemple.fr/chemin", "\xc3\xa9.fr"})
    Check(!fuzevpn::IsCanonicalSplitTunnelDomain(invalid), std::string("domain accepted: ") + invalid);
  Check(!fuzevpn::IsCanonicalSplitTunnelDomain(std::string(64, 'a') + ".com"), "long label accepted");
  std::string long_name;
  for (int index = 0; index < 50; ++index) long_name += "abcd.";
  long_name += "com";
  Check(long_name.size() == 253 && fuzevpn::IsCanonicalSplitTunnelDomain(long_name),
        "253-character name refused");
  Check(!fuzevpn::IsCanonicalSplitTunnelDomain("a" + long_name), "254-character name accepted");

  for (const char* reserved : {"printer.local", "localhost.localdomain.localhost", "home.arpa",
                               "1.168.192.in-addr.arpa", "something.onion", "a.invalid"})
    Check(fuzevpn::IsReservedSplitTunnelDomain(reserved), std::string("not reserved: ") + reserved);
  Check(!fuzevpn::IsReservedSplitTunnelDomain("local.example.com"), "suffix match was not label-based");

  Check(fuzevpn::SplitTunnelDomainCovers("example.com", "example.com"), "self not covered");
  Check(fuzevpn::SplitTunnelDomainCovers("example.com", "www.example.com"), "subdomain not covered");
  Check(!fuzevpn::SplitTunnelDomainCovers("example.com", "badexample.com"), "suffix without dot covered");
  Check(!fuzevpn::SplitTunnelDomainCovers("www.example.com", "example.com"), "parent covered");

  const auto normalized = fuzevpn::NormalizeSplitTunnelDomains(
      {"www.example.com", "zeta.org", "example.com", "zeta.org", "a.zeta.org"});
  Check(normalized == std::vector<std::string>({"example.com", "zeta.org"}),
        "normalization kept a duplicate or a covered subdomain");
}

void PolicyDecoding() {
  SplitTunnelPolicy policy;
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, {"www.example.com", "example.com"}, false,
                                         &policy),
        "domain-only exclusion refused");
  Check(policy.active() && policy.mode == SplitTunnelMode::exclude &&
            policy.domains == std::vector<std::string>({"example.com"}),
        "domain-only exclusion not active or not normalized");
  Check(fuzevpn::DecodeSplitTunnelPolicy("include", {}, {"example.com"}, false, &policy) &&
            policy.active() && policy.mode == SplitTunnelMode::include,
        "domain-only inclusion inactive");
  Check(fuzevpn::DecodeSplitTunnelPolicy("off", {}, {"example.com"}, false, &policy) &&
            !policy.active() && policy.domains.empty(),
        "off mode kept domains");
  Check(!fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, {"Example.com"}, false, &policy),
        "non-canonical domain accepted at the boundary");
  Check(!fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, {"nas.local"}, false, &policy),
        "reserved domain accepted at the boundary");
  std::vector<std::string> many;
  for (int index = 0; index < 17; ++index) many.push_back("d" + std::to_string(index) + ".example");
  Check(!fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, many, false, &policy),
        "more than 16 domains accepted");
  many.pop_back();
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, many, false, &policy) &&
            policy.domains.size() == 16,
        "16 domains refused");

  SplitTunnelPolicy left, right;
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {"192.0.2.0/24"}, {"example.com"}, false, &left) &&
            fuzevpn::DecodeSplitTunnelPolicy("exclude", {"192.0.2.0/24"}, {"example.org"}, false,
                                             &right),
        "fixtures refused");
  Check(!fuzevpn::SameSplitTunnelPolicy(left, right), "different domains compared equal");
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {"192.0.2.0/24"}, {"www.example.com", "example.com"},
                                         false, &right) &&
            fuzevpn::SameSplitTunnelPolicy(left, right),
        "normalized equal domains compared different");
}

void QueryParsing() {
  dns::Query query;
  auto bytes = Query("WWW.Example.COM", dns::kTypeA, true);
  Check(dns::ParseQuery(bytes.data(), bytes.size(), &query), "valid query refused");
  Check(query.id == 0x1234 && query.question.name == "www.example.com" &&
            query.question.type == dns::kTypeA && query.udp_limit == 1232,
        "query fields wrong");
  bytes = Query("example.com", dns::kTypeAaaa);
  Check(dns::ParseQuery(bytes.data(), bytes.size(), &query) && query.udp_limit == 512,
        "query without EDNS refused or limit wrong");

  auto response_bit = Query("example.com", dns::kTypeA);
  response_bit[2] |= 0x80;
  Check(!dns::ParseQuery(response_bit.data(), response_bit.size(), &query), "response accepted as query");
  auto two_questions = Query("example.com", dns::kTypeA);
  two_questions[5] = 2;
  Check(!dns::ParseQuery(two_questions.data(), two_questions.size(), &query), "two questions accepted");
  auto trailing = Query("example.com", dns::kTypeA);
  trailing.push_back(0);
  Check(!dns::ParseQuery(trailing.data(), trailing.size(), &query), "trailing bytes accepted");
  auto notify = Query("example.com", dns::kTypeA);
  notify[2] |= 0x20;  // opcode 4
  Check(!dns::ParseQuery(notify.data(), notify.size(), &query), "non-standard opcode accepted");

  // A self-referencing compression pointer in the question.
  auto loop = Header(1, 0x0100, 1, 0);
  loop.push_back(0xc0);
  loop.push_back(12);
  Put16(&loop, dns::kTypeA);
  Put16(&loop, dns::kClassIn);
  Check(!dns::ParseQuery(loop.data(), loop.size(), &query), "compression loop accepted");
  auto truncated_name = Header(1, 0x0100, 1, 0);
  truncated_name.push_back(5);
  truncated_name.push_back('a');
  Check(!dns::ParseQuery(truncated_name.data(), truncated_name.size(), &query), "truncated name accepted");
}

void ResponseParsing() {
  const auto question = Q("www.example.com", dns::kTypeA);
  dns::Answer answer;
  auto bytes = Response(7, "www.example.com", dns::kTypeA,
      {{"www.example.com", dns::kTypeCname, NameData("edge.cdn.example.net")},
       {"edge.cdn.example.net", dns::kTypeCname, NameData("e1.cdn.example.net")},
       {"e1.cdn.example.net", dns::kTypeA, {192, 0, 2, 10}},
       {"e1.cdn.example.net", dns::kTypeA, {192, 0, 2, 11}},
       {"unrelated.example.org", dns::kTypeA, {198, 51, 100, 1}}});
  Check(dns::ParseResponse(bytes.data(), bytes.size(), 7, question, &answer), "valid response refused");
  Check(answer.rcode == 0 && !answer.truncated && answer.addresses.size() == 2 &&
            HasAddress(answer, "192.0.2.10") && HasAddress(answer, "192.0.2.11") &&
            !HasAddress(answer, "198.51.100.1"),
        "alias chain addresses wrong or unrelated record trusted");

  Check(!dns::ParseResponse(bytes.data(), bytes.size(), 8, question, &answer), "wrong ID accepted");
  Check(!dns::ParseResponse(bytes.data(), bytes.size(), 7, Q("www.example.org", dns::kTypeA), &answer),
        "different question accepted");
  Check(!dns::ParseResponse(bytes.data(), bytes.size(), 7, Q("www.example.com", dns::kTypeAaaa), &answer),
        "different type accepted");
  auto query_bit = bytes;
  query_bit[2] &= 0x7f;
  Check(!dns::ParseResponse(query_bit.data(), query_bit.size(), 7, question, &answer), "query accepted as response");

  const auto aaaa_question = Q("example.com", dns::kTypeAaaa);
  bytes = Response(9, "example.com", dns::kTypeAaaa,
      {{"example.com", dns::kTypeAaaa, {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}});
  Check(dns::ParseResponse(bytes.data(), bytes.size(), 9, aaaa_question, &answer) &&
            answer.has_ipv6 && HasAddress(answer, "2001:db8::1"),
        "AAAA answer wrong");

  bytes = Response(9, "example.com", dns::kTypeA, {{"example.com", dns::kTypeA, {192, 0, 2}}});
  Check(!dns::ParseResponse(bytes.data(), bytes.size(), 9, Q("example.com", dns::kTypeA), &answer),
        "short A record accepted");

  // HTTPS record: priority 1, target ".", ipv4hint and ipv6hint.
  Bytes https;
  Put16(&https, 1);
  https.push_back(0);
  Put16(&https, 4);
  Put16(&https, 8);
  https.insert(https.end(), {203, 0, 113, 5, 203, 0, 113, 6});
  Put16(&https, 6);
  Put16(&https, 16);
  https.insert(https.end(), {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2});
  bytes = Response(10, "example.com", dns::kTypeHttps, {{"example.com", dns::kTypeHttps, https}});
  Check(dns::ParseResponse(bytes.data(), bytes.size(), 10, Q("example.com", dns::kTypeHttps), &answer) &&
            HasAddress(answer, "203.0.113.5") && HasAddress(answer, "203.0.113.6") &&
            HasAddress(answer, "2001:db8::2"),
        "HTTPS address hints missed");
  Bytes bad_hint = https;
  bad_hint[6] = 0;
  bad_hint[7] = 7;  // ipv4hint length not a multiple of four
  bytes = Response(10, "example.com", dns::kTypeHttps, {{"example.com", dns::kTypeHttps, bad_hint}});
  Check(!dns::ParseResponse(bytes.data(), bytes.size(), 10, Q("example.com", dns::kTypeHttps), &answer),
        "malformed HTTPS hint accepted");

  bytes = Response(11, "example.com", dns::kTypeA, {}, 0x8380);
  Check(dns::ParseResponse(bytes.data(), bytes.size(), 11, Q("example.com", dns::kTypeA), &answer) &&
            answer.truncated && answer.addresses.empty(),
        "truncated response not reported");
  bytes = Response(12, "nothing.example.com", dns::kTypeA, {}, 0x8183);
  Check(dns::ParseResponse(bytes.data(), bytes.size(), 12, Q("nothing.example.com", dns::kTypeA), &answer) &&
            answer.rcode == 3 && answer.addresses.empty(),
        "NXDOMAIN response wrong");

  // A compressed owner name pointing at the question.
  auto compressed = Header(13, 0x8180, 1, 1);
  PutName(&compressed, "example.com");
  Put16(&compressed, dns::kTypeA);
  Put16(&compressed, dns::kClassIn);
  compressed.push_back(0xc0);
  compressed.push_back(12);
  Put16(&compressed, dns::kTypeA);
  Put16(&compressed, dns::kClassIn);
  Put16(&compressed, 0);
  Put16(&compressed, 60);
  Put16(&compressed, 4);
  compressed.insert(compressed.end(), {192, 0, 2, 20});
  Check(dns::ParseResponse(compressed.data(), compressed.size(), 13, Q("example.com", dns::kTypeA), &answer) &&
            HasAddress(answer, "192.0.2.20"),
        "compressed owner refused");
  // The same pointer made to point forwards is refused.
  auto forward = compressed;
  forward[compressed.size() - 4 - 10 - 1] = 0x7f;
  Check(!dns::ParseResponse(forward.data(), forward.size(), 13, Q("example.com", dns::kTypeA), &answer),
        "forward compression pointer accepted");

  // An answer section claiming more records than present.
  auto lying = Response(14, "example.com", dns::kTypeA, {{"example.com", dns::kTypeA, {192, 0, 2, 1}}});
  lying[7] = 2;
  Check(!dns::ParseResponse(lying.data(), lying.size(), 14, Q("example.com", dns::kTypeA), &answer),
        "missing record accepted");

  std::vector<Record> many;
  for (int index = 0; index < 40; ++index)
    many.push_back({"example.com", dns::kTypeA, {10, 0, 0, static_cast<std::uint8_t>(index)}});
  bytes = Response(15, "example.com", dns::kTypeA, many);
  Check(dns::ParseResponse(bytes.data(), bytes.size(), 15, Q("example.com", dns::kTypeA), &answer) &&
            answer.addresses.size() == dns::kMaxAddressesPerAnswer,
        "addresses per answer not bounded");
}

void Replies() {
  const auto bytes = Query("example.com", dns::kTypeAaaa, true);
  dns::Query query;
  Check(dns::ParseQuery(bytes.data(), bytes.size(), &query), "fixture refused");
  const auto failure = dns::BuildReply(bytes.data(), query, dns::kRcodeServerFailure);
  Check(failure.size() == query.question_end && dns::Read16(failure.data()) == 0x1234 &&
            (dns::Read16(failure.data() + 2) & 0x8000) != 0 &&
            (dns::Read16(failure.data() + 2) & 0x0100) != 0 &&
            (dns::Read16(failure.data() + 2) & 0xf) == dns::kRcodeServerFailure &&
            dns::Read16(failure.data() + 4) == 1 && dns::Read16(failure.data() + 10) == 0,
        "SERVFAIL reply wrong");
  dns::Answer answer;
  Check(dns::ParseResponse(failure.data(), failure.size(), 0x1234, query.question, &answer) &&
            answer.rcode == dns::kRcodeServerFailure,
        "built reply does not echo the question");
  const auto truncated = dns::BuildReply(bytes.data(), query, dns::kRcodeNoError, true);
  Check((dns::Read16(truncated.data() + 2) & 0x0200) != 0, "truncation bit missing");

  Check(dns::MatchesSplitTunnelDomain({"example.com"}, "cdn.www.example.com"), "subdomain not matched");
  Check(!dns::MatchesSplitTunnelDomain({"example.com"}, "example.co"), "other name matched");
}

void UpstreamFailover() {
  const std::string name = "vpn.example.org";
  const auto question = Q(name, dns::kTypeA);
  const std::vector<int> servers{1, 2};
  std::vector<std::string> calls;
  dns::Answer answer;
  Bytes reply;
  enum class Result { success, silence, timeout, failure, missing, refused, truncated };
  const auto resolve = [&](Result first, Result tcp = Result::success,
                           Result second = Result::success) {
    calls.clear();
    std::uint64_t clock = 0;
    std::uint16_t transaction = 0;
    return dns::ForwardQuestion(servers, Query(name, dns::kTypeA), question, 8000,
        [&] { return clock; }, [&](std::uint16_t* id) { *id = ++transaction; return true; },
        [&](int server, const Bytes& query, std::uint16_t id, bool stream,
            std::uint64_t deadline, Bytes* out) {
          calls.push_back(std::to_string(server) + (stream ? "tcp" : "udp"));
          Check(id == server && dns::Read16(query.data()) == id && deadline == 8000,
                "each server needs a fresh ID, with one shared deadline");
          const Result result = server == 2 ? second : stream ? tcp : first;
          if (result == Result::timeout) clock = deadline;
          if (result == Result::silence || result == Result::timeout) return false;
          if (result == Result::success) {
            *out = Response(id, name, dns::kTypeA, {{name, dns::kTypeA, {192, 0, 2, 4}}});
          } else {
            const std::uint16_t flags = result == Result::failure ? 0x8182 :
                                        result == Result::missing ? 0x8183 :
                                        result == Result::refused ? 0x8185 : 0x8380;
            *out = Response(id, name, dns::kTypeA, {}, flags);
          }
          return true;
        }, &reply, &answer);
  };
  for (const auto first : {Result::failure, Result::silence}) {
    Check(resolve(first) && calls == std::vector<std::string>{"1udp", "2udp"} &&
              dns::Read16(reply.data()) == 2 && HasAddress(answer, "192.0.2.4"),
          "SERVFAIL or silence must try the next tunnel DNS server");
  }
  Check(resolve(Result::missing) && calls.size() == 1 && answer.rcode == 3,
        "NXDOMAIN must not fall through to a different resolver");
  Check(resolve(Result::refused) && calls.size() == 1 && answer.rcode == dns::kRcodeRefused,
        "an explicit refusal is final");
  Check(resolve(Result::truncated) && calls == std::vector<std::string>{"1udp", "1tcp"} &&
            HasAddress(answer, "192.0.2.4"), "TC must retry via TCP on the same server");
  for (const auto tcp : {Result::failure, Result::truncated, Result::silence}) {
    Check(resolve(Result::truncated, tcp) &&
              calls == std::vector<std::string>{"1udp", "1tcp", "2udp"} &&
              dns::Read16(reply.data()) == 2, "failed TCP fallback must try the next server");
  }
  Check(!resolve(Result::timeout) && calls.size() == 1, "stop after the shared deadline");
  Check(!resolve(Result::failure, Result::success, Result::failure) && calls.size() == 2,
        "an exhausted list must produce a local failure");
}

void CleanupRetries() {
  using Owner = NetworkProtectionOwner;
  struct Learned { int route; };
  for (const bool route_fails : {false, true}) {
    for (const bool rule_fails : {false, true}) {
      dns::DomainState<Learned> state;
      state.session.owner = Owner::open_vpn;
      state.session.admit_in_tunnel = [](const auto&) { return true; };
      state.rule_written = true;
      state.learned = {{"first", {1}}, {"second", {2}}};
      std::vector<int> routes;
      int rules = 0;
      const auto stop = [&](Owner owner) {
        return state.OwnedByOther(owner) || state.FinishStop(
            [&](int route) {
              routes.push_back(route);
              return !route_fails || route == 1 || routes.size() > 2;
            }, [&] { return ++rules > 1 || !rule_fails; });
      };
      const bool pending = route_fails || rule_fails;
      Check(stop(Owner::open_vpn) == !pending && state.HasWork() == pending &&
                state.learned.size() == (route_fails ? 1u : 0u) &&
                state.rule_written == rule_fails && !state.session.admit_in_tunnel,
            "only failed operations may survive a stop");
      Check(state.MustStopBeforeAttach(state.session) == pending,
            "pending cleanup must finish before reattaching even the same policy");
      Check(stop(Owner::wire_guard) && routes == std::vector<int>{1, 2} && rules == 1,
            "a different engine must not take over a pending retry");
      Check(stop(Owner::open_vpn) && !state.HasWork() &&
                routes == (route_fails ? std::vector<int>{1, 2, 2} : std::vector<int>{1, 2}) &&
                rules == (rule_fails ? 2 : 1), "retry each failed route and rule exactly once");
    }
  }
  dns::RuleNotification notification;
  notification.Changed(true);
  notification.Changed(false);
  std::vector<bool> notices;
  const auto submit = [&] {
    return notification.Submit([&](bool group) {
      notices.push_back(group);
      return notices.size() > 1;
    });
  };
  Check(!submit() && submit() && submit() && notices == std::vector<bool>{true, true},
        "a deleted rule still needs a successful notification, even with no key left to scan");
}

void Steering() {
  const std::vector<IpPrefix> addresses{P("192.0.2.1"),  P("10.1.2.3"),     P("169.254.1.1"),
                                        P("127.0.0.1"),  P("198.51.100.7"), P("2001:db8::5"),
                                        P("fe80::1"),    P("203.0.113.53")};
  const std::vector<IpPrefix> vpn_dns{P("203.0.113.53")};
  const std::vector<IpPrefix> endpoints{P("198.51.100.7")};
  const auto include = dns::SteerableSplitTunnelAddresses(addresses, SplitTunnelMode::include, false,
                                                          vpn_dns, endpoints);
  // Inclusion: no local, link-local, loopback, endpoint or IPv6 without tunnel IPv6.
  Check(include.size() == 2 && fuzevpn::SameIpPrefix(include[0], P("192.0.2.1")) &&
            fuzevpn::SameIpPrefix(include[1], P("203.0.113.53")),
        "inclusion steering wrong");
  const auto exclude = dns::SteerableSplitTunnelAddresses(addresses, SplitTunnelMode::exclude, true,
                                                          vpn_dns, endpoints);
  // Exclusion: private addresses may leave, VPN DNS never does.
  Check(exclude.size() == 4 && fuzevpn::SameIpPrefix(exclude[0], P("192.0.2.1")) &&
            fuzevpn::SameIpPrefix(exclude[1], P("10.1.2.3")) &&
            fuzevpn::SameIpPrefix(exclude[2], P("198.51.100.7")) &&
            fuzevpn::SameIpPrefix(exclude[3], P("2001:db8::5")),
        "exclusion steering wrong");
}
}  // namespace

int main() {
  DomainValidation();
  PolicyDecoding();
  QueryParsing();
  ResponseParsing();
  Replies();
  UpstreamFailover();
  CleanupRetries();
  Steering();
  std::cout << "split tunnel DNS tests passed\n";
  return EXIT_SUCCESS;
}
