// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_DIRECT_DNS_LOOKUP_H_
#define RUNNER_DIRECT_DNS_LOOKUP_H_

#include "api_bootstrap_dns.h"

namespace fuzevpn::bootstrap {
enum class LookupFamily { both, ipv4, ipv6 };

// How long one question waits for its answer: a silent first server must not
// hold back the next ones, a server asked again gets longer.
inline constexpr std::uint64_t kFirstAnswerWaitMs = 1000;
inline constexpr std::uint64_t kRepeatedAnswerWaitMs = 2000;
// Rounds over the servers. The lookup's deadline ends them first, except when
// every question fails at once (no route, nothing listening).
inline constexpr unsigned kMaximumLookupRounds = 4;
// How long a round lasts at least before the servers that failed (SERVFAIL) are
// asked again: they often fail at once, and their own link may be back a moment
// later.
inline constexpr std::uint64_t kFailedRoundMs = 500;

// Shared production lookup state machine. Exchange is bound to exactly one
// configured DNS server/interface by the native caller; tests supply packets.
// No OS resolver, public DNS fallback, or caller-controlled IPC is involved.
// `unanswered` is set when a question got no reply, unlike a negative answer,
// and `failed` when the server could not answer it for now.
template <typename Clock, typename TransactionId, typename Exchange>
bool LookupServer(const std::string& host, bool public_only, std::uint64_t deadline,
                  Clock now, TransactionId transaction_id, Exchange exchange,
                  std::vector<Address>* addresses, LookupFamily family = LookupFamily::both,
                  std::uint64_t answer_wait = kFirstAnswerWaitMs, bool* unanswered = nullptr,
                  bool* failed = nullptr) {
  if (!addresses) return false;
  for (bool ipv6 : {false, true}) {
    if (ipv6 ? family == LookupFamily::ipv4 : family == LookupFamily::ipv6) continue;
    std::string name = host;
    std::vector<std::string> visited;
    for (unsigned hop = 0; hop < 8 && now() < deadline; ++hop) {
      if (std::find(visited.begin(), visited.end(), name) != visited.end()) break;
      visited.push_back(name);
      std::uint16_t id = 0;
      if (!transaction_id(&id)) return false;
      const auto query = QueryForHost(id, ipv6, name);
      if (query.empty()) return false;
      std::vector<std::uint8_t> response;
      if (!exchange(query, false, std::min(deadline, now() + answer_wait), &response)) {
        if (unanswered) *unanswered = true;
        break;
      }
      std::string alias;
      auto parsed = ParseForHost(response, id, ipv6, name, public_only, addresses, &alias);
      if (parsed == Response::truncated && now() < deadline &&
          exchange(query, true, std::min(deadline, now() + answer_wait), &response)) {
        parsed = ParseForHost(response, id, ipv6, name, public_only, addresses, &alias);
      }
      if (parsed == Response::failed && failed) *failed = true;
      // API transport retains its fixed question; its recursive DNS answer
      // must contain the complete chain. Only native endpoint lookup follows
      // an incomplete CNAME answer with another bounded question.
      if (parsed != Response::valid || alias.empty() || public_only) break;
      name = std::move(alias);
    }
  }
  return true;
}

// DNS runs over UDP: one lost packet or one slow answer must not fail a
// connection, so the servers that did not answer are asked again while time
// remains (`rounds`). The first round only asks AAAA of a server that answered
// A: its next question is better spent on another server, and a lost A must
// not leave the IPv6 addresses alone on a network without IPv6.
// In IPv4-only mode spend the common budget on A records across the entire
// configured list first. Only a native endpoint lookup may then check AAAA
// to distinguish an IPv6-only name from a lookup failure. Those records are
// rejected by PrepareWireGuardEndpoints before any connection attempt.
template <typename Server, typename Clock, typename TransactionId, typename Exchange,
          typename PauseUntil>
bool LookupServers(const std::vector<Server>& servers, const std::string& host,
                   bool public_only, bool ipv4_only, std::uint64_t deadline, Clock now,
                   TransactionId transaction_id, Exchange exchange, PauseUntil pause_until,
                   std::vector<Address>* addresses, unsigned rounds = kMaximumLookupRounds) {
  if (!addresses) return false;
  addresses->clear();
  // False only when the lookup itself cannot continue.
  const auto ask = [&](const Server& server, LookupFamily family, std::uint64_t limit,
                       std::uint64_t answer_wait, bool* unanswered, bool* failed) {
    return LookupServer(host, public_only, limit, now, transaction_id,
        [&](const std::vector<std::uint8_t>& query, bool tcp,
            std::uint64_t attempt_deadline, std::vector<std::uint8_t>* response) {
          return exchange(server, query, tcp, attempt_deadline, response);
        }, addresses, family, answer_wait, unanswered, failed);
  };
  const bool check_ipv6_only = ipv4_only && !public_only;
  // Repeated questions leave time for the AAAA check below.
  const auto repeat_limit = check_ipv6_only && deadline > kFirstAnswerWaitMs
      ? deadline - kFirstAnswerWaitMs : deadline;
  std::vector<bool> silent(servers.size(), true), failing(servers.size());
  for (unsigned round = 0, failed_rounds = 0; round < rounds; ++round) {
    const auto wait = round == 0 ? kFirstAnswerWaitMs : kRepeatedAnswerWaitMs;
    const auto limit = round == 0 ? deadline : repeat_limit;
    const auto failed_round_end = now() + kFailedRoundMs;
    for (std::size_t index = 0; index < servers.size(); ++index) {
      if (!silent[index]) continue;
      if (now() >= deadline) return false;
      bool unanswered = false, failed = false;
      if (!ask(servers[index], LookupFamily::ipv4, limit, wait, &unanswered, &failed)) return false;
      if (!ipv4_only && (round != 0 || !unanswered) &&
          !ask(servers[index], LookupFamily::ipv6, limit, wait, &unanswered, &failed)) return false;
      if (!addresses->empty()) return true;
      silent[index] = unanswered;
      failing[index] = failed;
    }
    if (round + 1 < rounds &&
        std::find(silent.begin(), silent.end(), true) != silent.end()) continue;
    // No server is silent any more, or they had all their rounds. Only now are
    // those that failed asked again, from the second round on: they may be slow
    // to fail, and would use up the time of the others.
    silent = failing;
    if (std::find(silent.begin(), silent.end(), true) == silent.end() ||
        failed_round_end >= repeat_limit || ++failed_rounds == rounds) break;
    pause_until(failed_round_end);
    round = 0;
  }
  if (!check_ipv6_only) return false;
  for (const auto& server : servers) {
    if (now() >= deadline) return false;
    if (!ask(server, LookupFamily::ipv6, deadline, kFirstAnswerWaitMs, nullptr, nullptr)) return false;
    if (!addresses->empty()) return true;
  }
  return false;
}
}  // namespace fuzevpn::bootstrap
#endif
