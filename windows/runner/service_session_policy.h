// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SERVICE_SESSION_POLICY_H_
#define RUNNER_SERVICE_SESSION_POLICY_H_

#include <windows.h>

#include <algorithm>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Shared-PC policy: the Windows account that reserved the machine-wide VPN
// runtime must not keep every other account offline after it has left. When
// its last session logs off, or when another account logs on while the owner
// has no session (for example after a restart that restored the owner's
// persistent kill switch), the service disconnects both protocols exactly as
// an explicit Disconnect would, which also removes the persistent kill switch
// it armed. Pure decisions and a small thread-safe queue only: the SCM handler
// thread queues notifications, the serialized service worker decides.
namespace fuzevpn_session {

// Windows logs users off before it stops services at a shutdown or restart.
// A release waits this long, so that a restart with the VPN connected keeps
// the documented persistent kill switch: SERVICE_CONTROL_SHUTDOWN arrives
// first and cancels it. A plain logoff releases once the grace has elapsed.
constexpr ULONGLONG kOwnerLogoffGraceMs = 30000;
// A logon is checked once Windows can report the session's user: when it is
// another account and the owner has no session left, the owner is released.
constexpr ULONGLONG kLogonCheckDelayMs = 5000;
// An owner whose presence cannot be established is never released on a
// guess; the check is repeated after this delay.
constexpr ULONGLONG kOwnerPresenceRetryMs = 30000;
// A deadline during which the machine slept or hibernated (Fast Startup is a
// hibernation of session 0 after every user was logged off) is dropped: the
// interrupt-time bias grew by more than this tolerance since it was queued.
constexpr ULONGLONG kSuspendToleranceMs = 2000;
// Passed as `biased_now` when the caller has a single clock (tests).
constexpr ULONGLONG kSameClock = ~0ULL;

// Milliseconds of interrupt time that exclude sleep and hibernation, so that
// a powered-off interval never counts toward a grace.
inline ULONGLONG UnbiasedMilliseconds() {
  ULONGLONG hundred_ns = 0;
  QueryUnbiasedInterruptTime(&hundred_ns);
  return hundred_ns / 10000;
}

enum class OwnerPresence { present, absent, unknown };
enum class LogoffAction { none, release, retry };

// `has_owner` is the runtime reservation at the time the grace elapsed.
constexpr LogoffAction DecideOwnerLogoff(bool has_owner, OwnerPresence presence) {
  if (!has_owner) return LogoffAction::none;
  switch (presence) {
    case OwnerPresence::present: return LogoffAction::none;
    case OwnerPresence::absent: return LogoffAction::release;
    case OwnerPresence::unknown: return LogoffAction::retry;
  }
  return LogoffAction::retry;
}

class LogoffQueue final {
 public:
  // SCM handler thread. Never blocks beyond this small lock. `now` is
  // UnbiasedMilliseconds(); `biased_now` is GetTickCount64(), which keeps
  // counting while the machine sleeps.
  void Logoff(DWORD session, ULONGLONG now, ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_) return;
    logged_off_.insert(session);
    Schedule(session, now, biased_now, kOwnerLogoffGraceMs);
  }
  // A logon in a session that logged off replaces its release by a short
  // check: the owner coming back keeps its runtime, another account logging
  // on while the owner is absent releases it.
  void Logon(DWORD session, ULONGLONG now, ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    logged_off_.erase(session);
    if (shutting_down_ || suspended_) {
      deadlines_.erase(session);
      return;
    }
    Schedule(session, now, biased_now, kLogonCheckDelayMs);
  }
  // A shutdown or restart keeps the persistent policy for the next boot.
  void Shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    shutting_down_ = true;
    deadlines_.clear();
  }
  // Sleep, hibernation and Fast Startup (PBT_APMSUSPEND): pending releases
  // are cancelled, never resumed, so the policy armed before the machine went
  // down is still in place at the next logon screen.
  void Suspend() {
    std::lock_guard<std::mutex> lock(mutex_);
    suspended_ = true;
    deadlines_.clear();
  }
  // PBT_APMRESUMEAUTOMATIC: new notifications are queued again; the releases
  // cancelled by the suspend (or missed by a suspend notification that never
  // arrived) are not restored.
  void Resume() {
    std::lock_guard<std::mutex> lock(mutex_);
    suspended_ = false;
    deadlines_.clear();
  }
  // Worker: one owner check may cover several elapsed logoffs.
  bool TakeDue(ULONGLONG now, std::vector<DWORD>* logged_off,
               ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_) return false;
    bool due = false;
    for (auto it = deadlines_.begin(); it != deadlines_.end();) {
      if (it->second.deadline > now) {
        ++it;
        continue;
      }
      if (!Slept(it->second, now, biased_now)) due = true;
      it = deadlines_.erase(it);
    }
    if (due && logged_off != nullptr)
      logged_off->assign(logged_off_.begin(), logged_off_.end());
    return due;
  }
  void Retry(ULONGLONG now, ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_) return;
    // Session id 0 is never interactive; it only carries the retry deadline.
    Schedule(0, now, biased_now, kOwnerPresenceRetryMs);
  }
  // Milliseconds until the next decision, or INFINITE.
  DWORD NextTimeout(ULONGLONG now) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_ || deadlines_.empty()) return INFINITE;
    ULONGLONG next = ~0ULL;
    for (const auto& entry : deadlines_) next = (std::min)(next, entry.second.deadline);
    if (next <= now) return 0;
    return static_cast<DWORD>((std::min<ULONGLONG>)(next - now, INFINITE - 1));
  }
  void Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    deadlines_.clear();
    logged_off_.clear();
    shutting_down_ = false;
    suspended_ = false;
  }

 private:
  struct Entry {
    ULONGLONG deadline = 0;
    ULONGLONG queued = 0;         // unbiased
    ULONGLONG queued_biased = kSameClock;
  };

  void Schedule(DWORD session, ULONGLONG now, ULONGLONG biased_now, ULONGLONG delay) {
    deadlines_[session] = Entry{now + delay, now, biased_now};
  }

  // True when the biased clock advanced noticeably more than the unbiased
  // one since the entry was queued: the machine slept in between.
  static bool Slept(const Entry& entry, ULONGLONG now, ULONGLONG biased_now) {
    if (entry.queued_biased == kSameClock || biased_now == kSameClock) return false;
    if (biased_now < entry.queued_biased || now < entry.queued) return true;
    const ULONGLONG biased_elapsed = biased_now - entry.queued_biased;
    const ULONGLONG unbiased_elapsed = now - entry.queued;
    return biased_elapsed > unbiased_elapsed + kSuspendToleranceMs;
  }

  mutable std::mutex mutex_;
  std::map<DWORD, Entry> deadlines_;
  std::set<DWORD> logged_off_;
  bool shutting_down_ = false;
  bool suspended_ = false;
};

// One interactive session as WTS reports it. `user` is empty when nobody is
// logged on; `query_failed` means Windows could not say.
struct SessionUser {
  DWORD session = 0;
  bool query_failed = false;
  std::string user;
};

// The owner is present while any of its sessions remains logged on, other
// than those that reported a logoff (a session can linger after logoff).
inline OwnerPresence EvaluateOwnerPresence(const std::string& owner,
                                           bool enumeration_succeeded,
                                           const std::vector<SessionUser>& sessions,
                                           const std::vector<DWORD>& logged_off) {
  if (owner.empty()) return OwnerPresence::absent;
  if (!enumeration_succeeded) return OwnerPresence::unknown;
  bool uncertain = false;
  for (const auto& session : sessions) {
    if (session.session == 0 ||
        std::find(logged_off.begin(), logged_off.end(), session.session) != logged_off.end())
      continue;
    if (session.query_failed) {
      uncertain = true;
      continue;
    }
    if (session.user == owner) return OwnerPresence::present;
  }
  return uncertain ? OwnerPresence::unknown : OwnerPresence::absent;
}

}  // namespace fuzevpn_session
#endif  // RUNNER_SERVICE_SESSION_POLICY_H_
