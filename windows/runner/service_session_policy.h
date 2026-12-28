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
// runtime must not keep every other account offline after it has left. Once
// the owner has no session and another account is using the PC, the service
// disconnects both protocols exactly as an explicit Disconnect would, which
// also removes the persistent kill switch it armed. While nobody else uses the
// PC, an absent owner keeps both: a logoff alone cannot be told apart from the
// start of a shutdown. Pure decisions and a small thread-safe queue only: the
// SCM handler thread queues notifications, the serialized service worker
// decides.
namespace fuzevpn_session {

// Windows logs users off before it stops services at a shutdown or restart,
// then waits for the preshutdown services (Windows Update, Hyper-V guests),
// for up to an hour, before SERVICE_CONTROL_SHUTDOWN reaches this service. No
// delay outlasts that phase: this one only lets the other sessions of the PC
// log off too, and the release itself requires another account to be active.
constexpr ULONGLONG kOwnerLogoffGraceMs = 30000;
// A logon, a reconnection or an unlock is checked once Windows can report the
// session's user: when it is another account and the owner has no session
// left, the owner is released. A service start does the same check for the
// owner it restored, since earlier logons were never notified to it.
constexpr ULONGLONG kLogonCheckDelayMs = 5000;
// An owner whose presence cannot be established is never released on a
// guess; the check is repeated after this delay.
constexpr ULONGLONG kOwnerPresenceRetryMs = 30000;
// A deadline during which the machine slept or hibernated (Fast Startup is a
// hibernation of session 0 after every user was logged off) is replaced by a
// check of who is there after the wake: the interrupt-time bias grew by more
// than this tolerance since it was queued.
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

// `replaced`: the owner has no session and another account has the active one.
// `absent`: the owner has no session and nobody else is using the PC.
enum class OwnerPresence { present, absent, replaced, unknown };
enum class LogoffAction { none, release, retry };

// `has_owner` is the runtime reservation at the time the grace elapsed.
constexpr LogoffAction DecideOwnerLogoff(bool has_owner, OwnerPresence presence) {
  if (!has_owner) return LogoffAction::none;
  switch (presence) {
    case OwnerPresence::present: return LogoffAction::none;
    // The next logon, reconnection or unlock schedules another check.
    case OwnerPresence::absent: return LogoffAction::none;
    case OwnerPresence::replaced: return LogoffAction::release;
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
  // Somebody is at a session that was already open (reconnection, unlock), or
  // the service has just restored an owner. Kept apart from the sessions' own
  // deadlines (session id 0 is never interactive): a pending logoff keeps its
  // grace.
  void Check(ULONGLONG now, ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_) return;
    Schedule(0, now, biased_now, kLogonCheckDelayMs);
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
  // PBT_APMRESUMEAUTOMATIC: new notifications are queued again. The releases
  // cancelled by the suspend (or missed by a suspend notification that never
  // arrived) are not restored; one check replaces them, since the account that
  // finds its session open after the wake may trigger no notification.
  void Resume(ULONGLONG now, ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    suspended_ = false;
    deadlines_.clear();
    if (!shutting_down_) Schedule(0, now, biased_now, kLogonCheckDelayMs);
  }
  // Worker: one owner check may cover several elapsed logoffs. A deadline that
  // a sleep interrupted decides nothing, but is checked again after the wake.
  bool TakeDue(ULONGLONG now, std::vector<DWORD>* logged_off,
               ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_) return false;
    bool due = false;
    bool slept = false;
    for (auto it = deadlines_.begin(); it != deadlines_.end();) {
      if (it->second.deadline > now) {
        ++it;
        continue;
      }
      if (Slept(it->second, now, biased_now)) slept = true;
      else due = true;
      it = deadlines_.erase(it);
    }
    if (slept && !due) Schedule(0, now, biased_now, kLogonCheckDelayMs);
    if (due && logged_off != nullptr)
      logged_off->assign(logged_off_.begin(), logged_off_.end());
    return due;
  }
  void Retry(ULONGLONG now, ULONGLONG biased_now = kSameClock) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutting_down_ || suspended_) return;
    // Same entry as Check(), whose earlier deadline is never postponed.
    if (deadlines_.count(0) == 0) Schedule(0, now, biased_now, kOwnerPresenceRetryMs);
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
// logged on; `query_failed` means Windows could not say. `active` is false for
// a session left open behind the logon screen or a closed remote connection.
struct SessionUser {
  DWORD session = 0;
  bool query_failed = false;
  std::string user;
  bool active = false;
};

// The owner is present while any of its sessions remains logged on, other
// than those that reported a logoff (a session can linger after logoff). An
// owner whose UI runs in the session of another account ("Run as different
// user" or an administrator's credentials) may have no session of its own: it
// is also present while that account, `session_account`, is. It is
// replaced only by an account whose own session is active: a session that is
// merely left open outlives the active one during a shutdown.
inline OwnerPresence EvaluateOwnerPresence(const std::string& owner,
                                           bool enumeration_succeeded,
                                           const std::vector<SessionUser>& sessions,
                                           const std::vector<DWORD>& logged_off,
                                           const std::string& session_account = {}) {
  if (owner.empty()) return OwnerPresence::absent;
  if (!enumeration_succeeded) return OwnerPresence::unknown;
  bool uncertain = false;
  bool another_active = false;
  for (const auto& session : sessions) {
    if (session.session == 0 ||
        std::find(logged_off.begin(), logged_off.end(), session.session) != logged_off.end())
      continue;
    if (session.query_failed) {
      uncertain = true;
      continue;
    }
    if (session.user == owner ||
        (!session_account.empty() && session.user == session_account))
      return OwnerPresence::present;
    if (session.active && !session.user.empty()) another_active = true;
  }
  if (uncertain) return OwnerPresence::unknown;
  return another_active ? OwnerPresence::replaced : OwnerPresence::absent;
}

}  // namespace fuzevpn_session
#endif  // RUNNER_SERVICE_SESSION_POLICY_H_
