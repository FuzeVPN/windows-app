// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_RUNTIME_OWNERSHIP_H_
#define RUNNER_RUNTIME_OWNERSHIP_H_

#include <cstdint>
#include <optional>
#include <string>

namespace fuzevpn {

// The service handles one request at a time. Keep the Windows account which
// reserved the machine-wide tunnel, independently of Web login lifetime.
class RuntimeOwnership final {
 public:
  enum class Authorization {
    allowed,
    another_user,
    state_unavailable,
    // An elevated administrator may stop a runtime another account owns. The
    // ownership is not transferred: it is released only once the stop is
    // confirmed, exactly as after the owner's own Disconnect. The password
    // given may be the owner's: its window did not ask for that release.
    administrator_release,
  };

  Authorization AuthorizeMutation(const std::string& user,
                                   std::optional<bool> confirmed_idle) {
    if (user.empty()) return Authorization::state_unavailable;
    if (!owner_.empty()) {
      return owner_ == user ? Authorization::allowed : Authorization::another_user;
    }
    // Do not adopt an orphaned/unknown tunnel after an incomplete startup
    // cleanup. Only the internal service recovery path may remove that state.
    // `confirmed_idle` is true for an idle runtime and for a
    // fail-closed block restored from an attempt that never reached its
    // tunnel: nobody owns it, so any account may take, stop or replace it.
    // Ownership itself is never persisted; only an established tunnel's
    // policy brings its owner back after a restart (network_protection.h).
    if (!confirmed_idle.has_value() || !*confirmed_idle)
      return Authorization::state_unavailable;
    owner_ = user;
    return Authorization::allowed;
  }

  // Stop-only requests (disconnect, release). A standard account can never
  // stop or take over another account's runtime; `administrator` is the
  // explicit release alone, never a disconnect, and must come from the caller's
  // own elevated token, never from request data.
  Authorization AuthorizeRelease(const std::string& user, bool administrator,
                                 std::optional<bool> confirmed_idle) {
    if (user.empty()) return Authorization::state_unavailable;
    if (!owner_.empty() && (administrator || owner_ != user)) {
      return administrator ? Authorization::administrator_release
                           : Authorization::another_user;
    }
    if (administrator && !retrying_account_.empty() && confirmed_idle == true)
      return Authorization::administrator_release;
    if (!administrator && retrying_account_ == user) retrying_account_.clear();
    return AuthorizeMutation(user, confirmed_idle);
  }

  // An attempt was authorized: its account holds the VPN from now on.
  void NoteAttempt() { retrying_account_.clear(); }

  bool OwnedByAnotherUser(const std::string& user) const {
    return !owner_.empty() && owner_ != user;
  }
  bool HasOwner() const { return !owner_.empty(); }
  // Compared only (for example with a session's user); never logged.
  const std::string& owner() const { return owner_; }

  // The account whose Windows session shows the owner's UI, when it is not the
  // owner itself (UI run with another account's credentials). It grants that
  // account nothing: it only tells whether the owner still uses the PC. An
  // empty `account` is unknown and keeps the last known one.
  void BindSession(const std::string& account) {
    if (owner_.empty() || account.empty()) return;
    session_account_ = account == owner_ ? std::string() : account;
  }
  const std::string& session_account() const { return session_account_; }

  // `administrator_release` is zero, or tells one release by an administrator
  // from another. The owner's window may be bringing its VPN back at that very
  // moment: it reads that number and leaves the VPN to the next press.
  // `after_attempt`: the owner's attempt has just ended without a tunnel, and
  // its window makes the next one by itself.
  void ReleaseIfIdle(std::optional<bool> confirmed_idle,
                     std::uint64_t administrator_release = 0,
                     bool after_attempt = false) {
    if (!confirmed_idle.has_value() || !*confirmed_idle) return;
    if (administrator_release != 0) {
      const std::string& account = owner_.empty() ? retrying_account_ : owner_;
      if (!account.empty()) {
        released_account_ = account;
        administrator_release_ = administrator_release;
        release_read_ = false;
      }
      retrying_account_.clear();
    }
    if (after_attempt) retrying_account_ = owner_;
    owner_.clear();
    session_account_.clear();
  }

  // The last release of the VPN of `user` by an administrator, zero without
  // any. It is told to that account alone.
  std::uint64_t AdministratorRelease(const std::string& user) const {
    return !user.empty() && user == released_account_ ? administrator_release_ : 0;
  }
  void NoteAdministratorReleaseRead(const std::string& user) {
    if (user == released_account_) release_read_ = true;
  }

  // Whether `user` does not know of that release yet: what its window asks for
  // belongs to an attempt from before it.
  bool AdministratorReleaseUnread(const std::string& user) const {
    return !release_read_ && AdministratorRelease(user) != 0;
  }

 private:
  std::string owner_;
  std::string session_account_;
  // Without a kill switch, nobody owns the VPN between two attempts.
  std::string retrying_account_;
  std::string released_account_;
  std::uint64_t administrator_release_ = 0;
  bool release_read_ = true;
};

// Whether the owner's runtime has had neither tunnel nor block for so long
// that another account may take it. Nothing reports a tunnel that drops by
// itself, so the requests of the other accounts observe it: their window reads
// the state every few seconds.
class LostRuntimeWatch final {
 public:
  // More than the longest pause between two automatic attempts of the owner's
  // window (48 s), each of which resets the watch.
  static constexpr std::uint64_t kGraceMs = 60000;
  // Readings further apart do not tell what happened in between.
  static constexpr std::uint64_t kObservationGapMs = 15000;

  // Once true, it stays so without further readings: the window that was told
  // of the offer stops reading, and its account may connect much later.
  bool Observe(bool lost, std::uint64_t now) {
    if (!lost) {
      Reset();
      return false;
    }
    if (offered_) return true;
    if (!since_.has_value() || now - last_ > kObservationGapMs) since_ = now;
    last_ = now;
    offered_ = now - *since_ >= kGraceMs;
    return offered_;
  }
  // The owner acted on its runtime, or another account took it.
  void Reset() {
    since_.reset();
    offered_ = false;
  }

 private:
  std::optional<std::uint64_t> since_;
  std::uint64_t last_ = 0;
  bool offered_ = false;
};

}  // namespace fuzevpn
#endif  // RUNNER_RUNTIME_OWNERSHIP_H_
