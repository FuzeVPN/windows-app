// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_RUNTIME_OWNERSHIP_H_
#define RUNNER_RUNTIME_OWNERSHIP_H_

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
    // confirmed, exactly as after the owner's own Disconnect.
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
    // `confirmed_idle` is true for an idle runtime and, audit M6, for a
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
  // stop or take over another account's runtime; `administrator` must come
  // from the caller's own elevated token, never from request data.
  Authorization AuthorizeRelease(const std::string& user, bool administrator,
                                 std::optional<bool> confirmed_idle) {
    if (user.empty()) return Authorization::state_unavailable;
    if (!owner_.empty() && owner_ != user) {
      return administrator ? Authorization::administrator_release
                           : Authorization::another_user;
    }
    return AuthorizeMutation(user, confirmed_idle);
  }

  bool OwnedByAnotherUser(const std::string& user) const {
    return !owner_.empty() && owner_ != user;
  }
  bool HasOwner() const { return !owner_.empty(); }
  // Compared only (for example with a session's user); never logged.
  const std::string& owner() const { return owner_; }

  void ReleaseIfIdle(std::optional<bool> confirmed_idle) {
    if (confirmed_idle.has_value() && *confirmed_idle) owner_.clear();
  }

 private:
  std::string owner_;
};

}  // namespace fuzevpn
#endif  // RUNNER_RUNTIME_OWNERSHIP_H_
