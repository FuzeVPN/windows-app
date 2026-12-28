// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_BROKER_PIPE_SERVER_H_
#define RUNNER_BROKER_PIPE_SERVER_H_

#include <windows.h>

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "broker_pipe_listener.h"

namespace fuzevpn_ipc {

// The service's request pipe has this many instances, each served by its own
// thread: an admitted client that stays silent holds only its instance, for at
// most the server's short I/O deadlines, while other clients connect to the
// remaining instances. Every instance has the same name, security descriptor,
// caller authentication and ownership checks; the privileged work itself stays
// serialized by the caller.
constexpr DWORD kServiceRequestPipeInstances = 6;
// At most this many of those instances serve one Windows account at a time.
// The account is identified from the client process's token BEFORE the
// (expensive) caller authentication, and the lease covers authentication,
// the request read, the wait for the dispatch gate and the response: every
// connection, authenticated or not, counts against its own account. What is
// guaranteed: one account (a compromised session included) never holds more
// than this many instances, so with only one such account at least
// kServiceRequestPipeInstances - kMaxConnectionsPerAccount instances remain
// for the others. Several accounts together can still fill every instance;
// each of those connections is bounded by the server's short I/O deadlines.
//
// A window needs four: it sends its commands one at a time and its API address
// lookups, each lasting seconds, one at a time beside them, and an answered
// request keeps its instance while its last stage is written in a profile that
// may be slow. A connection over the limit is dropped, which its client reports
// as a failure of the VPN service.
constexpr unsigned kMaxConnectionsPerAccount = 4;
static_assert(kMaxConnectionsPerAccount < kServiceRequestPipeInstances,
              "one account alone must never hold every instance");

// Thread-safe count of the instances each account currently holds.
class AccountConnectionQuota final {
 public:
  explicit AccountConnectionQuota(unsigned limit) : limit_(limit) {}
  AccountConnectionQuota(const AccountConnectionQuota&) = delete;
  AccountConnectionQuota& operator=(const AccountConnectionQuota&) = delete;

  // False for an unidentified account or one already at its limit.
  bool Acquire(const std::string& account) {
    if (account.empty() || limit_ == 0) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = counts_.find(account);
    if (found != counts_.end() && found->second >= limit_) return false;
    ++counts_[account];
    return true;
  }
  void Release(const std::string& account) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = counts_.find(account);
    if (found == counts_.end()) return;
    if (--found->second == 0) counts_.erase(found);
  }
  unsigned Held(const std::string& account) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto found = counts_.find(account);
    return found == counts_.end() ? 0 : found->second;
  }

  // Holds one instance for `account` for the lifetime of the object.
  class Lease final {
   public:
    Lease(AccountConnectionQuota* quota, std::string account)
        : quota_(quota), account_(std::move(account)) {
      held_ = quota_ != nullptr && quota_->Acquire(account_);
    }
    ~Lease() { if (held_) quota_->Release(account_); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    explicit operator bool() const { return held_; }
    const std::string& account() const { return account_; }

   private:
    AccountConnectionQuota* quota_;
    std::string account_;
    bool held_ = false;
  };

 private:
  const unsigned limit_;
  mutable std::mutex mutex_;
  std::map<std::string, unsigned> counts_;
};

// Serves several instances of one server pipe concurrently: one thread and
// one PipeListener per instance. Instances are armed with Arm() as soon as
// they exist, before the pipe name is published; Start() then
// serves them. `handler(pipe, stop)` serves one connected client and must
// bound its own I/O (`stop` cancels it); the instance is recycled after it
// returns. The caller keeps ownership of the pipe handles and closes them
// only after Detach().
template <typename Listener = PipeListener<>>
class PipeInstanceWorkers final {
 public:
  using Handler = std::function<void(HANDLE pipe, HANDLE stop)>;

  PipeInstanceWorkers() = default;
  ~PipeInstanceWorkers() { Detach(); }
  PipeInstanceWorkers(const PipeInstanceWorkers&) = delete;
  PipeInstanceWorkers& operator=(const PipeInstanceWorkers&) = delete;

  bool Arm(HANDLE pipe) {
    if (started_) { SetLastError(ERROR_INVALID_STATE); return false; }
    auto listener = std::make_unique<Listener>();
    if (!listener->Arm(pipe)) return false;
    instances_.push_back(Instance{pipe, std::move(listener)});
    return true;
  }

  // One thread per armed instance. False (nothing left running) when no
  // instance is armed or a thread cannot be created.
  bool Start(Handler handler) {
    if (started_ || instances_.empty() || !handler) {
      SetLastError(ERROR_INVALID_PARAMETER);
      return false;
    }
    stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_ == nullptr) return false;
    handler_ = std::move(handler);
    started_ = true;
    try {
      threads_.reserve(instances_.size());
      for (auto& instance : instances_) {
        Instance* served = &instance;
        threads_.emplace_back([this, served] { Serve(served); });
      }
    } catch (...) {
      Stop();
      SetLastError(ERROR_NOT_ENOUGH_MEMORY);
      return false;
    }
    return true;
  }

  // Signals every worker and waits for it: a pending listen or client I/O is
  // cancelled at once; a handler already inside privileged work finishes it.
  void Stop() {
    if (stop_ != nullptr) SetEvent(stop_);
    for (auto& thread : threads_) {
      if (thread.joinable()) thread.join();
    }
    threads_.clear();
    if (stop_ != nullptr) CloseHandle(stop_);
    stop_ = nullptr;
  }

  // Stops the workers and drains every pending listen: call before the
  // instances are closed.
  void Detach() {
    Stop();
    for (auto& instance : instances_) instance.listener->Detach();
  }

  std::size_t size() const { return instances_.size(); }

 private:
  struct Instance {
    HANDLE pipe;
    std::unique_ptr<Listener> listener;
  };

  bool Stopping() const { return WaitForSingleObject(stop_, 0) != WAIT_TIMEOUT; }

  void Serve(Instance* instance) {
    for (;;) {
      if (Stopping()) return;
      const auto listened = instance->listener->Wait(stop_, nullptr);
      if (listened == ListenResult::stopped) return;
      if (listened != ListenResult::connected) continue;
      // A client and the stop signal may complete together: never serve a
      // new client once the server is stopping.
      if (Stopping()) return;
      handler_(instance->pipe, stop_);
      instance->listener->Recycle();
    }
  }

  std::vector<Instance> instances_;
  std::vector<std::thread> threads_;
  Handler handler_;
  HANDLE stop_ = nullptr;
  bool started_ = false;
};

}  // namespace fuzevpn_ipc
#endif  // RUNNER_BROKER_PIPE_SERVER_H_
