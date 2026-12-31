// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_PROFILE_ACCESS_H_
#define RUNNER_PROFILE_ACCESS_H_

#include <windows.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>

namespace fuzevpn {

// The service opens a few files of the caller's Windows profile while it
// serves one request at a time for every account. That account controls those
// files: a program that holds one (an oplock it never acknowledges), a
// redirected folder or a failing disk can keep an ordinary open waiting for
// ever. Each access therefore runs on its own thread and is given up after a
// bounded time, so that one account never keeps the others waiting.
//
// An access that was given up may still be running: instances live as long as
// the process, and the work owns everything it uses.
class BoundedProfileAccess final {
 public:
  explicit BoundedProfileAccess(DWORD budget_ms) : budget_ms_(budget_ms) {}
  BoundedProfileAccess(const BoundedProfileAccess&) = delete;
  BoundedProfileAccess& operator=(const BoundedProfileAccess&) = delete;

  // False when the work did not end in time, threw, or was not started because
  // an earlier access of this account is still stuck; its result is then
  // neither complete nor safe to read.
  bool Run(const std::string& account, std::function<void()> work) {
    const auto job = std::make_shared<Job>();
    job->work = std::move(work);
    std::unique_lock<std::mutex> lock(mutex_);
    Account& state = accounts_[account];
    if (state.stuck != 0) return false;
    std::thread thread;
    try {
      thread = std::thread([this, job, account] { Execute(*job, account); });
      // While every processor is busy, a new thread waits for its turn, and one
      // request needs a dozen of them. Only its creator can spare it that wait.
      SetThreadPriority(thread.native_handle(), THREAD_PRIORITY_HIGHEST);
    } catch (const std::system_error&) {
      return false;
    }
    const auto ended = [&](DWORD milliseconds) {
      return ended_.wait_for(lock, std::chrono::milliseconds(milliseconds),
                             [&job] { return job->done; });
    };
    // Shorter while the account is known to be slow: a program that blocks one
    // file after another must not obtain the full budget each time.
    if (!ended(GetTickCount64() < state.slow_until ? budget_ms_ / 10 : budget_ms_)) {
      state.slow_until = GetTickCount64() + kSlowPeriodMs;
      if (StartCancelling(thread.native_handle(), job)) ended(kCancelMs);
    }
    if (!job->done) {
      job->abandoned = true;
      ++state.stuck;
      thread.detach();
      return false;
    }
    lock.unlock();
    thread.join();
    return !job->failed;
  }

  // For the work itself, before it commits anything: true once its caller has
  // been told that it failed.
  static bool Abandoned() {
    return current_ != nullptr && current_->abandoned.load();
  }

 private:
  static constexpr ULONGLONG kSlowPeriodMs = 60000;
  static constexpr DWORD kCancelMs = 500;
  static constexpr DWORD kCancelStepMs = 25;

  struct Job {
    std::function<void()> work;
    bool done = false;    // Guarded by mutex_.
    bool failed = false;  // Written before done.
    std::atomic<bool> abandoned{false};
  };
  struct Account {
    ULONGLONG slow_until = 0;
    unsigned stuck = 0;
  };

  // Ends the open or transfer that Windows keeps waiting, on a thread of its
  // own: when a held file is being replaced, CancelSynchronousIo itself does
  // not return before its holder lets go. Repeated until the work has ended,
  // as it may start another operation first.
  bool StartCancelling(HANDLE worker, const std::shared_ptr<Job>& job) {
    HANDLE handle = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), worker, GetCurrentProcess(), &handle, 0, FALSE,
                         DUPLICATE_SAME_ACCESS)) return false;
    const auto cancel = [this, handle, job] {
      std::unique_lock<std::mutex> lock(mutex_);
      for (DWORD pause = kCancelStepMs; !job->done; pause = pause < 1000 ? pause * 2 : pause) {
        lock.unlock();
        CancelSynchronousIo(handle);
        lock.lock();
        ended_.wait_for(lock, std::chrono::milliseconds(pause), [&job] { return job->done; });
      }
      lock.unlock();
      CloseHandle(handle);
    };
    try {
      std::thread(cancel).detach();
    } catch (const std::system_error&) {
      CloseHandle(handle);
      return false;
    }
    return true;
  }

  void Execute(Job& job, const std::string& account) {
    current_ = &job;
    try {
      job.work();
    } catch (...) {
      job.failed = true;
    }
    current_ = nullptr;
    job.work = nullptr;
    std::lock_guard<std::mutex> lock(mutex_);
    job.done = true;
    if (job.abandoned) --accounts_[account].stuck;
    ended_.notify_all();
  }

  inline static thread_local const Job* current_ = nullptr;
  const DWORD budget_ms_;
  std::mutex mutex_;
  std::condition_variable ended_;
  std::map<std::string, Account> accounts_;  // Guarded by mutex_.
};

}  // namespace fuzevpn

#endif  // RUNNER_PROFILE_ACCESS_H_
