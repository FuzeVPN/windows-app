// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DOMAIN_DIAGNOSTICS_H_
#define RUNNER_SPLIT_TUNNEL_DOMAIN_DIAGNOSTICS_H_

#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "protected_store.h"

namespace fuzevpn {

// OpenVPN attaches the resolver on a worker without a protected-store user.
// Keep its events in the client until the broker request thread can write them.
// The resolver does the same for its own threads. A flush inside another scope
// hands the events over to it.
class SplitTunnelDomainDiagnostics {
 public:
  class Scope {
   public:
    explicit Scope(SplitTunnelDomainDiagnostics& buffer) : previous_(current_) {
      current_ = &buffer;
    }
    ~Scope() { current_ = previous_; }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;

   private:
    SplitTunnelDomainDiagnostics* previous_;
  };

  static void Record(std::string line) {
    if (!current_) {
      WriteUserDiagnostic("native_diagnostic.log", line, true);
      return;
    }
    std::lock_guard<std::mutex> lock(current_->mutex_);
    auto& lines = current_->lines_;
    if (lines.size() == 32) lines.erase(lines.begin());
    lines.push_back(std::move(line));
  }

  void Flush() noexcept {
    try {
      std::vector<std::string> lines;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        lines.swap(lines_);
      }
      for (auto& line : lines) Record(std::move(line));
    } catch (...) {
      // Logging cannot change the connection or cleanup result.
    }
  }

 private:
  inline static thread_local SplitTunnelDomainDiagnostics* current_ = nullptr;
  std::mutex mutex_;
  std::vector<std::string> lines_;
};

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_DOMAIN_DIAGNOSTICS_H_
