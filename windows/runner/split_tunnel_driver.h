// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_DRIVER_H_
#define RUNNER_SPLIT_TUNNEL_DRIVER_H_

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "split_tunnel_driver_protocol.h"

// Excluded applications (split tunnelling by application, exclusion mode
// only). network_protection.cpp drives the controller below under its policy
// lock; the driver registers its filters in FuzeVPN's own sublayer, where
// they outrank FuzeVPN's blocks for the excluded applications only, so the
// sublayer can only be deleted once the driver has been reset.
//
// Failure never fails a connection: an application whose exclusion cannot
// be applied stays in the tunnel (or blocked by the kill switch), and the
// connect reply says so. One exception widens: a driver whose reset failed
// (a zombie, normally after the base filtering engine restarted) keeps its
// filters and callouts in the sublayer with process tracking torn down until
// Windows restarts. New connections may then stall, and a process reusing
// the identifier of an excluded one is let through. It is never unloaded
// (that would bug-check), the feature reports restart_required, and the
// user is told to restart Windows.
namespace fuzevpn {

// The Windows side, behind an interface so that the sequencing can be tested
// without a driver (windows/tests/split_tunnel_driver_test.cpp).
class SplitTunnelDriverIo {
 public:
  virtual ~SplitTunnelDriverIo() = default;
  // Verifies the bundled image, creates or re-points FuzeVPN's kernel
  // service and starts it. On failure `*error` is a stable code.
  virtual bool Load(std::string* error) = 0;
  // Stops FuzeVPN's service (after a successful reset only).
  virtual bool Unload() = 0;
  virtual bool Open(std::string* error) = 0;
  virtual void Close() = 0;
  virtual bool Control(DWORD code, const void* input, DWORD input_size, void* output, DWORD output_size) = 0;
  virtual bool Processes(std::vector<split_tunnel_driver::ProcessRecord>* processes) = 0;
  // Tunnel fields from the interface `luid`.
  virtual bool TunnelAddresses(std::uint64_t luid, split_tunnel_driver::IpAddresses* addresses) = 0;
  // Internet fields from the best default route outside `tunnel_luid`.
  virtual bool InternetAddresses(std::uint64_t tunnel_luid, split_tunnel_driver::IpAddresses* addresses) = 0;
  // Calls `changed` (on a system thread, without any lock) when routes or
  // addresses change; an empty function stops watching.
  virtual bool Watch(std::function<void()> changed) = 0;
  // A driver of ours that FuzeVPN no longer holds (crashed service): reset
  // and unload it.
  enum class Orphan { none, released, held, restart_required };
  virtual Orphan UnloadOrphan() = 0;
  virtual void MarkRestartRequired() = 0;
};

class SplitTunnelDriver {
 public:
  explicit SplitTunnelDriver(std::unique_ptr<SplitTunnelDriverIo> io) : io_(std::move(io)) {}
  SplitTunnelDriver(const SplitTunnelDriver&) = delete;
  SplitTunnelDriver& operator=(const SplitTunnelDriver&) = delete;

  // Called, without any lock held, when the physical network changes while
  // the driver is engaged. Set once by its owner.
  void SetAddressChangeHandler(std::function<void()> handler) { address_handler_ = std::move(handler); }

  // Excludes the images `device_paths` (NT device paths, see
  // ResolveSplitTunnelApps). `tunnel_luid` 0 is a connection being prepared:
  // a documentation address stands for the tunnel, as for an adapter without
  // an address. Loads and initializes the driver first when this process does
  // not hold it yet.
  bool Engage(const std::vector<std::wstring>& device_paths, std::uint64_t tunnel_luid, bool ipv6_allowed) {
    error_.clear();
    if (device_paths.empty()) return Release();
    if (zombie_) {
      error_ = "split_tunnel_driver_restart_required";
      return false;
    }
    if (!held_ && !Acquire()) {
      ReleaseAfterFailure();
      return false;
    }
    if (device_paths != configured_) {
      // The driver keeps an inherited exclusion whose parent has exited
      // through a new configuration (ioctl.cpp UpdateTargetSplitSetting):
      // the children a removed application left behind would stay outside
      // the tunnel. Clearing first ends every exclusion; the new
      // configuration then engages again from the registered processes.
      const bool removed = std::any_of(configured_.begin(), configured_.end(), [&](const std::wstring& path) {
        return std::find(device_paths.begin(), device_paths.end(), path) == device_paths.end();
      });
      if (removed) {
        if (!io_->Control(split_tunnel_driver::kClearConfiguration, nullptr, 0, nullptr, 0)) {
          error_ = "split_tunnel_driver_configuration_failed";
          ReleaseAfterFailure();
          return false;
        }
        configured_.clear();
      }
      const auto configuration = split_tunnel_driver::EncodeConfiguration(device_paths);
      if (configuration.empty() ||
          !io_->Control(split_tunnel_driver::kSetConfiguration, configuration.data(),
                        static_cast<DWORD>(configuration.size()), nullptr, 0)) {
        error_ = "split_tunnel_driver_configuration_failed";
        ReleaseAfterFailure();
        return false;
      }
      configured_ = device_paths;
    }
    tunnel_luid_ = tunnel_luid;
    ipv6_allowed_ = ipv6_allowed;
    // Subscribe before reading the addresses so a change during setup is
    // observed too. Retry once, then release the exclusions on failure.
    if (!watching_) {
      const auto changed = [this] { if (address_handler_) address_handler_(); };
      if (!io_->Watch(changed) && !io_->Watch(changed)) {
        error_ = "split_tunnel_driver_watch_failed";
        ReleaseAfterFailure();
        return false;
      }
      watching_ = true;
    }
    if (!RegisterAddresses(true)) {
      ReleaseAfterFailure();
      return false;
    }
    return true;
  }

  // The physical network changed: registers the current addresses again.
  bool Refresh() {
    if (!held_) return true;
    error_.clear();
    if (RegisterAddresses(false)) return true;
    ReleaseAfterFailure();
    return false;
  }

  // Resets the driver, closes it and unloads it. False when the reset
  // failed: the driver then stays loaded with its filters until Windows
  // restarts (unloading it would bug-check), and the sublayer stays in use.
  bool Release() {
    if (watching_) {
      io_->Watch({});
      watching_ = false;
    }
    if (!held_) return !zombie_;
    held_ = false;
    engaged_ = false;
    configured_.clear();
    registered_ = {};
    // A driver found as a zombie while it was acquired is not reset again.
    const bool was_zombie = zombie_;
    const bool reset = !was_zombie && Reset();
    io_->Close();
    if (!reset) {
      zombie_ = true;
      error_ = "split_tunnel_driver_restart_required";
      if (!was_zombie) io_->MarkRestartRequired();
      return false;
    }
    if (!io_->Unload()) error_ = "split_tunnel_driver_unload_failed";
    return true;
  }

  // Before a policy is restored from persistent storage: a driver of ours
  // left engaged by a previous process still holds filters in the sublayer.
  bool ReleaseOrphan() {
    if (held_) return true;
    orphan_held_ = false;
    switch (io_->UnloadOrphan()) {
      case SplitTunnelDriverIo::Orphan::none:
      case SplitTunnelDriverIo::Orphan::released:
        return true;
      case SplitTunnelDriverIo::Orphan::held:
        // Still open elsewhere (another administrator process, or a request
        // abandoned in the driver): its filters may stay in the sublayer.
        orphan_held_ = true;
        error_ = "split_tunnel_driver_unload_failed";
        return false;
      case SplitTunnelDriverIo::Orphan::restart_required:
        break;
    }
    zombie_ = true;
    error_ = "split_tunnel_driver_restart_required";
    return false;
  }

  bool held() const { return held_; }
  bool engaged() const { return engaged_; }
  bool restart_required() const { return zombie_; }
  // The driver may hold filters in FuzeVPN's sublayer: removing the policy
  // must then keep the sublayer instead of failing on FWP_E_IN_USE.
  bool sublayer_in_use() const { return zombie_ || orphan_held_; }
  // A stable code, never a path. The qualification probe prints it; only the
  // fact that the exclusion failed reaches the connect reply.
  const std::string& error() const { return error_; }
  const split_tunnel_driver::IpAddresses& registered() const { return registered_; }

 private:
  bool Acquire() {
    if (!io_->Load(&error_)) {
      // A reset failed earlier in this Windows session: the driver may still
      // hold filters in the sublayer.
      if (error_ == "split_tunnel_driver_restart_required") zombie_ = true;
      return false;
    }
    if (!io_->Open(&error_)) return false;
    held_ = true;
    orphan_held_ = false;
    // A driver left initialized by an earlier FuzeVPN process, which the
    // service owns as well, starts over.
    split_tunnel_driver::State state{};
    if (!QueryState(&state)) {
      error_ = "split_tunnel_driver_protocol_failed";
      return false;
    }
    if (state != split_tunnel_driver::State::started && !Reset()) {
      zombie_ = true;
      io_->MarkRestartRequired();
      error_ = "split_tunnel_driver_restart_required";
      return false;
    }
    const auto& sublayer = sublayer_;
    const split_tunnel_driver::SublayerGuids guids{sublayer, sublayer};
    std::vector<split_tunnel_driver::ProcessRecord> processes;
    if (!io_->Control(split_tunnel_driver::kInitialize, &guids, sizeof(guids), nullptr, 0)) {
      error_ = "split_tunnel_driver_initialize_failed";
      return false;
    }
    if (!io_->Processes(&processes)) {
      error_ = "split_tunnel_driver_processes_failed";
      return false;
    }
    const auto buffer = split_tunnel_driver::EncodeProcesses(std::move(processes));
    if (buffer.empty() || !io_->Control(split_tunnel_driver::kRegisterProcesses, buffer.data(),
                                        static_cast<DWORD>(buffer.size()), nullptr, 0)) {
      error_ = "split_tunnel_driver_processes_failed";
      return false;
    }
    configured_.clear();
    registered_ = {};
    return true;
  }

  bool QueryState(split_tunnel_driver::State* state) {
    std::uint64_t value = 0;
    if (!io_->Control(split_tunnel_driver::kGetState, nullptr, 0, &value, sizeof(value))) return false;
    *state = static_cast<split_tunnel_driver::State>(value);
    return true;
  }

  bool Reset() {
    split_tunnel_driver::State state{};
    if (QueryState(&state) && state == split_tunnel_driver::State::started) return true;
    if (state == split_tunnel_driver::State::zombie) return false;
    if (!io_->Control(split_tunnel_driver::kReset, nullptr, 0, nullptr, 0)) return false;
    return QueryState(&state) && state == split_tunnel_driver::State::started;
  }

  bool RegisterAddresses(bool force) {
    split_tunnel_driver::IpAddresses tunnel, internet;
    if (tunnel_luid_ != 0) io_->TunnelAddresses(tunnel_luid_, &tunnel);
    // The adapter can outlive its addresses, when a connection drops. Without
    // one the driver would let go of the excluded applications, and FuzeVPN's
    // own filters would block them.
    if (split_tunnel_driver::IsZeroAddress(tunnel.tunnel_ipv4) &&
        (!ipv6_allowed_ || split_tunnel_driver::IsZeroAddress(tunnel.tunnel_ipv6)))
      tunnel.tunnel_ipv4 = split_tunnel_driver::kPreparedTunnelIpv4;
    io_->InternetAddresses(tunnel_luid_, &internet);
    const auto addresses = split_tunnel_driver::ComposeIpAddresses(tunnel, internet, ipv6_allowed_);
    if (!force && addresses == registered_) return true;
    if (!io_->Control(split_tunnel_driver::kRegisterIpAddresses, &addresses, sizeof(addresses), nullptr, 0)) {
      error_ = "split_tunnel_driver_addresses_failed";
      return false;
    }
    split_tunnel_driver::State state{};
    if (!QueryState(&state) || (state != split_tunnel_driver::State::ready &&
                               state != split_tunnel_driver::State::engaged)) {
      error_ = "split_tunnel_driver_protocol_failed";
      return false;
    }
    // A ready driver without an address remains subscribed for recovery.
    engaged_ = state == split_tunnel_driver::State::engaged &&
               split_tunnel_driver::TunnelActive(addresses);
    registered_ = addresses;
    return true;
  }

  void ReleaseAfterFailure() {
    const auto error = error_;
    if (held_) Release();
    else if (watching_) {
      io_->Watch({});
      watching_ = false;
    }
    if (!error.empty()) error_ = error;
  }

 public:
  // FuzeVPN's sublayer (network_protection_persistence.h kSublayer), passed
  // for both the baseline and the DNS filters of the driver.
  void SetSublayer(const GUID& sublayer) { sublayer_ = sublayer; }

 private:
  std::unique_ptr<SplitTunnelDriverIo> io_;
  std::function<void()> address_handler_;
  GUID sublayer_{};
  std::vector<std::wstring> configured_;
  split_tunnel_driver::IpAddresses registered_{};
  std::uint64_t tunnel_luid_ = 0;
  bool ipv6_allowed_ = true;
  bool held_ = false;
  bool zombie_ = false;
  bool orphan_held_ = false;
  bool watching_ = false;
  bool engaged_ = false;
  std::string error_;
};

// The process-wide controller network_protection.cpp drives
// (split_tunnel_driver.cpp; the network filter test supplies its own).
SplitTunnelDriver& SplitTunnelDriverForNetworkProtection();

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_DRIVER_H_
