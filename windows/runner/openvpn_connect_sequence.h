// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OPENVPN_CONNECT_SEQUENCE_H_
#define RUNNER_OPENVPN_CONNECT_SEQUENCE_H_

// The fail-closed order of an OpenVPN connection attempt and of an explicit
// disconnect. openvpn_core_module.cpp runs these functions with the real
// engine (ConnectLocked, Client::event, Client::Wait, OpenVpnCoreDisconnect);
// the native openvpn_safety test runs the same code, including the binding of
// each step to the machine operations, with doubles
// (windows/tests/openvpn_connect_sequence_test.h). That test also pins, from
// the source text, that openvpn_core_module.cpp reaches the network
// protection and the driver only through its CoreProtectionMachine.
//
// Rules enforced here:
// - nothing reaches the driver, the previous tunnel's teardown or the
//   transport before the attempt's network protection is prepared;
// - a failed, timed-out or cancelled attempt is stopped but never releases
//   that protection: only the explicit disconnect does, and only after the
//   engine and its cleanup have completely stopped;
// - CONNECTED counts only once the protection is promoted onto the adapter
//   the engine reported, and if the tunnel survives that promotion.

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <utility>

namespace fuzevpn {

// Engine requirements of RunOpenVpnConnectAttempt:
//   void Fail(const char* code);            records the user-visible failure
//   bool PrepareProfile();                  profile and local identity checks
//                                           (records its own failure code)
//   bool PrepareProtection();               the attempt's blocking policy
//   bool EnsureDriver();
//   bool DriverRestartRequired();
//   bool StopPrevious();                    full stop of the previous session
//                                           (records its own failure)
//   bool Cancelled();                       the user cancelled the request
//   bool StartAttempt();                    configuration accepted, worker started
//   bool WaitConnected(bool* cancelled);
//   bool TunnelAnswers(bool* cancelled);    false when the promoted protection
//                                           cut what carried the tunnel
//   bool WorkerFailed();
//   std::string AttemptFailure(bool worker_exception);
//                                           diagnostic written; failure code
//   bool StopAttempt();                     full stop (records its own failure)
//   bool CommitIdentity();                  pending identity made active
//   void RecordIdentityFailure();
//   void Commit();                          reconnect cache, success diagnostic
template <typename Engine>
bool RunOpenVpnConnectAttempt(Engine& engine) {
  engine.Fail("openvpn_connection_failed");
  if (!engine.PrepareProfile()) return false;
  // Repeated inside the privileged engine so that reconnects and older callers
  // cannot reach driver setup, tunnel teardown or transport startup without a
  // matching prepared policy. Later failures deliberately retain it until an
  // explicit disconnect.
  if (!engine.PrepareProtection()) {
    engine.Fail("network_protection_failed");
    return false;
  }
  if (!engine.EnsureDriver()) {
    engine.Fail(engine.DriverRestartRequired() ? "openvpn_driver_restart_required"
                                               : "openvpn_adapter_failed");
    return false;
  }
  if (!engine.StopPrevious()) return false;
  // Preparing the driver and stopping the previous session can take a while.
  if (engine.Cancelled()) {
    engine.Fail("connection_cancelled");
    return false;
  }
  if (!engine.StartAttempt()) {
    engine.Fail("openvpn_profile_rejected");
    return false;
  }
  bool cancelled = false;
  if (!engine.WaitConnected(&cancelled)) {
    const bool worker_exception = engine.WorkerFailed();
    if (worker_exception) engine.Fail("openvpn_connection_failed");
    const std::string failure = engine.AttemptFailure(worker_exception);
    // The worker is stopped; the prepared protection is retained until the
    // explicit disconnect, cancelled or not.
    if (!engine.StopAttempt()) return false;
    engine.Fail(cancelled ? "connection_cancelled" : failure.c_str());
    return false;
  }
  if (!engine.TunnelAnswers(&cancelled)) {
    const bool worker_exception = engine.WorkerFailed();
    const char* const failure = worker_exception ? "openvpn_connection_failed" : "openvpn_no_server_response";
    engine.Fail(failure);
    (void)engine.AttemptFailure(worker_exception);
    if (!engine.StopAttempt()) return false;
    // Back to the policy of a failed attempt: the promoted one would confine
    // the traffic to the adapter that was just closed.
    if (!engine.PrepareProtection()) {
      engine.Fail("network_protection_failed");
      return false;
    }
    engine.Fail(cancelled ? "connection_cancelled" : failure);
    return false;
  }
  if (!engine.CommitIdentity()) {
    engine.RecordIdentityFailure();
    if (!engine.StopAttempt()) return false;
    engine.Fail("openvpn_local_identity_failed");
    return false;
  }
  engine.Commit();
  return true;
}

// ConnectLocked's engine, split along what changes the machine.
//
// Machine: the only operations of an attempt (or of the explicit disconnect)
// that touch the network protection, the DCO driver or the engine's
// lifetime. openvpn_core_module.cpp binds them, one line each, to
// PrepareNetworkProtection, PromoteNetworkProtection, the release of the
// policy, EnsureBundledOpenVpnDcoDriver, OpenVpnDcoDriverRestartRequired and
// Stop(); the native test binds them to a recording double.
//   bool PrepareProtection();
//   bool PromoteProtection(std::uint64_t interface_luid);
//   bool ReleaseProtection();
//   bool EnsureDriver();
//   bool DriverRestartRequired();
//   ... DriverFailure();        why EnsureDriver() failed
//   bool StopEngine();          full stop of the engine and its cleanup
//                               (records its own failure)
//
// Core: the engine-specific steps (profile, OpenVPN 3 client, diagnostics,
// identity). None of them may change the machine's network state.
//   void Fail(const char* code);
//   bool PrepareProfile();      records its own failure code
//   void EraseRemoteMaterial(); wipes the canonical remote key material
//   void BuildProfile();        profile text; wipes the remote material
//   void RecordDriverFailure(...);  takes what DriverFailure() returned
//   bool Cancelled();
//   bool StartAttempt();        configuration accepted, worker started
//   bool WaitConnected(bool* cancelled);
//   bool TunnelAnswers(bool* cancelled);
//   bool WorkerFailed();
//   std::string AttemptFailure(bool worker_exception);
//   bool CommitIdentity();
//   void RecordIdentityFailure();
//   void Commit();
//
// OpenVpnAttemptBinding is the Engine of RunOpenVpnConnectAttempt. It decides
// which Machine operation each step uses; in particular a failed, timed-out or
// cancelled attempt only stops the engine, and nothing in an attempt ever
// calls ReleaseProtection.
template <typename Core, typename Machine>
class OpenVpnAttemptBinding {
 public:
  OpenVpnAttemptBinding(Core& core, Machine& machine) : core_(core), machine_(machine) {}

  void Fail(const char* code) { core_.Fail(code); }
  bool PrepareProfile() { return core_.PrepareProfile(); }
  bool PrepareProtection() {
    if (machine_.PrepareProtection()) return true;
    core_.EraseRemoteMaterial();
    return false;
  }
  bool EnsureDriver() {
    if (machine_.EnsureDriver()) return true;
    core_.EraseRemoteMaterial();
    core_.RecordDriverFailure(machine_.DriverFailure());
    return false;
  }
  bool DriverRestartRequired() { return machine_.DriverRestartRequired(); }
  // The profile is built only once the driver is ready, then the previous
  // session is stopped completely before anything new starts.
  bool StopPrevious() {
    core_.BuildProfile();
    return machine_.StopEngine();
  }
  bool Cancelled() { return core_.Cancelled(); }
  bool StartAttempt() { return core_.StartAttempt(); }
  bool WaitConnected(bool* cancelled) { return core_.WaitConnected(cancelled); }
  bool TunnelAnswers(bool* cancelled) { return core_.TunnelAnswers(cancelled); }
  bool WorkerFailed() { return core_.WorkerFailed(); }
  std::string AttemptFailure(bool worker_exception) { return core_.AttemptFailure(worker_exception); }
  bool StopAttempt() { return machine_.StopEngine(); }
  bool CommitIdentity() { return core_.CommitIdentity(); }
  void RecordIdentityFailure() { core_.RecordIdentityFailure(); }
  void Commit() { core_.Commit(); }

 private:
  Core& core_;
  Machine& machine_;
};

template <typename Core, typename Machine>
bool RunOpenVpnConnect(Core& core, Machine& machine) {
  OpenVpnAttemptBinding<Core, Machine> engine(core, machine);
  return RunOpenVpnConnectAttempt(engine);
}

// Client::event for CONNECTED: the connection counts only once the protection
// is promoted onto the engine's own adapter (interface LUID from the typed
// CONNECTED event). Otherwise the attempt fails and is stopped, and the
// prepared policy keeps blocking.
template <typename Promote, typename Fail, typename Stop>
bool AcceptOpenVpnConnected(std::uint64_t interface_luid, Promote&& promote, Fail&& fail,
                            Stop&& stop) {
  const bool ready = interface_luid != 0 && promote(interface_luid);
  if (!ready) {
    fail("network_protection_failed");
    stop();
  }
  return ready;
}

// Client::Wait: waits up to `timeout` for the attempt to settle. A user
// cancellation (connect_cancellation.h) ends the wait early with *cancelled
// set; the caller then stops the attempt like a timeout, keeping the prepared
// policy. `lock` holds the mutex `condition` is notified under.
template <typename Settled, typename Connected, typename CancelRequested>
bool WaitForOpenVpnAttempt(std::unique_lock<std::mutex>& lock, std::condition_variable& condition,
                           std::chrono::steady_clock::duration timeout, Settled settled,
                           Connected connected, CancelRequested cancel_requested,
                           bool* cancelled) {
  if (cancelled) *cancelled = false;
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (!settled()) {
    if (cancel_requested()) {
      if (cancelled) *cancelled = true;
      return false;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    const auto slice = (std::min)(std::chrono::steady_clock::duration(deadline - now),
                                  std::chrono::steady_clock::duration(std::chrono::milliseconds(100)));
    condition.wait_for(lock, slice, settled);
  }
  return connected();
}

// Whether a connected tunnel still carries traffic. Only bytes that leave while
// none comes back until `timeout` prove that it does not: counters that cannot
// be read or do not move keep the connection. `solicit` gives the tunnel
// something to carry; `wait` ends early, with false, on a user cancellation.
template <typename Solicit, typename Read, typename Connected, typename Wait>
bool OpenVpnTunnelAnswers(std::chrono::milliseconds timeout, Solicit solicit, Read read,
                          Connected connected, Wait wait) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  std::uint64_t first_received = 0, first_sent = 0;
  bool read_once = false;
  for (unsigned turn = 0;; ++turn) {
    std::uint64_t received = 0, sent = 0;
    bool unanswered = false;
    if (read(&received, &sent)) {
      if (!std::exchange(read_once, true)) {
        first_received = received;
        first_sent = sent;
      }
      if (received > first_received) return true;
      unanswered = sent > first_sent;
    }
    if (!connected()) return false;
    if (std::chrono::steady_clock::now() >= deadline) return !unanswered;
    if (turn % 5 == 0) solicit();
    if (!wait(100)) return false;
  }
}

// OpenVpnCoreDisconnect: the policy is released only after the engine and its
// cleanup have completely stopped. A stop that fails or times out keeps it.
template <typename Stop, typename Release, typename Fail>
bool RunOpenVpnDisconnect(Stop&& stop, Release&& release, Fail&& fail) {
  if (!stop()) return false;
  if (!release()) {
    fail("network_protection_failed");
    return false;
  }
  return true;
}

// The explicit disconnect with the same Machine binding as the attempt.
template <typename Machine, typename Fail>
bool RunOpenVpnMachineDisconnect(Machine& machine, Fail&& fail) {
  return RunOpenVpnDisconnect([&machine] { return machine.StopEngine(); },
                              [&machine] { return machine.ReleaseProtection(); },
                              std::forward<Fail>(fail));
}

}  // namespace fuzevpn

#endif  // RUNNER_OPENVPN_CONNECT_SEQUENCE_H_
