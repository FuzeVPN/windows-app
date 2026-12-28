// SPDX-License-Identifier: MPL-2.0
#pragma once
// Runs the OpenVPN connection sequence of openvpn_core_module.cpp
// (fuzevpn::RunOpenVpnConnect, used by ConnectLocked: the fail-closed order
// and the binding of every step to a Machine operation; with the CONNECTED
// gate of Client::event, the wait of Client::Wait and the explicit
// disconnect) against a recording double of the Machine (network protection,
// DCO driver, engine stop) and of the engine-specific Core. The Core double
// settles the attempt from its own thread through the real
// OpenVpnConnectionState, the real promotion gate and the real cancellation
// token, as the OpenVPN 3 worker does.
//
// The Machine double can release the protection, so "the policy is kept"
// assertions fail if the binding ever releases it on an attempt path. A
// source contract then pins that openvpn_core_module.cpp makes those calls
// only through its CoreProtectionMachine, one call per member, and that the
// Core (CoreConnectAttempt) makes none of them.
#include "connect_cancellation.h"
#include "openvpn_connect_sequence.h"
#include "openvpn_connection_state.h"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace openvpn_connect_sequence_test {

// open: nothing installed (released). blocking: the policy the interface
// armed before the request (kill switch / prepared). prepared: armed again by
// the engine. promoted: bound to the tunnel adapter.
enum class Protection { open, blocking, prepared, promoted };
enum class Outcome { connected, timeout, cancelled, engine_error, worker_exception,
                     promotion_fails, no_adapter };

using Calls = std::vector<std::string>;

// Double of CoreProtectionMachine.
class FakeMachine {
 public:
  FakeMachine(Calls& calls, std::function<void(const char*)> fail)
      : calls_(calls), fail_(std::move(fail)) {}

  // Script.
  bool prepare_ok = true, promote_ok = true, release_ok = true, driver_ok = true,
       restart_required = false;
  // Failure Stop() records for the n-th StopEngine call; nullptr: complete stop.
  std::vector<const char*> stop_failures;

  // Observations.
  Protection protection = Protection::blocking;
  std::uint64_t promoted_luid = 0;
  int prepares = 0, promotes = 0, releases = 0, stops = 0, drivers = 0;
  std::vector<Protection> protection_at_stop;

  bool PrepareProtection() {
    calls_.push_back("prepare");
    ++prepares;
    if (!prepare_ok) return false;  // the earlier state stays as it was
    protection = Protection::prepared;
    return true;
  }
  bool PromoteProtection(std::uint64_t luid) {
    calls_.push_back("promote");
    ++promotes;
    if (!promote_ok) return false;
    protection = Protection::promoted;
    promoted_luid = luid;
    return true;
  }
  bool ReleaseProtection() {
    calls_.push_back("release");
    ++releases;
    if (!release_ok) return false;
    protection = Protection::open;
    return true;
  }
  bool EnsureDriver() {
    calls_.push_back("driver");
    ++drivers;
    return driver_ok;
  }
  bool DriverRestartRequired() { return restart_required; }
  const char* DriverFailure() { return "scripted refusal"; }
  bool StopEngine() {
    calls_.push_back("stop_engine");
    protection_at_stop.push_back(protection);
    const std::size_t index = static_cast<std::size_t>(stops++);
    const char* failure = index < stop_failures.size() ? stop_failures[index] : nullptr;
    if (failure) fail_(failure);
    return !failure;
  }

 private:
  Calls& calls_;
  std::function<void(const char*)> fail_;
};

// Double of CoreConnectAttempt (profile, OpenVPN 3 client, diagnostics).
class FakeCore {
 public:
  FakeCore() : machine(calls, [this](const char* code) { Fail(code); }) {}

  // Script.
  const char* profile_failure = nullptr;
  bool start_ok = true, commit_identity_ok = true, cancelled_early = false;
  bool tunnel_answers = true, cancelled_while_asked = false;
  Outcome outcome = Outcome::connected;
  std::uint64_t adapter_luid = 0x0006000000000042ULL;
  const char* classified = "openvpn_handshake_failed";  // AttemptFailure classification
  std::chrono::milliseconds wait_timeout{300};

  // Observations.
  Calls calls;
  std::string failure;
  bool worker_exception_reported = false, engine_stop_requested = false;
  std::chrono::steady_clock::duration waited{};
  FakeMachine machine;

  void Fail(const char* code) {
    failure = code;
    calls.push_back(std::string("fail:") + code);
  }
  bool PrepareProfile() {
    calls.push_back("profile");
    if (profile_failure) Fail(profile_failure);
    return !profile_failure;
  }
  void EraseRemoteMaterial() { calls.push_back("erase_remote"); }
  void BuildProfile() { calls.push_back("build_profile"); }
  void RecordDriverFailure(const char* cause) { calls.push_back(std::string("driver_diagnostic:") + cause); }
  bool Cancelled() { return cancelled_early; }
  bool StartAttempt() {
    calls.push_back("start");
    return start_ok;
  }
  bool WaitConnected(bool* cancelled) {
    calls.push_back("wait");
    std::mutex mutex;
    std::condition_variable condition;
    fuzevpn::OpenVpnConnectionState state;
    bool worker_failed = false;
    auto& token = fuzevpn_cancel::ConnectCancellation::Instance();
    token.Begin();
    std::thread worker([&] {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      switch (outcome) {
        case Outcome::connected:
        case Outcome::promotion_fails:
        case Outcome::no_adapter: {
          // Client::event: promotion first, outside the state lock, through
          // the Machine like CoreProtectionMachine{&protection_}.
          if (outcome == Outcome::promotion_fails) machine.promote_ok = false;
          const bool ready = fuzevpn::AcceptOpenVpnConnected(
              outcome == Outcome::no_adapter ? 0 : adapter_luid,
              [&](std::uint64_t luid) { return machine.PromoteProtection(luid); },
              [&](const char* code) { Fail(code); }, [&] { engine_stop_requested = true; });
          std::lock_guard<std::mutex> lock(mutex);
          state.Event("CONNECTED", false, false, ready);
          break;
        }
        case Outcome::engine_error: {
          std::lock_guard<std::mutex> lock(mutex);
          state.Event("TLS_ERROR", true, true);
          break;
        }
        case Outcome::worker_exception: {
          std::lock_guard<std::mutex> lock(mutex);
          worker_failed = true;  // OpenVpnWorkerCompletion after a Core exception
          break;
        }
        case Outcome::cancelled:
          token.Request();  // the broker's cancellation channel
          return;
        case Outcome::timeout:
          return;
      }
      condition.notify_all();
    });
    const auto started = std::chrono::steady_clock::now();
    bool connected = false;
    {
      std::unique_lock<std::mutex> lock(mutex);
      connected = fuzevpn::WaitForOpenVpnAttempt(lock, condition, wait_timeout,
          [&] { return state.connected || state.terminal || worker_failed; },
          [&] { return state.connected && !worker_failed; },
          [] { return fuzevpn_cancel::ConnectCancellationRequested(); }, cancelled);
    }
    waited = std::chrono::steady_clock::now() - started;
    worker.join();
    token.End();
    worker_failed_ = worker_failed;
    return connected;
  }
  bool TunnelAnswers(bool* cancelled) {
    calls.push_back("answers");
    *cancelled = cancelled_while_asked;
    return tunnel_answers;
  }
  bool WorkerFailed() { return worker_failed_; }
  std::string AttemptFailure(bool worker_exception) {
    calls.push_back("diagnostic");
    worker_exception_reported = worker_exception;
    const std::string progress = failure;
    return !worker_exception && classified ? std::string(classified) : progress;
  }
  bool CommitIdentity() {
    calls.push_back("commit_identity");
    return commit_identity_ok;
  }
  void RecordIdentityFailure() { calls.push_back("identity_diagnostic"); }
  void Commit() { calls.push_back("commit"); }

  bool Called(const char* name) const {
    for (const auto& call : calls) if (call == name) return true;
    return false;
  }
  bool Connect() { return fuzevpn::RunOpenVpnConnect(*this, machine); }

 private:
  bool worker_failed_ = false;
};

inline void Check(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

// No release, and the expected protection state.
inline bool KeptBlocking(const FakeMachine& machine, Protection expected) {
  return machine.protection == expected && machine.releases == 0;
}

inline void ConnectAttempts() {
  {  // Protection preparation failure: nothing else runs and the earlier policy keeps blocking.
    FakeCore core;
    core.machine.prepare_ok = false;
    Check(!core.Connect() && core.failure == "network_protection_failed",
        "a failed protection preparation fails the attempt as network_protection_failed");
    Check(core.calls == Calls{"fail:openvpn_connection_failed", "profile", "prepare", "erase_remote",
                              "fail:network_protection_failed"},
        "without prepared protection neither the driver, the previous tunnel's stop nor the transport runs");
    Check(KeptBlocking(core.machine, Protection::blocking) && core.machine.stops == 0,
        "a failed protection preparation never releases the policy that already blocks");
  }
  {  // A rejected profile or identity changes nothing on the machine.
    for (const char* rejected : {"openvpn_profile_rejected", "openvpn_local_identity_failed"}) {
      FakeCore core;
      core.profile_failure = rejected;
      Check(!core.Connect() && core.failure == rejected && core.calls.size() == 3 &&
          core.machine.prepares == 0 && core.machine.stops == 0 &&
          KeptBlocking(core.machine, Protection::blocking),
          "a rejected profile or identity stops before any machine change");
    }
  }
  {  // Driver failures keep the prepared policy and never touch the previous session.
    for (const bool restart : {false, true}) {
      FakeCore core;
      core.machine.driver_ok = false;
      core.machine.restart_required = restart;
      Check(!core.Connect() &&
          core.failure == (restart ? "openvpn_driver_restart_required" : "openvpn_adapter_failed") &&
          core.Called("erase_remote") && !core.Called("build_profile") && core.machine.stops == 0 &&
          !core.Called("start") && KeptBlocking(core.machine, Protection::prepared),
          "a driver failure keeps the prepared policy and reports the restart case");
      Check(core.Called("driver_diagnostic:scripted refusal"),
          "AUDIT8516-335 a driver failure is recorded with its cause");
    }
  }
  {  // The previous session cannot be stopped, or the configuration is refused.
    FakeCore core;
    core.machine.stop_failures = {"openvpn_cleanup_failed"};
    Check(!core.Connect() && core.failure == "openvpn_cleanup_failed" && !core.Called("start") &&
        KeptBlocking(core.machine, Protection::prepared),
        "an incomplete stop of the previous session keeps its failure and the prepared policy");
    Check(core.calls == Calls{"fail:openvpn_connection_failed", "profile", "prepare", "driver",
                              "build_profile", "stop_engine", "fail:openvpn_cleanup_failed"} &&
        core.machine.protection_at_stop == std::vector<Protection>{Protection::prepared},
        "the profile is built after the driver and the previous session is stopped under the prepared policy");
    FakeCore refused;
    refused.start_ok = false;
    Check(!refused.Connect() && refused.failure == "openvpn_profile_rejected" && !refused.Called("wait") &&
        refused.machine.stops == 1 && KeptBlocking(refused.machine, Protection::prepared),
        "a configuration Core refuses never starts the transport");
  }
  {  // Cancelled before the engine starts.
    FakeCore core;
    core.cancelled_early = true;
    Check(!core.Connect() && core.failure == "connection_cancelled" && !core.Called("start") &&
        core.machine.stops == 1 && KeptBlocking(core.machine, Protection::prepared),
        "AUDIT151-28 a request cancelled during the preparation starts no engine and keeps the prepared policy");
  }
  {  // Cancellation ends the wait early, stops the attempt and keeps the policy.
    FakeCore core;
    core.outcome = Outcome::cancelled;
    core.wait_timeout = std::chrono::milliseconds(10000);
    Check(!core.Connect() && core.failure == "connection_cancelled",
        "a cancelled attempt reports connection_cancelled");
    Check(core.waited < std::chrono::seconds(5), "cancellation interrupts the connection wait");
    Check(core.machine.stops == 2 && !core.Called("commit") &&
        KeptBlocking(core.machine, Protection::prepared) && core.machine.promotes == 0,
        "a cancelled attempt is stopped and keeps the prepared policy until the explicit disconnect");
    Check(!fuzevpn_cancel::ConnectCancellationRequested(), "the cancellation token is cleared");
  }
  {  // Connection failures: stopped, classified, protection kept.
    struct Case { Outcome outcome; const char* expected; bool worker_exception; };
    for (const auto& item : {Case{Outcome::timeout, "openvpn_handshake_failed", false},
                             Case{Outcome::engine_error, "openvpn_handshake_failed", false},
                             Case{Outcome::worker_exception, "openvpn_connection_failed", true}}) {
      FakeCore core;
      core.outcome = item.outcome;
      Check(!core.Connect() && core.failure == item.expected &&
          core.worker_exception_reported == item.worker_exception,
          "a failed connection reports its classified cause (Core exceptions stay generic)");
      Check(core.Called("diagnostic") && core.machine.stops == 2 && !core.Called("commit") &&
          KeptBlocking(core.machine, Protection::prepared),
          "a failed connection is stopped and keeps the prepared policy");
    }
    FakeCore core;
    core.outcome = Outcome::timeout;
    core.machine.stop_failures = {nullptr, "openvpn_stop_timeout"};
    Check(!core.Connect() && core.failure == "openvpn_stop_timeout" &&
        KeptBlocking(core.machine, Protection::prepared),
        "an attempt that cannot be stopped keeps the stop failure and the policy");
  }
  {  // CONNECTED without promotion onto the engine's adapter is a failure.
    for (const auto outcome : {Outcome::promotion_fails, Outcome::no_adapter}) {
      FakeCore core;
      core.outcome = outcome;
      core.classified = nullptr;
      Check(!core.Connect() && core.failure == "network_protection_failed" &&
          core.engine_stop_requested && core.machine.stops == 2 && !core.Called("commit"),
          "CONNECTED is refused and the attempt stopped when the policy cannot follow the tunnel");
      Check(KeptBlocking(core.machine, Protection::prepared) &&
          core.machine.promotes == (outcome == Outcome::no_adapter ? 0 : 1),
          "without the engine's adapter nothing is promoted and the prepared policy keeps blocking");
    }
  }
  {  // Success promotes the protection onto the engine's adapter; the disconnect releases it.
    FakeCore core;
    Check(core.Connect(), "a connected and promoted attempt succeeds");
    Check(core.calls == Calls{"fail:openvpn_connection_failed", "profile", "prepare", "driver",
                              "build_profile", "stop_engine", "start", "wait", "promote",
                              "answers", "commit_identity", "commit"},
        "protection is prepared before the driver, the previous tunnel's stop and the transport");
    Check(core.machine.protection == Protection::promoted &&
        core.machine.promoted_luid == core.adapter_luid && core.machine.promotes == 1 &&
        core.machine.releases == 0 && !core.engine_stop_requested,
        "success promotes the policy onto the adapter the engine reported");
    Check(fuzevpn::RunOpenVpnMachineDisconnect(core.machine, [&](const char* code) { core.Fail(code); }) &&
        core.machine.releases == 1 && core.machine.protection == Protection::open &&
        core.machine.stops == 2 && core.machine.protection_at_stop.back() == Protection::promoted,
        "the explicit disconnect stops the engine under the policy, then releases it (the double sees releases)");
  }
  {  // The promoted protection cut what carried the tunnel.
    for (const bool cancelled : {false, true}) {
      FakeCore core;
      core.tunnel_answers = false;
      core.cancelled_while_asked = cancelled;
      Check(!core.Connect() &&
          core.failure == (cancelled ? "connection_cancelled" : "openvpn_no_server_response") &&
          core.Called("diagnostic") && !core.Called("commit_identity") && core.machine.stops == 2 &&
          core.machine.protection_at_stop.back() == Protection::promoted &&
          KeptBlocking(core.machine, Protection::prepared),
          "AUDIT8516-283 a tunnel that no longer answers is stopped, then its attempt keeps the prepared policy");
    }
    FakeCore unstopped;
    unstopped.tunnel_answers = false;
    unstopped.machine.stop_failures = {nullptr, "openvpn_stop_timeout"};
    Check(!unstopped.Connect() && unstopped.failure == "openvpn_stop_timeout" &&
        KeptBlocking(unstopped.machine, Protection::promoted),
        "AUDIT8516-283 a silent tunnel that cannot be stopped keeps its confinement");
  }
  {  // What proves that a tunnel carries nothing.
    using Counters = std::pair<std::uint64_t, std::uint64_t>;  // received, sent
    int questions = 0;
    const auto answers = [&questions](std::vector<std::optional<Counters>> readings, bool connected = true,
                                      bool cancelled = false) {
      std::size_t next = 0;
      questions = 0;
      return fuzevpn::OpenVpnTunnelAnswers(std::chrono::milliseconds(100), [&] { ++questions; },
          [&](std::uint64_t* received, std::uint64_t* sent) {
            const auto& reading = readings[(std::min)(next++, readings.size() - 1)];
            if (reading) std::tie(*received, *sent) = *reading;
            return reading.has_value();
          },
          [&] { return connected; },
          [&](unsigned) { std::this_thread::sleep_for(std::chrono::milliseconds(20)); return !cancelled; });
    };
    Check(!answers({Counters{900, 40}, Counters{900, 80}}) && questions > 0,
        "AUDIT8516-283 bytes that leave without any answer prove that the tunnel is cut");
    Check(answers({Counters{900, 40}, Counters{900, 80}, Counters{901, 80}}),
        "AUDIT8516-283 one byte received since the promotion is enough");
    Check(answers({Counters{900, 40}}) && answers({std::nullopt}),
        "AUDIT8516-283 still or unreadable counters prove nothing");
    Check(answers({Counters{900, 40}, Counters{900, 80}, std::nullopt}),
        "AUDIT8516-283 counters that can no longer be read prove nothing");
    Check(answers({std::nullopt, Counters{900, 40}}),
        "AUDIT8516-283 what was received before the first reading is no answer");
    Check(!answers({std::nullopt}, false) && !answers({Counters{900, 40}}, true, true),
        "AUDIT8516-283 a connection lost or cancelled meanwhile is not kept");
  }
  {  // The pending identity cannot become active after the connection.
    FakeCore core;
    core.commit_identity_ok = false;
    Check(!core.Connect() && core.failure == "openvpn_local_identity_failed" &&
        core.Called("identity_diagnostic") && core.machine.stops == 2 && !core.Called("commit") &&
        KeptBlocking(core.machine, Protection::promoted),
        "an identity that cannot be committed stops the tunnel without releasing the policy");
  }
  {  // Wait without any event: bounded by its timeout, not cancelled.
    std::mutex mutex;
    std::condition_variable condition;
    bool cancelled = true;
    std::unique_lock<std::mutex> lock(mutex);
    const auto started = std::chrono::steady_clock::now();
    const bool connected = fuzevpn::WaitForOpenVpnAttempt(lock, condition, std::chrono::milliseconds(150),
        [] { return false; }, [] { return true; }, [] { return false; }, &cancelled);
    const auto waited = std::chrono::steady_clock::now() - started;
    Check(!connected && !cancelled && waited >= std::chrono::milliseconds(140) &&
        waited < std::chrono::seconds(3), "an attempt that never settles times out, uncancelled");
  }
  {  // Explicit disconnect: the only release, and only after a complete stop.
    FakeCore core;
    core.machine.protection = Protection::promoted;
    core.machine.stop_failures = {"openvpn_stop_timeout"};
    const auto fail = [&](const char* code) { core.Fail(code); };
    Check(!fuzevpn::RunOpenVpnMachineDisconnect(core.machine, fail) && core.machine.stops == 1 &&
        core.machine.releases == 0 && core.machine.protection == Protection::promoted &&
        core.failure == "openvpn_stop_timeout", "a disconnect whose stop fails keeps the policy");
    core.machine.release_ok = false;
    Check(!fuzevpn::RunOpenVpnMachineDisconnect(core.machine, fail) && core.machine.releases == 1 &&
        core.failure == "network_protection_failed", "a policy that cannot be released is reported");
    core.machine.release_ok = true;
    core.failure.clear();
    Check(fuzevpn::RunOpenVpnMachineDisconnect(core.machine, fail) && core.machine.releases == 2 &&
        core.machine.protection == Protection::open && core.failure.empty(),
        "a complete disconnect releases the policy");
  }
}

// openvpn_core_module.cpp reaches the network protection, the DCO driver and
// the engine stop of a connection only through CoreProtectionMachine, whose
// members the binding above has just been tested with.
inline void ProductionMachineBinding(const std::filesystem::path& module_path) {
  std::ifstream source(module_path, std::ios::binary);
  const std::string text((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
  Check(!text.empty(), "openvpn_core_module.cpp readable from the test");
  const auto count = [&](const std::string& token, std::size_t from = 0,
                         std::size_t to = std::string::npos) {
    std::size_t found = 0;
    const std::size_t end = to == std::string::npos ? text.size() : to;
    for (auto at = text.find(token, from); at != std::string::npos && at + token.size() <= end;
         at = text.find(token, at + 1)) ++found;
    return found;
  };
  const auto unique = [&](const std::string& token) {
    const auto at = text.find(token);
    return at != std::string::npos && text.find(token, at + 1) == std::string::npos ? at : std::string::npos;
  };
  const auto begin = unique("// BEGIN CoreProtectionMachine");
  const auto end = unique("// END CoreProtectionMachine");
  Check(begin != std::string::npos && end != std::string::npos && begin < end,
      "the CoreProtectionMachine block is delimited exactly once");
  // Every mutating protection call and every driver call of the module, each
  // exactly once and inside the machine block.
  for (const char* call : {"PrepareNetworkProtection(", "PromoteNetworkProtection(",
                           "DisableNetworkProtection(", "EnsureBundledOpenVpnDcoDriver(",
                           "OpenVpnDcoDriverRestartRequired(", "LastOpenVpnDcoDriverFailure("}) {
    const auto at = unique(call);
    Check(at != std::string::npos && at > begin && at < end,
        "a protection or driver call of openvpn_core_module.cpp lies outside CoreProtectionMachine");
  }
  Check(count("NetworkProtection(") == count("NetworkProtection(", begin, end),
      "no other network-protection call exists in openvpn_core_module.cpp");
  Check(count("return Stop();", begin, end) == 1, "StopEngine is the engine's full Stop()");
  // The machine's members are used only by the shared binding: outside the
  // block they appear in the declaration alone (plus the CONNECTED promotion).
  const auto declaration = unique("struct CoreProtectionMachine {");
  const auto declaration_end =
      declaration == std::string::npos ? std::string::npos : text.find("};", declaration);
  Check(declaration != std::string::npos && declaration_end != std::string::npos &&
      declaration_end < begin, "CoreProtectionMachine is declared once, before its definitions");
  for (const char* member : {"PrepareProtection(", "PromoteProtection(", "ReleaseProtection(",
                             "EnsureDriver(", "DriverRestartRequired(", "StopEngine("}) {
    const std::size_t expected_elsewhere = std::string(member) == "PromoteProtection(" ? 1 : 0;
    Check(count(member) == count(member, declaration, declaration_end) + count(member, begin, end) +
        expected_elsewhere && count(member, declaration, declaration_end) == 1,
        "a CoreProtectionMachine member is called outside the shared binding");
  }
  // The Core makes none of these calls and does not stop the engine itself.
  const auto core_begin = unique("class CoreConnectAttempt final {");
  const auto core_end = unique("bool OpenVpnCoreConnect(");
  Check(core_begin != std::string::npos && core_end != std::string::npos && core_begin < begin &&
      end < core_end, "CoreConnectAttempt and its member definitions surround the machine block");
  for (const char* forbidden : {"Stop()", "NetworkProtection", "DcoDriver", "stop()",
                                "CoreProtectionMachine{", "Protection("}) {
    Check(count(forbidden, core_begin, begin) + count(forbidden, end, core_end) == 0,
        "CoreConnectAttempt itself never touches the protection, the driver or the engine stop");
  }
  // The production entry points use the binding tested above.
  Check(count("return fuzevpn::RunOpenVpnConnect(attempt, machine);") == 1 &&
      count("CoreProtectionMachine machine{&a.protection};") == 1,
      "ConnectLocked runs RunOpenVpnConnect with the attempt's protection options");
  Check(count("return fuzevpn::RunOpenVpnMachineDisconnect(machine,") == 1,
      "OpenVpnCoreDisconnect runs the machine disconnect");
  Check(count("CoreProtectionMachine{&protection_}.PromoteProtection(luid)") == 1 &&
      count("fuzevpn::AcceptOpenVpnConnected(interface_luid_,") == 1,
      "Client::event promotes through the machine behind the CONNECTED gate");
}

inline void OpenVpnConnectSequenceTests(const std::filesystem::path& module_path) {
  ConnectAttempts();
  ProductionMachineBinding(module_path);
}

}  // namespace openvpn_connect_sequence_test

inline void OpenVpnConnectSequenceTests(const std::filesystem::path& module_path) {
  openvpn_connect_sequence_test::OpenVpnConnectSequenceTests(module_path);
}
