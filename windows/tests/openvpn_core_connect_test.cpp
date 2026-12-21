// SPDX-License-Identifier: MPL-2.0
// Runs the real OpenVPN connection attempt of openvpn_core_module.cpp, which
// this file includes: OpenVpnCoreConnect / OpenVpnCoreReconnect /
// OpenVpnCoreDisconnect, ConnectLocked, CoreConnectAttempt (profile and
// identity checks, profile text, eval_config, worker, failure classification,
// identity commit), CoreProtectionMachine, Client (events, Wait, CONNECTED
// gate) and Stop() with its command cleanup.
//
// Everything that would touch the machine is an in-memory double:
// - network protection (Prepare/Promote/Disable...): a recording state machine,
//   so no WFP object is ever opened;
// - the protected store and user diagnostics: a map, no DPAPI file;
// - the DCO driver: scripted results, no SetupAPI call or driver store access;
// - the OpenVPN 3 run loop: Client::connect() is replaced, through the
//   FUZEVPN_OPENVPN_CORE_TEST_RUN_LOOP seam, by a scripted double that emits
//   the events Core would emit. No adapter, socket, route, DNS or NRPT change.
// The only system calls left are read-only (ConvertInterfaceIndexToLuid,
// GetTickCount64) plus thread and event objects of this process.
#define FUZEVPN_OPENVPN_CORE_TEST_RUN_LOOP
#include "../runner/openvpn_core_module.cpp"

bool fuzevpn::ResolveSplitTunnelApps(SplitTunnelPolicy* policy) {
  policy->app_devices = {L"\\Device\\HarddiskVolume9\\game.exe"};
  policy->apps_incomplete = false;
  return true;
}

#include <atomic>
#include <initializer_list>
#include <iostream>
#include <map>
#include <stdexcept>

namespace fixture {
enum class Phase { inactive, prepared, tunnel };
// What the scripted OpenVPN 3 run loop does once the worker starts it.
enum class Run {
  connected,       // typed CONNECTED with the engine's adapter, then runs until stopped
  no_adapter,      // CONNECTED without a usable adapter index
  cancelled,       // the user cancels the connect request while Core connects
  auth_failed,     // fatal AUTH_FAILED event, then Core returns an error
  setup_failed,    // a route command fails, a cleanup action is left, error status
  worker_exception // Core throws on the worker
};

std::atomic<int> failures{0};
void Check(bool condition, const char* message) {
  if (!condition) { ++failures; std::cerr << "FAIL: " << message << '\n'; }
}

// Shared by the request thread and the worker (CONNECTED promotes there).
std::mutex mutex;
std::vector<std::string> journal;
Phase phase = Phase::inactive;
NetworkProtectionOptions armed;  // options of the live (prepared or promoted) policy
std::uint64_t tunnel_luid = 0;
bool prepare_ok = true, promote_ok = true, disable_ok = true;
bool domain_cleanup_ok = true;
int domain_stops = 0;
bool driver_ok = true, restart_required = false;
int foreign_owner_calls = 0;
std::atomic<bool> cleanup_ok{true};
std::atomic<bool> run_stopped{false};
Run run = Run::connected;
std::uint32_t adapter_index = 0;
std::uint64_t adapter_luid = 0;
std::uint32_t expected_split_dns_address = 0;
std::map<std::string, std::string> store;
std::string key_pem, certificate_pem;

void Note(const char* step) {
  std::lock_guard<std::mutex> lock(mutex);
  journal.emplace_back(step);
}
bool JournalIs(std::initializer_list<const char*> expected) {
  std::lock_guard<std::mutex> lock(mutex);
  return std::equal(journal.begin(), journal.end(), expected.begin(), expected.end(),
                    [](const std::string& a, const char* b) { return a == b; });
}
Phase CurrentPhase() {
  std::lock_guard<std::mutex> lock(mutex);
  return phase;
}
void Reset() {
  std::lock_guard<std::mutex> lock(mutex);
  journal.clear();
  phase = Phase::inactive;
  armed = {};
  tunnel_luid = 0;
  prepare_ok = promote_ok = disable_ok = driver_ok = true;
  domain_cleanup_ok = true;
  domain_stops = 0;
  restart_required = false;
  foreign_owner_calls = 0;
  cleanup_ok = true;
  run_stopped = false;
  run = Run::connected;
  expected_split_dns_address = 0;
  store.clear();
}

void SeedIdentity(bool pending, const std::string& account = "account-a") {
  fuzevpn::OpenVpnIdentityRecord record;
  record.key = key_pem;
  record.csr = certificate_pem;  // any armored PEM: only its framing is checked
  record.account = "account-a";
  record.device = "device-a";
  std::string encoded = record.Encode();
  store[pending ? "openvpn_pending_identity_v1" : "openvpn_identity_v1"] = encoded;
  store["wireguard_account_id"] = account;
}

std::string Base64Lines(std::size_t size) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string encoded;
  for (std::size_t i = 0; i < size; i += 3) {
    const unsigned value = (static_cast<unsigned>(i * 7 & 0xff) << 16) |
        (static_cast<unsigned>((i + 1) * 7 & 0xff) << 8) | static_cast<unsigned>((i + 2) * 7 & 0xff);
    for (int shift = 18; shift >= 0; shift -= 6) encoded.push_back(kAlphabet[(value >> shift) & 63]);
  }
  std::string lines;
  for (std::size_t i = 0; i < encoded.size(); i += 64) lines += encoded.substr(i, 64) + "\n";
  return lines;
}

OpenVpnActivationInput Activation() {
  OpenVpnActivationInput a;
  a.certificate_pem = certificate_pem;
  a.ca_certificate_pem = certificate_pem;
  a.tls_crypt_v2_client_key = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n" +
      Base64Lines(312) + "-----END OpenVPN tls-crypt-v2 client key-----\n";
  a.endpoint = "198.51.100.7";
  a.address = "10.8.0.2/24";
  a.addresses = {a.address};
  a.allowed_ips = {"0.0.0.0/0"};
  a.server_name = "vpn.example.net";
  a.dns = {"10.8.0.1"};
  a.ciphers = {"AES-256-GCM"};
  a.remote_cert_tls_server = true;
  a.protection.kill_switch = true;
  a.protection.dns_protection = true;
  return a;
}

// A synthetic P-256 key and a self-signed certificate for it (also used as
// the CA bundle): the real PEM canonicalization and key/certificate match run.
bool MakeCredentials() {
  EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
  X509* certificate = key ? X509_new() : nullptr;
  bool made = certificate && X509_set_version(certificate, 2) == 1 &&
      ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) == 1 &&
      X509_gmtime_adj(X509_getm_notBefore(certificate), 0) &&
      X509_gmtime_adj(X509_getm_notAfter(certificate), 86400) &&
      X509_set_pubkey(certificate, key) == 1;
  if (made) {
    X509_NAME* name = X509_get_subject_name(certificate);
    made = name && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("fixture"), -1, -1, 0) == 1 &&
        X509_set_issuer_name(certificate, name) == 1 &&
        X509_sign(certificate, key, EVP_sha256()) > 0;
  }
  const auto pem = [](auto write) {
    std::string text;
    BIO* bio = BIO_new(BIO_s_mem());
    char* data = nullptr;
    if (bio && write(bio) == 1) {
      const long size = BIO_get_mem_data(bio, &data);
      if (size > 0 && data) text.assign(data, static_cast<std::size_t>(size));
    }
    if (bio) BIO_free(bio);
    return text;
  };
  if (made) {
    key_pem = pem([&](BIO* bio) {
      return PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
    });
    certificate_pem = pem([&](BIO* bio) { return PEM_write_bio_X509(bio, certificate); });
  }
  if (certificate) X509_free(certificate);
  if (key) EVP_PKEY_free(key);
  return made && !key_pem.empty() && !certificate_pem.empty();
}

// A real interface of this machine, looked up read-only: CONNECTED reports an
// adapter index, which Client converts to the LUID the policy is promoted on.
bool FindAdapter() {
  for (std::uint32_t index = 1; index < 4096; ++index) {
    NET_LUID luid{};
    if (ConvertInterfaceIndexToLuid(index, &luid) == NO_ERROR && luid.Value != 0) {
      adapter_index = index;
      adapter_luid = luid.Value;
      return true;
    }
  }
  return false;
}
}  // namespace fixture

// --- Network protection double ---------------------------------------------
bool PrepareNetworkProtection(NetworkProtectionOwner owner, const NetworkProtectionOptions& options) {
  std::lock_guard<std::mutex> lock(fixture::mutex);
  fixture::journal.emplace_back("prepare");
  if (owner != NetworkProtectionOwner::open_vpn) ++fixture::foreign_owner_calls;
  if (!fixture::prepare_ok) return false;  // the previous policy stays as it was
  fixture::phase = fixture::Phase::prepared;
  fixture::armed = options;
  fixture::tunnel_luid = 0;
  return true;
}
bool PromoteNetworkProtection(NetworkProtectionOwner owner, std::uint64_t luid,
                              const NetworkProtectionOptions& options) {
  std::lock_guard<std::mutex> lock(fixture::mutex);
  fixture::journal.emplace_back("promote");
  if (owner != NetworkProtectionOwner::open_vpn) ++fixture::foreign_owner_calls;
  if (!fixture::promote_ok || fixture::phase != fixture::Phase::prepared) return false;
  fixture::phase = fixture::Phase::tunnel;
  fixture::armed = options;
  fixture::tunnel_luid = luid;
  return true;
}
bool DisableNetworkProtection(NetworkProtectionOwner owner) {
  std::lock_guard<std::mutex> lock(fixture::mutex);
  fixture::journal.emplace_back("disable");
  if (owner != NetworkProtectionOwner::open_vpn) ++fixture::foreign_owner_calls;
  if (!fixture::disable_ok) return false;
  fixture::phase = fixture::Phase::inactive;
  fixture::tunnel_luid = 0;
  return true;
}

// --- Split-tunnel domain resolver double -----------------------------------
// The resolver changes NRPT and routes; this executable never installs them.
namespace fuzevpn {
bool AttachSplitTunnelDomains(const SplitTunnelDomainSession&) { return true; }
void DetachSplitTunnelDomains(NetworkProtectionOwner) {}
bool StopSplitTunnelDomains(NetworkProtectionOwner owner) {
  fixture::Check(owner == NetworkProtectionOwner::open_vpn, "unexpected resolver owner");
  ++fixture::domain_stops;
  return fixture::domain_cleanup_ok;
}
}  // namespace fuzevpn
bool IsTunnelNetworkProtectionActive(NetworkProtectionOwner owner) {
  std::lock_guard<std::mutex> lock(fixture::mutex);
  return owner == NetworkProtectionOwner::open_vpn && fixture::phase == fixture::Phase::tunnel;
}

// --- DCO driver double -------------------------------------------------------
bool EnsureBundledOpenVpnDcoDriver() {
  fixture::Note("driver");
  return fixture::driver_ok;
}
bool OpenVpnDcoDriverRestartRequired() { return fixture::restart_required; }
bool BundledOpenVpnDcoDriverAvailable() { return true; }

// --- Protected store and diagnostics doubles --------------------------------
ProtectedValueReadStatus ReadProtectedValueStatus(const std::string& key, std::string* value) {
  value->clear();
  const auto found = fixture::store.find(key);
  if (found == fixture::store.end()) return ProtectedValueReadStatus::not_found;
  *value = found->second;
  return ProtectedValueReadStatus::found;
}
bool ReadProtectedValue(const std::string& key, std::string* value) {
  return ReadProtectedValueStatus(key, value) == ProtectedValueReadStatus::found;
}
bool WriteProtectedValue(const std::string& key, const std::string& value) {
  fixture::store[key] = value;
  return true;
}
bool DeleteProtectedValue(const std::string& key) {
  fixture::store.erase(key);
  return true;
}
std::string ProtectedStoreUserId() { return "synthetic-user"; }
bool WriteUserDiagnostic(const std::string&, const std::string&, bool) { return true; }
namespace fuzevpn_diagnostics {
NetworkObservation ReadNetworkObservation(const NetworkExpectation&) { return {}; }
}  // namespace fuzevpn_diagnostics

// --- Scripted OpenVPN 3 run loop --------------------------------------------
namespace {
openvpn::ClientAPI::Status Client::connect() {
  fixture::Note("run");
  fixture::Check(openvpn::Win::command_control == commands.get(),
      "the worker runs Core under the attempt's command context");
  FWPM_FILTER_CONDITION0 split_dns_condition{};
  const bool has_exception = openvpn::TunWin::ExcludeSplitDnsLoopbackAddress(split_dns_condition);
  fixture::Check(has_exception == (fixture::expected_split_dns_address != 0),
      "the IPv4 loopback DNS block is narrowed only for domain split tunneling");
  if (has_exception) {
    fixture::Check(split_dns_condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS &&
        split_dns_condition.matchType == FWP_MATCH_NOT_EQUAL &&
        split_dns_condition.conditionValue.type == FWP_UINT32 &&
        split_dns_condition.conditionValue.uint32 == fixture::expected_split_dns_address,
        "the block excludes exactly the resolver's host-order IPv4 address");
  }
  // Like Core's run loop: returns once Stop() (RequestStop) asks it to, or
  // once a refused CONNECTED has made the attempt terminal.
  const auto run_until_stopped = [this] {
    for (int slice = 0; slice < 2000; ++slice) {
      if (commands->cancelled.load()) { fixture::run_stopped = true; return; }
      {
        std::lock_guard<std::mutex> lock(mutex_);
        if (connection_.terminal) return;
      }
      Sleep(5);
    }
  };
  openvpn::ClientAPI::Status status;
  openvpn::ClientAPI::Event connected;
  connected.name = "CONNECTED";
  switch (fixture::run) {
    case fixture::Run::connected:
      // AdapterEvents does this for the typed CONNECTED event.
      SetEngineInterface(fixture::adapter_index);
      event(connected);
      run_until_stopped();
      break;
    case fixture::Run::no_adapter:
      SetEngineInterface(0);
      event(connected);
      run_until_stopped();
      break;
    case fixture::Run::cancelled:
      fixture::Check(fuzevpn_cancel::ConnectCancellation::Instance().Request(),
          "the connect request is cancellable while Core connects");
      run_until_stopped();
      break;
    case fixture::Run::auth_failed: {
      openvpn::ClientAPI::Event failed;
      failed.error = failed.fatal = true;
      failed.name = "AUTH_FAILED";
      event(failed);
      status.error = true;
      status.status = "AUTH_FAILED";
      break;
    }
    case fixture::Run::setup_failed:
      // Core's tunnel setup: a route that could not be added, and a cleanup
      // action (route removal) that Stop() must complete after the join.
      commands->cleanup_actions.push_back([] { return fixture::cleanup_ok.load(); });
      openvpn::Win::RecordNetworkCommandFailure(openvpn::Win::DiagnosticAction::command_route_add,
                                                ERROR_ACCESS_DENIED);
      status.error = true;
      status.status = "TUN_SETUP_FAILED";
      break;
    case fixture::Run::worker_exception:
      fixture::Note("run_end");
      throw std::runtime_error("synthetic Core failure");
  }
  fixture::Note("run_end");
  return status;
}
}  // namespace

namespace {
using fixture::Check;
using fixture::Phase;

// The broker's cancellable request around an engine connect.
bool Connect(const OpenVpnActivationInput& activation) {
  auto& cancellation = fuzevpn_cancel::ConnectCancellation::Instance();
  cancellation.Begin();
  const bool connected = OpenVpnCoreConnect(activation);
  cancellation.End();
  return connected;
}

void CheckNoForeignOwner() {
  Check(fixture::foreign_owner_calls == 0, "OpenVPN touched another engine's protection");
}

// Profile and identity are checked before anything reaches the protection.
void TestRejectedBeforeProtection() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  auto activation = fixture::Activation();
  activation.remote_cert_tls_server = false;
  Check(!Connect(activation) && OpenVpnCoreFailureCode() == "openvpn_profile_rejected" &&
      fixture::JournalIs({}), "a rejected profile fails before protection, driver or engine");

  fixture::Reset();
  fixture::SeedIdentity(false, "account-b");
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "openvpn_local_identity_failed" &&
      fixture::JournalIs({}), "an identity of another account fails before protection");
  Check(OpenVpnCoreStopped(), "a rejected attempt leaves no engine behind");
}

// Preparation failure: the attempt fails as a protection failure, nothing
// else runs and the policy already in place keeps blocking.
void TestPreparationFailureKeepsBlocking() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  {
    std::lock_guard<std::mutex> lock(fixture::mutex);
    fixture::phase = Phase::prepared;  // armed by the UI before its request
    fixture::armed.kill_switch = true;
    fixture::prepare_ok = false;
  }
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "network_protection_failed",
      "a failed preparation fails the connect as network_protection_failed");
  Check(fixture::JournalIs({"prepare"}),
      "a failed preparation reaches neither the driver nor the engine, and releases nothing");
  Check(fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch,
      "a failed preparation keeps the blocking policy already in place");
  Check(OpenVpnCoreStopped() && !OpenVpnCoreConnected(), "no engine after a failed preparation");

  // Driver failures come after the preparation and keep it.
  for (const bool restart : {false, true}) {
    fixture::Reset();
    fixture::SeedIdentity(false);
    fixture::driver_ok = false;
    fixture::restart_required = restart;
    Check(!Connect(fixture::Activation()) &&
        OpenVpnCoreFailureCode() == (restart ? "openvpn_driver_restart_required" : "openvpn_adapter_failed"),
        "a driver failure is reported with its public code");
    Check(fixture::JournalIs({"prepare", "driver"}) && fixture::CurrentPhase() == Phase::prepared &&
        fixture::armed.kill_switch, "a driver failure starts no engine and keeps the prepared policy");
    Check(OpenVpnCoreStopped(), "no engine after a driver failure");
  }
  CheckNoForeignOwner();
}

// A cancelled connect stops the engine like a timeout and keeps the prepared
// policy until the explicit disconnect, which releases it after the stop.
void TestCancellationKeepsProtection() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::cancelled;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "connection_cancelled",
      "a cancelled connect reports connection_cancelled");
  Check(fixture::JournalIs({"prepare", "driver", "run", "run_end"}) && fixture::run_stopped,
      "a cancelled connect stops the engine without promoting or releasing");
  Check(fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch,
      "a cancelled connect keeps the prepared kill switch");
  Check(OpenVpnCoreStopped() && !OpenVpnCoreConnected(), "a cancelled connect leaves no engine");
  Check(OpenVpnCoreDisconnect() && fixture::JournalIs({"prepare", "driver", "run", "run_end", "disable"}) &&
      fixture::CurrentPhase() == Phase::inactive,
      "the explicit disconnect after a cancellation releases the policy");
  CheckNoForeignOwner();
}

// Connection failures stop the engine and keep the kill switch; only the
// explicit disconnect releases it, and only once cleanup has completed.
void TestConnectionFailureKeepsKillSwitch() {
  const auto attempt = [](fixture::Run run, const char* expected, const char* message) {
    fixture::Reset();
    fixture::SeedIdentity(false);
    fixture::run = run;
    const bool connected = Connect(fixture::Activation());
    const std::string failure = OpenVpnCoreFailureCode();
    Check(!connected && failure == expected, message);
    if (failure != expected) std::cerr << "  failure code: " << failure << '\n';
    Check(fixture::JournalIs({"prepare", "driver", "run", "run_end"}),
        "a failed connection neither promotes nor releases the policy");
    Check(fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch &&
        fixture::tunnel_luid == 0, "a failed connection keeps the prepared kill switch");
    Check(!OpenVpnCoreConnected(), "a failed connection is never reported connected");
  };
  attempt(fixture::Run::auth_failed, "openvpn_tls_handshake_failed",
      "a fatal Core event is classified and fails the connect");
  Check(OpenVpnCoreStopped(), "the failed engine is stopped and cleaned up");
  bool cache_available = true;
  Check(!OpenVpnCoreReconnect(&cache_available) && !cache_available &&
      fixture::JournalIs({"prepare", "driver", "run", "run_end"}),
      "a failed connection leaves no reconnect session");

  attempt(fixture::Run::worker_exception, "openvpn_connection_failed",
      "a Core exception on the worker fails the connect");
  Check(OpenVpnCoreStopped(), "the worker that threw is joined and cleaned up");

  attempt(fixture::Run::setup_failed, "openvpn_network_configuration_failed",
      "a failed route command is classified from the pre-cleanup evidence");
  Check(OpenVpnCoreStopped(), "completed cleanup leaves no pending engine state");

  // Cleanup that cannot complete: the attempt and every disconnect fail and
  // keep the policy until a retry finally completes the cleanup.
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::setup_failed;
  fixture::cleanup_ok = false;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "openvpn_cleanup_failed",
      "an incomplete cleanup fails the connect as openvpn_cleanup_failed");
  Check(!OpenVpnCoreStopped() && fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch,
      "an incomplete cleanup keeps its pending state and the kill switch");
  Check(!OpenVpnCoreDisconnect() && OpenVpnCoreFailureCode() == "openvpn_cleanup_failed" &&
      fixture::JournalIs({"prepare", "driver", "run", "run_end"}) &&
      fixture::CurrentPhase() == Phase::prepared,
      "a disconnect whose cleanup still fails keeps the policy");
  fixture::cleanup_ok = true;
  Check(OpenVpnCoreDisconnect() && OpenVpnCoreStopped() &&
      fixture::JournalIs({"prepare", "driver", "run", "run_end", "disable"}) &&
      fixture::CurrentPhase() == Phase::inactive,
      "the policy is released only once the cleanup has completed");
  CheckNoForeignOwner();
}

// CONNECTED counts only once the policy is promoted onto the engine's adapter.
void TestRefusedPromotionKeepsProtection() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::promote_ok = false;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "network_protection_failed",
      "a refused promotion fails the connect");
  Check(fixture::JournalIs({"prepare", "driver", "run", "promote", "run_end"}) &&
      fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch,
      "a refused promotion stops the engine and keeps the prepared policy");
  Check(OpenVpnCoreStopped() && !OpenVpnCoreConnected(), "no engine after a refused promotion");

  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::no_adapter;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "network_protection_failed" &&
      fixture::JournalIs({"prepare", "driver", "run", "run_end"}) &&
      fixture::CurrentPhase() == Phase::prepared,
      "CONNECTED without the engine's adapter is never promoted");
  CheckNoForeignOwner();
}

// Success promotes the prepared policy onto the adapter CONNECTED reported,
// commits a pending identity, and a reconnect stops the previous engine
// before starting the next one without ever releasing the policy.
void TestSuccessPromotesProtection() {
  fixture::Reset();
  fixture::SeedIdentity(true);
  fixture::store.erase("openvpn_identity_v1");
  Check(Connect(fixture::Activation()), "a scripted CONNECTED completes the connect");
  Check(fixture::JournalIs({"prepare", "driver", "run", "promote"}),
      "the policy is prepared before the driver and promoted after the engine reports CONNECTED");
  Check(fixture::CurrentPhase() == Phase::tunnel && fixture::tunnel_luid == fixture::adapter_luid &&
      fixture::armed.kill_switch, "the promotion targets the engine's adapter with the kill switch");
  Check(OpenVpnCoreConnected(), "a promoted CONNECTED is reported connected");
  Check(fixture::store.count("openvpn_identity_v1") == 1 &&
      fixture::store.count("openvpn_pending_identity_v1") == 0,
      "a successful connect commits the pending identity");

  bool cache_available = false;
  Check(OpenVpnCoreReconnect(&cache_available) && cache_available,
      "the cached session reconnects");
  Check(fixture::JournalIs({"prepare", "driver", "run", "promote",
                            "prepare", "driver", "run_end", "run", "promote"}),
      "a reconnect prepares, stops the previous engine, then starts and promotes the next one");
  Check(fixture::CurrentPhase() == Phase::tunnel && fixture::tunnel_luid == fixture::adapter_luid &&
      OpenVpnCoreConnected(), "the reconnected tunnel is promoted");

  Check(OpenVpnCoreDisconnect(), "the explicit disconnect succeeds");
  Check(fixture::JournalIs({"prepare", "driver", "run", "promote",
                            "prepare", "driver", "run_end", "run", "promote", "run_end", "disable"}),
      "the disconnect releases the policy only after the engine has stopped");
  Check(fixture::CurrentPhase() == Phase::inactive && OpenVpnCoreStopped() && !OpenVpnCoreConnected(),
      "nothing is left after the disconnect");
  cache_available = true;
  Check(!OpenVpnCoreReconnect(&cache_available) && !cache_available,
      "the disconnect forgets the reconnect session");
  CheckNoForeignOwner();
}

void TestIpv4OnlyReconnect() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  auto activation = fixture::Activation();
  activation.ipv6_enabled = true;
  activation.addresses.push_back("fd00:8::2/128");
  activation.allowed_ips.push_back("::/0");
  activation.protection.kill_switch = false;
  activation.protection.ipv4_only = true;
  activation.protection.split.mode = fuzevpn::SplitTunnelMode::exclude;
  activation.protection.split.apps = {L"C:\\game.exe"};
  activation.protection.split.apps_incomplete = true;

  Check(Connect(activation) && fixture::armed.ipv4_only && !fixture::armed.kill_switch,
      "a dual-stack activation applies IPv4-only protection with the kill switch off");
  bool cache_available = false;
  Check(OpenVpnCoreReconnect(&cache_available) && cache_available && fixture::armed.ipv4_only,
      "a legacy reconnect retains the cached IPv4-only protection");
  Check(!fixture::armed.split.apps_incomplete && fixture::armed.split.app_devices ==
        std::vector<std::wstring>{L"\\Device\\HarddiskVolume9\\game.exe"},
        "reconnect refreshes the excluded application paths");
  Check(OpenVpnCoreReconnect(&cache_available, false) && cache_available && !fixture::armed.ipv4_only,
      "an explicit reconnect setting replaces the cached IPv4-only protection");
  Check(OpenVpnCoreReconnect(&cache_available, true) && cache_available && fixture::armed.ipv4_only,
      "a reconnect can enable IPv4-only protection for the cached profile again");
  Check(OpenVpnCoreDisconnect() && fixture::CurrentPhase() == Phase::inactive,
      "disconnect releases IPv4-only protection");
  CheckNoForeignOwner();
}

void TestDomainCleanupRetry() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  auto activation = fixture::Activation();
  activation.protection.split.mode = fuzevpn::SplitTunnelMode::exclude;
  activation.protection.split.domains = {"example.org"};
  fixture::expected_split_dns_address = 0x7f412b15;
  Check(Connect(activation), "a domain split policy reaches the worker");
  fixture::domain_cleanup_ok = false;
  Check(!OpenVpnCoreDisconnect() && OpenVpnCoreFailureCode() == "openvpn_cleanup_failed" &&
            fixture::domain_stops == 1 && fixture::CurrentPhase() == Phase::inactive,
        "resolver failure is visible without keeping the tunnel policy active");
  fixture::domain_cleanup_ok = true;
  Check(OpenVpnCoreDisconnect() && fixture::domain_stops == 2,
        "the next stop retries the resolver after the engine has stopped");
}

void TestSplitDomainLoopbackDnsFilter() {
  for (const auto mode : {fuzevpn::SplitTunnelMode::exclude, fuzevpn::SplitTunnelMode::include}) {
    fixture::Reset();
    fixture::SeedIdentity(false);
    auto activation = fixture::Activation();
    activation.protection.dns_protection = false;
    activation.protection.split.mode = mode;
    activation.protection.split.domains = {"example.org"};
    fixture::expected_split_dns_address = 0x7f412b15;  // 127.65.43.21 in host order.
    Check(Connect(activation), "a domain split policy reaches the OpenVPN worker");
    bool cache_available = false;
    Check(OpenVpnCoreReconnect(&cache_available) && cache_available,
        "reconnecting preserves the domain split DNS exception");
    Check(OpenVpnCoreDisconnect(), "disconnect releases the domain split policy");
  }

  fixture::Reset();
  fixture::SeedIdentity(false);
  auto activation = fixture::Activation();
  activation.protection.split.mode = fuzevpn::SplitTunnelMode::exclude;
  activation.protection.split.allow_lan = true;
  Check(Connect(activation), "a split policy without domains reaches the OpenVPN worker");
  Check(OpenVpnCoreDisconnect(), "disconnect releases the policy without domains");
}
}  // namespace

int main() {
  Check(fixture::MakeCredentials(), "synthetic OpenVPN credentials could not be generated");
  Check(fixture::FindAdapter(), "no interface index of this machine converts to a LUID");
  if (fixture::failures == 0) {
    TestRejectedBeforeProtection();
    TestPreparationFailureKeepsBlocking();
    TestCancellationKeepsProtection();
    TestConnectionFailureKeepsKillSwitch();
    TestRefusedPromotionKeepsProtection();
    TestSuccessPromotesProtection();
    TestIpv4OnlyReconnect();
    TestDomainCleanupRetry();
    TestSplitDomainLoopbackDnsFilter();
  }
  std::cout << "Real OpenVPN connect attempt: " << fixture::failures << " failures\n";
  return fixture::failures == 0 ? 0 : 1;
}
