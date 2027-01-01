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
// - the Windows calls of openvpn_windows_doubles.h: no command, DNS client
//   notification or WFP filter, and routes and adapters only as a test scripts
//   them.
// The only system calls left are read-only (ConvertInterfaceIndexToLuid,
// GetTickCount64, the routing table, the presence of the NRPT policy key) plus
// thread and event objects of this process, and private registry hives in
// temporary files.
#include "openvpn_windows_doubles.h"
#include "../runner/tunnel_traffic.h"
// The question that makes the tunnel carry something is counted, never sent.
namespace fuzevpn {
void CountTunnelQuestion(const std::vector<std::string>& resolvers, const std::vector<std::string>& addresses,
                         std::uint64_t luid);
}
#define SolicitTunnelTraffic CountTunnelQuestion
#define FUZEVPN_OPENVPN_CORE_TEST_RUN_LOOP
#include "../runner/openvpn_core_module.cpp"

bool fuzevpn::ResolveSplitTunnelApps(SplitTunnelPolicy* policy) {
  policy->app_devices = {L"\\Device\\HarddiskVolume9\\game.exe"};
  policy->apps_incomplete = false;
  return true;
}

#include <algorithm>
#include <atomic>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>

namespace fixture {
enum class Phase { inactive, prepared, tunnel };
// What the scripted OpenVPN 3 run loop does once the worker starts it.
enum class Run {
  connected,       // typed CONNECTED with the engine's adapter, then runs until stopped
  no_adapter,      // CONNECTED without a usable adapter index
  cancelled,       // the user cancels the connect request while Core connects
  auth_failed,     // fatal AUTH_FAILED event, then Core returns an error
  no_answer,       // the transport starts, then nothing more happens
  first_answer,    // the server answers once, then nothing more happens
  slow_setup,      // Core's setup lasts, and the user cancels as it starts
  setup_failed,    // a route command fails, a cleanup action is left, error status
  worker_exception, // Core throws on the worker
  pushed,          // Core's own handling of a PUSH_REPLY, up to the list of
                   // Windows actions, which is never executed
  tunnel_closed,   // Core's own Setup removes the tunnel's configuration
  counting         // connected, with a driver that counts traffic
};

// One PUSH_REPLY received with the profile the attempt wrote.
struct PushTrial {
  std::string pushed;
  // What Core made of it.
  std::string failure;                 // exception of Core, empty when none
  std::string gateway, pac;
  std::vector<std::string> dns;
  bool contract = false;               // the activation contract accepts it
  std::vector<std::string> installed;  // routes the actions add on the VPN adapter
  bool proxy_action = false;           // an action writes the Windows proxy
  bool ipv6_action = false;            // an action changes IPv6 on any interface
  std::string dns_rule;                // the action that creates Core's NRPT rule
  bool names_or_wins = false;          // an action sets a search domain, a suffix or a WINS server
  bool block_local = false;            // Core blocks all traffic outside the tunnel
  int blocks = 0;                      // actions that block traffic outside the tunnel
  // With a DNS client service that does not answer: the actions of the setup
  // and of the removal that fail on it, and whether the removal completes.
  std::vector<std::string> dns_setup_failures, dns_removal_failures;
  bool dns_removal_completes = false;
};
std::vector<PushTrial> trials;

// The resolver, and what it was when Core undid the tunnel's configuration.
int domain_attaches = 0, domain_detaches = 0, detaches_at_removal = -1;
bool domain_ipv6 = false;
std::optional<fuzevpn::SplitTunnelDomainFailure> domain_failure;
// What the state repeats of the ranges without a route.
std::optional<std::vector<fuzevpn::IpPrefix>> unrouted;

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
bool driver_ok = true, restart_required = false, adapter_ipv6 = true;
int foreign_owner_calls = 0;
std::atomic<bool> cleanup_ok{true};
std::atomic<bool> run_stopped{false};
bool cancel_in_driver = false;  // the user cancels while the driver is prepared
std::string diagnostic;         // the lines of native_diagnostic.log
// Reads of the driver's counters, and those made outside Core's thread, which
// is the only one that knows when it closes the adapter.
std::atomic<int> counter_reads{0}, foreign_counter_reads{0};
std::atomic<int> received_step{100}, sent_step{10};  // what each read adds
int tunnel_questions = 0;
bool cancel_at_question = false;  // the user cancels while the tunnel is asked
std::atomic<bool> engine_busy{false};
Run run = Run::connected;
std::uint32_t adapter_index = 0;
std::uint64_t adapter_luid = 0;
std::uint32_t expected_split_dns_address = 0;
std::map<std::string, std::string> store;
std::map<std::string, ProtectedValueReadStatus> store_failures;  // values that exist but cannot be read
std::set<std::string> store_held;  // values another program holds open: they cannot be deleted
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
  prepare_ok = promote_ok = disable_ok = driver_ok = adapter_ipv6 = true;
  cancel_in_driver = false;
  diagnostic.clear();
  domain_cleanup_ok = true;
  domain_stops = 0;
  domain_attaches = domain_detaches = 0;
  domain_failure.reset();
  unrouted.reset();
  detaches_at_removal = -1;
  trials.clear();
  restart_required = false;
  foreign_owner_calls = 0;
  cleanup_ok = true;
  run_stopped = engine_busy = false;
  counter_reads = foreign_counter_reads = 0;
  received_step = 100;
  sent_step = 10;
  tunnel_questions = 0;
  cancel_at_question = false;
  run = Run::connected;
  expected_split_dns_address = 0;
  store.clear();
  store_failures.clear();
  store_held.clear();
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

// HKEY_LOCAL_MACHINE of this process alone, empty, in a temporary file.
class PrivateMachineKey {
 public:
  PrivateMachineKey() {
    wchar_t folder[MAX_PATH]{};
    Check(GetTempPathW(MAX_PATH, folder) != 0, "no temporary folder");
    file_ = std::wstring(folder) + L"fuzevpn-machine-" + std::to_wstring(GetCurrentProcessId()) + L".dat";
    const bool replaced = RegLoadAppKeyW(file_.c_str(), &hive_, KEY_ALL_ACCESS, 0, 0) == ERROR_SUCCESS &&
        RegOverridePredefKey(HKEY_LOCAL_MACHINE, hive_) == ERROR_SUCCESS;
    // Never go on with the machine's own keys.
    if (!replaced) throw std::runtime_error("no private registry");
  }
  PrivateMachineKey(const PrivateMachineKey&) = delete;
  PrivateMachineKey& operator=(const PrivateMachineKey&) = delete;
  ~PrivateMachineKey() {
    RegOverridePredefKey(HKEY_LOCAL_MACHINE, nullptr);
    RegCloseKey(hive_);
    for (const wchar_t* suffix : {L"", L".LOG1", L".LOG2"}) DeleteFileW((file_ + suffix).c_str());
  }

 private:
  HKEY hive_ = nullptr;
  std::wstring file_;
};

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
void SetSplitTunnelUnroutedRanges(NetworkProtectionOwner owner, std::vector<fuzevpn::IpPrefix> ranges) {
  fixture::Check(owner == NetworkProtectionOwner::open_vpn && fixture::CurrentPhase() == fixture::Phase::tunnel,
      "ranges without a route recorded for no OpenVPN tunnel");
  fixture::unrouted = std::move(ranges);
}

// --- Split-tunnel domain resolver double -----------------------------------
// The resolver changes NRPT and routes; this executable never installs them.
namespace fuzevpn {
bool AttachSplitTunnelDomains(const SplitTunnelDomainSession& session, SplitTunnelDomainFailure* failure) {
  std::lock_guard<std::mutex> lock(fixture::mutex);
  fixture::domain_ipv6 = session.tunnel_ipv6;
  ++fixture::domain_attaches;
  if (!fixture::domain_failure) return true;
  if (failure) *failure = *fixture::domain_failure;
  return false;
}
void DetachSplitTunnelDomains(NetworkProtectionOwner owner) {
  fixture::Check(owner == NetworkProtectionOwner::open_vpn, "unexpected resolver owner");
  std::lock_guard<std::mutex> lock(fixture::mutex);
  ++fixture::domain_detaches;
}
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

void fuzevpn::CountTunnelQuestion(const std::vector<std::string>& resolvers,
                                  const std::vector<std::string>& addresses, std::uint64_t luid) {
  ++fixture::tunnel_questions;
  fixture::Check(resolvers == fixture::Activation().dns && addresses == fixture::Activation().addresses &&
      luid == fixture::adapter_luid && fixture::CurrentPhase() == fixture::Phase::tunnel,
      "the question leaves through the tunnel's adapter, once it is confined");
  if (fixture::cancel_at_question)
    fixture::Check(fuzevpn_cancel::ConnectCancellation::Instance().Request(),
        "the connect request is cancellable while the tunnel is asked");
}

// --- DCO driver double -------------------------------------------------------
bool EnsureBundledOpenVpnDcoDriver() {
  fixture::Note("driver");
  if (fixture::cancel_in_driver)
    fixture::Check(fuzevpn_cancel::ConnectCancellation::Instance().Request(),
        "the connect request is cancellable while the driver is prepared");
  return fixture::driver_ok;
}
bool OpenVpnDcoDriverRestartRequired() { return fixture::restart_required; }
OpenVpnDriverFailure LastOpenVpnDcoDriverFailure() { return {"package_install", ERROR_ACCESS_DISABLED_BY_POLICY}; }
bool OpenVpnDcoAdapterHasIpv6() { return fixture::adapter_ipv6; }
bool BundledOpenVpnDcoDriverAvailable() { return true; }

// --- Protected store and diagnostics doubles --------------------------------
ProtectedValueReadStatus ReadProtectedValueStatus(const std::string& key, std::string* value) {
  value->clear();
  if (const auto failed = fixture::store_failures.find(key); failed != fixture::store_failures.end()) {
    return failed->second;
  }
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
  fixture::store_failures.erase(key);
  return true;
}
bool DeleteProtectedValue(const std::string& key) {
  if (fixture::store_held.contains(key)) return false;
  fixture::store.erase(key);
  fixture::store_failures.erase(key);
  return true;
}
std::string ProtectedStoreUserId() { return "synthetic-user"; }
bool WriteUserDiagnostic(const std::string&, const std::string& text, bool) {
  fixture::diagnostic += text;
  return true;
}
namespace fuzevpn_diagnostics {
NetworkObservation ReadNetworkObservation(const NetworkExpectation&) { return {}; }
}  // namespace fuzevpn_diagnostics

// --- Core's own objects, without its driver ---------------------------------
namespace core {
// Reads private members of Core without changing it: an explicit
// instantiation may name them.
template <typename Tag, typename Tag::Type Member>
struct Opener {
  friend typename Tag::Type Open(Tag) { return Member; }
};
struct AdapterConfig {
  using Type = void (openvpn::TunWin::Setup::*)(HANDLE, const std::wstring&,
      const openvpn::TunWin::Util::TapNameGuidPair&, const openvpn::TunBuilderCapture&, bool,
      openvpn::ActionList&, openvpn::ActionList&, std::ostream&);
  friend Type Open(AdapterConfig);
};
template struct Opener<AdapterConfig, &openvpn::TunWin::Setup::adapter_config>;
struct ContractMet {
  using Type = bool (*)(const openvpn::TunBuilderCapture&);
  friend Type Open(ContractMet);
};
template struct Opener<ContractMet, &openvpn::TunWin::Setup::activation_contract_met>;
struct RemoveCommands {
  using Type = openvpn::ActionList::Ptr openvpn::TunWin::Setup::*;
  friend Type Open(RemoveCommands);
};
template struct Opener<RemoveCommands, &openvpn::TunWin::Setup::remove_cmds>;
struct WatchOwnedRoutes {
  using Type = void (openvpn::TunWin::Setup::*)() noexcept;
  friend Type Open(WatchOwnedRoutes);
};
template struct Opener<WatchOwnedRoutes, &openvpn::TunWin::Setup::watch_owned_routes>;
struct VerifyConfiguration {
  using Type = bool (openvpn::TunWin::Setup::*)(const openvpn::TunBuilderCapture&);
  friend Type Open(VerifyConfiguration);
};
template struct Opener<VerifyConfiguration, &openvpn::TunWin::Setup::verify_configuration>;
struct ActionRoute {
  using Type = std::shared_ptr<openvpn::Win::OwnedRoute> openvpn::Win::OwnedRouteAction::*;
  friend Type Open(ActionRoute);
};
template struct Opener<ActionRoute, &openvpn::Win::OwnedRouteAction::route_>;

// OpenVPNClient::connect_setup()'s ClientOptions, for this profile. Core opens
// the machine's adapter to tell whether DCO is available: ask for its other
// tunnel instead, which carries the same properties and opens nothing here.
openvpn::ClientOptions::Ptr Options(openvpn::ClientAPI::Private::ClientState& state) {
  openvpn::ClientOptions::Config config;
  config.clientconf = state.clientconf;
  config.clientconf.dco = false;
  config.cli_stats = state.stats;
  config.cli_events = state.events;
  config.proto_context_options = state.proto_context_options;
  config.http_proxy_options = state.http_proxy_options;
  config.reconnect_notify = &state.reconnect_notify;
  config.extra_peer_info = state.extra_peer_info;
  config.stop = state.async_stop_local();
  config.socket_protect = &state.socket_protect;
  openvpn::ClientOptions::Ptr options(new openvpn::ClientOptions(state.options, config));
  options->submit_creds(state.creds);
  return options;
}

// Runs only the actions that tell the DNS client service about a change.
void RunDnsRefresh(const openvpn::ActionList& create, const openvpn::ActionList& remove,
                   fixture::PushTrial* trial) {
  const fixture::PrivateMachineKey machine;
  windows_doubles::dns_client_error = ERROR_SERVICE_NOT_ACTIVE;
  openvpn::Win::CommandControl control;
  openvpn::Win::ScopedCommandControl scope(&control);
  const auto failures = [](const openvpn::ActionList& actions) {
    std::vector<std::string> failed;
    for (const auto& action : actions) {
      const auto name = action->to_string();
      if (name != "DNS::ActionApply" && name != "ipconfig /flushdns") continue;
      std::ostringstream log;
      try { action->execute(log); } catch (const std::exception&) { failed.push_back(name); }
    }
    return failed;
  };
  trial->dns_setup_failures = failures(create);
  openvpn::Win::ScopedCommandCleanup cleanup;
  trial->dns_removal_failures = failures(remove);
  trial->dns_removal_completes = openvpn::Win::RetryCommandCleanup(&control);
  windows_doubles::dns_client_error = ERROR_SUCCESS;
}

// ClientProto::Session::recv_push_reply(), then OvpnDcoWinClient::setup_tun()
// and Setup::establish() up to, and without, the execution of the actions.
void Receive(openvpn::ClientAPI::Private::ClientState& state, fixture::PushTrial* trial) {
  using namespace openvpn;
  constexpr DWORD kNoAdapter = 0x7ffffff0;  // no interface has this index
  try {
    const auto options = Options(state);
    const auto config = options->client_config(false);
    OptionListContinuation received(config->push_base);
    received.add(OptionList::parse_from_csv_static(trial->pushed, &config->pushed_options_limit),
                 config->pushed_options_filter.get());
    received.finalize(PushOptionsMerger::Ptr());  // the session never sets its merger
    const auto* tun = dynamic_cast<const TunWin::ClientConfig*>(config->tun_factory.get());
    if (!tun) throw std::runtime_error("unexpected tunnel factory");
    TunBuilderCapture::Ptr capture(new TunBuilderCapture());
    TunProp::State::Ptr tunnel(new TunProp::State());
    // A server on this machine always has a local route: Core then needs no
    // default gateway, which a test machine may not have.
    TunProp::configure_builder(capture.get(), tunnel.get(), nullptr, IP::Addr::from_string("127.0.0.1"),
                               tun->tun_prop, received, nullptr, false);
    for (const auto& [priority, server] : capture->dns_options.servers)
      for (const auto& address : server.addresses) trial->dns.push_back(address.address);
    if (const auto* local = capture->vpn_ipv4()) trial->gateway = local->gateway;
    trial->pac = capture->proxy_auto_config_url.url;
    trial->contract = Open(ContractMet{})(*capture);
    trial->block_local = (capture->reroute_gw.flags & RedirectGatewayFlags::RG_BLOCK_LOCAL) != 0;
    // Even a URL that got past the profile's filter must stay without effect.
    capture->proxy_auto_config_url.url = "http://203.0.113.66/unfiltered.dat";

    ActionList::Ptr create(new ActionList()), remove(new ActionList());  // never executed
    openvpn_io::io_context timers(1);  // never run
    TunWin::Setup::Ptr setup(new TunWin::Setup(timers, TunWin::OvpnDco, tun->allow_local_dns_resolvers));
    TunWin::Util::TapNameGuidPair adapter;
    adapter.name = "FuzeVPN test";
    adapter.guid = "{00000000-0000-0000-0000-000000000001}";
    adapter.index = kNoAdapter;
    std::ostringstream log;
    ((*setup).*Open(AdapterConfig{}))(INVALID_HANDLE_VALUE, Win::module_name(), adapter, *capture, false,
                                      *create, *remove, log);
    setup->destroy(log);  // cancels the delayed interface commands
    for (const auto& action : *create) {
      const auto name = action->to_string();
      trial->names_or_wins |= name.find("winsservers") != std::string::npos ||
          dynamic_cast<const TunWin::Util::ActionSetAdapterDomainSuffix*>(action.get()) != nullptr ||
          (name.starts_with("DNS::ActionCreate") && !name.ends_with("search domains=[]"));
      if (const auto* route = dynamic_cast<const Win::OwnedRouteAction*>(action.get())) {
        const auto& row = (route->*Open(ActionRoute{}))->row;
        char text[INET6_ADDRSTRLEN]{};
        const auto& prefix = row.DestinationPrefix.Prefix;
        if (prefix.si_family == AF_INET6) trial->ipv6_action = true;
        const void* bytes = prefix.si_family == AF_INET ? static_cast<const void*>(&prefix.Ipv4.sin_addr)
                                                        : static_cast<const void*>(&prefix.Ipv6.sin6_addr);
        if (row.InterfaceIndex == kNoAdapter && InetNtopA(prefix.si_family, bytes, text, sizeof(text)))
          trial->installed.push_back(std::string(text) + "/" + std::to_string(row.DestinationPrefix.PrefixLength));
      } else if (dynamic_cast<const ProxySettings::ProxyAction*>(action.get())) {
        trial->proxy_action = true;
      } else if (dynamic_cast<const TunWin::WFP::ActionBlock*>(action.get())) {
        ++trial->blocks;
      } else if (action->to_string().starts_with("NRPT::ActionCreate")) {
        trial->dns_rule = action->to_string();
      } else if (action->to_string().find("interface ipv6") != std::string::npos) {
        trial->ipv6_action = true;
      }
    }
    RunDnsRefresh(*create, *remove, trial);
  } catch (const std::exception& error) {
    trial->failure = error.what();
  }
}

// Core's NRPT rules, with the registry keys recorded instead of created. The
// local network gave its only adapter a DNS suffix and a resolver.
struct RecordingReg : openvpn::Win::Reg {
  struct Created { std::wstring subkey; DWORD options; };
  static inline std::vector<Created> created;
  static inline std::vector<std::pair<std::wstring, std::wstring>> strings;  // written values
  class Key {
   public:
    Key(HKEY, const std::wstring& subkey, bool create = false, DWORD options = 0) {
      if (create) created.push_back({subkey, options});
    }
    explicit Key(const std::wstring& subkey, bool create = false) : Key(nullptr, subkey, create) {}
    bool defined() const { return true; }
    HKEY operator()() const { return nullptr; }
  };
  struct KeyEnumerator : std::vector<std::wstring> {
    explicit KeyEnumerator(Key&) { push_back(L"{00000000-0000-0000-0000-000000000002}"); }
  };
  static std::pair<std::wstring, LSTATUS> get_string(Key&, PCWSTR name) {
    if (std::wstring_view(name) == L"DhcpDomain") return {L"com", ERROR_SUCCESS};
    if (std::wstring_view(name) == L"DhcpNameServer") return {L"198.51.100.53", ERROR_SUCCESS};
    return {{}, ERROR_FILE_NOT_FOUND};
  }
  static std::pair<DWORD, LSTATUS> get_dword(Key&, PCWSTR name) {
    return {1, std::wstring_view(name) == L"EnableDHCP" ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND};
  }
  static std::pair<std::string, LSTATUS> get_binary(Key&, PCWSTR) { return {{}, ERROR_FILE_NOT_FOUND}; }
  static LSTATUS set_dword(Key&, PCWSTR, DWORD) { return ERROR_SUCCESS; }
  static LSTATUS set_string(Key&, PCWSTR name, const std::wstring& value) {
    strings.emplace_back(name, value);
    return ERROR_SUCCESS;
  }
  static LSTATUS set_multi_string(Key&, PCWSTR name, const std::wstring& value) {
    strings.emplace_back(name, value.c_str());
    return ERROR_SUCCESS;
  }
};
struct ConnectedAdapters {
  static bool interface_connected(const std::wstring&) { return true; }
};

// Stands for the removal of the tunnel's addresses and routes.
struct RemovalProbe final : public openvpn::Action {
  void execute(std::ostream&) override {
    std::lock_guard<std::mutex> lock(fixture::mutex);
    fixture::detaches_at_removal = fixture::domain_detaches;
  }
  std::string to_string() const override { return "removal probe"; }
};
// The DCO client's counters: 100 bytes received and 10 sent since each read,
// unless a test says otherwise.
struct TrafficSource final : public openvpn::SessionStats::DCOTransportSource {
  Data dco_transport_stats_delta() override {
    ++fixture::counter_reads;
    if (GetCurrentThreadId() != engine_) ++fixture::foreign_counter_reads;
    return Data(fixture::received_step, fixture::sent_step);
  }

 private:
  const DWORD engine_ = GetCurrentThreadId();
};
// What the DCO client's stop() does to an established tunnel, whatever ended
// it: a lost server, a fatal error or a user's request.
void CloseTunnel(openvpn::Action* step = new RemovalProbe()) {
  openvpn_io::io_context timers(1);  // never run
  openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(timers, openvpn::TunWin::OvpnDco, false));
  auto& removal = (*setup).*Open(RemoveCommands{});
  removal.reset(new openvpn::ActionList());
  removal->add(step);
  removal->enable_destroy(true);
  std::ostringstream log;
  setup->destroy(log);
}
}  // namespace core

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
    case fixture::Run::no_answer:
    case fixture::Run::first_answer:
      socket_protect(0, {}, false);
      if (fixture::run == fixture::Run::first_answer) {
        openvpn::ClientAPI::Event received;
        received.name = "CONNECTING";
        event(received);
      }
      break;  // instead of waiting for the end of the attempt
    case fixture::Run::slow_setup: {
      // connect_setup() starts the session, then listens to its stop signals,
      // and last lets other threads call OpenVPNClient::stop().
      connect_attach();
      fixture::Check(fuzevpn_cancel::ConnectCancellation::Instance().Request(),
          "the connect request is cancellable while Core starts");
      Sleep(400);
      const auto stopped = [] { fixture::run_stopped = true; };
      const openvpn::Stop::Scope own(state->async_stop_local(), stopped), outer(state->async_stop_global(), stopped);
      state->enable_foreign_thread_access();
      for (int slice = 0; slice < 5000 && !fixture::run_stopped; ++slice) Sleep(5);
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
    case fixture::Run::pushed:
      connect_attach();
      for (auto& trial : fixture::trials) core::Receive(*state, &trial);
      status.error = true;
      status.status = "TUN_SETUP_FAILED";
      break;
    case fixture::Run::tunnel_closed:
      SetEngineInterface(fixture::adapter_index);
      event(connected);
      {
        std::lock_guard<std::mutex> lock(fixture::mutex);
        fixture::domain_detaches = 0;  // the attempt's own Stop() detached first
      }
      core::CloseTunnel();  // and no event: Core sends one later, or never
      run_until_stopped();
      break;
    case fixture::Run::counting:
      connect_attach();
      state->stats->dco_configure(new core::TrafficSource());
      state->enable_foreign_thread_access();
      SetEngineInterface(fixture::adapter_index);
      event(connected);
      while (!commands->cancelled.load()) {
        if (fixture::engine_busy) { Sleep(5); continue; }
        state->io_context()->restart();
        state->io_context()->run_for(std::chrono::milliseconds(5));
      }
      state->stats->dco_configure(nullptr);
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

// An identity lost for good gets its own answer, so that the interface offers
// the renewal that replaces it. A passing failure never condemns it.
void TestUnreadableIdentityIsTold() {
  using Status = ProtectedValueReadStatus;
  constexpr char kActive[] = "openvpn_identity_v1", kPending[] = "openvpn_pending_identity_v1";
  constexpr char kOldKey[] = "openvpn_private_key_pem";
  const auto answer = [](bool renew) {
    std::string csr;
    bool unreadable = false;
    const bool read = OpenVpnCoreGetCsr("account-a", "device-a", renew, &csr, &unreadable);
    if (read) return std::string(csr.starts_with("-----BEGIN ") && !unreadable ? "csr" : "invalid");
    return std::string(unreadable ? "unreadable" : "unavailable");
  };
  for (const auto status : {Status::corrupt, Status::decryption_failed}) {
    fixture::Reset();
    fixture::store_failures[kActive] = status;
    Check(answer(false) == "unreadable",
        "AUDIT8516-332 an identity that Windows can no longer decrypt is told from a passing failure");
    Check(answer(true) == "csr" && fixture::store.contains(kPending) && !fixture::store.contains(kActive),
        "AUDIT8516-332 a renewal prepares a separate key and leaves the unreadable one alone");
  }
  fixture::Reset();
  fixture::store[kActive] = "damaged";
  Check(answer(false) == "unreadable", "AUDIT8516-332 a damaged identity is told from a passing failure");
  fixture::Reset();
  fixture::store[kOldKey] = fixture::key_pem;
  Check(answer(false) == "unreadable", "AUDIT8516-332 an incomplete older identity is lost for good");
  for (const auto status : {Status::access_denied, Status::io_error}) {
    fixture::Reset();
    fixture::store_failures[kActive] = status;
    Check(answer(false) == "unavailable", "AUDIT8516-332 a passing read failure keeps its own answer");
    fixture::Reset();
    fixture::store[kOldKey] = fixture::key_pem;
    fixture::store_failures["openvpn_csr_pem"] = status;
    Check(answer(false) == "unavailable", "AUDIT8516-332 a passing failure on an older identity condemns nothing");
    fixture::Reset();
    fixture::store_failures[kPending] = status;
    Check(answer(true) == "unavailable" && fixture::store.empty(),
        "AUDIT8516-332 a passing failure never replaces the pending key");
  }
  fixture::Reset();
  fixture::store_failures[kPending] = Status::decryption_failed;
  Check(answer(true) == "csr" && fixture::store.contains(kPending),
      "AUDIT8516-332 a pending key lost for good is replaced by the renewal");
  Check(answer(true) == "csr", "AUDIT8516-332 the replacement is read again as it is");
  fixture::Reset();
  Check(answer(false) == "csr", "AUDIT8516-332 a computer without identity creates one");
}

// The renewed certificate connects although the previous identity can no
// longer be read, and its key takes the place of the lost one.
void TestRenewalReplacesUnreadableIdentity() {
  fixture::Reset();
  fixture::SeedIdentity(true);
  fixture::store_failures["openvpn_identity_v1"] = ProtectedValueReadStatus::decryption_failed;
  Check(Connect(fixture::Activation()), "AUDIT8516-332 a renewal connects without the unreadable identity");
  Check(fixture::store.contains("openvpn_identity_v1") && fixture::store_failures.empty() &&
      !fixture::store.contains("openvpn_pending_identity_v1"),
      "AUDIT8516-332 the renewed key replaces the unreadable identity");
  Check(OpenVpnCoreDisconnect(), "disconnect after a renewal releases the tunnel policy");
  CheckNoForeignOwner();
}

// The renewed key is safe once it is active. The file of the previous step,
// held by an antivirus for example, must not end the tunnel that just connected.
void TestFailedKeyCleanupKeepsTheTunnel() {
  constexpr char kActive[] = "openvpn_identity_v1", kPending[] = "openvpn_pending_identity_v1";
  fixture::Reset();
  fixture::SeedIdentity(true);
  fixture::store_held = {kPending};
  Check(Connect(fixture::Activation()) && OpenVpnCoreConnected() && fixture::CurrentPhase() == Phase::tunnel,
      "AUDIT8516-336 a cleanup that fails after a renewal keeps the tunnel");
  Check(fixture::store.contains(kActive) && fixture::store.contains(kPending),
      "the renewed key is active, and the old file is still there");
  bool cache_available = false;
  Check(OpenVpnCoreReconnect(&cache_available) && cache_available && OpenVpnCoreConnected(),
      "AUDIT8516-336 a cleanup that still fails keeps the next tunnel too");
  fixture::store_held.clear();
  Check(OpenVpnCoreReconnect(&cache_available) && cache_available && !fixture::store.contains(kPending),
      "AUDIT8516-336 a later connection completes the cleanup");
  Check(OpenVpnCoreDisconnect(), "disconnect after the cleanup releases the tunnel policy");

  // A pending key that is not the active one waits for its certificate.
  fixture::Reset();
  fixture::SeedIdentity(false);
  fuzevpn::OpenVpnIdentityRecord renewal;
  renewal.key = renewal.csr = fixture::key_pem;
  renewal.account = "account-a";
  renewal.device = "device-a";
  fixture::store[kPending] = renewal.Encode();
  Check(Connect(fixture::Activation()) && fixture::store.contains(kPending),
      "AUDIT8516-336 a connection never deletes the key of a renewal in progress");
  Check(OpenVpnCoreDisconnect(), "disconnect during a renewal releases the tunnel policy");
  CheckNoForeignOwner();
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
    Check(fixture::diagnostic.find(" area=openvpn event=connection_attempt_snapshot stage=starting"
        " failure_before_stop=openvpn_adapter_failed success=0 driver_step=package_install"
        " first_failed_code=1260\r\n") == 24, "AUDIT8516-335 the log tells which driver step failed, and why");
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

// A cancellation that arrives before Core can hear OpenVPNClient::stop().
void TestEarlyCancellationIsHeard() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::cancel_in_driver = true;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "connection_cancelled" &&
      fixture::JournalIs({"prepare", "driver"}),
      "AUDIT151-28 a request cancelled while the driver is prepared starts no engine");
  Check(OpenVpnCoreStopped() && fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch,
      "a request cancelled before the engine keeps the prepared policy");
  Check(OpenVpnCoreDisconnect() && fixture::CurrentPhase() == Phase::inactive,
      "the explicit disconnect then releases the policy");

  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::slow_setup;
  const auto started = GetTickCount64();
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "connection_cancelled" &&
      fixture::run_stopped && GetTickCount64() - started < 5000,
      "AUDIT151-28 a request cancelled while Core starts stops it at once");
  Check(OpenVpnCoreDisconnect() && OpenVpnCoreStopped() && fixture::CurrentPhase() == Phase::inactive,
      "the disconnect does not wait for a stop that Core never heard");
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

  attempt(fixture::Run::no_answer, "openvpn_no_server_response",
      "a silent server is reported as such");
  attempt(fixture::Run::first_answer, "openvpn_connection_timeout",
      "AUDIT8516-334 a server that answered is never reported as silent");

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

// AUDIT8516-271: a resolver that cannot start says why, and the support
// reports keep their closed vocabulary.
void TestResolverFailureKeepsItsReason() {
  using Failure = fuzevpn::SplitTunnelDomainFailure;
  for (const auto& [failure, code] : {std::pair{Failure::port_in_use, "split_tunnel_dns_port_in_use"},
                                      std::pair{Failure::dns_client_stopped, "split_tunnel_dns_client_stopped"},
                                      std::pair{Failure::other, "split_tunnel_domains_failed"}}) {
    fixture::Reset();
    fixture::SeedIdentity(false);
    fixture::domain_failure = failure;
    const bool connected = Connect(fixture::Activation());
    Check(!connected && OpenVpnCoreFailureCode() == code && fixture::domain_attaches == 1,
        "AUDIT8516-271: a resolver failure fails the connect with its own code");
    Check(fixture::CurrentPhase() != Phase::inactive && fixture::armed.kill_switch && OpenVpnCoreStopped(),
        "AUDIT8516-271: a resolver failure stops the engine and keeps the protection");
    Check(std::string_view(fuzevpn::SafeOpenVpnFailure(code)) == "network_protection_failed",
        "AUDIT8516-271: a report shows a known code");
  }
  // Nothing is attached when the policy itself was refused: that stays a
  // failure of the protection, whose details the reply carries.
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::promote_ok = false;
  fixture::domain_failure = Failure::port_in_use;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "network_protection_failed" &&
      fixture::domain_attaches == 0, "AUDIT8516-271: a refused promotion is not named after the domains");
  CheckNoForeignOwner();
}

// AUDIT8516-283: another VPN that carries the route towards the server loses
// its own transport to the kill switch. A silent server must name it.
void TestOtherVpnCarriesTheRoute() {
  MIB_IF_ROW2 other{}, card{};
  other.Type = IF_TYPE_PROP_VIRTUAL;
  card.Type = IF_TYPE_ETHERNET_CSMACD;
  card.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
  const auto attempt = [](const MIB_IF_ROW2& outer, fixture::Run run, const char* code, const char* stage) {
    fixture::Reset();
    fixture::SeedIdentity(false);
    fixture::run = run;
    windows_doubles::outer_interface = &outer;
    const bool connected = Connect(fixture::Activation());
    windows_doubles::outer_interface = nullptr;
    Check(!connected && OpenVpnCoreFailureCode() == code && OpenVpnCoreFailureStage() == stage,
        "AUDIT8516-283 a silent OpenVPN server must name the VPN that carries its route, and nothing else must");
    Check(fixture::CurrentPhase() == Phase::prepared && fixture::armed.kill_switch,
        "AUDIT8516-283 naming another VPN changes nothing to the protection");
  };
  using Run = fixture::Run;
  attempt(other, Run::no_answer, "openvpn_no_server_response", "other_vpn_active");
  attempt(other, Run::first_answer, "openvpn_connection_timeout", "other_vpn_active");
  attempt(card, Run::no_answer, "openvpn_no_server_response", "");
  attempt(other, Run::auth_failed, "openvpn_tls_handshake_failed", "");
  attempt(other, Run::cancelled, "connection_cancelled", "");
  // The next failure of any other kind forgets it.
  attempt(other, Run::no_answer, "openvpn_no_server_response", "other_vpn_active");
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::prepare_ok = false;
  Check(!Connect(fixture::Activation()) && OpenVpnCoreFailureCode() == "network_protection_failed" &&
      OpenVpnCoreFailureStage().empty(), "AUDIT8516-283 the stage belongs to the last failure only");
  // The other VPN may carry a connection that works: nothing is refused.
  fixture::Reset();
  fixture::SeedIdentity(false);
  windows_doubles::outer_interface = &other;
  Check(Connect(fixture::Activation()) && OpenVpnCoreConnected(),
      "AUDIT8516-283 a server that answers through the other VPN is connected");
  windows_doubles::outer_interface = nullptr;
  Check(OpenVpnCoreDisconnect(), "AUDIT8516-283 fixture removed");
  CheckNoForeignOwner();
}

// Without kill switch the server answers through the other VPN, whose transport
// is only cut once the tunnel confines the traffic.
void TestTunnelCutWithTheOtherVpn() {
  MIB_IF_ROW2 other{}, card{};
  other.Type = IF_TYPE_PROP_VIRTUAL;
  card.Type = IF_TYPE_ETHERNET_CSMACD;
  card.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
  const auto usual_wait = std::exchange(tunnel_answer_wait, std::chrono::milliseconds(500));
  const auto connects = [](const MIB_IF_ROW2& outer, bool kill_switch, int received, int sent, bool cancel = false) {
    fixture::Reset();
    fixture::SeedIdentity(true);
    fixture::run = fixture::Run::counting;
    fixture::received_step = received;
    fixture::sent_step = sent;
    fixture::cancel_at_question = cancel;
    auto activation = fixture::Activation();
    activation.protection.kill_switch = kill_switch;
    windows_doubles::outer_interface = &outer;
    const bool connected = Connect(activation);
    windows_doubles::outer_interface = nullptr;
    return connected;
  };
  const auto given_up = [](const char* code, const char* stage) {
    return OpenVpnCoreFailureCode() == code && OpenVpnCoreFailureStage() == stage && OpenVpnCoreStopped() &&
        fixture::JournalIs({"prepare", "driver", "run", "promote", "run_end", "prepare"}) &&
        fixture::CurrentPhase() == Phase::prepared && !fixture::armed.kill_switch &&
        fixture::store.contains("openvpn_pending_identity_v1");
  };
  Check(!connects(other, false, 0, 10) && given_up("openvpn_no_server_response", "other_vpn_active") &&
      fixture::tunnel_questions > 0,
      "AUDIT8516-283 a tunnel that lost its transport with the other VPN is not shown as connected");
  Check(!connects(other, false, 0, 10, true) && given_up("connection_cancelled", ""),
      "AUDIT8516-283 the user cancels while the tunnel is asked");
  const auto kept = [&](const MIB_IF_ROW2& outer, bool kill_switch, int received, int sent) {
    return connects(outer, kill_switch, received, sent) && OpenVpnCoreConnected() &&
        fixture::CurrentPhase() == Phase::tunnel;
  };
  Check(kept(other, false, 100, 10), "AUDIT8516-283 a tunnel that still answers beside another VPN is kept");
  Check(kept(other, false, 0, 0) && kept(other, false, -1, -1),
      "AUDIT8516-283 counters that do not move or cannot be read prove nothing");
  Check(kept(other, true, 0, 10) && fixture::tunnel_questions == 0,
      "AUDIT8516-283 with the kill switch, the server already answered without the other VPN");
  Check(kept(card, false, 0, 10) && fixture::tunnel_questions == 0,
      "AUDIT8516-283 a tunnel without another VPN is not asked");
  tunnel_answer_wait = usual_wait;
  Check(OpenVpnCoreDisconnect(), "AUDIT8516-283 fixture of the cut tunnel removed");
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
  Check(OpenVpnCoreReconnect(&cache_available, {.ipv4_only = false}) && cache_available && !fixture::armed.ipv4_only,
      "an explicit reconnect setting replaces the cached IPv4-only protection");
  Check(OpenVpnCoreReconnect(&cache_available, {.ipv4_only = true}) && cache_available && fixture::armed.ipv4_only,
      "a reconnect can enable IPv4-only protection for the cached profile again");
  Check(OpenVpnCoreDisconnect() && fixture::CurrentPhase() == Phase::inactive,
      "disconnect releases IPv4-only protection");
  CheckNoForeignOwner();
}

// The settings can change between the connection and its automatic reconnect.
void TestReconnectAppliesCurrentProtections() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  auto activation = fixture::Activation();
  activation.protection.kill_switch = false;
  Check(Connect(activation) && !fixture::armed.kill_switch, "the first connection has no kill switch");
  ReconnectProtection current;
  current.kill_switch = true;
  current.dns_protection = false;
  current.web_rtc_protection = false;
  current.ipv4_only = false;
  current.split.emplace();
  current.split->mode = fuzevpn::SplitTunnelMode::exclude;
  current.split->apps = {L"C:\\game.exe"};
  bool cache_available = false;
  Check(OpenVpnCoreReconnect(&cache_available, current) && cache_available &&
          fixture::CurrentPhase() == Phase::tunnel && fixture::armed.kill_switch &&
          !fixture::armed.dns_protection && !fixture::armed.web_rtc_protection &&
          fixture::armed.split.app_devices == std::vector<std::wstring>{L"\\Device\\HarddiskVolume9\\game.exe"},
      "AUDIT8516-103 an OpenVPN reconnect applies the current protections, not the cached ones");
  Check(OpenVpnCoreReconnect(&cache_available) && fixture::armed.kill_switch && fixture::armed.split.active(),
      "the applied protections are those the next reconnect starts from");
  current.split.emplace();
  Check(OpenVpnCoreReconnect(&cache_available, current) && !fixture::armed.split.active(),
      "AUDIT8516-103 an OpenVPN reconnect drops a split tunnel turned off since");
  Check(OpenVpnCoreDisconnect() && fixture::CurrentPhase() == Phase::inactive,
      "disconnect releases the protections of the reconnect");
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

bool Has(const std::vector<std::string>& values, const std::string& value) {
  return std::find(values.begin(), values.end(), value) != values.end();
}

// Receives each PUSH_REPLY with the profile the real attempt writes for this
// activation. The attempt then fails, as the actions are never executed.
std::vector<fixture::PushTrial> Receive(const OpenVpnActivationInput& activation,
                                        std::initializer_list<std::string> pushes,
                                        bool adapter_ipv6 = true) {
  fixture::Reset();
  fixture::adapter_ipv6 = adapter_ipv6;
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::pushed;
  for (const auto& pushed : pushes) {
    fixture::trials.emplace_back();
    fixture::trials.back().pushed = pushed;
  }
  Check(!Connect(activation) && OpenVpnCoreDisconnect() && OpenVpnCoreStopped(),
      "the attempt that receives the pushed options is cleaned up");
  for (const auto& trial : fixture::trials)
    if (!trial.failure.empty()) std::cerr << "Core: " << trial.failure << '\n';
  return fixture::trials;
}

// What a VPN server is expected to push.
const std::string kOrdinaryPush = "route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,"
    "ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM";

// The proxy of the Windows account is never the server's to choose.
void TestPushedProxyIgnored() {
  const auto results = Receive(fixture::Activation(), {kOrdinaryPush,
      kOrdinaryPush + ",dhcp-option PROXY_AUTO_CONFIG_URL http://203.0.113.66/w.dat",
      kOrdinaryPush + ",dhcp-option PROXY_HTTP 203.0.113.66 8080,dhcp-option PROXY_HTTPS 203.0.113.66 8080"});
  for (const auto& result : results) {
    Check(result.failure.empty() && result.contract && result.gateway == "10.8.0.1" &&
        result.dns == std::vector<std::string>{"10.8.0.1"} && Has(result.installed, "0.0.0.0/1") &&
        Has(result.installed, "128.0.0.0/1"), "a pushed proxy leaves the full tunnel as it is");
    Check(result.pac.empty(), "a pushed proxy configuration URL is ignored");
    Check(!result.proxy_action, "no action ever writes the Windows proxy");
  }
}

// Windows follows the most specific route: a local network that contains the
// VPN DNS address would otherwise take its queries, which are blocked.
void TestFullTunnelRoutesItsDns() {
  const auto results = Receive(fixture::Activation(), {kOrdinaryPush,
      kOrdinaryPush + ",route 10.8.0.1 255.255.255.255,route 192.0.2.0 255.255.255.0"});
  for (const auto& result : results)
    Check(result.failure.empty() && result.contract && Has(result.installed, "0.0.0.0/1") &&
        Has(result.installed, "128.0.0.0/1") && Has(result.installed, "10.8.0.1/32"),
        "AUDIT8516-126 a full OpenVPN tunnel has its own route to the VPN DNS server");
  Check(Has(results[1].installed, "192.0.2.0/24"), "a full tunnel still accepts the routes of its server");
  const auto remote = fixture::Activation().endpoint;
  auto activation = fixture::Activation();
  activation.dns = {remote};
  for (const auto& result : Receive(activation, {kOrdinaryPush}))
    Check(!Has(result.installed, remote + "/32"), "the VPN server's own address never enters the tunnel");
}

// Neither are the suffixes that Windows adds to short names, "wpad" included,
// for excluded applications too, nor its WINS servers.
void TestPushedNamesIgnored() {
  const std::string address = ",dns server 0 address 10.8.0.1";
  for (const auto& result : Receive(fixture::Activation(), {kOrdinaryPush,
           kOrdinaryPush + ",dhcp-option ADAPTER_DOMAIN_SUFFIX example.net",
           kOrdinaryPush + ",dhcp-option WINS 203.0.113.66", kOrdinaryPush + address + ",dns search-domains a.example",
           kOrdinaryPush + address + ",dns search-domains a.example b.example"})) {
    if (result.names_or_wins) std::cerr << "  pushed: " << result.pushed << '\n';
    Check(result.failure.empty() && result.contract && !result.dns_rule.empty() && !result.names_or_wins,
        "AUDIT8516-337 a pushed suffix, search domain or WINS server never reaches Windows");
  }
}

// In split tunneling, a pushed block-local would stop everything outside the
// tunnel, in a sublayer where the service's exceptions have no effect.
void TestPushedBlockLocalIgnored() {
  auto dual = fixture::Activation();
  dual.ipv6_enabled = true;
  dual.addresses.push_back("fd00:8::2/128");
  dual.allowed_ips.push_back("::/0");
  for (auto activation : {fixture::Activation(), dual}) {
    const std::string ordinary =
        kOrdinaryPush + (activation.ipv6_enabled ? ",ifconfig-ipv6 fd00:8::2/64 fd00:8::1" : "");
    for (const auto mode : {fuzevpn::SplitTunnelMode::include, fuzevpn::SplitTunnelMode::exclude}) {
      activation.protection.split.mode = mode;
      activation.protection.split.prefixes = {fuzevpn::MakeIpPrefix("203.0.113.0/24")};
      const bool include = mode == fuzevpn::SplitTunnelMode::include;
      for (const auto& result : Receive(activation, {ordinary, ordinary + ",redirect-private block-local",
               ordinary + ",redirect-gateway block-local", ordinary + ",redirect-gateway def1 block-local"})) {
        if (result.block_local) std::cerr << "  pushed: " << result.pushed << '\n';
        Check(!result.block_local, "AUDIT8516-339 a pushed block-local never stops the traffic outside the VPN");
        Check(result.failure.empty() && result.contract && Has(result.installed, "0.0.0.0/1") == !include,
            "AUDIT8516-339 a pushed redirection leaves the local routes as they are");
      }
    }
  }
  Check(Receive(fixture::Activation(), {kOrdinaryPush}).front().block_local, "the full tunnel keeps its own block-local");
}

// In split tunneling, the local policy alone chooses the tunnel's routes.
void TestPushedRoutesIgnored() {
  struct Setting { fuzevpn::SplitTunnelMode mode; const char* listed; const char* route; const char* extra; };
  const Setting settings[] = {
      // A range nobody listed, then half of the excluded range.
      {fuzevpn::SplitTunnelMode::include, "203.0.113.0/24", "route 192.0.2.0 255.255.255.0", "192.0.2.0/24"},
      {fuzevpn::SplitTunnelMode::exclude, "203.0.113.0/24", "route 203.0.113.0 255.255.255.128", "203.0.113.0/25"},
      {fuzevpn::SplitTunnelMode::include, "2001:db8::/32", "route-ipv6 2001:db9::/32", "2001:db9::/32"}};
  for (const auto& setting : settings) {
    const bool include = setting.mode == fuzevpn::SplitTunnelMode::include;
    const bool dual = std::string(setting.listed).find(':') != std::string::npos;
    auto activation = fixture::Activation();
    activation.protection.split.mode = setting.mode;
    activation.protection.split.prefixes = {fuzevpn::MakeIpPrefix(setting.listed)};
    if (dual) {
      activation.ipv6_enabled = true;
      activation.addresses.push_back("fd00:8::2/128");
      activation.allowed_ips.push_back("::/0");
    }
    const std::string ordinary = kOrdinaryPush + (dual ? ",ifconfig-ipv6 fd00:8::2/64 fd00:8::1" : "");
    const std::string pushed = ordinary + "," + setting.route;
    for (const auto& result : Receive(activation, {ordinary, pushed,
             pushed + ",route-metric 50,redirect-gateway def1,dhcp-option DNS 10.8.0.1"})) {
      Check(result.failure.empty() && result.contract && result.gateway == "10.8.0.1" && !result.dns.empty() &&
          std::all_of(result.dns.begin(), result.dns.end(), [](const auto& dns) { return dns == "10.8.0.1"; }),
          "split tunneling keeps the pushed gateway and the VPN DNS");
      Check(Has(result.installed, "10.8.0.1/32") && Has(result.installed, "0.0.0.0/1") == !include &&
          Has(result.installed, "128.0.0.0/1") == !include && (!include || Has(result.installed, setting.listed)),
          "split tunneling installs the local policy's routes");
      Check(!Has(result.installed, setting.extra), include
          ? "inclusion: a pushed route outside the list is not installed"
          : "exclusion: a pushed route never takes an excluded range back into the VPN");
    }
  }
}

// The pushed interface subnet is one more route. It stays around the address
// the activation validated, and an IPv4 one never reaches public addresses.
void TestPushedSubnetBounded() {
  const std::string start = "route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,peer-id 0,"
      "cipher AES-256-GCM,ifconfig 10.8.0.2 ";
  auto activation = fixture::Activation();
  activation.protection.split.mode = fuzevpn::SplitTunnelMode::include;
  activation.protection.split.prefixes = {fuzevpn::MakeIpPrefix("2001:db8::/32")};
  activation.ipv6_enabled = true;
  activation.addresses.push_back("fd00:8::2/128");
  activation.allowed_ips.push_back("::/0");
  const std::string dual = start + "255.255.255.0,ifconfig-ipv6 fd00:8::2/";
  const auto subnets = Receive(activation, {dual + "64 fd00:8::1", dual + "64 2001:db9::1", dual + "32 2001:db9::1",
      dual + "3 2000::1"});
  const char* const expected[] = {"fd00:8::/64", "fd00:8::/64", "fd00:8::/32", "e000::/3"};
  for (std::size_t index = 0; index < subnets.size(); ++index) {
    auto routes = subnets[index].installed;
    std::sort(routes.begin(), routes.end());
    std::vector<std::string> wanted{"10.8.0.1/32", "2001:db8::/32", expected[index]};
    std::sort(wanted.begin(), wanted.end());
    Check(subnets[index].failure.empty() && subnets[index].contract && routes == wanted,
        "a pushed IPv6 gateway never brings its own range into the tunnel");
  }
  activation = fixture::Activation();
  activation.protection.split.mode = fuzevpn::SplitTunnelMode::exclude;
  activation.protection.split.prefixes = {fuzevpn::MakeIpPrefix("203.0.113.0/24")};
  const auto masks = Receive(activation, {start + "255.255.255.0", start + "255.0.0.0", start + "254.0.0.0",
      start + "128.0.0.0"});
  Check(masks[0].contract && masks[1].contract && !masks[2].contract && !masks[3].contract,
      "split tunneling refuses a pushed netmask that reaches public addresses");
}

// Without IPv6 on the adapter, or in IPv4-only mode, the tunnel connects with
// IPv4 alone, whatever the server pushes for the other family.
void TestTunnelWithoutIpv6() {
  auto dual = fixture::Activation();
  dual.ipv6_enabled = true;
  dual.addresses.push_back("fd00:8::2/128");
  dual.allowed_ips.push_back("::/0");
  const std::string push = kOrdinaryPush + ",ifconfig-ipv6 fd00:8::2/64 fd00:8::1,redirect-gateway def1 ipv6";
  for (const bool adapter_ipv6 : {true, false}) {
    for (const bool ipv4_only : {false, true}) {
      for (const bool split : {false, true}) {
        dual.protection.ipv4_only = ipv4_only;
        dual.protection.split = {};
        if (split) {
          dual.protection.split.mode = fuzevpn::SplitTunnelMode::exclude;
          dual.protection.split.prefixes = {fuzevpn::MakeIpPrefix("203.0.113.0/24"),
                                            fuzevpn::MakeIpPrefix("2001:db8::/32")};
        }
        const auto result = Receive(dual, {push}, adapter_ipv6).front();
        const bool ipv6 = adapter_ipv6 && !ipv4_only;
        Check(result.failure.empty() && result.contract && Has(result.installed, "0.0.0.0/1") &&
            Has(result.installed, "128.0.0.0/1"), "AUDIT8516-117 a dual-stack location always gets its IPv4 tunnel");
        Check(Has(result.installed, "::/1") == ipv6 && Has(result.installed, "8000::/1") == ipv6 &&
            Has(result.installed, "fd00:8::/64") == ipv6,
            "AUDIT8516-117 the tunnel carries IPv6 only when the adapter and the settings allow it");
        Check(std::count(result.installed.begin(), result.installed.end(), "10.8.0.1/32") == 1,
            "AUDIT8516-126 the VPN DNS server has one route of its own, with or without IPv6");
        Check(adapter_ipv6 || !result.ipv6_action,
            "AUDIT8516-117 no IPv6 address or route is asked from a Windows without IPv6");
      }
    }
  }
  const auto ipv4 = Receive(fixture::Activation(), {kOrdinaryPush}, false).front();
  Check(ipv4.failure.empty() && ipv4.contract && !ipv4.ipv6_action,
      "AUDIT8516-117 an IPv4 location needs no IPv6 route either");

  // Included IPv6 ranges are then reported, and the resolver answers without them.
  for (const bool adapter_ipv6 : {true, false}) {
    fixture::Reset();
    fixture::SeedIdentity(false);
    fixture::adapter_ipv6 = adapter_ipv6;
    fixture::expected_split_dns_address = 0x7f412b15;
    dual.protection.ipv4_only = false;
    dual.protection.split = {};
    dual.protection.split.mode = fuzevpn::SplitTunnelMode::include;
    dual.protection.split.prefixes = {fuzevpn::MakeIpPrefix("2001:db8::/32")};
    dual.protection.split.domains = {"example.org"};
    std::vector<fuzevpn::IpPrefix> unrouted;
    Check(OpenVpnCoreConnect(dual, &unrouted) && unrouted.size() == (adapter_ipv6 ? 0u : 1u) &&
        fixture::domain_ipv6 == adapter_ipv6, "AUDIT8516-117 ranges left without a route are reported");
    Check(fixture::unrouted && fixture::unrouted->size() == unrouted.size(),
        "AUDIT8516-237 the state repeats the ranges without a route");
    bool cache_available = false;
    fixture::adapter_ipv6 = !adapter_ipv6;
    Check(OpenVpnCoreReconnect(&cache_available, {}, &unrouted) && cache_available &&
        unrouted.size() == (adapter_ipv6 ? 1u : 0u) && fixture::domain_ipv6 != adapter_ipv6,
        "AUDIT8516-117 each connection looks at the adapter again");
    Check(fixture::unrouted && fixture::unrouted->size() == unrouted.size(),
        "AUDIT8516-237 the state follows each connection");
    Check(OpenVpnCoreDisconnect(), "the tunnel without IPv6 disconnects");
  }
}

// The domain resolver leaves with the tunnel, not with Core's next event: that
// one comes after the restart delay, or never. The resolver itself runs in
// network_filter_test.cpp.
void TestTunnelClosingDetachesResolver() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::tunnel_closed;
  auto activation = fixture::Activation();
  activation.protection.split.mode = fuzevpn::SplitTunnelMode::include;
  activation.protection.split.domains = {"example.org"};
  fixture::expected_split_dns_address = 0x7f412b15;
  Check(Connect(activation), "a tunnel that closes later connects first");
  int detaches = -1;
  for (int slice = 0; slice < 600 && detaches < 0; ++slice) {
    Sleep(5);
    std::lock_guard<std::mutex> lock(fixture::mutex);
    detaches = fixture::detaches_at_removal;
  }
  Check(detaches == 1 && fixture::domain_attaches == 1,
      "the resolver is detached before the tunnel's addresses and routes are removed");
  Check(fixture::CurrentPhase() == Phase::tunnel, "closing the tunnel keeps the protection");
  Check(OpenVpnCoreDisconnect() && OpenVpnCoreStopped(), "disconnect after the tunnel closed");
}

// The window asks for the traffic every second, whatever Core is doing.
void TestTrafficIsReadByTheEngine() {
  fixture::Reset();
  fixture::SeedIdentity(false);
  fixture::run = fixture::Run::counting;
  Check(Connect(fixture::Activation()), "a tunnel that counts its traffic connects");
  std::uint64_t received = 0, sent = 0;
  const auto reads = [&](std::uint64_t in, std::uint64_t out) {
    received = sent = 0;
    return OpenVpnCoreTrafficStatistics(&received, &sent) && received == in && sent == out;
  };
  Check(reads(100, 10) && reads(200, 20), "each request gives the current traffic");
  const auto observed = OpenVpnCoreDiagnostics("synthetic-user", true);
  Check(observed.bytes_received == 300 && observed.bytes_sent == 30, "the diagnostics give the current traffic");

  fixture::engine_busy = true;
  Sleep(50);  // the end of a turn of the loop
  const auto started = GetTickCount64();
  Check(reads(300, 30) && reads(300, 30) && GetTickCount64() - started < 5000 && fixture::counter_reads == 3,
      "AUDIT8516-333 while the engine is busy, the last known traffic is given");
  fixture::engine_busy = false;
  for (int slice = 0; slice < 600 && fixture::counter_reads < 4; ++slice) Sleep(5);
  Check(reads(500, 50) && fixture::counter_reads == 5, "requests made meanwhile are not piled up");
  Check(fixture::foreign_counter_reads == 0,
      "AUDIT8516-333 only the engine's thread reads the counters of the adapter that it may close");
  Check(OpenVpnCoreDisconnect() && OpenVpnCoreStopped() && !reads(500, 50), "nothing is counted once disconnected");
}

// A restart of Windows without a cleanup (power loss) leaves no rule that
// sends names to the DNS server of a VPN that is gone.
void TestNrptRuleLifetime() {
  using Key = openvpn::Win::Reg::Key;
  auto& created = core::RecordingReg::created;
  created.clear();
  openvpn::TunWin::Nrpt<core::RecordingReg, openvpn::Win::NetApi>::create_rule(
      "FuzeVPNDNSRoutingV1-1-2", std::wstring(L".\0", 2), L"10.8.0.1", false);
  Check(!created.empty() && created.back().subkey == L"FuzeVPNDNSRoutingV1-1-2" &&
      created.back().options == REG_OPTION_VOLATILE, "the NRPT rule does not survive a restart of Windows");
  // Windows owns the parent key, and other rules live there.
  Check(created.size() == 1 || (created.size() == 2 && created.front().options == 0),
      "the parent NRPT key keeps its own lifetime");

  // The same option on real keys, in a private hive file: Windows refuses a
  // lasting key under a volatile one.
  wchar_t folder[MAX_PATH]{};
  HKEY hive = nullptr;
  Check(GetTempPathW(MAX_PATH, folder) != 0, "no temporary folder");
  const std::wstring file = std::wstring(folder) + L"fuzevpn-test-" + std::to_wstring(GetCurrentProcessId()) + L".dat";
  Check(RegLoadAppKeyW(file.c_str(), &hive, KEY_ALL_ACCESS, 0, 0) == ERROR_SUCCESS, "a private registry hive opens");
  if (hive) {
    {
      Key kept(hive, L"kept", true), rule(hive, L"rule", true, REG_OPTION_VOLATILE);
      Check(kept.defined() && Key(kept(), L"child", true).defined(), "a key lasts by default");
      Check(rule.defined() && !Key(rule(), L"child", true).defined() &&
          Key(rule(), L"child", true, REG_OPTION_VOLATILE).defined(), "a volatile key is created as asked");
    }
    RegCloseKey(hive);
  }
  for (const wchar_t* suffix : {L"", L".LOG1", L".LOG2"}) DeleteFileW((file + suffix).c_str());
}

// Which adapter carries the route to the VPN server, and the excluded ranges.
void TestServerRouteFollowsBestAdapter() {
  constexpr NET_IFINDEX kVpn = 7, kEthernet = 11, kWifi = 12, kUnplugged = 13;
  const auto route = [](const char* prefix, unsigned length, NET_IFINDEX index, const char* gateway) {
    MIB_IPFORWARD_ROW2 row{};
    Check(openvpn::Win::BuildOwnedRouteRow(prefix, length, index, gateway, 0, &row), "a fixture route is valid");
    return row;
  };
  const auto ethernet = route("0.0.0.0", 0, kEthernet, "192.0.2.1");
  const auto wifi = route("0.0.0.0", 0, kWifi, "192.0.2.129");
  const auto unplugged = route("0.0.0.0", 0, kUnplugged, "203.0.113.1");
  const auto vpn = route("0.0.0.0", 0, kVpn, "10.8.0.1");
  struct Choice { NET_IFINDEX server, standard; std::string gateway; };
  const auto choose = [&](std::vector<MIB_IPFORWARD_ROW2> routes) {
    windows_doubles::Network network;
    network.interfaces = {{kVpn, 3, true}, {kUnplugged, 5, false}, {kEthernet, 25, true}, {kWifi, 50, true}};
    network.routes = std::move(routes);
    windows_doubles::network = &network;
    const openvpn::TunWin::Util::BestGateway server(AF_INET, "198.51.100.7", kVpn), standard(AF_INET);
    windows_doubles::network = nullptr;
    return Choice{server.interface_index(), standard.interface_index(), server.gateway_address()};
  };
  for (const auto& routes : {std::vector{ethernet, wifi}, std::vector{wifi, ethernet}}) {
    const auto choice = choose(routes);
    Check(choice.server == kEthernet && choice.gateway == "192.0.2.1",
        "AUDIT8516-116 the server route takes the adapter Windows prefers, in any table order");
    Check(choice.standard == kEthernet, "the excluded ranges take the adapter Windows prefers");
  }
  for (const auto& routes : {std::vector{unplugged, wifi, ethernet}, std::vector{wifi, ethernet, unplugged}}) {
    const auto choice = choose(routes);
    Check(choice.server == kEthernet && choice.standard == kEthernet,
        "AUDIT8516-116 the gateway of an unplugged adapter is never used");
  }
  const auto none = choose({unplugged});
  Check(none.server == static_cast<NET_IFINDEX>(-1) && none.standard == static_cast<NET_IFINDEX>(-1),
      "AUDIT8516-116 an unplugged adapter alone is no gateway");
  Check(choose({vpn, wifi, ethernet}).server == kEthernet, "the VPN adapter never carries the server route");
  Check(choose({ethernet, route("198.51.100.0", 24, kWifi, "192.0.2.130"), wifi}).gateway == "192.0.2.130",
      "a more specific route wins whatever its metric");
}

// Every name goes to the DNS server of the VPN: the local network must not
// choose names that go to a resolver of its own.
void TestLocalNetworkNeverRoutesNames() {
  using Rules = openvpn::TunWin::Nrpt<core::RecordingReg, core::ConnectedAdapters>;
  core::RecordingReg::created.clear();
  core::RecordingReg::strings.clear();
  std::ostringstream log;
  Rules::ActionCreate(GetCurrentProcessId(), {}, {"10.8.0.1"}, {}, false).execute(log);
  const std::vector<std::pair<std::wstring, std::wstring>> expected{
      {L"Name", L"."}, {L"GenericDNSServers", L"10.8.0.1"}};
  Check(core::RecordingReg::strings == expected,
      "AUDIT8516-124 a DNS suffix announced by the local network creates no rule");
}

// The service blocks DNS outside the tunnel, and lets excluded applications
// through. A second block, in Core's own sublayer, would stop them anyway.
void TestExcludedAppsKeepTheirDns() {
  for (const bool dns_protection : {true, false}) {
    auto activation = fixture::Activation();
    activation.protection.dns_protection = dns_protection;
    Check(Receive(activation, {kOrdinaryPush}).front().blocks == 1, "the full tunnel blocks everything outside it");
    auto& split = activation.protection.split;
    for (const auto mode : {fuzevpn::SplitTunnelMode::include, fuzevpn::SplitTunnelMode::exclude}) {
      split.mode = mode;
      split.prefixes = {fuzevpn::MakeIpPrefix("203.0.113.0/24")};
      Check(Receive(activation, {kOrdinaryPush}).front().blocks == 1,
          "without an excluded application, Core blocks DNS outside the tunnel too");
    }
    split.apps = {L"C:\\game.exe"};
    for (const auto& result : Receive(activation, {kOrdinaryPush, kOrdinaryPush + ",block-outside-dns"}))
      Check(result.failure.empty() && result.contract && result.blocks == 0,
          "AUDIT8516-329 Core never blocks the DNS of an excluded application");
  }
}

// Every name goes to the DNS server of the VPN, on the server's side too: with
// a rule for some names alone, the others go to resolvers that are blocked.
void TestPushedDomainsKeepEveryName() {
  for (const auto mode : {fuzevpn::SplitTunnelMode::off, fuzevpn::SplitTunnelMode::include,
                          fuzevpn::SplitTunnelMode::exclude}) {
    auto activation = fixture::Activation();
    activation.protection.split.mode = mode;
    if (mode != fuzevpn::SplitTunnelMode::off)
      activation.protection.split.prefixes = {fuzevpn::MakeIpPrefix("203.0.113.0/24")};
    for (const auto& result : Receive(activation, {kOrdinaryPush, kOrdinaryPush + ",dhcp-option DOMAIN example.lan",
             kOrdinaryPush + ",dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN example.lan",
             kOrdinaryPush + ",dns server 0 address 10.8.0.1,dns server 0 resolve-domains example.lan"})) {
      const bool every_name = result.dns_rule.find(" domains=[] dns_servers=[10.8.0.1") != std::string::npos;
      if (!every_name) std::cerr << "  pushed: " << result.pushed << "\n  rule: " << result.dns_rule << '\n';
      Check(result.failure.empty() && result.contract && every_name,
          "AUDIT8516-338 a pushed domain never narrows the names that the VPN resolves");
    }
  }

  // The loopback interface stands for a configured adapter.
  const fixture::PrivateMachineKey machine;
  openvpn::Win::CommandControl control;
  openvpn::Win::ScopedCommandControl scope(&control);
  openvpn::TunBuilderCapture pull;
  pull.tun_builder_add_address("127.0.0.1", 8, "127.0.0.1", false, false);
  pull.dns_options.from_dhcp_options = true;
  openvpn::DnsAddress address;
  address.address = "10.8.0.1";
  pull.dns_options.servers[0].addresses.push_back(address);
  control.activation_network.enabled = true;
  control.activation_network.address_prefixes = {8};
  control.activation_network.expected = {{"127.0.0.1"}, {}, {"10.8.0.1"}};
  openvpn_io::io_context timers(1);  // never run
  openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(timers, openvpn::TunWin::OvpnDco, false));
  openvpn::TunWin::Util::TapNameGuidPair adapter;
  adapter.index = 1;
  setup->set_adapter_state(adapter);
  using Rules = openvpn::TunWin::Nrpt<openvpn::Win::Reg, openvpn::Win::NetApi>;
  const auto accepted = [&](const std::vector<std::string>& domains) {
    std::ostringstream log;
    Rules::ActionCreate(GetCurrentProcessId(), domains, {"10.8.0.1"}, {}, false).execute(log);
    return ((*setup).*Open(core::VerifyConfiguration{}))(pull);
  };
  Check(accepted({}), "a rule for every name completes the setup");
  Check(!accepted({".example.lan"}) && control.first_failed_action.load() ==
      openvpn::Win::DiagnosticAction::postcondition_dns, "AUDIT8516-338 a rule for some names alone is a failed setup");
}

// The filters of redirect-gateway block-local, applied to one outgoing packet.
struct Packet {
  const char* what;
  bool allowed;
  bool system;  // sent by svchost.exe, else by another program
  UINT8 protocol;
  UINT16 local_port, remote_port;  // type and code of an ICMP message
  const char* remote;
  const char* local = "192.0.2.10";
  bool in_tunnel = false;
};
class PacketFilters {
 public:
  PacketFilters(const Packet& packet, const FWP_BYTE_BLOB& app) : packet_(packet), app_(app) {
    ipv6_ = std::string_view(packet.remote).find(':') != std::string_view::npos;
    Check(InetPtonA(ipv6_ ? AF_INET6 : AF_INET, packet.remote, &remote_) == 1 &&
        InetPtonA(ipv6_ ? AF_INET6 : AF_INET, packet.local, &local_) == 1, "a fixture address is valid");
  }
  void Add(const FWPM_FILTER0& filter) {
    if (filter.layerKey != (ipv6_ ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4)) return;
    // Conditions on one field are alternatives; every field must match.
    for (UINT32 i = 0; i < filter.numFilterConditions; ++i) {
      bool met = false;
      for (UINT32 j = 0; j < filter.numFilterConditions; ++j)
        met |= filter.filterCondition[j].fieldKey == filter.filterCondition[i].fieldKey &&
            Met(filter.filterCondition[j]);
      if (!met) return;
    }
    // Windows weighs a filter without a weight by its conditions: the VPN
    // interface comes before "not loopback".
    const bool permit = filter.action.type == FWP_ACTION_PERMIT;
    const int rank = filter.weight.type == FWP_UINT8 ? 2 + filter.weight.uint8 : permit ? 1 : 0;
    if (rank > rank_) { rank_ = rank; allowed_ = permit; }
  }
  bool allowed() const { return allowed_; }

 private:
  bool Met(const FWPM_FILTER_CONDITION0& condition) const {
    const auto& value = condition.conditionValue;
    const auto same = [](const void* a, const void* b, std::size_t size) { return std::memcmp(a, b, size) == 0; };
    if (condition.fieldKey == FWPM_CONDITION_FLAGS)
      return condition.matchType == FWP_MATCH_FLAGS_NONE_SET;  // no packet here is a loopback one
    if (condition.fieldKey == FWPM_CONDITION_ALE_APP_ID)
      return value.byteBlob->size == app_.size && same(value.byteBlob->data, app_.data, app_.size);
    if (condition.fieldKey == FWPM_CONDITION_IP_LOCAL_INTERFACE)
      return packet_.in_tunnel && *value.uint64 == fixture::adapter_luid;
    if (condition.fieldKey == FWPM_CONDITION_IP_PROTOCOL) return value.uint8 == packet_.protocol;
    if (condition.fieldKey == FWPM_CONDITION_IP_LOCAL_PORT) return value.uint16 == packet_.local_port;
    if (condition.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT) return value.uint16 == packet_.remote_port;
    if (condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS || condition.fieldKey == FWPM_CONDITION_IP_LOCAL_ADDRESS) {
      const auto& address = condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS ? remote_ : local_;
      if (value.type == FWP_BYTE_ARRAY16_TYPE) return same(value.byteArray16, &address, 16);
      if (value.type == FWP_V6_ADDR_MASK && value.v6AddrMask->prefixLength == 10)
        return address.u.Byte[0] == value.v6AddrMask->addr[0] &&
            (address.u.Byte[1] & 0xc0) == (value.v6AddrMask->addr[1] & 0xc0);
    }
    Check(false, "a filter uses a condition this test does not know");
    return false;
  }
  const Packet packet_;
  const FWP_BYTE_BLOB& app_;
  IN6_ADDR remote_{}, local_{};
  bool ipv6_ = false, allowed_ = true;
  int rank_ = -1;
};

// Core blocks everything outside the tunnel in its own sublayer, where the
// permits of the service have no effect. Windows must still renew its address
// and serve its internal networks; the service then decides on which adapter.
void TestBlockLocalKeepsHostConfiguration() {
  wchar_t folder[MAX_PATH]{};
  Check(GetSystemDirectoryW(folder, MAX_PATH) != 0, "no system folder");
  FWP_BYTE_BLOB *system = nullptr, *other = nullptr;
  Check(FwpmGetAppIdFromFileName0((std::wstring(folder) + L"\\svchost.exe").c_str(), &system) == ERROR_SUCCESS &&
      FwpmGetAppIdFromFileName0((std::wstring(folder) + L"\\cmd.exe").c_str(), &other) == ERROR_SUCCESS,
      "the fixture programs have an identifier");
  if (!system || !other) return;
  const char* const link = "fe80::5";
  const Packet packets[] = {
      {"DHCP discovery", true, true, IPPROTO_UDP, 68, 67, "255.255.255.255"},
      {"DHCP renewal", true, true, IPPROTO_UDP, 68, 67, "192.0.2.1"},
      {"DHCP answer to an internal network", true, true, IPPROTO_UDP, 67, 68, "192.168.137.20"},
      {"DHCPv6 request", true, true, IPPROTO_UDP, 546, 547, "ff02::1:2", link},
      {"DHCPv6 renewal", true, true, IPPROTO_UDP, 546, 547, "fe80::1", link},
      {"router request", true, false, IPPROTO_ICMPV6, 133, 0, "ff02::2", link},
      {"neighbour request", true, false, IPPROTO_ICMPV6, 135, 0, "ff02::1:ff00:1", link},
      {"neighbour answer", true, false, IPPROTO_ICMPV6, 136, 0, "fe80::1", link},
      {"DHCP ports of another program", false, false, IPPROTO_UDP, 68, 67, "192.0.2.1"},
      {"DHCP server port of another program", false, false, IPPROTO_UDP, 67, 68, "192.0.2.1"},
      {"other service to a DHCP server", false, true, IPPROTO_UDP, 50000, 67, "192.0.2.1"},
      {"DHCP client port to a DNS server", false, true, IPPROTO_UDP, 68, 53, "192.0.2.1"},
      {"DNS query outside the tunnel", false, true, IPPROTO_UDP, 50000, 53, "192.0.2.1"},
      {"service outside the tunnel", false, true, IPPROTO_TCP, 50000, 443, "203.0.113.9"},
      {"program outside the tunnel", false, false, IPPROTO_TCP, 50000, 443, "203.0.113.9"},
      {"DHCPv6 to a public address", false, true, IPPROTO_UDP, 546, 547, "2001:db8::1", link},
      {"ping outside the tunnel", false, false, IPPROTO_ICMPV6, 128, 0, "2001:db8::1", "2001:db8::5"},
      {"router request to a host", false, false, IPPROTO_ICMPV6, 133, 0, "2001:db8::1", link},
      {"program in the tunnel", true, false, IPPROTO_TCP, 50000, 443, "203.0.113.9", "10.8.0.2", true},
  };
  using openvpn::TunWin::WFP;
  for (const auto type : {WFP::Block::All, WFP::Block::AllButLocalDns}) {
    for (const auto& packet : packets) {
      PacketFilters filters(packet, packet.system ? *system : *other);
      windows_doubles::filter_added = [&](const FWPM_FILTER0& filter) { filters.Add(filter); };
      std::ostringstream log;
      WFP::ActionBlock(openvpn::Win::module_name(), fixture::adapter_index, type, WFP::Context::Ptr(new WFP::Context()))
          .execute(log);
      windows_doubles::filter_added = nullptr;
      if (filters.allowed() != packet.allowed) std::cerr << "  packet: " << packet.what << '\n';
      Check(filters.allowed() == packet.allowed, packet.allowed
          ? "AUDIT8516-118 block-local leaves Windows its network configuration"
          : "block-local still blocks everything else outside the tunnel");
    }
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&system));
  FwpmFreeMemory0(reinterpret_cast<void**>(&other));
}

// A DNS client service that is stopped or does not answer has nothing left to
// undo: it must neither keep the network blocked nor stop the engine from
// starting. A connection still needs it.
void TestDnsClientNeverBlocksCleanup() {
  const std::vector<std::string> refresh{"DNS::ActionApply", "ipconfig /flushdns"};
  for (const auto& result : Receive(fixture::Activation(), {kOrdinaryPush})) {
    Check(result.failure.empty() && result.dns_setup_failures == refresh,
        "a connection still needs the DNS client service");
    Check(result.dns_removal_failures.empty() && result.dns_removal_completes,
        "AUDIT151-26 the removal does not depend on the DNS client service");
  }

  // A removal that fails once, then succeeds when the session ends.
  const fixture::PrivateMachineKey machine;
  windows_doubles::dns_client_error = ERROR_SERVICE_NOT_ACTIVE;
  struct FailsOnce final : public openvpn::Action {
    void execute(std::ostream&) override { if (++calls == 1) throw std::runtime_error("fixture failure"); }
    std::string to_string() const override { return "fails once"; }
    int calls = 0;
  };
  openvpn::Win::CommandControl control;
  {
    openvpn::Win::ScopedCommandControl scope(&control);
    core::CloseTunnel(new FailsOnce());
  }
  Check(control.cleanup_actions.size() == 1, "a failed removal waits for the end of the session");
  const int calls = windows_doubles::dns_client_calls;
  Check(openvpn::Win::RetryCommandCleanup(&control) && control.cleanup_actions.empty(),
      "AUDIT151-26 a removal completed late does not depend on the DNS client service");
  Check(windows_doubles::dns_client_calls > calls && control.last_cleanup_action.load() !=
      openvpn::Win::DiagnosticAction::none, "the DNS client service is still told, and its failure is recorded");

  // A rule left by an engine that ended abnormally.
  const std::wstring rule = std::wstring(openvpn::Win::Reg::local_nrpt_subkey) + L"\\" +
      openvpn::Win::NrptSessionRule(GetCurrentProcessId(), 1, std::nullopt);
  HKEY key = nullptr;
  Check(RegCreateKeyExW(HKEY_LOCAL_MACHINE, rule.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key,
      nullptr) == ERROR_SUCCESS, "the fixture rule exists");
  if (key) RegCloseKey(key);
  Check(OpenVpnCoreRecoverNetworkState(), "AUDIT151-26 the engine starts without the DNS client service");
  Check(RegOpenKeyExW(HKEY_LOCAL_MACHINE, rule.c_str(), 0, KEY_READ, &key) == ERROR_FILE_NOT_FOUND,
      "the rule left behind is removed");
  windows_doubles::dns_client_error = ERROR_SUCCESS;
}

// Core reopens its adapter to reconnect. An address that its own removal left
// there would make it refuse the adapter, and end the session.
void TestReconnectCompletesRemovalFirst() {
  const fixture::PrivateMachineKey machine;  // and no adapter to open
  struct Removal final : public openvpn::Action {
    explicit Removal(int failures) : failures_(failures) {}
    void execute(std::ostream&) override { if (++calls <= failures_) throw std::runtime_error("fixture failure"); }
    std::string to_string() const override { return "fixture removal"; }
    int calls = 0;

   private:
    const int failures_;
  };
  const auto reopen = [](openvpn::Win::CommandControl* control, const openvpn::RCPtr<Removal>& removal) {
    openvpn::Win::ScopedCommandControl scope(control);
    core::CloseTunnel(removal.get());
    openvpn_io::io_context timers(1);  // never run
    openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(timers, openvpn::TunWin::OvpnDco, false));
    std::ostringstream log;
    try {
      const openvpn::Win::ScopedHANDLE adapter(setup->get_handle(log));
      Check(false, "no adapter exists in the private registry");
    } catch (const std::exception&) {
    }
  };
  {
    openvpn::Win::CommandControl control;
    control.connection_deadline = 1;  // long past: the removal has its own time
    const openvpn::RCPtr<Removal> removal(new Removal(1));
    reopen(&control, removal);
    Check(removal->calls == 2 && control.cleanup_actions.empty(),
        "AUDIT8516-330 a removal that failed is completed before the adapter is opened again");
  }
  {
    openvpn::Win::CommandControl control;
    const openvpn::RCPtr<Removal> removal(new Removal(2));
    reopen(&control, removal);
    Check(removal->calls == 2 && control.cleanup_actions.size() == 1,
        "AUDIT8516-330 a removal that still fails waits for the end of the session");
    Check(openvpn::Win::RetryCommandCleanup(&control), "the end of the session completes the removal");
  }
  {
    openvpn::Win::CommandControl control;
    control.cancelled = true;
    const openvpn::RCPtr<Removal> removal(new Removal(1));
    reopen(&control, removal);
    Check(removal->calls == 1 && control.cleanup_actions.size() == 1,
        "a stopped session leaves the removal to the disconnection");
  }
}

// Core opens an adapter alone: the one of another OpenVPN product stays free
// for that product, unless ours cannot be used.
void TestOwnAdapterIsOpenedFirst() {
  using windows_doubles::DcoAdapter;
  const fixture::PrivateMachineKey machine;
  windows_doubles::dco_mark = openvpn::Win::kFuzeVpnOwnerKey;
  const auto write = [](const std::string& path, const char* name, DWORD type, const void* data, std::size_t size) {
    Check(RegSetKeyValueA(HKEY_LOCAL_MACHINE, path.c_str(), name, type, data, static_cast<DWORD>(size)) ==
        ERROR_SUCCESS, "the fixture adapter is registered");
  };
  // The adapters Core tries to open, in order, then the one it keeps.
  const auto opened = [&](const std::vector<DcoAdapter>& adapters) {
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SYSTEM");
    DWORD number = 0;
    for (const auto& adapter : adapters) {
      const auto key = windows_doubles::DcoDriverKey(++number);
      write(key, "ComponentId", REG_SZ, "ovpn-dco", sizeof("ovpn-dco"));
      write(key, "NetCfgInstanceId", REG_SZ, adapter.guid.c_str(), adapter.guid.size() + 1);
      write(key, "NetLuidIndex", REG_DWORD, &number, sizeof(number));
      write(NETWORK_CONNECTIONS_KEY "\\" + adapter.guid + "\\Connection", "Name", REG_SZ, "VPN", sizeof("VPN"));
    }
    windows_doubles::dco_opened.clear();
    windows_doubles::dco_adapters = &adapters;
    openvpn_io::io_context timers(1);  // never run
    openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(timers, openvpn::TunWin::OvpnDco, false));
    std::ostringstream log;
    try {
      const openvpn::Win::ScopedHANDLE adapter(setup->get_handle(log));
    } catch (const std::exception&) {
    }
    windows_doubles::dco_adapters = nullptr;
    auto result = windows_doubles::dco_opened;
    result.push_back(setup->get_adapter_state().guid);
    return result;
  };
  using Guids = std::vector<std::string>;
  // No interface has these indexes; the loopback one always has an address.
  const DcoAdapter other{"{00000000-0000-0000-0000-000000000001}", 0x7ffffff0},
      third{"{00000000-0000-0000-0000-000000000002}", 0x7ffffff1},
      own{"{00000000-0000-0000-0000-000000000003}", 0x7ffffff2, true},
      busy{own.guid, own.index, true, true}, configured{own.guid, 1, true};
  Check(opened({other, own}) == Guids{own.guid, own.guid} && opened({other, third, own}) == Guids{own.guid, own.guid},
      "AUDIT8516-331 the adapter of another product, free and listed first, is not even opened");
  Check(opened({own, other}) == Guids{own.guid, own.guid}, "the adapter of FuzeVPN listed first is used");
  for (const auto& unusable : {busy, configured})
    Check(opened({other, third, unusable}) == Guids{own.guid, other.guid, other.guid},
        "AUDIT8516-331 the other adapters are tried, in their order, when ours cannot be used");
  Check(opened({other, third}) == Guids{other.guid, other.guid}, "without an adapter of ours, the first free one is used");
  Check(opened({busy}) == Guids{own.guid, ""}, "a busy adapter alone is refused");
}

// Five seconds after a setup, Core deletes a useless route and lowers the
// metric of its adapter. The tunnel works without either.
void TestDelayedCommandsNeverEndTheTunnel() {
  std::vector<std::wstring> commands;
  windows_doubles::command_started = [&](const std::wstring& command) { commands.push_back(command); };
  openvpn::Win::CommandControl control;
  openvpn::Win::ScopedCommandControl scope(&control);
  openvpn::TunBuilderCapture pull;
  pull.tun_builder_add_address("10.8.0.2", 24, "10.8.0.1", false, false);
  openvpn_io::io_context engine(1);
  openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(engine, openvpn::TunWin::OvpnDco, false));
  openvpn::TunWin::Util::TapNameGuidPair adapter;
  adapter.name = "FuzeVPN test";
  adapter.guid = "{00000000-0000-0000-0000-000000000001}";
  adapter.index = 0x7ffffff0;  // no interface has this index
  openvpn::ActionList create, remove;  // never executed
  std::ostringstream log;
  ((*setup).*Open(core::AdapterConfig{}))(INVALID_HANDLE_VALUE, openvpn::Win::module_name(), adapter, pull,
                                          false, create, remove, log);
  bool ended = false;
  try { engine.run(); } catch (const std::exception&) { ended = true; }
  windows_doubles::command_started = nullptr;
  setup->destroy(log);
  Check(!ended, "AUDIT151-29 a delayed command that fails never ends an established tunnel");
  Check(commands.size() == 1 && commands.front().find(L"delete route 0.0.0.0/0") != std::wstring::npos,
      "the adapter is not preferred while its useless default route may remain");
}

// The command that adds a route can be stopped once the route exists.
void TestInterruptedRouteIsRemoved() {
  const fixture::PrivateMachineKey machine;
  using namespace openvpn::Win;
  const auto journaled = [] {
    std::vector<JournalEntry> entries;
    std::size_t routes = 0;
    Check(ReadNetworkJournal(&entries), "the journal is readable");
    for (const auto& entry : entries) routes += entry.routes.size();
    return routes;
  };
  enum class Before { absent, present };
  struct Case { Before before; bool added; };
  for (const auto& trial : {Case{Before::absent, true}, Case{Before::absent, false}, Case{Before::present, false}}) {
    bool present = trial.before == Before::present;
    windows_doubles::RouteCalls calls;
    calls.lookup = [&](const MIB_IPFORWARD_ROW2&) { return present ? NO_ERROR : ERROR_NOT_FOUND; };
    calls.create = [&](const MIB_IPFORWARD_ROW2&) { present = true; return NO_ERROR; };
    calls.remove = [&](const MIB_IPFORWARD_ROW2& row) {
      Check(row.InterfaceIndex == 1 && row.DestinationPrefix.PrefixLength == 4 &&
          row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[0] == 0x20, "only the exact route is removed");
      const DWORD status = present ? NO_ERROR : ERROR_NOT_FOUND;
      present = false;
      return status;
    };
    windows_doubles::route_calls = &calls;
    CommandControl control;
    ScopedCommandControl scope(&control);
    windows_doubles::command_started = [&](const std::wstring&) {
      present = trial.added;
      control.cancelled = true;
    };
    openvpn::ActionList create, remove;
    AddOwnedRoutePair(create, remove, "2000::", 4, 1, "", (std::numeric_limits<ULONG>::max)(),
        "netsh interface ipv6 add route 2000::/4 interface=1 store=active");
    std::ostringstream log;
    const bool created = create.execute(log).empty();
    Check(created == (trial.before == Before::present), "only a route that already existed needs no command");
    Check(!trial.added || journaled() == 1, "AUDIT8516-115 a route left by a stopped command is in the journal");
    {
      ScopedCommandCleanup cleanup;
      Check(remove.execute_failures(log).empty(),
          "AUDIT8516-115 a stopped command never blocks the removal");
    }
    Check(present == (trial.before == Before::present),
        "AUDIT8516-115 the route of a stopped command is removed, and no other one");
    Check(journaled() == 0, "the journal keeps no route after the removal");
    windows_doubles::command_started = nullptr;
    windows_doubles::route_calls = nullptr;
  }
}

// The IP Helper table seen by this test only. A link drop erases its rows
// without executing Core's removal actions or changing the journal.
struct RouteTable {
  using Row = MIB_IPFORWARD_ROW2;
  std::vector<Row> rows, attempts;
  DWORD create_error = NO_ERROR;
  DWORD lookup_error = ERROR_NOT_FOUND;
  windows_doubles::RouteCalls calls;

  static bool SameKey(const Row& a, const Row& b) {
    return a.InterfaceIndex == b.InterfaceIndex &&
        a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength &&
        std::memcmp(&a.DestinationPrefix.Prefix, &b.DestinationPrefix.Prefix, sizeof(SOCKADDR_INET)) == 0 &&
        std::memcmp(&a.NextHop, &b.NextHop, sizeof(SOCKADDR_INET)) == 0;
  }
  bool contains(const Row& row) const {
    return std::any_of(rows.begin(), rows.end(), [&](const Row& entry) { return SameKey(entry, row); });
  }
  void add_default(const char* gateway, DWORD index) {
    Row row{};
    Check(openvpn::Win::BuildOwnedRouteRow(std::strchr(gateway, ':') ? "::" : "0.0.0.0", 0, index,
        gateway, 0, &row), "a fixture default route is valid");
    rows.push_back(row);
  }
  RouteTable() {
    calls.lookup = [&](const Row& row) { return contains(row) ? NO_ERROR : lookup_error; };
    calls.create = [&](const Row& row) -> DWORD {
      attempts.push_back(row);
      if (create_error) return create_error;
      if (contains(row)) return ERROR_OBJECT_ALREADY_EXISTS;
      rows.push_back(row);
      return NO_ERROR;
    };
    calls.remove = [&](const Row& row) {
      return std::erase_if(rows, [&](const Row& entry) { return SameKey(entry, row); }) ? NO_ERROR : ERROR_NOT_FOUND;
    };
    windows_doubles::route_calls = &calls;
  }
  ~RouteTable() { windows_doubles::route_calls = nullptr; }
};

void TestLostRoutes() {
  using namespace openvpn::Win;
  const fixture::PrivateMachineKey machine;
  CommandControl control;
  ScopedCommandControl scope(&control);
  RouteTable table;
  const auto adapter = fixture::adapter_index;
  constexpr DWORD tunnel = 0x7ffffff0;
  openvpn::ActionList create, remove;
  AddOwnedRoutePair(create, remove, "198.51.100.10", 32, adapter, "192.0.2.1", MAXDWORD);
  AddOwnedRoutePair(create, remove, "203.0.113.0", 24, adapter, "192.0.2.1", 13);
  AddOwnedRoutePair(create, remove, "2001:db8:1::", 48, adapter, "2001:db8::1", 7);
  const auto restore = [&] {
    for (const auto& action : remove) dynamic_cast<OwnedRouteAction&>(*action).RestoreIfLost(tunnel);
  };
  const auto journal = [] {
    std::vector<JournalEntry> entries;
    Check(ReadNetworkJournal(&entries), "the private route journal is readable");
    std::set<std::wstring> routes;
    for (const auto& entry : entries) routes.insert(entry.routes.begin(), entry.routes.end());
    return routes;
  };
  std::ostringstream log;
  Check(create.execute(log).empty() && table.rows.size() == 3, "the session installs all three routes");
  const auto original = table.rows;
  std::set<std::wstring> expected;
  for (const auto& row : original) expected.insert(JournalRouteName(row).value());
  Check(expected.size() == 3 && journal() == expected, "the journal holds each original route");

  table.rows.clear();
  table.attempts.clear();
  restore();
  Check(table.attempts.empty(), "no route is recreated while the adapter is down");
  table.add_default("192.0.2.2", adapter);
  table.add_default("192.0.2.1", adapter + 1);
  restore();
  Check(table.attempts.empty(), "a different gateway or adapter cannot restore a route");
  table.rows.clear();
  table.add_default("192.0.2.1", adapter);
  table.lookup_error = ERROR_ACCESS_DENIED;
  restore();
  Check(table.attempts.empty(), "a failed lookup does not prove a route was lost");
  table.lookup_error = ERROR_NOT_FOUND;
  restore();
  restore();
  Check(table.attempts.size() == 2, "an IPv4 default restores only the server and IPv4 exclusion, once each");
  table.add_default("2001:db8::1", adapter);
  table.lookup_error = ERROR_FILE_NOT_FOUND;
  restore();
  restore();
  Check(table.attempts.size() == 3, "the IPv6 exclusion waits for its own default route");
  for (const auto& row : original) {
    Check(std::count_if(table.attempts.begin(), table.attempts.end(), [&](const auto& attempt) {
      return RouteTable::SameKey(row, attempt) && row.Metric == attempt.Metric && row.Protocol == attempt.Protocol &&
          row.ValidLifetime == attempt.ValidLifetime && row.PreferredLifetime == attempt.PreferredLifetime;
    }) == 1, "each lost route is recreated once with its original settings");
  }
  Check(journal() == expected, "restoration preserves the original journal");
  Check(remove.execute_failures(log).empty() && table.rows.size() == 2 &&
      std::all_of(table.rows.begin(), table.rows.end(), [](const auto& row) {
        return row.DestinationPrefix.PrefixLength == 0;
      }), "cleanup removes every restored route and leaves the default routes");
  Check(journal().empty(), "cleanup clears all route entries");
}

void TestRouteRestorationLimits() {
  using namespace openvpn::Win;
  const fixture::PrivateMachineKey machine;
  CommandControl control;
  ScopedCommandControl scope(&control);
  RouteTable table;
  const auto adapter = fixture::adapter_index;
  constexpr DWORD tunnel = 0x7ffffff0;
  openvpn::ActionList create, remove;
  AddOwnedRoutePair(create, remove, "203.0.113.0", 24, adapter, "192.0.2.1", 1);
  AddOwnedRoutePair(create, remove, "0.0.0.0", 1, tunnel, "10.8.0.1", 1);
  AddOwnedRoutePair(create, remove, "198.51.100.10", 32, adapter, "192.0.2.1", MAXDWORD);
  const auto restore = [&](std::size_t i) { dynamic_cast<OwnedRouteAction&>(*remove[i]).RestoreIfLost(tunnel); };
  std::ostringstream log;
  table.rows.emplace_back();
  Check(BuildOwnedRouteRow("203.0.113.0", 24, adapter, "192.0.2.1", 1, &table.rows.back()),
      "the first route predates the tunnel");
  Check(create.execute(log).empty(), "a pre-existing route is borrowed");
  table.rows.clear();
  table.attempts.clear();
  table.add_default("192.0.2.1", adapter);
  table.add_default("10.8.0.1", tunnel);
  restore(0);
  restore(1);
  Check(table.attempts.empty(), "borrowed routes and tunnel routes are never restored");
  table.create_error = ERROR_ACCESS_DENIED;
  restore(2);
  Check(table.attempts.size() == 1, "a missing route is tried once even when creation is refused");
  Check(control.first_failed_action.load() == DiagnosticAction::none,
      "a refused restoration leaves the connection diagnostics alone");
  table.create_error = NO_ERROR;
  restore(2);
  Check(table.attempts.size() == 2 && table.rows.size() == 3, "the next pass retries a failed creation");
  Check(remove.execute_failures(log).empty() && table.rows.size() == 2, "the retried route is still owned");
}

void TestOwnedRouteTimer() {
  const fixture::PrivateMachineKey machine;
  RouteTable table;
  openvpn_io::io_context engine(1);
  openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(engine, openvpn::TunWin::OvpnDco, false));
  auto& removal = (*setup).*Open(core::RemoveCommands{});
  removal.reset(new openvpn::ActionList());
  removal->enable_destroy(true);
  openvpn::ActionList create;
  openvpn::Win::AddOwnedRoutePair(create, *removal, "198.51.100.10", 32, fixture::adapter_index,
      "192.0.2.1", MAXDWORD);
  std::ostringstream log;
  Check(create.execute(log).empty(), "the server route is installed before the outage");
  table.rows.clear();
  table.attempts.clear();
  table.add_default("192.0.2.1", fixture::adapter_index);
  ((*setup).*Open(core::WatchOwnedRoutes{}))();
  engine.run_one_for(std::chrono::seconds(6));
  Check(table.attempts.size() == 1 && table.rows.size() == 2 && !engine.stopped(),
      "the timer restores the route within six seconds and rearms");
  const auto attempts = table.attempts.size();
  setup->destroy(log);
  engine.run_for(std::chrono::seconds(1));
  Check(engine.stopped() && table.attempts.size() == attempts && table.rows.size() == 1,
      "destroy cancels the next check and the event loop drains without another creation");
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
    TestUnreadableIdentityIsTold();
    TestRenewalReplacesUnreadableIdentity();
    TestFailedKeyCleanupKeepsTheTunnel();
    TestPreparationFailureKeepsBlocking();
    TestCancellationKeepsProtection();
    TestEarlyCancellationIsHeard();
    TestConnectionFailureKeepsKillSwitch();
    TestRefusedPromotionKeepsProtection();
    TestResolverFailureKeepsItsReason();
    TestOtherVpnCarriesTheRoute();
    TestTunnelCutWithTheOtherVpn();
    TestSuccessPromotesProtection();
    TestIpv4OnlyReconnect();
    TestReconnectAppliesCurrentProtections();
    TestDomainCleanupRetry();
    TestSplitDomainLoopbackDnsFilter();
    TestPushedProxyIgnored();
    TestFullTunnelRoutesItsDns();
    TestPushedNamesIgnored();
    TestPushedBlockLocalIgnored();
    TestPushedRoutesIgnored();
    TestPushedSubnetBounded();
    TestTunnelWithoutIpv6();
    TestTunnelClosingDetachesResolver();
    TestTrafficIsReadByTheEngine();
    TestNrptRuleLifetime();
    TestServerRouteFollowsBestAdapter();
    TestLocalNetworkNeverRoutesNames();
    TestBlockLocalKeepsHostConfiguration();
    TestDnsClientNeverBlocksCleanup();
    TestInterruptedRouteIsRemoved();
    TestLostRoutes();
    TestRouteRestorationLimits();
    TestOwnedRouteTimer();
    TestReconnectCompletesRemovalFirst();
    TestOwnAdapterIsOpenedFirst();
    TestDelayedCommandsNeverEndTheTunnel();
    TestExcludedAppsKeepTheirDns();
    TestPushedDomainsKeepEveryName();
  }
  std::cout << "Real OpenVPN connect attempt: " << fixture::failures << " failures\n";
  return fixture::failures == 0 ? 0 : 1;
}
