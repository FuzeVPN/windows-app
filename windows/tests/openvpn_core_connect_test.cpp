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
// GetTickCount64, the routing table, the presence of the NRPT policy key) plus
// thread and event objects of this process, and one private registry hive in a
// temporary file.
#define FUZEVPN_OPENVPN_CORE_TEST_RUN_LOOP
#include "../runner/openvpn_core_module.cpp"

bool fuzevpn::ResolveSplitTunnelApps(SplitTunnelPolicy* policy) {
  policy->app_devices = {L"\\Device\\HarddiskVolume9\\game.exe"};
  policy->apps_incomplete = false;
  return true;
}

#include <algorithm>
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
  worker_exception, // Core throws on the worker
  pushed,          // Core's own handling of a PUSH_REPLY, up to the list of
                   // Windows actions, which is never executed
  tunnel_closed    // Core's own Setup removes the tunnel's configuration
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
};
std::vector<PushTrial> trials;

// The resolver, and what it was when Core undid the tunnel's configuration.
int domain_attaches = 0, domain_detaches = 0, detaches_at_removal = -1;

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
  domain_attaches = domain_detaches = 0;
  detaches_at_removal = -1;
  trials.clear();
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
bool AttachSplitTunnelDomains(const SplitTunnelDomainSession&) {
  std::lock_guard<std::mutex> lock(fixture::mutex);
  ++fixture::domain_attaches;
  return true;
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
      if (const auto* route = dynamic_cast<const Win::OwnedRouteAction*>(action.get())) {
        const auto& row = (route->*Open(ActionRoute{}))->row;
        char text[INET6_ADDRSTRLEN]{};
        const auto& prefix = row.DestinationPrefix.Prefix;
        const void* bytes = prefix.si_family == AF_INET ? static_cast<const void*>(&prefix.Ipv4.sin_addr)
                                                        : static_cast<const void*>(&prefix.Ipv6.sin6_addr);
        if (row.InterfaceIndex == kNoAdapter && InetNtopA(prefix.si_family, bytes, text, sizeof(text)))
          trial->installed.push_back(std::string(text) + "/" + std::to_string(row.DestinationPrefix.PrefixLength));
      } else if (dynamic_cast<const ProxySettings::ProxyAction*>(action.get())) {
        trial->proxy_action = true;
      }
    }
  } catch (const std::exception& error) {
    trial->failure = error.what();
  }
}

// Core's NRPT rules, with the registry keys recorded instead of created.
struct RecordingReg : openvpn::Win::Reg {
  struct Created { std::wstring subkey; DWORD options; };
  static inline std::vector<Created> created;
  class Key {
   public:
    Key(HKEY, const std::wstring& subkey, bool create = false, DWORD options = 0) {
      if (create) created.push_back({subkey, options});
    }
    explicit Key(const std::wstring& subkey, bool create = false) : Key(nullptr, subkey, create) {}
    bool defined() const { return true; }
    HKEY operator()() const { return nullptr; }
  };
  static LSTATUS set_dword(Key&, PCWSTR, DWORD) { return ERROR_SUCCESS; }
  static LSTATUS set_string(Key&, PCWSTR, const std::wstring&) { return ERROR_SUCCESS; }
  static LSTATUS set_multi_string(Key&, PCWSTR, const std::wstring&) { return ERROR_SUCCESS; }
};

// Stands for the removal of the tunnel's addresses and routes.
struct RemovalProbe final : public openvpn::Action {
  void execute(std::ostream&) override {
    std::lock_guard<std::mutex> lock(fixture::mutex);
    fixture::detaches_at_removal = fixture::domain_detaches;
  }
  std::string to_string() const override { return "removal probe"; }
};
// What the DCO client's stop() does to an established tunnel, whatever ended
// it: a lost server, a fatal error or a user's request.
void CloseTunnel() {
  openvpn_io::io_context timers(1);  // never run
  openvpn::TunWin::Setup::Ptr setup(new openvpn::TunWin::Setup(timers, openvpn::TunWin::OvpnDco, false));
  auto& removal = (*setup).*Open(RemoveCommands{});
  removal.reset(new openvpn::ActionList());
  removal->add(new RemovalProbe());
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

bool Has(const std::vector<std::string>& values, const std::string& value) {
  return std::find(values.begin(), values.end(), value) != values.end();
}

// Receives each PUSH_REPLY with the profile the real attempt writes for this
// activation. The attempt then fails, as the actions are never executed.
std::vector<fixture::PushTrial> Receive(const OpenVpnActivationInput& activation,
                                        std::initializer_list<std::string> pushes) {
  fixture::Reset();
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
    TestPushedProxyIgnored();
    TestPushedRoutesIgnored();
    TestPushedSubnetBounded();
    TestTunnelClosingDetachesResolver();
    TestNrptRuleLifetime();
  }
  std::cout << "Real OpenVPN connect attempt: " << fixture::failures << " failures\n";
  return fixture::failures == 0 ? 0 : 1;
}
