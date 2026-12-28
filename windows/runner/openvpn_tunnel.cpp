// SPDX-License-Identifier: MPL-2.0
#include "openvpn_tunnel.h"

#include "network_protection.h"
#include "split_tunnel_arguments.h"
#include "split_tunnel_resolve.h"
#include "network_protection_channel.h"
#include "privileged_broker.h"
#include "traffic_statistics.h"

#include <windows.h>

#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
#include "openvpn_core_module.h"
#endif

#include <memory>
#include <mutex>

#ifndef FUZEVPN_SERVICE_PROCESS
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>
#include "runtime_absent_channel.h"
#endif

namespace {
std::mutex channel_mutex;

const flutter::EncodableMap* Args(const flutter::MethodCall<flutter::EncodableValue>& call) {
  return std::get_if<flutter::EncodableMap>(call.arguments());
}
const std::string* Text(const flutter::EncodableMap& args, const char* name) {
  const auto it = args.find(flutter::EncodableValue(name));
  return it == args.end() ? nullptr : std::get_if<std::string>(&it->second);
}
const bool* FlagValue(const flutter::EncodableMap& args, const char* name) {
  const auto it = args.find(flutter::EncodableValue(name));
  return it == args.end() ? nullptr : std::get_if<bool>(&it->second);
}
bool FlagOrDefault(const flutter::EncodableMap& args, const char* name,
                   bool default_value) {
  const auto* value = FlagValue(args, name);
  return value == nullptr ? default_value : *value;
}
bool ProtectionOptions(const flutter::EncodableMap& args,
                       NetworkProtectionOptions* protection) {
  // Keep the existing protections enabled when an older caller omits them.
  protection->kill_switch = FlagOrDefault(args, "killSwitch", true);
  protection->dns_protection =
      FlagOrDefault(args, "dnsProtection", true);
  protection->web_rtc_protection =
      FlagOrDefault(args, "webRtcProtection", true);
  protection->ipv4_only = FlagOrDefault(args, "ipv4Only", false);
  // Excluded applications are resolved here, in the service, outside every
  // policy lock: the driver matches device paths.
  return fuzevpn::DecodeSplitTunnelArguments(args, &protection->split) &&
         fuzevpn::ResolveSplitTunnelApps(&protection->split);
}
bool StringList(const flutter::EncodableMap& args, const char* name,
                std::vector<std::string>* values, bool required) {
  const auto it = args.find(flutter::EncodableValue(name));
  if (it == args.end()) return !required;
  const auto* list = std::get_if<flutter::EncodableList>(&it->second);
  if (!list) return false;
  values->clear();
  values->reserve(list->size());
  for (const auto& item : *list) {
    const auto* value = std::get_if<std::string>(&item);
    if (!value) return false;
    values->push_back(*value);
  }
  return true;
}
void Fail(std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result, const char* code) {
  result->Error(code, "OpenVPN operation failed.");
}
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
// A key lost for good is told apart: only a renewal replaces it, while another
// try can be enough for any other failure.
const char* CsrFailureCode(bool unreadable) {
  return unreadable ? "openvpn_local_identity_failed" : "openvpn_signer_unavailable";
}
bool Activation(const flutter::EncodableMap& args, OpenVpnActivationInput* input) {
  const auto* certificate = Text(args, "certificatePem"); const auto* ca = Text(args, "caCertificatePem");
  const auto* tls_crypt = Text(args, "tlsCryptV2ClientKey"); const auto* endpoint = Text(args, "endpoint");
  const auto* server_name = Text(args, "serverName");
  const auto* address = Text(args, "address");
  const auto list = args.find(flutter::EncodableValue("ciphers"));
  const auto* ciphers = list == args.end() ? nullptr : std::get_if<flutter::EncodableList>(&list->second);
  const auto dns_list = args.find(flutter::EncodableValue("dns"));
  const auto* dns = dns_list == args.end() ? nullptr : std::get_if<flutter::EncodableList>(&dns_list->second);
  if (!certificate || !ca || !tls_crypt || !endpoint || !address || !server_name || !ciphers || !dns) return false;
  input->certificate_pem = *certificate; input->ca_certificate_pem = *ca; input->tls_crypt_v2_client_key = *tls_crypt;
  input->endpoint = *endpoint; input->address = *address; input->server_name = *server_name;
  input->remote_cert_tls_server = FlagOrDefault(args, "remoteCertTlsServer", false);
  if (!StringList(args, "addresses", &input->addresses, false) ||
      !StringList(args, "allowedIps", &input->allowed_ips, false)) return false;
  if (input->addresses.empty()) input->addresses.push_back(*address);
  input->ipv6_enabled = FlagOrDefault(args, "ipv6Enabled", false);
  if (!ProtectionOptions(args, &input->protection)) return false;
  for (const auto& item : *ciphers) { const auto* cipher = std::get_if<std::string>(&item); if (!cipher) return false; input->ciphers.push_back(*cipher); }
  for (const auto& item : *dns) { const auto* value = std::get_if<std::string>(&item); if (!value) return false; input->dns.push_back(*value); }
  return true;
}
void WipeActivation(OpenVpnActivationInput* input) {
  if (!input) return;
  auto wipe = [](std::string* value) { if (!value->empty()) SecureZeroMemory(value->data(), value->size()); value->clear(); };
  wipe(&input->certificate_pem); wipe(&input->ca_certificate_pem); wipe(&input->tls_crypt_v2_client_key);
  wipe(&input->endpoint); wipe(&input->address); wipe(&input->server_name);
  for (auto& address : input->addresses) wipe(&address); input->addresses.clear();
  for (auto& route : input->allowed_ips) wipe(&route); input->allowed_ips.clear();
  for (auto& cipher : input->ciphers) wipe(&cipher); input->ciphers.clear();
  for (auto& dns : input->dns) wipe(&dns); input->dns.clear();
}
void ReportConnectionFailure(flutter::MethodResult<flutter::EncodableValue>* result) {
  const auto code = OpenVpnCoreFailureCode();
  const auto stage = OpenVpnCoreFailureStage();
  if (code == "network_protection_failed") {
    result->Error(code, "OpenVPN operation failed.", NetworkProtectionFailureDetails());
  } else if (!stage.empty()) {
    result->Error(code, "OpenVPN operation failed.", flutter::EncodableValue(flutter::EncodableMap{
        {flutter::EncodableValue("stage"), flutter::EncodableValue(stage)}}));
  } else {
    result->Error(code, "OpenVPN operation failed.");
  }
}
#endif
}  // namespace

bool IsOpenVpnTunnelConnected() {
  std::lock_guard<std::mutex> lock(channel_mutex);
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
  return OpenVpnCoreConnected();
#else
  return false;
#endif
}

bool IsOpenVpnTunnelStopped() {
  std::lock_guard<std::mutex> lock(channel_mutex);
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
  return OpenVpnCoreStopped();
#else
  return true;
#endif
}

bool StopOpenVpnEngine() {
  std::lock_guard<std::mutex> lock(channel_mutex);
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
  try {
    return OpenVpnCoreStopped() || OpenVpnCoreSuspendForMigration();
  } catch (...) {
    // The engine may still run: the caller must not start beside it.
    return false;
  }
#else
  return true;
#endif
}

void HandleOpenVpnPrivilegedCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    flutter::MethodResult<flutter::EncodableValue>* result) {
  std::lock_guard<std::mutex> lock(channel_mutex);
  if (call.method_name() == "prepareConnection") {
    NetworkProtectionOptions protection;
    const auto* arguments = Args(call);
    if (!arguments || !ProtectionOptions(*arguments, &protection)) {
      result->Error("invalid_configuration", "OpenVPN operation failed.");
      return;
    }
    if (!PrepareNetworkProtection(NetworkProtectionOwner::open_vpn,
                                  protection)) {
      result->Error("network_protection_failed",
                    "OpenVPN operation failed.", NetworkProtectionFailureDetails());
      return;
    }
    result->Success();
    return;
  }
  if (call.method_name() == "isConnected") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    result->Success(flutter::EncodableValue(OpenVpnCoreConnected()));
#else
    result->Success(flutter::EncodableValue(false));
#endif
    return;
  }
  if (call.method_name() == "isNetworkProtectionActive") {
    result->Success(flutter::EncodableValue(IsNetworkProtectionActive(
        NetworkProtectionOwner::open_vpn)));
    return;
  }
  if (call.method_name() == "networkProtectionStatus") {
    result->Success(NetworkProtectionStatusValue(NetworkProtectionOwner::open_vpn));
    return;
  }
  if (call.method_name() == "trafficStatistics") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    std::uint64_t received = 0, sent = 0;
    if (OpenVpnCoreTrafficStatistics(&received, &sent)) {
      result->Success(fuzevpn::TrafficStatisticsValue(received, sent));
      return;
    }
#endif
    result->Success();
    return;
  }
  if (call.method_name() == "reconnect") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    ReconnectProtection requested;
    const auto* args = Args(call);
    if (args && !fuzevpn::DecodeReconnectProtection(*args, &requested)) {
      result->Error("invalid_configuration", "OpenVPN operation failed.");
      return;
    }
    bool cache_available = false;
    std::vector<fuzevpn::IpPrefix> unrouted;
    const bool connected = OpenVpnCoreReconnect(&cache_available, requested, &unrouted);
    if (cache_available && !connected) {
      ReportConnectionFailure(result);
    } else if (connected) {
      result->Success(fuzevpn::SplitTunnelConnectReply(unrouted, GetSplitTunnelAppsState(), true));
    } else {
      result->Success(flutter::EncodableValue(false));
    }
#else
    result->Success(flutter::EncodableValue(false));
#endif
    return;
  }
  if (call.method_name() == "disconnect") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    if (!OpenVpnCoreDisconnect()) {
      result->Error(OpenVpnCoreFailureCode(), "OpenVPN could not confirm tunnel shutdown.");
      return;
    }
#endif
    result->Success();
    return;
  }
  if (call.method_name() == "suspendForMigration") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    if (!OpenVpnCoreSuspendForMigration()) {
      result->Error(OpenVpnCoreFailureCode(), "OpenVPN could not confirm tunnel shutdown.");
      return;
    }
#endif
    result->Success();
    return;
  }
  if (call.method_name() == "deleteProfile") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    if (!OpenVpnCoreDeleteIdentity()) {
      result->Error("storage_error", "OpenVPN operation failed.");
      return;
    }
#endif
    result->Success();
    return;
  }
  if (call.method_name() == "getOrCreateCsr" ||
      call.method_name() == "renewCsr") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    const auto* args = Args(call);
    const auto* account = args ? Text(*args, "accountId") : nullptr;
    const auto* device = args ? Text(*args, "deviceId") : nullptr;
    std::string csr;
    bool unreadable = false;
    if (!account || !device ||
        !OpenVpnCoreGetCsr(*account, *device,
                           call.method_name() == "renewCsr", &csr, &unreadable)) {
      result->Error(CsrFailureCode(unreadable), "OpenVPN operation failed.");
      return;
    }
    result->Success(flutter::EncodableValue(csr));
    if (!csr.empty()) SecureZeroMemory(csr.data(), csr.size());
    return;
#else
    result->Error("openvpn_signer_unavailable",
                  "OpenVPN operation failed.");
    return;
#endif
  }
  if (call.method_name() == "importAndConnect") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
    const auto* args = Args(call);
    OpenVpnActivationInput input;
    std::vector<fuzevpn::IpPrefix> unrouted;
    const bool connected =
        args && Activation(*args, &input) && OpenVpnCoreConnect(input, &unrouted);
    // Without IPv6 in the tunnel, included IPv6 ranges get no route; the
    // service policy blocks them off-tunnel. Reported, not a failure.
    const auto apps = connected && !input.protection.split.apps.empty()
        ? GetSplitTunnelAppsState() : fuzevpn::SplitAppsState::none;
    WipeActivation(&input);
    if (!connected) {
      ReportConnectionFailure(result);
      return;
    }
    result->Success(fuzevpn::SplitTunnelConnectReply(unrouted, apps));
    return;
#else
    result->Error("openvpn_signer_unavailable",
                  "OpenVPN operation failed.");
    return;
#endif
  }
  result->NotImplemented();
}

#ifndef FUZEVPN_SERVICE_PROCESS
void RegisterOpenVpnChannel(flutter::FlutterEngine* engine) {
  auto channel = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      engine->messenger(), "com.fuzevpn/windows_openvpn", &flutter::StandardMethodCodec::GetInstance());
  channel->SetMethodCallHandler([](const auto& call, auto result) {
    if (call.method_name() == "trafficStatistics") {
      fuzevpn_runtime_absent::RoutePassiveReadOrNull("openvpn", call, std::move(result));
      return;
    }
    if (call.method_name() == "cancelConnect") {
      // Answered out of band, never queued behind the connect.
      RequestPrivilegedConnectCancellation(std::move(result));
      return;
    }
    if (call.method_name() == "isConnected" ||
        call.method_name() == "isNetworkProtectionActive" ||
        call.method_name() == "networkProtectionStatus" ||
        call.method_name() == "reconnect" ||
        call.method_name() == "disconnect" ||
        call.method_name() == "suspendForMigration") {
      // With a runtime these are asked passively. With no runtime process no
      // OpenVPN engine runs, but a kill switch persisted by an earlier runtime
      // may still block the network: status reads report that durable policy
      // and never start a runtime. Only an explicit Disconnect does, the same
      // way a connect would, because releasing the policy needs the runtime
      // that restores and then removes it.
      fuzevpn_runtime_absent::RouteStatusOrStop(
          "openvpn", NetworkProtectionOwner::open_vpn, call, std::move(result));
      return;
    }
    if (call.method_name() == "isAvailable") {
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
      std::lock_guard<std::mutex> lock(channel_mutex);
      result->Success(flutter::EncodableValue(OpenVpnCoreAvailable()));
#else
      result->Success(flutter::EncodableValue(false));
#endif
      return;
    }
    if (call.method_name() == "deleteProfile") {
      if (IsPrivilegedBrokerRunning()) {
        ForwardPrivilegedCall("openvpn", call, std::move(result), false);
        return;
      }
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
      std::lock_guard<std::mutex> lock(channel_mutex);
      if (!OpenVpnCoreDeleteIdentity()) { Fail(std::move(result), "storage_error"); return; }
#endif
      result->Success(); return;
    }
    if (call.method_name() == "getOrCreateCsr" || call.method_name() == "renewCsr") {
      // CSR generation and access to its DPAPI-protected private key are
      // deliberately user-scoped operations. They must not switch to the
      // elevated broker merely because an earlier tunnel used it; doing so
      // made the second connection differ from the first one.
#ifdef FUZEVPN_ENABLE_OPENVPN3_CORE
      std::lock_guard<std::mutex> lock(channel_mutex);
      const auto* args = Args(call); const auto* account = args ? Text(*args, "accountId") : nullptr; const auto* device = args ? Text(*args, "deviceId") : nullptr; std::string csr;
      bool unreadable = false;
      if (!account || !device || !OpenVpnCoreGetCsr(*account, *device, call.method_name() == "renewCsr", &csr, &unreadable)) { Fail(std::move(result), CsrFailureCode(unreadable)); return; }
      result->Success(flutter::EncodableValue(csr)); SecureZeroMemory(csr.data(), csr.size()); return;
#else
      Fail(std::move(result), "openvpn_signer_unavailable"); return;
#endif
    }
    if (call.method_name() == "prepareConnection" ||
        call.method_name() == "importAndConnect") {
      ForwardPrivilegedCall("openvpn", call, std::move(result), true);
      return;
    }
    result->NotImplemented();
  });
}

void StopOpenVpnTunnel() {
  class CleanupResult final
      : public flutter::MethodResult<flutter::EncodableValue> {
   protected:
    void SuccessInternal(const flutter::EncodableValue*) override {}
    void ErrorInternal(const std::string&, const std::string&,
                       const flutter::EncodableValue*) override {}
    void NotImplementedInternal() override {}
  };
  if (!IsPrivilegedBrokerRunning()) {
    return;
  }
  flutter::MethodCall<flutter::EncodableValue> call("disconnect", nullptr);
  ForwardPrivilegedCall("openvpn", call,
                        std::make_unique<CleanupResult>(), false);
}
#endif
