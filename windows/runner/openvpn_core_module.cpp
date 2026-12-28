// SPDX-License-Identifier: MPL-2.0
#include "openvpn_core_module.h"
#include "split_tunnel_resolve.h"
#include "openvpn_dco_driver.h"
#include "protected_store.h"
#include "openvpn_identity_record.h"
#include "openvpn_identity_selection.h"
#include "openvpn_connection_state.h"
#include "openvpn_worker_completion.h"
#include "openvpn_diagnostic_state.h"
#include "split_tunnel_domain_diagnostics.h"
#include "vpn_reconnect_binding.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#define FUZEVPN_OPENVPN_DCO_DIAGNOSTIC(event) \
  ::fuzevpn::RecordOpenVpnDcoDiagnostic(::fuzevpn::OpenVpnDcoDiagnostic::event)
#define FUZEVPN_OPENVPN_CONFIGURATION_DIAGNOSTIC(expected, index, rule, adapter_dns, nrpt_dns) \
  do { try { NET_LUID diagnostic_luid{}; \
    if (ConvertInterfaceIndexToLuid(index, &diagnostic_luid) == NO_ERROR) \
      ::fuzevpn_diagnostics::CaptureNetworkExpectation(expected.addresses, expected.routes, \
          expected.dns, index, rule, diagnostic_luid.Value, \
          nrpt_dns ? (adapter_dns ? ::fuzevpn_diagnostics::DnsConfigurationMode::adapter_and_nrpt \
                                 : ::fuzevpn_diagnostics::DnsConfigurationMode::nrpt) \
                   : ::fuzevpn_diagnostics::DnsConfigurationMode::adapter); \
  } catch (...) {} } while (false)
// Journal owners (ReclaimOrphanedDcoAdapter, RecoverOrphanedRoutes) are judged
// like NRPT owners: a PID reused by a process this runtime cannot open is
// identified from the creation time in the kernel's process list. Defined in
// openvpn_dco_reclaim.h, included below once Core has set the header order.
namespace fuzevpn {
inline bool OpenVpnJournalOwnerGone(unsigned long pid, std::uint64_t created) noexcept;
}
#define FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE(pid, created) \
  ::fuzevpn::OpenVpnJournalOwnerGone(pid, created)
// MSVC back-end warnings C4701/C4702 come from upstream inline code
// (winproxy.hpp at /Od, addrpair.hpp at /O2); they stay enabled for FuzeVPN
// code below. windows/runner/CMakeLists.txt detects these three adjacent lines.
#pragma warning(push)
#pragma warning(disable : 4701 4702)
#include <client/ovpncli.cpp>
#undef FUZEVPN_OPENVPN_DCO_DIAGNOSTIC
#undef FUZEVPN_OPENVPN_CONFIGURATION_DIAGNOSTIC
#undef FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE
#include <openvpn/win/command_context.hpp>
#include <openvpn/win/nrpt_session.hpp>
#include <openvpn/win/fuze_network_journal.hpp>
#pragma warning(pop)
#include "connect_cancellation.h"
#include "openvpn_connect_sequence.h"
#include "openvpn_ip_validation.h"
#include "openvpn_attempt_failure.h"
#include "openvpn_nrpt_owner.h"
#include "openvpn_dco_reclaim.h"
#include "diagnostics_network.h"
#include "split_tunnel_domains.h"
#include "other_vpn_route.h"
#include "tunnel_traffic.h"

// ovpncli.cpp establishes the required Windows header order for OpenVPN Core.

namespace {
constexpr char kPrivateKey[] = "openvpn_private_key_pem";
constexpr char kCsr[] = "openvpn_csr_pem";
constexpr char kAccount[] = "openvpn_account_id";
constexpr char kDevice[] = "openvpn_device_id";
constexpr char kPendingPrivateKey[] = "openvpn_pending_private_key_pem";
constexpr char kPendingCsr[] = "openvpn_pending_csr_pem";
constexpr char kPendingAccount[] = "openvpn_pending_account_id";
constexpr char kPendingDevice[] = "openvpn_pending_device_id";
constexpr char kIdentityRecord[] = "openvpn_identity_v1";
constexpr char kPendingIdentityRecord[] = "openvpn_pending_identity_v1";
using Identity = fuzevpn::OpenVpnIdentityRecord;

struct ReconnectCache {
  OpenVpnActivationInput activation;
  fuzevpn::VpnReconnectBinding binding;
  ~ReconnectCache() {
    fuzevpn::EraseSecret(activation.certificate_pem);
    fuzevpn::EraseSecret(activation.ca_certificate_pem);
    fuzevpn::EraseSecret(activation.tls_crypt_v2_client_key);
    fuzevpn::EraseSecret(binding.credential);
  }
};
std::optional<ReconnectCache> reconnect_cache;

std::mutex core_mutex;
std::mutex failure_mutex;
std::string failure_code = "openvpn_connection_failed";
bool failure_behind_other_vpn = false;
fuzevpn_diagnostics::EngineObservation retained_diagnostic;
std::string diagnostic_user;
std::uint64_t diagnostic_tick = 0;
bool diagnostic_cleanup_failed = false;
std::uint64_t diagnostic_generation = 0;
// How long a tunnel that may have lost its transport has to answer. Test seam.
std::chrono::milliseconds tunnel_answer_wait{8000};

void SetFailure(const char* code, bool behind_other_vpn = false) {
  std::lock_guard<std::mutex> lock(failure_mutex);
  failure_code = code;
  failure_behind_other_vpn = behind_other_vpn;
  if (fuzevpn::openvpn_diagnostic_state)
    fuzevpn::openvpn_diagnostic_state->Failure(code);
}

std::string DiagnosticTimestamp() {
  SYSTEMTIME now{};
  GetSystemTime(&now);
  char timestamp[32]{};
  std::snprintf(timestamp, sizeof(timestamp), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
      now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);
  return timestamp;
}

// The driver fails before any engine starts, while the previous session can
// still be up: the retained state of that session stays as it is.
void WriteDriverDiagnostic(const OpenVpnDriverFailure& failure) {
  try {
    WriteUserDiagnostic("native_diagnostic.log", DiagnosticTimestamp() +
        " area=openvpn event=connection_attempt_snapshot stage=starting"
        " failure_before_stop=openvpn_adapter_failed success=0 driver_step=" + failure.step +
        " first_failed_code=" + std::to_string(failure.code) + "\r\n", true);
  } catch (...) {
    // Diagnostics cannot alter the outcome of a connection.
  }
}

void WriteConnectionDiagnostic(const fuzevpn::OpenVpnDiagnosticSnapshot& snapshot,
                               const openvpn::Win::CommandControl& commands,
                               const std::string& failure,
                               std::uint64_t engine_connect_ms,
                               bool success, bool worker_exception = false) {
  // Called only by the broker request thread, which has the selected user's
  // protected-store context. No worker-thread filesystem I/O or new driver IOCTL.
  try {
    retained_diagnostic.available = true;
    retained_diagnostic.attempt_failed = !success;
    retained_diagnostic.dco = true;
    retained_diagnostic.engine_connect_ms = engine_connect_ms;
    retained_diagnostic.configuration_ms = commands.setup_commands_ms.load();
    retained_diagnostic.validation_ms = commands.setup_validation_ms.load();
    retained_diagnostic.reconnect_count = snapshot.reconnects;
    retained_diagnostic.dco_failures = snapshot.send_failed;
    retained_diagnostic.postconditions_mask = commands.postcondition_failures.load();
    retained_diagnostic.first_error = snapshot.first_error;
    retained_diagnostic.last_error = snapshot.last_error;
    if (std::string_view(failure) != "none") retained_diagnostic.last_error = fuzevpn::SafeOpenVpnFailure(failure);
    constexpr const char* phases[] = {"tunnel_start", "adapter_create", "handshake", "handshake",
        "handshake", "addresses_apply", "routes_apply", "completed"};
    retained_diagnostic.phase = phases[snapshot.stage < 8 ? snapshot.stage : 0];
    diagnostic_tick = GetTickCount64();
    const auto action = commands.first_failed_action.load();
    const auto result = commands.first_failed_code.load();
    WriteUserDiagnostic("native_diagnostic.log", DiagnosticTimestamp() +
        " area=openvpn event=connection_attempt_snapshot " +
        fuzevpn::FormatOpenVpnDiagnostic(snapshot, commands.command_failed.load(), failure) +
        " success=" + std::to_string(success) +
        " worker_exception=" + std::to_string(worker_exception) +
        " engine_connect_ms=" + std::to_string(engine_connect_ms) +
        " setup_commands_ms=" + std::to_string(commands.setup_commands_ms.load()) +
        " setup_validation_ms=" + std::to_string(commands.setup_validation_ms.load()) +
        " first_failed_action=" + openvpn::Win::CommandFailureActionName(action) +
        " first_failed_code=" + std::to_string(result) +
        " postcondition_failures=" + std::to_string(commands.postcondition_failures.load()) +
        " address_expected=" + std::to_string(commands.address_expected.load()) +
        " address_matched=" + std::to_string(commands.address_matched.load()) +
        " address_tentative=" + std::to_string(commands.address_tentative.load()) +
        " address_duplicate=" + std::to_string(commands.address_duplicate.load()) +
        "\r\n", true);
  } catch (...) {
    // Diagnostics cannot alter a connection or its cleanup result.
  }
}

void WriteCleanupDiagnostic(const openvpn::Win::CommandControl& commands,
                            std::uint64_t elapsed_ms, bool complete) {
  // Stop has joined the worker before reading cleanup_actions. Emit bounded,
  // non-sensitive evidence even when the orphaned broker retries cleanup.
  try {
    static std::uint64_t last_report = 0;
    const auto tick = GetTickCount64();
    if (!complete && last_report && tick - last_report < 5000) return;
    last_report = tick;
    WriteUserDiagnostic("native_diagnostic.log", DiagnosticTimestamp() +
        " area=openvpn event=cleanup_snapshot complete=" + std::to_string(complete) +
        " last_action=" + openvpn::Win::CommandFailureActionName(commands.last_cleanup_action.load()) +
        " last_code=" + std::to_string(commands.last_cleanup_code.load()) +
        " failure_count=" + std::to_string(commands.cleanup_failure_count.load()) +
        " pending_groups=" + std::to_string(commands.cleanup_actions.size()) +
        " elapsed_ms=" + std::to_string(elapsed_ms) +
        " budget_ms=" + std::to_string(openvpn::Win::kCleanupBudgetMs) + "\r\n", true);
  } catch (...) {
    // Recording a cleanup failure must not change whether cleanup succeeded.
  }
}

void Erase(std::string* value) {
  if (!value) return;
  // Wipe the whole allocation, including bytes left past size() by an earlier
  // shrink: resize() to the existing capacity never reallocates.
  value->resize(value->capacity());
  if (!value->empty()) SecureZeroMemory(value->data(), value->size());
  value->clear();
}

void EraseAll(std::vector<std::string>* values) {
  if (!values) return;
  for (auto& value : *values) Erase(&value);
  values->clear();
}

bool Identifier(const std::string& value) {
  if (value.empty() || value.size() > 128) return false;
  for (const char c : value) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
  return true;
}

bool DeleteIdentity(bool pending) {
  bool success = true;
  for (const char* key : {pending ? kPendingIdentityRecord : kIdentityRecord,
                         pending ? kPendingPrivateKey : kPrivateKey,
                         pending ? kPendingCsr : kCsr,
                         pending ? kPendingAccount : kAccount,
                         pending ? kPendingDevice : kDevice}) {
    success = DeleteProtectedValue(key) && success;
  }
  return success;
}

bool IsPem(const std::string& value, size_t max_size = 65536) {
  return value.size() >= 32 && value.size() <= max_size && value.starts_with("-----BEGIN ") &&
      value.find('\0') == std::string::npos;
}

bool SaveIdentity(bool pending, const Identity& identity) {
  std::string encoded = identity.Encode();
  const bool saved = WriteProtectedValue(
      pending ? kPendingIdentityRecord : kIdentityRecord, encoded);
  Erase(&encoded);
  if (saved) {
    // Retire the pre-record representation only after the atomic replacement
    // succeeds. It must not later resurrect an older key/account combination.
    for (const char* key : {pending ? kPendingPrivateKey : kPrivateKey,
                           pending ? kPendingCsr : kCsr,
                           pending ? kPendingAccount : kAccount,
                           pending ? kPendingDevice : kDevice}) {
      DeleteProtectedValue(key);
    }
  }
  return saved;
}

// On failure, `missing` tells that nothing was stored and `unreadable` that what
// was stored is lost for good; any other failure may pass.
bool ReadIdentity(bool pending, Identity* identity, bool* missing = nullptr, bool* unreadable = nullptr) {
  if (missing) *missing = false;
  if (unreadable) *unreadable = false;
  const auto may_pass = [](ProtectedValueReadStatus status) {
    return status == ProtectedValueReadStatus::access_denied || status == ProtectedValueReadStatus::io_error;
  };
  std::string encoded;
  const auto record_status = ReadProtectedValueStatus(
      pending ? kPendingIdentityRecord : kIdentityRecord, &encoded);
  if (record_status == ProtectedValueReadStatus::found) {
    const bool valid = Identity::Decode(encoded, identity) &&
        IsPem(identity->key) && IsPem(identity->csr) &&
        Identifier(identity->account) && Identifier(identity->device);
    Erase(&encoded);
    if (unreadable) *unreadable = !valid;
    return valid;
  }
  if (record_status != ProtectedValueReadStatus::not_found) {
    if (unreadable) *unreadable = !may_pass(record_status);
    return false;
  }
  Identity legacy;
  const auto key_status = ReadProtectedValueStatus(pending ? kPendingPrivateKey : kPrivateKey, &legacy.key);
  const auto csr_status = ReadProtectedValueStatus(pending ? kPendingCsr : kCsr, &legacy.csr);
  const auto account_status = ReadProtectedValueStatus(pending ? kPendingAccount : kAccount, &legacy.account);
  const auto device_status = ReadProtectedValueStatus(pending ? kPendingDevice : kDevice, &legacy.device);
  if (key_status == ProtectedValueReadStatus::not_found && csr_status == key_status &&
      account_status == key_status && device_status == key_status) {
    if (missing) *missing = true;
    return false;
  }
  if (key_status != ProtectedValueReadStatus::found || csr_status != key_status ||
      account_status != key_status || device_status != key_status ||
      !IsPem(legacy.key) || !IsPem(legacy.csr) ||
      !Identifier(legacy.account) || !Identifier(legacy.device)) {
    if (unreadable) {
      *unreadable = !may_pass(key_status) && !may_pass(csr_status) &&
          !may_pass(account_status) && !may_pass(device_status);
    }
    return false;
  }
  if (!SaveIdentity(pending, legacy)) return false;
  *identity = legacy;
  return true;
}

bool NormalizeLineEndings(const std::string& value, size_t max_size,
                          std::string* normalized) {
  if (!normalized || value.empty() || value.size() > max_size ||
      value.find('\0') != std::string::npos) {
    return false;
  }
  normalized->clear();
  normalized->reserve(value.size());
  for (size_t i = 0; i < value.size(); ++i) {
    if (value[i] == '\r') {
      if (i + 1 >= value.size() || value[i + 1] != '\n') return false;
      normalized->push_back('\n');
      ++i;
    } else {
      normalized->push_back(value[i]);
    }
  }
  return true;
}

bool ValidBase64Payload(const std::string& payload) {
  if (payload.empty() || payload.size() % 4 != 0) return false;
  size_t padding = 0;
  while (padding < 2 && payload[payload.size() - padding - 1] == '=') {
    ++padding;
  }
  for (size_t i = 0; i < payload.size() - padding; ++i) {
    const char c = payload[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '+' || c == '/')) {
      return false;
    }
  }
  for (size_t i = payload.size() - padding; i < payload.size(); ++i) {
    if (payload[i] != '=') return false;
  }
  return true;
}

bool ParseArmoredBlocks(const std::string& value, const std::string& label,
                        size_t max_size, bool allow_multiple,
                        std::vector<std::string>* blocks) {
  if (!blocks) return false;
  EraseAll(blocks);

  // Private and tls-crypt-v2 keys pass through here: every intermediate copy
  // is wiped on every return path, and the per-block buffers are reserved up
  // front so that growing them never frees an unwiped partial copy.
  std::string normalized;
  std::vector<std::string> lines;
  std::string payload;
  std::string canonical;
  struct Wipe {
    std::string* normalized; std::vector<std::string>* lines;
    std::string* payload; std::string* canonical;
    std::vector<std::string>* blocks; bool keep_blocks;
    ~Wipe() {
      Erase(normalized); EraseAll(lines); Erase(payload); Erase(canonical);
      if (!keep_blocks) EraseAll(blocks);
    }
  } wipe{&normalized, &lines, &payload, &canonical, blocks, false};
  if (!NormalizeLineEndings(value, max_size, &normalized)) return false;

  // Short lines live inside the string object itself; a reallocation of this
  // vector would free such copies without wiping them.
  lines.reserve(static_cast<size_t>(
      std::count(normalized.begin(), normalized.end(), '\n')) + 2);
  size_t start = 0;
  while (true) {
    const size_t newline = normalized.find('\n', start);
    if (newline == std::string::npos) {
      lines.push_back(normalized.substr(start));
      break;
    }
    lines.push_back(normalized.substr(start, newline - start));
    start = newline + 1;
    if (start == normalized.size()) {
      lines.emplace_back();
      break;
    }
  }

  const std::string begin = "-----BEGIN " + label + "-----";
  const std::string end = "-----END " + label + "-----";
  size_t index = 0;
  while (index < lines.size() && !lines[index].empty()) {
    if (lines[index++] != begin) return false;

    Erase(&payload);
    Erase(&canonical);
    payload.reserve(normalized.size());
    canonical.reserve(normalized.size() + 2 * end.size());
    canonical.append(begin).push_back('\n');
    size_t payload_lines = 0;
    while (index < lines.size() && lines[index] != end) {
      const std::string& line = lines[index++];
      if (line.empty() || line.size() > 64) return false;
      for (const char c : line) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=')) {
          return false;
        }
      }
      payload.append(line);
      canonical.append(line).push_back('\n');
      ++payload_lines;
    }
    if (payload_lines == 0 || index >= lines.size() ||
        lines[index++] != end || !ValidBase64Payload(payload)) {
      return false;
    }

    canonical.append(end).push_back('\n');
    blocks->push_back(std::move(canonical));
    while (index < lines.size() && lines[index].empty()) ++index;
    if (!allow_multiple && index < lines.size()) return false;
  }

  wipe.keep_blocks = !blocks->empty() && (allow_multiple || blocks->size() == 1);
  return wipe.keep_blocks;
}

bool CanonicalizeCertificates(const std::string& value, bool allow_multiple,
                              std::string* canonical) {
  if (!canonical) return false;
  canonical->clear();
  std::vector<std::string> blocks;
  if (!ParseArmoredBlocks(value, "CERTIFICATE", 64 * 1024,
                          allow_multiple, &blocks)) {
    return false;
  }

  for (const auto& block : blocks) {
    BIO* input = BIO_new_mem_buf(block.data(), static_cast<int>(block.size()));
    X509* certificate = input ? PEM_read_bio_X509(input, nullptr, nullptr, nullptr) : nullptr;
    BIO* output = certificate ? BIO_new(BIO_s_mem()) : nullptr;
    const bool written = output && PEM_write_bio_X509(output, certificate) == 1;
    char* data = nullptr;
    const long size = written ? BIO_get_mem_data(output, &data) : 0;
    if (!written || size <= 0 || !data) {
      if (output) BIO_free(output);
      if (certificate) X509_free(certificate);
      if (input) BIO_free(input);
      Erase(canonical);
      return false;
    }
    canonical->append(data, static_cast<size_t>(size));
    BIO_free(output);
    X509_free(certificate);
    BIO_free(input);
  }
  return !canonical->empty();
}

bool NormalizeTlsCryptV2Key(const std::string& value,
                            std::string* normalized) {
  if (!normalized) return false;
  std::vector<std::string> blocks;
  if (!ParseArmoredBlocks(value, "OpenVPN tls-crypt-v2 client key", 8 * 1024,
                          false, &blocks)) {
    return false;
  }
  Erase(normalized);
  *normalized = std::move(blocks.front());
  EraseAll(&blocks);
  return true;
}

bool CanonicalizePrivateKey(std::string* key) {
  if (!key) return false;
  std::vector<std::string> blocks;
  if (!ParseArmoredBlocks(*key, "PRIVATE KEY", 64 * 1024, false, &blocks)) {
    return false;
  }
  BIO* input = BIO_new_mem_buf(blocks.front().data(),
                               static_cast<int>(blocks.front().size()));
  EVP_PKEY* private_key = input
      ? PEM_read_bio_PrivateKey(input, nullptr, nullptr, nullptr)
      : nullptr;
  BIO* output = private_key ? BIO_new(BIO_s_mem()) : nullptr;
  const bool written = output && PEM_write_bio_PrivateKey(
      output, private_key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
  char* data = nullptr;
  const long size = written ? BIO_get_mem_data(output, &data) : 0;
  if (!written || size <= 0 || !data) {
    if (output) BIO_free(output);
    if (private_key) EVP_PKEY_free(private_key);
    if (input) BIO_free(input);
    EraseAll(&blocks);
    return false;
  }
  Erase(key);
  key->assign(data, static_cast<size_t>(size));
  // OpenSSL clears the memory BIO and the EC key when they are freed.
  BIO_free(output);
  EVP_PKEY_free(private_key);
  BIO_free(input);
  EraseAll(&blocks);
  return true;
}

bool CreateIdentity(const std::string& account, const std::string& device, bool pending, std::string* csr) {
  EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr); EVP_PKEY* key = nullptr;
  X509_REQ* request = nullptr; BIO* key_bio = nullptr; BIO* csr_bio = nullptr;
  std::string private_pem, csr_pem; bool success = false;
  do {
    if (!context || EVP_PKEY_keygen_init(context) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context, NID_X9_62_prime256v1) != 1 ||
        EVP_PKEY_keygen(context, &key) != 1 || !(key_bio = BIO_new(BIO_s_mem())) ||
        PEM_write_bio_PrivateKey(key_bio, key, nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
        !(request = X509_REQ_new()) || X509_REQ_set_version(request, 0L) != 1 ||
        X509_REQ_set_pubkey(request, key) != 1) break;
    X509_NAME* subject = X509_REQ_get_subject_name(request);
    if (!subject || X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("FuzeVPN Windows"), -1, -1, 0) != 1 ||
        X509_REQ_sign(request, key, EVP_sha256()) <= 0 || !(csr_bio = BIO_new(BIO_s_mem())) ||
        PEM_write_bio_X509_REQ(csr_bio, request) != 1) break;
    char* data = nullptr; const long private_size = BIO_get_mem_data(key_bio, &data);
    if (private_size <= 0 || !data) break; private_pem.assign(data, static_cast<size_t>(private_size));
    data = nullptr; const long csr_size = BIO_get_mem_data(csr_bio, &data);
    if (csr_size <= 0 || !data) break; csr_pem.assign(data, static_cast<size_t>(csr_size));
    Identity identity;
    identity.key = private_pem;
    identity.csr = csr_pem;
    identity.account = account;
    identity.device = device;
    if (!SaveIdentity(pending, identity)) break;
    *csr = csr_pem; success = true;
  } while (false);
  Erase(&private_pem); Erase(&csr_pem); if (csr_bio) BIO_free(csr_bio); if (key_bio) BIO_free(key_bio);
  if (request) X509_REQ_free(request); if (key) EVP_PKEY_free(key); if (context) EVP_PKEY_CTX_free(context);
  return success;
}

bool GetCsr(const std::string& account, const std::string& device, bool renew, std::string* csr,
            bool* unreadable) {
  Identity identity;
  bool missing = false, lost = false;
  const bool loaded = ReadIdentity(renew, &identity, &missing, &lost);
  // A lost pending key serves nothing: the renewal starts again with a new one.
  // A lost active key stays until the certificate of that renewal connects.
  if (!loaded && !missing && !(renew && lost)) {
    *unreadable = lost;
    return false;
  }
  if (loaded && identity.account == account &&
      identity.device == device) {
    *csr = identity.csr;
    return true;
  }
  reconnect_cache.reset();
  return CreateIdentity(account, device, renew, csr);
}

// The Machine of fuzevpn::RunOpenVpnConnect (openvpn_connect_sequence.h): the
// only calls of this module into the network protection, the DCO driver and
// the engine's lifetime during a connection attempt or an explicit
// disconnect. Each member is a single call, defined below in the attempt's
// execution order; openvpn_safety checks from this source text that nothing
// else in this file makes those calls.
struct CoreProtectionMachine {
  const NetworkProtectionOptions* protection = nullptr;
  bool domain_cleanup_failed = false;
  bool PrepareProtection();
  bool PromoteProtection(std::uint64_t interface_luid);
  bool ReleaseProtection();
  bool EnsureDriver();
  bool DriverRestartRequired();
  OpenVpnDriverFailure DriverFailure();
  bool StopEngine();
};

class EngineInterfaceReceiver {
 public:
  virtual void SetEngineInterface(std::uint32_t index) = 0;
  virtual ~EngineInterfaceReceiver() = default;
};

// Preserve Core's event queue, intercepting only the typed local adapter index
// before it is reduced to a text event. No address/alias lookup is involved.
class AdapterEvents final : public openvpn::ClientAPI::MyClientEvents {
 public:
  explicit AdapterEvents(openvpn::ClientAPI::OpenVPNClient* parent)
      : MyClientEvents(parent), receiver_(dynamic_cast<EngineInterfaceReceiver*>(parent)) {}
  void add_event(openvpn::ClientEvent::Base::Ptr event) override {
    if (receiver_ && event->id() == openvpn::ClientEvent::CONNECTED) {
      const auto* connected = event->connected_cast();
      if (connected) receiver_->SetEngineInterface(connected->vpn_interface_index);
    }
    MyClientEvents::add_event(std::move(event));
  }
 private:
  EngineInterfaceReceiver* receiver_;
};

// A stop that Core hears as soon as connect() starts: OpenVPNClient::stop() does
// nothing until its setup is over. Core's state, which ~OpenVPNClient deletes,
// refers to this signal: it is a base declared first, to be destroyed last.
struct StopSignal {
  openvpn::Stop stop_requested;
};

class Client final : private StopSignal,
                     public openvpn::ClientAPI::OpenVPNClient,
                     public EngineInterfaceReceiver {
 public:
  explicit Client(const NetworkProtectionOptions& protection) : protection_(protection) {
    // Core announces RECONNECTING only after its restart delay, and never
    // after a fatal error. The resolver leaves with the tunnel's addresses.
    commands->tunnel_closing = [] {
      fuzevpn::DetachSplitTunnelDomains(NetworkProtectionOwner::open_vpn);
    };
  }
  // Set before the worker starts; completed with the adapter on CONNECTED.
  void SetSplitDomains(fuzevpn::SplitTunnelDomainSession session) {
    split_domains_ = std::move(session);
  }
  void SetEngineInterface(std::uint32_t index) override {
    NET_LUID luid{};
    interface_luid_ = index != 0 && index != 0xffffffffU &&
        ConvertInterfaceIndexToLuid(index, &luid) == NO_ERROR ? luid.Value : 0;
  }
  bool pause_on_connection_timeout() override { return false; }
  bool socket_protect(openvpn_io::detail::socket_type, std::string, bool) override {
    // On ovpn-dco-win this callback is reached after the adapter is open and
    // immediately before the peer/remote endpoint is installed in the driver.
    SetFailure("openvpn_transport_started");
    return true;
  }
  void event(const openvpn::ClientAPI::Event& event) override {
    diagnostics.Event(event.name);
    bool protection_ready = true;
    if (event.name == "CONNECTED") {
      split_domains_.tunnel_luid = interface_luid_;
      using ResolverFailure = fuzevpn::SplitTunnelDomainFailure;
      auto resolver = ResolverFailure::other;
      bool promoted = false;
      // Every (re)connection re-attaches the domain resolver to the adapter.
      protection_ready = fuzevpn::AcceptOpenVpnConnected(interface_luid_,
          [this, &resolver, &promoted](std::uint64_t luid) {
            promoted = CoreProtectionMachine{&protection_}.PromoteProtection(luid);
            return promoted && fuzevpn::AttachSplitTunnelDomains(split_domains_, &resolver);
          },
          [&resolver, &promoted](const char* code) {
            if (!promoted) SetFailure(code);
            else if (resolver == ResolverFailure::port_in_use) SetFailure("split_tunnel_dns_port_in_use");
            else if (resolver == ResolverFailure::dns_client_stopped) SetFailure("split_tunnel_dns_client_stopped");
            else SetFailure("split_tunnel_domains_failed");
          }, [this] { stop(); });
      commands->connection_deadline = 0;
    } else if (event.name == "RECONNECTING") {
      // Before the adapter is reopened: inclusion routes on it would make the
      // DCO adapter look configured by someone else.
      fuzevpn::DetachSplitTunnelDomains(NetworkProtectionOwner::open_vpn);
      commands->connection_deadline = GetTickCount64() + 25000;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    connection_.Event(event.name, event.error, event.fatal, protection_ready);
    if (event.error || event.fatal) {
      SetFailure(fuzevpn::ClassifyOpenVpnCoreEvent(event.name, event.info));
    }
    condition_.notify_all();
  }
  void acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent&) override {}
  void log(const openvpn::ClientAPI::LogInfo& log) override {
    diagnostics.Log(log.text);
    // Keep only a fixed progress category. The raw OpenVPN line is never
    // retained or exposed because it may contain endpoint/profile details.
    if (log.text.find("Contacting ") != std::string::npos ||
        log.text.find("UDP link remote") != std::string::npos) {
      SetFailure("openvpn_transport_started");
    } else if (log.text.find("Open TAP device") != std::string::npos &&
               log.text.find("SUCCEEDED") != std::string::npos) {
      SetFailure("openvpn_adapter_opened");
    } else if (log.text.find("Open TAP device") != std::string::npos &&
               log.text.find("FAILED") != std::string::npos) {
      SetFailure("openvpn_adapter_failed");
    }
  }
  void external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest& r) override { r.error = true; }
  void external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest& r) override { r.error = true; }
  void Complete(const openvpn::ClientAPI::Status& status) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!connection_.terminal) {
      if (status.error)
        SetFailure(fuzevpn::ClassifyOpenVpnCoreEvent(status.status, status.message));
    }
    connection_.Complete();
    condition_.notify_all();
  }
  // Waits up to 25 s for the connection. A user cancellation (see
  // connect_cancellation.h) ends the wait early: *cancelled is then true and
  // the caller stops the attempt like a timeout, keeping the prepared policy.
  bool Wait(bool* cancelled) {
    std::unique_lock<std::mutex> lock(mutex_);
    return fuzevpn::WaitForOpenVpnAttempt(lock, condition_, std::chrono::seconds(25),
        [this] { return connection_.connected || connection_.terminal || worker_completion_.failed(); },
        [this] { return connection_.connected && !worker_completion_.failed(); },
        [] { return fuzevpn_cancel::ConnectCancellationRequested(); }, cancelled);
  }
  bool connected() const { std::lock_guard<std::mutex> lock(mutex_); return connection_.connected && !worker_completion_.failed(); }
  std::uint64_t interface_luid() const { return interface_luid_; }
  // Core's thread may close the adapter at any time, and its counters with it:
  // it reads them itself, and the other threads get a copy. While Core is busy,
  // that copy is the previous one.
  bool ReadTraffic(std::uint64_t* received, std::uint64_t* sent) noexcept {
    try {
      std::unique_lock<std::mutex> lock(traffic_mutex_);
      if (!traffic_requested_ && state->is_foreign_thread_access()) {
        openvpn_io::post(*state->io_context(), [this] {
          std::uint64_t in = 0, out = 0;
          const bool read = fuzevpn_diagnostics::ReadOpenVpnTraffic(*this, &in, &out);
          std::lock_guard<std::mutex> answer(traffic_mutex_);
          traffic_ = read ? std::optional(std::pair(in, out)) : std::nullopt;
          traffic_requested_ = false;
          traffic_read_.notify_all();
        });
        traffic_requested_ = true;
        traffic_read_.wait_for(lock, std::chrono::milliseconds(250), [this] { return !traffic_requested_; });
      }
      if (!traffic_) return false;
      *received = traffic_->first;
      *sent = traffic_->second;
      return true;
    } catch (...) {
      return false;
    }
  }
  bool WorkerFailed() const noexcept { return worker_completion_.failed(); }
  template <typename Work>
  void RunWorker(Work&& work) noexcept {
    fuzevpn::SplitTunnelDomainDiagnostics::Scope split_domain_scope(split_domain_diagnostics_);
    worker_completion_.Run(mutex_, condition_, std::forward<Work>(work),
        [this](const openvpn::ClientAPI::Status& status) { Complete(status); });
  }
  void FlushSplitDomainDiagnostics() noexcept {
    try {
      // An administrative release can stop another user's OpenVPN worker.
      if (!diagnostic_user.empty() && ProtectedStoreUserId() == diagnostic_user)
        split_domain_diagnostics_.Flush();
    } catch (...) {
      // Diagnostics cannot change the connection or cleanup result.
    }
  }
#ifdef FUZEVPN_OPENVPN_CORE_TEST_RUN_LOOP
  // Native test seam, defined only by windows/tests/openvpn_core_connect_test.cpp
  // before it includes this file: hides OpenVPNClient::connect(), the OpenVPN 3
  // run loop the worker calls, behind that test's scripted double. Product
  // targets compile this file directly and never define the macro.
  openvpn::ClientAPI::Status connect();
#endif
  void RequestStop() {
    commands->cancelled.store(true);
    stop_requested.stop();
    // Heard at once even while Core's thread runs a command.
    stop();
  }
  bool WaitForCompletion(std::chrono::seconds maximum) {
    std::unique_lock<std::mutex> lock(mutex_);
    return condition_.wait_for(lock, maximum, [this] { return worker_completion_.finished(); });
  }
  std::shared_ptr<openvpn::Win::CommandControl> commands = std::make_shared<openvpn::Win::CommandControl>();
  fuzevpn::OpenVpnDiagnosticState diagnostics;
  fuzevpn_diagnostics::NetworkExpectationCapture network_configuration;
  std::uint64_t diagnostic_connected_at = 0;
 protected:
  openvpn::Stop* get_async_stop() override { return &stop_requested; }
  void connect_attach() override {
    state->attach<openvpn::ClientAPI::MySessionStats, AdapterEvents>(
        this, nullptr, get_async_stop());
  }
 private:
  mutable std::mutex mutex_;
  std::condition_variable condition_;
  fuzevpn::OpenVpnConnectionState connection_;
  NetworkProtectionOptions protection_;
  fuzevpn::SplitTunnelDomainSession split_domains_;
  fuzevpn::SplitTunnelDomainDiagnostics split_domain_diagnostics_;
  std::atomic<std::uint64_t> interface_luid_{0};
  fuzevpn::OpenVpnWorkerCompletion worker_completion_;
  std::mutex traffic_mutex_;
  std::condition_variable traffic_read_;
  bool traffic_requested_ = false;
  std::optional<std::pair<std::uint64_t, std::uint64_t>> traffic_;  // received, sent
};

std::unique_ptr<Client> client;
std::thread thread;
std::shared_ptr<openvpn::Win::CommandControl> pending_cleanup;

bool Stop() {
  ++diagnostic_generation;
  if (client) client->FlushSplitDomainDiagnostics();
  // Every stop, including a failed attempt's, takes the resolver off the
  // adapter first: inclusion routes left on it would block its reuse.
  fuzevpn::DetachSplitTunnelDomains(NetworkProtectionOwner::open_vpn);
  const auto commands = client ? client->commands : pending_cleanup;
  if (client) client->RequestStop();
  if (thread.joinable()) {
    // A native/driver call can ignore cooperative cancellation. Preserve the
    // worker and Client until completion; never detach a user of Client memory.
    if (!client || !client->WaitForCompletion(std::chrono::seconds(20))) {
      if (client) client->FlushSplitDomainDiagnostics();
      diagnostic_cleanup_failed = true;
      SetFailure("openvpn_stop_timeout");
      return false;
    }
    thread.join();
  }
  // Destruction and retries share one cleanup budget. A later Stop call gets a
  // fresh bounded attempt while failed actions continue to retain protection.
  if (client) client->FlushSplitDomainDiagnostics();
  const auto cleanup_started = GetTickCount64();
  openvpn::Win::ScopedCommandControl command_scope(commands.get());
  openvpn::Win::ScopedCommandCleanup cleanup_scope;
  client.reset();
  pending_cleanup = commands;
  if (!openvpn::Win::RetryCommandCleanup(pending_cleanup.get())) {
    diagnostic_cleanup_failed = true;
    WriteCleanupDiagnostic(*pending_cleanup, GetTickCount64() - cleanup_started, false);
    SetFailure("openvpn_cleanup_failed");
    return false;
  }
  if (pending_cleanup && pending_cleanup->cleanup_failure_count.load())
    WriteCleanupDiagnostic(*pending_cleanup, GetTickCount64() - cleanup_started, true);
  pending_cleanup.reset();
  diagnostic_cleanup_failed = false;
  if (retained_diagnostic.available) retained_diagnostic.cleanup_state = "completed";
  return true;
}

void RetirePendingIdentity() {
  if (!DeleteIdentity(true))
    OutputDebugStringW(L"FuzeVPN: the previous copy of the OpenVPN key is still there; the next connection deletes it.\n");
}
bool PendingToActive(const Identity& identity) {
  if (!SaveIdentity(false, identity)) return false;
  // The committed active record is already complete: a cleanup that fails, when
  // another program holds the file, must not end the tunnel that just connected.
  RetirePendingIdentity();
  return true;
}
// Completes that cleanup later. Any other pending key belongs to a renewal that
// still waits for its certificate.
void RetireCommittedIdentity(const Identity& active) {
  Identity pending;
  if (ReadIdentity(true, &pending) && pending.csr == active.csr) RetirePendingIdentity();
}

bool ReadMatchingIdentity(const std::string& certificate, Identity* identity,
                          bool* pending) {
  return fuzevpn::SelectCertificateIdentity(certificate,
      [](bool candidate_pending, Identity* candidate) {
        return ReadIdentity(candidate_pending, candidate) &&
            CanonicalizePrivateKey(&candidate->key);
      }, identity, pending);
}
bool IPv4(const std::string& value) {
  return fuzevpn::IsStrictOpenVpnIPv4(value);
}
bool IPv4Cidr(const std::string& value, std::string* address, std::string* netmask) {
  const size_t slash = value.find('/');
  if (slash == std::string::npos || slash == 0 || slash == value.size() - 1 ||
      value.find('/', slash + 1) != std::string::npos) return false;
  const std::string ip = value.substr(0, slash); const std::string prefix_text = value.substr(slash + 1);
  if (!IPv4(ip) || prefix_text.size() > 2) return false;
  unsigned prefix = 0;
  for (const char c : prefix_text) { if (c < '0' || c > '9') return false; prefix = prefix * 10 + static_cast<unsigned>(c - '0'); }
  if (prefix > 32) return false;
  IN_ADDR mask{}; mask.S_un.S_addr = htonl(prefix == 0 ? 0U : 0xFFFFFFFFU << (32 - prefix));
  char text[INET_ADDRSTRLEN]{};
  if (!InetNtopA(AF_INET, &mask, text, static_cast<DWORD>(sizeof(text)))) return false;
  *address = ip; *netmask = text; return true;
}
bool UlaIPv6HostCidr(const std::string& value) {
  if (value.find('\0') != std::string::npos) return false;
  const size_t slash = value.find('/');
  if (slash == std::string::npos || value.substr(slash + 1) != "128") return false;
  const std::string ip = value.substr(0, slash);
  IN6_ADDR address{};
  return InetPtonA(AF_INET6, ip.c_str(), &address) == 1 &&
      (address.u.Byte[0] & 0xfe) == 0xfc;
}
bool Name(const std::string& value) { if (value.empty() || value.size() > 253) return false; for (char c : value) if (!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'||c=='_')) return false; return true; }
bool Cipher(const std::string& value) { if (value.empty() || value.size() > 64) return false; for (const char c : value) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false; return true; }
}  // namespace

bool OpenVpnCoreGetCsr(const std::string& account_id, const std::string& device_id, bool renew, std::string* csr, bool* unreadable) {
  bool lost = false;
  if (!unreadable) unreadable = &lost;
  *unreadable = false;
  std::lock_guard<std::mutex> lock(core_mutex); return csr && Identifier(account_id) && Identifier(device_id) && GetCsr(account_id, device_id, renew, csr, unreadable);
}
bool OpenVpnCoreAvailable() {
  // Availability is a read-only UI query. Driver staging is intentionally
  // deferred to OpenVpnCoreConnect, which runs only in the elevated broker.
  return BundledOpenVpnDcoDriverAvailable();
}
namespace {
// The domain resolver's session for this activation. Client::event attaches
// it once the adapter is promoted.
fuzevpn::SplitTunnelDomainSession SplitDomainSession(const OpenVpnActivationInput& a, bool tunnel_ipv6) {
  fuzevpn::SplitTunnelDomainSession session;
  session.owner = NetworkProtectionOwner::open_vpn;
  session.policy = a.protection.split;
  session.vpn_dns = a.dns;
  session.endpoints = {a.endpoint};
  session.tunnel_ipv6 = tunnel_ipv6;
  return session;
}

// ConnectLocked's Core for fuzevpn::RunOpenVpnConnect
// (openvpn_connect_sequence.h), which owns the fail-closed order: profile and
// identity checks, prepared protection, driver, stop of the previous session,
// transport, then commit. This class only builds the profile and runs the
// OpenVPN 3 client; every protection, driver and engine-lifetime step is a
// CoreProtectionMachine call made by the shared binding. The member functions
// below (and the machine's) are defined in execution order. Every copy of key
// material it holds is wiped when it is destroyed, whatever the outcome.
class CoreConnectAttempt final {
 public:
  CoreConnectAttempt(const OpenVpnActivationInput& activation, std::vector<fuzevpn::IpPrefix>* unrouted)
      : a_(activation), unrouted_(unrouted) {
    ++diagnostic_generation;
  }
  ~CoreConnectAttempt() {
    erase_remote_material();
    Erase(&profile_);
  }
  CoreConnectAttempt(const CoreConnectAttempt&) = delete;
  CoreConnectAttempt& operator=(const CoreConnectAttempt&) = delete;

  void Fail(const char* code) {
    const std::string_view failure(code);
    SetFailure(code, other_vpn_ && (failure == "openvpn_no_server_response" ||
                                    failure == "openvpn_connection_timeout"));
  }
  bool PrepareProfile();
  void EraseRemoteMaterial() { erase_remote_material(); }
  void BuildProfile();
  void RecordDriverFailure(const OpenVpnDriverFailure& failure) { WriteDriverDiagnostic(failure); }
  bool Cancelled() { return fuzevpn_cancel::ConnectCancellationRequested(); }
  bool StartAttempt();
  bool WaitConnected(bool* cancelled) {
    const bool connected = client->Wait(cancelled);
    engine_connect_ms_ = GetTickCount64() - engine_started_;
    client->FlushSplitDomainDiagnostics();
    return connected;
  }
  bool TunnelAnswers(bool* cancelled);
  bool WorkerFailed() { return client->WorkerFailed(); }
  std::string AttemptFailure(bool worker_exception);
  bool CommitIdentity() {
    if (pending_identity_) return PendingToActive(identity_);
    RetireCommittedIdentity(identity_);
    return true;
  }
  void RecordIdentityFailure() {
    WriteConnectionDiagnostic(client->diagnostics.Snapshot(),
        *client->commands, "openvpn_local_identity_failed", engine_connect_ms_, false);
  }
  void Commit();

 private:
  void erase_remote_material() {
    Erase(&certificate_);
    Erase(&ca_certificates_);
    Erase(&tls_crypt_v2_);
  }
  bool SetTunnelNetwork(bool ipv6);

  const OpenVpnActivationInput& a_;
  std::vector<fuzevpn::IpPrefix>* const unrouted_;
  bool tunnel_ipv6_ = false;
  bool other_vpn_ = false;  // the route to the server enters another VPN
  openvpn::Win::ActivationNetworkContract network_contract_;
  std::string split_directives_;
  std::string certificate_, ca_certificates_, tls_crypt_v2_, profile_;
  Identity identity_;  // its destructor wipes the private key
  bool pending_identity_ = false;
  std::string user_;
  std::uint64_t engine_started_ = 0, engine_connect_ms_ = 0;
};
}  // namespace

static bool ConnectLocked(const OpenVpnActivationInput& a, std::vector<fuzevpn::IpPrefix>* unrouted) {
  CoreConnectAttempt attempt(a, unrouted);
  CoreProtectionMachine machine{&a.protection};
  return fuzevpn::RunOpenVpnConnect(attempt, machine);
}

// ConnectLocked, whose ranges without a route then stay in the read state.
static bool ConnectAndRemember(const OpenVpnActivationInput& a, std::vector<fuzevpn::IpPrefix>* unrouted);

namespace {
// What the tunnel must carry, for the network contract and the profile.
bool CoreConnectAttempt::SetTunnelNetwork(bool ipv6) {
  const auto& a = a_;
  tunnel_ipv6_ = ipv6;
  const std::vector<std::string> addresses(a.addresses.begin(), a.addresses.begin() + (ipv6 ? 2 : 1));
  if (!openvpn::Win::BuildActivationNetworkContract(addresses, a.dns, ipv6, &network_contract_)) return false;
  // Split tunneling is a validated local policy (split_tunnel_policy.h). Its
  // tunnel routes extend (exclusion) or replace (inclusion) the full-tunnel
  // routes the activation contract later requires on the adapter.
  const auto& split = a.protection.split;
  if (!split.active()) {
    // A local network that contains the VPN DNS address would take its
    // queries with a more specific route, unless the DNS has its own.
    split_directives_.clear();
    auto& routes = network_contract_.expected.routes;
    for (const auto& dns : fuzevpn::SplitTunnelHostPrefixes(a.dns)) {
      const auto route = fuzevpn::FormatIpPrefix(dns);
      if (fuzevpn::FormatIpAddress(dns) == a.endpoint ||
          std::find(routes.begin(), routes.end(), route) != routes.end()) continue;
      split_directives_ += "route " + fuzevpn::FormatIpAddress(dns) + " 255.255.255.255\n";
      routes.push_back(route);
    }
    return true;
  }
  std::vector<std::string> split_routes;
  split_directives_ = fuzevpn::OpenVpnSplitTunnelDirectives(
      split, fuzevpn::SplitTunnelHostPrefixes(a.dns),
      fuzevpn::SplitTunnelHostPrefixes({a.endpoint}), ipv6, &split_routes);
  return openvpn::Win::SetActivationContractRoutes(
      split_routes, split.mode != fuzevpn::SplitTunnelMode::include, &network_contract_);
}

// Validation, key material and local identity. Records its own failure code.
// Reads the protected store; nothing on the machine changes.
bool CoreConnectAttempt::PrepareProfile() {
  const auto& a = a_;
  std::string vpn_address, vpn_netmask;
  if (!IPv4(a.endpoint) || !IPv4Cidr(a.address, &vpn_address, &vpn_netmask) ||
      !Name(a.server_name) || !a.remote_cert_tls_server || a.ciphers.empty() ||
      a.ciphers.size() > 16 ||
      a.dns.empty() || a.dns.size() > 8 || a.addresses.empty() ||
      a.addresses.front() != a.address) {
    SetFailure("openvpn_profile_rejected");
    return false;
  }
  if (a.ipv6_enabled) {
    if (a.addresses.size() != 2 || !UlaIPv6HostCidr(a.addresses[1]) ||
        a.allowed_ips.size() != 2 || a.allowed_ips[0] != "0.0.0.0/0" ||
        a.allowed_ips[1] != "::/0") {
      SetFailure("openvpn_profile_rejected");
      return false;
    }
  } else if (a.addresses.size() != 1 || a.allowed_ips.size() > 1 ||
             (!a.allowed_ips.empty() && a.allowed_ips[0] != "0.0.0.0/0")) {
    SetFailure("openvpn_profile_rejected");
    return false;
  }
  for (const auto& cipher : a.ciphers) if (!Cipher(cipher)) { SetFailure("openvpn_profile_rejected"); return false; }
  for (const auto& dns : a.dns) if (!IPv4(dns)) { SetFailure("openvpn_profile_rejected"); return false; }
  // In IPv4-only mode the service blocks IPv6, tunnel included.
  if (!SetTunnelNetwork(a.ipv6_enabled && !a.protection.ipv4_only)) {
    SetFailure("openvpn_profile_rejected");
    return false;
  }
  if (!CanonicalizeCertificates(a.certificate_pem, false, &certificate_) ||
      !CanonicalizeCertificates(a.ca_certificate_pem, true, &ca_certificates_) ||
      !NormalizeTlsCryptV2Key(a.tls_crypt_v2_client_key, &tls_crypt_v2_)) {
    erase_remote_material();
    SetFailure("openvpn_profile_rejected");
    return false;
  }
  user_ = ProtectedStoreUserId();
  std::string current_account;
  if (user_.empty() || !ReadMatchingIdentity(certificate_, &identity_, &pending_identity_) ||
      !ReadProtectedValue("wireguard_account_id", &current_account) ||
      current_account != identity_.account) {
    erase_remote_material();
    SetFailure("openvpn_local_identity_failed");
    return false;
  }
  return true;
}

// BEGIN CoreProtectionMachine: one call per member, nothing else.
bool CoreProtectionMachine::PrepareProtection() {
  // Flutter normally arms this policy before its first control-plane request.
  // The engine repeats it (see RunOpenVpnConnectAttempt); failure keeps
  // whatever policy is already in place.
  if (!protection || !PrepareNetworkProtection(NetworkProtectionOwner::open_vpn, *protection))
    return false;
  return true;
}
bool CoreProtectionMachine::EnsureDriver() { return EnsureBundledOpenVpnDcoDriver(); }
bool CoreProtectionMachine::DriverRestartRequired() { return OpenVpnDcoDriverRestartRequired(); }
OpenVpnDriverFailure CoreProtectionMachine::DriverFailure() { return LastOpenVpnDcoDriverFailure(); }
bool CoreProtectionMachine::StopEngine() { return Stop(); }
// Client::event, once CONNECTED reports the engine's adapter.
bool CoreProtectionMachine::PromoteProtection(std::uint64_t interface_luid) {
  return protection &&
      PromoteNetworkProtection(NetworkProtectionOwner::open_vpn, interface_luid, *protection);
}
// OpenVpnCoreDisconnect only, after a complete stop.
bool CoreProtectionMachine::ReleaseProtection() {
  // Still release protection after an explicit disconnect. Report pending
  // resolver work so that a later disconnect can finish the cleanup.
  const bool cleaned = fuzevpn::StopSplitTunnelDomains(NetworkProtectionOwner::open_vpn);
  if (!DisableNetworkProtection(NetworkProtectionOwner::open_vpn)) return false;
  domain_cleanup_failed = !cleaned;
  return cleaned;
}
// END CoreProtectionMachine

// Builds the profile text; the remote material is wiped once it is inlined.
// The shared binding then stops the previous session completely.
void CoreConnectAttempt::BuildProfile() {
  const auto& a = a_;
  const auto& split = a.protection.split;
  const bool split_active = split.active();
  const bool split_include = split.mode == fuzevpn::SplitTunnelMode::include;
  // Windows can be set to give no adapter IPv6: neither an address nor a route
  // of that family could be added, and the whole connection would fail.
  const bool adapter_ipv6 = OpenVpnDcoAdapterHasIpv6();
  if (tunnel_ipv6_ && !adapter_ipv6) (void)SetTunnelNetwork(false);  // a subset of what was validated
  // The inline <tls-crypt-v2> block below is the complete client directive.
  // A bare `tls-crypt-v2` line has no key argument and can make OpenVPN Core
  // reject this generated profile before it opens its UDP socket.
  // OpenVPN 3 treats topology/ifconfig as push-only directives. The server's
  // agent-managed CCD owns the static address, so duplicating them here makes
  // ClientOptions stop with UNUSED_OPTIONS_ERROR before UDP is opened.
  std::string profile = "client\ndev tun\nproto udp4\nremote " + a.endpoint + " 1194\nnobind\nremote-cert-tls server\nverify-x509-name " + a.server_name + " name\nallow-compression no\nauth-nocache\n";
  if (!split_include) {
    profile += "redirect-gateway def1";
    if (tunnel_ipv6_) profile += " ipv6";
    // block-local confines IPv4 to the tunnel while it is configured, with or
    // without the kill switch: a hostile LAN announcing an on-link subnet or
    // DHCP option 121 routes more specific than def1's /1 routes cannot pull
    // traffic out of the tunnel (TunnelVision). Its WFP filters live in the
    // engine's dynamic session and vanish with the tunnel, so a disabled kill
    // switch still leaves the network open once disconnected.
    // OpenVPN's block lives in a separate sublayer, where it would override
    // the split exceptions. While split tunneling is active, the service
    // policy alone confines the tunnel and keeps excluded LAN ranges usable.
    if (!split_active) profile += " block-local";
    profile += "\n";
  }
  // The server never chooses the proxy of the Windows account, the suffixes that
  // complete short names or the WINS servers: excluded applications follow them
  // too, and some can outlive the tunnel. The DNS servers come from the
  // activation, for every name. With a pushed domain, Core would send them that
  // domain alone and leave the other names to resolvers that the service blocks.
  profile += "pull-filter ignore \"dhcp-option\"\npull-filter ignore \"dns\"\n";
  if (!tunnel_ipv6_) {
    // block-ipv6 blackholes global and ULA IPv6 through the loopback
    // interface, which would also swallow IPv6 exclusions and local ULA.
    // With split tunneling, or when Windows may refuse these routes, the
    // service policy alone blocks off-tunnel IPv6. A pushed redirect-gateway
    // could then ask for IPv6 again; the local one is enough.
    profile += split_active || !adapter_ipv6
        ? "pull-filter ignore \"block-ipv6\"\npull-filter ignore \"redirect-gateway\"\n" : "block-ipv6\n";
    profile += "pull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\n";
  }
  profile += split_directives_;
  for (const auto& dns : a.dns) profile += "dhcp-option DNS " + dns + "\n";
  profile += "data-ciphers ";
  for (size_t i=0;i<a.ciphers.size();++i) { if (i) profile += ':'; profile += a.ciphers[i]; }
  // Append the key material without temporaries and after a single up-front
  // reservation: neither a concatenation temporary nor a growing reallocation
  // may free an unwiped copy of the private or tls-crypt-v2 key.
  const std::string_view inline_material[] = {
      "\n<ca>\n", ca_certificates_, "</ca>\n<cert>\n", certificate_,
      "</cert>\n<key>\n", identity_.key, "</key>\n<tls-crypt-v2>\n", tls_crypt_v2_,
      "</tls-crypt-v2>\n"};
  size_t profile_size = profile.size();
  for (const auto part : inline_material) profile_size += part.size();
  profile.reserve(profile_size);
  for (const auto part : inline_material) profile.append(part);
  profile_ = std::move(profile);  // the buffer moves: no second copy of the keys
  // identity_.key is still needed by PendingToActive; its destructor wipes it.
  erase_remote_material();
}

bool CoreConnectAttempt::StartAttempt() {
  diagnostic_user = user_;
  retained_diagnostic = {};
  diagnostic_tick = 0;
  client = std::make_unique<Client>(a_.protection);
  client->SetSplitDomains(SplitDomainSession(a_, tunnel_ipv6_));
  openvpn::ClientAPI::Config config; config.content = std::move(profile_); config.protoVersionOverride = 4; config.compressionMode = "no"; config.dco = true;
  Erase(&profile_);  // moved-from: wipes whatever allocation it may still own
  const auto eval = client->eval_config(config);
  // eval_config keeps its own parsed options; connect() never reads Config.
  // Wipe this inline copy of the keys now instead of for the tunnel lifetime.
  Erase(&config.content);
  if (eval.error || !eval.autologin) { client.reset(); return false; }
  Client* const connecting_client = client.get();
  const auto& split = a_.protection.split;
  if (split.active() && !split.domains.empty()) {
    IN_ADDR resolver{};
    if (InetPtonW(AF_INET, fuzevpn::kSplitTunnelResolverAddress, &resolver) != 1) {
      client.reset();
      return false;
    }
    connecting_client->commands->split_dns_loopback_ipv4 = ntohl(resolver.s_addr);
  }
  connecting_client->commands->service_blocks_dns = split.active() && !split.apps.empty();
  connecting_client->commands->activation_network = std::move(network_contract_);
  connecting_client->commands->connection_deadline = GetTickCount64() + 25000;
  // The previous session is stopped and this one has no route yet.
  other_vpn_ = fuzevpn::OtherVpnCarries(a_.endpoint);
  // Engine timing includes transport, tunnel setup and WFP promotion, but not
  // API enrollment, bundled-driver validation or the previous tunnel's stop.
  engine_started_ = GetTickCount64();
  thread = std::thread([connecting_client]() {
    fuzevpn::ScopedOpenVpnDiagnosticState diagnostic_scope(&connecting_client->diagnostics);
    fuzevpn_diagnostics::ScopedNetworkExpectationCapture network_scope(&connecting_client->network_configuration);
    openvpn::Win::ScopedCommandControl command_scope(connecting_client->commands.get());
    connecting_client->RunWorker([&] { return connecting_client->connect(); });
  });
  return true;
}

// Without kill switch, another VPN that leads to the server only loses its
// transport once the tunnel confines the traffic, unless the user excluded it:
// the tunnel would then pass for connected without carrying anything.
bool CoreConnectAttempt::TunnelAnswers(bool* cancelled) {
  if (!other_vpn_ || a_.protection.kill_switch) return true;
  const bool answers = fuzevpn::OpenVpnTunnelAnswers(tunnel_answer_wait,
      [this] { fuzevpn::SolicitTunnelTraffic(a_.dns, a_.addresses, client->interface_luid()); },
      [](std::uint64_t* received, std::uint64_t* sent) { return client->ReadTraffic(received, sent); },
      [] { return client->connected(); },
      [](DWORD milliseconds) { return fuzevpn_cancel::WaitUnlessConnectCancelled(milliseconds); });
  *cancelled = !answers && Cancelled();
  return answers;
}

std::string CoreConnectAttempt::AttemptFailure(bool worker_exception) {
  const std::string progress = OpenVpnCoreFailureCode();
  const auto first_action = client->commands->first_failed_action.load();
  const bool command_failed = client->commands->command_failed.load();
  const unsigned postcondition_failures = client->commands->postcondition_failures.load();
  WriteConnectionDiagnostic(client->diagnostics.Snapshot(),
      *client->commands, progress, engine_connect_ms_, false, worker_exception);
  const char* classified = worker_exception ? nullptr : fuzevpn::ClassifyOpenVpnAttemptFailure(
      progress, first_action, command_failed, postcondition_failures,
      client->diagnostics.Snapshot().ServerAnswered());
  return classified ? std::string(classified) : progress;
}

void CoreConnectAttempt::Commit() {
  reconnect_cache.reset();
  reconnect_cache.emplace();
  reconnect_cache->activation = a_;
  reconnect_cache->binding = {user_, identity_.account, identity_.csr, identity_.device};
  WriteConnectionDiagnostic(client->diagnostics.Snapshot(),
      *client->commands, "none", engine_connect_ms_, true);
  client->diagnostic_connected_at = GetTickCount64();
  retained_diagnostic.cleanup_state = "not_requested";
  if (unrouted_) {
    std::vector<std::string> routes{"0.0.0.0/0"};
    if (tunnel_ipv6_) routes.emplace_back("::/0");
    *unrouted_ = fuzevpn::SplitTunnelUnroutedPrefixes(routes, a_.protection.split);
  }
}
}  // namespace

bool OpenVpnCoreConnect(const OpenVpnActivationInput& activation,
                        std::vector<fuzevpn::IpPrefix>* unrouted) {
  std::lock_guard<std::mutex> lock(core_mutex);
  return ConnectAndRemember(activation, unrouted);
}
static bool ConnectAndRemember(const OpenVpnActivationInput& a, std::vector<fuzevpn::IpPrefix>* unrouted) {
  std::vector<fuzevpn::IpPrefix> ranges;
  if (!ConnectLocked(a, &ranges)) return false;
  SetSplitTunnelUnroutedRanges(NetworkProtectionOwner::open_vpn, ranges);
  if (unrouted) *unrouted = std::move(ranges);
  return true;
}
bool OpenVpnCoreReconnect(bool* cache_available, const ReconnectProtection& requested,
                         std::vector<fuzevpn::IpPrefix>* unrouted) {
  std::unique_lock<std::mutex> lock(core_mutex);
  *cache_available = false;
  if (!reconnect_cache) return false;
  const auto cached_split = reconnect_cache->activation.protection.split;
  auto protection = reconnect_cache->activation.protection;
  requested.ApplyTo(&protection);
  if (!protection.split.apps.empty()) {
    // Resolve only the requested paths outside the core lock. Revalidate
    // both the policy and the account binding before using the cache.
    const auto generation = diagnostic_generation;
    lock.unlock();
    fuzevpn::ResolveSplitTunnelApps(&protection.split);
    lock.lock();
    if (diagnostic_generation != generation || !reconnect_cache ||
        !fuzevpn::SameSplitTunnelPolicy(cached_split, reconnect_cache->activation.protection.split)) return false;
  }
  Identity identity;
  const std::string user = ProtectedStoreUserId();
  std::string current_account;
  if (!reconnect_cache ||
      !ReadIdentity(false, &identity) ||
      !ReadProtectedValue("wireguard_account_id", &current_account) ||
      current_account != identity.account ||
      !reconnect_cache->binding.Matches({user, current_account, identity.csr, identity.device})) {
    reconnect_cache.reset();
    return false;
  }
  *cache_available = true;
  // Copy before ConnectLocked replaces the cache after successful connection.
  ReconnectCache candidate = *reconnect_cache;
  candidate.activation.protection = std::move(protection);
  return ConnectAndRemember(candidate.activation, unrouted);
}
std::string OpenVpnCoreFailureCode() { std::lock_guard<std::mutex> lock(failure_mutex); return failure_code; }
std::string OpenVpnCoreFailureStage() {
  std::lock_guard<std::mutex> lock(failure_mutex);
  return failure_behind_other_vpn ? "other_vpn_active" : "";
}
bool OpenVpnCoreConnected() {
  std::lock_guard<std::mutex> lock(core_mutex);
  return client && client->connected() &&
      IsTunnelNetworkProtectionActive(NetworkProtectionOwner::open_vpn);
}
bool OpenVpnCoreTrafficStatistics(std::uint64_t* received, std::uint64_t* sent) {
  std::lock_guard<std::mutex> lock(core_mutex);
  if (!client || !client->connected() ||
      !IsTunnelNetworkProtectionActive(NetworkProtectionOwner::open_vpn)) return false;
  // With DCO the core refreshes these from the driver before answering.
  return client->ReadTraffic(received, sent);
}
bool OpenVpnCoreStopped() {
  std::lock_guard<std::mutex> lock(core_mutex);
  return !client && !thread.joinable() && !pending_cleanup;
}
fuzevpn_diagnostics::EngineObservation OpenVpnCoreDiagnostics(const std::string& user, bool observe_owned_network) {
  using namespace fuzevpn_diagnostics;
  std::unique_lock<std::mutex> lock(core_mutex, std::try_to_lock);
  if (!lock.owns_lock() || user.empty() || diagnostic_user != user) return {};
  const auto generation = diagnostic_generation;
  const Client* const observed_client = client.get();
  NetworkExpectation expected;
  auto out = retained_diagnostic;
  out.generation = generation;
  out.observation_tick = diagnostic_tick;
  out.available = client != nullptr || pending_cleanup != nullptr || retained_diagnostic.available;
  out.connected = client && client->connected();
  out.cleanup_eligible = diagnostic_cleanup_failed && (client || thread.joinable() || pending_cleanup);
  if (out.cleanup_eligible) out.cleanup_state = "failed";
  out.freshness_ms = BoundedAge(GetTickCount64(), diagnostic_tick);
  if (client) {
    const auto fresh = client->diagnostics.Snapshot();
    out.reconnect_count = fresh.reconnects;
    out.dco_failures = fresh.send_failed;
    out.first_error = fresh.first_error;
    out.last_error = fresh.last_error;
    out.dco = true;
    if (out.connected) {
      out.phase = "completed";
      out.connection_duration_ms = BoundedAge(GetTickCount64(), client->diagnostic_connected_at);
      if (observe_owned_network) {
        expected = client->network_configuration.Read();
        std::uint64_t received = 0, sent = 0;
        if (client->ReadTraffic(&received, &sent)) {
          out.bytes_received = received;
          out.bytes_sent = sent;
        }
      }
      out.configuration_generation = expected.generation;
      out.freshness_ms = 0;
    }
  }
  // No IP Helper/registry work while holding the engine lifecycle mutex.
  // A subsequent disconnect, replacement or pushed configuration invalidates
  // this observation instead of delaying teardown or mixing generations.
  lock.unlock();
  if (observe_owned_network && out.connected) out.network = ReadNetworkObservation(expected);
  if (!lock.try_lock() || diagnostic_generation != generation || client.get() != observed_client ||
      (client && (client->connected() != out.connected ||
        (observe_owned_network && out.connected &&
         client->network_configuration.Read().generation != expected.generation)))) return {};
  return out;
}
bool OpenVpnCoreDiagnosticsCurrent(const std::string& user, const fuzevpn_diagnostics::EngineObservation& out) {
  if (!out.available) return true;
  std::unique_lock<std::mutex> lock(core_mutex, std::try_to_lock);
  return lock.owns_lock() && diagnostic_user == user && diagnostic_generation == out.generation &&
      bool(client && client->connected()) == out.connected &&
      (!out.configuration_generation || (client &&
       client->network_configuration.Read().generation == out.configuration_generation));
}
bool OpenVpnCoreSuspendForMigration() { std::lock_guard<std::mutex> lock(core_mutex); reconnect_cache.reset(); return Stop(); }
bool OpenVpnCoreDisconnect() {
  std::lock_guard<std::mutex> lock(core_mutex);
  reconnect_cache.reset();
  CoreProtectionMachine machine;
  return fuzevpn::RunOpenVpnMachineDisconnect(machine, [&](const char* code) {
    SetFailure(machine.domain_cleanup_failed ? "openvpn_cleanup_failed" : code);
  });
}
bool OpenVpnCoreDeleteIdentity() { std::lock_guard<std::mutex> lock(core_mutex); reconnect_cache.reset(); if (!Stop()) return false; const bool active = DeleteIdentity(false); const bool pending = DeleteIdentity(true); return active && pending; }

namespace {
// openvpn::Win::RecoverOrphanedRoutes with one NRPT owner probe (and so one
// process-list snapshot) for the whole journal: a journal owner whose PID was
// reused by a process this runtime cannot open is identified from the kernel
// process list (no handle needed) instead of keeping its routes until Windows
// restarts. A matching or unprovable owner keeps its routes (fail closed).
// ReclaimOrphanedDcoAdapter uses the same probe through
// FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE.
void RecoverOrphanedJournalRoutes(fuzevpn::NrptOwnerProber& owner_probe) noexcept {
  try {
    std::vector<openvpn::Win::JournalEntry> entries;
    if (!openvpn::Win::ReadNetworkJournal(&entries)) return;
    const auto self = openvpn::Win::CurrentJournalOwner();
    for (auto& entry : entries) {
      if (entry.owner == self) continue;
      if (owner_probe(entry.owner.pid, entry.owner.created) != fuzevpn::NrptOwnerState::orphaned)
        continue;
      if (!openvpn::Win::RemoveJournalRoutes(entry)) continue;
      // An adapter that is gone or already clean leaves nothing to reclaim.
      NET_IFINDEX index = 0;
      NET_LUID luid{};
      if (entry.adapter) luid.Value = *entry.adapter;
      if (!entry.adapter || ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR ||
          openvpn::Win::DcoAdapterNetworkStateReusable(index))
        openvpn::Win::DeleteJournalOwner(entry);
    }
  } catch (...) {
  }
}
}  // namespace

bool OpenVpnCoreRecoverNetworkState() {
  std::lock_guard<std::mutex> lock(core_mutex);
  if (client || thread.joinable() || pending_cleanup) return false;
  fuzevpn::NrptOwnerProber nrpt_owner;
  // Routes a runtime that ended abnormally left behind, such as split-tunnel
  // exclusions on the physical interface. Best effort: never blocks startup.
  RecoverOrphanedJournalRoutes(nrpt_owner);
  bool success = true, changed = false;
  for (const wchar_t* path : {openvpn::Win::Reg::gpol_nrpt_subkey,
                              openvpn::Win::Reg::local_nrpt_subkey}) {
    HKEY key = nullptr;
    const LSTATUS opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                                         KEY_READ | KEY_WRITE | DELETE, &key);
    if (opened == ERROR_FILE_NOT_FOUND) continue;
    if (opened != ERROR_SUCCESS) { success = false; continue; }
    struct KeyCleanup { HKEY key; ~KeyCleanup() { RegCloseKey(key); } } key_cleanup{key};
    std::vector<std::wstring> names;
    for (DWORD index = 0;; ++index) {
      wchar_t name[256]{}; DWORD length = static_cast<DWORD>(std::size(name));
      const auto status = RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
      if (status == ERROR_NO_MORE_ITEMS) break;
      if (status != ERROR_SUCCESS) { success = false; break; }
      names.emplace_back(name, length);
    }
    // The rule name records its owner's PID and creation time. A PID reused by
    // a process this runtime cannot open is identified from the kernel process
    // list (no handle needed), so its stale rule is still removed.
    success = openvpn::Win::RecoverNrptSessions(names,
      [&nrpt_owner](const openvpn::Win::NrptSession& session) {
        using State = openvpn::Win::NrptProcessState;
        switch (nrpt_owner(session.pid, session.created)) {
          case fuzevpn::NrptOwnerState::matching_live: return State::matching_live;
          case fuzevpn::NrptOwnerState::orphaned: return State::orphaned;
          case fuzevpn::NrptOwnerState::unavailable: break;
        }
        return State::unavailable;
      }, [&](const std::wstring& name) {
        const auto status = RegDeleteTreeW(key, name.c_str());
        if (status == ERROR_SUCCESS) changed = true;
        return status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND;
      }) && success;
  }
  // Best effort: a DNS client service that is stopped or does not answer must
  // not keep the engine from starting.
  if (changed) {
    try { std::ostringstream ignored; openvpn::TunWin::DNS::ActionApply().execute(ignored); }
    catch (...) { OutputDebugStringW(L"FuzeVPN: the DNS client was not told about removed OpenVPN rules.\n"); }
  }
  return success;
}
