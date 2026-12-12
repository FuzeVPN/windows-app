// SPDX-License-Identifier: MPL-2.0
// TLS trust recovery (tls_trust.cpp: VerifyApiCertificate). The DER comes
// from the network through Dart's bad-certificate callback. The harness uses
// an exclusive, empty in-memory root store with network retrieval disabled,
// so it never touches the user's certificate stores or the network, and no
// fuzzed certificate can ever be trusted: the function must always refuse.
#include "tls_trust.h"

#include "fuzz_support.h"

namespace {

struct Isolation {
  HCERTSTORE roots = nullptr;
  HCERTSTORE others = nullptr;
  HCERTCHAINENGINE engine = nullptr;
  FILETIME time{};
};

Isolation* g_isolation = nullptr;

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  static Isolation isolation;
  isolation.roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, nullptr);
  isolation.others = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, nullptr);
  FUZEVPN_FUZZ_CHECK(isolation.roots && isolation.others, "cannot create isolated certificate stores");
  CERT_CHAIN_ENGINE_CONFIG configuration = {};
  configuration.cbSize = sizeof(configuration);
  configuration.hExclusiveRoot = isolation.roots;
  configuration.cAdditionalStore = 1;
  configuration.rghAdditionalStore = &isolation.others;
  configuration.dwFlags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AIA;
  configuration.dwUrlRetrievalTimeout = 1;
  FUZEVPN_FUZZ_CHECK(CertCreateCertificateChainEngine(&configuration, &isolation.engine) != FALSE,
                     "cannot create the exclusive chain engine");
  SYSTEMTIME time = {};
  time.wYear = 2026;
  time.wMonth = 10;
  time.wDay = 5;
  time.wHour = 12;
  FUZEVPN_FUZZ_CHECK(SystemTimeToFileTime(&time, &isolation.time) != FALSE, "cannot set verification time");
  g_isolation = &isolation;
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  // The last byte selects the hostname variant so the hostname guard and the
  // DER path are both reached.
  const bool exact_host = (data[size - 1] & 1) == 0;
  const std::vector<uint8_t> der(data, data + size - 1);
  fuzevpn_tls::TlsTrustOptions options;
  options.chain_engine = g_isolation->engine;
  options.additional_store = g_isolation->others;
  options.verification_time = &g_isolation->time;
  const auto result =
      fuzevpn_tls::VerifyApiCertificate(der, exact_host ? "api.fuzevpn.com" : "api.fuzevpn.com.", options);
  FUZEVPN_FUZZ_CHECK(!result.trusted && result.anchor_der.empty(),
                     "a certificate was trusted without any root in the exclusive store");
  FUZEVPN_FUZZ_CHECK(result.windows_error != 0 || result.trust_status != 0,
                     "rejection without a numeric cause");
  if (!exact_host || der.empty() || der.size() > fuzevpn_tls::kMaximumCertificateBytes)
    FUZEVPN_FUZZ_CHECK(result.windows_error == ERROR_INVALID_PARAMETER && !result.certificate_is_ca,
                       "input outside the accepted envelope reached the Windows parser");
  return 0;
}
