// SPDX-License-Identifier: MPL-2.0
// Exercises the signed-package branches of update verification
// (TrustedPublisher, VerifyBundle, SamePublisher) on binaries that are really
// Authenticode-signed at test time, without an installed FuzeVPN and without
// touching any machine trust store.
//
// Run without arguments by CTest:
//   fuzevpn_update_signed_package_test --driver update_signed_package_test.ps1
// The PowerShell driver creates throwaway code-signing certificates in
// Cert:\CurrentUser\My (never in a Root store), signs copies of this
// executable, runs it again with --fixtures <dir>, then deletes the
// certificates, their keys and the copies.
//
// Test-only trust injection. A self-signed test root cannot be trusted
// without changing the machine (LocalMachine\Root needs elevation and
// CurrentUser\Root shows a confirmation dialog). This translation unit
// therefore includes update_security.cpp itself and replaces, for that text
// only, two Windows entry points:
// - WinVerifyTrust: the real function always runs (digest, PKCS#7, signer
//   chain, EKU and revocation are all real); only a CERT_E_UNTRUSTEDROOT whose
//   sole chain errors are the untrusted root and, at most, an OFFLINE
//   revocation check (what the default Authenticode policy accepts), and whose
//   root is one of the fixture "user roots", is reported as success, the way
//   Authenticode would report a root present in a user's store. The fixture
//   leaves under the test CA carry a CRL distribution point on a closed
//   loopback port, so their revocation check is really attempted and really
//   offline. A revocation status that is unknown but not offline is never
//   turned into success.
// - CertOpenStore(LocalMachine, "ROOT"): returns a memory store with the
//   fixture "machine roots"; every other store is opened normally.
// The production update_security.cpp is compiled unmodified here and
// unmodified, without these replacements, into every product executable; no
// product target can contain this file (it is only part of this test target).
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>
#include "installation_security.h"
#include "runtime_architecture.h"
#include "update_security.h"

namespace signed_fixture {
std::vector<std::vector<BYTE>> user_roots;
HCERTSTORE machine_roots = nullptr;
int accepted_user_roots = 0;
int accepted_offline_revocation = 0;
int refused_unknown_revocation = 0;
DWORD last_errors = 0;
int machine_root_opens = 0;

bool IsUserRoot(PCCERT_CONTEXT certificate) {
  for (const auto& root : user_roots) {
    if (root.size() == certificate->cbCertEncoded &&
        std::memcmp(root.data(), certificate->pbCertEncoded, root.size()) == 0) return true;
  }
  return false;
}

// Only what the default Authenticode policy itself tolerates under a trusted
// root: no revocation problem, or an offline revocation server. A revocation
// status that is unknown without being offline makes real
// WTD_REVOKE_WHOLECHAIN verification fail, so it is never turned into success;
// neither is any other chain error.
constexpr DWORD kRevocationErrors =
    CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
bool ToleratedChainErrors(DWORD errors) {
  if ((errors & ~(CERT_TRUST_IS_UNTRUSTED_ROOT | kRevocationErrors)) != 0) return false;
  return (errors & kRevocationErrors) == 0 || (errors & CERT_TRUST_IS_OFFLINE_REVOCATION) != 0;
}

LONG WINAPI WinVerifyTrustForTest(HWND window, GUID* action, LPVOID data) {
  const LONG status = ::WinVerifyTrust(window, action, data);
  auto* trust = static_cast<WINTRUST_DATA*>(data);
  if (status != CERT_E_UNTRUSTEDROOT || !trust ||
      trust->dwStateAction != WTD_STATEACTION_VERIFY || !trust->hWVTStateData) return status;
  auto* provider = WTHelperProvDataFromStateData(trust->hWVTStateData);
  auto* signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
  if (!signer || !signer->pChainContext || signer->csCertChain == 0 ||
      !signer->pasCertChain[signer->csCertChain - 1].pCert) return status;
  const DWORD errors = signer->pChainContext->TrustStatus.dwErrorStatus;
  last_errors = errors;  // Observed chain status, for the fixture's own checks.
  if (!ToleratedChainErrors(errors) ||
      !IsUserRoot(signer->pasCertChain[signer->csCertChain - 1].pCert)) {
    if ((errors & kRevocationErrors) != 0 && (errors & CERT_TRUST_IS_OFFLINE_REVOCATION) == 0)
      ++refused_unknown_revocation;
    return status;
  }
  if ((errors & CERT_TRUST_IS_OFFLINE_REVOCATION) != 0) ++accepted_offline_revocation;
  ++accepted_user_roots;
  return ERROR_SUCCESS;
}

HCERTSTORE WINAPI CertOpenStoreForTest(LPCSTR provider, DWORD encoding,
                                       HCRYPTPROV_LEGACY crypt_provider, DWORD flags,
                                       const void* parameter) {
  if (provider == CERT_STORE_PROV_SYSTEM_W &&
      (flags & CERT_SYSTEM_STORE_LOCATION_MASK) == CERT_SYSTEM_STORE_LOCAL_MACHINE &&
      parameter && _wcsicmp(static_cast<const wchar_t*>(parameter), L"ROOT") == 0) {
    ++machine_root_opens;
    return machine_roots ? CertDuplicateStore(machine_roots) : nullptr;
  }
  return ::CertOpenStore(provider, encoding, crypt_provider, flags, parameter);
}
}  // namespace signed_fixture

#define WinVerifyTrust ::signed_fixture::WinVerifyTrustForTest
#define CertOpenStore ::signed_fixture::CertOpenStoreForTest
#include "update_security.cpp"
#undef CertOpenStore
#undef WinVerifyTrust

namespace {
using namespace fuzevpn_update;
namespace fs = std::filesystem;

int failures = 0;
void Check(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::vector<BYTE> ReadBytes(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) throw std::runtime_error("missing fixture file");
  return std::vector<BYTE>((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}

struct Certificate {
  PCCERT_CONTEXT context = nullptr;
  explicit Certificate(const fs::path& path) {
    const auto bytes = ReadBytes(path);
    context = CertCreateCertificateContext(X509_ASN_ENCODING, bytes.data(),
                                           static_cast<DWORD>(bytes.size()));
    if (!context) throw std::runtime_error("invalid fixture certificate");
  }
  ~Certificate() { if (context) CertFreeCertificateContext(context); }
  Certificate(const Certificate&) = delete;
  Certificate& operator=(const Certificate&) = delete;
  std::vector<BYTE> Subject() const {
    const auto& name = context->pCertInfo->Subject;
    return std::vector<BYTE>(name.pbData, name.pbData + name.cbData);
  }
  std::array<BYTE, 32> KeyHash() const {
    std::array<BYTE, 32> digest{};
    if (!RootKeyHash(context, &digest)) throw std::runtime_error("root key hash");
    return digest;
  }
};

std::string FileSha256(const fs::path& path) {
  const auto bytes = ReadBytes(path);
  std::array<BYTE, 32> digest{};
  if (!Sha256(bytes.data(), static_cast<DWORD>(bytes.size()), &digest))
    throw std::runtime_error("file hash");
  static constexpr char kHex[] = "0123456789abcdef";
  std::string text;
  for (BYTE value : digest) { text += kHex[value >> 4]; text += kHex[value & 15]; }
  return text;
}

struct Verification {
  bool trusted = false;
  LONG status = ERROR_SUCCESS;
  std::vector<BYTE> publisher;
  PublisherIdentity identity;
};
Verification Verify(const fs::path& path, bool allow_retrieval = true, bool strict = false) {
  Verification result;
  PinnedFile file;
  if (!file.Open(path)) throw std::runtime_error("cannot pin fixture");
  result.trusted = TrustedPublisher(file, &result.publisher, &result.status, allow_retrieval, strict);
  if (result.trusted && !DecodePublisherIdentity(result.publisher, &result.identity))
    throw std::runtime_error("undecodable publisher identity");
  return result;
}
Failure Bundle(const fs::path& path, const std::string& hash, const Version& target,
               const std::vector<BYTE>& publisher, bool* accepted) {
  PinnedFile file;
  if (!file.Open(path)) throw std::runtime_error("cannot pin bundle fixture");
  Failure failure;
  *accepted = VerifyBundle(file, hash, target, publisher, &failure);
  return failure;
}

void LoadRoots(const fs::path& fixtures) {
  signed_fixture::machine_roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
  if (!signed_fixture::machine_roots) throw std::runtime_error("memory store");
  for (const auto& entry : fs::directory_iterator(fixtures / L"machine-roots")) {
    Certificate root(entry.path());
    if (!CertAddCertificateContextToStore(signed_fixture::machine_roots, root.context,
                                          CERT_STORE_ADD_NEW, nullptr))
      throw std::runtime_error("machine root fixture");
  }
  for (const auto& entry : fs::directory_iterator(fixtures / L"user-roots"))
    signed_fixture::user_roots.push_back(ReadBytes(entry.path()));
  if (signed_fixture::user_roots.empty()) throw std::runtime_error("no user root fixture");
}

int RunFixtures(const fs::path& fixtures) {
  // The trust injection itself: exactly the offline form is tolerated.
  using signed_fixture::ToleratedChainErrors;
  Check(ToleratedChainErrors(CERT_TRUST_IS_UNTRUSTED_ROOT), "fixture rule: untrusted root alone");
  Check(ToleratedChainErrors(CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_REVOCATION_STATUS_UNKNOWN |
                             CERT_TRUST_IS_OFFLINE_REVOCATION),
        "fixture rule: offline revocation");
  Check(!ToleratedChainErrors(CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_REVOCATION_STATUS_UNKNOWN),
        "fixture rule: unknown, not offline, revocation is refused");
  Check(!ToleratedChainErrors(CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_REVOKED),
        "fixture rule: a revoked certificate is refused");
  Check(!ToleratedChainErrors(CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_NOT_TIME_VALID),
        "fixture rule: an expired certificate is refused");
  Check(!ToleratedChainErrors(CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_NOT_VALID_FOR_USAGE),
        "fixture rule: a wrong usage is refused");
  LoadRoots(fixtures);
  Version version, next;
  if (!ParseVersion("9.8.7", &version) || !ParseVersion("9.8.8", &next))
    throw std::runtime_error("version");
  const Certificate self(fixtures / L"self.cer");
  const Certificate root(fixtures / L"root.cer");
  const Certificate leaf(fixtures / L"leaf.cer");
  const Certificate identity_leaf(fixtures / L"identity.cer");

  // 1. Self-signed publisher present in the (fixture) machine root store:
  // the complete success path, strict revocation mode included (a one-element
  // chain has no revocation check once the root is excluded).
  const auto opens = signed_fixture::machine_root_opens;
  const auto self_strict = Verify(fixtures / L"self.exe", true, true);
  Check(self_strict.trusted && self_strict.status == ERROR_SUCCESS,
        "a validly signed package from a machine-trusted publisher is accepted");
  Check(signed_fixture::machine_root_opens > opens,
        "the publisher root is looked up in the LocalMachine root store");
  Check(self_strict.identity.subject == self.Subject(), "identity binds the leaf subject");
  Check(self_strict.identity.root_key == self.KeyHash(), "identity binds the root public key");
  Check(!self_strict.identity.identity_verified, "no Artifact Signing identity EKU on this leaf");
  const auto self_cached = Verify(fixtures / L"self.exe", false, false);
  Check(self_cached.trusted && SamePublisher(self_cached.publisher, self_strict.publisher),
        "cache-only activation reaches the same publisher");

  bool accepted = false;
  auto failure = Bundle(fixtures / L"self.exe", FileSha256(fixtures / L"self.exe"), version,
                        self_strict.publisher, &accepted);
  Check(accepted && failure.code.empty(), "VerifyBundle accepts the signed package");
  failure = Bundle(fixtures / L"self.exe", FileSha256(fixtures / L"self.exe"), next,
                   self_strict.publisher, &accepted);
  Check(!accepted && failure.code == "update_package_version_mismatch" &&
            failure.stage == "package_version",
        "a signed package of another version is refused");
  failure = Bundle(fixtures / L"self.exe", std::string(64, 'a'), version,
                   self_strict.publisher, &accepted);
  Check(!accepted && failure.code == "update_hash_mismatch", "the manifest hash is enforced first");

  // 2. Leaf issued by a machine-trusted test CA whose CRL distribution point
  // is offline: accepted for activation (default Authenticode policy),
  // refused for installation (strict mode).
  const auto offline_accepts = signed_fixture::accepted_offline_revocation;
  const auto chained = Verify(fixtures / L"chained.exe");
  Check(chained.trusted, "a chained publisher under a machine-trusted root is accepted");
  Check(signed_fixture::accepted_offline_revocation > offline_accepts,
        "the chained leaf's revocation check really ran and was offline");
  Check(chained.identity.subject == leaf.Subject() && chained.identity.root_key == root.KeyHash(),
        "the chained identity binds the leaf subject and the CA key, not the leaf key");
  Check(chained.identity.root_key != self_strict.identity.root_key &&
            chained.identity.root_key != leaf.KeyHash(),
        "distinct roots differ and the leaf key is never pinned");
  const auto chained_strict = Verify(fixtures / L"chained.exe", true, true);
  Check(!chained_strict.trusted && chained_strict.status == CERT_E_REVOCATION_FAILURE &&
            chained_strict.publisher.empty(),
        "an unknown revocation status refuses an update (CERT_E_REVOCATION_FAILURE)");
  failure = Bundle(fixtures / L"chained.exe", FileSha256(fixtures / L"chained.exe"), version,
                   chained.publisher, &accepted);
  Check(!accepted && failure.code == "update_signature_invalid" &&
            failure.stage == "package_signature" && failure.trust_status == CERT_E_REVOCATION_FAILURE,
        "VerifyBundle never installs without a definitive revocation answer");
  // Same CA, no CRL distribution point. The chain engine observed on Windows
  // 11 23H2 reports this as an offline revocation check too
  // (UNTRUSTED_ROOT | REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION), in
  // cache-only and online passes alike. Whatever this Windows reports, the
  // emulation may only accept the offline form, and an update is refused.
  const auto unknown_refusals = signed_fixture::refused_unknown_revocation;
  signed_fixture::last_errors = 0;
  const auto no_cdp = Verify(fixtures / L"chained-no-cdp.exe");
  const DWORD no_cdp_errors = signed_fixture::last_errors;
  if ((no_cdp_errors & CERT_TRUST_IS_OFFLINE_REVOCATION) != 0) {
    Check(no_cdp.trusted, "fixture: an offline revocation check is accepted for activation");
  } else {
    Check(!no_cdp.trusted && no_cdp.publisher.empty() &&
              signed_fixture::refused_unknown_revocation > unknown_refusals,
          "fixture: an unknown, not offline, revocation status is never accepted");
  }
  const auto no_cdp_strict = Verify(fixtures / L"chained-no-cdp.exe", true, true);
  Check(!no_cdp_strict.trusted && no_cdp_strict.status == CERT_E_REVOCATION_FAILURE,
        "a leaf without any revocation source never authorizes an update");

  // 3. Same subject and CA, but the leaf carries the Artifact Signing identity
  // validation EKU: a different publisher identity.
  const auto identity = Verify(fixtures / L"chained-identity.exe");
  Check(identity.trusted && identity.identity.identity_verified,
        "the Artifact Signing identity EKU is recorded");
  Check(identity.identity.subject == identity_leaf.Subject() &&
            identity_leaf.Subject() == leaf.Subject(),
        "fixture leaves share their subject");
  Check(!SamePublisher(identity.publisher, chained.publisher),
        "identity validation is part of the publisher identity");
  Check(SamePublisher(chained.publisher, Verify(fixtures / L"chained.exe").publisher),
        "the same signer is the same publisher");
  failure = Bundle(fixtures / L"self.exe", FileSha256(fixtures / L"self.exe"), version,
                   chained.publisher, &accepted);
  Check(!accepted && failure.code == "update_publisher_mismatch" &&
            failure.stage == "package_publisher",
        "a package signed by another publisher is refused");

  // 4. A root trusted only by the user (accepted by Authenticode in the
  // fixture) must not authorize an update: LocalMachine root required.
  const auto user_accepts = signed_fixture::accepted_user_roots;
  const auto user_root = Verify(fixtures / L"user-root.exe");
  Check(signed_fixture::accepted_user_roots > user_accepts,
        "fixture: Authenticode accepted the user-trusted root");
  Check(!user_root.trusted && user_root.status == CERT_E_UNTRUSTEDROOT && user_root.publisher.empty(),
        "a root outside LocalMachine\\Root is refused");

  // 5. Real Authenticode refusals pass through unchanged.
  const auto untrusted_accepts = signed_fixture::accepted_user_roots;
  const auto untrusted = Verify(fixtures / L"untrusted.exe");
  Check(signed_fixture::accepted_user_roots == untrusted_accepts &&
            !untrusted.trusted && untrusted.status == CERT_E_UNTRUSTEDROOT,
        "an untrusted root is refused by Authenticode itself");
  const auto tampered = Verify(fixtures / L"tampered.exe");
  Check(!tampered.trusted && tampered.status == TRUST_E_BAD_DIGEST,
        "a modified signed package is refused (TRUST_E_BAD_DIGEST)");
  const auto tampered_strict = Verify(fixtures / L"tampered.exe", true, true);
  Check(!tampered_strict.trusted && tampered_strict.status == TRUST_E_BAD_DIGEST,
        "strict mode keeps the digest failure");
  const auto unsigned_file = Verify(fixtures / L"unsigned.exe");
  Check(!unsigned_file.trusted && unsigned_file.status == TRUST_E_NOSIGNATURE,
        "an unsigned package is refused (TRUST_E_NOSIGNATURE)");
  failure = Bundle(fixtures / L"tampered.exe", FileSha256(fixtures / L"tampered.exe"), version,
                   self_strict.publisher, &accepted);
  Check(!accepted && failure.code == "update_signature_invalid" &&
            failure.trust_status == TRUST_E_BAD_DIGEST,
        "VerifyBundle refuses a modified package even with a matching manifest hash");

  if (failures) {
    std::cerr << failures << " signed-package check(s) failed\n";
    return 1;
  }
  std::cout << "Signed-package update verification PASS (real Authenticode signatures, "
               "fixture trust only)\n";
  return 0;
}

int RunDriver(const fs::path& script) {
  wchar_t self[MAX_PATH * 4]{};
  const DWORD length = GetModuleFileNameW(nullptr, self, static_cast<DWORD>(std::size(self)));
  wchar_t system[MAX_PATH]{};
  if (length == 0 || length >= std::size(self) ||
      GetSystemDirectoryW(system, static_cast<UINT>(std::size(system))) == 0) return 2;
  // Windows PowerShell 5.1 is part of every supported Windows version.
  const fs::path powershell = fs::path(system) / L"WindowsPowerShell" / L"v1.0" / L"powershell.exe";
  std::wstring command = L"\"" + powershell.wstring() +
      L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + script.wstring() +
      L"\" -TestExecutable \"" + std::wstring(self) + L"\"";
  STARTUPINFOW startup{sizeof(startup)};
  PROCESS_INFORMATION process{};
  if (!CreateProcessW(powershell.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                      nullptr, &startup, &process)) {
    std::cerr << "cannot start the PowerShell driver: " << GetLastError() << '\n';
    return 2;
  }
  CloseHandle(process.hThread);
  // CTest enforces the overall timeout; the driver always cleans up itself.
  WaitForSingleObject(process.hProcess, INFINITE);
  DWORD code = 2;
  GetExitCodeProcess(process.hProcess, &code);
  CloseHandle(process.hProcess);
  return static_cast<int>(code);
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  try {
    if (argc == 3 && std::wcscmp(argv[1], L"--driver") == 0) return RunDriver(argv[2]);
    if (argc == 3 && std::wcscmp(argv[1], L"--fixtures") == 0) return RunFixtures(argv[2]);
    std::cerr << "usage: --driver <update_signed_package_test.ps1> | --fixtures <directory>\n";
    return 2;
  } catch (const std::exception& error) {
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
  }
}
