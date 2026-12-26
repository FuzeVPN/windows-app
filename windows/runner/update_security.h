// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_UPDATE_SECURITY_H_
#define RUNNER_UPDATE_SECURITY_H_
#include <windows.h>
#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace fuzevpn_update {
constexpr uint64_t kMaximumDownloadBytes = 512ull * 1024 * 1024;
// A lasting silence ends a download long before this limit, which only has to
// leave enough time to a slow connection.
constexpr DWORD kDownloadDeadlineMs = 30 * 60 * 1000;
// Only fixed stage names and numeric OS/HTTP status values cross the bridge.
// Raw Windows messages, URLs, filesystem paths and certificate data do not.
struct Failure {
  std::string code;
  std::string stage;
  DWORD windows_error = ERROR_SUCCESS;
  DWORD http_status = 0;
  LONG trust_status = ERROR_SUCCESS;
};
struct Version {
  std::array<unsigned, 3> parts{};
  std::string text() const;
  bool operator<(const Version& other) const { return parts < other.parts; }
  bool operator==(const Version& other) const { return parts == other.parts; }
};
bool ParseVersion(const std::string& value, Version* version);
bool ValidHash(const std::string& value);
bool ValidToken(const std::string& value);
std::string NewToken();
std::wstring Wide(const std::string& value);
std::filesystem::path CurrentExecutable();
using RemoveTree = bool (*)(const std::filesystem::path& root);
// Best-effort cleanup inside the application's own staging root. Only known
// inactive files in old random generations are eligible, and the `portable`
// folder an interrupted update extracted there when remove_extraction is
// given: never with elevated rights, which must not follow the changes an
// ordinary account can make to this folder meanwhile.
void PurgeOldPackages(const std::filesystem::path& root, bool machine,
                      RemoveTree remove_extraction = nullptr);

class PinnedFile final {
 public:
  PinnedFile() = default;
  ~PinnedFile();
  PinnedFile(const PinnedFile&) = delete;
  PinnedFile& operator=(const PinnedFile&) = delete;
  // strict_ancestors records the ancestors' sharing mode (LIST_DIRECTORY) so
  // their refusal of delete sharing is enforced: none can be renamed, moved
  // or replaced while pinned. Read/write sharing stays allowed, so creating,
  // renaming or hard-linking other entries inside them (Downloads, Desktop,
  // the profile) keeps working for every other process.
  // A folder that leads elsewhere (network or SUBST drive, junction) is
  // refused with ERROR_REPARSE_POINT_ENCOUNTERED as the last error.
  bool Open(const std::filesystem::path& path, bool strict_ancestors = false);
  HANDLE get() const { return file_; }
  const std::filesystem::path& path() const { return path_; }
 private:
  HANDLE file_ = INVALID_HANDLE_VALUE;
  std::filesystem::path path_;
  std::vector<HANDLE> directories_;
};

// Pins every ancestor against rename/reparse replacement. The final random
// directory is private to the user or (machine=true) administrators/SYSTEM.
// On the elevated machine path, a FuzeVPN-Updates root pre-created by an
// ordinary account is repaired (renamed aside or re-owned) before use.
// A profile moved with a junction is used at its real path. One that has no
// other path (a volume mounted in a folder) is refused, with
// ERROR_REPARSE_POINT_ENCOUNTERED as the last error.
class PrivateDirectory final {
 public:
  PrivateDirectory() = default;
  ~PrivateDirectory();
  PrivateDirectory(const PrivateDirectory&) = delete;
  PrivateDirectory& operator=(const PrivateDirectory&) = delete;
  bool Create(bool machine, RemoveTree remove_extraction = nullptr);
  const std::filesystem::path& path() const { return path_; }
  void Keep() { keep_ = true; }
 private:
  std::filesystem::path path_;
  std::vector<HANDLE> directories_;
  bool keep_ = false;
};
bool ReadVersion(const std::filesystem::path& path, Version* version,
                 bool require_product_name);

// A publisher is more than its subject DN: another CA can certify the same
// name. The identity also binds the trusted root's public key and whether the
// leaf carries the Microsoft Artifact Signing (Trusted Signing) identity
// validation EKU. Leaf keys and intermediates rotate (Artifact Signing
// certificates last three days), so they are deliberately not pinned.
constexpr char kCodeSigningEku[] = "1.3.6.1.5.5.7.3.3";
constexpr char kArtifactSigningIdentityEku[] = "1.3.6.1.4.1.311.97.1.0";
struct PublisherIdentity {
  std::vector<BYTE> subject;         // DER-encoded leaf subject name.
  std::array<BYTE, 32> root_key{};   // SHA-256 of the root SubjectPublicKeyInfo.
  bool identity_verified = false;    // kArtifactSigningIdentityEku present.
};
// Versioned, canonical encoding carried as the opaque publisher bytes below.
std::vector<BYTE> EncodePublisherIdentity(const PublisherIdentity& identity);
bool DecodePublisherIdentity(const std::vector<BYTE>& encoded, PublisherIdentity* identity);
// A revocation check that could not reach a definitive answer (no cached or
// downloadable CRL/OCSP response) is not a "good" status.
bool RevocationStatusKnown(DWORD chain_error_status);

// Keep retrieval enabled for update/runtime authorization. Cache-only window
// activation may opt out without weakening the verification policy.
// require_revocation_status is for authorizing a downloaded update: the
// signer chain must have a definitive revocation answer (cached or fetched
// online); offline/unknown fails with CERT_E_REVOCATION_FAILURE so the update
// is refused, until the user starts it again, rather than installed unchecked.
bool TrustedPublisher(const PinnedFile& file, std::vector<BYTE>* publisher,
                      LONG* trust_status = nullptr,
                      bool allow_chain_retrieval = true,
                      bool require_revocation_status = false);
bool SamePublisher(const std::vector<BYTE>& first, const std::vector<BYTE>& second);
bool MatchesHash(HANDLE file, const std::string& hash);
// Reads the pinned PE32+ header without loading or executing the image.
bool ReadPeMachine(HANDLE file, USHORT* machine);
bool MatchesBuildArchitecture(HANDLE file);
bool VerifyBundle(const PinnedFile& file, const std::string& hash,
                  const Version& target, const std::vector<BYTE>& publisher,
                  Failure* failure = nullptr);
// How a copy is committed before CopyFileContents returns.
// durable: the file's data and metadata, the file-system log and the device
//   cache are flushed. The copy survives power loss.
// write_out: only the file's data is handed to the device. Nothing copied
//   this way is durable until a later durable copy (or FlushFileBuffers) on
//   the same volume returns, after this destination was closed. It exists to
//   batch many files behind one device flush: never end a batch with it, and
//   never reference its output (rename, publish) before the batch is closed.
enum class CopyCommit { durable, write_out };
bool CopyFileContents(HANDLE source, HANDLE destination,
                      CopyCommit commit = CopyCommit::durable);
}  // namespace fuzevpn_update
#endif
