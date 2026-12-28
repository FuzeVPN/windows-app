// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_PORTABLE_UPDATE_H_
#define RUNNER_PORTABLE_UPDATE_H_
#include "update_security.h"
#include <atomic>
#include <string_view>

namespace fuzevpn_portable_update {
constexpr unsigned kMaximumArchiveEntries = 1024;
constexpr uint64_t kMaximumExpandedBytes = 1024ull * 1024 * 1024;
constexpr uint64_t kMaximumEntryBytes = 512ull * 1024 * 1024;
constexpr unsigned kInventoryResourceId = 301;
constexpr size_t kMaximumInventoryBytes = 512 * 1024;
// These exact exclusions are part of the V1 signed format: the carrier is
// authenticated by Authenticode, resource 300 authenticates the runtime sidecar,
// the portable marker has fixed contents, and the README is display-only.
constexpr std::string_view kInventoryExclusions =
    "exclude=fuzevpn-runtime.exe;portable-runtime.manifest;fuzevpn.portable;README-PORTABLE.txt";
struct InventoryFile {
  std::string relative_path;
  uint64_t size = 0;
  std::string sha256;
};
struct Inventory {
  fuzevpn_update::Version version;
  std::vector<InventoryFile> files;
};
bool ParseInventory(std::string_view text, Inventory* inventory);
// Pure consistency check for unit fixtures and authenticated inventory data.
// The caller must authenticate the signed resource carrier before trusting it.
bool VerifyInventoryFiles(const std::filesystem::path& root,
                          const Inventory& inventory,
                          fuzevpn_update::Failure* failure = nullptr);
// Replaces a leftover attempt only when Windows permits deletion. An image
// still held by a previous helper is busy, rather than a poisoned preparation.
bool CopyHelperForAttempt(const fuzevpn_update::PinnedFile& source,
                          const std::filesystem::path& destination,
                          fuzevpn_update::Failure* failure = nullptr);

// The new files are prepared beside the application, in a folder with a
// longer name. Windows limits a path to 259 characters.
// build-windows-portable.ps1 keeps every path of the archive within this one.
constexpr size_t kMaximumBundlePath = 64;
constexpr std::wstring_view kCandidatePrefix = L".FuzeVPN-update-";
constexpr std::wstring_view kBackupPrefix = L".FuzeVPN-backup-";

// The ZIP is pinned and its expected SHA-256 is checked before parsing or
// writing any archive content. Only the canonical FuzeVPN/ root is accepted.
bool ExtractArchive(const fuzevpn_update::PinnedFile& archive,
                    const std::string& sha256,
                    const std::filesystem::path& empty_destination,
                    fuzevpn_update::Failure* failure,
                    decltype(&WriteFile) write_file = WriteFile);
bool ValidateBundle(const std::filesystem::path& root,
                    const fuzevpn_update::Version& target,
                    const std::vector<BYTE>& publisher,
                    fuzevpn_update::Failure* failure,
                    const std::atomic<bool>* cancelled = nullptr);
bool IsPortableTarget(const std::filesystem::path& root,
                      fuzevpn_update::Failure* failure = nullptr,
                      decltype(&GetVolumeInformationW) volume_information = GetVolumeInformationW);
// Whether the helper will be able to replace this copy. Asked before the
// download and before the VPN is stopped: the helper refuses administrator
// rights, and a folder that is too deep for the new files fails at the end.
bool CanReplaceTarget(const std::filesystem::path& target, bool elevated,
                      fuzevpn_update::Failure* failure);
// Refuses reparse points and unbounded traversal. Used only for a fresh random
// staging directory owned by this operation, never for the old user folder.
bool RemoveStaging(const std::filesystem::path& root);
// Removes the candidates that interrupted updates left beside `target`: older
// than one hour (another copy can be updating beside this one), and never
// opened to other accounts, which the replacement or a launch does. Backups
// and any other folder are kept.
void RemoveOldCandidates(const std::filesystem::path& target);
// The candidate is private to the updating account until it is verified. Gives
// `folder` and its contents the access list of `previous`, so that the other
// accounts (or another PC, for an external drive) that used it still can. A
// list closed by a helper up to 1.5.1 is not copied: the one of the backup it
// kept is used instead, or else what the parent folder grants.
bool RestoreFolderAccess(const std::filesystem::path& folder,
                         const std::filesystem::path& previous);
// Reopens the running copy when a helper up to 1.5.1 installed it, or when it
// still is a candidate. Any other access list is left alone.
bool RepairUpdatedFolderAccess(const std::filesystem::path& folder);
// Restores the access list first. A failed second rename restores the original
// complete folder. The backup is kept on success so user-added files remain
// recoverable.
bool ReplaceDirectory(const std::filesystem::path& target,
                      const std::filesystem::path& candidate,
                      const std::filesystem::path& backup,
                      fuzevpn_update::Failure* failure);
// The old frontend must exit before any rename. Cancellation wins a tie.
DWORD WaitForPortableParent(HANDLE parent, HANDLE cancel, DWORD timeout_ms);
// Called only by the first rendered frame of the restarted frontend.
bool SignalPortableFirstFrame(std::string_view argument);
// The first rendered frame of a frontend, whoever started it: answers the
// helper that waits for it, if any, and opens a folder that an update left
// private, which is from then on a copy in use and no longer a candidate.
void CompletePortableStart(const std::vector<std::string>& arguments, const std::filesystem::path& folder);
// Commit only after the new UI acknowledges its first frame. Preserve the
// entire old user folder, including files outside the distribution inventory.
bool ReplaceAndRestart(const std::filesystem::path& target,
                       const std::filesystem::path& candidate,
                       const std::filesystem::path& backup,
                       fuzevpn_update::Failure* failure,
                       DWORD startup_timeout_ms = 90000);
}  // namespace fuzevpn_portable_update
#endif
