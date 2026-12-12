// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OPENVPN_NRPT_OWNER_H_
#define RUNNER_OPENVPN_NRPT_OWNER_H_

// Decides whether the process that created a FuzeVPN NRPT rule (its PID and
// creation time are encoded in the rule name) is still alive. A crashed
// runtime leaves its rule behind; if Windows has since reused the PID for a
// process this runtime cannot open (protected or foreign-DACL process), the
// identity is read from the kernel's process list instead, which needs no
// handle to the foreign process.

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace fuzevpn {

enum class NrptOwnerState { matching_live, orphaned, unavailable };

// What a direct OpenProcess probe established.
struct NrptOwnerHandleProbe {
  enum class Access { opened, no_such_process, inaccessible };
  Access access = Access::inaccessible;
  // Valid only when access == opened. created == 0 or !exit_known means the
  // handle could not prove the identity; the process list is consulted.
  std::uint64_t created = 0;
  bool exit_known = false;
  bool exited = false;
};

// What the handle-free process list established for the same PID.
struct NrptOwnerListing {
  bool available = false;  // the process list was read completely
  bool present = false;    // the PID is in that list
  std::uint64_t created = 0;
};

// Pure decision; exercised by the native maintenance test.
inline NrptOwnerState ClassifyNrptOwner(std::uint64_t recorded_created,
                                        const NrptOwnerHandleProbe& handle,
                                        const NrptOwnerListing& listing) {
  using Access = NrptOwnerHandleProbe::Access;
  if (handle.access == Access::no_such_process) return NrptOwnerState::orphaned;
  if (handle.access == Access::opened && handle.created != 0 && handle.exit_known) {
    return handle.exited || handle.created != recorded_created
        ? NrptOwnerState::orphaned : NrptOwnerState::matching_live;
  }
  // Inaccessible PID, or a handle that could not prove its identity.
  if (!listing.available) return NrptOwnerState::unavailable;
  if (!listing.present) return NrptOwnerState::orphaned;
  if (listing.created == 0) return NrptOwnerState::unavailable;
  return listing.created == recorded_created
      ? NrptOwnerState::matching_live : NrptOwnerState::orphaned;
}

namespace nrpt_owner_detail {
// Stable prefix of the kernel's SYSTEM_PROCESS_INFORMATION record. The full
// structure is only partially published (winternl.h names CreateTime
// "Reserved1"), so the offsets used here are pinned by static_assert and the
// native test compares the result with GetProcessTimes for this process.
struct SystemProcessEntry {
  ULONG NextEntryOffset;
  ULONG NumberOfThreads;
  LARGE_INTEGER WorkingSetPrivateSize;
  ULONG HardFaultCount;
  ULONG NumberOfThreadsHighWatermark;
  ULONGLONG CycleTime;
  LARGE_INTEGER CreateTime;
  LARGE_INTEGER UserTime;
  LARGE_INTEGER KernelTime;
  struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
  } ImageName;
  LONG BasePriority;
  HANDLE UniqueProcessId;
};
static_assert(offsetof(SystemProcessEntry, CreateTime) == 32,
              "SYSTEM_PROCESS_INFORMATION.CreateTime offset");
static_assert(offsetof(SystemProcessEntry, UniqueProcessId) ==
                  (sizeof(void*) == 8 ? 80 : 68),
              "SYSTEM_PROCESS_INFORMATION.UniqueProcessId offset");

inline std::uint64_t HandleCreationTime(HANDLE process) {
  FILETIME created{}, exited{}, kernel{}, user{};
  if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
  return (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
}
}  // namespace nrpt_owner_detail

// Reads (PID, creation time) for every process without opening any of them.
// Returns false, leaving *out empty, if the list cannot be read completely.
inline bool SnapshotProcessCreationTimes(
    std::vector<std::pair<DWORD, std::uint64_t>>* out) {
  if (!out) return false;
  out->clear();
  using QueryFunction = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  const auto query = ntdll ? reinterpret_cast<QueryFunction>(
      reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation"))) : nullptr;
  if (!query) return false;
  constexpr ULONG kSystemProcessInformation = 5;
  constexpr LONG kInfoLengthMismatch = static_cast<LONG>(0xC0000004L);
  constexpr ULONG kMaximumBytes = 64U * 1024U * 1024U;
  std::vector<std::uint64_t> buffer;  // 8-byte aligned records
  ULONG bytes = 512U * 1024U;
  LONG status = kInfoLengthMismatch;
  for (unsigned attempt = 0; attempt < 6 && status == kInfoLengthMismatch; ++attempt) {
    if (bytes > kMaximumBytes) return false;
    buffer.assign((bytes + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t), 0);
    ULONG required = 0;
    status = query(kSystemProcessInformation, buffer.data(), bytes, &required);
    if (status == kInfoLengthMismatch)
      bytes = (required > bytes ? required : bytes) + 128U * 1024U;
  }
  if (status < 0) return false;
  const auto* base = reinterpret_cast<const std::uint8_t*>(buffer.data());
  const std::size_t size = std::size_t(bytes);
  for (std::size_t offset = 0;;) {
    if (offset > size || size - offset < sizeof(nrpt_owner_detail::SystemProcessEntry) ||
        offset % alignof(nrpt_owner_detail::SystemProcessEntry) != 0) {
      out->clear();
      return false;
    }
    const auto* entry =
        reinterpret_cast<const nrpt_owner_detail::SystemProcessEntry*>(base + offset);
    out->emplace_back(static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(entry->UniqueProcessId)),
                      static_cast<std::uint64_t>(entry->CreateTime.QuadPart));
    if (entry->NextEntryOffset == 0) break;
    offset += entry->NextEntryOffset;
  }
  return !out->empty();
}

// A process-list snapshot taken at snapshot_time can only judge an owner that
// was created before it: a later owner (even one reusing a listed PID) was
// not in that list and would wrongly look absent or mismatched.
inline bool ProcessSnapshotCovers(std::uint64_t snapshot_time, std::uint64_t recorded_created) {
  return snapshot_time != 0 && recorded_created < snapshot_time;
}

inline std::uint64_t CurrentSystemTime() {
  FILETIME now{};
  GetSystemTimeAsFileTime(&now);
  return (std::uint64_t(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

// Live probe used by OpenVPN network-state recovery (NRPT rules and journaled
// routes). The process list is read only when a direct probe is
// inconclusive, and reused while it is recent enough for the owner in question.
class NrptOwnerProber {
 public:
  NrptOwnerState operator()(DWORD pid, std::uint64_t recorded_created) {
    NrptOwnerHandleProbe handle;
    const HANDLE process =
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (process) {
      handle.access = NrptOwnerHandleProbe::Access::opened;
      handle.created = nrpt_owner_detail::HandleCreationTime(process);
      const DWORD waited = WaitForSingleObject(process, 0);
      handle.exit_known = waited == WAIT_OBJECT_0 || waited == WAIT_TIMEOUT;
      handle.exited = waited == WAIT_OBJECT_0;
      CloseHandle(process);
    } else if (GetLastError() == ERROR_INVALID_PARAMETER) {
      handle.access = NrptOwnerHandleProbe::Access::no_such_process;
    }
    NrptOwnerListing listing;
    const bool conclusive_handle =
        handle.access == NrptOwnerHandleProbe::Access::no_such_process ||
        (handle.access == NrptOwnerHandleProbe::Access::opened &&
         handle.created != 0 && handle.exit_known);
    if (!conclusive_handle) {
      if (!listing_ || !ProcessSnapshotCovers(snapshot_time_, recorded_created)) {
        std::vector<std::pair<DWORD, std::uint64_t>> snapshot;
        snapshot_time_ = CurrentSystemTime();
        listing_available_ = SnapshotProcessCreationTimes(&snapshot);
        listing_ = std::move(snapshot);
      }
      // Still not covered (clock change, or a creation time in the future):
      // no evidence, nothing is removed.
      listing.available =
          listing_available_ && ProcessSnapshotCovers(snapshot_time_, recorded_created);
      for (const auto& [listed_pid, created] : *listing_) {
        if (listed_pid != pid) continue;
        listing.present = true;
        listing.created = created;
        break;
      }
    }
    return ClassifyNrptOwner(recorded_created, handle, listing);
  }

 private:
  std::optional<std::vector<std::pair<DWORD, std::uint64_t>>> listing_;
  std::uint64_t snapshot_time_ = 0;
  bool listing_available_ = false;
};

}  // namespace fuzevpn

#endif  // RUNNER_OPENVPN_NRPT_OWNER_H_
