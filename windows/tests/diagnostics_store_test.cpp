// SPDX-License-Identifier: MPL-2.0
#include "../runner/diagnostics_store.h"
#include <winioctl.h>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
using namespace fuzevpn_diagnostics;
void Check(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
constexpr int64_t now = 1789552800000ll;
Report MakeReport(unsigned index = 1, bool manual = true) {
  Report report;
  report.id = "10000000-0000-4000-8000-00000000000";
  report.id += "0123456789abcdef"[index % 16];
  const std::string text = "{\"synthetic\":\"PRIVATE_REPORT_SENTINEL\"}";
  report.body.assign(text.begin(), text.end());
  report.created_at = now; report.expires_at = now + kRetentionMs; report.manual = manual;
  return report;
}
State MakeState() { State state; state.account = "synthetic-account-A"; state.last_seen = now; return state; }
void TestPolicy() {
  auto state = MakeState(); const auto report = MakeReport();
  Check(Enqueue(&state, report, now).empty(), "manual report can be queued without automatic opt-in");
  Check(Enqueue(&state, report, now).empty() && state.reports.size() == 1, "same immutable report is idempotent");
  auto altered = report; altered.body.push_back(' ');
  Check(Enqueue(&state, altered, now) == "diagnostic_conflict", "same UUID cannot change bytes");
  Check(Enqueue(&state, MakeReport(2, false), now) == "diagnostic_consent_required", "automatic collection requires account consent");
  state.automatic_consent = true;
  Check(Enqueue(&state, MakeReport(2, false), now).empty(), "explicit account opt-in permits simple queue");
  for (unsigned i = 0; i != 5; ++i) Check(MarkAttempt(&state, report.id, true, now).empty(), "five automatic attempts allowed");
  Check(!MarkAttempt(&state, report.id, true, now).empty(), "sixth automatic attempt rejected");
  Check(state.reports[0].attempts == 5 && state.reports[0].automatic_attempts == 5 && state.rate_attempts.size() == 5,
      "attempt and rate ledger change together");
  const auto frozen = state.reports[0].body;
  Check(UpdateReport(&state, report.id, now + 10000, false, "", now + 30000).empty(), "Retry-After metadata update");
  Check(MarkAttempt(&state, state.reports[1].id, false, now) == "diagnostic_rate_limited", "account Retry-After blocks another report too");
  Check(UpdateReport(&state, report.id, 0, true, "", now + 5000).empty() && state.retry_after_until == now + 30000,
      "a later update cannot shorten account backoff");
  Check(MarkAttempt(&state, report.id, false, now + 30000) == "diagnostic_not_ready", "auth pause blocks even manual retry");
  Check(UpdateReport(&state, report.id, 0, false, "invalid_diagnostic").empty(), "permanent failure persisted");
  Check(MarkAttempt(&state, report.id, false, now + 30000) == "diagnostic_not_ready" && state.reports[0].body == frozen,
      "permanent failure does not mutate payload or retry");

  // AUDIT8516-185: the report's own backoff only holds back automatic sends.
  state = MakeState(); Check(Enqueue(&state, report, now).empty(), "explicit retry fixture");
  Check(UpdateReport(&state, report.id, now + 10000, false, "").empty(), "report backoff");
  Check(MarkAttempt(&state, report.id, true, now) == "diagnostic_not_ready", "automatic send waits for the report backoff");
  Check(MarkAttempt(&state, report.id, false, now).empty(), "explicit retry ignores the report backoff");
  Check(UpdateReport(&state, report.id, now + 10000, false, "", now + 10000).empty(), "server backoff");
  Check(MarkAttempt(&state, report.id, false, now) == "diagnostic_rate_limited", "explicit retry respects the server Retry-After");

  state = MakeState();
  for (unsigned i = 0; i != 10; ++i) Check(Enqueue(&state, MakeReport(i), now).empty(), "ten reports allowed");
  Check(Enqueue(&state, MakeReport(10), now) == "diagnostic_queue_full", "eleventh report rejected without eviction");
  auto oversized = MakeReport(11); oversized.body.assign(kMaximumReportBytes + 1, 'a');
  Check(Enqueue(&state, std::move(oversized), now) == "invalid_argument", "per-report size enforced before encryption");
  Check(Purge(&state, now + kRetentionMs) && state.reports.empty(), "exact 24-hour boundary expires reports");
  state = MakeState(); state.automatic_consent = true;
  Check(Enqueue(&state, report, now).empty(), "queue rollback fixture");
  Check(Purge(&state, now - kClockToleranceMs - 1) && state.reports.empty() && !state.automatic_consent,
      "clock rollback never prolongs retention or opt-in");
  Check(Enqueue(&state, report, now - kClockToleranceMs - 1) == "diagnostic_expired", "rollback cannot recreate purged reports");
  state = MakeState();
  Check(Enqueue(&state, report, now - kClockToleranceMs - 1) == "storage_clock_invalid", "a rollback must be purged first");

  state = MakeState(); Check(Enqueue(&state, report, now).empty(), "budget fixture");
  for (unsigned i = 0; i != 20; ++i) Check(MarkAttempt(&state, report.id, false, now).empty(), "twenty account attempts allowed");
  Check(MarkAttempt(&state, report.id, false, now) == "diagnostic_rate_limited", "twenty-first request blocked locally");
  Check(MarkAttempt(&state, report.id, false, now + kHourMs).empty(), "budget recovers only after its rolling hour");
  state = MakeState();
  for (unsigned i = 0; i != 3; ++i) Check(Enqueue(&state, MakeReport(i), now).empty(), "automatic budget fixture");
  for (unsigned i = 0; i != 10; ++i)
    Check(MarkAttempt(&state, state.reports[i / 5].id, true, now).empty(), "ten automatic account attempts allowed");
  Check(MarkAttempt(&state, state.reports[2].id, true, now) == "diagnostic_rate_limited", "eleventh automatic attempt blocked across reports");

  SessionFence fence;
  Check(fence.Bind(1), "bind first generation"); const auto revision = fence.revision();
  Check(fence.Matches(1, revision), "active job accepted"); fence.Invalidate();
  Check(!fence.Matches(1, revision) && !fence.Bind(1), "clear rejects queued work and repeated generation");
  Check(fence.Bind(2) && !fence.Matches(1, fence.revision()), "new account rejects old generation");
}
void TestCodec() {
  auto state = MakeState(); auto report = MakeReport();
  report.body.assign(kMaximumReportBytes, 'a');
  Check(Enqueue(&state, report, now).empty(), "full 2 MiB UTF-8 payload accepted");
  std::vector<uint8_t> bytes; Check(Encode(state, &bytes), "encode full report and envelope");
  State decoded; Check(Decode(bytes, &decoded) && decoded.account == state.account && decoded.reports[0].body == report.body,
      "binary round trip preserves exact bytes and account");
  bytes.push_back(0); Check(!Decode(bytes, &decoded), "trailing bytes rejected"); bytes.pop_back();
  bytes.resize(40); Check(!Decode(bytes, &decoded), "truncated state rejected without huge allocation");
  Check(!ValidReportId("10000000-0000-4000-8000-00000000000A") && !ValidAccount(std::string("A\0B", 3)), "IDs and embedded NUL are bounded");
  state.reports.clear();
  for (unsigned i = 0; i != 9; ++i) { report.id = MakeReport(i).id; Check(Enqueue(&state, report, now).empty(), "bounded full reports fit"); }
  report.id = MakeReport(10).id;
  Check(Enqueue(&state, report, now) == "diagnostic_queue_full", "20 MiB cap includes serialized metadata");
  Wipe(&state); Wipe(&decoded);
}
void TestManualPriority() {
  auto state = MakeState(); state.automatic_consent = true;
  for (unsigned i = 0; i != 10; ++i) {
    auto report = MakeReport(i, false);
    if (i == 7) { report.created_at -= 1000; report.expires_at -= 1000; }
    Check(Enqueue(&state, std::move(report), now).empty(), "automatic priority fixture");
  }
  Check(MarkAttempt(&state, MakeReport(0).id, true, now).empty(), "retain budget during eviction");
  Check(Enqueue(&state, MakeReport(10, false), now) == "diagnostic_queue_full" && state.reports.size() == 10,
      "automatic report cannot evict existing reports");
  const auto manual = MakeReport(10);
  Check(Enqueue(&state, manual, now).empty() && state.reports.size() == 10 &&
        std::none_of(state.reports.begin(), state.reports.end(), [](const Report& r) { return r.id == MakeReport(7).id; }) &&
        state.reports.back().id == manual.id && state.rate_attempts.size() == 1,
      "manual report replaces oldest automatic report without resetting retry budget");
  Wipe(&state); state = MakeState(); state.automatic_consent = true;
  for (unsigned i = 0; i != 8; ++i) {
    auto report = MakeReport(i); report.body.assign(kMaximumReportBytes, 'a');
    Check(Enqueue(&state, std::move(report), now).empty(), "manual byte-limit fixture");
  }
  auto automatic = MakeReport(8, false); automatic.body.assign(kMaximumReportBytes, 'a');
  Check(Enqueue(&state, automatic, now).empty(), "large automatic byte-limit fixture");
  auto full = MakeReport(9); full.body.assign(kMaximumReportBytes, 'b');
  Check(Enqueue(&state, full, now).empty() && state.reports.size() == 9 &&
        std::all_of(state.reports.begin(), state.reports.end(), [](const Report& r) { return r.manual; }),
      "manual admission also evicts automatic payload for serialized byte quota below count limit");
  Check(Enqueue(&state, MakeReport(10, false), now).empty(), "small automatic occupies final count slot");
  std::vector<uint8_t> before, after;
  Check(Encode(state, &before), "encode atomic rollback baseline");
  full.id = MakeReport(11).id;
  Check(Enqueue(&state, full, now) == "diagnostic_queue_full" && Encode(state, &after) && before == after,
      "unsatisfiable manual admission preserves automatic report after candidate eviction and encode failure");
  SecureZeroMemory(before.data(), before.size()); SecureZeroMemory(after.data(), after.size());
  Wipe(&state); state = MakeState();
  for (unsigned i = 0; i != 10; ++i) Check(Enqueue(&state, MakeReport(i), now).empty(), "ten manual reports fixture");
  Check(Enqueue(&state, MakeReport(10), now) == "diagnostic_queue_full" && state.reports.size() == 10,
      "manual admission never evicts another manual report");
  Wipe(&state);
}
void WriteProbe(const std::filesystem::path& path) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc); output << "probe";
  Check(output.good(), "write ancestor probe fixture");
}
bool DeleteShareRefused(const std::filesystem::path& path) {
  HANDLE remove = CreateFileW(path.c_str(), DELETE,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  const bool refused = remove == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
  if (remove != INVALID_HANDLE_VALUE) CloseHandle(remove);
  return refused;
}
// The secure store replaces its values in the queue's parent by absolute name,
// which reopens that parent for write. A batch oplock on the published queue
// holds Load inside its own open of it, after the directory pins are taken,
// until the probe closes the oplock handle. The queue was just written, so a
// scanner or indexer may still hold it and refuse the oplock; a break caused
// by another opener is inconclusive (the ancestor is not pinned yet). Both
// repeat the round after a growing pause, about 2 s in all.
void ProbeAncestorDuringLoad(FileStore& store, const std::filesystem::path& directory, const Report& expected) {
  const auto ancestor = directory.parent_path(), file = directory / L"pending.bin";
  const auto source = ancestor / L"load-probe.tmp", target = ancestor / L"load-probe.bin";
  bool ever_granted = false, pinned = false, replaced = false;
  std::string loaded; State restored;
  for (unsigned round = 0; round != 10 && !pinned; ++round) {
    if (round != 0) Sleep(40 * round);
    WriteProbe(source); WriteProbe(target);
    HANDLE broken = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Check(broken != nullptr, "create queue oplock event");
    HANDLE oplock = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    OVERLAPPED overlapped{}; overlapped.hEvent = broken;
    const bool granted = oplock != INVALID_HANDLE_VALUE &&
        !DeviceIoControl(oplock, FSCTL_REQUEST_BATCH_OPLOCK, nullptr, 0, nullptr, 0, nullptr, &overlapped) &&
        GetLastError() == ERROR_IO_PENDING;
    ever_granted = ever_granted || granted;
    loaded = "load_not_started"; Wipe(&restored);
    std::thread loader;
    if (granted) {
      loader = std::thread([&] { loaded = store.Load(&restored); });
      if (WaitForSingleObject(broken, 5000) == WAIT_OBJECT_0 && DeleteShareRefused(ancestor)) {
        pinned = true;
        replaced = MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
      }
    }
    // Closing acknowledges the break; the pending request completes before the
    // stack OVERLAPPED is released.
    if (oplock != INVALID_HANDLE_VALUE) CloseHandle(oplock);
    if (granted) WaitForSingleObject(broken, 5000);
    if (loader.joinable()) loader.join();
    CloseHandle(broken);
    DeleteFileW(source.c_str());
    Check(DeleteFileW(target.c_str()) != FALSE, "remove ancestor probe fixture");
  }
  // An oplock that was never granted says nothing about the store's pins.
  Check(ever_granted, "queue oplock never granted (file held by another process)");
  Check(pinned, "ancestor not pinned during load");
  Check(replaced, "held ancestors accept atomic replacements during load");
  Check(loaded.empty() && restored.reports.size() == 1 && restored.reports[0].body == expected.body,
      "load released by the probe still returns the committed queue");
  Wipe(&restored);
}
void TestFiles(std::filesystem::path base) {
  // CTest uses forward separators in its absolute argv. Only the synthetic
  // fixture adapter normalizes them; production keeps its strict path policy.
  base.make_preferred();
  Check(base.is_absolute() && base.filename() == L"diagnostics-fixtures", "isolated fixture root argument required");
  std::filesystem::create_directories(base);
  const auto directory = base / (L"queue-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
  FileStore store(directory); State state = MakeState(), restored;
  auto report = MakeReport(); report.body.resize(kMaximumReportBytes, 'a');
  Check(Enqueue(&state, report, now).empty(), "enqueue DPAPI fixture");
  const auto write_error = store.Save(state, [] { return true; });
  if (!write_error.empty()) throw std::runtime_error("DPAPI initial save: " + write_error);
  const auto file = directory / L"pending.bin";
  {
    std::ifstream input(file, std::ios::binary); std::string cipher((std::istreambuf_iterator<char>(input)), {});
    Check(cipher.find("PRIVATE_REPORT_SENTINEL") == std::string::npos && cipher.find("synthetic-account-A") == std::string::npos,
        "neither account nor report is written in plaintext");
  }
  Check(store.Load(&restored).empty() && restored.reports[0].body == report.body && restored.account == state.account,
      "CurrentUser DPAPI round trip preserves exact body");
  const auto ancestor = directory.parent_path();
  {
    // Reverse direction: another process writing into an ancestor (such as a
    // rename into FuzeVPN) no longer fails a store job with
    // storage_access_denied, because the ancestor pins share write.
    HANDLE writer = CreateFileW(ancestor.c_str(), FILE_ADD_FILE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    Check(writer != INVALID_HANDLE_VALUE, "open ancestor writer fixture");
    Wipe(&restored);
    const auto loaded = store.Load(&restored);
    const auto saved = store.Save(state, [] { return true; });
    CloseHandle(writer);
    Check(loaded.empty() && restored.reports.size() == 1 && restored.reports[0].body == report.body,
        "load succeeds while another handle holds an ancestor open for write");
    Check(saved.empty(), "save succeeds while another handle holds an ancestor open for write");
  }
  unsigned publish_checks = 0;
  bool parent_write_blocked = false, parent_delete_blocked = false;
  bool ancestor_replaced = false, ancestor_delete_blocked = false;
  const auto probe_source = ancestor / L"save-probe.tmp", probe_target = ancestor / L"save-probe.bin";
  WriteProbe(probe_source); WriteProbe(probe_target);
  Check(store.Save(state, [&] {
    if (++publish_checks == 2) {
      HANDLE write = CreateFileW(directory.c_str(), GENERIC_WRITE,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      parent_write_blocked = write == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
      if (write != INVALID_HANDLE_VALUE) CloseHandle(write);
      HANDLE remove = CreateFileW(directory.c_str(), DELETE,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      parent_delete_blocked = remove == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
      if (remove != INVALID_HANDLE_VALUE) CloseHandle(remove);
      ancestor_delete_blocked = DeleteShareRefused(ancestor);
      ancestor_replaced = MoveFileExW(probe_source.c_str(), probe_target.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
    }
    return true;
  }).empty() && parent_write_blocked && parent_delete_blocked,
      "atomic replacement preserves parent write and replacement pins");
  Check(ancestor_replaced && ancestor_delete_blocked,
      "held ancestors accept atomic replacements during save but cannot be renamed or deleted");
  Check(DeleteFileW(probe_target.c_str()) != FALSE, "remove ancestor probe fixture");
  ProbeAncestorDuringLoad(store, directory, report);
  auto changed = state; changed.reports[0].body.back() = 'b'; unsigned checks = 0;
  Check(store.Save(changed, [&] { return ++checks == 1; }) == "operation_cancelled", "generation invalidation before publish cancels encrypted temp");
  Check(store.Load(&restored).empty() && restored.reports[0].body == report.body, "cancelled write preserves previous committed state");
  Check(std::distance(std::filesystem::directory_iterator(directory), std::filesystem::directory_iterator()) == 1,
      "cancelled encrypted temporary removed by handle");
  const auto alias = directory / L"alias.bin";
  Check(CreateHardLinkW(alias.c_str(), file.c_str(), nullptr) != FALSE, "create isolated hardlink fixture");
  Check(store.Load(&restored) == "storage_access_denied", "multiply-linked queue is rejected");
  Check(DeleteFileW(alias.c_str()) != FALSE, "remove fixture hardlink");
  Check(store.PurgeExpired(now + kRetentionMs).empty() && store.Load(&restored).empty() && restored.reports.empty(),
      "expiry purge survives restart and encrypted rewrite");
  { std::ofstream corrupted(file, std::ios::binary | std::ios::trunc); corrupted << "corrupt"; }
  Check(store.Load(&restored) == "storage_decryption_failed", "corruption is never treated as a valid empty queue");
  Check(!store.PurgeExpired(now).empty() && !std::filesystem::exists(file), "unreadable report payload is discarded by maintenance");
  Check(RemoveDirectoryW(directory.c_str()) != FALSE, "remove only known empty fixture directory");
  const auto unprotected = base / (L"unprotected-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
  Check(CreateDirectoryW(unprotected.c_str(), nullptr) != FALSE, "create inherited-ACL fixture");
  FileStore unsafe(unprotected);
  Check(!unsafe.Save(state, [] { return true; }).empty(), "preexisting unprotected directory is refused, never repaired");
  Check(RemoveDirectoryW(unprotected.c_str()) != FALSE, "remove empty unprotected fixture");
  Wipe(&state); Wipe(&changed); Wipe(&restored);
}
void TestFileClockObservations(std::filesystem::path base) {
  base.make_preferred();
  Check(base.is_absolute() && base.filename() == L"diagnostics-fixtures", "isolated clock fixture root required");
  std::filesystem::create_directories(base);
  const auto directory = base / (L"clock-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
  FileStore store(directory);
  auto state = MakeState(); state.automatic_consent = true;
  Check(Enqueue(&state, MakeReport(1, false), now).empty() && store.Save(state, [] { return true; }).empty(),
      "save isolated clock observation fixture");
  const auto later = now + 12 * kHourMs;
  Check(store.PurgeExpired(later).empty(), "maintenance observes twelve hours without expiring payload");
  State restored;
  Check(store.Load(&restored).empty() && restored.last_seen == later && restored.reports.size() == 1 && restored.automatic_consent,
      "maintenance persists newer clock even when no report or retry metadata expires");
  Check(!Purge(&restored, later), "same clock does not require another encrypted rewrite");
  Check(store.PurgeExpired(later - kClockToleranceMs).empty() && store.Load(&restored).empty() &&
      restored.last_seen == later && restored.reports.size() == 1 && restored.automatic_consent,
      "allowed clock tolerance preserves payload without lowering persisted observation");
  Check(store.PurgeExpired(now + kHourMs).empty() && store.Load(&restored).empty() &&
      restored.last_seen == now + kHourMs && restored.reports.empty() && !restored.automatic_consent,
      "eleven-hour rollback after maintenance purges payload and revokes consent across reloads");
  Check(store.Erase().empty() && RemoveDirectoryW(directory.c_str()) != FALSE, "remove only isolated clock fixture");
  Wipe(&state); Wipe(&restored);
}
// AUDIT151-58: the clock was ahead, then corrected. What was dated in the
// future is brought back without shortening the server's delay or the budget.
void TestClockPolicy() {
  const auto ahead = now + 12 * kHourMs, corrected = now + kHourMs;
  auto state = MakeState(); Purge(&state, ahead);
  auto future = MakeReport(1); future.created_at = ahead; future.expires_at = ahead + kRetentionMs;
  Check(Enqueue(&state, future, ahead).empty(), "clock ahead fixture");
  for (unsigned i = 0; i != 20; ++i) Check(MarkAttempt(&state, future.id, false, ahead).empty(), "budget used with the clock ahead");
  Check(UpdateReport(&state, future.id, 0, false, "", ahead + 30 * 60000).empty(), "server delay received with the clock ahead");
  Check(Purge(&state, corrected) && state.reports.empty() && state.last_seen == corrected &&
        state.retry_after_until == corrected + 30 * 60000 && !Purge(&state, corrected),
      "AUDIT151-58 a corrected clock is taken into account once");
  auto current = MakeReport(2); current.created_at = corrected; current.expires_at = corrected + kRetentionMs;
  Check(Enqueue(&state, current, corrected).empty(), "AUDIT151-58 a report can be queued once the clock is corrected");
  Check(MarkAttempt(&state, current.id, false, corrected) == "diagnostic_rate_limited" &&
        MarkAttempt(&state, current.id, false, corrected + 31 * 60000) == "diagnostic_rate_limited" &&
        MarkAttempt(&state, current.id, false, corrected + kHourMs).empty(),
      "AUDIT151-58 the server delay and the hourly budget outlive the correction, not the advance");
  const auto observed = state.last_seen;
  Check(Purge(&state, 0) && state.reports.empty() && state.last_seen == observed &&
        Enqueue(&state, current, 0) == "storage_clock_invalid", "an unusable clock discards the queue and is never observed");
  Wipe(&state);
}
// AUDIT151-58: the steps of the channel (Execute) on a real file, while the
// maintenance runs with the clock ahead and after it was corrected.
void TestCorrectedClock(std::filesystem::path base) {
  base.make_preferred();
  Check(base.is_absolute() && base.filename() == L"diagnostics-fixtures", "isolated clock fixture root required");
  const auto directory = base / (L"corrected-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
  FileStore store(directory);
  const auto current = [] { return true; };
  const auto send = [&](unsigned index, int64_t at) {
    State state; Check(store.Load(&state).empty(), "load before a report");
    const bool changed = Purge(&state, at);
    auto report = MakeReport(index); report.created_at = at; report.expires_at = at + kRetentionMs;
    const auto error = Enqueue(&state, report, at);
    if (error.empty() || changed) Check(store.Save(state, current).empty(), "save a report");
    Wipe(&state); return error;
  };
  Check(store.Save(MakeState(), current).empty(), "save corrected clock fixture");
  Check(send(1, now + kHourMs).empty(), "a report can be sent with a right clock");
  Check(store.PurgeExpired(now + 12 * kHourMs).empty(), "maintenance with the clock ahead");
  Check(send(2, now + 2 * kHourMs).empty() && send(3, now + 6 * kHourMs).empty(),
      "AUDIT151-58 a report can be sent as soon as the clock is corrected");
  Check(store.PurgeExpired(now + 24 * kHourMs).empty() && store.PurgeExpired(now + 7 * kHourMs).empty(),
      "maintenance after a second correction");
  State state; Check(store.Load(&state).empty() && state.last_seen == now + 7 * kHourMs, "the correction is persisted");
  state.automatic_consent = true;
  Check(store.Save(state, current).empty() && store.PurgeExpired(now + 7 * kHourMs + 60000).empty() &&
      store.Load(&state).empty() && state.automatic_consent,
      "AUDIT151-58 a consent given after the correction is kept");
  Check(store.Erase().empty() && RemoveDirectoryW(directory.c_str()) != FALSE, "remove only isolated clock fixture");
  Wipe(&state);
}
uint64_t FileIdentity(const std::filesystem::path& path) {
  HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr, OPEN_EXISTING, 0, nullptr);
  BY_HANDLE_FILE_INFORMATION info{};
  const bool read = file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file, &info);
  if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
  Check(read, "identify the queue file");
  return (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
}
// AUDIT8516-191: the maintenance runs every minute while the application is
// open. Each write replaces the file, whose identity then changes.
void TestIdleMaintenance(std::filesystem::path base) {
  base.make_preferred();
  Check(base.is_absolute() && base.filename() == L"diagnostics-fixtures", "isolated idle fixture root required");
  const auto directory = base / (L"idle-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
  const auto file = directory / L"pending.bin";
  FileStore store(directory); State state = MakeState();
  Check(store.Save(state, [] { return true; }).empty(), "save idle fixture");
  auto identity = FileIdentity(file);
  const auto rewritten = [&](int64_t at) {
    Check(store.PurgeExpired(at).empty(), "idle maintenance");
    const auto previous = identity; identity = FileIdentity(file);
    return identity != previous;
  };
  for (const auto delay : {int64_t{60000}, kHourMs, 48 * kHourMs})
    Check(!rewritten(now + delay), "AUDIT8516-191 an empty queue is not rewritten");
  state.automatic_consent = true;
  Check(store.Save(state, [] { return true; }).empty(), "save consent fixture"); identity = FileIdentity(file);
  for (int64_t minute = 1; minute != 60; ++minute)
    Check(!rewritten(now + minute * 60000), "AUDIT8516-191 a protected queue is not rewritten every minute");
  Check(rewritten(now + kHourMs) && !rewritten(now + kHourMs + 60000), "AUDIT8516-191 the clock is still observed every hour");
  Check(rewritten(now), "a clock rollback is written at once");
  Check(store.Load(&state).empty() && !state.automatic_consent, "the observed hour detects the rollback");
  state = MakeState(); Check(Enqueue(&state, MakeReport(), now).empty() && Purge(&state, now + kRetentionMs - 60000) &&
      store.Save(state, [] { return true; }).empty(), "save expiring fixture"); identity = FileIdentity(file);
  Check(rewritten(now + kRetentionMs) && store.Load(&state).empty() && state.reports.empty(), "an expiry is written at once");
  Check(store.Erase().empty() && RemoveDirectoryW(directory.c_str()) != FALSE, "remove only isolated idle fixture");
  Wipe(&state);
}
// A junction needs no privilege. The names are test literals.
void CreateJunction(const std::filesystem::path& link, const std::filesystem::path& target) {
  struct MountPoint {
    DWORD tag; WORD length, reserved, substitute_offset, substitute_length, print_offset, print_length;
    wchar_t path[1024];
  } data{};
  const std::wstring name = L"\\??\\" + target.wstring();
  Check(name.size() < 1000 && CreateDirectoryW(link.c_str(), nullptr) != FALSE, "create junction directory");
  data.tag = IO_REPARSE_TAG_MOUNT_POINT;
  data.substitute_length = static_cast<WORD>(name.size() * sizeof(wchar_t));
  data.print_offset = static_cast<WORD>(data.substitute_length + sizeof(wchar_t));
  std::copy(name.begin(), name.end(), data.path);
  data.length = static_cast<WORD>(8 + data.substitute_length + 2 * sizeof(wchar_t));
  HANDLE handle = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  DWORD bytes = 0;
  const bool created = handle != INVALID_HANDLE_VALUE &&
      DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, &data, data.length + 8u, nullptr, 0, &bytes, nullptr);
  if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
  Check(created, "create junction");
}
// AUDIT8516-192: the profile was moved to another disk and left a junction.
void TestMovedProfile(std::filesystem::path base) {
  base.make_preferred();
  Check(base.is_absolute() && base.filename() == L"diagnostics-fixtures", "isolated profile fixture root required");
  const auto root = base / (L"profile-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
  const auto real = root / L"moved", local = real / L"Local", link = root / L"user";
  Check(std::filesystem::create_directories(local), "create moved profile fixture");
  CreateJunction(link, real);
  auto state = MakeState(); Check(Enqueue(&state, MakeReport(), now).empty(), "moved profile report");
  const auto current = [] { return true; };
  {
    auto store = FileStore::InProfile(link / L"Local"); State restored;
    Check(store.Load(&restored).empty(), "AUDIT8516-192 a moved profile without a queue is readable");
    Check(store.Save(state, current).empty() && store.Load(&restored).empty() && restored.reports.size() == 1,
        "AUDIT8516-192 a report can be queued in a profile reached through a junction");
    auto direct = FileStore::InProfile(local);
    Check(direct.Load(&restored).empty() && restored.reports.size() == 1, "both paths name the same private queue");
    Check(store.Erase().empty(), "erase moved profile queue"); Wipe(&restored);
  }
  const auto application = local / L"FuzeVPN", queue = application / L"DiagnosticsPending";
  Check(RemoveDirectoryW(queue.c_str()) && RemoveDirectoryW(application.c_str()), "remove moved profile folders");
  // Only the folder that Windows names is resolved: nothing below it may be a link.
  const auto elsewhere = root / L"elsewhere";
  Check(CreateDirectoryW(elsewhere.c_str(), nullptr) != FALSE, "create redirect target");
  CreateJunction(application, elsewhere);
  auto redirected = FileStore::InProfile(link / L"Local"); State restored;
  Check(redirected.Save(state, current) == "storage_access_denied" && redirected.Load(&restored) == "storage_access_denied" &&
      std::filesystem::is_empty(elsewhere), "a link inside the profile folder is still refused");
  Check(RemoveDirectoryW(application.c_str()) && RemoveDirectoryW(elsewhere.c_str()) && RemoveDirectoryW(link.c_str()) &&
      RemoveDirectoryW(local.c_str()) && RemoveDirectoryW(real.c_str()) && RemoveDirectoryW(root.c_str()),
      "remove only the profile fixture");
  Wipe(&state); Wipe(&restored);
}
// AUDIT8516-195: the window closes between the worker's check and its sleep.
void TestQueueStop() {
  using Queue = JobQueue<int>;
  Queue queue; int job = 0;
  Check(queue.Push(1, 1) && !queue.Push(2, 1) && queue.Push(3), "bounded and unbounded jobs");
  std::atomic<bool> stopped{false}; std::thread closing; auto next = Queue::Next::job;
  Check(queue.Take(&job, std::chrono::milliseconds(0)) == Queue::Next::job && job == 1 &&
      queue.Take(&job, std::chrono::milliseconds(0)) == Queue::Next::job && job == 3 &&
      queue.Take(&job, std::chrono::milliseconds(1)) == Queue::Next::idle, "jobs are served in order, then the worker idles");
  const auto started = GetTickCount64();
  std::thread worker([&] {
    next = queue.Take(&job, std::chrono::seconds(10), [&] {
      if (closing.joinable()) return;
      closing = std::thread([&] { queue.Stop(); stopped = true; });
      // An unlocked notification is complete, and lost, before this returns.
      for (unsigned i = 0; i != 50 && !stopped; ++i) Sleep(10);
    });
  });
  worker.join(); closing.join();
  Check(next == Queue::Next::stopped && GetTickCount64() - started < 5000,
      "AUDIT8516-195 closing always wakes the worker");
  Check(queue.Push(4) && queue.Take(&job, std::chrono::seconds(10)) == Queue::Next::job && job == 4 &&
      queue.Take(&job, std::chrono::seconds(10)) == Queue::Next::stopped, "a queued erasure still runs after the stop");
}
}  // namespace
int wmain(int argc, wchar_t** argv) {
  try {
    Check(argc == 2, "pass only a workspace diagnostics-fixtures directory");
    TestPolicy(); TestCodec(); TestManualPriority(); TestFiles(argv[1]); TestFileClockObservations(argv[1]);
    TestClockPolicy(); TestCorrectedClock(argv[1]); TestIdleMaintenance(argv[1]); TestMovedProfile(argv[1]); TestQueueStop();
    std::cout << "Diagnostics DPAPI store, immutable queue, account fence, expiry and retry tests passed\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "Diagnostics store: " << error.what() << " (Win32 " << GetLastError() << ")\n";
    return 1;
  }
}
