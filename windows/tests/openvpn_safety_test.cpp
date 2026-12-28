// SPDX-License-Identifier: MPL-2.0
// The journal owner hook exactly as openvpn_core_module.cpp defines it, plus a
// call counter. It must precede every OpenVPN 3 overlay header.
#include "openvpn_dco_reclaim.h"
namespace journal_hook { inline unsigned calls = 0; }
#define FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE(pid, created) \
  (++::journal_hook::calls, ::fuzevpn::OpenVpnJournalOwnerGone(pid, created))
#include "openvpn_ip_validation.h"
#include "openvpn_driver_version.h"
#include "openvpn_diagnostic_state.h"
#include "openvpn_worker_completion.h"
#include "openvpn_failure_classification_test.h"
#include "openvpn_address_configuration_test.h"
#include "openvpn_cleanup_diagnostic_test.h"
#include "openvpn_network_contract_test.h"
#include "openvpn_connect_sequence_test.h"
#include <openvpn/win/bounded_process.hpp>
#include <openvpn/win/command_context.hpp>
#include <openvpn/win/nrpt_session.hpp>
#include <openvpn/win/fuze_network_journal.hpp>
#include <openvpn/win/network_postcondition.hpp>
#include <openvpn/win/network_command_cleanup.hpp>
#include <openvpn/win/owned_route_state.hpp>
#include <openvpn/win/owned_route_row.hpp>
#include <openvpn/win/adapter_dns_commands.hpp>
#define OPENVPN_LOG_STRING(message) do { (void)(message); } while (false)
#include <openvpn/common/action.hpp>
#undef OPENVPN_LOG_STRING

#include <tlhelp32.h>

#include <atomic>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <thread>

namespace {
void Check(bool condition, const char* message) {
  if (!condition) { std::cerr << message << '\n'; std::exit(EXIT_FAILURE); }
}
template<typename Operation> bool Rejected(Operation operation) {
  try { operation(); return false; } catch (const std::exception&) { return true; }
}
void AddressValidation() {
  Check(fuzevpn::IsStrictOpenVpnIPv4("192.0.2.1"), "ordinary IPv4 accepted");
  for (const auto& value : {std::string("192.0.2.1\0x", 11), std::string("1.1.1.1\0", 8),
      std::string("1.1.1.1\nremote x"), std::string("1.1.1.999"), std::string("::1")})
    Check(!fuzevpn::IsStrictOpenVpnIPv4(value), "entire untrusted address is validated");
}
void DriverVersions() {
  std::uint64_t bundled = 0, installed = 0;
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.6.0", &bundled), "bundled driver version parsed");
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.5.0", &installed) &&
      !fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "old driver must be upgraded");
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.9.0.0", &installed) &&
      fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "newer compatible driver is retained");
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"3.0.0.0", &installed) &&
      !fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "unknown major ABI not silently accepted");
  for (const auto* bad : {L"2.8.6", L"2.8.6.0.1", L"-2.8.6.0", L"2.65536.0.0", L"2.8..0"})
    Check(!fuzevpn::ParseOpenVpnDriverVersion(bad, &installed), "malformed driver version rejected");
  // The shipped 2.8.15 package replaces the vulnerable 2.8.7 and 2.8.13 drivers.
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.15.0", &bundled), "shipped driver version parsed");
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.15.0", &installed) &&
      fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "shipped driver is reused");
  for (const auto* vulnerable : {L"2.8.7.0", L"2.8.13.0", L"2.8.14.65535"})
    Check(fuzevpn::ParseOpenVpnDriverVersion(vulnerable, &installed) &&
        !fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "older installed driver is upgraded");
  // Even a stale bundled INF must not make a driver with a local-crash CVE acceptable.
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.13.0", &bundled), "stale bundled version parsed");
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.13.0", &installed) &&
      !fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "CVE-2026-115402 driver never reused");
  Check(fuzevpn::ParseOpenVpnDriverVersion(L"2.8.14.0", &installed) &&
      fuzevpn::OpenVpnDriverVersionCompatible(installed, bundled), "first fixed driver accepted over stale INF");
}
void SanitizedDiagnostics() {
  fuzevpn::OpenVpnDiagnosticState state;
  const std::string secret = "203.0.113.77 CERTIFICATE token=private_name";
  state.Event(secret);
  state.Log("Contacting " + secret);
  state.Failure(secret);
  auto text = fuzevpn::FormatOpenVpnDiagnostic(state.Snapshot(), false, secret);
  Check(text.find(secret) == std::string::npos && text.find("stage=starting") != text.npos &&
      text.find("failure_before_stop=other") != text.npos, "unknown diagnostic inputs are never retained");
  state.Log("Open TAP device " + secret + " SUCCEEDED");
  state.Dco(fuzevpn::OpenVpnDcoDiagnostic::peer_ready);
  state.Dco(fuzevpn::OpenVpnDcoDiagnostic::send_attempt);
  state.Dco(fuzevpn::OpenVpnDcoDiagnostic::send_ok);
  state.Dco(fuzevpn::OpenVpnDcoDiagnostic::receive_ok);
  state.Event("CONNECTING");
  Check(state.Snapshot().stage == 3 && state.Snapshot().received == 1,
      "first received packet is distinct from mere peer creation");
  state.Event("GET_CONFIG");
  state.Event("ASSIGN_IP");
  state.Event("ADD_ROUTES");
  state.Failure("openvpn_adapter_failed");
  state.Event("RECONNECTING");
  state.Failure("openvpn_transport_started");
  state.Log("Connecting to " + secret);
  const auto snapshot = state.Snapshot();
  text = fuzevpn::FormatOpenVpnDiagnostic(snapshot, true, "openvpn_transport_started");
  Check(snapshot.stage == 6 && snapshot.reconnects == 1 && snapshot.send_ok == 1 &&
      text.find("first_error=openvpn_adapter_failed") != text.npos &&
      text.find("command_failed=1") != text.npos && text.find(secret) == text.npos,
      "retry progress cannot erase earlier setup failure or expose raw messages");
  state.Event("DISCONNECTED");
  Check(std::string_view(snapshot.last_event) == "RECONNECTING",
      "pre-stop snapshot is stable when cleanup emits later events");
  {
    fuzevpn::ScopedOpenVpnDiagnosticState scope(&state);
    fuzevpn::RecordOpenVpnDcoDiagnostic(fuzevpn::OpenVpnDcoDiagnostic::send_failed);
  }
  fuzevpn::RecordOpenVpnDcoDiagnostic(fuzevpn::OpenVpnDcoDiagnostic::send_failed);
  Check(state.Snapshot().send_failed == 1, "diagnostic hook is scoped to the connection worker");
}

void WorkerExceptions() {
  std::condition_variable ready;
  for (const unsigned scenario : {0u, 1u, 2u, 3u}) {
    fuzevpn::OpenVpnWorkerCompletion completion;
    unsigned callbacks = 0;
    std::mutex mutex;
    std::thread worker([&] {
      completion.Run(mutex, ready, [&] {
        if (scenario == 1) throw std::runtime_error("private-core-detail");
        if (scenario == 2) throw 19;
        return 7;
      }, [&](int result) {
        ++callbacks;
        Check(result == 7, "worker result reaches completion unchanged");
        if (scenario == 3) throw std::runtime_error("private-completion-detail");
      });
    });
    {
      std::unique_lock<std::mutex> lock(mutex);
      Check(ready.wait_for(lock, std::chrono::seconds(2),
          [&] { return completion.finished(); }),
          "worker completion and wakeup survive Core and callback exceptions");
    }
    worker.join();
    Check(completion.failed() == (scenario != 0) &&
        callbacks == (scenario == 1 || scenario == 2 ? 0u : 1u),
        "exceptions are contained on their own thread and remain distinguishable from success");
  }
}
void NrptRecovery() {
  using namespace openvpn::Win;
  const auto stale = NrptSessionRule(101, 1001);
  const auto reused = NrptSessionRule(102, 1002, 0);
  const auto live = NrptSessionRule(103, 1003);
  const auto inaccessible = NrptSessionRule(104, 1004);
  const std::vector<std::wstring> names{L"OpenVPNDNSRouting-101", L"OtherPolicy", stale, reused, live,
      inaccessible, L"FuzeVPNDNSRoutingV1-1-0", L"FuzeVPNDNSRoutingV1-4294967296-5",
      L"FuzeVPNDNSRoutingV1-12-18446744073709551616", L"FuzeVPNDNSRoutingV1-1-2-X0-junk"};
  std::vector<std::wstring> removed;
  const auto probe = [](const NrptSession& session) {
    if (session.pid == 103) return NrptProcessState::matching_live;
    if (session.pid == 104) return NrptProcessState::unavailable;
    return NrptProcessState::orphaned;
  };
  Check(!RecoverNrptSessions(names, probe, [&](const auto& name) { removed.push_back(name); return true; }),
      "unknown process identity reports incomplete recovery");
  Check(removed == std::vector<std::wstring>{stale, reused},
      "only exact owned orphan generations removed; third-party/GPO/live/unknown rules preserved");
  Check(!RecoverNrptSessions(std::vector<std::wstring>{stale}, probe, [](const auto&) { return false; }),
      "failed removal is not reported successful");
}
void NetworkJournalNames() {
  using namespace openvpn::Win;
  JournalOwner owner;
  Check(ParseJournalOwnerName(JournalOwnerName({4242, 133000000000000000ULL}), &owner) &&
      owner == JournalOwner{4242, 133000000000000000ULL}, "journal owner name round trips");
  for (const wchar_t* bad : {L"", L"12", L"0-5", L"12-0", L"-5", L"4294967296-5", L"12-x", L"012-5"})
    Check(!ParseJournalOwnerName(bad, &owner), "malformed journal owner rejected");

  MIB_IPFORWARD_ROW2 exclusion{};
  Check(BuildOwnedRouteRow("1.0.0.0", 24, 7, "192.168.1.1", 1, &exclusion), "exclusion row built");
  exclusion.InterfaceLuid.Value = 0x0006000000000000ULL;
  const auto name = JournalRouteName(exclusion);
  Check(name && *name == L"R|4|0006000000000000|1.0.0.0|24|192.168.1.1",
      "a route is journaled as its exact deletion tuple");
  MIB_IPFORWARD_ROW2 parsed{};
  Check(name && ParseJournalRouteName(*name, &parsed) &&
      parsed.InterfaceLuid.Value == exclusion.InterfaceLuid.Value &&
      parsed.DestinationPrefix.PrefixLength == 24 &&
      parsed.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr ==
          exclusion.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr &&
      parsed.NextHop.Ipv4.sin_addr.S_un.S_addr == exclusion.NextHop.Ipv4.sin_addr.S_un.S_addr,
      "a journaled route parses back to the same tuple");

  MIB_IPFORWARD_ROW2 half{};
  Check(BuildOwnedRouteRow("8000::", 1, 9, "fe80::8", 1, &half), "IPv6 row built");
  half.InterfaceLuid.Value = 0x00abcdef00000001ULL;
  const auto ipv6 = JournalRouteName(half);
  Check(ipv6 && *ipv6 == L"R|6|00abcdef00000001|8000::|1|fe80::8" &&
      ParseJournalRouteName(*ipv6, &parsed) && parsed.DestinationPrefix.PrefixLength == 1,
      "IPv6 routes round trip");
  for (const wchar_t* bad : {L"R|4|0006000000000000|1.0.0.0|33|192.168.1.1",
                             L"R|4|0000000000000000|1.0.0.0|24|192.168.1.1",
                             L"R|4|000600000000000G|1.0.0.0|24|192.168.1.1",
                             L"R|4|0006000000000000|::|24|192.168.1.1",
                             L"R|4|0006000000000000|1.0.0.0|24",
                             L"X|4|0006000000000000|1.0.0.0|24|192.168.1.1",
                             L"R|4|0006000000000000|1.0.0.0|24|192.168.1.1|extra"})
    Check(!ParseJournalRouteName(bad, &parsed), "malformed journal route rejected");
}
// A process this test cannot open by PID, like a protected or foreign process
// that reused a journal owner's PID: a suspended copy of this executable
// whose process object has an empty DACL. SeDebugPrivilege (enabled for
// LocalSystem, for example) would bypass that DACL, so it is disabled in this
// test process first. The creation handle keeps full access; a kill-on-close
// job ends the child even if the test exits early.
struct InaccessibleProcess {
  DWORD pid = 0;
  std::uint64_t created = 0;
  HANDLE process = nullptr, job = nullptr;

  explicit InaccessibleProcess(const std::wstring& executable) {
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
      TOKEN_PRIVILEGES privileges{};
      privileges.PrivilegeCount = 1;
      privileges.Privileges[0].Attributes = 0;  // disabled
      if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &privileges.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
      CloseHandle(token);
    }
    job = CreateJobObjectW(nullptr, nullptr);
    Check(job != nullptr, "fixture job created");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    Check(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE,
        "fixture job kills its process on close");
    alignas(ACL) unsigned char acl_storage[sizeof(ACL)]{};
    auto* empty_dacl = reinterpret_cast<ACL*>(acl_storage);
    SECURITY_DESCRIPTOR descriptor{};
    Check(InitializeAcl(empty_dacl, sizeof(acl_storage), ACL_REVISION) &&
        InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&descriptor, TRUE, empty_dacl, FALSE),
        "empty process DACL built");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    std::wstring command = L"\"" + executable + L"\" --fixture-hang";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION created_process{};
    Check(CreateProcessW(executable.c_str(), command.data(), &attributes, nullptr, FALSE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &created_process) != FALSE,
        "suspended fixture process created");
    CloseHandle(created_process.hThread);
    process = created_process.hProcess;
    pid = created_process.dwProcessId;
    if (!AssignProcessToJobObject(job, process)) {
      Terminate();
      Check(false, "fixture process placed in its job");
    }
    FILETIME creation{}, exit_time{}, kernel{}, user{};
    if (GetProcessTimes(process, &creation, &exit_time, &kernel, &user))
      created = (std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
  }
  bool Terminate() {
    if (!process) return true;
    TerminateProcess(process, 0);
    const bool exited = WaitForSingleObject(process, 5000) == WAIT_OBJECT_0;
    CloseHandle(process);
    process = nullptr;
    return exited;
  }
  ~InaccessibleProcess() {
    Terminate();
    if (job) CloseHandle(job);
  }
  InaccessibleProcess(const InaccessibleProcess&) = delete;
  InaccessibleProcess& operator=(const InaccessibleProcess&) = delete;
};

// A DCO adapter left by a crashed runtime is reclaimed only when every journal
// claim on it comes from an owner proven gone. Read-only: live processes are
// probed, nothing is written to the registry or the network.
void DcoAdapterReclaim(const std::wstring& executable) {
  using namespace openvpn::Win;
  const std::uint64_t adapter = 0x0006000000000011ULL, other = 0x0006000000000022ULL;
  const auto entry = [](DWORD pid, std::uint64_t created, std::optional<std::uint64_t> luid) {
    JournalEntry result;
    result.owner = {pid, created};
    result.name = JournalOwnerName(result.owner);
    result.adapter = luid;
    return result;
  };
  const std::vector<JournalEntry> journal{entry(11, 110, adapter), entry(12, 120, other),
      entry(13, 130, std::nullopt), entry(14, 140, adapter)};
  const auto owners = [](const std::vector<JournalEntry>& claims) {
    std::vector<DWORD> pids;
    for (const auto& claim : claims) pids.push_back(claim.owner.pid);
    return pids;
  };
  std::vector<DWORD> asked;
  const auto all_gone = [&](const JournalOwner& owner) { asked.push_back(owner.pid); return true; };
  Check(owners(ReclaimableAdapterClaims(journal, adapter, all_gone)) == std::vector<DWORD>{11, 14} &&
      asked == std::vector<DWORD>{11, 14},
      "only the claims on this adapter are judged and reclaimed when all their owners are gone");
  Check(ReclaimableAdapterClaims(journal, adapter,
      [](const JournalOwner& owner) { return owner.pid != 14; }).empty(),
      "one live or unprovable claim keeps the whole adapter (fail closed)");
  Check(ReclaimableAdapterClaims(journal, 0x0006000000000033ULL, all_gone).empty(),
      "an adapter nobody journaled is never reclaimed");

  // The hook replaces the handle-only probe for both recovery paths.
  const auto self = CurrentJournalOwner();
  journal_hook::calls = 0;
  Check(!JournalOwnerGone(self) && journal_hook::calls == 0, "the current runtime is never gone");
  Check(JournalOwnerGone({self.pid, self.created + 1}) && journal_hook::calls == 1,
      "a PID reused by an accessible process is gone, through the runtime hook");
  std::vector<std::pair<DWORD, std::uint64_t>> processes;
  Check(fuzevpn::SnapshotProcessCreationTimes(&processes), "process list readable without handles");
  DWORD absent = 0;
  for (DWORD candidate = 0x7ffffff0; candidate > 0x7fff0000 && !absent; candidate -= 4) {
    bool listed = false;
    for (const auto& process : processes) listed |= process.first == candidate;
    if (!listed) absent = candidate;
  }
  Check(absent && JournalOwnerGone({absent, 1}), "an owner PID that no longer exists is gone");

  // Regression (audit 1.3.1): the owner PID was reused by a process this
  // runtime cannot open. The handle-only probe cannot tell, so the orphaned
  // adapter was never reclaimed; the creation time in the process list can.
  // The inaccessible process is made here, deterministically, elevated or
  // not: a suspended copy of this test whose process object has an empty
  // DACL. Only the creation handle can reach it (it never runs, and the job
  // kills it even if this test dies).
  InaccessibleProcess child(executable);
  const DWORD inaccessible = child.pid;
  const std::uint64_t inaccessible_created = child.created;
  Check(inaccessible != 0 && inaccessible_created > 1, "inaccessible fixture process created");
  // The prober dates its process list with the coarse system clock, and a
  // list only judges owners created before it. The kernel records the
  // fixture's creation more precisely: let the coarse clock pass it first.
  for (int waited = 0; waited < 500 && fuzevpn::CurrentSystemTime() <= inaccessible_created; ++waited)
    Sleep(1);
  SetLastError(ERROR_SUCCESS);
  const HANDLE direct = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, inaccessible);
  const DWORD direct_error = GetLastError();
  if (direct) CloseHandle(direct);
  Check(!direct && direct_error == ERROR_ACCESS_DENIED,
      "the fixture process cannot be opened by PID (empty DACL, SeDebugPrivilege disabled)");
  const JournalOwner reused{inaccessible, inaccessible_created - 1};
  const JournalOwner matching{inaccessible, inaccessible_created};
  Check(ProbeJournalOwner(reused) == NrptProcessState::unavailable,
      "the handle-only probe cannot judge an inaccessible owner");
  Check(JournalOwnerGone(reused), "a PID reused by an inaccessible process is gone");
  Check(!JournalOwnerGone(matching), "an inaccessible owner with the recorded creation time is live");
  Check(owners(ReclaimableAdapterClaims({entry(reused.pid, reused.created, adapter)}, adapter,
      [](const JournalOwner& owner) { return JournalOwnerGone(owner); })) ==
      std::vector<DWORD>{inaccessible},
      "the orphaned adapter of a reused inaccessible PID is reclaimed");
  Check(ReclaimableAdapterClaims({entry(reused.pid, reused.created, adapter),
      entry(matching.pid, matching.created, adapter)}, adapter,
      [](const JournalOwner& owner) { return JournalOwnerGone(owner); }).empty(),
      "a live inaccessible owner still keeps the adapter");
  Check(child.Terminate(), "fixture process signalled its exit");
  // The process table snapshot can still include the just-signalled child.
  // Keep the live checks above immediate and bound only this final observation.
  const ULONGLONG deadline = GetTickCount64() + 2000;
  bool gone = JournalOwnerGone(matching);
  while (!gone && GetTickCount64() < deadline) {
    Sleep(20);
    gone = JournalOwnerGone(matching);
  }
  Check(gone, "the same owner is gone once its process has exited");
}
void NetworkPostconditions() {
  using namespace openvpn::Win;
  NetworkPostcondition expected{{"10.1.0.2"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"10.1.0.1"}};
  Check(NetworkPostconditionsMet(expected, expected, true, true), "complete tunnel state accepted");
  auto incomplete = expected; incomplete.routes.pop_back();
  Check(!NetworkPostconditionsMet(expected, incomplete, true, true), "missing half-default route blocks CONNECTED");
  incomplete = expected; incomplete.addresses = {"10.1.0.3"};
  Check(!NetworkPostconditionsMet(expected, incomplete, true, true), "wrong assigned address rejected");
  incomplete = expected; incomplete.dns = {"192.168.1.1"};
  Check(!NetworkPostconditionsMet(expected, incomplete, true, true), "physical DNS does not satisfy VPN DNS");
  Check(!NetworkPostconditionsMet(expected, expected, false, true) &&
      !NetworkPostconditionsMet(expected, expected, true, false), "stopped adapter or absent DNS policy rejected");
  Check(NetworkPostconditionFailures(expected, {}, false, false) == 31,
      "all missing postconditions have separate fixed bits");
  Check(NetworkPostconditionFailures(expected, expected, false, false) == 17,
      "adapter and NRPT diagnostics are independent of addresses and routes");
  Check(NetworkPostconditionFailures(expected, incomplete, true, true) == 8,
      "wrong DNS is identified without retaining its address");
}
void AdapterDnsCommands() {
  using openvpn::Win::BuildAdapterDnsCommands;
  // Exact merged list produced when local dhcp-option and PUSH_REPLY both
  // advertise the first resolver. Build the production command plan, not a
  // mock duplicate-removal implementation; never execute netsh in this test.
  const auto merged = BuildAdapterDnsCommands({"10.1.0.1", "10.1.0.2", "10.1.0.1", "10.1.0.3"}, "12", false);
  Check(merged.create == std::vector<std::string>{
      "netsh interface ip set dnsservers 12 static 10.1.0.1 register=primary validate=no",
      "netsh interface ip add dnsservers 12 10.1.0.2 2 validate=no",
      "netsh interface ip add dnsservers 12 10.1.0.3 3 validate=no"},
      "local and pushed duplicates produce one command per resolver with contiguous indexes");
  Check(merged.cleanup == std::vector<std::string>{"netsh interface ip delete dnsservers 12 all validate=no"},
      "DNS cleanup remains exactly once per configured family");
  const auto repeated = BuildAdapterDnsCommands({"10.1.0.1", "10.1.0.1"}, "12", false);
  Check(repeated.create.size() == 1 && repeated.cleanup.size() == 1,
      "identical local and pushed single DNS never generates a failing add");
  const auto mixed = BuildAdapterDnsCommands({"fd00:0:0:0:0:0:0:1", "10.1.0.1", "FD00::1",
      "10.1.0.1", "fd00::2", "10.1.0.2"}, "12", false);
  Check(mixed.create == std::vector<std::string>{
      "netsh interface ipv6 set dnsservers 12 static fd00::1 register=primary validate=no",
      "netsh interface ip set dnsservers 12 static 10.1.0.1 register=primary validate=no",
      "netsh interface ipv6 add dnsservers 12 fd00::2 2 validate=no",
      "netsh interface ip add dnsservers 12 10.1.0.2 2 validate=no"} && mixed.cleanup.size() == 2,
      "equivalent IPv6 spellings deduplicate and family priorities stay independent");
  const auto blocked = BuildAdapterDnsCommands({"fd00::1", "10.1.0.1", "FD00::1", "10.1.0.2"}, "12", true);
  Check(blocked.create.size() == 2 && blocked.create[1] ==
      "netsh interface ip add dnsservers 12 10.1.0.2 2 validate=no" && blocked.cleanup.size() == 1,
      "blocked IPv6 never consumes an IPv4 index or receives a command");
  Check(BuildAdapterDnsCommands({}, "12", false).create.empty(), "empty DNS list does not change Windows");
  Check(Rejected([&] { BuildAdapterDnsCommands({std::string("10.1.0.1\0ignored", 16)}, "12", false); }) &&
      Rejected([&] { BuildAdapterDnsCommands({"not-an-address"}, "12", false); }),
      "deduplication does not relax address validation");
}
void CommandDiagnostics() {
  using namespace openvpn::Win;
  Check(ClassifyNetworkCommand("netsh interface ip add route 192.0.2.1/32 12 192.0.2.2 store=active") ==
      DiagnosticAction::command_route_add, "IPv4 route command classified without arguments");
  Check(ClassifyNetworkCommand("netsh interface ipv6 delete route 2000::/4 interface=1 store=active") ==
      DiagnosticAction::command_route_delete, "IPv6 route command classified without arguments");
  Check(ClassifyNetworkCommand("netsh interface ip set address 12 static 10.1.0.2 255.255.255.0") ==
      DiagnosticAction::command_address_set, "address command has fixed category");
  Check(ClassifyNetworkCommand("netsh interface ip set dnsservers 12 static 10.1.0.1") ==
      DiagnosticAction::command_dns_set, "DNS command has fixed category");
  Check(ClassifyNetworkCommand("untrusted arbitrary message") == DiagnosticAction::command_other &&
      std::string(CommandFailureActionName(static_cast<DiagnosticAction>(999))) == "unknown",
      "unknown diagnostic input cannot become raw output");
  CommandControl control;
  ScopedCommandControl scope(&control);
  { ScopedCommandCleanup cleanup;
    RecordCommandFailure(DiagnosticAction::route_remove, ERROR_ACCESS_DENIED); }
  Check(control.first_failed_action.load() == DiagnosticAction::none,
      "cleanup does not become the connection failure");
  RecordCommandFailure(DiagnosticAction::command_address_set, ERROR_INVALID_PARAMETER);
  RecordCommandFailure(DiagnosticAction::setup_actions, 1);
  Check(control.first_failed_action.load() == DiagnosticAction::command_address_set &&
      control.first_failed_code.load() == ERROR_INVALID_PARAMETER,
      "first failed operation and numeric code survive later failures");
}
void CleanupRetries() {
  using namespace openvpn::Win;
  CleanupCommand command{};
  Check(ParseCleanupCommand("netsh interface ip delete route 128.0.0.0/1 12 10.1.0.1 store=active", &command) &&
      command.kind == CleanupCommand::Kind::route && command.interface_index == 12 &&
      command.prefix == 1 && command.has_gateway, "route cleanup checks exact prefix, interface and gateway");
  Check(ParseCleanupCommand("netsh interface ipv6 delete route 2000::/4 interface=1 store=active", &command) &&
      command.family == AF_INET6 && !command.has_gateway, "IPv6 block route cleanup is recognized");
  Check(ParseCleanupCommand("netsh interface ip delete address 12 10.1.0.2 gateway=all store=active", &command) &&
      command.kind == CleanupCommand::Kind::address, "address cleanup is recognized");
  Check(ParseCleanupCommand("netsh interface ip delete dnsservers 12 all", &command) &&
      command.kind == CleanupCommand::Kind::dns, "DNS cleanup is recognized");
  for (const auto* invalid : {"netsh interface ip add route 0.0.0.0/1 12 10.1.0.1", "netsh interface ip delete route 0.0.0.0/33 12",
       "netsh interface ip delete address 0 10.1.0.2", "netsh interface ip delete dnsservers 12 10.1.0.1"})
    Check(!ParseCleanupCommand(invalid, &command), "other operations cannot use idempotent-delete fallback");
  CommandControl control;
  int attempts = 0, successful = 0;
  control.cleanup_actions.emplace_back([&] { return ++attempts == 2; });
  control.cleanup_actions.emplace_back([&] { ++successful; return true; });
  Check(!RetryCommandCleanup(&control) && control.cleanup_actions.size() == 1,
      "incomplete cleanup is retained instead of reporting successful disconnect");
  Check(RetryCommandCleanup(&control) && attempts == 2 && successful == 1,
      "retry only replays failed cleanup actions");
  control.cleanup_actions.emplace_back([]() -> bool { throw std::runtime_error("fixture failure"); });
  Check(!RetryCommandCleanup(&control) && control.cleanup_actions.size() == 1,
      "cleanup exception preserves the retry and fail-closed state");
}
void OwnedRoutes() {
  using namespace openvpn::Win;
  OwnedRouteState route;
  unsigned removed = 0;
  Check(route.CreateRoute([] { return ERROR_OBJECT_ALREADY_EXISTS; }) == ERROR_SUCCESS && !route.owned(),
      "preexisting or concurrently created exact tuple is borrowed without ownership");
  Check(route.RemoveRoute([&] { ++removed; return ERROR_SUCCESS; }) == ERROR_SUCCESS && removed == 0,
      "rollback never removes the borrowed route");
  Check(route.CreateRoute([] { return ERROR_ACCESS_DENIED; }) == ERROR_ACCESS_DENIED && !route.owned(),
      "creation failure propagates without acquiring cleanup ownership");
  Check(route.RemoveRoute([&] { ++removed; return ERROR_SUCCESS; }) == ERROR_SUCCESS && removed == 0,
      "failed creation does not remove somebody else's route");
  Check(route.CreateRoute([] { return ERROR_SUCCESS; }) == ERROR_SUCCESS && route.owned(),
      "only successful atomic creation acquires ownership");
  Check(route.RemoveRoute([&] { ++removed; return ERROR_ACCESS_DENIED; }) == ERROR_ACCESS_DENIED && route.owned(),
      "failed removal retains ownership for a later cleanup retry");
  Check(route.RemoveRoute([&] { ++removed; return ERROR_NOT_FOUND; }) == ERROR_SUCCESS && !route.owned(),
      "route concurrently removed by Windows satisfies cleanup");
  Check(route.RemoveRoute([&] { ++removed; return ERROR_SUCCESS; }) == ERROR_SUCCESS && removed == 2,
      "completed cleanup never replays a deletion");
  // A command that was stopped may have added the route: it is removed as
  // ours. openvpn_core_connect_test.cpp runs the whole action.
  route.MarkCreated();
  Check(route.owned() && route.RemoveRoute([&] { ++removed; return ERROR_SUCCESS; }) == ERROR_SUCCESS && removed == 3,
      "AUDIT8516-115 the route of a stopped command is removed");
  route.MarkCreated();
  Check(route.RemoveRoute([&] { ++removed; return ERROR_NOT_FOUND; }) == ERROR_SUCCESS && !route.owned(),
      "a stopped command that added nothing leaves nothing to remove");
  MIB_IPFORWARD_ROW2 row{};
  Check(BuildOwnedRouteRow("fc00::1234", 64, 12, "fe80::8", 42, &row) &&
      row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[15] == 0 &&
      row.NextHop.Ipv6.sin6_addr.u.Byte[15] == 8 && row.InterfaceIndex == 12 &&
      row.DestinationPrefix.PrefixLength == 64 && row.Metric == 42 &&
      row.ValidLifetime == (std::numeric_limits<ULONG>::max)() && !row.Publish,
      "IPv6 prefix normalization preserves next hop, interface, metric and active route lifetime");
  Check(BuildOwnedRouteRow("128.0.0.0", 1, 12, "10.1.0.1", (std::numeric_limits<ULONG>::max)(), &row) &&
      row.DestinationPrefix.Prefix.si_family == AF_INET && row.Metric == (std::numeric_limits<ULONG>::max)(),
      "IP Helper default metric remains unchanged");
  Check(!BuildOwnedRouteRow("128.0.0.0", 33, 12, "10.1.0.1", 256, &row) &&
      !BuildOwnedRouteRow("::", 1, 0, "fe80::8", 256, &row), "invalid route tuple rejected before mutation");
}
void ActionFailures() {
  class FixtureAction final : public openvpn::Action {
  public:
    FixtureAction(int* count, bool fail) : count_(count), fail_(fail) {}
    void execute(std::ostream&) override {
      ++*count_;
      if (fail_) throw std::runtime_error("controlled configuration failure");
    }
    std::string to_string() const override { return "fixture"; }
  private:
    int* count_; bool fail_;
  };
  int calls = 0;
  openvpn::ActionList actions;
  actions.add(new FixtureAction(&calls, false));
  actions.add(new FixtureAction(&calls, true));
  actions.add(new FixtureAction(&calls, false));
  std::ostringstream output;
  Check(!actions.execute(output).empty() && calls == 3,
      "unmarked action failure is returned while best-effort cleanup continues");
  actions.halt();
  Check(actions.execute_failures(output).size() == 3 && calls == 3,
      "halted unexecuted actions cannot be reported successful");
}
// Waits for the end of every process this one started.
bool ChildrenEnded() {
  const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  Check(snapshot != INVALID_HANDLE_VALUE, "process list readable");
  PROCESSENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  for (BOOL listed = Process32FirstW(snapshot, &entry); listed; listed = Process32NextW(snapshot, &entry)) {
    if (entry.th32ParentProcessID != GetCurrentProcessId()) continue;
    const HANDLE child = OpenProcess(SYNCHRONIZE, FALSE, entry.th32ProcessID);
    if (!child) continue;
    Check(WaitForSingleObject(child, 20000) == WAIT_OBJECT_0, "fixture child ends by itself");
    CloseHandle(child);
  }
  CloseHandle(snapshot);
  return true;
}
void ChildProcesses(const std::wstring& executable) {
  using namespace openvpn::Win;
  auto result = RunBoundedProcess(executable, L"--fixture-output", GetTickCount64() + 5000);
  Check(result.exit_code == 17 && result.output == std::string(16384, 'x'),
      "child output fully drained and nonzero exit code retained");
  const auto before = GetTickCount64();
  Check(Rejected([&] { RunBoundedProcess(executable, L"--fixture-hang", GetTickCount64() + 100); }),
      "silent child is terminated on timeout");
  Check(GetTickCount64() - before < 3000, "child timeout remains bounded");
  std::atomic<bool> cancelled{false};
  std::thread cancel([&] { Sleep(50); cancelled.store(true); });
  const bool aborted = Rejected([&] {
    RunBoundedProcess(executable, L"--fixture-hang", GetTickCount64() + 5000,
        [&] { return cancelled.load(); });
  });
  cancel.join();
  Check(aborted, "caller can cancel a child that never exits");
  // Cancelled between the end of the child and the moment its result is read.
  unsigned asked = 0;
  result = RunBoundedProcess(executable, L"--fixture-exit", GetTickCount64() + 30000,
      [&] { return ++asked > 1 && ChildrenEnded(); });
  Check(asked > 1 && result.exit_code == 19, "AUDIT8516-115 a finished child reports its result, even once cancelled");
  Check(Rejected([&] { RunBoundedProcess(executable, L"--fixture-output", GetTickCount64() + 5000, {}, 32); }),
      "unbounded child output is rejected and child job closed");
  CommandControl control; control.cancelled.store(true); control.connection_deadline = GetTickCount64() - 1;
  ScopedCommandControl scope(&control);
  Check(CommandCancelled(), "connection commands see cancellation");
  { ScopedCommandCleanup cleanup;
    Check(!CommandCancelled() && CommandDeadline(GetTickCount64(), 10000) > GetTickCount64(),
        "rollback has its own finite deadline after connection cancellation"); }
  Check(CommandCancelled(), "cleanup does not clear the requested cancellation");
}
}

int wmain(int argc, wchar_t** argv) try {
  if (argc == 2 && std::wstring_view(argv[1]) == L"--fixture-hang") { Sleep(INFINITE); return 0; }
  if (argc == 2 && std::wstring_view(argv[1]) == L"--fixture-exit") return 19;
  if (argc == 2 && std::wstring_view(argv[1]) == L"--fixture-output") {
    const std::string output(16384, 'x');
    DWORD written = 0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), output.data(), static_cast<DWORD>(output.size()),
        &written, nullptr) && written == output.size() ? 17 : 18;
  }
  Check(argc == 2, "expected path to openvpn_core_module.cpp");
  OpenVpnFailureClassificationTests();
  OpenVpnAddressConfigurationTests();
  OpenVpnCleanupDiagnosticTests();
  OpenVpnNetworkContractTests();
  OpenVpnConnectSequenceTests(argv[1]);
  WorkerExceptions();
  OpenVpnDcoAdapterReuseTests();
  std::wstring executable(32768, L'\0');
  const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
  Check(length && length < executable.size(), "test executable path available");
  executable.resize(length);
  AddressValidation(); DriverVersions(); SanitizedDiagnostics(); NrptRecovery(); NetworkJournalNames(); DcoAdapterReclaim(executable); NetworkPostconditions(); AdapterDnsCommands(); CommandDiagnostics(); CleanupRetries(); OwnedRoutes(); ActionFailures(); ChildProcesses(executable);
  std::cout << "OpenVPN safety tests passed (no VPN, service, registry writes or network).\n";
  return EXIT_SUCCESS;
} catch (const std::exception& failure) {
  std::cerr << failure.what() << '\n';
  return EXIT_FAILURE;
}
