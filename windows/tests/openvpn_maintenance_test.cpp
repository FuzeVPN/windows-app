// SPDX-License-Identifier: MPL-2.0
// OpenVPN maintenance decisions that run without a tunnel: NRPT owner
// identification after a crash, the service-start ovpn-dco upgrade and the
// uninstall cleanup policy. Live calls here are read-only (process list,
// SetupAPI/driver-store enumeration); nothing is installed or removed.
#include <windows.h>

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "openvpn_dco_package.h"
#include "openvpn_identity_record.h"
#include "openvpn_nrpt_owner.h"

unsigned TestDcoUninstall();

namespace {
unsigned failures = 0;
void Check(bool ok, const char* message) {
  if (!ok) { ++failures; std::cerr << "FAIL: " << message << '\n'; }
}

std::uint64_t CreationTime(HANDLE process) {
  FILETIME created{}, exited{}, kernel{}, user{};
  if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
  return (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
}

void NrptOwnerClassification() {
  using fuzevpn::ClassifyNrptOwner;
  using fuzevpn::NrptOwnerState;
  using Access = fuzevpn::NrptOwnerHandleProbe::Access;
  const fuzevpn::NrptOwnerListing no_list{};
  Check(ClassifyNrptOwner(7, {Access::no_such_process}, no_list) == NrptOwnerState::orphaned,
        "a PID that no longer exists is stale");
  Check(ClassifyNrptOwner(7, {Access::opened, 7, true, false}, no_list) ==
            NrptOwnerState::matching_live,
        "the live original owner keeps its rule");
  Check(ClassifyNrptOwner(7, {Access::opened, 8, true, false}, no_list) == NrptOwnerState::orphaned,
        "an accessible reused PID is stale");
  Check(ClassifyNrptOwner(7, {Access::opened, 7, true, true}, no_list) == NrptOwnerState::orphaned,
        "an exited owner is stale");
  // Regression: a PID reused by a process this runtime cannot open used to
  // make recovery fail forever, leaving the orphaned NRPT rule in place.
  Check(ClassifyNrptOwner(7, {Access::inaccessible}, {true, true, 9}) == NrptOwnerState::orphaned,
        "an inaccessible reused PID is identified from the process list as stale");
  Check(ClassifyNrptOwner(7, {Access::inaccessible}, {true, false, 0}) == NrptOwnerState::orphaned,
        "an inaccessible PID that has exited meanwhile is stale");
  Check(ClassifyNrptOwner(7, {Access::inaccessible}, {true, true, 7}) ==
            NrptOwnerState::matching_live,
        "an inaccessible but matching owner keeps its rule (fail closed)");
  Check(ClassifyNrptOwner(7, {Access::inaccessible}, no_list) == NrptOwnerState::unavailable,
        "without any identity evidence nothing is removed");
  Check(ClassifyNrptOwner(7, {Access::inaccessible}, {true, true, 0}) == NrptOwnerState::unavailable,
        "an unknown creation time is not treated as a mismatch");
  Check(ClassifyNrptOwner(7, {Access::opened, 0, false, false}, {true, true, 7}) ==
            NrptOwnerState::matching_live,
        "an inconclusive handle falls back to the process list");
  // A snapshot cannot judge an owner created after it was taken (it would
  // look absent); the prober then takes a new one, or keeps the rule.
  Check(fuzevpn::ProcessSnapshotCovers(100, 99) && !fuzevpn::ProcessSnapshotCovers(100, 100) &&
            !fuzevpn::ProcessSnapshotCovers(100, 101) && !fuzevpn::ProcessSnapshotCovers(0, 1),
        "a process snapshot only covers owners created before it");
}

void ProcessListMatchesHandles() {
  std::vector<std::pair<DWORD, std::uint64_t>> listing;
  Check(fuzevpn::SnapshotProcessCreationTimes(&listing), "process list is readable without handles");
  const DWORD self = GetCurrentProcessId();
  const std::uint64_t created = CreationTime(GetCurrentProcess());
  bool found = false, system = false;
  for (const auto& [pid, time] : listing) {
    if (pid == self) found = time == created;
    if (pid == 4) system = true;
  }
  Check(created != 0 && found,
        "process-list creation time equals GetProcessTimes (pins the record layout)");
  Check(system, "process list includes processes this test cannot open");

  fuzevpn::NrptOwnerProber probe;
  Check(probe(self, created) == fuzevpn::NrptOwnerState::matching_live, "live owner kept");
  Check(probe(self, created + 1) == fuzevpn::NrptOwnerState::orphaned, "reused PID removed");
  DWORD unused = 0;
  for (DWORD candidate = 0x7ffffff0; candidate > 0x7fff0000 && !unused; candidate -= 4) {
    bool listed = false;
    for (const auto& entry : listing) listed |= entry.first == candidate;
    if (!listed) unused = candidate;
  }
  Check(unused && probe(unused, 1) == fuzevpn::NrptOwnerState::orphaned, "absent PID removed");
}

void ExitedOwnerIsStale(const wchar_t* self_path) {
  std::wstring command = L"\"" + std::wstring(self_path) + L"\" --exit";
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION child{};
  if (!CreateProcessW(self_path, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                      nullptr, nullptr, &startup, &child)) {
    Check(false, "child process starts");
    return;
  }
  WaitForSingleObject(child.hProcess, 10000);
  const std::uint64_t created = CreationTime(child.hProcess);
  // The open handle keeps the exited process object (and its PID) alive.
  fuzevpn::NrptOwnerProber probe;
  Check(probe(child.dwProcessId, created) == fuzevpn::NrptOwnerState::orphaned,
        "an exited owner whose PID is still referenced is stale");
  CloseHandle(child.hThread);
  CloseHandle(child.hProcess);
}

std::uint64_t Version(const wchar_t* text) {
  std::uint64_t version = 0;
  Check(fuzevpn::ParseOpenVpnDriverVersion(text, &version), "driver version parses");
  return version;
}

bool PlanIs(const fuzevpn::dco::UpgradePlan& plan, unsigned targets, bool bulk_safe,
            unsigned foreign_abi = 0, unsigned unidentified = 0) {
  return plan.bundle_usable && plan.targets == targets && plan.bulk_safe == bulk_safe &&
         plan.foreign_abi == foreign_abi && plan.unidentified == unidentified;
}

void DcoUpgradeDecisions() {
  using fuzevpn::dco::DeviceNeedsUpgrade;
  using fuzevpn::dco::PlanUpgrade;
  const std::uint64_t bundled = Version(L"2.8.15.0");
  const std::uint64_t old_driver = Version(L"2.8.7.0");
  const std::uint64_t newer = Version(L"2.9.0.0");
  const std::uint64_t legacy_abi = Version(L"1.2.1.0");  // OpenVPN 2.6 era
  Check(PlanIs(PlanUpgrade({}, bundled), 0, true), "no adapter: nothing to upgrade");
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}}, bundled), 1, true),
        "a started 2.8.7 adapter left by 1.0.6-1.0.8 is upgraded with the connect-time mechanism");
  Check(PlanIs(PlanUpgrade({{true, old_driver, false, false}}, bundled), 1, true),
        "a stopped outdated adapter is upgraded too (it loads at the next start)");
  Check(PlanIs(PlanUpgrade({{true, bundled, true, true}}, bundled), 0, true),
        "the bundled version is current");
  Check(PlanIs(PlanUpgrade({{true, newer, true, false}}, bundled), 0, false),
        "a newer driver is never touched");
  // Regression (review): a mixed machine used to be blocked, which left the
  // vulnerable 2.8.7 binding loaded at every boot.
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}, {true, newer, true, false}}, bundled),
               1, false),
        "mixed newer/older bindings: only the outdated device moves, individually");
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}, {true, newer, false, false}}, bundled),
               1, false),
        "a disabled newer adapter does not prevent the outdated one from moving");
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}, {false, 0, true, false}}, bundled),
               1, false, 0, 1),
        "an unidentifiable started binding is left alone and reported; the outdated one moves");
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}, {false, 0, false, false}}, bundled),
               1, true),
        "a device without a bound driver loads nothing and keeps the bulk path");
  Check(PlanIs(PlanUpgrade({{true, legacy_abi, true, false}}, bundled), 0, false, 1),
        "a 1.x adapter of another OpenVPN product is never rebound to the 2.x driver");
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}, {true, legacy_abi, true, false}},
                           bundled),
               1, false, 1),
        "next to a 1.x adapter, the 2.8.7 adapter is still moved, individually");
  Check(!DeviceNeedsUpgrade({true, legacy_abi, true, false}, bundled) &&
            DeviceNeedsUpgrade({true, old_driver, true, false}, bundled) &&
            !DeviceNeedsUpgrade({true, newer, true, false}, bundled) &&
            !DeviceNeedsUpgrade({true, bundled, true, false}, bundled) &&
            !DeviceNeedsUpgrade({false, 0, true, false}, bundled),
        "per-device rule: identified, strictly older, same major ABI");
  const auto unreadable = PlanUpgrade({{true, old_driver, true, false}}, 0);
  Check(!unreadable.bundle_usable && unreadable.targets == 0,
        "an unreadable bundled version never stages anything");
  const auto vulnerable = PlanUpgrade({{true, old_driver, true, false}}, Version(L"2.8.13.0"));
  Check(!vulnerable.bundle_usable && vulnerable.targets == 0,
        "a stale bundle with a known local-crash CVE is never staged");

  // Vulnerability floor (CVE-2026-115402): 2.8.14 is the first safe release.
  const std::uint64_t floor = Version(L"2.8.14.0");
  Check(fuzevpn::kMinimumSafeOpenVpnDriverVersion == floor, "the safe floor is ovpn-dco 2.8.14");
  Check(fuzevpn::dco::BundleUsable(floor) && !fuzevpn::dco::BundleUsable(Version(L"2.8.13.65535")) &&
            !fuzevpn::dco::BundleUsable(Version(L"1.9.0.0")),
        "a bundle is usable from the floor up, never below it");
  Check(PlanIs(PlanUpgrade({{true, Version(L"2.8.13.0"), true, false},
                            {true, floor, true, false}}, bundled), 2, true),
        "vulnerable (2.8.13) and safe-but-older (2.8.14) bindings both move to the bundled 2.8.15");
  const auto at_floor = PlanUpgrade({{true, old_driver, true, false}, {true, floor, true, false}}, floor);
  Check(at_floor.bundle_usable && at_floor.targets == 1 && at_floor.bulk_safe,
        "a bundle exactly at the floor still replaces older bindings and keeps an equal one");
  // Older / same / newer, at patch and build granularity.
  Check(DeviceNeedsUpgrade({true, Version(L"2.8.14.65535"), true, false}, bundled) &&
            !DeviceNeedsUpgrade({true, Version(L"2.8.15.1"), true, false}, bundled) &&
            !DeviceNeedsUpgrade({true, Version(L"2.9.0.0"), false, false}, bundled),
        "older builds are upgraded; a newer build of the same release is never downgraded");
  Check(PlanIs(PlanUpgrade({{true, bundled, true, true}, {true, bundled, false, false}}, bundled), 0,
               true),
        "every binding already on the bundled version: nothing moves");
  // Foreign bindings: the adapter of another OpenVPN product (not marked by
  // FuzeVPN) with the same ABI still gets the security upgrade; other major
  // ABIs, older or newer, are never rebound.
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, false}, {true, old_driver, true, true}}, bundled),
               2, true),
        "ownership does not exempt a vulnerable same-ABI binding from the upgrade");
  const std::uint64_t next_abi = Version(L"3.0.0.0");
  Check(PlanIs(PlanUpgrade({{true, next_abi, true, false}}, bundled), 0, false) &&
            !DeviceNeedsUpgrade({true, next_abi, true, false}, bundled),
        "a newer major ABI is never touched and forces the per-device path");
  Check(PlanIs(PlanUpgrade({{true, old_driver, true, true}, {true, next_abi, true, false},
                            {true, legacy_abi, false, false}}, bundled),
               1, false, 1),
        "next to other-ABI bindings only the outdated same-ABI device moves, individually");
}

// An adapter of our own next to those of other products.
void DcoOwnAdapterVersion() {
  using fuzevpn::dco::OwnAdapterVersion;
  const std::uint64_t bundled = Version(L"2.8.15.0"), newer = Version(L"2.9.0.0");
  Check(OwnAdapterVersion({}, bundled) == bundled &&
            OwnAdapterVersion({{true, bundled, true, false}}, bundled) == bundled &&
            OwnAdapterVersion({{true, Version(L"2.8.7.0"), true, false}}, bundled) == bundled,
        "AUDIT8516-331 without a newer driver, a new adapter gets the bundled one");
  Check(OwnAdapterVersion({{true, newer, true, false}}, bundled) == newer &&
            OwnAdapterVersion({{true, newer, false, false}, {false, 0, false, false}}, bundled) == newer,
        "AUDIT8516-331 next to a newer driver, a new adapter gets that one");
  Check(!OwnAdapterVersion({{true, Version(L"1.2.1.0"), true, false}}, bundled) &&
            !OwnAdapterVersion({{true, Version(L"3.0.0.0"), true, false}}, bundled) &&
            !OwnAdapterVersion({{true, newer, true, false}, {true, Version(L"2.9.1.0"), true, false}}, bundled) &&
            !OwnAdapterVersion({{true, newer, true, false}, {true, bundled, true, false}}, bundled) &&
            !OwnAdapterVersion({{false, 0, true, false}}, bundled) && !OwnAdapterVersion({}, 0),
        "AUDIT8516-331 no adapter is added where a driver would have to be replaced or guessed");
}

void DcoPackageCleanup() {
  using fuzevpn::dco::SelectPackagesToDeleteAtUninstall;
  using fuzevpn::dco::SelectVulnerablePackagesToDelete;
  const std::uint64_t bundled = Version(L"2.8.15.0");
  const std::uint64_t old_driver = Version(L"2.8.7.0");
  const std::uint64_t safe_other = Version(L"2.8.14.0");
  const std::uint64_t legacy_abi = Version(L"1.2.1.0");
  const std::uint64_t newer = Version(L"2.9.0.0");
  const auto start = SelectVulnerablePackagesToDelete(
      {old_driver, bundled, legacy_abi, 0, safe_other, newer}, 2);
  Check(start == std::vector<bool>{true, false, false, false, false, false},
        "service start deletes only vulnerable same-ABI packages, never 1.x, unparsable, "
        "safe or newer ones");
  Check(SelectVulnerablePackagesToDelete({old_driver, legacy_abi}, 2) ==
            std::vector<bool>{false, false},
        "a vulnerable package is kept while no safe replacement is staged");
  Check(SelectVulnerablePackagesToDelete({old_driver, newer}, 2) == std::vector<bool>{true, false},
        "a newer staged package is a safe replacement");
  const std::vector<bool> own_bundled{false, true, false, false, false};
  Check(SelectPackagesToDeleteAtUninstall({old_driver, bundled, legacy_abi, 0, safe_other},
                                          own_bundled, false) ==
            std::vector<bool>{true, true, false, false, false},
        "AUDIT8516-120 at uninstall only FuzeVPN's own package and vulnerable ones go");
  Check(SelectPackagesToDeleteAtUninstall({old_driver, bundled, legacy_abi, 0, newer}, own_bundled,
                                          true) == std::vector<bool>{true, false, false, false, false},
        "with another OpenVPN product only vulnerable packages with a safe replacement go");
  Check(SelectPackagesToDeleteAtUninstall({old_driver, bundled}, {false, true}, false) ==
            std::vector<bool>{false, true},
        "the package deleted with FuzeVPN's adapter is not a safe replacement");
  Check(SelectPackagesToDeleteAtUninstall({old_driver}, {true}, false) == std::vector<bool>{true},
        "FuzeVPN's own package goes even without a replacement");
  Check(SelectPackagesToDeleteAtUninstall({bundled, newer}, {false, true}, false) ==
            std::vector<bool>{false, false},
        "AUDIT8516-331 the newer driver FuzeVPN's adapter shared with another product stays");
}

void DcoUninstallPolicy() {
  using fuzevpn::dco::IsOtherOpenVpnProductName;
  Check(IsOtherOpenVpnProductName(L"OpenVPN 2.6.14-I001 amd64") &&
            IsOtherOpenVpnProductName(L"OpenVPN Connect") &&
            !IsOtherOpenVpnProductName(L"FuzeVPN") &&
            !IsOtherOpenVpnProductName(L"FuzeVPN (OpenVPN DCO)") &&
            !IsOtherOpenVpnProductName(L"WireGuard"),
        "other OpenVPN products are recognised by name");
  const wchar_t ids[] = L"other\0root\\ovpn-dco\0";
  const wchar_t unrelated[] = L"wintun\0";
  const wchar_t unterminated[] = {L'o', L'v', L'p', L'n'};
  Check(fuzevpn::dco::IsDcoHardwareId(ids, sizeof(ids)) &&
            !fuzevpn::dco::IsDcoHardwareId(unrelated, sizeof(unrelated)) &&
            !fuzevpn::dco::IsDcoHardwareId(unterminated, sizeof(unterminated)),
        "hardware-id matching is bounded and exact");
}

void DcoReadOnlyEnumeration() {
  std::vector<fuzevpn::dco::DeviceObservation> devices;
  DWORD failure = ERROR_GEN_FAILURE;
  Check(fuzevpn::dco::ObserveDevices(&devices, &failure) && failure == ERROR_SUCCESS,
        "present ovpn-dco devices can be enumerated");
  std::vector<fuzevpn::dco::DriverStorePackage> packages;
  Check(fuzevpn::dco::EnumerateDriverStorePackages(&packages), "driver store can be enumerated");
  // The uninstaller matches adapters and packages by published name.
  Check(fuzevpn::dco::ForEachDevice(true, [&](HDEVINFO list, SP_DEVINFO_DATA* device) {
          std::uint64_t version = 0;
          if (!fuzevpn::dco::BoundDriverVersion(list, device, &version)) return;
          const auto name = fuzevpn::dco::BoundPackageName(list, device);
          bool found = false;
          for (const auto& package : packages)
            found |= _wcsicmp(package.published_name.c_str(), name.c_str()) == 0;
          Check(found, "the package an ovpn-dco adapter uses is found in the driver store");
        }), "ovpn-dco adapters can be matched to their packages");
  for (const auto& package : packages)
    Check(package.published_name.size() > 7 &&
              _wcsnicmp(package.published_name.c_str(), L"oem", 3) == 0,
          "only published oem*.inf packages are reported");
}

void IdentityRecordRoundTrip() {
  fuzevpn::OpenVpnIdentityRecord record;
  record.key = std::string(300, 'k');
  record.csr = std::string(200, 'c');
  record.account = "account-1";
  record.device = "device_2";
  std::string encoded = record.Encode();
  fuzevpn::OpenVpnIdentityRecord decoded;
  Check(encoded.size() == 4 + 16 + 300 + 200 + 9 + 8 &&
            fuzevpn::OpenVpnIdentityRecord::Decode(encoded, &decoded) && decoded.key == record.key &&
            decoded.csr == record.csr && decoded.account == record.account &&
            decoded.device == record.device,
        "identity record round-trips with its pre-sized encoding");
  std::string shrunk(512, 's');
  shrunk.resize(8);
  const auto capacity = shrunk.capacity();
  fuzevpn::EraseSecret(shrunk);
  Check(shrunk.empty() && shrunk.capacity() == capacity, "erasing keeps the allocation in place");
  fuzevpn::EraseSecret(encoded);
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc == 2 && std::wstring(argv[1]) == L"--exit") return 0;
  NrptOwnerClassification();
  ProcessListMatchesHandles();
  wchar_t self_path[MAX_PATH]{};
  const DWORD length = GetModuleFileNameW(nullptr, self_path, MAX_PATH);
  Check(length > 0 && length < MAX_PATH, "test executable path is known");
  if (length > 0 && length < MAX_PATH) ExitedOwnerIsStale(self_path);
  DcoUpgradeDecisions();
  DcoOwnAdapterVersion();
  DcoPackageCleanup();
  DcoUninstallPolicy();
  failures += TestDcoUninstall();
  DcoReadOnlyEnumeration();
  IdentityRecordRoundTrip();
  std::cout << (failures == 0 ? "PASS" : "FAIL") << ": OpenVPN maintenance\n";
  return failures == 0 ? 0 : 1;
}
