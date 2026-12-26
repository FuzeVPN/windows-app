// SPDX-License-Identifier: MPL-2.0
// Excluded applications without a driver: path validation and resolution, the
// driver's binary protocol, conflict detection and the controller's sequencing
// against a scripted driver. Loads nothing and changes nothing on the host.
#include "../runner/split_tunnel_driver.cpp"

#include <sddl.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>

// The account of the request, as the service's client scope gives it.
bool caller_known = true;
HANDLE caller = nullptr;
bool DuplicateProtectedStoreUser(void** token) {
  *token = nullptr;
  return caller_known && (!caller || DuplicateHandle(GetCurrentProcess(), caller, GetCurrentProcess(), token, 0,
                                                     FALSE, DUPLICATE_SAME_ACCESS));
}

namespace {
void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

namespace driver = fuzevpn::split_tunnel_driver;
namespace package = fuzevpn::split_tunnel_package;

void ApplicationPaths() {
  using fuzevpn::IsCanonicalSplitTunnelAppPath;
  using fuzevpn::IsForbiddenSplitTunnelApp;
  Check(IsCanonicalSplitTunnelAppPath(L"C:\\Games\\Steam\\steam.exe") &&
            IsCanonicalSplitTunnelAppPath(L"d:\\x.EXE"),
        "local absolute executables are accepted");
  for (const wchar_t* path : {L"", L"steam.exe", L"C:steam.exe", L"C:/Games/steam.exe", L"\\\\server\\share\\a.exe",
                              L"\\\\?\\C:\\Games\\a.exe", L"\\??\\C:\\Games\\a.exe", L"C:\\Games\\..\\a.exe",
                              L"C:\\Games\\.\\a.exe", L"C:\\Games\\\\a.exe", L"C:\\Games \\a.exe",
                              L"C:\\Games.\\a.exe", L"C:\\Games\\a.exe.", L"C:\\Games\\a.exe ",
                              L"C:\\Games\\a.exe:stream", L"C:\\Games\\a*.exe", L"C:\\Games\\a?.exe",
                              L"C:\\Games\\a.txt", L"C:\\Games\\.exe", L"1:\\Games\\a.exe"})
    Check(!IsCanonicalSplitTunnelAppPath(path), "rejected application path accepted");
  const std::wstring control = std::wstring(L"C:\\Games\\a") + L'\x1f' + L".exe";
  Check(!IsCanonicalSplitTunnelAppPath(control), "control characters are rejected");
  const std::wstring longest = L"C:\\" + std::wstring(fuzevpn::kMaxSplitTunnelAppPathLength - 7, L'a') + L".exe";
  Check(longest.size() == fuzevpn::kMaxSplitTunnelAppPathLength && IsCanonicalSplitTunnelAppPath(longest) &&
            !IsCanonicalSplitTunnelAppPath(L"C:\\a" + longest.substr(3)),
        "the path length limit is inclusive");

  Check(IsForbiddenSplitTunnelApp(L"C:\\Windows\\System32\\SVCHOST.EXE") &&
            IsForbiddenSplitTunnelApp(L"D:\\Copies\\explorer.exe") &&
            IsForbiddenSplitTunnelApp(L"C:\\Program Files\\FuzeVPN\\fuzevpn-amneziawg.exe") &&
            IsForbiddenSplitTunnelApp(L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe") &&
            IsForbiddenSplitTunnelApp(L"C:\\Program Files\\WindowsApps\\T\\WindowsTerminal.exe") &&
            !IsForbiddenSplitTunnelApp(L"C:\\Games\\svchost-helper.exe"),
        "system, shell, terminal and FuzeVPN images are forbidden by file name wherever they are");

  std::vector<std::wstring> apps;
  Check(fuzevpn::DecodeSplitTunnelApps({"C:\\Games\\b.exe", "C:\\Games\\A.exe", "c:\\games\\a.EXE"}, &apps) &&
            apps == std::vector<std::wstring>{L"C:\\Games\\A.exe", L"C:\\Games\\b.exe"},
        "duplicates collapse in any letter case and the list is sorted");
  Check(fuzevpn::DecodeSplitTunnelApps({"C:\\Jeux\\caf\xc3\xa9.exe"}, &apps) && apps.size() == 1 &&
            apps.front() == L"C:\\Jeux\\caf\u00e9.exe",
        "UTF-8 paths are decoded");
  apps = {L"kept"};
  Check(!fuzevpn::DecodeSplitTunnelApps({"C:\\Games\\a.exe", "C:\\Windows\\explorer.exe"}, &apps) &&
            apps == std::vector<std::wstring>{L"kept"},
        "one forbidden entry rejects the whole list");
  Check(!fuzevpn::DecodeSplitTunnelApps({"C:\\Games\\\xff.exe"}, &apps), "invalid UTF-8 is rejected");
  std::vector<std::string> many;
  for (std::size_t index = 0; index <= fuzevpn::kMaxSplitTunnelApps; ++index)
    many.push_back("C:\\Apps\\app" + std::to_string(index) + ".exe");
  Check(!fuzevpn::DecodeSplitTunnelApps(many, &apps), "the list is limited");
  many.pop_back();
  Check(fuzevpn::DecodeSplitTunnelApps(many, &apps) && apps.size() == fuzevpn::kMaxSplitTunnelApps,
        "the limit itself is accepted");
  Check(fuzevpn::SameSplitTunnelAppPath(L"C:\\A\\a.exe", L"c:\\a\\A.EXE") &&
            !fuzevpn::SameSplitTunnelAppPath(L"C:\\A\\a.exe", L"C:\\A\\b.exe"),
        "paths compare without regard to letter case");
}

void Policy() {
  fuzevpn::SplitTunnelPolicy policy;
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, {}, false, {L"C:\\Games\\a.exe"}, &policy) &&
            policy.active() && policy.apps.size() == 1,
        "an application alone activates the exclusion mode");
  fuzevpn::SplitTunnelPolicy include;
  Check(!fuzevpn::DecodeSplitTunnelPolicy("include", {"198.51.100.0/24"}, {}, false, {L"C:\\Games\\a.exe"},
                                          &include),
        "the inclusion mode has no application list");
  fuzevpn::SplitTunnelPolicy off;
  Check(fuzevpn::DecodeSplitTunnelPolicy("off", {}, {}, false, {L"C:\\Games\\a.exe"}, &off) && !off.active() &&
            off.apps.empty(),
        "applications are dropped when split tunnelling is off");
  fuzevpn::SplitTunnelPolicy other;
  Check(fuzevpn::DecodeSplitTunnelPolicy("exclude", {}, {}, false, {L"C:\\Games\\b.exe"}, &other) &&
            !fuzevpn::SameSplitTunnelPolicy(policy, other),
        "a different application is a different policy");
}

void ProtocolLayout() {
  Check(driver::kInitialize == 0x80000004u && driver::kRegisterProcesses == 0x8000000Cu &&
            driver::kRegisterIpAddresses == 0x80000010u && driver::kSetConfiguration == 0x80000018u &&
            driver::kGetState == 0x80000024u && driver::kClearConfiguration == 0x80000023u &&
            driver::kReset == 0x8000002Fu,
        "control codes match the driver's CTL_CODE(0x8000, n, method, FILE_ANY_ACCESS)");

  const std::vector<std::wstring> paths{L"\\Device\\HarddiskVolume3\\a.exe", L"\\Device\\HarddiskVolume3\\bb.exe"};
  const auto configuration = driver::EncodeConfiguration(paths);
  const std::size_t strings = (paths[0].size() + paths[1].size()) * sizeof(wchar_t);
  Check(configuration.size() == sizeof(driver::ListHeader) + 2 * sizeof(driver::ConfigurationEntry) + strings,
        "configuration size");
  driver::ListHeader header{};
  std::memcpy(&header, configuration.data(), sizeof(header));
  Check(header.num_entries == 2 && header.total_length == configuration.size(), "configuration header");
  driver::ConfigurationEntry second{};
  std::memcpy(&second, configuration.data() + sizeof(header) + sizeof(driver::ConfigurationEntry), sizeof(second));
  Check(second.name_offset == paths[0].size() * sizeof(wchar_t) &&
            second.name_length == paths[1].size() * sizeof(wchar_t),
        "configuration offsets count from the string area, in bytes, without terminators");
  const auto* text = reinterpret_cast<const wchar_t*>(configuration.data() + sizeof(header) +
                                                      2 * sizeof(driver::ConfigurationEntry) + second.name_offset);
  Check(std::wstring(text, paths[1].size()) == paths[1], "configuration strings");
  Check(driver::EncodeConfiguration({}).empty() && driver::EncodeConfiguration({L"C:\\a.exe"}).empty(),
        "an empty configuration or a DOS path is never sent");

  // Only a parent present in the snapshot and created strictly before its
  // child is a parent: an exited or recycled identifier is cleared.
  std::vector<driver::ProcessRecord> processes{{10, 0, 100, L"\\Device\\HarddiskVolume3\\parent.exe"},
                                               {20, 10, 200, L"\\Device\\HarddiskVolume3\\child.exe"},
                                               {30, 40, 300, L""},
                                               {40, 0, 400, L"\\Device\\HarddiskVolume3\\late.exe"},
                                               {50, 99, 500, L"C:\\dos.exe"},
                                               {60, 70, 600, L""},
                                               {70, 0, 0, L""},
                                               {80, 20, 200, L""}};
  const auto buffer = driver::EncodeProcesses(processes);
  std::memcpy(&header, buffer.data(), sizeof(header));
  Check(header.num_entries == 8 && header.total_length == buffer.size(), "process header");
  std::vector<driver::ProcessEntry> entries(8);
  std::memcpy(entries.data(), buffer.data() + sizeof(header), entries.size() * sizeof(driver::ProcessEntry));
  Check(entries[1].parent_process_id == 10, "a real parent is kept");
  Check(entries[2].parent_process_id == 0 && entries[2].name_length == 0, "a recycled parent is cleared");
  Check(entries[4].parent_process_id == 0 && entries[4].name_length == 0,
        "an exited parent is cleared and a path that is not a device path is dropped");
  Check(entries[5].parent_process_id == 0 && entries[7].parent_process_id == 0,
        "a parent of unknown or equal creation time is cleared");
  Check(entries[3].name_offset == entries[1].name_offset + entries[1].name_length, "names follow each other");
  Check(driver::EncodeProcesses({}).empty() && driver::EncodeProcesses({{4, 0, 1, L""}}).empty(),
        "a process list without any name is never sent");

  driver::IpAddresses tunnel{}, internet{};
  tunnel.tunnel_ipv4 = {10, 64, 0, 2};
  tunnel.tunnel_ipv6 = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  internet.internet_ipv4 = {192, 168, 1, 20};
  auto composed = driver::ComposeIpAddresses(tunnel, internet, true);
  Check(composed.tunnel_ipv4 == tunnel.tunnel_ipv4 && composed.tunnel_ipv6 == tunnel.tunnel_ipv6 &&
            driver::IsZeroAddress(composed.internet_ipv6) && driver::TunnelActive(composed),
        "a tunnel family without an internet address stays, so the driver blocks it for excluded applications");
  internet.internet_ipv6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  composed = driver::ComposeIpAddresses(tunnel, internet, true);
  Check(composed.tunnel_ipv6 == tunnel.tunnel_ipv6 && composed.internet_ipv6 == internet.internet_ipv6,
        "both families once both have an internet address");
  composed = driver::ComposeIpAddresses(tunnel, internet, false);
  Check(driver::IsZeroAddress(composed.tunnel_ipv6) && driver::IsZeroAddress(composed.internet_ipv6),
        "an IPv4-only policy registers no IPv6 address");
  Check(!driver::TunnelActive(driver::ComposeIpAddresses(tunnel, {}, true)),
        "without any internet address the driver stays disengaged");
}

void Package() {
  Check(package::BundledDriverPath(L"C:\\Program Files\\FuzeVPN") ==
            L"C:\\Program Files\\FuzeVPN\\split-tunnel\\1.3.1.0\\mullvad-split-tunnel.sys" &&
            package::BundledDriverPath(L"").empty(),
        "bundled driver path");
  const std::wstring windows = L"C:\\Windows";
  Check(package::DosImagePath(L"\\??\\C:\\Program Files\\Other\\mullvad-split-tunnel.sys", windows) ==
            L"C:\\Program Files\\Other\\mullvad-split-tunnel.sys",
        "\\??\\ image path");
  Check(package::DosImagePath(L"\\SystemRoot\\System32\\drivers\\x.sys", windows) ==
            L"C:\\Windows\\System32\\drivers\\x.sys",
        "SystemRoot image path");
  Check(package::DosImagePath(L"system32\\DRIVERS\\x.sys", windows) == L"C:\\Windows\\system32\\DRIVERS\\x.sys",
        "relative image path");
  Check(package::DosImagePath(L"\"C:\\Other\\x.sys\"", windows) == L"C:\\Other\\x.sys", "quoted image path");
  Check(package::IsSplitTunnelDriverImage(L"C:\\Other\\MULLVAD-SPLIT-TUNNEL.SYS") &&
            !package::IsSplitTunnelDriverImage(L"C:\\Other\\mullvad-split-tunnel.sys.bak"),
        "the driver is recognized by its file name");

  std::vector<package::DriverService> services(5);
  services[0] = {L"FuzeVPNSplitTunnel", L"FuzeVPN", L"C:\\Program Files\\FuzeVPN\\split-tunnel\\1.3.1.0\\mullvad-split-tunnel.sys",
                 SERVICE_DEMAND_START, SERVICE_RUNNING};
  services[1] = {L"mullvad-split-tunnel", L"Mullvad Split Tunnel",
                 L"C:\\Program Files\\Mullvad VPN\\resources\\mullvad-split-tunnel.sys", SERVICE_SYSTEM_START,
                 SERVICE_STOPPED};
  services[2] = {L"other-st", L"", L"C:\\Windows\\System32\\drivers\\mullvad-split-tunnel.sys", SERVICE_DEMAND_START,
                 SERVICE_RUNNING};
  services[4] = {L"leftover", L"", L"C:\\Old\\mullvad-split-tunnel.sys", SERVICE_DEMAND_START, SERVICE_STOPPED,
                 false};
  services[3] = {L"unrelated", L"Unrelated", L"C:\\Windows\\System32\\drivers\\unrelated.sys", SERVICE_BOOT_START,
                 SERVICE_RUNNING};
  const auto conflicts = package::FindConflicts(services);
  Check(conflicts.size() == 2 && conflicts[0].service == L"mullvad-split-tunnel" && !conflicts[0].running &&
            conflicts[0].automatic && conflicts[1].running && !conflicts[1].automatic,
        "every other installed service of the driver is a conflict; FuzeVPN's own and a leftover are not");
  services[4].state = SERVICE_RUNNING;
  Check(package::FindConflicts(services).size() == 3, "a running driver is a conflict even when its image is gone");

  const std::vector<package::Product> products{{L"Mullvad VPN", L"C:\\Program Files\\Mullvad VPN\\"},
                                               {L"Mullvad", L"C:\\Program Files\\Mullvad"},
                                               {L"Too short", L"C:\\"},
                                               {L"", L"C:\\Program Files\\Mullvad VPN\\resources"}};
  Check(package::ProductForImage(conflicts[0].image_path, products) == L"Mullvad VPN",
        "the product whose directory holds the driver is named");
  Check(package::ProductForImage(L"C:\\Program Files\\Mullvad VPN2\\mullvad-split-tunnel.sys", products).empty(),
        "a directory prefix must end at a separator");
  Check(package::ConflictLabel(conflicts[1], products) == L"other-st" &&
            package::ConflictLabel(conflicts[0], products) == L"Mullvad VPN",
        "the service names the conflict when no product does");

  package::AvailabilityFacts facts;
  facts.bundled = true;
  Check(package::Classify(facts) == package::Availability::available, "available");
  facts.conflicts = conflicts;
  Check(package::Classify(facts) == package::Availability::conflict, "a running foreign driver is a conflict");
  facts.conflicts = {conflicts[0]};
  Check(package::Classify(facts) == package::Availability::conflict,
        "a stopped foreign driver that is installed disables the feature as well");
  facts.conflicts.clear();
  facts.device_present = true;
  Check(package::Classify(facts) == package::Availability::conflict,
        "a device present while FuzeVPN's driver is stopped belongs to someone else");
  facts.own_running = true;
  Check(package::Classify(facts) == package::Availability::available, "FuzeVPN's own device");
  facts.bundled = false;
  Check(package::Classify(facts) == package::Availability::not_bundled, "missing driver");
  facts.portable = true;
  Check(package::Classify(facts) == package::Availability::portable, "portable version");
  facts.restart_pending = true;
  Check(package::Classify(facts) == package::Availability::restart_required, "restart first");
  Check(std::string(package::AvailabilityCode(package::Availability::restart_required)) == "restart_required" &&
            std::string(package::AvailabilityCode(package::Availability::not_bundled)) == "not_bundled",
        "stable availability codes");
}

// AUDIT8516-267: an application on a stalled volume costs its own exclusion,
// not the others', and a single connection waits for it.
void StalledApplicationPath() {
  using std::chrono::milliseconds;
  std::promise<void> wake;
  const auto awake = wake.get_future().share();
  std::atomic<int> attempts{0};
  const AppResolver resolve = [&attempts, awake](const std::wstring& app) -> std::optional<std::wstring> {
    if (app.front() == L's') {
      ++attempts;
      awake.wait();
    }
    if (app == L"absent") return std::nullopt;
    return L"\\Device\\" + app;
  };
  const std::vector<std::wstring> apps{L"stalled", L"first", L"absent", L"last"};
  std::vector<std::optional<std::wstring>> expected{std::nullopt, L"\\Device\\first", std::nullopt, L"\\Device\\last"};
  Check(ResolveEach(apps, milliseconds(1000), resolve) == expected,
        "AUDIT8516-267: the applications already resolved stay excluded");
  const auto start = GetTickCount64();
  Check(ResolveEach(apps, milliseconds(8000), resolve) == expected && GetTickCount64() - start < 4000 && attempts == 1,
        "AUDIT8516-267: a path still blocked is neither tried nor waited for again");
  // Blocked threads never pile up, whatever the paths asked for.
  for (std::size_t round = 0; round < 6; ++round) {
    std::vector<std::wstring> others;
    for (std::size_t index = 0; index < fuzevpn::kMaxSplitTunnelApps; ++index)
      others.push_back(L"s" + std::to_wstring(round) + L"-" + std::to_wstring(index));
    ResolveEach(others, milliseconds(20), resolve);
  }
  Check(attempts <= static_cast<int>(kMaxStalledApps + fuzevpn::kMaxSplitTunnelApps),
        "AUDIT8516-267: the number of blocked threads is bounded");
  wake.set_value();
  expected[0] = L"\\Device\\stalled";
  bool recovered = false;
  for (int tick = 0; tick < 100 && !recovered; ++tick) {
    recovered = ResolveEach(apps, milliseconds(2000), resolve) == expected;
    if (!recovered) Sleep(20);
  }
  Check(recovered, "AUDIT8516-267: once the volume answers, its application is excluded again");
  Check(ResolveEach({}, milliseconds(8000), resolve).empty(), "AUDIT8516-267: no application, no wait");
}

// AUDIT151-3: a link in the list may lead to a share. The service opens the
// paths as the account that listed them, never as the computer.
void ApplicationPathsOpenedAsTheCaller() {
  HANDLE process = nullptr;
  std::vector<BYTE> storage(1024);
  DWORD size = static_cast<DWORD>(storage.size());
  LPWSTR sid = nullptr;
  Check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &process) &&
            GetTokenInformation(process, TokenUser, storage.data(), size, &size) &&
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &sid),
        "AUDIT151-3: this account");
  // The same account without its own identifier: a file that only this
  // identifier may see tells which identity opens it.
  SID_AND_ATTRIBUTES self{reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, 0};
  HANDLE restricted = nullptr, own = nullptr, other = nullptr;
  Check(CreateRestrictedToken(process, 0, 1, &self, 0, nullptr, 0, nullptr, &restricted) &&
            DuplicateTokenEx(process, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation,
                             TokenImpersonation, &own) &&
            DuplicateTokenEx(restricted, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation,
                             TokenImpersonation, &other),
        "AUDIT151-3: two identities");
  wchar_t temporary[MAX_PATH]{};
  GetTempPathW(MAX_PATH, temporary);
  const std::wstring directory = std::wstring(temporary) + L"fuzevpn-apps-" + std::to_wstring(GetCurrentProcessId());
  const std::wstring app = directory + L"\\app.exe";
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
  const std::wstring private_access = L"D:P(A;OICI;FA;;;" + std::wstring(sid) + L")";
  Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(private_access.c_str(), SDDL_REVISION_1,
                                                             &attributes.lpSecurityDescriptor, nullptr) &&
            CreateDirectoryW(directory.c_str(), &attributes),
        "AUDIT151-3: a private directory");
  CloseHandle(CreateFileW(app.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr));

  std::size_t alone = 0, asked = 0, refused = 1, unknown = 1;
  const auto devices = fuzevpn::ResolveSplitTunnelAppDevices({app}, &alone);
  caller = own;
  const auto same = fuzevpn::ResolveSplitTunnelAppDevices({app}, &asked);
  caller = other;
  const auto hidden = fuzevpn::ResolveSplitTunnelAppDevices({app}, &refused);
  caller = nullptr;
  caller_known = false;
  const auto nobody = fuzevpn::ResolveSplitTunnelAppDevices({app}, &unknown);
  caller_known = true;
  DeleteFileW(app.c_str());
  RemoveDirectoryW(directory.c_str());
  LocalFree(attributes.lpSecurityDescriptor);
  LocalFree(sid);
  for (const HANDLE handle : {process, restricted, own, other}) CloseHandle(handle);

  Check(alone == 1 && devices.size() == 1 && devices.front().rfind(L"\\Device\\", 0) == 0,
        "AUDIT151-3: a process that acts for itself resolves its file");
  Check(asked == 1 && same == devices, "AUDIT151-3: the caller's own file is resolved");
  Check(refused == 0 && hidden.empty(), "AUDIT151-3: the service never opens what the caller cannot");
  Check(unknown == 0 && nobody.empty(), "AUDIT151-3: without a known caller, nothing is opened");
  HANDLE left = nullptr;
  Check(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &left) && GetLastError() == ERROR_NO_TOKEN,
        "AUDIT151-3: the request's own thread keeps its identity");

  // As that account, its drive letters exist: one that leads to a share is
  // told by its target, without waiting for the server.
  for (const wchar_t* target : {L"\\Device\\LanmanRedirector\\;Z:000000000003e7aa\\server\\share",
                                L"\\Device\\Mup\\;LanmanRedirector\\;Z:000000000003e7aa\\server\\share",
                                L"\\Device\\RdpDr\\;Z:2\\tsclient\\C", L"\\??\\UNC\\server\\share"})
    Check(IsNetworkDriveTarget(target), "AUDIT151-3: the drive letter of a share");
  for (const wchar_t* target : {L"\\Device\\HarddiskVolume3", L"\\??\\D:\\Games", L"\\Device\\CdRom0"})
    Check(!IsNetworkDriveTarget(target), "AUDIT151-3: a local drive letter");
}

// The driver, scripted: every request is logged, and requests can fail.
struct Script {
  std::vector<std::string> log;
  driver::State state = driver::State::none;
  bool fail_load = false;
  std::string load_error = "split_tunnel_driver_load_failed";
  bool fail_reset = false;
  std::map<DWORD, bool> fail;
  driver::IpAddresses registered{};
  GUID sublayer{};
  std::size_t configured = 0;
  std::array<std::uint8_t, 4> internet_ipv4{192, 168, 1, 20};
  std::array<std::uint8_t, 4> tunnel_ipv4{10, 64, 0, 2};
  std::array<std::uint8_t, 16> tunnel_ipv6{};
  std::function<void()> changed;
  bool watching = false;
  int watch_failures = 0;
  unsigned restart_marks = 0;
  fuzevpn::SplitTunnelDriverIo::Orphan orphan = fuzevpn::SplitTunnelDriverIo::Orphan::none;
};

class ScriptedIo final : public fuzevpn::SplitTunnelDriverIo {
 public:
  explicit ScriptedIo(Script* script) : script_(script) {}
  bool Load(std::string* error) override {
    script_->log.push_back("load");
    if (script_->fail_load) {
      *error = script_->load_error;
      return false;
    }
    if (script_->state == driver::State::none) script_->state = driver::State::started;
    return true;
  }
  bool Unload() override {
    script_->log.push_back("unload");
    script_->state = driver::State::none;
    return true;
  }
  bool Open(std::string*) override {
    script_->log.push_back("open");
    return true;
  }
  void Close() override { script_->log.push_back("close"); }
  bool Control(DWORD code, const void* input, DWORD input_size, void* output, DWORD output_size) override {
    const auto failed = script_->fail.find(code);
    if (failed != script_->fail.end() && failed->second) {
      script_->log.push_back("failed");
      return false;
    }
    switch (code) {
      case driver::kGetState:
        Check(output_size == sizeof(std::uint64_t), "state size");
        *static_cast<std::uint64_t*>(output) = static_cast<std::uint64_t>(script_->state);
        return true;
      case driver::kInitialize:
        Check(input_size == sizeof(driver::SublayerGuids), "initialize size");
        script_->sublayer = static_cast<const driver::SublayerGuids*>(input)->baseline;
        script_->state = driver::State::initialized;
        script_->log.push_back("initialize");
        return true;
      case driver::kRegisterProcesses:
        script_->state = driver::State::ready;
        script_->log.push_back("processes");
        return true;
      case driver::kSetConfiguration:
        script_->configured =
            static_cast<std::size_t>(static_cast<const driver::ListHeader*>(input)->num_entries);
        script_->log.push_back("configure");
        return true;
      case driver::kRegisterIpAddresses:
        Check(input_size == sizeof(driver::IpAddresses), "addresses size");
        std::memcpy(&script_->registered, input, sizeof(driver::IpAddresses));
        script_->state = driver::TunnelActive(script_->registered) ? driver::State::engaged : driver::State::ready;
        script_->log.push_back("addresses");
        return true;
      case driver::kClearConfiguration:
        Check(input_size == 0 && output_size == 0, "clearing takes no buffer");
        script_->configured = 0;
        script_->log.push_back("clear");
        return true;
      case driver::kReset:
        script_->log.push_back("reset");
        if (script_->fail_reset) {
          script_->state = driver::State::zombie;
          return false;
        }
        script_->state = driver::State::started;
        return true;
      default:
        Check(false, "unexpected request");
        return false;
    }
  }
  bool Processes(std::vector<driver::ProcessRecord>* processes) override {
    processes->push_back({4, 0, 1, L"\\Device\\HarddiskVolume3\\Windows\\System32\\ntoskrnl.exe"});
    return true;
  }
  bool TunnelAddresses(std::uint64_t, driver::IpAddresses* addresses) override {
    addresses->tunnel_ipv4 = script_->tunnel_ipv4;
    addresses->tunnel_ipv6 = script_->tunnel_ipv6;
    return !driver::IsZeroAddress(script_->tunnel_ipv4) || !driver::IsZeroAddress(script_->tunnel_ipv6);
  }
  bool InternetAddresses(std::uint64_t, driver::IpAddresses* addresses) override {
    addresses->internet_ipv4 = script_->internet_ipv4;
    return true;
  }
  bool Watch(std::function<void()> changed) override {
    if (changed && script_->watch_failures > 0) {
      --script_->watch_failures;
      return false;
    }
    script_->watching = static_cast<bool>(changed);
    script_->changed = std::move(changed);
    return true;
  }
  Orphan UnloadOrphan() override { return script_->orphan; }
  void MarkRestartRequired() override { ++script_->restart_marks; }

 private:
  Script* script_;
};

std::unique_ptr<fuzevpn::SplitTunnelDriver> Controller(Script* script) {
  auto controller = std::make_unique<fuzevpn::SplitTunnelDriver>(std::make_unique<ScriptedIo>(script));
  controller->SetSublayer({0xe8641624, 0x3149, 0x4f84, {0x99, 0xb1, 0xa2, 0x2b, 0x51, 0x84, 0x25, 0xce}});
  return controller;
}

const std::vector<std::wstring> kPaths{L"\\Device\\HarddiskVolume3\\Games\\a.exe"};

void ControllerSequencing() {
  Script script;
  auto controller = Controller(&script);
  unsigned notified = 0;
  controller->SetAddressChangeHandler([&] { ++notified; });

  Check(controller->Engage(kPaths, 0, true), "engage while preparing");
  Check((script.log == std::vector<std::string>{"load", "open", "initialize", "processes", "configure", "addresses"}),
        "load, initialize and register processes before the configuration and the addresses");
  Check(script.sublayer.Data1 == 0xe8641624 && script.configured == 1 && controller->held() && script.watching,
        "FuzeVPN's sublayer is given, the configuration set and the network watched");
  Check(script.registered.tunnel_ipv4 == driver::kPreparedTunnelIpv4, "a stand-in address while preparing");

  script.log.clear();
  Check(controller->Engage(kPaths, 7, true) && (script.log == std::vector<std::string>{"addresses"}) &&
            script.registered.tunnel_ipv4 == std::array<std::uint8_t, 4>{10, 64, 0, 2},
        "the tunnel only registers its addresses again");

  script.log.clear();
  Check(controller->Refresh() && script.log.empty(), "unchanged addresses are not registered again");
  script.changed();
  Check(notified == 1, "network changes reach the owner's handler");
  script.internet_ipv4 = {192, 168, 50, 7};
  Check(controller->Refresh() && (script.log == std::vector<std::string>{"addresses"}) &&
            script.registered.internet_ipv4 == script.internet_ipv4,
        "a new physical address is registered");

  script.log.clear();
  Check(controller->Engage({L"\\Device\\HarddiskVolume3\\Games\\b.exe", kPaths[0]}, 7, true) &&
            (script.log == std::vector<std::string>{"configure", "addresses"}) && script.configured == 2,
        "a new list is configured on the held driver");

  script.log.clear();
  Check(controller->Engage(kPaths, 7, true) &&
            (script.log == std::vector<std::string>{"clear", "configure", "addresses"}) && script.configured == 1,
        "removing an application clears the configuration first, ending its orphans' inherited exclusion");

  script.log.clear();
  Check(controller->Release() && !controller->held() && !script.watching &&
            (script.log == std::vector<std::string>{"reset", "close", "unload"}),
        "release stops watching, resets, closes and unloads");
  Check(controller->Release() && script.log.size() == 3, "a second release does nothing");

  script.watch_failures = 3;
  Check(!controller->Engage(kPaths, 7, true) && script.watch_failures == 1 &&
            !script.watching && !controller->held() && !controller->engaged() &&
            controller->error() == "split_tunnel_driver_watch_failed",
        "two failed subscriptions release the driver");
  // An empty list releases the driver as well.
  Check(controller->Engage(kPaths, 7, true) && controller->engaged() && script.watching, "retry succeeds");
  script.log.clear();
  Check(controller->Engage({}, 7, true) && !controller->held() &&
            (script.log == std::vector<std::string>{"reset", "close", "unload"}),
        "no application left releases the driver");
}

// AUDIT151-35: an adapter that is still there but lost its addresses (a
// connection that drops, before the tunnel is declared lost) must not put the
// excluded applications back under the kill switch.
void TunnelWithoutAddress() {
  Script script;
  auto controller = Controller(&script);
  const auto tunnel_ipv4 = script.tunnel_ipv4;
  Check(controller->Engage(kPaths, 7, true) && controller->engaged(), "AUDIT151-35: an established tunnel");
  script.tunnel_ipv4 = {};
  Check(controller->Refresh() && controller->engaged() && script.state == driver::State::engaged &&
            script.registered.tunnel_ipv4 == driver::kPreparedTunnelIpv4,
        "AUDIT151-35: the exclusions hold while the adapter has no address");
  script.tunnel_ipv4 = tunnel_ipv4;
  Check(controller->Refresh() && controller->engaged() && script.registered.tunnel_ipv4 == tunnel_ipv4,
        "AUDIT151-35: the tunnel's own address comes back");
  // An address the policy does not pass on is none.
  script.tunnel_ipv4 = {};
  script.tunnel_ipv6[0] = 0xfd;
  Check(controller->Engage(kPaths, 7, false) && controller->engaged() &&
            script.registered.tunnel_ipv4 == driver::kPreparedTunnelIpv4 &&
            driver::IsZeroAddress(script.registered.tunnel_ipv6),
        "AUDIT151-35: IPv4 only, an IPv6 address does not stand for the tunnel");
  Check(controller->Engage(kPaths, 7, true) && driver::IsZeroAddress(script.registered.tunnel_ipv4) &&
            script.registered.tunnel_ipv6 == script.tunnel_ipv6,
        "AUDIT151-35: a tunnel that has an address needs no other");
  // Nothing to stand in for without a way out.
  script.tunnel_ipv6 = {};
  script.internet_ipv4 = {};
  Check(controller->Refresh() && !controller->engaged() && script.state == driver::State::ready,
        "AUDIT151-35: offline, the driver waits");
  Check(controller->Release(), "AUDIT151-35: release");
}

void ControllerFailures() {
  {
    // A driver left initialized by an earlier process is reset first.
    Script script;
    script.state = driver::State::engaged;
    auto controller = Controller(&script);
    Check(controller->Engage(kPaths, 7, true), "engage over a stale driver");
    Check(script.log.size() > 3 && script.log[2] == "reset" && script.log[3] == "initialize",
          "a stale driver is reset before it is initialized");
  }
  {
    Script script;
    script.fail_load = true;
    auto controller = Controller(&script);
    Check(!controller->Engage(kPaths, 7, true) && controller->error() == "split_tunnel_driver_load_failed" &&
              !controller->held() && !controller->restart_required(),
          "a failed load is reported and nothing is held");
    script.load_error = "split_tunnel_driver_restart_required";
    Check(!controller->Engage(kPaths, 7, true) && controller->restart_required(),
          "a pending restart refuses the driver for the rest of the session");
    script.fail_load = false;
    script.log.clear();
    Check(!controller->Engage(kPaths, 7, true) && script.log.empty() &&
              controller->error() == "split_tunnel_driver_restart_required",
          "nothing is attempted again before Windows restarts");
  }
  {
    // A request failing after the load releases the driver and keeps the
    // first error.
    Script script;
    script.fail[driver::kSetConfiguration] = true;
    auto controller = Controller(&script);
    Check(!controller->Engage(kPaths, 7, true) && controller->error() == "split_tunnel_driver_configuration_failed" &&
              !controller->held(),
          "a refused configuration fails the exclusion");
    Check(script.log.back() == "unload" && script.state == driver::State::none,
          "the driver is reset and unloaded after the failure");
  }
  {
    Script script;
    script.fail[driver::kInitialize] = true;
    auto controller = Controller(&script);
    Check(!controller->Engage(kPaths, 7, true) && controller->error() == "split_tunnel_driver_initialize_failed" &&
              script.log.back() == "unload",
          "a refused initialization unloads the driver");
  }
  {
    // A reset that fails leaves a zombie until Windows restarts.
    Script script;
    auto controller = Controller(&script);
    Check(controller->Engage(kPaths, 7, true), "engage before the failed reset");
    script.fail_reset = true;
    script.log.clear();
    Check(!controller->Release() && controller->restart_required() && script.restart_marks == 1 &&
              (script.log == std::vector<std::string>{"reset", "close"}),
          "a failed reset closes the device, never unloads it, and asks for a restart");
    script.log.clear();
    Check(!controller->Engage(kPaths, 7, true) && script.log.empty() && !controller->Release(),
          "the zombie driver is never used again");
  }
  {
    Script script;
    script.state = driver::State::zombie;
    auto controller = Controller(&script);
    Check(!controller->Engage(kPaths, 7, true) && controller->restart_required() && script.restart_marks == 1,
          "a driver found as a zombie asks for a restart");
  }
  {
    // Orphans left by a crashed service.
    Script script;
    auto controller = Controller(&script);
    Check(controller->ReleaseOrphan(), "no orphan");
    script.orphan = fuzevpn::SplitTunnelDriverIo::Orphan::held;
    Check(!controller->ReleaseOrphan() && !controller->restart_required() && controller->sublayer_in_use() &&
              controller->error() == "split_tunnel_driver_unload_failed",
          "an orphan that stays loaded is reported and keeps the sublayer");
    script.orphan = fuzevpn::SplitTunnelDriverIo::Orphan::none;
    Check(controller->ReleaseOrphan() && !controller->sublayer_in_use(), "the sublayer is free once it is released");
    script.orphan = fuzevpn::SplitTunnelDriverIo::Orphan::restart_required;
    Check(!controller->ReleaseOrphan() && controller->restart_required(),
          "an orphan that could not be reset marks the session");
  }
}
}  // namespace

int main() {
  ApplicationPaths();
  Policy();
  ProtocolLayout();
  Package();
  StalledApplicationPath();
  ApplicationPathsOpenedAsTheCaller();
  ControllerSequencing();
  TunnelWithoutAddress();
  ControllerFailures();
  std::cout << "Split tunnel driver tests passed (no driver loaded)\n";
  return EXIT_SUCCESS;
}
