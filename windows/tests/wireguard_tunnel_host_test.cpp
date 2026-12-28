// SPDX-License-Identifier: MPL-2.0
// The WireGuard tunnel service image contract (wireguard_tunnel_host.h): the
// broker registers its sibling fuzevpn-tunnel.exe, never itself, and the host
// accepts only the exact command line the broker writes. Pure string checks:
// no service, DLL or process is created.
#include <windows.h>
#include <shellapi.h>

#include <iostream>
#include <string>
#include <vector>

#include "wireguard_tunnel_host.h"

namespace {
int failures = 0;
void Check(bool condition, const char* message) {
  if (!condition) {
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
  }
}

// What CommandLineToArgvW makes of a command line the host accepts.
std::optional<std::wstring> FromArguments(int count, const wchar_t* const* arguments) {
  if (count != 3 || arguments[1] != std::wstring(fuzevpn_tunnel_host::kServiceSwitch) ||
      !fuzevpn_tunnel_host::QuotableAbsolutePath(arguments[2]))
    return std::nullopt;
  return arguments[2];
}

// Parses a command line exactly as the host does.
std::optional<std::wstring> Parse(const std::wstring& command_line) {
  int count = 0;
  LPWSTR* arguments = CommandLineToArgvW(command_line.c_str(), &count);
  if (arguments == nullptr) return std::nullopt;
  auto result = FromArguments(count, arguments);
  LocalFree(arguments);
  // The host itself parses the raw line without SHELL32; both must agree.
  const auto raw = fuzevpn_tunnel_host::ServiceConfigurationFromCommandLine(command_line.c_str());
  if (raw != result) {
    ++failures;
    std::cerr << "FAIL: raw command-line parser disagrees with CommandLineToArgvW\n";
  }
  return result;
}

std::optional<std::wstring> Raw(const wchar_t* command_line) {
  return fuzevpn_tunnel_host::ServiceConfigurationFromCommandLine(command_line);
}
}  // namespace

// Stands in for tunnel.dll's Go entry point so that the broker's runtime scan
// has a mapped module (this executable) that exports it.
extern "C" __declspec(dllexport) BOOL __cdecl WireGuardTunnelService(LPCWSTR) { return FALSE; }

int wmain() {
  using fuzevpn_tunnel_host::ExecutableBeside;
  using fuzevpn_tunnel_host::ServiceCommandLine;

  const std::filesystem::path broker = L"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe";
  const auto host = ExecutableBeside(broker);
  Check(host == std::filesystem::path(L"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe"),
        "the tunnel service image is the broker's sibling fuzevpn-tunnel.exe");
  Check(ExecutableBeside(L"D:\\Cache\\1.4.0\\fuzevpn-service.exe") ==
            std::filesystem::path(L"D:\\Cache\\1.4.0\\fuzevpn-tunnel.exe"),
        "a portable engine cache registers its own cached host");
  Check(host.filename() != broker.filename(),
        "the CET-compatible broker image is never the tunnel.dll host");

  const std::filesystem::path config = L"C:\\ProgramData\\FuzeVPN\\Runtime\\FuzeVPN.conf";
  const auto command = ServiceCommandLine(host, config);
  Check(command == L"\"C:\\Program Files\\FuzeVPN\\fuzevpn-tunnel.exe\" --fuzevpn-wireguard-service "
                   L"\"C:\\ProgramData\\FuzeVPN\\Runtime\\FuzeVPN.conf\"",
        "the service ImagePath quotes both paths around the fixed switch");
  const auto parsed = Parse(command);
  Check(parsed.has_value() && *parsed == config.wstring(),
        "the host recovers exactly the configuration path the broker registered");

  // The service name is also that of a tunnel named "FuzeVPN" in WireGuard for
  // Windows. Up to 1.3.1, the FuzeVPN image was the broker itself.
  using fuzevpn_tunnel_host::IsForeignServiceCommand;
  Check(!IsForeignServiceCommand(command) &&
            !IsForeignServiceCommand(L"\"C:\\Program Files\\FuzeVPN\\fuzevpn-service.exe\" "
                                     L"--fuzevpn-wireguard-service \"C:\\ProgramData\\FuzeVPN.conf\"") &&
            !IsForeignServiceCommand(L""),
        "a FuzeVPN registration, old or unreadable, is not one of another program");
  Check(IsForeignServiceCommand(L"\"C:\\Program Files\\WireGuard\\wireguard.exe\" /tunnelservice "
                                L"\"C:\\Program Files\\WireGuard\\Data\\FuzeVPN.conf.dpapi\""),
        "AUDIT8516-275 a tunnel of WireGuard for Windows is not ours");

  const std::filesystem::path spaced_config = L"C:\\Program Data\\Fuze VPN\\FuzeVPN.conf";
  const auto spaced = Parse(ServiceCommandLine(L"C:\\A B\\fuzevpn-tunnel.exe", spaced_config));
  Check(spaced.has_value() && *spaced == spaced_config.wstring(), "paths with spaces round-trip");

  Check(ServiceCommandLine(L"fuzevpn-tunnel.exe", config).empty(), "a relative host path is refused");
  Check(ServiceCommandLine(host, L"FuzeVPN.conf").empty(), "a relative configuration path is refused");
  Check(ServiceCommandLine(host, L"C:\\Fuze\\\"x.conf").empty(), "a quote cannot split the command line");
  Check(ServiceCommandLine(host, L"C:\\Fuze\\").empty(),
        "a trailing backslash cannot escape the closing quote");
  Check(ServiceCommandLine(host, std::wstring(L"C:\\Fuze\\a\nb.conf")).empty(),
        "a control character is refused");
  Check(ServiceCommandLine(L"", config).empty(), "an empty host path is refused");

  Check(!Parse(L"fuzevpn-tunnel.exe").has_value(), "a launch without arguments maps no tunnel runtime");
  Check(!Parse(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service").has_value(),
        "the switch without a configuration is refused");
  Check(!Parse(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service C:\\a.conf extra").has_value(),
        "extra arguments are refused");
  Check(!Parse(L"fuzevpn-tunnel.exe --FUZEVPN-WIREGUARD-SERVICE C:\\a.conf").has_value(),
        "the switch is matched exactly");
  Check(!Parse(L"fuzevpn-tunnel.exe --fuzevpn-vpn-service C:\\a.conf").has_value(),
        "the broker's own service switch is not a tunnel launch");
  Check(!Parse(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service a.conf").has_value(),
        "a relative configuration is refused before tunnel.dll is mapped");
  Check(!Parse(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"\"").has_value(),
        "an empty configuration is refused");

  // The host's own raw parser (no CommandLineToArgvW, hence no SHELL32/user32
  // before its mitigations): exactly the broker's shape, nothing looser.
  Check(Raw(command.c_str()) == config.wstring(), "the raw parser recovers the registered configuration");
  Check(Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"C:\\a.conf\"") == std::wstring(L"C:\\a.conf"),
        "a bare program name is accepted");
  Check(Raw(L"\"C:\\x\\fuzevpn-tunnel.exe\"\t--fuzevpn-wireguard-service  \"C:\\a b.conf\" ") ==
            std::wstring(L"C:\\a b.conf"),
        "blank runs between arguments are accepted as CommandLineToArgvW does");
  Check(!Raw(nullptr).has_value() && !Raw(L"").has_value(), "an empty command line is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service C:\\a.conf").has_value(),
        "an unquoted configuration is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"C:\\a.conf\" extra").has_value(),
        "trailing arguments are refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"C:\\a.conf\"\"x\"").has_value(),
        "text glued to the closing quote is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"C:\\a.conf").has_value(),
        "an unterminated configuration quote is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-servicex \"C:\\a.conf\"").has_value(),
        "a longer switch is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service\"C:\\a.conf\"").has_value(),
        "a switch glued to the configuration is refused");
  Check(!Raw(L"\"C:\\x\\fuzevpn-tunnel.exe\"--fuzevpn-wireguard-service \"C:\\a.conf\"").has_value(),
        "a switch glued to the program name is refused");
  Check(!Raw(L"\"C:\\x\\fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"C:\\a.conf\"").has_value(),
        "an unbalanced program-name quote is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"a.conf\"").has_value(),
        "a relative configuration is refused by the raw parser");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"C:\\Fuze\\\"").has_value(),
        "a trailing backslash before the closing quote is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-wireguard-service \"\"").has_value(),
        "an empty quoted configuration is refused");
  Check(!Raw(L"fuzevpn-tunnel.exe --fuzevpn-vpn-service \"C:\\a.conf\"").has_value(),
        "the broker's own switch is refused by the raw parser");

  // The broker's Go runtime scan: kernel32 does not export the entry point,
  // this executable does (above), so the whole-process scan reports it.
  Check(!fuzevpn_tunnel_host::ModuleExportsGoTunnelEntry(GetModuleHandleW(L"kernel32.dll")),
        "a module without the Go entry point is not reported");
  Check(fuzevpn_tunnel_host::ModuleExportsGoTunnelEntry(GetModuleHandleW(nullptr)),
        "a module exporting the Go entry point is reported, whatever its file name");
  Check(fuzevpn_tunnel_host::ProcessMapsGoTunnelRuntime(),
        "the process scan finds a mapped module exporting the Go entry point");

  std::cout << "WireGuard tunnel host contract: " << failures << " failures\n";
  return failures == 0 ? 0 : 1;
}
