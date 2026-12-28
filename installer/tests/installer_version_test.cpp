#include "../installed_version.h"
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
namespace {
// AUDIT151-97: a damaged executable blocked the very repair that replaces it.
bool DamagedExecutable() {
  using namespace fuzevpn::installer;
  const auto directory = std::filesystem::temp_directory_path() /
      (L"fuzevpn-version-" + std::to_wstring(GetCurrentProcessId()));
  std::filesystem::create_directories(directory);
  const auto damaged = (directory / L"damaged.exe").wstring();
  std::ofstream(damaged, std::ios::binary) << "not an executable";
  std::vector<std::wstring> registered;
  UINT enumeration = ERROR_NO_MORE_ITEMS, information = ERROR_SUCCESS;
  bool queried = false;
  const auto allowed = [&](const std::wstring& executable, const wchar_t* incoming) {
    Version version{};
    queried = false;
    return ParseVersion(incoming, &version) && VersionAllowed(executable, version,
        [&](LPCWSTR upgrade, DWORD, DWORD index, LPWSTR product) -> UINT {
          queried = true;
          if (std::wstring(upgrade) != kProductUpgradeCode) return ERROR_INVALID_PARAMETER;
          if (index >= registered.size()) return enumeration;
          product[0] = static_cast<wchar_t>(L'0' + index);
          product[1] = 0;
          return ERROR_SUCCESS;
        },
        [&](LPCWSTR product, LPCWSTR user, MSIINSTALLCONTEXT context, LPCWSTR property,
            LPWSTR value, LPDWORD size) -> UINT {
          if (user || context != MSIINSTALLCONTEXT_MACHINE ||
              std::wstring(property) != INSTALLPROPERTY_VERSIONSTRING) return ERROR_INVALID_PARAMETER;
          const auto& text = registered[product[0] - L'0'];
          if (text.empty()) return ERROR_UNKNOWN_PRODUCT;
          if (information != ERROR_SUCCESS) return information;
          if (text.size() >= *size) return ERROR_MORE_DATA;
          std::copy(text.begin(), text.end() + 1, value);
          return ERROR_SUCCESS;
        });
  };
  bool passed = true;
  const auto check = [&](bool condition, const char* message) {
    if (!condition) { std::cerr << "AUDIT151-97: " << message << '\n'; passed = false; }
  };
  registered = {L"1.5.1"};
  check(allowed(damaged, L"1.5.1.0"), "a damaged installation must accept its own repair");
  check(allowed(damaged, L"1.6.0.0"), "a damaged installation must accept an update");
  check(!allowed(damaged, L"1.5.0.0"), "a downgrade must stay refused");
  registered = {L"1.5.1", L"1.6.0"};
  check(!allowed(damaged, L"1.5.1.0"), "every registered product counts");
  registered = {L"", L"1.5.1"};
  check(allowed(damaged, L"1.5.1.0"), "another account's registration is not this installation");
  registered = {L""};
  check(!allowed(damaged, L"1.5.1.0"), "a version nobody knows must stay refused");
  registered.clear();
  check(!allowed(damaged, L"1.5.1.0"), "a file no package installed must stay refused");
  registered = {L"1.5"};
  check(!allowed(damaged, L"1.5.1.0"), "an unreadable registration must stay refused");
  registered = {L"1.5.1"};
  information = ERROR_ACCESS_DENIED;
  check(!allowed(damaged, L"1.5.1.0"), "a failed query must stay refused");
  information = ERROR_SUCCESS;
  enumeration = ERROR_BAD_CONFIGURATION;
  check(!allowed(damaged, L"1.5.1.0"), "an incomplete list must stay refused");
  // A readable executable decides alone, and an absent one cannot be downgraded.
  wchar_t system[MAX_PATH]{};
  GetSystemDirectoryW(system, MAX_PATH);
  const auto readable = std::wstring(system) + L"\\kernel32.dll";
  registered = {L"1.0.0"};
  check(!allowed(readable, L"1.5.1.0") && !queried, "a newer executable must refuse a downgrade");
  registered = {L"65535.0.0"};
  check(allowed(readable, L"65535.0.0.0") && !queried, "an older executable must accept an update");
  check(allowed((directory / L"absent.exe").wstring(), L"1.5.1.0") && !queried, "no executable, no downgrade");
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);
  return passed;
}
}  // namespace
int main() {
  using namespace fuzevpn::installer;
  Version first{}, next{}, major{};
  if (!ParseVersion(L"0.1.0.1", &first) || !ParseVersion(L"0.1.0.2", &next) ||
      !UpgradeAllowed(first, next) || UpgradeAllowed(next, first) || !UpgradeAllowed(first, first)) return EXIT_FAILURE;
  if (!ParseVersion(L"65535.65535.65535.65535", &major) || !UpgradeAllowed(next, major) ||
      !ParseVersion(L"0.1.0", &first) || first[3] != 0) return EXIT_FAILURE;
  for (const auto text : {L"1.2", L"1.2.3.4.5", L"1..3", L"1.2.65536.0", L"-1.2.3", L"1.2.3.", L"1.2.3x"})
    if (ParseVersion(text, &first)) return EXIT_FAILURE;
  if (!DamagedExecutable()) return EXIT_FAILURE;
  std::cout << "Installer version policy passed; no installer or OS changes executed.\n";
}
