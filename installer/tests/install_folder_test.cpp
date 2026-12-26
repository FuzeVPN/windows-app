// SPDX-License-Identifier: MPL-2.0
#include "../install_folder.h"

#include <cstdlib>
#include <fstream>
#include <iostream>

namespace {
using fuzevpn::installer::FirstInstallFolder;
void Require(bool valid, const char* message) {
  if (!valid) { std::cerr << message << '\n'; std::exit(1); }
}
void Touch(const std::filesystem::path& file) {
  std::ofstream stream(file);
  stream.put('x');
  Require(stream.good(), "cannot write the fixture");
}
}  // namespace

int main() {
  const auto root = std::filesystem::temp_directory_path() /
      (L"fuzevpn-folder-" + std::to_wstring(GetCurrentProcessId()));
  std::filesystem::create_directories(root / L"Shared" / L"Other product");
  std::filesystem::create_directories(root / L"Empty");
  std::filesystem::create_directories(root / L"Named" / L"fuzevpn" / L"leftover");
  std::filesystem::create_directories(root / L"Service");
  std::filesystem::create_directories(root / L"Interface");
  Touch(root / L"Service" / L"FuzeVPN-Service.exe");
  Touch(root / L"Service" / L"other.txt");
  Touch(root / L"Interface" / L"fuzevpn_windows.exe");
  const auto unchanged = [&](const std::filesystem::path& path) {
    return FirstInstallFolder(path.wstring()) == path.wstring() &&
        FirstInstallFolder(path.wstring() + L"\\") == path.wstring() + L"\\";
  };
  const auto shared = (root / L"Shared").wstring();
  const bool completed = FirstInstallFolder(shared) == shared + L"\\FuzeVPN\\" &&
      FirstInstallFolder(shared + L"\\") == shared + L"\\FuzeVPN\\" &&
      FirstInstallFolder(shared + L"\\FuzeVPN\\") == shared + L"\\FuzeVPN\\";
  const bool empty = unchanged(root / L"Empty");
  const bool missing = unchanged(root / L"New folder");
  const bool named = unchanged(root / L"Named" / L"fuzevpn");
  const bool existing = unchanged(root / L"Service") && unchanged(root / L"Interface");
  std::filesystem::remove_all(root);
  Require(completed, "AUDIT8516-345: a folder holding something else must receive a FuzeVPN subfolder.");
  Require(empty && missing, "AUDIT8516-345: a new or empty folder must be used as requested.");
  Require(named, "AUDIT8516-345: a FuzeVPN folder must not be nested, whatever a previous version left in it.");
  Require(existing, "AUDIT8516-345: a folder that already holds FuzeVPN must be used as requested.");
  // Refused later with their own message; the check must not hide them.
  for (const std::wstring invalid : {L"", L"C:\\", L"C:", L"Program Files", L"C:\\Users\\..\\Windows",
                                     L"\\\\server\\share"})
    Require(FirstInstallFolder(invalid) == invalid, "AUDIT8516-345: an invalid folder must stay as supplied.");
  // Read-only: the folder every user is likely to pick.
  wchar_t program_files[MAX_PATH]{};
  const DWORD length = GetEnvironmentVariableW(L"ProgramFiles", program_files, MAX_PATH);
  Require(length != 0 && length < MAX_PATH &&
      FirstInstallFolder(program_files) == std::wstring(program_files) + L"\\FuzeVPN\\",
      "AUDIT8516-345: choosing Program Files must install in its own subfolder.");
  std::cout << "First installation folder selection passed.\n";
}
