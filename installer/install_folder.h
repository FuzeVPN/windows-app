// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <windows.h>
#include <filesystem>
#include <string>

#include "installation_security.h"

namespace fuzevpn::installer {
// Browse, and a typed path, can name a folder that holds something else. Program
// Files never passes the protection check, and any other folder would have its
// files mixed with FuzeVPN's and its access rights replaced: FuzeVPN goes into
// its own subfolder. These stay as requested, and the elevated maintenance
// action still validates the result: a new or empty folder, one that holds
// FuzeVPN or bears its name (an earlier version may have left files there) and
// one that cannot be listed.
inline std::wstring FirstInstallFolder(const std::wstring& requested) {
  std::wstring folder = requested;
  while (!folder.empty() && (folder.back() == L'\\' || folder.back() == L'/')) folder.pop_back();
  const std::filesystem::path path(folder);
  if (!fuzevpn_installation::IsCanonicalLocalAbsolutePath(path) ||
      fuzevpn_installation::SamePath(path.filename().wstring(), L"FuzeVPN")) return requested;
  WIN32_FIND_DATAW entry{};
  const HANDLE listing = FindFirstFileW((path / L"*").c_str(), &entry);
  if (listing == INVALID_HANDLE_VALUE) return requested;
  bool occupied = false, installed = false;
  do {
    const std::wstring name = entry.cFileName;
    if (name == L"." || name == L"..") continue;
    occupied = true;
    installed = fuzevpn_installation::SamePath(name, L"fuzevpn-service.exe") ||
        fuzevpn_installation::SamePath(name, L"fuzevpn_windows.exe");
  } while (!installed && FindNextFileW(listing, &entry));
  FindClose(listing);
  return occupied && !installed ? folder + L"\\FuzeVPN\\" : requested;
}
}  // namespace fuzevpn::installer
