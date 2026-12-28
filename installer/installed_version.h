// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <windows.h>
#include <msi.h>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include "desktop_preference.h"
#include "installer_version.h"

namespace fuzevpn::installer {
// Nothing when the file is damaged or cannot be read.
inline std::optional<Version> ExecutableVersion(const std::wstring& executable) {
  DWORD ignored = 0;
  const DWORD bytes = GetFileVersionInfoSizeW(executable.c_str(), &ignored);
  if (!bytes || bytes > 1024 * 1024) return std::nullopt;
  std::vector<BYTE> data(bytes);
  if (!GetFileVersionInfoW(executable.c_str(), 0, bytes, data.data())) return std::nullopt;
  VS_FIXEDFILEINFO* info = nullptr;
  UINT length = 0;
  if (!VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&info), &length) ||
      !info || length < sizeof(*info) || info->dwSignature != 0xFEEF04BD) return std::nullopt;
  return Version{HIWORD(info->dwFileVersionMS), LOWORD(info->dwFileVersionMS),
                 HIWORD(info->dwFileVersionLS), LOWORD(info->dwFileVersionLS)};
}

// The versions Windows Installer registered for this computer. Without any, or
// with one that cannot be read, nothing proves that this is not a downgrade.
template <typename EnumerateProduct, typename ProductInfo>
bool RegisteredVersionAllows(const Version& incoming, EnumerateProduct enumerate,
                             ProductInfo product_info) {
  bool registered = false;
  for (DWORD index = 0; index < 256; ++index) {
    wchar_t product[39]{};
    const UINT enumerated = enumerate(kProductUpgradeCode, 0, index, product);
    if (enumerated == ERROR_NO_MORE_ITEMS) return registered;
    if (enumerated != ERROR_SUCCESS) return false;
    wchar_t text[32]{};
    DWORD size = static_cast<DWORD>(std::size(text));
    const UINT queried = product_info(product, nullptr, MSIINSTALLCONTEXT_MACHINE,
        INSTALLPROPERTY_VERSIONSTRING, text, &size);
    if (queried == ERROR_UNKNOWN_PRODUCT) continue;
    Version installed{};
    if (queried != ERROR_SUCCESS || !ParseVersion(text, &installed) ||
        !UpgradeAllowed(installed, incoming)) return false;
    registered = true;
  }
  return false;
}

// Refuses a downgrade. A damaged executable must not block the repair that
// replaces it: the registered version then decides.
template <typename EnumerateProduct, typename ProductInfo>
bool VersionAllowed(const std::wstring& executable, const Version& incoming,
                    EnumerateProduct enumerate, ProductInfo product_info) {
  if (GetFileAttributesW(executable.c_str()) == INVALID_FILE_ATTRIBUTES) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return true;
  }
  const auto installed = ExecutableVersion(executable);
  return installed ? UpgradeAllowed(*installed, incoming)
                   : RegisteredVersionAllows(incoming, enumerate, product_info);
}
}  // namespace fuzevpn::installer
