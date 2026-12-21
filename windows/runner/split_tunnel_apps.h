// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SPLIT_TUNNEL_APPS_H_
#define RUNNER_SPLIT_TUNNEL_APPS_H_

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

// Applications the user excludes from the tunnel (exclusion mode only). Pure
// validation shared by the privileged boundary and its tests: which paths are
// acceptable, and which executables may never leave the tunnel. Resolving a
// path to the device form the driver matches happens in the service
// (split_tunnel_driver.cpp), never here.
namespace fuzevpn {

inline constexpr std::size_t kMaxSplitTunnelApps = 16;
// UTF-16 units. Far below the driver's 32767-character limit, and above
// any path the Windows file picker returns for an ordinary installation.
inline constexpr std::size_t kMaxSplitTunnelAppPathLength = 1024;

// Ordinal comparison, case-insensitive the way NTFS compares names.
inline bool SameSplitTunnelAppPath(std::wstring_view left, std::wstring_view right) {
  if (left.size() != right.size()) return false;
  if (left.empty()) return true;
  return CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                              static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

inline bool SplitTunnelAppPathLess(const std::wstring& left, const std::wstring& right) {
  const int order = CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                         static_cast<int>(right.size()), TRUE);
  return order == CSTR_LESS_THAN;
}

inline std::wstring_view SplitTunnelAppFileName(std::wstring_view path) {
  const auto separator = path.find_last_of(L'\\');
  return separator == std::wstring_view::npos ? path : path.substr(separator + 1);
}

// A local absolute path in its plain form: "X:\dir\name.exe". No relative
// part, device or UNC namespace, alternate data stream, wildcard, or
// component Windows would silently rewrite (trailing dot or space).
inline bool IsCanonicalSplitTunnelAppPath(std::wstring_view path) {
  if (path.size() < 8 || path.size() > kMaxSplitTunnelAppPathLength) return false;
  const wchar_t drive = path[0];
  if (!((drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z')) ||
      path[1] != L':' || path[2] != L'\\')
    return false;
  std::size_t start = 3;
  while (start <= path.size()) {
    const auto end = path.find(L'\\', start);
    const auto component = path.substr(start, end == std::wstring_view::npos ? std::wstring_view::npos
                                                                              : end - start);
    if (component.empty() || component == L"." || component == L".." ||
        component.back() == L'.' || component.back() == L' ')
      return false;
    for (const wchar_t character : component) {
      if (character < 0x20 || character == L'/' || character == L':' || character == L'*' ||
          character == L'?' || character == L'"' || character == L'<' || character == L'>' ||
          character == L'|')
        return false;
    }
    if (end == std::wstring_view::npos) break;
    start = end + 1;
  }
  const auto name = SplitTunnelAppFileName(path);
  return name.size() > 4 && SameSplitTunnelAppPath(name.substr(name.size() - 4), L".exe");
}

// Executables whose exclusion would take the system or FuzeVPN itself out of
// the tunnel: services (DNS client, network stack), session and logon
// processes, the shell and the command-line shells and terminals
// (everything started from them inherits the exclusion, FuzeVPN included),
// and every FuzeVPN image. Compared by file name wherever it is installed.
// Mirrored in lib/core/split_tunnel.dart.
inline bool IsForbiddenSplitTunnelApp(std::wstring_view path) {
  static constexpr std::wstring_view kForbidden[] = {
      L"svchost.exe",          L"services.exe",          L"lsass.exe",
      L"csrss.exe",            L"wininit.exe",           L"winlogon.exe",
      L"smss.exe",             L"explorer.exe",          L"cmd.exe",
      L"powershell.exe",       L"powershell_ise.exe",    L"pwsh.exe",
      L"windowsterminal.exe",  L"wt.exe",                L"openconsole.exe",
      L"conhost.exe",          L"fuzevpn_windows.exe",   L"fuzevpn-service.exe",
      L"fuzevpn-runtime.exe",  L"fuzevpn-tunnel.exe",    L"fuzevpn-amneziawg.exe",
      L"fuzevpn-update.exe"};
  const auto name = SplitTunnelAppFileName(path);
  return std::any_of(std::begin(kForbidden), std::end(kForbidden),
                     [&](std::wstring_view forbidden) { return SameSplitTunnelAppPath(name, forbidden); });
}

inline bool Utf16FromSplitTunnelUtf8(const std::string& text, std::wstring* result) {
  if (!result) return false;
  result->clear();
  if (text.empty()) return true;
  if (text.size() > 4 * kMaxSplitTunnelAppPathLength) return false;
  const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
  if (length <= 0) return false;
  result->resize(static_cast<std::size_t>(length));
  return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                             result->data(), length) == length;
}

// Validates the UI's list. One invalid entry rejects the whole request, as
// for ranges and domains; duplicates (any letter case) collapse; the result
// is sorted so that two equal lists compare equal.
inline bool DecodeSplitTunnelApps(const std::vector<std::string>& entries,
                                  std::vector<std::wstring>* apps) {
  if (!apps || entries.size() > kMaxSplitTunnelApps) return false;
  std::vector<std::wstring> result;
  for (const auto& entry : entries) {
    std::wstring path;
    if (!Utf16FromSplitTunnelUtf8(entry, &path) || !IsCanonicalSplitTunnelAppPath(path) ||
        IsForbiddenSplitTunnelApp(path))
      return false;
    const bool known = std::any_of(result.begin(), result.end(), [&](const std::wstring& kept) {
      return SameSplitTunnelAppPath(kept, path);
    });
    if (!known) result.push_back(std::move(path));
  }
  std::sort(result.begin(), result.end(), SplitTunnelAppPathLess);
  *apps = std::move(result);
  return true;
}

inline bool SameSplitTunnelApps(const std::vector<std::wstring>& left,
                                const std::vector<std::wstring>& right) {
  if (left.size() != right.size()) return false;
  for (std::size_t index = 0; index < left.size(); ++index)
    if (!SameSplitTunnelAppPath(left[index], right[index])) return false;
  return true;
}

}  // namespace fuzevpn

#endif  // RUNNER_SPLIT_TUNNEL_APPS_H_
