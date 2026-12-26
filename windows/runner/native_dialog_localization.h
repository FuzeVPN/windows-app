// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_NATIVE_DIALOG_LOCALIZATION_H_
#define RUNNER_NATIVE_DIALOG_LOCALIZATION_H_

#include <windows.h>
#include <commctrl.h>

#include <string>
#include <string_view>
#include <vector>

#include "generated_native_catalogs.h"
#include "system_language.h"

namespace fuzevpn::l10n {

inline const NativeCatalog* FindNativeCatalog(std::wstring_view code) {
  for (const auto& catalog : native_catalogs) {
    if (catalog.code == code) return &catalog;
  }
  return nullptr;
}

inline const NativeCatalog* NativeStoredCatalog(std::wstring_view value) {
  return StoredCatalog(value, FindNativeCatalog);
}

inline const NativeCatalog& NativeSystemCatalog(
    const std::vector<std::wstring>& locales) {
  return PreferredCatalog(locales, FindNativeCatalog);
}

inline const NativeCatalog& ResolveNativeCatalog(
    std::wstring_view saved, const std::vector<std::wstring>& system) {
  const auto* selected = NativeStoredCatalog(saved);
  return selected != nullptr ? *selected : NativeSystemCatalog(system);
}

inline const NativeCatalog& ResolveNativeCatalog(std::string_view saved) {
  return ResolveNativeCatalog(std::wstring(saved.begin(), saved.end()),
                              NativeSystemLocaleNames());
}

inline bool NativeRightToLeft(const NativeCatalog& catalog) {
  const std::wstring_view code = catalog.code;
  return code == L"ar" || code == L"fa" || code == L"ur" ||
         code == L"he" || code == L"ps";
}

inline std::wstring PortableUpdateFailureText(const NativeCatalog& catalog,
                                               DWORD error, std::string_view code) {
  std::wstring windows_error = catalog.windows_error;
  const auto placeholder = windows_error.find(L"{code}");
  if (placeholder != std::wstring::npos) {
    windows_error.replace(placeholder, 6, std::to_wstring(error));
  }
  // The replacement can succeed and the subsequent frontend start can fail.
  // Preserve the stable ASCII failure code chosen by the failing operation.
  if (code.empty()) code = "update_portable_replace_failed";
  return std::wstring(catalog.portable_update_failure) + L"\n\n" +
      catalog.error_code + L" : \u2066" + std::wstring(code.begin(), code.end()) +
      L"\u2069\n" + windows_error;
}

inline void ShowNativeError(const NativeCatalog& catalog,
                            const std::wstring& title,
                            const std::wstring& message) {
  const TASKDIALOG_BUTTON close_button{IDCLOSE, catalog.close};
  TASKDIALOGCONFIG dialog{};
  dialog.cbSize = sizeof(dialog);
  dialog.dwFlags = static_cast<TASKDIALOG_FLAGS>(TDF_ALLOW_DIALOG_CANCELLATION |
      (NativeRightToLeft(catalog) ? TDF_RTL_LAYOUT : 0));
  dialog.pszWindowTitle = title.c_str();
  dialog.pszMainIcon = TD_ERROR_ICON;
  dialog.pszContent = message.c_str();
  dialog.cButtons = 1;
  dialog.pButtons = &close_button;
  dialog.nDefaultButton = IDCLOSE;
  if (FAILED(TaskDialogIndirect(&dialog, nullptr, nullptr, nullptr))) {
    MessageBoxW(nullptr, message.c_str(), title.c_str(), MB_OK | MB_ICONERROR |
        (NativeRightToLeft(catalog) ? MB_RTLREADING | MB_RIGHT : 0));
  }
}

}  // namespace fuzevpn::l10n

#endif  // RUNNER_NATIVE_DIALOG_LOCALIZATION_H_
