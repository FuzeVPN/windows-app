// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <cwchar>
#include <string_view>
#include "l10n/generated/installer_catalogs.h"

namespace fuzevpn::installer {
// FUZEVPN_LANGUAGE is evaluated more than once per installation: the UI and
// execute sequences both run InitializeLocalization, and the deferred actions
// read the value InitializeMaintenance captured. Some catalogs (Malagasy) have
// no Windows LANGID, so a numeric value cannot round-trip: always persist the
// catalog code, which ResolveSuppliedLanguage maps back to the same catalog.
inline const wchar_t* PersistedLanguageValue(const l10n::Catalog& catalog) {
  return catalog.code;
}

// Accepts a catalog code (preferred) or a decimal LANGID from Burn
// (WixStdBALanguageId) or an older command line; anything else falls back to
// the user's Windows UI language.
inline const l10n::Catalog& ResolveSuppliedLanguage(std::wstring_view supplied,
                                                     unsigned user_default_language) {
  if (const auto* catalog = l10n::Find(supplied)) return *catalog;
  if (!supplied.empty() && supplied.size() <= 5 &&
      supplied.find_first_not_of(L"0123456789") == std::wstring_view::npos) {
    unsigned value = 0;
    for (const wchar_t digit : supplied) value = value * 10 + static_cast<unsigned>(digit - L'0');
    if (value <= 65535) return l10n::Resolve(value);
  }
  return l10n::Resolve(user_default_language);
}
}  // namespace fuzevpn::installer
