// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_SYSTEM_LANGUAGE_H_
#define RUNNER_SYSTEM_LANGUAGE_H_

#include <windows.h>

#include <algorithm>
#include <cwchar>
#include <string>
#include <string_view>
#include <vector>

// The choice of a language from those of Windows, shared by the native dialogs
// and the installer: `find` gives the catalog of a code, or null.
namespace fuzevpn::l10n {

inline std::wstring NormalizeNativeLocale(std::wstring_view value) {
  std::wstring normalized;
  for (const wchar_t character : value) {
    if (character >= L'A' && character <= L'Z') {
      normalized += static_cast<wchar_t>(character + (L'a' - L'A'));
    } else if ((character >= L'a' && character <= L'z') ||
               (character >= L'0' && character <= L'9') ||
               character == L'_') {
      normalized += character;
    } else if (character == L'-') {
      normalized += L'_';
    } else {
      return {};
    }
  }
  return normalized;
}

template <typename Find>
auto StoredCatalog(std::wstring_view value, const Find& find)
    -> decltype(find(value)) {
  if (value.size() > 64) return nullptr;
  std::wstring code(value);
  for (auto& character : code) {
    if (character == L'-') character = L'_';
  }
  if (const auto* catalog = find(code)) return catalog;
  constexpr struct { const wchar_t* saved; const wchar_t* catalog; } aliases[] = {
      {L"pt", L"pt_BR"}, {L"no", L"nb"}, {L"nn", L"nb"},
      {L"tl", L"fil"}, {L"iw", L"he"},
      {L"pa_Guru", L"pa"}, {L"az_Latn", L"az"}, {L"uz_Latn", L"uz"},
      {L"sr_Cyrl", L"sr"}, {L"ha_Latn", L"ha"},
      {L"zh", L"zh_Hans"}, {L"zh_CN", L"zh_Hans"}, {L"zh_SG", L"zh_Hans"},
      {L"zh_TW", L"zh_Hant"}, {L"zh_HK", L"zh_Hant"}, {L"zh_MO", L"zh_Hant"},
  };
  for (const auto& alias : aliases) {
    if (code == alias.saved) return find(alias.catalog);
  }
  return nullptr;
}

// The catalog of one Windows language, or null when it is not offered or uses
// another script. Same choices as the interface.
template <typename Find>
auto SystemCatalog(std::wstring_view locale, const Find& find)
    -> decltype(find(locale)) {
  const auto normalized = NormalizeNativeLocale(locale);
  const auto first_separator = normalized.find(L'_');
  const auto language = normalized.substr(0, first_separator);
  std::wstring script, region;
  if (first_separator != std::wstring::npos) {
    const auto second_separator = normalized.find(L'_', first_separator + 1);
    const auto second = normalized.substr(first_separator + 1,
        second_separator == std::wstring::npos ? std::wstring::npos :
        second_separator - first_separator - 1);
    if (second.size() == 4) script = second;
    else region = second;
    if (second_separator != std::wstring::npos) {
      region = normalized.substr(second_separator + 1);
    }
  }
  if (language == L"zh") {
    const bool traditional = script == L"hant" ||
        (script != L"hans" &&
         (region == L"tw" || region == L"hk" || region == L"mo"));
    return find(traditional ? L"zh_Hant" : L"zh_Hans");
  }
  const auto* selected = StoredCatalog(language, find);
  if (selected == nullptr) return nullptr;
  const std::wstring_view code = selected->code;
  const wchar_t* required_script = nullptr;
  if (code == L"pa") required_script = L"guru";
  if (code == L"az" || code == L"uz" || code == L"ha") {
    required_script = L"latn";
  }
  if (code == L"sr") required_script = L"cyrl";
  if (required_script != nullptr && !script.empty() && script != required_script) {
    return nullptr;
  }
  if (script.empty() && ((code == L"pa" && region == L"pk") ||
      (code == L"az" && region == L"ir") ||
      (code == L"uz" && region == L"af"))) {
    return nullptr;
  }
  return selected;
}

// The first offered language of the list; otherwise English.
template <typename Find>
const auto& PreferredCatalog(const std::vector<std::wstring>& locales,
                             const Find& find) {
  std::vector<std::wstring> refused;
  for (const auto& locale : locales) {
    // Windows lists the bare language after its variants: it only repeats the
    // one whose script was refused.
    const auto normalized = NormalizeNativeLocale(locale);
    if (std::find(refused.begin(), refused.end(), normalized) != refused.end()) {
      continue;
    }
    if (const auto* catalog = SystemCatalog(locale, find)) return *catalog;
    refused.push_back(normalized.substr(0, normalized.find(L'_')));
  }
  return *find(L"en");
}

// The same list as Flutter gives the interface: the languages of the user, then
// those Windows falls back to.
inline std::vector<std::wstring> NativeSystemLocaleNames() {
  constexpr DWORD flags = MUI_LANGUAGE_NAME | MUI_UI_FALLBACK;
  std::vector<std::wstring> locales;
  ULONG languages = 0, size = 0;
  if (GetThreadPreferredUILanguages(flags, &languages, nullptr, &size) &&
      size > 1 && size <= 32768) {
    // One more character than asked for, so that the list always ends.
    std::vector<wchar_t> names(size + 1);
    if (GetThreadPreferredUILanguages(flags, &languages, names.data(), &size)) {
      for (const wchar_t* name = names.data(); *name != L'\0';
           name += std::wcslen(name) + 1) {
        locales.emplace_back(name);
      }
    }
  }
  if (!locales.empty()) return locales;
  wchar_t locale[LOCALE_NAME_MAX_LENGTH]{};
  if (LCIDToLocaleName(MAKELCID(GetUserDefaultUILanguage(), SORT_DEFAULT), locale,
                      LOCALE_NAME_MAX_LENGTH, 0)) {
    locales.emplace_back(locale);
  }
  return locales;
}

}  // namespace fuzevpn::l10n

#endif  // RUNNER_SYSTEM_LANGUAGE_H_
