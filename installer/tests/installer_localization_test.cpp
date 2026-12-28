#include "../l10n/generated/installer_catalogs.h"
#include "../transaction_data.h"
#include "../language_selection.h"
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
namespace installer = fuzevpn::installer;

std::wstring_view Selected(const std::vector<std::wstring>& languages) {
  return installer::ResolveSuppliedLanguage(L"", languages).code;
}

// The folder whose texts the bootstrapper loads, as LocProbeForFile of WiX: the
// first LANGID of Windows that has one, otherwise the English of the root.
unsigned BootstrapperFolder() {
  constexpr DWORD flags = MUI_LANGUAGE_ID | MUI_UI_FALLBACK;
  ULONG count = 0, size = 0;
  if (!GetThreadPreferredUILanguages(flags, &count, nullptr, &size)) return 0;
  std::vector<wchar_t> list(size + 1);
  if (!GetThreadPreferredUILanguages(flags, &count, list.data(), &size)) return 0;
  for (const wchar_t* id = list.data(); *id; id += std::wcslen(id) + 1) {
    const auto language = std::wcstoul(id, nullptr, 16);
    for (const auto& folder : installer::l10n::aliases)
      if (folder.language_id == language) return folder.language_id;
  }
  return 1033;
}

struct Comparison { unsigned compared = 0, different = 0; };

// With each language of Windows first, and another offered one second, the
// bootstrapper and the MSI show the same language.
BOOL CALLBACK CompareLanguage(LPWSTR name, DWORD, LPARAM context) {
  auto& result = *reinterpret_cast<Comparison*>(context);
  // Windows gives no permanent LANGID to these: the bootstrapper cannot tell them.
  if (PRIMARYLANGID(LANGIDFROMLCID(LocaleNameToLCID(name, 0))) == 0) return TRUE;
  std::wstring languages(name);
  languages += L'\0';
  languages += std::wstring_view(name).substr(0, 2) == L"de" ? L"fr-FR" : L"de-DE";
  languages.append(2, L'\0');
  ULONG count = 0;
  if (!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, languages.c_str(), &count) ||
      count != 2) return TRUE;
  ++result.compared;
  const auto expected = Selected(fuzevpn::l10n::NativeSystemLocaleNames());
  const std::wstring_view actual = installer::ResolveSuppliedLanguage(
      std::to_wstring(BootstrapperFolder()), {}).code;
  if (actual != expected) {
    ++result.different;
    std::wcerr << name << L": " << actual << L" instead of " << expected << L'\n';
  }
  return TRUE;
}
}  // namespace

int main() {
  namespace loc = fuzevpn::installer::l10n;
  if (std::size(loc::catalogs) != 70) return 1;
  for (const auto& catalog : loc::catalogs) {
    if (loc::Find(catalog.code) != &catalog ||
        (catalog.language_id && &loc::Resolve(catalog.language_id) != &catalog)) return 2;
    for (const auto* text : catalog.text) if (!text || !*text) return 3;
  }
  for (const auto id : {1028u, 3076u, 5124u, 31748u})
    if (std::wstring_view(loc::Resolve(id).code) != L"zh_Hant") return 4;
  for (const auto id : {2052u, 4100u, 4u})
    if (std::wstring_view(loc::Resolve(id).code) != L"zh_Hans") return 5;
  if (std::wstring_view(loc::Resolve(0xffff).code) != L"en") return 6;
  if (std::wstring_view(loc::Resolve(2057).code) != L"en") return 7; // en-GB fallback.
  for (const auto id : {1044u, 2068u}) // Bokmål and Nynorsk share the Bokmål catalog.
    if (std::wstring_view(loc::Resolve(id).code) != L"nb") return 18;
  if (!loc::Find(L"mg") || loc::Find(L"mg")->language_id != 0 ||
      std::wstring_view(loc::Resolve(0).code) != L"en" ||
      std::wstring_view(loc::Resolve(4096).code) != L"en") return 12;
  // FUZEVPN_LANGUAGE is re-evaluated by later actions: every selected catalog,
  // including those without a LANGID, must resolve back to itself.
  const std::vector<std::wstring> english{L"en-US"}, french{L"fr-FR"}, german{L"de-DE"},
      russian{L"ru-RU"};
  for (const auto& catalog : loc::catalogs) {
    const auto& first = installer::ResolveSuppliedLanguage(catalog.code, english);
    const auto& again = installer::ResolveSuppliedLanguage(installer::PersistedLanguageValue(first), english);
    const auto& third = installer::ResolveSuppliedLanguage(installer::PersistedLanguageValue(again), russian);
    if (&first != &catalog || &again != &catalog || &third != &catalog) return 15;
    if (catalog.language_id &&
        &installer::ResolveSuppliedLanguage(std::to_wstring(catalog.language_id), english) != &catalog) return 16;
  }
  if (std::wstring_view(installer::ResolveSuppliedLanguage(installer::PersistedLanguageValue(*loc::Find(L"mg")), french).code) != L"mg" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"0", french).code) == L"mg" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"", french).code) != L"fr" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"123456", german).code) != L"de" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"1036", german).code) != L"fr") return 17;
  // AUDIT8516-216: every language of Windows is considered, in its order, as in
  // the application; English when none is offered.
  const struct { std::vector<std::wstring> languages; const wchar_t* expected; } lists[] = {
      {{L"ca-ES", L"es-ES", L"en-US"}, L"es"},
      {{L"gl-ES", L"is-IS", L"de"}, L"de"},
      {{L"fr-FR", L"en-US"}, L"fr"},
      {{L"sr-Latn-RS", L"sr-Latn", L"sr", L"hr-HR"}, L"hr"},
      {{L"mg-MG", L"fr-FR"}, L"mg"},
      {{L"ca-ES", L"eu-ES"}, L"en"},
      {{}, L"en"},
  };
  for (const auto& list : lists) {
    if (Selected(list.languages) == list.expected) continue;
    std::wcerr << L"AUDIT8516-216: the MSI chose " << Selected(list.languages)
               << L" instead of " << list.expected << L'\n';
    return 19;
  }
  Comparison comparison;
  if (!EnumSystemLocalesEx(CompareLanguage, LOCALE_SPECIFICDATA,
                           reinterpret_cast<LPARAM>(&comparison), nullptr)) return 20;
  SetThreadPreferredUILanguages(0, nullptr, nullptr);
  if (comparison.compared < 100 || comparison.different != 0) {
    std::wcerr << L"AUDIT8516-216: the bootstrapper chose another language "
               << comparison.different << L" times out of " << comparison.compared << L'\n';
    return 21;
  }
  for (const auto unsupported : {9242u, 2092u, 2115u, 2118u})
    if (std::wstring_view(loc::Resolve(unsupported).code) != L"en") return 13;
  if (std::wstring_view(loc::Resolve(4122).code) != L"hr" ||
      std::wstring_view(loc::Resolve(10266).code) != L"sr") return 14;
  const std::wstring legacy = L"token\nC:\\Program Files\\FuzeVPN\n1.2.3.0\n1";
  const auto previous = fuzevpn::installer::SplitTransactionData(legacy);
  if (!previous || (*previous)[4] != L"en") return 8;
  for (const auto& catalog : loc::catalogs) {
    const auto current = fuzevpn::installer::SplitTransactionData(legacy + L"\n" + catalog.code);
    if (!current || (*current)[4] != catalog.code) return 9;
    for (size_t i = 0; i < 4; ++i) if ((*current)[i] != (*previous)[i]) return 10;
  }
  for (const auto& invalid : {legacy + L"\nunknown", legacy + L"\nar\nextra", legacy + L"\n", std::wstring(L"one\ntwo\nthree")})
    if (fuzevpn::installer::SplitTransactionData(invalid)) return 11;
  return 0;
}
