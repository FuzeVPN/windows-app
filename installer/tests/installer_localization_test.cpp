#include "../l10n/generated/installer_catalogs.h"
#include "../transaction_data.h"
#include "../language_selection.h"
#include <iterator>
#include <string>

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
  namespace installer = fuzevpn::installer;
  for (const auto& catalog : loc::catalogs) {
    const auto& first = installer::ResolveSuppliedLanguage(catalog.code, 1033);
    const auto& again = installer::ResolveSuppliedLanguage(installer::PersistedLanguageValue(first), 1033);
    const auto& third = installer::ResolveSuppliedLanguage(installer::PersistedLanguageValue(again), 1049);
    if (&first != &catalog || &again != &catalog || &third != &catalog) return 15;
    if (catalog.language_id &&
        &installer::ResolveSuppliedLanguage(std::to_wstring(catalog.language_id), 1033) != &catalog) return 16;
  }
  if (std::wstring_view(installer::ResolveSuppliedLanguage(installer::PersistedLanguageValue(*loc::Find(L"mg")), 1036).code) != L"mg" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"0", 1036).code) == L"mg" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"", 1036).code) != L"fr" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"123456", 1031).code) != L"de" ||
      std::wstring_view(installer::ResolveSuppliedLanguage(L"1036", 1031).code) != L"fr") return 17;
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
