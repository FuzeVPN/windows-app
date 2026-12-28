// SPDX-License-Identifier: MPL-2.0
// Pure catalog selection and formatting checks. No dialog or product is opened.
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

#include "../../installer/l10n/generated/installer_catalogs.h"
#include "native_dialog_localization.h"

namespace {
void Check(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

void Selected(std::wstring_view saved, const std::vector<std::wstring>& system,
              std::wstring_view expected) {
  Check(fuzevpn::l10n::ResolveNativeCatalog(saved, system).code == expected,
        "native dialog selected a different language from the application");
}

void Selected(std::wstring_view saved, const wchar_t* system,
              std::wstring_view expected) {
  Selected(saved, std::vector<std::wstring>{system}, expected);
}
}  // namespace

int main() {
  try {
    using namespace fuzevpn::l10n;
    Check(std::size(native_catalogs) == 70, "all 70 native catalogs are required");
    const auto& french = *FindNativeCatalog(L"fr");
    unsigned right_to_left = 0;
    for (const auto& catalog : native_catalogs) {
      Selected(catalog.code, L"en-US", catalog.code);
      Check(catalog.startup_failure[0] && catalog.portable_update_failure[0] &&
            catalog.updates[0] && catalog.error_code[0] &&
            catalog.windows_error[0] && catalog.close[0] &&
            catalog.other_rights_failure[0] && catalog.window_failure[0],
            "native dialog has an empty translation");
      Check(&catalog == &french ||
            (std::wstring_view(catalog.other_rights_failure) != french.other_rights_failure &&
             std::wstring_view(catalog.window_failure) != french.window_failure),
            "startup failure left in French");
      // AUDIT8516-379: the application creates the service with the texts of
      // the installer.
      namespace installer = fuzevpn::installer::l10n;
      const auto* setup = installer::Find(catalog.code);
      Check(setup != nullptr &&
            std::wstring_view(catalog.service_display_name) ==
                installer::Text(*setup, installer::Message::ServiceDisplayName) &&
            std::wstring_view(catalog.service_description) ==
                installer::Text(*setup, installer::Message::ServiceDescription),
            "the service is named or described differently from the installer");
      const auto message = PortableUpdateFailureText(catalog, 1234567890, "update_portable_replace_failed");
      Check(message.find(L"1234567890") != std::wstring::npos &&
            message.find(L"{code}") == std::wstring::npos &&
            message.find(L"update_portable_replace_failed") != std::wstring::npos,
            "localized portable failure lost its technical references");
      Check(message.find(catalog.portable_update_failure) != std::wstring::npos &&
            message.find(catalog.error_code) != std::wstring::npos,
            "portable failure omitted localized content");
      const auto restart = PortableUpdateFailureText(catalog, ERROR_TIMEOUT, "update_install_failed");
      Check(restart.find(L"\u2066update_install_failed\u2069") != std::wstring::npos &&
            restart.find(L"update_portable_replace_failed") == std::wstring::npos &&
            restart.find(std::to_wstring(ERROR_TIMEOUT)) != std::wstring::npos,
            "first-frame timeout reported a directory replacement failure");
      if (NativeRightToLeft(catalog)) ++right_to_left;
    }
    Check(right_to_left == 5, "right-to-left languages must match Flutter");
    Selected(L"fr", L"en-US", L"fr");
    Selected(L"system", L"de-DE", L"de");
    Selected(L"invalid-language", L"ja-JP", L"ja");
    Selected(L"EN", L"de-DE", L"de");
    Selected(L"", L"unsupported", L"en");
    Selected(L"", L"", L"en");
    Selected(L"pt", L"en-US", L"pt_BR");
    Selected(L"no", L"en-US", L"nb");
    Selected(L"system", L"nb-NO", L"nb");
    Selected(L"system", L"nn-NO", L"nb");
    Selected(L"system", L"no", L"nb");
    Selected(L"fr", L"nn-NO", L"fr");
    Selected(L"tl", L"en-US", L"fil");
    Selected(L"iw", L"en-US", L"he");
    Selected(L"pa_Guru", L"en-US", L"pa");
    Selected(L"az_Latn", L"en-US", L"az");
    Selected(L"uz_Latn", L"en-US", L"uz");
    Selected(L"sr_Cyrl", L"en-US", L"sr");
    Selected(L"ha_Latn", L"en-US", L"ha");
    Selected(L"zh-TW", L"en-US", L"zh_Hant");
    Selected(L"zh-CN", L"en-US", L"zh_Hans");
    Selected(L"system", L"zh-Hant-CN", L"zh_Hant");
    Selected(L"system", L"zh-Hans-TW", L"zh_Hans");
    Selected(L"system", L"zh-HK", L"zh_Hant");
    Selected(L"system", L"pt-PT", L"pt_BR");
    Selected(L"system", L"pa-PK", L"en");
    Selected(L"system", L"pa-Guru-PK", L"pa");
    Selected(L"system", L"az-IR", L"en");
    Selected(L"system", L"uz-AF", L"en");
    Selected(L"system", L"sr-Latn-RS", L"en");
    Selected(L"system", L"ha-Arab-NG", L"en");
    Selected(L"system", L"sr-Cyrl-RS", L"sr");
    // AUDIT8516-216: every language of Windows is considered, in its order.
    Selected(L"system", {L"ca-ES", L"es-ES", L"en-US"}, L"es");
    Selected(L"system", {L"gl-ES", L"is-IS", L"de"}, L"de");
    Selected(L"system", {L"fr-FR", L"en-US"}, L"fr");
    Selected(L"pl", {L"ca-ES", L"es-ES"}, L"pl");
    // The bare language that follows a refused script does not bring it back.
    Selected(L"system", {L"sr-Latn-RS", L"sr-Latn", L"sr", L"hr-HR"}, L"hr");
    // AUDIT8516-231: English when none is offered, as in the installer.
    Selected(L"system", {L"ca-ES", L"eu-ES"}, L"en");
    Selected(L"system", std::vector<std::wstring>{}, L"en");
    const auto names = NativeSystemLocaleNames();
    Check(!names.empty() && !names.front().empty(),
          "Windows gave no display language");
    Check(NativeStoredCatalog(L"en --source bad") == nullptr &&
          NativeStoredCatalog(L"en\"bad") == nullptr &&
          NativeStoredCatalog(L"en-US") == nullptr,
          "helper locale must resolve to a whitelisted stored language");
    std::cout << "PASS: 70 native dialog languages, saved/system precedence, aliases, scripts, RTL and error references\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
