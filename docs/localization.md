# Localization

The Flutter interface contains 70 translation catalogs, including simplified
and traditional Chinese. Catalogs are stored in `lib/l10n/catalogs/`.
`source.json` defines the message keys and the source wording; each locale
contains the same keys and preserves their placeholders.

Edit the JSON catalogs, then regenerate the committed Dart constants:

```powershell
dart run tool/l10n/generate_catalogs.dart
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub test/catalog_integrity_test.dart test/localization_test.dart
```

The `--check` command is read-only and fails if a catalog is incomplete, has an
unknown key, an empty translation, invalid Unicode, different placeholders, or
if the committed generated file is stale. Do not hand-edit
`lib/l10n/generated_catalogs.dart`.

Preserve tokens such as `{version}` exactly. Use wording appropriate to the
actual action and state. Check long translations at narrow window sizes and
large text scales, and check right-to-left layout when relevant. Installer
localization has separate sources under `installer/l10n/`; changes to the
Flutter catalogs do not update installer text automatically.

Translation contributions follow the licensing and review rules in
[CONTRIBUTING.md](../CONTRIBUTING.md).

The same generator also writes `windows/runner/generated_native_catalogs.h`
for startup and portable-update error dialogs. These dialogs use the saved app
language, or the Windows UI language when the setting follows the system.
Other native code returns stable error codes, which the Dart layer maps to
catalog messages.

Punjabi uses Gurmukhi, Azerbaijani and Uzbek use Latin, and Serbian uses
Cyrillic. Hebrew and Pashto use right-to-left layout alongside Arabic, Persian
and Urdu. Script-sensitive Windows font fallbacks and untracked spacing keep
joined scripts readable.

Windows has no fixed LANGID for Malagasy. Its installer catalog is available
by the explicit MSI property `FUZEVPN_LANGUAGE=mg`; it is not assigned a fake
LANGID or the shared custom-locale ID 4096. Automatic Burn theme selection
continues to use Windows UI language IDs for the other supported catalogs.

The MSI keeps the selected catalog code, not a LANGID, in `FUZEVPN_LANGUAGE`
between its evaluations, so `mg` is no longer replaced by English on the
second evaluation (`installer/language_selection.h`, covered for all catalogs
by `installer_localization_test.cpp`).
