# Localization

The Flutter interface contains 70 translation catalogs, including simplified
and traditional Chinese. Catalogs are stored in `lib/l10n/catalogs/`.
`source.json` defines the message keys and the source wording; each locale
contains the same keys and preserves their placeholders.

Edit the JSON catalogs, then regenerate the committed Dart constants:

```powershell
dart run tool/l10n/generate_catalogs.dart
dart run tool/l10n/generate_catalogs.dart --check
flutter test --no-pub test/catalog_integrity_test.dart test/localization_test.dart test/terminology_test.dart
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

## Terms, tone and button names

`tool/l10n/terminology.json` records the wording chosen for each language. The
choices follow the usage which was already the most common in each catalog:

- `killSwitch` and `splitTunneling`: the one term used for each feature, for
  the setting and in every sentence. `forms` lists the inflected forms or stems
  a sentence may use, and `rejected` the variants which must not come back.
- `address`: how the language speaks to the user. `register` is `formal`,
  `informal` or `neutral`, `form` is the pronoun or construction, and
  `rejected` lists words which belong to the other register. These markers
  are case-sensitive whole words; `*` opens or closes a word. Short button
  labels keep the usual form of the language.
- `connected`: openings which mean "while connecting" and must not translate
  "Connecté".

A sentence which names a button must repeat its translated label exactly,
whether the source quotes it or writes "le bouton X" or "choisissez X". When
grammar requires another form, add it to `quotedLabelExceptions` with the
reason. Installer sentences are compared with the application labels too.

`test/terminology_test.dart` checks these rules in all 70 languages and lists
each translation to correct:

```powershell
flutter test --no-pub test/terminology_test.dart
```

To change a term or a tone, change the data file and every sentence of that
language together. Do not add a wrong variant to `forms` to silence the test.

Flutter has no catalog for Hausa, Malagasy, Somali, Yoruba, Igbo and
Kinyarwanda, and its Pashto catalog is incomplete. The labels the application
can show or announce are in `lib/l10n/framework_editing_labels.dart`.

## Contributions and native text

Translation contributions follow the licensing and review rules in
[CONTRIBUTING.md](../CONTRIBUTING.md).

The same generator also writes `windows/runner/generated_native_catalogs.h`
for startup and portable-update error dialogs. These dialogs use the saved app
language, or the Windows UI language when the setting follows the system.
Other native code returns stable error codes, which the Dart layer maps to
catalog messages.

The header also holds the name and the description of the Windows service, for
the case where the application creates it. They come from
`installer/l10n/catalogs/`: run both generators after changing them there.
The service of the WireGuard tunnel is `FuzeVPN Tunnel` in every language.

The names of the Windows filters are in English and in ASCII only, because
Windows tools garble other characters. A repair or a removal looks for the
filters that a running engine left, those of earlier versions included, by the
start of their name: `FuzeVPN` and a space
(`maintenance_network_policy.h`). Keep it.

When the language setting follows the system, the interface, the notification
area and these dialogs take the first Windows display language that has a
catalog, in the order Windows lists them. When none has one, they use English.
A language written in a script without a catalog, such as Serbian in Latin
letters, counts as not available. The rule is written twice, in
`lib/l10n/app_localizations.dart` and in `windows/runner/system_language.h`:
change both together. The MSI uses the second one when it receives no
language.

The setup program chooses its language itself. WiX goes through the same
Windows list, but by LANGID: it takes the first one that has a folder in
`installer/l10n/generated/`. For a region without its own folder, such as
British English, Windows then gives the neutral LANGID of the language.
`installer/l10n/locales.json` therefore lists that neutral LANGID for each
language with several regions. Never add one that is shared with a script
without a catalog, such as 31770 for Serbian. `installer_localization_test`
checks that the setup program and the MSI agree for every language that Windows
knows. A region without a LANGID, such as `en-150`, is skipped by the setup
program.

Country and city names are searched and sorted through
`lib/l10n/text_folding.dart`, which ignores accents. It lists the alphabets
whose order differs from the plain letters, for example Swedish, where `å`,
`ä` and `ö` come after `z`.

Punjabi uses Gurmukhi, Azerbaijani and Uzbek use Latin, and Serbian uses
Cyrillic. Hebrew and Pashto use right-to-left layout alongside Arabic, Persian
and Urdu. Script-sensitive Windows font fallbacks and untracked spacing keep
joined scripts readable.

Windows has no fixed LANGID for Malagasy. The MSI finds its catalog by name in
the Windows list, or by the explicit property `FUZEVPN_LANGUAGE=mg`; it is not
assigned a fake LANGID or the shared custom-locale ID 4096. Automatic Burn theme
selection continues to use Windows UI language IDs for the other supported
catalogs.

The MSI keeps the selected catalog code, not a LANGID, in `FUZEVPN_LANGUAGE`
between its evaluations, so `mg` is no longer replaced by English on the
second evaluation (`installer/language_selection.h`, covered for all catalogs
by `installer_localization_test.cpp`).
