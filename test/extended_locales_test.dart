// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_theme.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/l10n/date_time_format.dart';
import 'package:fuzevpn_windows/l10n/framework_editing_labels.dart';
import 'package:fuzevpn_windows/l10n/framework_localizations.dart';

void main() {
  setUpAll(initializeAppDateFormatting);

  test('languages without Intl data keep readable dates without throwing', () {
    final date = DateTime(2026, 10, 28, 9, 5);
    for (final code in ['ha', 'zz']) {
      expect(formatAppDateTime(date, Locale(code)), '2026-10-28 09:05');
      expect(
        formatAppDateTime(date, Locale(code), accessible: true),
        '2026-10-28 09:05',
      );
    }
    expect(
      formatAppDateTime(date, const Locale('mg')),
      '28 Oktobra 2026 09:05',
    );
  });
  test(
    'requested writing systems and legacy identifiers resolve explicitly',
    () {
      expect(AppLanguage.punjabi.locale!.scriptCode, 'Guru');
      expect(AppLanguage.azerbaijani.locale!.scriptCode, 'Latn');
      expect(AppLanguage.uzbek.locale!.scriptCode, 'Latn');
      expect(AppLanguage.serbian.locale!.scriptCode, 'Cyrl');
      expect(AppLanguageLocale.fromStorage('pa-Guru'), AppLanguage.punjabi);
      expect(AppLanguageLocale.fromStorage('az-Latn'), AppLanguage.azerbaijani);
      expect(AppLanguageLocale.fromStorage('sr-Cyrl'), AppLanguage.serbian);
      expect(AppLanguageLocale.fromStorage('iw'), AppLanguage.hebrew);
      for (final locale in [
        const Locale.fromSubtags(languageCode: 'pa', scriptCode: 'Arab'),
        const Locale.fromSubtags(languageCode: 'az', scriptCode: 'Arab'),
        const Locale.fromSubtags(languageCode: 'uz', scriptCode: 'Cyrl'),
        const Locale.fromSubtags(languageCode: 'sr', scriptCode: 'Latn'),
        const Locale('pa', 'PK'),
      ]) {
        expect(AppStrings.resolveLocale(locale), const Locale('en'));
      }
      for (final language in AppLanguage.values.where(
        (l) => l.locale != null,
      )) {
        expect(AppLanguageLocale.fromLocale(language.locale), language);
        expect(AppLanguageLocale.fromStorage(language.storageValue), language);
      }
    },
  );

  test('complex scripts retain joined spacing and Windows font fallback', () {
    for (final code in [
      'bn',
      'ne',
      'si',
      'ta',
      'te',
      'mr',
      'gu',
      'pa',
      'kn',
      'ml',
      'or',
    ]) {
      final theme = AppTheme.light(locale: Locale(code));
      expect(theme.textTheme.headlineLarge!.letterSpacing, 0, reason: code);
      expect(
        theme.textTheme.bodyMedium!.fontFamilyFallback,
        contains('Nirmala UI'),
        reason: code,
      );
    }
    expect(
      AppTheme.light(
        locale: const Locale('my'),
      ).textTheme.bodyMedium!.fontFamilyFallback,
      contains('Myanmar Text'),
    );
    for (final code in ['km', 'lo']) {
      expect(
        AppTheme.light(
          locale: Locale(code),
        ).textTheme.bodyMedium!.fontFamilyFallback,
        contains('Leelawadee UI'),
      );
    }
  });

  testWidgets('all 70 locales load application and framework controls', (
    tester,
  ) async {
    final languages = AppLanguage.values
        .where((l) => l != AppLanguage.system)
        .toList();
    expect(languages, hasLength(70));
    for (final language in languages) {
      var built = false;
      await tester.pumpWidget(
        MaterialApp(
          key: ValueKey(language),
          locale: language.locale,
          supportedLocales: AppStrings.supportedLocales,
          localizationsDelegates: const [
            AppLocalizations.delegate,
            ...appFrameworkLocalizationsDelegates,
          ],
          theme: AppTheme.light(locale: language.locale),
          home: Builder(
            builder: (context) {
              built = true;
              final material = MaterialLocalizations.of(context);
              final cupertino = CupertinoLocalizations.of(context);
              expect(Localizations.localeOf(context), language.locale);
              expect(
                Directionality.of(context),
                language.isRightToLeft ? TextDirection.rtl : TextDirection.ltr,
              );
              expect(
                AppLocalizations.of(context).strings.text('Annuler'),
                AppStrings.forLanguage(language).text('Annuler'),
              );
              expect(material.cancelButtonLabel, isNotEmpty);
              expect(cupertino.cancelButtonLabel, isNotEmpty);
              final editing =
                  frameworkEditingLabels[language.locale!.languageCode];
              if (editing != null) {
                expect(material.copyButtonLabel, editing[1]);
                expect(cupertino.copyButtonLabel, editing[1]);
                expect(
                  material.cancelButtonLabel,
                  AppStrings.forLanguage(language).text('Annuler'),
                );
              }
              return const Scaffold(body: TextField());
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(built, isTrue, reason: language.storageValue);
      expect(tester.takeException(), isNull, reason: language.storageValue);
    }
  });

  testWidgets('AUDIT8516-367 no Flutter control stays in English', (
    tester,
  ) async {
    // The controls this application can show or announce on Windows.
    Map<String, String> controls(MaterialLocalizations labels) => {
      'openAppDrawerTooltip': labels.openAppDrawerTooltip,
      'drawerLabel': labels.drawerLabel,
      'popupMenuLabel': labels.popupMenuLabel,
      'dialogLabel': labels.dialogLabel,
      'alertDialogLabel': labels.alertDialogLabel,
      'expansionTileCollapsedTapHint': labels.expansionTileCollapsedTapHint,
      'expansionTileExpandedTapHint': labels.expansionTileExpandedTapHint,
      'expandedHint': labels.expandedHint,
      'collapsedHint': labels.collapsedHint,
      'cutButtonLabel': labels.cutButtonLabel,
      'copyButtonLabel': labels.copyButtonLabel,
      'pasteButtonLabel': labels.pasteButtonLabel,
      'selectAllButtonLabel': labels.selectAllButtonLabel,
      'closeButtonTooltip': labels.closeButtonTooltip,
      'modalBarrierDismissLabel': labels.modalBarrierDismissLabel,
    };
    // Words these languages share with English.
    const shared = {
      'pl': {'alertDialogLabel'},
      'id': {'dialogLabel'},
      'ms': {'dialogLabel'},
      'fil': {'dialogLabel'},
    };
    final english = controls(const DefaultMaterialLocalizations());
    final faults = <String>[];
    for (final language in AppLanguage.values.where(
      (l) => l != AppLanguage.system && l != AppLanguage.english,
    )) {
      final code = language.storageValue;
      final labels = controls(
        await appFrameworkLocalizationsDelegates
            .whereType<LocalizationsDelegate<MaterialLocalizations>>()
            .single
            .load(language.locale!),
      );
      for (final MapEntry(key: name, value: label) in labels.entries) {
        if (label.trim().isEmpty ||
            label == english[name] &&
                !(shared[code]?.contains(name) ?? false)) {
          faults.add('$code: $name: "$label"');
        }
      }
    }
    expect(faults, isEmpty, reason: faults.join('\n'));
  });

  testWidgets('Pashto keeps its own dates and text geometry', (tester) async {
    final date = DateTime(2026, 10, 28);
    final standard = await GlobalMaterialLocalizations.delegate.load(
      const Locale('ps'),
    );
    final labels = await appFrameworkLocalizationsDelegates
        .whereType<LocalizationsDelegate<MaterialLocalizations>>()
        .single
        .load(const Locale('ps'));
    expect(labels.formatFullDate(date), standard.formatFullDate(date));
    expect(labels.formatMonthYear(date), standard.formatMonthYear(date));
    expect(labels.formatDecimal(12345), standard.formatDecimal(12345));
    expect(labels.scriptCategory, standard.scriptCategory);
  });
}
