// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

void main() {
  for (final (locales, expected) in [
    ([const Locale('ca', 'ES'), const Locale('en', 'US')], AppLanguage.english),
    (
      [const Locale('gl', 'ES'), const Locale('es', 'ES'), const Locale('en')],
      AppLanguage.spanish,
    ),
    // Windows adds the bare language after each variant: it stands for the
    // writing that was just refused.
    (
      [
        const Locale.fromSubtags(
          languageCode: 'sr',
          scriptCode: 'Latn',
          countryCode: 'RS',
        ),
        const Locale.fromSubtags(languageCode: 'sr', scriptCode: 'Latn'),
        const Locale('sr'),
        const Locale('de', 'DE'),
      ],
      AppLanguage.german,
    ),
    ([const Locale('fr', 'FR'), const Locale('en', 'US')], AppLanguage.french),
  ]) {
    testWidgets('AUDIT8516-216 the interface takes the first language of '
        'Windows that it offers: ${locales.join(', ')}', (tester) async {
      tester.platformDispatcher.localeTestValue = locales.first;
      tester.platformDispatcher.localesTestValue = locales;
      addTearDown(tester.platformDispatcher.clearLocaleTestValue);
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);
      final controller = ConnectionUxController()
        ..language = AppLanguage.system;
      addTearDown(controller.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      final context = tester.element(find.byType(Scaffold).first);
      expect(Localizations.localeOf(context), expected.locale);
      expect(AppLocalizations.of(context).strings.language, expected);
      await tester.pumpWidget(const SizedBox());
    });
  }

  test('AUDIT8516-231 a language that is not offered falls back to English, '
      'as in the installer', () {
    for (final locale in const [
      Locale('ca'),
      Locale('is', 'IS'),
      Locale('bs', 'BA'),
      Locale.fromSubtags(languageCode: 'sr', scriptCode: 'Latn'),
      null,
    ]) {
      expect(
        AppStrings.resolveLocale(locale),
        const Locale('en'),
        reason: '$locale',
      );
    }
  });
}
