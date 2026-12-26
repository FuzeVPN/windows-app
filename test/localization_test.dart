// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

void main() {
  test('résout les langues avec anglais comme repli', () {
    expect(AppStrings.resolveLocale(const Locale('fr')), const Locale('fr'));
    expect(
      AppStrings.resolveLocale(const Locale('en', 'US')),
      const Locale('en'),
    );
    expect(AppStrings.resolveLocale(const Locale('es')), const Locale('es'));
    expect(AppStrings.resolveLocale(const Locale('de')), const Locale('de'));
    expect(
      AppStrings.resolveLocale(const Locale('pt', 'BR')),
      const Locale('pt', 'BR'),
    );
    expect(
      AppStrings.resolveLocale(const Locale('pt', 'PT')),
      const Locale('pt', 'BR'),
    );
    expect(AppStrings.resolveLocale(const Locale('it')), const Locale('it'));
    expect(AppStrings.resolveLocale(const Locale('nl')), const Locale('nl'));
    expect(AppStrings.resolveLocale(const Locale('pl')), const Locale('pl'));
    expect(AppStrings.resolveLocale(const Locale('sv')), const Locale('sv'));
    expect(AppStrings.resolveLocale(const Locale('da')), const Locale('da'));
    expect(AppStrings.resolveLocale(const Locale('ja')), const Locale('ja'));
    expect(AppStrings.resolveLocale(const Locale('zz')), const Locale('en'));
  });

  test('traduit les libellés de navigation et du menu Windows', () {
    expect(
      AppStrings.forLanguage(AppLanguage.english).text('Connexion'),
      'Connection',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.spanish).text('Réglages'),
      'Ajustes',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.german).text('Quitter FuzeVPN'),
      'FuzeVPN beenden',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.french).text('Appareils'),
      'Appareils',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.dutch).text('Connexion'),
      'Verbinding',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.brazilianPortuguese).text('Connexion'),
      'Conexão',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.italian).text('Réglages'),
      'Impostazioni',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.polish).text('Appareils'),
      'Urządzenia',
    );
    expect(AppStrings.forLanguage(AppLanguage.swedish).text('Aide'), 'Hjälp');
    expect(
      AppStrings.forLanguage(AppLanguage.danish).text('Déconnecter'),
      'Afbryd forbindelse',
    );
  });

  test('traduit le réglage de protection WebRTC', () {
    const description =
        'Connecté, tout le trafic UDP et TCP hors du tunnel est bloqué, WebRTC compris, que ce réglage soit activé ou non.';

    expect(
      AppStrings.forLanguage(AppLanguage.english).text('Protection WebRTC'),
      'WebRTC protection',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.spanish).text(description),
      'Mientras estás conectado, todo el tráfico UDP y TCP fuera del túnel está bloqueado, WebRTC incluido, esté este ajuste activado o no.',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.german).text(description),
      'Während der Verbindung ist der gesamte UDP- und TCP-Verkehr außerhalb des Tunnels blockiert, WebRTC eingeschlossen, ob diese Einstellung aktiviert ist oder nicht.',
    );
    expect(
      AppStrings.forLanguage(AppLanguage.dutch).text(description),
      'Als u verbonden bent, is al het UDP- en TCP-verkeer buiten de tunnel geblokkeerd, inclusief WebRTC, of deze instelling nu aan of uit staat.',
    );
  });

  test('le sélecteur commence par système et trie les noms affichés', () {
    final languages = AppLanguage.sortedValues;
    expect(languages.first, AppLanguage.system);
    expect(languages.toSet(), AppLanguage.values.toSet());
    expect(languages, hasLength(71));
    final names = languages
        .skip(1)
        .map((value) => value.nativeSortKey)
        .toList();
    expect(names, orderedEquals([...names]..sort()));
    expect(
      languages.indexOf(AppLanguage.czech),
      lessThan(languages.indexOf(AppLanguage.danish)),
    );
    expect(
      languages.indexOf(AppLanguage.czech),
      greaterThan(languages.indexOf(AppLanguage.indonesian)),
    );
  });

  test('mémorise le choix manuel de langue', () async {
    final store = _LanguageStore();
    final controller = AppController(store: store);
    await controller.setLanguage(AppLanguage.german);
    expect(controller.language, AppLanguage.german);
    expect(store.language, 'de');
    controller.dispose();
  });

  test('mémorise le portugais brésilien sans perdre la région', () async {
    final store = _LanguageStore();
    final controller = AppController(store: store);

    await controller.setLanguage(AppLanguage.brazilianPortuguese);

    expect(controller.language.locale, const Locale('pt', 'BR'));
    expect(store.language, 'pt_BR');
    expect(
      AppLanguageLocale.fromStorage('pt_BR'),
      AppLanguage.brazilianPortuguese,
    );
    controller.dispose();
  });

  testWidgets('applique immédiatement la locale sélectionnée', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        supportedLocales: AppStrings.supportedLocales,
        localizationsDelegates: const [AppLocalizations.delegate],
        home: Builder(builder: (context) => Text(context.tr('Connexion'))),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Connection'), findsOneWidget);
  });
}

class _LanguageStore extends SecureStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  String? language;
  @override
  Future<void> saveAppLanguage(String value) async => language = value;
}
