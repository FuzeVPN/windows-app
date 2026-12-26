// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

Location _in(String countryCode, String city) => Location(
  id: '$countryCode-$city'.toLowerCase(),
  city: city,
  countryCode: countryCode,
  displayName: '$city 1',
);

class _LocationsController extends ConnectionUxController {
  _LocationsController(
    List<Location> offered, {
    AppLanguage displayed = AppLanguage.french,
  }) {
    section = AppSection.locations;
    language = displayed;
    locations = offered;
    selectedLocation = offered.first;
    vpnProtocol = VpnProtocol.wireGuard;
    protocolPreference = VpnProtocolPreference.wireGuard;
    activeProtocol = null;
  }
}

Finder _key(String key) => find.byKey(ValueKey(key));

Future<void> _open(WidgetTester tester, _LocationsController controller) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1280, 6000);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(controller.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}

/// The rows of the list whose key starts with [prefix], from top to bottom.
List<String> _rows(WidgetTester tester, String prefix) {
  final rows = find.byWidgetPredicate(
    (widget) => switch (widget.key) {
      ValueKey<String>(:final value) => value.startsWith(prefix),
      _ => false,
    },
  );
  final positions = {
    for (final element in rows.evaluate())
      (element.widget.key! as ValueKey<String>).value.substring(prefix.length):
          tester.getTopLeft(find.byWidget(element.widget)).dy,
  };
  return positions.keys.toList()
    ..sort((a, b) => positions[a]!.compareTo(positions[b]!));
}

Future<List<String>> _search(WidgetTester tester, String query) async {
  await tester.enterText(_key('location-search'), query);
  await tester.pumpAndSettle();
  return _rows(tester, 'location-server-');
}

void main() {
  testWidgets('AUDIT8516-224 the search does not need the accents', (
    tester,
  ) async {
    await _open(
      tester,
      _LocationsController([
        _in('FR', 'Paris'),
        _in('US', 'Denver'),
        _in('AE', 'Dubai'),
        _in('SE', 'Malmö'),
        _in('NO', 'Oslo'),
        _in('BR', 'Recife'),
        _in('CZ', 'Brno'),
        _in('ES', 'Madrid'),
        _in('TR', 'Izmir'),
        _in('AT', 'Graz'),
        _in('CI', 'Bouaké'),
      ]),
    );
    for (final (query, expected) in [
      ('etats-unis', 'us-denver'),
      ('Etats Unis', 'us-denver'),
      ('états-unis', 'us-denver'),
      // The accent typed as a separate character.
      ('e\u0301tats', 'us-denver'),
      ('emirats', 'ae-dubai'),
      ('suede', 'se-malmö'),
      ('norvege', 'no-oslo'),
      ('bresil', 'br-recife'),
      ('tchequie', 'cz-brno'),
      ('espana', 'es-madrid'),
      ('turkei', 'tr-izmir'),
      ('osterreich', 'at-graz'),
      ("cote d'ivoire", 'ci-bouaké'),
      ('malmo', 'se-malmö'),
      ('Malmö', 'se-malmö'),
      ('bouake', 'ci-bouaké'),
    ]) {
      expect(await _search(tester, query), [expected], reason: query);
    }
  });

  testWidgets('AUDIT8516-225 a short search gives the country it names first, '
      'without unrelated ones', (tester) async {
    await _open(
      tester,
      _LocationsController([
        _in('FR', 'Paris'),
        _in('DE', 'Berlin'),
        _in('AU', 'Sydney'),
        _in('AT', 'Graz'),
        _in('CH', 'Lausanne'),
        _in('UA', 'Kyiv'),
        _in('TR', 'Izmir'),
        _in('AL', 'Tirana'),
        _in('MZ', 'Maputo'),
        _in('GB', 'London'),
        _in('US', 'Denver'),
      ]),
    );
    expect(await _search(tester, 'us'), ['us-denver']);
    expect(await _search(tester, 'usa'), ['us-denver', 'ch-lausanne']);
    // Ukraine starts with it, in French as in English.
    expect(await _search(tester, 'uk'), ['gb-london', 'ua-kyiv']);
    expect(await _search(tester, 'fr'), ['fr-paris']);
    // Displayed names come before the ones of the other languages.
    expect((await _search(tester, 'au')).take(2), ['au-sydney', 'at-graz']);
    // A name of another language is still found, whatever its alphabet.
    expect(await _search(tester, 'deutschland'), ['de-berlin']);
    expect(await _search(tester, '德国'), ['de-berlin']);
    expect(await _search(tester, 'zzz'), isEmpty);
  });

  testWidgets('AUDIT8516-226 the countries and the cities follow the alphabet '
      'of the displayed language', (tester) async {
    for (final (language, codes, expected) in [
      (
        AppLanguage.french,
        ['FI', 'ZW', 'US', 'ES', 'EG', 'DK'],
        // Danemark, Égypte, Espagne, États-Unis, Finlande, Zimbabwe
        ['DK', 'EG', 'ES', 'US', 'FI', 'ZW'],
      ),
      (
        AppLanguage.german,
        ['CY', 'PL', 'AT', 'NO'],
        // Norwegen, Österreich, Polen, Zypern
        ['NO', 'AT', 'PL', 'CY'],
      ),
      (
        AppLanguage.turkish,
        ['JP', 'IT', 'IN', 'CZ', 'BR'],
        // Brezilya, Çekya, Hindistan, İtalya, Japonya
        ['BR', 'CZ', 'IN', 'IT', 'JP'],
      ),
      (
        AppLanguage.swedish,
        ['AT', 'AX', 'ZW', 'DE'],
        // Tyskland, Zimbabwe, Åland, Österrike
        ['DE', 'ZW', 'AX', 'AT'],
      ),
      (
        AppLanguage.ukrainian,
        ['JP', 'IT', 'CA', 'FR'],
        // Італія, Канада, Франція, Японія
        ['IT', 'CA', 'FR', 'JP'],
      ),
    ]) {
      await _open(
        tester,
        _LocationsController([
          for (final code in codes) _in(code, 'Aa'),
        ], displayed: language),
      );
      expect(
        _rows(tester, 'location-select-country-'),
        expected,
        reason: language.name,
      );
      await tester.pumpWidget(const SizedBox());
    }
    await _open(
      tester,
      _LocationsController([
        _in('DE', 'Zwickau'),
        _in('DE', 'Öhringen'),
        _in('DE', 'Passau'),
        _in('DE', 'Nürnberg'),
      ]),
    );
    await tester.tap(_key('location-open-country-DE'));
    await tester.pumpAndSettle();
    expect(_rows(tester, 'location-select-city-DE-'), [
      'nürnberg',
      'öhringen',
      'passau',
      'zwickau',
    ]);
  });

  testWidgets('AUDIT8516-212 a screen reader is told that a country or a city '
      'has the focus', (tester) async {
    final semantics = tester.ensureSemantics();
    try {
      final controller = _LocationsController([
        _in('DE', 'Berlin'),
        _in('DE', 'Frankfurt'),
        const Location(
          id: 'de-frankfurt-2',
          city: 'Frankfurt',
          countryCode: 'DE',
          displayName: 'Frankfurt 2',
        ),
        const Location(
          id: 'fr-openvpn',
          city: 'Paris',
          countryCode: 'FR',
          displayName: 'Paris 1',
          supportedProtocols: {VpnProtocol.openVpn},
        ),
      ]);
      await _open(tester, controller);
      Future<void> focus(String row) async {
        for (var tab = 0; tab < 40; tab++) {
          final focused = FocusManager.instance.primaryFocus?.context;
          if (focused != null &&
              find
                  .descendant(
                    of: _key(row),
                    matching: find.byElementPredicate((e) => e == focused),
                    matchRoot: true,
                  )
                  .evaluate()
                  .isNotEmpty) {
            return;
          }
          await tester.sendKeyEvent(LogicalKeyboardKey.tab);
          await tester.pumpAndSettle();
        }
        fail('$row never got the focus');
      }

      for (final (row, label) in [
        (
          'location-select-country-DE',
          'Sélectionner Allemagne, Sélectionné : Berlin 1, Villes : 2 · Serveurs : 3',
        ),
        (
          'location-select-city-DE-frankfurt',
          'Sélectionner Frankfurt, Choisir : Frankfurt 1, Serveurs : 2',
        ),
      ]) {
        expect(
          tester.getSemantics(_key(row)),
          isSemantics(isFocusable: true, isFocused: false, isButton: true),
        );
        await focus(row);
        final node = tester.getSemantics(_key(row));
        // Said once: the texts of the row are in its label.
        expect(node.label, label);
        expect(
          node,
          isSemantics(
            isButton: true,
            isFocusable: true,
            isFocused: true,
            hasEnabledState: true,
            isEnabled: true,
            hasTapAction: true,
          ),
        );
        if (row.endsWith('DE')) {
          // The button beside the row stays apart from it.
          final open = tester.getSemantics(_key('location-open-country-DE'));
          expect(open.id, isNot(node.id));
          expect(open, isSemantics(isButton: true, hasTapAction: true));
          // A country without any compatible server cannot be chosen.
          expect(
            tester.getSemantics(_key('location-select-country-FR')),
            isSemantics(
              isButton: true,
              hasEnabledState: true,
              isEnabled: false,
              hasTapAction: false,
            ),
          );
          await tester.tap(_key('location-open-country-DE'));
          await tester.pumpAndSettle();
        }
      }
    } finally {
      semantics.dispose();
    }
  });
}
