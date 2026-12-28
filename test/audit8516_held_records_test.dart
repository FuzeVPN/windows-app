// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart' show ThemeMode;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/answers.dart';
import 'package:fuzevpn_windows/controller/app_preferences.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixture;

const _channel = MethodChannel('com.fuzevpn/windows_secure_store');
const _unavailable =
    'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.';

/// The records on disk. Another program can hold some of them.
class _Disk {
  _Disk(this.records) {
    // Present, or the launch would write it.
    records.putIfAbsent('security_settings', () => 'v3|1|1|1|1');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(_channel, (call) async {
      final arguments = call.arguments as Map;
      final key = arguments['key'] as String;
      switch (call.method) {
        case 'read':
          reads.add(key);
          final left = held[key] ?? (allHeld ? _always : 0);
          if (left > 0) {
            held[key] = left - 1;
            throw PlatformException(code: code);
          }
          return records[key];
        case 'write':
          if (failWrites) throw PlatformException(code: code);
          writes.add(key);
          records[key] = arguments['value'] as String;
        case 'delete':
          records.remove(key);
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(_channel, null));
  }

  static const _always = 1 << 30;

  final Map<String, String> records;

  /// How many more reads of a record fail.
  final held = <String, int>{};
  bool allHeld = false;
  bool failWrites = false;
  String code = 'storage_io_error';
  final reads = <String>[];
  final writes = <String>[];

  void hold(String key) => held[key] = _always;
  void release() {
    allHeld = false;
    held.clear();
  }

  List<String> list(String key) => records[key]!.split('\n');
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

AppController _app({fixture.ProbeApi? api, fixture.ProbeWindow? window}) {
  final app = AppController(
    api: api ?? fixture.ProbeApi(),
    store: SecureStore(),
    window: window ?? fixture.ProbeWindow(),
    wireguard: fixture.ProbeWireGuard(),
    openVpn: fixture.ProbeOpenVpn(),
    updates: _NoUpdates(),
  );
  return app;
}

AppPreferences _preferences() => AppPreferences(
  store: SecureStore(),
  window: fixture.ProbeWindow(),
  answers: Answers(),
  notify: () {},
  isDisposed: () => false,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final code in ['storage_io_error', 'storage_access_denied']) {
    test('AUDIT8516-243 a record held for a moment at launch is still read '
        '($code)', () async {
      final list = SplitTunnelSettings.disabled
          .copyWith(enabled: true, allowLocalNetwork: true)
          .toStorageValue();
      final disk =
          _Disk({
              'theme_mode': 'dark',
              'vpn_protocol': 'openvpn',
              'security_settings': 'v3|0|1|1|1',
              'split_tunnel_settings': list,
              'auto_connect_on_launch': 'true',
              'windows_notifications': 'false',
              'favorite_locations': 'source\ntarget',
              'recent_locations': 'target\nsource',
              'selected_location': 'target',
            })
            ..code = code
            ..held.addAll({
              'vpn_protocol': 3,
              'security_settings': 1,
              'split_tunnel_settings': 2,
              'auto_connect_on_launch': 2,
              'favorite_locations': 3,
              'selected_location': 1,
            });
      final app = _app();
      addTearDown(app.dispose);
      await app.initialize();

      expect(app.protocolPreference, VpnProtocolPreference.openVpn);
      expect(app.killSwitchEnabled, isFalse);
      expect(app.securitySettingsError, isNull);
      expect(app.splitTunnel.toStorageValue(), list);
      expect(app.splitTunnelSettingsError, isNull);
      expect(app.autoConnectOnLaunch, isTrue);
      expect(app.windowsNotificationsEnabled, isFalse);
      expect(app.favoriteLocationIds, {'source', 'target'});
      expect(app.selectedLocation?.id, 'target');
      expect(app.settingsPageError, isNull);
      expect(app.locationSettingsError, isNull);
      expect(disk.records['favorite_locations'], 'source\ntarget');
    });
  }

  test('AUDIT8516-243 a lost or absent record is not waited for', () async {
    final disk = _Disk({})
      ..held.addAll({'vpn_protocol': 1, 'favorite_locations': 1})
      ..code = 'storage_corrupt';
    final preferences = _preferences();
    await preferences.load();
    for (final key in ['theme_mode', 'vpn_protocol', 'favorite_locations']) {
      expect(disk.reads.where((read) => read == key), hasLength(1));
    }
  });

  testWidgets('AUDIT8516-243 records held all along delay the launch by one '
      'second at most', (tester) async {
    final disk = _Disk({})..allHeld = true;
    final app = _app();
    var started = false;
    final starting = app.initialize().then((_) => started = true);
    var waited = Duration.zero;
    const step = Duration(milliseconds: 10);
    while (!started && waited < const Duration(minutes: 1)) {
      await tester.pump(step);
      waited += step;
    }
    await starting;
    // Tried again, but not each of them for as long as it could be.
    expect(disk.reads.length, greaterThan(disk.reads.toSet().length));
    expect(waited, lessThanOrEqualTo(const Duration(milliseconds: 1200)));
    expect(app.settingsPageError, _unavailable);
    expect(app.locationSettingsError, _unavailable);

    // Once started, a record that is asked for has its own wait again.
    disk
      ..release()
      ..records['favorite_locations'] = 'target'
      ..held['favorite_locations'] = 3;
    var saved = false;
    final adding = app
        .toggleFavoriteLocation(fixture.source)
        .then((_) => saved = true);
    for (var frame = 0; frame < 100 && !saved; frame++) {
      await tester.pump(step);
    }
    await adding;
    expect(disk.list('favorite_locations'), ['target', 'source']);
    app.dispose();
  });

  group('AUDIT8516-243 favorites that were not read at launch', () {
    test('are not replaced by the one just added', () async {
      final disk = _Disk({'favorite_locations': 'one\ntwo'})
        ..hold('favorite_locations');
      final preferences = _preferences();
      await preferences.load();
      expect(preferences.favoriteLocationIds, isEmpty);
      expect(preferences.locationSettingsError, _unavailable);

      // Still held: nothing is saved, and the person is told.
      await preferences.toggleFavorite(fixture.source);
      expect(disk.writes, isEmpty);
      expect(disk.records['favorite_locations'], 'one\ntwo');
      expect(preferences.favoriteLocationIds, isEmpty);
      expect(
        preferences.locationSettingsError,
        'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
      );

      disk.release();
      await preferences.toggleFavorite(fixture.source);
      expect(disk.list('favorite_locations'), ['one', 'two', 'source']);
      expect(preferences.favoriteLocationIds, {'one', 'two', 'source'});
      expect(preferences.locationSettingsError, isNull);

      // From there on, a second click removes it as before.
      await preferences.toggleFavorite(fixture.source);
      expect(disk.list('favorite_locations'), ['one', 'two']);
    });

    test('keep the one that is added again', () async {
      final disk = _Disk({'favorite_locations': 'one\nsource'})
        ..hold('favorite_locations');
      final preferences = _preferences();
      await preferences.load();
      disk.release();
      // Its star was shown empty: the click asks to add it.
      await preferences.toggleFavorite(fixture.source);
      expect(disk.list('favorite_locations'), ['one', 'source']);
      expect(preferences.isFavorite(fixture.source), isTrue);
    });

    test('give way once they are lost', () async {
      final disk = _Disk({'favorite_locations': 'one\ntwo'})
        ..hold('favorite_locations');
      final preferences = _preferences();
      await preferences.load();
      disk.code = 'storage_corrupt';
      await preferences.toggleFavorite(fixture.source);
      expect(disk.list('favorite_locations'), ['source']);
      expect(preferences.locationSettingsError, isNull);
    });
  });

  test('AUDIT8516-243 recent locations that were not read at launch are not '
      'replaced by the last one', () async {
    final disk = _Disk({'recent_locations': 'one\ntwo\nthree\nfour\nfive'})
      ..hold('recent_locations');
    final preferences = _preferences();
    await preferences.load();

    preferences.recordRecent('two');
    await Future<void>.delayed(const Duration(milliseconds: 600));
    expect(disk.writes, isEmpty);
    expect(preferences.recentLocationIds, ['two']);

    disk.release();
    preferences.recordRecent('six');
    await pumpEventQueue();
    // Unread, that list may have held a doubt about the engine: it is kept,
    // and never shown as a server.
    const merged = ['six', 'two', 'one', 'three', 'four'];
    expect(disk.list('recent_locations'), ['?', ...merged]);
    expect(preferences.recentLocationIds, merged);
  });

  for (final saved in ['one\ntwo', '?\none\ntwo']) {
    test('AUDIT8516-219 recent locations not read at launch keep their doubt '
        'until a confirmed connection (${saved.split('\n').first})', () async {
      final disk = _Disk({'recent_locations': saved})..hold('recent_locations');
      final preferences = _preferences();
      await preferences.load();
      expect(preferences.lastServerInDoubt, isTrue);
      expect(preferences.recentLocationIds, isEmpty);

      // Still held: neither the servers nor the doubt are lost.
      preferences.doubtLastServer();
      await expectLater(preferences.saveLastServer('one'), throwsA(anything));
      expect(disk.records['recent_locations'], saved);

      disk.release();
      await preferences.saveLastServer('one');
      expect(disk.list('recent_locations'), ['?', 'one', 'two']);
      expect(preferences.recentLocationIds, ['one', 'two']);
      expect(preferences.lastServerInDoubt, isTrue);

      preferences.recordRecent('two', attested: true);
      await pumpEventQueue();
      expect(disk.list('recent_locations'), ['two', 'one']);
      expect(preferences.recentLocationIds, ['two', 'one']);
      expect(preferences.lastServerInDoubt, isFalse);
    });
  }

  test('AUDIT8516-219 a saved doubt is never a server', () async {
    final disk = _Disk({'recent_locations': '?\none'});
    final preferences = _preferences();
    await preferences.load();
    expect(preferences.lastServerInDoubt, isTrue);
    expect(preferences.recentLocationIds, ['one']);
    preferences.recordRecent('two');
    await pumpEventQueue();
    expect(disk.list('recent_locations'), ['?', 'two', 'one']);
    expect(preferences.recentLocationIds, ['two', 'one']);
  });

  test(
    'AUDIT8516-243 other settings that could not be read are announced',
    () async {
      for (final key in [
        'theme_mode',
        'vpn_protocol',
        'auto_connect_on_launch',
        'windows_notifications',
      ]) {
        final disk = _Disk({})..hold(key);
        final preferences = _preferences();
        await preferences.load();
        expect(preferences.settingsPageError, _unavailable, reason: key);
        expect(preferences.locationSettingsError, isNull, reason: key);
        expect(disk.writes, isEmpty);
      }
    },
  );

  group('AUDIT8516-400 a setting that was not read at launch', () {
    for (final (key, saved) in [
      ('theme_mode', 'dark'),
      ('vpn_protocol', 'openvpn'),
      ('app_language', 'fr'),
      ('auto_connect_on_launch', 'true'),
      ('windows_notifications', 'false'),
    ]) {
      test(
        'is still announced once others are saved, until it is ($key)',
        () async {
          final disk = _Disk({key: saved})..hold(key);
          final app = _app();
          addTearDown(app.dispose);
          await app.initialize();
          expect(app.settingsPageError, _unavailable);
          expect(app.locationSettingsError, isNull);

          final changes = <String, Future<void> Function()>{
            'theme_mode': () => app.setTheme(ThemeMode.dark),
            'vpn_protocol': () =>
                app.setProtocolPreference(VpnProtocolPreference.openVpn),
            'app_language': () => app.setLanguage(AppLanguage.french),
            'auto_connect_on_launch': () => app.setAutoConnectOnLaunch(true),
            'windows_notifications': () => app.setWindowsNotifications(false),
          };
          await app.toggleFavoriteLocation(fixture.source);
          await app.selectLocation(fixture.target);
          await app.setLaunchWithWindows(true);
          for (final MapEntry(key: other, value: change) in changes.entries) {
            if (other != key) await change();
          }
          expect(disk.writes.toSet(), hasLength(greaterThan(5)));
          expect(disk.writes, isNot(contains(key)));
          expect(app.settingsPageError, _unavailable);
          expect(app.locationSettingsError, isNull);

          var told = 0;
          app.addListener(() => told++);
          await changes[key]!();
          expect(disk.records[key], saved);
          expect(app.settingsPageError, isNull);
          expect(told, greaterThan(0));
        },
      );
    }

    test('stays announced with the favorites that are shown empty', () async {
      final disk = _Disk({'favorite_locations': 'one\ntwo'})
        ..hold('favorite_locations');
      final app = _app();
      addTearDown(app.dispose);
      await app.initialize();
      await app.setWindowsNotifications(false);
      await app.setTheme(ThemeMode.dark);
      await app.selectLocation(fixture.target);
      expect(app.favoriteLocationIds, isEmpty);
      expect(app.locationSettingsError, _unavailable);
      expect(app.settingsPageError, isNull);

      disk.release();
      await app.toggleFavoriteLocation(fixture.source);
      expect(app.favoriteLocationIds, {'one', 'two', 'source'});
      expect(app.locationSettingsError, isNull);
    });

    test(
      'stays announced with the server shown instead of the chosen one',
      () async {
        final disk = _Disk({'selected_location': 'target'})
          ..hold('selected_location');
        final app = _app();
        addTearDown(app.dispose);
        await app.initialize();
        await app.setTheme(ThemeMode.dark);
        await app.toggleFavoriteLocation(fixture.source);
        expect(app.locationSettingsError, _unavailable);
        expect(app.settingsPageError, isNull);

        disk.release();
        await app.selectLocation(fixture.source);
        expect(app.locationSettingsError, isNull);
      },
    );

    test(
      'is no longer announced once the chosen server is read again',
      () async {
        final disk = _Disk({'selected_location': 'target'})
          ..hold('selected_location');
        final api = fixture.ProbeApi()..offline = true;
        final window = fixture.ProbeWindow();
        final app = _app(api: api, window: window);
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.selectedLocation, isNull);
        expect(app.locationSettingsError, _unavailable);

        disk.release();
        api.offline = false;
        await window.listener!(WindowsConnectivityEvent.networkAvailable);
        await pumpEventQueue();
        expect(app.selectedLocation?.id, 'target');
        expect(app.locationSettingsError, isNull);
        expect(disk.writes, isNot(contains('selected_location')));
      },
    );

    test('gives way to the failure of the last change, then is announced '
        'again', () async {
      final disk = _Disk({'vpn_protocol': 'openvpn'})..hold('vpn_protocol');
      final app = _app();
      addTearDown(app.dispose);
      await app.initialize();
      disk.failWrites = true;
      await app.setTheme(ThemeMode.dark);
      expect(
        app.settingsPageError,
        'Le thème n’a pas pu être enregistré sur cet ordinateur.',
      );
      await app.toggleFavoriteLocation(fixture.source);
      expect(
        app.locationSettingsError,
        'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
      );
      disk.failWrites = false;
      await app.setTheme(ThemeMode.dark);
      expect(app.settingsPageError, _unavailable);
      expect(app.locationSettingsError, isNull);
      expect(app.protocolPreference, VpnProtocolPreference.automatic);
    });

    test('stays announced with the protections used by default', () async {
      final disk = _Disk({'security_settings': 'v3|0|1|1|1'})
        ..hold('security_settings');
      final app = _app();
      addTearDown(app.dispose);
      await app.initialize();
      const unread =
          'Les réglages de sécurité enregistrés sont illisibles. Les protections par défaut restent activées.';
      expect(app.securitySettingsError, unread);
      await app.setIpv4Only(true);
      expect(app.ipv4OnlyEnabled, isTrue);
      expect(app.killSwitchEnabled, isTrue);
      expect(app.securitySettingsError, unread);

      await app.setDnsProtection(false);
      expect(disk.writes, contains('security_settings'));
      expect(app.securitySettingsError, isNull);
    });
  });

  test('AUDIT8516-243 a language or a chosen location that could not be read '
      'is announced, and the location is not replaced', () async {
    final disk = _Disk({'selected_location': 'target', 'app_language': 'fr'})
      ..hold('selected_location')
      ..hold('app_language');
    final app = _app();
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.settingsPageError, _unavailable);
    expect(app.locationSettingsError, _unavailable);
    expect(disk.records['selected_location'], 'target');

    // Chosen again, it is saved and nothing is left to say.
    disk.release();
    await app.selectLocation(fixture.source);
    expect(disk.records['selected_location'], 'source');
    expect(app.locationSettingsError, isNull);
  });
}
