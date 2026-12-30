// SPDX-License-Identifier: MPL-2.0
// The main button while a launch still awaits the account and the servers,
// with the activation this PC saved. Synthetic data only: no network, no
// Windows change.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/stealth_cache.dart';
import 'package:fuzevpn_windows/core/stealth_models.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as audit;

final _activation = StealthCache(
  accountId: audit.account.userId,
  publicKey: 'public-key-not-logged',
  location: audit.source,
  configuration: DeviceConfiguration(
    deviceId: audit.device.deviceId,
    address: '10.0.0.2/32',
    dns: const ['10.0.0.1'],
    serverPublicKey: 'server-key-not-logged',
    endpoint: '198.51.100.10:51820',
    allowedIps: const ['0.0.0.0/0'],
  ),
);
final _change = StoredLocationMigration(
  migrationId: 'migration-1',
  deviceId: audit.device.deviceId,
  targetLocationId: audit.target.id,
  userId: audit.account.userId,
  targetProtocols: const {VpnProtocol.openVpn},
);
const _refused = ApiException(
  statusCode: HttpStatus.unauthorized,
  observedHttpStatus: HttpStatus.unauthorized,
  errorCode: 'unauthorized',
);

/// The account and the servers answer once the test lets them.
class _Api extends audit.ProbeApi {
  final accountGate = Completer<void>();
  final serversGate = Completer<void>();

  /// What these answers turn out to be, when they are failures.
  Object? failure;

  @override
  Future<UserProfile> me(String token) async {
    final account = await super.me(token);
    await accountGate.future;
    if (failure case final error?) throw error;
    return account;
  }

  @override
  Future<List<Location>> locations() async {
    await serversGate.future;
    if (failure case final error? when error is! ApiException) throw error;
    return super.locations();
  }

  @override
  Future<StealthAvailability> getStealth(String token) async =>
      const StealthAvailability.unavailable();

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async => LocationMigration(
    migrationId: _change.migrationId,
    deviceId: _change.deviceId,
    sourceLocationId: audit.source.id,
    targetLocationId: _change.targetLocationId,
    status: LocationMigrationStatus.draining,
    retryAfterSeconds: 30,
  );
}

class _Store extends audit.ProbeStore {
  StealthCache? activation = _activation;
  StoredLocationMigration? change;
  bool changeUnreadable = false;
  String protocol = 'wireguard';

  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<StealthCache?> stealthCache() async => activation;
  @override
  Future<void> saveStealthCache(StealthCache value) async => activation = value;
  @override
  Future<void> clearStealthCache() async => activation = null;
  @override
  Future<String?> automaticNetworkMemory() async => null;
  @override
  Future<void> saveAutomaticNetworkMemory(String? value) async {}
  @override
  Future<StoredLocationMigration?> locationMigration() async =>
      changeUnreadable ? throw const FormatException('unreadable') : change;
}

class _WireGuard extends audit.ProbeWireGuard {
  // Without an engine for Stealth, no activation is saved.
  @override
  Future<String?> stealthEngineVersion() async => '26.11.9';
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Harness {
  _Harness({bool launchConnection = false}) {
    store.autoConnect = launchConnection;
  }

  final api = _Api();
  final store = _Store();
  final wireGuard = _WireGuard();
  late final app = AppController(
    api: api,
    store: store,
    wireguard: wireGuard,
    openVpn: audit.ProbeOpenVpn(),
    window: audit.ProbeWindow(),
    updates: _NoUpdates(),
  );

  String get seen =>
      'state=${app.vpnStatus} connections=${wireGuard.connectCalls} '
      'stops=${wireGuard.disconnectCalls} resumes=${wireGuard.reconnectCalls} '
      'initialized=${app.isInitialized} account=${app.profile != null} '
      'message=${app.errorMessage}';

  /// The window, once nothing is left to read on this PC.
  Future<void> open(WidgetTester tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 640);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    expect(app.isInitialized, isFalse, reason: seen);
    expect(api.meCalls, 1, reason: seen);
  }

  /// A press, and what it leads to.
  Future<void> press(WidgetTester tester) async {
    await tester.tap(_primary);
    await tester.pump();
    await settle(tester);
    // Past the time of a double press.
    await tester.pump(const Duration(seconds: 1));
  }

  Future<void> settle(WidgetTester tester) async {
    for (var tick = 0; tick < 80 && app.isConnectionBusy; tick++) {
      await tester.pump(const Duration(milliseconds: 200));
    }
    await tester.pump();
  }

  Future<void> answer(WidgetTester tester, {required bool accountFirst}) async {
    final gates = [api.accountGate, api.serversGate];
    for (final gate in accountFirst ? gates : gates.reversed) {
      gate.complete();
      await tester.pump(const Duration(milliseconds: 300));
    }
    expect(app.isInitialized, isTrue, reason: seen);
  }

  Future<void> close(WidgetTester tester) async {
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  }
}

final _primary = find.byKey(const ValueKey('connection-primary-action'));
Finder _label(String text) =>
    find.descendant(of: _primary, matching: find.text(text));
bool _enabled(WidgetTester tester) =>
    tester.widget<FilledButton>(_primary).onPressed != null;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final launchConnection in [false, true]) {
    final launch = launchConnection ? 'connects at launch' : 'waits at launch';
    for (final protocol in ['wireguard', 'auto']) {
      testWidgets('the main button connects while the API has not answered '
          '($launch, $protocol)', (tester) async {
        final h = _Harness(launchConnection: launchConnection)
          ..store.protocol = protocol;
        await h.open(tester);
        expect(find.text('Vérification de la protection…'), findsNothing);
        expect(find.text('Non protégé'), findsOneWidget);
        expect(_label('Connexion rapide'), findsOneWidget);
        expect(_enabled(tester), isTrue);

        await h.press(tester);
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(_label('Déconnecter'), findsOneWidget);
        expect(h.app.isInitialized, isFalse, reason: h.seen);
        await tester.pump(const Duration(seconds: 120));
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(h.wireGuard.connectCalls, 1, reason: h.seen);
        expect(h.wireGuard.disconnectCalls, 0, reason: h.seen);
        expect(h.wireGuard.reconnectCalls, 0, reason: h.seen);
        await h.close(tester);
      });
    }

    for (final (answers, failure) in const [
      ('accept the session', null),
      ('are lost', SocketException('Simulated offline')),
      ('refuse the session', _refused),
    ]) {
      for (final accountFirst in [true, false]) {
        for (final late in [true, false]) {
          testWidgets('the answers of the launch leave that connection alone '
              '($launch, $answers, ${accountFirst ? 'account' : 'servers'} '
              'first, ${late ? 'once connected' : 'meanwhile'})', (
            tester,
          ) async {
            final h = _Harness(launchConnection: launchConnection);
            await h.open(tester);
            if (late) {
              await h.press(tester);
              expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
            } else {
              h.wireGuard.connectGate = Completer<void>();
              await tester.tap(_primary);
              await tester.pump();
              expect(h.wireGuard.connectCalls, 1, reason: h.seen);
            }
            h.api.failure = failure;
            await h.answer(tester, accountFirst: accountFirst);
            h.wireGuard.connectGate?.complete();
            await h.settle(tester);
            await tester.pump(const Duration(seconds: 120));
            expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
            expect(h.app.errorMessage, isNull, reason: h.seen);
            expect(h.app.profile, failure == null ? isNotNull : isNull);
            expect(h.wireGuard.connectCalls, 1, reason: h.seen);
            expect(h.wireGuard.disconnectCalls, 0, reason: h.seen);
            expect(h.wireGuard.reconnectCalls, 0, reason: h.seen);
            await h.close(tester);
          });
        }
      }
    }

    testWidgets('a stop of that connection stays, whatever the launch answers '
        'next ($launch)', (tester) async {
      final h = _Harness(launchConnection: launchConnection);
      await h.open(tester);
      await h.press(tester);
      expect(_label('Déconnecter'), findsOneWidget);
      await h.press(tester);
      expect(h.app.vpnStatus, VpnStatus.disconnected, reason: h.seen);
      // The same button connects again, still without the API.
      expect(h.app.isInitialized, isFalse, reason: h.seen);
      expect(_label('Connexion rapide'), findsOneWidget);
      expect(_enabled(tester), isTrue);

      await h.answer(tester, accountFirst: true);
      await tester.pump(const Duration(seconds: 120));
      expect(h.app.vpnStatus, VpnStatus.disconnected, reason: h.seen);
      expect(h.app.profile, isNotNull);
      expect(h.wireGuard.connectCalls, 1, reason: h.seen);
      await h.close(tester);
    });
  }

  for (final (name, arrange) in <(String, void Function(_Harness))>[
    ('a server change left by an earlier run', (h) => h.store.change = _change),
    (
      'a server change that cannot be read',
      (h) => h.store.changeUnreadable = true,
    ),
    (
      'the VPN of another Windows user',
      (h) => h.wireGuard
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true,
    ),
    ('the absence of a saved activation', (h) => h.store.activation = null),
    ('OpenVPN, which needs the API', (h) => h.store.protocol = 'openvpn'),
  ]) {
    testWidgets('$name keeps the main button off until the launch ends', (
      tester,
    ) async {
      final h = _Harness();
      arrange(h);
      await h.open(tester);
      expect(_enabled(tester), isFalse);
      await tester.tap(_primary, warnIfMissed: false);
      await tester.pump(const Duration(seconds: 5));
      expect(h.app.isConnectionBusy, isFalse, reason: h.seen);
      expect(h.wireGuard.connectCalls, 0, reason: h.seen);
      expect(h.wireGuard.disconnectCalls, 0, reason: h.seen);

      await h.answer(tester, accountFirst: true);
      expect(h.wireGuard.connectCalls, 0, reason: h.seen);
      expect(
        h.app.isLocationMigrationActive,
        h.store.change != null,
        reason: h.seen,
      );
      await h.close(tester);
    });
  }
}
