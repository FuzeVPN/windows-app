// SPDX-License-Identifier: MPL-2.0
// Connect while a launch still awaits the account and the servers, with the
// activation this PC saved. Synthetic data only: no network, no Windows
// change.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/stealth_cache.dart';
import 'package:fuzevpn_windows/core/stealth_models.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/main.dart';
import 'package:tray_manager/tray_manager.dart' show MenuItem;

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
const _offline = SocketException('Simulated offline');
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
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async => _activation.configuration;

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
  bool notifications = false;

  /// How long Windows takes to give the saved session back.
  Duration sessionTime = Duration.zero;

  @override
  Future<String?> token() async {
    if (sessionTime > Duration.zero) await Future<void>.delayed(sessionTime);
    return super.token();
  }

  @override
  Future<String?> windowsNotifications() async => '$notifications';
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
  /// Without a network, no server answers.
  bool network = true;

  /// Without the kill switch, the service blocks nothing after a failure.
  bool blocksAfterFailure = true;

  /// How long the service takes to say whether the tunnel is up.
  Duration readTime = Duration.zero;

  /// Whether it says it at all.
  bool answers = true;

  // Without an engine for Stealth, no activation is saved.
  @override
  Future<String?> stealthEngineVersion() async => '26.11.9';

  @override
  Future<bool> isConnected() async {
    if (readTime > Duration.zero) await Future<void>.delayed(readTime);
    if (!answers) throw PlatformException(code: 'broker_unavailable');
    return super.isConnected();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    if (network) return super.connect(configuration);
    connectCalls++;
    await _noAnswer();
  }

  @override
  Future<bool> reconnect() async {
    if (network) return super.reconnect();
    reconnectCalls++;
    return _noAnswer();
  }

  Future<Never> _noAnswer() async {
    await Future<void>.delayed(const Duration(seconds: 6));
    if (!blocksAfterFailure) protectionActive = false;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }
}

class _TrayWindow extends WindowBridge {
  final told = <String>[];

  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => told.add(title);
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> show() async {}
}

/// The notification area, as Windows is asked to show it.
class _Tray {
  _Tray(WidgetTester tester, AppController app) {
    _controller = TrayController(app, window: window);
    final messenger = tester.binding.defaultBinaryMessenger;
    const channel = MethodChannel('tray_manager');
    messenger.setMockMethodCallHandler(channel, (call) async {
      final arguments = call.arguments as Map<Object?, Object?>?;
      if (call.method == 'setToolTip') {
        tooltip = arguments!['toolTip']! as String;
      }
      if (call.method == 'setIconBadge') {
        badge = arguments!['badge']! as String;
      }
      if (call.method == 'setContextMenu') {
        final menu = arguments!['menu']! as Map<Object?, Object?>;
        _connection = (menu['items']! as List<Object?>)
            .cast<Map<Object?, Object?>>()
            .singleWhere((item) => item['key'] == 'connection');
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    unawaited(_controller.initialize());
  }

  final window = _TrayWindow();
  late final TrayController _controller;
  String tooltip = '';
  String badge = '';
  Map<Object?, Object?> _connection = const {};

  /// Whether the menu offers what the main button does.
  bool get connects =>
      _connection['label'] == 'Connexion rapide' &&
      _connection['disabled'] == false;

  void press(String label) {
    expect(_connection['label'], label);
    expect(_connection['disabled'], isFalse);
    _controller.onTrayMenuItemClick(MenuItem(key: 'connection'));
  }

  void retry() => _controller.onTrayMenuItemClick(MenuItem(key: 'retry'));

  /// Explorer, which holds the icon, goes away or comes back.
  void showIcon(bool shown) => shown
      ? _controller.onTrayIconAvailable()
      : _controller.onTrayIconUnavailable();

  void dispose() => _controller.dispose();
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
  final window = audit.ProbeWindow();
  late final app = AppController(
    api: api,
    store: store,
    wireguard: wireGuard,
    openVpn: audit.ProbeOpenVpn(),
    window: window,
    updates: _NoUpdates(),
  );

  String get seen =>
      'state=${app.vpnStatus} connections=${wireGuard.connectCalls} '
      'stops=${wireGuard.disconnectCalls} resumes=${wireGuard.reconnectCalls} '
      'initialized=${app.isInitialized} account=${app.profile != null} '
      'message=${app.errorMessage}';

  Future<void> show(WidgetTester tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 640);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pump();
  }

  /// The window, once nothing is left to read on this PC.
  Future<void> open(WidgetTester tester) async {
    await show(tester);
    await tester.pump(const Duration(milliseconds: 100));
    expect(app.isInitialized, isFalse, reason: seen);
    expect(api.meCalls, 1, reason: seen);
  }

  /// Asks for a connection: with the main button or, while the launch is to
  /// connect by itself, without it. Nothing on screen offers it then.
  Future<void> connect(WidgetTester tester) async {
    if (store.autoConnect) {
      unawaited(app.quickConnect());
    } else {
      await tester.tap(_primary);
    }
    await tester.pump();
  }

  /// What was asked for has ended, and the time of a double press with it.
  Future<void> finish(WidgetTester tester) async {
    await settle(tester);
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

final _accountNotice = find.byKey(
  const ValueKey('saved-session-verification-notice'),
);
final _primary = find.byKey(const ValueKey('connection-primary-action'));
Finder _label(String text) =>
    find.descendant(of: _primary, matching: find.text(text));
bool _enabled(WidgetTester tester) =>
    tester.widget<FilledButton>(_primary).onPressed != null;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final (launchConnection, state, tooltip, badge) in const [
    (false, 'Non protégé', 'FuzeVPN — VPN : non protégé', 'none'),
    (
      true,
      'Vérification de la protection…',
      'FuzeVPN — VPN : vérification en cours',
      'pending',
    ),
  ]) {
    testWidgets('the window and the notification area say « $state » while the '
        'API has not answered', (tester) async {
      if (!Platform.isWindows) return;
      final h = _Harness(launchConnection: launchConnection);
      final tray = _Tray(tester, h.app);
      await h.open(tester);
      expect(find.text(state), findsOneWidget);
      expect(_label('Connexion rapide'), findsOneWidget);
      // A press would take the place of the connection the launch is to make.
      expect(_enabled(tester), !launchConnection);
      expect(tray.connects, !launchConnection);
      expect(tray.tooltip, tooltip);
      expect(tray.badge, badge);
      tray.dispose();
      await h.close(tester);
    });
  }

  testWidgets('the window asks to check the account again only once the '
      'launch could not', (tester) async {
    final h = _Harness()..api.failure = _offline;
    await h.open(tester);
    expect(_accountNotice, findsNothing);
    await h.answer(tester, accountFirst: true);
    expect(_accountNotice, findsOneWidget);
    await h.close(tester);
  });

  for (final place in ['« Mon compte »', 'the notification area']) {
    testWidgets('« Réessayer » in $place, while the launch checks the account, '
        'keeps the connection that it is to make', (tester) async {
      if (!Platform.isWindows) return;
      final h = _Harness(launchConnection: true)..store.activation = null;
      final tray = _Tray(tester, h.app);
      await h.open(tester);
      if (place == 'the notification area') {
        tray.press('Réessayer');
      } else {
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('pending-account-retry')));
      }
      await tester.pumpAndSettle();
      expect(h.api.meCalls, 1, reason: h.seen);

      await h.answer(tester, accountFirst: true);
      await h.finish(tester);
      expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
      expect(h.wireGuard.connectCalls, 1, reason: h.seen);
      tray.dispose();
      await h.close(tester);
    });
  }

  for (final killSwitch in [false, true]) {
    testWidgets('a launch that connects by itself still does once the network '
        'is there, whatever is pressed before '
        '(${killSwitch ? '' : 'no '}kill switch)', (tester) async {
      final h = _Harness(launchConnection: true)
        ..store.killSwitchSetting = killSwitch
        ..wireGuard.network = false
        ..api.failure = _offline;
      await h.open(tester);
      await tester.tap(_primary, warnIfMissed: false);
      await tester.pump();
      await h.finish(tester);

      await h.answer(tester, accountFirst: true);
      await h.finish(tester);
      expect(
        h.app.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.error,
        reason: h.seen,
      );

      h.wireGuard.network = true;
      h.api.failure = null;
      unawaited(h.window.listener!(WindowsConnectivityEvent.networkAvailable));
      await tester.pump(const Duration(seconds: 120));
      expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
      expect(h.app.profile, isNotNull, reason: h.seen);
      expect(h.app.errorMessage, isNull, reason: h.seen);
      await h.close(tester);
    });
  }

  for (final launchConnection in [false, true]) {
    final launch = launchConnection ? 'connects at launch' : 'waits at launch';
    for (final protocol in ['wireguard', 'auto']) {
      testWidgets('Connect works while the API has not answered '
          '($launch, $protocol)', (tester) async {
        final h = _Harness(launchConnection: launchConnection)
          ..store.protocol = protocol;
        final tray = _Tray(tester, h.app);
        await h.open(tester);
        await h.connect(tester);
        await h.finish(tester);
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(_label('Déconnecter'), findsOneWidget);
        // It has just connected: there is nothing left to check.
        expect(find.text('Protégé'), findsOneWidget);
        expect(tray.tooltip, 'FuzeVPN — VPN : protégé');
        expect(h.app.isInitialized, isFalse, reason: h.seen);
        await tester.pump(const Duration(seconds: 120));
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(h.wireGuard.connectCalls, 1, reason: h.seen);
        expect(h.wireGuard.disconnectCalls, 0, reason: h.seen);
        expect(h.wireGuard.reconnectCalls, 0, reason: h.seen);
        tray.dispose();
        await h.close(tester);
      });
    }

    testWidgets('a connection that fails while the API has not answered tells '
        'at once that nothing passes any more ($launch)', (tester) async {
      final h = _Harness(launchConnection: launchConnection)
        ..wireGuard.network = false;
      final tray = _Tray(tester, h.app);
      await h.open(tester);
      await h.connect(tester);
      await h.finish(tester);
      expect(h.app.vpnStatus, VpnStatus.blocked, reason: h.seen);
      expect(h.app.isInitialized, isFalse, reason: h.seen);
      expect(_label('Déconnecter'), findsOneWidget);
      expect(find.text('Trafic bloqué'), findsOneWidget);
      expect(tray.tooltip, 'FuzeVPN — VPN : trafic bloqué');
      tray.dispose();
      await h.close(tester);
    });

    for (final (answers, failure) in const [
      ('accept the session', null),
      ('are lost', _offline),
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
              await h.connect(tester);
              await h.finish(tester);
              expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
            } else {
              h.wireGuard.connectGate = Completer<void>();
              await h.connect(tester);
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
      await h.connect(tester);
      await h.finish(tester);
      expect(_label('Déconnecter'), findsOneWidget);
      await tester.tap(_primary);
      await tester.pump();
      await h.finish(tester);
      expect(h.app.vpnStatus, VpnStatus.disconnected, reason: h.seen);
      // Nothing connects by itself any more: the same button connects again,
      // still without the API.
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
      if (!Platform.isWindows) return;
      final h = _Harness();
      arrange(h);
      final tray = _Tray(tester, h.app);
      await h.open(tester);
      expect(_enabled(tester), isFalse);
      expect(tray.connects, isFalse);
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
      tray.dispose();
      await h.close(tester);
    });
  }

  for (final apiAnswers in [false, true]) {
    testWidgets('leaving the account during the launch does not tell the VPN '
        'off before it is (${apiAnswers ? 'quick' : 'silent'} API)', (
      tester,
    ) async {
      final h = _Harness();
      h.wireGuard
        ..connected = true
        ..protectionActive = true
        ..readTime = const Duration(seconds: 2);
      if (apiAnswers) {
        h.api.accountGate.complete();
        h.api.serversGate.complete();
      }
      final tray = _Tray(tester, h.app);
      await h.show(tester);
      await tester.pump(const Duration(milliseconds: 700));
      unawaited(h.app.signOut());
      for (var tenth = 0; tenth < 300 && h.wireGuard.connected; tenth++) {
        expect(find.text('Non protégé'), findsNothing, reason: h.seen);
        expect(tray.tooltip, isNot('FuzeVPN — VPN : non protégé'));
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(h.wireGuard.connected, isFalse, reason: h.seen);
      expect(h.app.isInitialized, apiAnswers, reason: h.seen);
      await tester.pump(const Duration(seconds: 10));
      expect(find.text('Non protégé'), findsOneWidget);
      tray.dispose();
      await h.close(tester);
    });
  }

  for (final killSwitch in [false, true]) {
    testWidgets('a connection made during the launch is watched before the '
        'launch ends (${killSwitch ? '' : 'no '}kill switch)', (tester) async {
      final h = _Harness()..store.killSwitchSetting = killSwitch;
      final tray = _Tray(tester, h.app);
      await h.open(tester);
      await h.connect(tester);
      await h.finish(tester);
      expect(find.text('Protégé'), findsOneWidget);

      h.wireGuard
        ..network = false
        ..connected = false
        ..protectionActive = killSwitch;
      // Two checks in a row, four seconds apart, find the tunnel down.
      await tester.pump(const Duration(seconds: 9));
      expect(find.text('Protégé'), findsNothing);
      expect(tray.tooltip, isNot('FuzeVPN — VPN : protégé'));

      h.wireGuard.network = true;
      await tester.pump(const Duration(seconds: 60));
      expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
      expect(h.app.isInitialized, isFalse, reason: h.seen);
      tray.dispose();
      await h.close(tester);
    });
  }

  // What becomes of a tunnel, once it is shown connected.
  final ends = <String, void Function(_WireGuard, {required bool killSwitch})>{
    'is lost': (service, {required killSwitch}) => service
      ..connected = false
      ..protectionActive = killSwitch,
    'is lost with its server': (service, {required killSwitch}) => service
      ..network = false
      ..blocksAfterFailure = killSwitch
      ..connected = false
      ..protectionActive = killSwitch,
    'can no longer be confirmed': (service, {required killSwitch}) =>
        service.answers = false,
  };
  for (final (what, askedAgain) in [
    for (final what in ends.keys) (what, null),
    // Before the server is back, then after it.
    for (final second in [18, 36]) ('is lost with its server', second),
  ]) {
    final happens = ends[what]!;
    final then = askedAgain == null
        ? ''
        : ', asked for again $askedAgain s on,';
    for (final killSwitch in [false, true]) {
      for (final reconnects in [false, true]) {
        // An attempt that began by itself still awaits the account then.
        if (askedAgain != null && reconnects && !killSwitch) continue;
        testWidgets('Windows tells the same of a connection that $what$then '
            'during the launch as after it (${killSwitch ? '' : 'no '}kill '
            'switch, ${reconnects ? '' : 'no '}automatic reconnection)', (
          tester,
        ) async {
          // Told when the launch ends that many seconds after it happened:
          // before the connection, in the middle, or never.
          final told = <int?, List<String>>{};
          for (final launchEnds in [0, 5, 15, 25, null]) {
            final h = _Harness()
              ..store.notifications = true
              ..store.killSwitchSetting = killSwitch
              ..store.automaticReconnectSetting = reconnects;
            final tray = _Tray(tester, h.app);
            await h.open(tester);
            if (launchEnds == 0) await h.answer(tester, accountFirst: true);
            await h.connect(tester);
            await h.finish(tester);
            expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
            happens(h.wireGuard, killSwitch: killSwitch);
            for (var second = 1; second <= 90; second++) {
              if (second == launchEnds) {
                await h.answer(tester, accountFirst: true);
              }
              if (second == 35) {
                h.wireGuard
                  ..network = true
                  ..answers = true;
              }
              if (second == askedAgain) {
                killSwitch ? tray.retry() : tray.press('Connexion rapide');
              }
              await tester.pump(const Duration(seconds: 1));
            }
            told[launchEnds] = [...tray.window.told];
            tray.dispose();
            await h.close(tester);
          }
          expect(told[0], hasLength(greaterThan(1)));
          for (final entry in told.entries) {
            expect(entry.value, told[0], reason: 'launch over: ${entry.key} s');
          }
        });
      }
    }
  }

  for (final (how, iconMissing) in [
    ('once the icon, missing when it was made, is back', true),
    ('to another Windows account', false),
  ]) {
    testWidgets('Windows tells at once a connection made during the launch and '
        'lost $how', (tester) async {
      for (final launchOver in [true, false]) {
        final h = _Harness()
          ..store.notifications = true
          ..store.killSwitchSetting = false
          ..store.automaticReconnectSetting = false;
        final tray = _Tray(tester, h.app);
        await h.open(tester);
        if (launchOver) await h.answer(tester, accountFirst: true);
        if (iconMissing) tray.showIcon(false);
        await h.connect(tester);
        await h.finish(tester);
        expect(tray.window.told, [if (!iconMissing) 'VPN connecté']);
        tray.window.told.clear();

        if (iconMissing) {
          tray.showIcon(true);
          h.wireGuard
            ..connected = false
            ..protectionActive = false;
        } else {
          h.wireGuard.ownedByAnotherUser = true;
        }
        await tester.pump(const Duration(seconds: 10));
        expect(tray.window.told, [
          'VPN déconnecté',
        ], reason: 'launch over: $launchOver, ${h.seen}');
        tray.dispose();
        await h.close(tester);
      }
    });
  }

  for (final (found, up, reconnects, status, told) in [
    ('up', true, false, 'vérification en cours', <String>[]),
    ('lost', false, false, 'trafic bloqué', ['Connexion VPN impossible']),
    ('lost, then brought back,', false, true, 'protégé', <String>[]),
  ]) {
    testWidgets(
      'Windows tells ${told.isEmpty ? 'nothing' : 'the block'} of a tunnel '
      'found $found after a press that came before it was read',
      (tester) async {
        final h = _Harness()
          ..store.notifications = true
          ..store.automaticReconnectSetting = reconnects
          ..store.sessionTime = const Duration(milliseconds: 100);
        h.wireGuard
          ..connected = up
          ..protectionActive = true;
        final tray = _Tray(tester, h.app);
        await h.show(tester);
        tray.press('Se connecter');
        await tester.pump(const Duration(seconds: 1));
        expect(tray.tooltip, 'FuzeVPN — VPN : $status', reason: h.seen);
        expect(tray.window.told, told);
        await h.answer(tester, accountFirst: true);
        await tester.pump(const Duration(seconds: 10));
        expect(tray.window.told, told);
        tray.dispose();
        await h.close(tester);
      },
    );
  }

  testWidgets('a tunnel found lost, which nothing brings back, is shown lost '
      'while the API has not answered', (tester) async {
    final h = _Harness()
      ..store.killSwitchSetting = false
      ..store.automaticReconnectSetting = false;
    h.wireGuard
      ..protectionActive = true
      ..appliedKillSwitch = false;
    final tray = _Tray(tester, h.app);
    await h.open(tester);
    expect(h.app.vpnStatus, VpnStatus.error, reason: h.seen);
    expect(_label('Déconnecter'), findsOneWidget);
    // Only the account and the servers are awaited: nothing is being checked.
    expect(find.text('Connexion impossible'), findsOneWidget);
    expect(find.text('Vérification de la protection…'), findsNothing);
    expect(tray.tooltip, 'FuzeVPN — VPN : connexion impossible');
    expect(tray.badge, 'alert');
    tray.dispose();
    await h.close(tester);
  });

  testWidgets('a tunnel found up is not shown as protected after a stop that '
      'Windows refused', (tester) async {
    final h = _Harness();
    h.wireGuard
      ..connected = true
      ..protectionActive = true
      ..failDisconnect = true;
    final tray = _Tray(tester, h.app);
    await h.open(tester);
    expect(_label('Déconnecter'), findsOneWidget);
    await tester.tap(_primary);
    await tester.pump();
    await h.finish(tester);
    expect(h.wireGuard.disconnectCalls, 1, reason: h.seen);
    expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
    expect(h.app.isInitialized, isFalse, reason: h.seen);
    // This window did not make that tunnel.
    expect(find.text('Protégé'), findsNothing);
    expect(tray.tooltip, 'FuzeVPN — VPN : vérification en cours');
    tray.dispose();
    await h.close(tester);
  });

  for (final early in [true, false]) {
    for (final told in [false, true]) {
      testWidgets('the account is checked again after a connection that failed '
          '${early ? 'during' : 'just after'} the launch, once the network is '
          'back (told by Windows: $told)', (tester) async {
        final h = _Harness()
          ..wireGuard.network = false
          ..wireGuard.blocksAfterFailure = false
          ..api.failure = _offline;
        await h.open(tester);
        if (early) await h.connect(tester);
        await h.answer(tester, accountFirst: true);
        if (!early) await h.connect(tester);
        expect(h.app.isConnectionBusy, isTrue, reason: h.seen);
        await h.settle(tester);
        expect(h.app.vpnStatus, VpnStatus.error, reason: h.seen);
        expect(h.app.savedSessionVerificationPending, isTrue, reason: h.seen);

        if (told) {
          // The retries are used up when Windows tells it, a moment before the
          // API can be reached.
          await tester.pump(const Duration(seconds: 20));
          unawaited(
            h.window.listener!(WindowsConnectivityEvent.networkAvailable),
          );
          await tester.pump(const Duration(milliseconds: 400));
        }
        h.api.failure = null;
        await tester.pump(const Duration(seconds: 5));
        expect(h.app.savedSessionVerificationPending, isFalse, reason: h.seen);
        expect(h.app.profile, isNotNull, reason: h.seen);
        await h.close(tester);
      });
    }
  }
}
