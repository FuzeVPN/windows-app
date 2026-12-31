// SPDX-License-Identifier: MPL-2.0
// The notification-area icon shows the VPN state, a failed connection that
// leaves Internet blocked is notified, and a voluntary sign-out is never
// presented as an unexpected interruption.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'location_migration_test.dart' as migration;
import 'support/audit_fixtures.dart' as fixtures;

class _Window extends WindowBridge {
  final notifications = <String>[];
  int shown = 0;
  @override
  Future<void> show() async => shown++;
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
}

class _Store extends fixtures.ProbeStore {
  @override
  Future<String?> windowsNotifications() async => 'true';
}

class _MissingResume extends fixtures.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

/// The network is away: the slow attempts under the block never end.
class _UnansweredResume extends fixtures.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _TrayApp extends AppController {
  _TrayApp({bool signedIn = true})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    language = AppLanguage.french;
    isInitialized = true;
    if (signedIn) profile = fixtures.account;
    windowsNotificationsEnabled = true;
  }

  bool signingOut = false;
  bool signingIn = false;
  bool stopping = false;
  bool resuming = false;
  bool ownedByAnotherUser = false;
  bool connectingForUser = false;

  @override
  bool get isUserConnectRunning => connectingForUser;
  @override
  bool get runtimeOwnedByAnotherUser => ownedByAnotherUser;
  @override
  bool get isConnectionCommandRunning => resuming;
  @override
  bool get isSigningOut => signingOut;
  @override
  bool get isSigningIn => signingIn;
  @override
  bool get isStoppingVpn => stopping;

  void changed() => notifyListeners();
}

LocationMigration _serverChange(String status) => LocationMigration.fromJson({
  'migration_id': 'migration-1',
  'device_id': 'device-1',
  'source_location_id': 'frankfurt-01',
  'target_location_id': 'frankfurt-02',
  'status': status,
  'retry_after_seconds': 2,
}, expectedDeviceId: 'device-1');

/// The tunnel stops, then Windows reports that suspending it failed.
class _FailedSuspension extends migration.MigrationOpenVpn {
  @override
  Future<void> suspendForMigration() async {
    connected = false;
    throw PlatformException(code: 'openvpn_operation_failed');
  }
}

/// Once the change is refused, nothing says where this device is.
class _UnreadableDevices extends migration.MigrationApi {
  @override
  Future<DeviceList> devices(String token) async => startCalls == 0
      ? super.devices(token)
      : throw const SocketException('offline');
}

class _SignOutStore extends migration.MigrationStore {
  @override
  Future<void> clearToken() async {}
}

/// The device list can report that the session ended.
class _ExpiringSession extends migration.MigrationApi {
  ApiException? devicesFailure;
  ApiException? subscriptionFailure;
  ApiException? profileFailure;

  @override
  Future<DeviceList> devices(String token) async =>
      devicesFailure == null ? super.devices(token) : throw devicesFailure!;

  @override
  Future<Subscription> subscription(String token) async =>
      subscriptionFailure == null
      ? super.subscription(token)
      : throw subscriptionFailure!;

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async => profileFailure == null
      ? super.createOpenVpnProfile(
          token: token,
          deviceId: deviceId,
          csrPem: csrPem,
          ipFamilies: ipFamilies,
        )
      : throw profileFailure!;
}

/// The suspension fails and the tunnel stays up.
class _RefusedSuspension extends migration.MigrationOpenVpn {
  @override
  Future<void> suspendForMigration() async =>
      throw PlatformException(code: 'openvpn_operation_failed');
}

/// The stop fails and the kill switch keeps blocking.
class _RefusedStop extends migration.MigrationOpenVpn {
  @override
  Future<void> disconnect() async =>
      throw PlatformException(code: 'openvpn_operation_failed');
}

/// The reads of the state, each answered a little after it was asked.
class _Reads {
  void Function()? asked;

  Future<bool> answer(bool state) async {
    asked?.call();
    await pumpEventQueue(times: 2);
    return state;
  }
}

class _ReadWireGuard extends migration.MigrationWireGuard {
  _ReadWireGuard(this.reads);
  final _Reads reads;
  @override
  Future<bool> isConnected() => reads.answer(connected);
  @override
  Future<bool> isNetworkProtectionActive() =>
      reads.answer(protectionActive || connected);
}

/// A stop takes longer than a read.
class _ReadOpenVpn extends migration.MigrationOpenVpn {
  _ReadOpenVpn(this.reads);
  final _Reads reads;
  @override
  Future<bool> isConnected() => reads.answer(connected);
  @override
  Future<bool> isNetworkProtectionActive() => reads.answer(protectionActive);
  @override
  Future<void> disconnect() async {
    await pumpEventQueue();
    await super.disconnect();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late List<String> badges;
  late List<String> tooltips;
  late List<List<Map<Object?, Object?>>> menus;

  void mockTray() {
    badges = [];
    tooltips = [];
    menus = [];
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(const MethodChannel('tray_manager'), (
      call,
    ) async {
      final arguments = call.arguments as Map<Object?, Object?>?;
      if (call.method == 'setIconBadge') {
        badges.add(arguments!['badge']! as String);
      }
      if (call.method == 'setToolTip') {
        tooltips.add(arguments!['toolTip']! as String);
      }
      if (call.method == 'setContextMenu') {
        final menu = arguments!['menu']! as Map<Object?, Object?>;
        menus.add([
          for (final item in menu['items']! as List<Object?>)
            item! as Map<Object?, Object?>,
        ]);
      }
      return null;
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
  }

  Future<(_TrayApp, _Window, TrayController)> start(
    WidgetTester tester, {
    bool signedIn = true,
    bool launching = false,
  }) async {
    mockTray();
    final app = _TrayApp(signedIn: signedIn)..isInitialized = !launching;
    final window = _Window();
    final controller = TrayController(app, window: window);
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    await tester.pump();
    return (app, window, controller);
  }

  Future<void> show(WidgetTester tester, _TrayApp app, VpnStatus status) async {
    app
      ..vpnStatus = status
      ..changed();
    await tester.pump();
  }

  testWidgets('the icon badge follows the VPN state', (tester) async {
    if (!Platform.isWindows) return;
    final (app, _, _) = await start(tester);
    expect(badges, ['none']);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.connected);
    await show(tester, app, VpnStatus.blocked);
    await show(tester, app, VpnStatus.error);
    await show(tester, app, VpnStatus.disconnected);
    expect(badges, [
      'none',
      'pending',
      'protected',
      'blocked',
      'alert',
      'none',
    ]);
    // An unchanged state sends nothing again.
    app.changed();
    await tester.pump();
    expect(badges, hasLength(6));
  });

  final range = SplitTunnelRange.tryParse('198.51.100.0/24')!;
  for (final (name, settings, status, message) in [
    (
      "another account's tunnel",
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: SplitTunnelMode.include,
        includedRanges: [range],
      ),
      'VPN connecté',
      otherSessionMessage,
    ),
    (
      'inclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: SplitTunnelMode.include,
        includedRanges: [range],
      ),
      'VPN : protection partielle',
      'Seules les adresses de votre liste passent par le VPN.',
    ),
    (
      'exclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedRanges: [range],
      ),
      'VPN : protégé',
      'Votre connexion VPN est maintenant protégée.',
    ),
    (
      'a full tunnel',
      SplitTunnelSettings.disabled,
      'VPN : protégé',
      'Votre connexion VPN est maintenant protégée.',
    ),
  ]) {
    testWidgets('the tray and the notification show the coverage of $name', (
      tester,
    ) async {
      if (!Platform.isWindows) return;
      final (app, window, _) = await start(tester);
      app
        ..splitTunnel = settings
        ..ownedByAnotherUser = message == otherSessionMessage;
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.connected);
      expect(app.tunnelLocation, isNull);
      expect(tooltips.last, 'FuzeVPN — $status');
      expect(menus.last.map((item) => item['label']), contains(status));
      expect(badges.last, 'protected');
      expect(window.notifications, ['VPN connecté|$message']);
    });
  }

  const wholeBlock = 'Internet est bloqué par les protections du VPN.';
  const partialBlock =
      'Le kill switch reste actif. Déconnecter lève le blocage.';
  for (final (name, settings, message) in [
    ('a full tunnel', SplitTunnelSettings.disabled, wholeBlock),
    (
      'exclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedRanges: [range],
      ),
      wholeBlock,
    ),
    // What is outside the list may still go out.
    (
      'AUDIT8516-470 inclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: SplitTunnelMode.include,
        includedRanges: [range],
      ),
      partialBlock,
    ),
  ]) {
    testWidgets('a failed connection that keeps Internet blocked is notified, '
        'and what is blocked ($name)', (tester) async {
      if (!Platform.isWindows) return;
      final (app, window, _) = await start(tester);
      app.splitTunnel = settings;
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.blocked);
      expect(window.notifications, ['Connexion VPN impossible|$message']);

      // A tunnel lost by itself says the same.
      await show(tester, app, VpnStatus.connected);
      window.notifications.clear();
      await show(tester, app, VpnStatus.blocked);
      expect(window.notifications, [
        'VPN déconnecté|La connexion VPN s’est interrompue de manière '
            'inattendue.\n$message',
      ]);
    });
  }

  testWidgets('AUDIT8516-507 no notification says in inclusion mode that the '
      'kill switch blocks everything', (tester) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    app.splitTunnel = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      mode: SplitTunnelMode.include,
      includedRanges: [range],
    );
    await show(tester, app, VpnStatus.connecting);
    app.errorMessage = connectionCancelledBlockedMessage;
    await show(tester, app, VpnStatus.blocked);
    app.errorMessage = null;
    await show(tester, app, VpnStatus.connected);
    app.stopping = true;
    await show(tester, app, VpnStatus.disconnecting);
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'VPN : trafic bloqué|$connectionCancelledMessage\n$partialBlock',
      startsWith('VPN connecté|'),
      'VPN : trafic bloqué|La déconnexion VPN n’a pas pu être confirmée. '
          'Réessayez la déconnexion.\n$partialBlock',
    ]);
  });

  testWidgets('a failed startup resume alerts once after initialization', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(
      tester,
      signedIn: false,
      launching: true,
    );
    await show(tester, app, VpnStatus.blocked);
    app.resuming = true;
    await show(tester, app, VpnStatus.preparing);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.blocked);
    app.resuming = false;
    app.changed();
    await tester.pump();
    expect(window.notifications, isEmpty);
    app.isInitialized = true;
    app.changed();
    app.changed();
    await tester.pump();
    expect(window.notifications, [
      'Connexion VPN impossible|Internet est bloqué par les protections du VPN.',
    ]);
  });

  test(
    'a hidden startup reports a missing resume once without opening the window',
    () async {
      if (!Platform.isWindows) return;
      mockTray();
      final wireGuard = _MissingResume()..protectionActive = true;
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: _Store(),
        window: fixtures.ProbeWindow(),
        wireguard: wireGuard,
        openVpn: fixtures.ProbeOpenVpn(),
        updates: _NoUpdates(),
      );
      final window = _Window();
      final tray = TrayController(app, window: window);
      addTearDown(app.dispose);
      addTearDown(tray.dispose);
      await tray.initialize();
      await app.initialize();
      await pumpEventQueue();
      expect(wireGuard.reconnectCalls, 1);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(window.shown, 0);
      expect(window.notifications, [
        'Connexion VPN impossible|Internet est bloqué par les protections du VPN.',
      ]);
    },
  );

  for (final scenario in ['observation', 'recovered', 'disabled']) {
    testWidgets('no startup alert after $scenario', (tester) async {
      if (!Platform.isWindows) return;
      final (app, window, _) = await start(
        tester,
        signedIn: false,
        launching: true,
      );
      if (scenario != 'observation') {
        app.resuming = true;
        await show(tester, app, VpnStatus.preparing);
      }
      await show(tester, app, VpnStatus.blocked);
      app.resuming = false;
      if (scenario == 'recovered') await show(tester, app, VpnStatus.connected);
      if (scenario == 'disabled') app.windowsNotificationsEnabled = false;
      app.isInitialized = true;
      app.changed();
      await tester.pump();
      app.windowsNotificationsEnabled = true;
      app.changed();
      await tester.pump();
      expect(window.notifications, isEmpty);
    });
  }

  for (final outcome in [
    VpnStatus.connected,
    VpnStatus.error,
    VpnStatus.disconnected,
  ]) {
    testWidgets(
      'an intentional stop ending in $outcome reports the stop only',
      (tester) async {
        if (!Platform.isWindows) return;
        final (app, window, _) = await start(tester);
        await show(tester, app, VpnStatus.connected);
        window.notifications.clear();
        app.stopping = true;
        await show(tester, app, VpnStatus.disconnecting);
        await show(tester, app, outcome);
        expect(window.notifications, [
          if (outcome == VpnStatus.connected) 'FuzeVPN|Le tunnel VPN est toujours actif. Réessayez la déconnexion.',
          if (outcome == VpnStatus.error) 'FuzeVPN|La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.',
        ]);
      },
    );
  }

  testWidgets('a cancelled connect that keeps its kill switch is notified '
      'calmly, never as a failed connection', (tester) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connecting);
    app.errorMessage = connectionCancelledBlockedMessage;
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'VPN : trafic bloqué|'
          'La connexion VPN a été annulée. '
          'Le kill switch bloque toujours le trafic réseau.',
    ]);
    expect(
      window.notifications.single,
      isNot(startsWith('Connexion VPN impossible')),
    );
  });

  testWidgets('a voluntary sign-out is not an unexpected interruption', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    // The sign-out flag is seen once, then cleared before the last
    // notification that reports the disconnected state.
    app
      ..signingOut = true
      ..changed();
    await tester.pump();
    app
      ..signingOut = false
      ..vpnStatus = VpnStatus.disconnected
      ..changed();
    await tester.pump();
    expect(window.notifications, isEmpty);

    // A later, real interruption is still notified.
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    await show(tester, app, VpnStatus.disconnected);
    expect(window.notifications, hasLength(1));
    expect(window.notifications.single, startsWith('VPN déconnecté|'));
  });

  testWidgets('a sign-out that ends with no account never alerts', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    app
      ..profile = null
      ..vpnStatus = VpnStatus.disconnected
      ..changed();
    await tester.pump();
    expect(window.notifications, isEmpty);
  });

  testWidgets(
    'an automatic reconnection without a verified account still alerts',
    (tester) async {
      if (!Platform.isWindows) return;
      // The saved session could not be verified yet (offline at startup):
      // reconnection runs with no profile while the protection is retained.
      final (app, window, _) = await start(tester, signedIn: false);
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.blocked);
      expect(window.notifications, [
        'Connexion VPN impossible|'
            'Internet est bloqué par les protections du VPN.',
      ]);
      window.notifications.clear();
      await show(tester, app, VpnStatus.connected);
      window.notifications.clear();
      await show(tester, app, VpnStatus.blocked);
      expect(window.notifications, hasLength(1));
      expect(window.notifications.single, startsWith('VPN déconnecté|'));
    },
  );

  testWidgets('a Disconnect that fails and keeps Internet blocked alerts', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    app.stopping = true;
    await show(tester, app, VpnStatus.disconnecting);
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'VPN : trafic bloqué|'
          'Le kill switch bloque toujours le trafic réseau. '
          'Réessayez la déconnexion.',
    ]);
  });

  testWidgets('Connect is offered disabled while an account sign-in runs', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, _, _) = await start(tester);
    app
      ..signingIn = true
      ..changed();
    await tester.pump();
    final item = menus.last.firstWhere((item) => item['key'] == 'connection');
    expect(item['disabled'], isTrue);
  });

  testWidgets('AUDIT8516-203 a drop that leaves Internet blocked says so', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'VPN déconnecté|'
          'La connexion VPN s’est interrompue de manière inattendue.\n'
          'Internet est bloqué par les protections du VPN.',
    ]);

    // Without the kill switch nothing is blocked, and nothing says so.
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    await show(tester, app, VpnStatus.disconnected);
    expect(window.notifications, [
      'VPN déconnecté|La connexion VPN s’est interrompue de manière inattendue.',
    ]);
  });

  Future<void> attempt(
    WidgetTester tester,
    _TrayApp app,
    VpnStatus outcome,
  ) async {
    await show(tester, app, VpnStatus.preparing);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, outcome);
  }

  const blockedFailure =
      'Connexion VPN impossible|'
      'Internet est bloqué par les protections du VPN.';
  const unprotectedFailure =
      'Connexion VPN impossible|'
      'FuzeVPN n’a pas pu établir ou rétablir la protection.';

  testWidgets('AUDIT8516-204 the automatic attempts of one drop report their '
      'failure once', (tester) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    await show(tester, app, VpnStatus.blocked);
    window.notifications.clear();
    for (var i = 0; i < 5; i++) {
      await attempt(tester, app, VpnStatus.blocked);
    }
    expect(window.notifications, [blockedFailure]);

    // The protection no longer holds: that is news, once as well.
    window.notifications.clear();
    for (var i = 0; i < 3; i++) {
      await attempt(tester, app, VpnStatus.error);
      await attempt(tester, app, VpnStatus.blocked);
    }
    expect(window.notifications, [unprotectedFailure]);

    // A connection ends the incident: the next one is reported again.
    await attempt(tester, app, VpnStatus.connected);
    await show(tester, app, VpnStatus.blocked);
    window.notifications.clear();
    await attempt(tester, app, VpnStatus.blocked);
    await attempt(tester, app, VpnStatus.blocked);
    expect(window.notifications, [blockedFailure]);
  });

  // The failure is known before the block it leaves has been read.
  for (final (outcome, told) in const [
    (VpnStatus.blocked, blockedFailure),
    (VpnStatus.error, unprotectedFailure),
  ]) {
    testWidgets('AUDIT8516-701 a failed connection that ends as '
        '${outcome.name} is notified as such', (tester) async {
      if (!Platform.isWindows) return;
      final (app, window, _) = await start(tester);
      window.notifications.clear();
      app.resuming = true;
      await attempt(tester, app, VpnStatus.error);
      expect(window.notifications, isEmpty);
      await show(tester, app, outcome);
      app.resuming = false;
      await show(tester, app, outcome);
      expect(window.notifications, [told]);
    });
  }

  for (final outage in [false, true]) {
    testWidgets('AUDIT8516-204 the real attempts after a drop notify it, then '
        'their failure, once each${outage ? ', also at the slow pace' : ''}', (
      tester,
    ) async {
      if (!Platform.isWindows) return;
      mockTray();
      final wireGuard = (outage ? _UnansweredResume() : _MissingResume())
        ..failConnect = true
        ..protectionActive = true;
      final app =
          AppController(
              api: fixtures.ProbeApi(),
              store: _Store(),
              window: fixtures.ProbeWindow(),
              wireguard: wireGuard,
              openVpn: fixtures.ProbeOpenVpn(),
              updates: _NoUpdates(),
            )
            ..language = AppLanguage.french
            ..isInitialized = true
            ..windowsNotificationsEnabled = true
            ..profile = fixtures.account
            ..locations = const [fixtures.source]
            ..selectedLocation = fixtures.source
            ..isLoadingLocations = false
            ..activeProtocol = VpnProtocol.wireGuard
            ..vpnStatus = VpnStatus.connected;
      final window = _Window();
      final tray = TrayController(app, window: window);
      addTearDown(app.dispose);
      addTearDown(tray.dispose);
      await tray.initialize();
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      expect(app.vpnStatus, VpnStatus.blocked);
      for (var second = 0; second < (outage ? 1200 : 120); second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(wireGuard.reconnectCalls, outage ? greaterThan(12) : 5);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(window.notifications, [
        'VPN déconnecté|'
            'La connexion VPN s’est interrompue de manière inattendue.\n'
            'Internet est bloqué par les protections du VPN.',
        blockedFailure,
      ]);

      // A stop on purpose ends the attempts, and is no news.
      final reported = window.notifications.length;
      await app.disconnectVpn();
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(window.notifications, hasLength(reported));
    });
  }

  testWidgets('AUDIT8516-204 the failure of a connection the user asks for is '
      'always reported', (tester) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await attempt(tester, app, VpnStatus.blocked);
    await attempt(tester, app, VpnStatus.blocked);
    expect(window.notifications, [blockedFailure]);
    for (var i = 0; i < 2; i++) {
      window.notifications.clear();
      app.connectingForUser = true;
      await attempt(tester, app, VpnStatus.blocked);
      app
        ..connectingForUser = false
        ..changed();
      await tester.pump();
      expect(window.notifications, [blockedFailure]);
      await attempt(tester, app, VpnStatus.blocked);
      expect(window.notifications, [blockedFailure]);
    }

    // So is the next one after a Disconnect.
    window.notifications.clear();
    app.stopping = true;
    await show(tester, app, VpnStatus.disconnecting);
    app.stopping = false;
    await show(tester, app, VpnStatus.disconnected);
    await attempt(tester, app, VpnStatus.blocked);
    expect(window.notifications, [blockedFailure]);
  });

  /// Changes the server of a connected OpenVPN tunnel under its kill switch,
  /// or connects to another server than the one this device is on.
  Future<(AppController, _Window)> changeServer(
    migration.MigrationApi api, {
    migration.MigrationWireGuard? wireGuard,
    migration.MigrationOpenVpn? openVpn,
    migration.MigrationStore? store,
    bool connected = true,
    bool killSwitch = true,
  }) async {
    mockTray();
    final app =
        AppController(
            api: api
              ..device = const VpnDevice(
                deviceId: 'device-1',
                name: 'Windows',
                location: migration.frankfurt1,
                createdAt: null,
              ),
            store: store ?? migration.MigrationStore(),
            window: fixtures.ProbeWindow(),
            wireguard: wireGuard ?? migration.MigrationWireGuard(),
            openVpn: (openVpn ?? migration.MigrationOpenVpn())
              ..connected = connected,
            updates: _NoUpdates(),
          )
          ..language = AppLanguage.french
          ..isInitialized = true
          ..windowsNotificationsEnabled = true
          ..killSwitchEnabled = killSwitch
          ..profile = migration.testProfile
          ..locations = const [migration.frankfurt1, migration.frankfurt2]
          ..selectedLocation = migration.frankfurt1
          ..currentDeviceId = 'device-1'
          ..devices = [api.device!]
          ..realDeviceLocation = migration.frankfurt1
          ..isLoadingLocations = false
          ..openVpnRuntimeAvailable = true
          ..protocolPreference = VpnProtocolPreference.openVpn
          ..vpnProtocol = VpnProtocol.openVpn
          ..activeProtocol = connected ? VpnProtocol.openVpn : null
          ..vpnStatus = connected
              ? VpnStatus.connected
              : VpnStatus.disconnected;
    final window = _Window();
    final tray = TrayController(app, window: window);
    addTearDown(app.dispose);
    addTearDown(tray.dispose);
    await tray.initialize();
    await app.prepareLocationChange(migration.frankfurt2);
    await (connected
        ? app.confirmPreparedLocationChange()
        : app.quickConnect());
    await pumpEventQueue();
    return (app, window);
  }

  for (final listed in [true, false]) {
    test(
      'AUDIT8516-202 a server change refused at once is notified, '
      '${listed ? 'back on the former server' : 'device list unreachable'}',
      () async {
        if (!Platform.isWindows) return;
        final (app, window) = await changeServer(
          (listed ? migration.MigrationApi() : _UnreadableDevices())
            ..startError = const ApiException(
              statusCode: 503,
              errorCode: 'target_unavailable',
            ),
        );
        expect(app.isLocationMigrationActive, isFalse);
        expect(app.vpnStatus, listed ? VpnStatus.connected : VpnStatus.blocked);
        expect(app.tunnelLocationId, listed ? migration.frankfurt1.id : null);
        expect(window.notifications, [
          listed
              ? 'VPN connecté|Connexion établie sur Frankfurt 1.'
              : blockedFailure,
        ]);
      },
    );
  }

  test('AUDIT8516-202 a tunnel that stopped although its server change failed '
      'is notified', () async {
    if (!Platform.isWindows) return;
    final api = migration.MigrationApi();
    final (app, window) = await changeServer(api, openVpn: _FailedSuspension());
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(api.startCalls, 0);
    expect(window.notifications, [blockedFailure]);
  });

  for (final status in ['draining', 'activating']) {
    for (final refusal in ['answer', 'error']) {
      test('AUDIT8516-202 a server change refused while $status is notified '
          'once, by an $refusal', () async {
        if (!Platform.isWindows) return;
        final api = migration.MigrationApi()
          ..startResult = _serverChange(status)
          ..pollResults = [_serverChange(status), _serverChange('blocked')];
        final (app, window) = await changeServer(api);
        await app.pollLocationMigrationNow();
        await pumpEventQueue();
        // Waiting for the server is no failure.
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.isLocationMigrationActive, isTrue);
        expect(window.notifications, isEmpty);

        if (refusal == 'error') {
          api.migrationPollFailure = const ApiException(
            statusCode: 409,
            observedHttpStatus: 409,
            errorCode: 'location_migration_blocked',
          );
        }
        await app.pollLocationMigrationNow();
        await pumpEventQueue();
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.isLocationMigrationActive, isFalse);
        expect(window.notifications, [blockedFailure]);

        app
          ..selectSection(AppSection.locations)
          ..selectSection(AppSection.connection);
        await pumpEventQueue();
        expect(window.notifications, [blockedFailure]);

        // The user releases the protection: nothing more to report.
        await app.disconnectVpn();
        await pumpEventQueue();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(window.notifications, [blockedFailure]);
      });
    }
  }

  test('AUDIT8516-202 a connection that waits for its server change is no '
      'failure until the server refuses', () async {
    if (!Platform.isWindows) return;
    final api = migration.MigrationApi()
      ..startResult = _serverChange('draining')
      ..pollResults = [_serverChange('blocked')];
    final (app, window) = await changeServer(api, connected: false);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(app.isLocationMigrationActive, isTrue);
    expect(window.notifications, isEmpty);
    await app.pollLocationMigrationNow();
    await pumpEventQueue();
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(window.notifications, [blockedFailure]);
  });

  test('AUDIT8516-202 a connection that finds its server change already '
      'running is no failure until the server refuses', () async {
    if (!Platform.isWindows) return;
    final store = migration.MigrationStore();
    await store.saveLocationMigration(
      StoredLocationMigration(
        migrationId: _serverChange('draining').migrationId,
        deviceId: 'device-1',
        targetLocationId: migration.frankfurt2.id,
        userId: migration.testProfile.userId,
      ),
    );
    final api = migration.MigrationApi()
      ..pollResults = [_serverChange('draining'), _serverChange('blocked')];
    final (app, window) = await changeServer(
      api,
      store: store,
      connected: false,
    );
    expect(api.startCalls, 0);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(app.isWaitingForLocationChange, isTrue);
    expect(window.notifications, isEmpty);
    await app.pollLocationMigrationNow();
    await pumpEventQueue();
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(window.notifications, [blockedFailure]);
  });

  for (final source in ['the change', 'another request']) {
    test('AUDIT8516-202 a session that expires while its server change is '
        'followed is notified once, seen by $source', () async {
      if (!Platform.isWindows) return;
      const expired = ApiException(
        statusCode: 401,
        observedHttpStatus: 401,
        errorCode: 'unauthorized',
      );
      final api = _ExpiringSession()..startResult = _serverChange('draining');
      final (app, window) = await changeServer(api);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.isWaitingForLocationChange, isTrue);
      expect(window.notifications, isEmpty);

      if (source == 'the change') {
        api.migrationPollFailure = expired;
        await app.pollLocationMigrationNow();
      } else {
        api.devicesFailure = expired;
        await app.refreshDevices();
      }
      await pumpEventQueue();
      // Nothing reconnects any more, and Internet stays blocked.
      expect(app.profile, isNull);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.isLocationMigrationActive, isFalse);
      expect(app.errorMessage, isNot(contains('continue')));
      const notified =
          'Connexion VPN impossible|Votre session a expiré. Connectez-vous de nouveau.\n'
          'Internet est bloqué par les protections du VPN.';
      expect(window.notifications, [notified]);

      app
        ..selectSection(AppSection.locations)
        ..selectSection(AppSection.connection);
      await pumpEventQueue();
      expect(window.notifications, [notified]);

      await app.disconnectVpn();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(window.notifications, [notified]);
    });
  }

  for (final connected in [true, false]) {
    final asked = connected ? 'from a tunnel' : 'by Connect';
    for (final (end, error) in <(String, ApiException?)>[
      ('refused by the server', null),
      (
        'unknown to the server',
        const ApiException(
          statusCode: 404,
          observedHttpStatus: 404,
          errorCode: 'not_found',
        ),
      ),
      (
        'ended with the account session',
        const ApiException(
          statusCode: 401,
          observedHttpStatus: 401,
          errorCode: 'unauthorized',
        ),
      ),
    ]) {
      test('without the kill switch, a server change asked for $asked and $end '
          'is notified once', () async {
        if (!Platform.isWindows) return;
        final api = _ExpiringSession()
          ..startResult = _serverChange('draining')
          ..pollResults = [_serverChange('blocked')];
        final (app, window) = await changeServer(
          api,
          openVpn: migration.MigrationOpenVpn()..appliedKillSwitch = false,
          connected: connected,
          killSwitch: false,
        );
        // Waiting for the server is no failure.
        expect(app.isWaitingForLocationChange, isTrue);
        expect(window.notifications, isEmpty);
        api.migrationPollFailure = error;
        await app.pollLocationMigrationNow();
        await pumpEventQueue();
        // Nothing connects any more, nor blocks.
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.isLocationMigrationActive, isFalse);
        expect(window.notifications, [unprotectedFailure]);

        app
          ..selectSection(AppSection.locations)
          ..selectSection(AppSection.connection);
        await pumpEventQueue();
        expect(window.notifications, [unprotectedFailure]);
      });
    }

    test('without the kill switch, a server change asked for $asked that '
        'cannot begin is notified', () async {
      if (!Platform.isWindows) return;
      final (app, window) = await changeServer(
        _UnreadableDevices()
          ..startError = const ApiException(
            statusCode: 503,
            errorCode: 'target_unavailable',
          ),
        openVpn: migration.MigrationOpenVpn()..appliedKillSwitch = false,
        connected: connected,
        killSwitch: false,
      );
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.isLocationMigrationActive, isFalse);
      expect(window.notifications, [unprotectedFailure]);
    });
  }

  /// The server is ready, but the account session ends under the connection
  /// that follows, seen by [source].
  Future<(AppController, _Window)> expireDuringConnection(
    String source, {
    migration.MigrationWireGuard? wireGuard,
    migration.MigrationOpenVpn? openVpn,
    bool killSwitch = true,
    void Function(AppController app)? onExpired,
  }) async {
    const expired = ApiException(
      statusCode: 401,
      observedHttpStatus: 401,
      errorCode: 'unauthorized',
    );
    final api = _ExpiringSession()
      ..startResult = _serverChange('draining')
      ..pollResults = [_serverChange('ready')];
    final (app, window) = await changeServer(
      api,
      wireGuard: wireGuard,
      openVpn: openVpn,
      killSwitch: killSwitch,
    );
    expect(app.isWaitingForLocationChange, isTrue);
    expect(window.notifications, isEmpty);
    api.device = const VpnDevice(
      deviceId: 'device-1',
      name: 'Windows',
      location: migration.frankfurt2,
      createdAt: null,
    );
    switch (source) {
      case 'the subscription':
        api.subscriptionFailure = expired;
      case 'the device list':
        api.devicesFailure = expired;
      default:
        api.profileFailure = expired;
    }
    var seen = false;
    app.addListener(() {
      if (seen || app.profile != null) return;
      seen = true;
      onExpired?.call(app);
    });
    await app.pollLocationMigrationNow();
    await pumpEventQueue(times: 200);
    expect(app.profile, isNull);
    return (app, window);
  }

  for (final source in ['the subscription', 'the device list', 'the profile']) {
    test('AUDIT8516-378 a session that expires during the connection that '
        'follows a server change is notified once, seen by $source', () async {
      if (!Platform.isWindows) return;
      final (app, window) = await expireDuringConnection(source);
      expect(app.vpnStatus, VpnStatus.blocked);
      const notified =
          'Connexion VPN impossible|Votre session a expiré. Connectez-vous de nouveau.\n'
          'Internet est bloqué par les protections du VPN.';
      expect(window.notifications, [notified]);

      app
        ..selectSection(AppSection.locations)
        ..selectSection(AppSection.connection);
      await app.disconnectVpn();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(window.notifications, [notified]);
    });
  }

  for (final fails in [false, true]) {
    test('AUDIT8516-378 a stop asked for as the session expires only reports '
        'its own failure (it fails: $fails)', () async {
      if (!Platform.isWindows) return;
      late Future<void> stop;
      final (app, window) = await expireDuringConnection(
        'the profile',
        openVpn: fails ? _RefusedStop() : null,
        onExpired: (app) => stop = app.disconnectVpn(),
      );
      await stop;
      await pumpEventQueue();
      expect(app.vpnStatus, fails ? VpnStatus.blocked : VpnStatus.disconnected);
      expect(window.notifications, [
        if (fails) 'VPN : trafic bloqué|Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.',
      ]);
    });
  }

  for (final signOut in [true, false]) {
    for (final fails in [false, true]) {
      test('AUDIT8516-388 ${signOut ? 'a sign-out' : 'a stop'} asked for while '
          'an expired connection settles only reports its own failure (it '
          'fails: $fails)', () async {
        if (!Platform.isWindows) return;
        Future<void>? asked;
        final (app, window) = await expireDuringConnection(
          'the profile',
          openVpn: fails ? _RefusedStop() : null,
          onExpired: (app) {
            // Once the connection has given way: what it left is being read.
            void ask() {
              if (asked != null || app.isConnectionCommandRunning) return;
              expect(app.isSettlingExpiredConnection, isTrue);
              asked = signOut ? app.signOut() : app.disconnectVpn();
            }

            app.addListener(ask);
          },
        );
        await asked;
        await pumpEventQueue();
        expect(asked, isNotNull);
        expect(
          app.vpnStatus,
          fails ? VpnStatus.blocked : VpnStatus.disconnected,
        );
        expect(window.notifications, [
          if (fails) 'VPN : trafic bloqué|Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.',
        ]);
      });
    }
  }

  // The tunnel then the protection, of each engine in turn.
  for (var read = 1; read <= 4; read++) {
    test('AUDIT8516-388 a stop asked for during read $read of the state that '
        'an expired connection left stays silent', () async {
      if (!Platform.isWindows) return;
      final reads = _Reads();
      Future<void>? stop;
      final (app, window) = await expireDuringConnection(
        'the profile',
        wireGuard: _ReadWireGuard(reads),
        openVpn: _ReadOpenVpn(reads),
        onExpired: (app) {
          var asked = 0;
          reads.asked = () {
            if (app.isConnectionCommandRunning || ++asked != read) return;
            expect(app.isSettlingExpiredConnection, isTrue);
            stop = app.disconnectVpn();
          };
        },
      );
      expect(stop, isNotNull);
      await stop;
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(window.notifications, isEmpty);
    });
  }

  test('AUDIT8516-388 a sign-out asked for as the session expires stays '
      'silent', () async {
    if (!Platform.isWindows) return;
    late Future<void> signOut;
    final (app, window) = await expireDuringConnection(
      'the profile',
      onExpired: (app) => signOut = app.signOut(),
    );
    await signOut;
    await pumpEventQueue();
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(window.notifications, isEmpty);
  });

  for (final automatic in [true, false]) {
    testWidgets('AUDIT8516-378 a session found expired by '
        '${automatic ? 'the automatic recovery' : 'a new attempt'} of a lost '
        'tunnel is notified as such', (tester) async {
      if (!Platform.isWindows) return;
      mockTray();
      final api = _ExpiringSession();
      final app =
          AppController(
              api: api,
              store: _Store(),
              window: fixtures.ProbeWindow(),
              wireguard: _MissingResume()
                ..failConnect = true
                ..protectionActive = true,
              openVpn: fixtures.ProbeOpenVpn(),
              updates: _NoUpdates(),
            )
            ..language = AppLanguage.french
            ..windowsNotificationsEnabled = true
            ..isInitialized = true
            ..profile = fixtures.account
            ..locations = const [fixtures.source]
            ..selectedLocation = fixtures.source
            ..isLoadingLocations = false
            ..automaticReconnectEnabled = automatic
            ..activeProtocol = VpnProtocol.wireGuard
            ..vpnStatus = VpnStatus.connected;
      final window = _Window();
      final tray = TrayController(app, window: window);
      addTearDown(app.dispose);
      addTearDown(tray.dispose);
      await tray.initialize();
      api.subscriptionFailure = const ApiException(
        statusCode: 401,
        observedHttpStatus: 401,
        errorCode: 'unauthorized',
      );
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      if (!automatic) unawaited(app.retryConnection());
      for (var second = 0; second < 60; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.profile, isNull);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(window.notifications, hasLength(2));
      expect(window.notifications.first, startsWith('VPN déconnecté|'));
      expect(
        window.notifications.last,
        'Connexion VPN impossible|Votre session a expiré. Connectez-vous de nouveau.\n'
        'Internet est bloqué par les protections du VPN.',
      );
    });
  }

  test('AUDIT8516-378 without the kill switch, the failed connection is '
      'reported as before', () async {
    if (!Platform.isWindows) return;
    final (app, window) = await expireDuringConnection(
      'the profile',
      openVpn: migration.MigrationOpenVpn()..appliedKillSwitch = false,
      killSwitch: false,
    );
    expect(app.vpnStatus, isNot(VpnStatus.blocked));
    expect(window.notifications.last, unprotectedFailure);
    expect(
      window.notifications.where((text) => text == unprotectedFailure),
      hasLength(1),
    );
  });

  test('AUDIT8516-202 a session that expires with nothing to bring back, or '
      'that the user ends, stays silent', () async {
    if (!Platform.isWindows) return;
    const expired = ApiException(
      statusCode: 401,
      observedHttpStatus: 401,
      errorCode: 'unauthorized',
    );
    // The change was given up before: its failure was already notified.
    final refused = _ExpiringSession()
      ..startResult = _serverChange('draining')
      ..pollResults = [_serverChange('blocked')];
    final (app, window) = await changeServer(refused);
    await app.pollLocationMigrationNow();
    await pumpEventQueue();
    expect(window.notifications, [blockedFailure]);
    refused.devicesFailure = expired;
    await app.refreshDevices();
    await pumpEventQueue();
    expect(app.profile, isNull);
    expect(window.notifications, [blockedFailure]);

    final (signedOut, silent) = await changeServer(
      _ExpiringSession()..startResult = _serverChange('draining'),
      store: _SignOutStore(),
    );
    expect(signedOut.isWaitingForLocationChange, isTrue);
    await signedOut.signOut();
    await pumpEventQueue();
    expect(signedOut.profile, isNull, reason: signedOut.errorMessage);
    expect(silent.notifications, isEmpty);
  });

  test('AUDIT8516-202 a tunnel that a failed server change left running still '
      'reports its own drop', () async {
    if (!Platform.isWindows) return;
    final openVpn = _RefusedSuspension();
    final (app, window) = await changeServer(
      migration.MigrationApi(),
      openVpn: openVpn,
    );
    expect(app.vpnStatus, VpnStatus.connected);
    window.notifications.clear();
    openVpn.connected = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    await pumpEventQueue();
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(window.notifications, hasLength(1));
    expect(window.notifications.single, startsWith('VPN déconnecté|'));
  });
}
