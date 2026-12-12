// SPDX-License-Identifier: MPL-2.0
// The notification-area icon shows the VPN state, a failed connection that
// leaves Internet blocked is notified, and a voluntary sign-out is never
// presented as an unexpected interruption.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _Window extends WindowBridge {
  final notifications = <String>[];
  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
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

  @override
  bool get isSigningOut => signingOut;
  @override
  bool get isSigningIn => signingIn;
  @override
  bool get isStoppingVpn => stopping;

  void changed() => notifyListeners();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late List<String> badges;
  late List<List<Map<Object?, Object?>>> menus;

  Future<(_TrayApp, _Window, TrayController)> start(
    WidgetTester tester, {
    bool signedIn = true,
  }) async {
    badges = [];
    menus = [];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        final arguments = call.arguments as Map<Object?, Object?>?;
        if (call.method == 'setIconBadge') {
          badges.add(arguments!['badge']! as String);
        }
        if (call.method == 'setContextMenu') {
          final menu = arguments!['menu']! as Map<Object?, Object?>;
          menus.add([
            for (final item in menu['items']! as List<Object?>)
              item! as Map<Object?, Object?>,
          ]);
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final app = _TrayApp(signedIn: signedIn);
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

  testWidgets('a failed connection that keeps Internet blocked is notified', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'Connexion VPN impossible|'
          'Internet est bloqué par les protections du VPN.',
    ]);
  });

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
}
