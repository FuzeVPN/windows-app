// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'native_protection_status_fixture.dart';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/traffic_statistics.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

const location = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const profile = UserProfile(
  userId: 'user-1',
  email: 'test@example.invalid',
  firstName: 'Test',
  emailVerified: true,
);
// Another node, which only a location migration moves the device to.
const otherLocation = Location(
  id: 'paris-01',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris 1',
  supportedProtocols: {VpnProtocol.openVpn},
);
const device = VpnDevice(
  deviceId: 'device-1',
  name: 'FuzeVPN — Windows',
  location: location,
  createdAt: null,
);

Future<void> pumpNativeRecovery(WidgetTester tester) async {
  for (var attempt = 0; attempt < 10; attempt++) {
    await tester.pump(const Duration(milliseconds: 200));
  }
}

// The fingerprint the client keeps of a CSR: never the CSR itself.
String _sha256(String csrPem) => sha256.convert(utf8.encode(csrPem)).toString();

// Runs a command while fake time passes, so that a regression waiting on a
// native recovery fails the expectations that follow instead of hanging.
Future<void> runCommand(WidgetTester tester, Future<void> command) async {
  var done = false;
  unawaited(command.whenComplete(() => done = true));
  for (var tick = 0; tick < 60 && !done; tick++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
}

/// Every command and automatic attempt ends in a state the next command can
/// begin from, with no uncaught error: checked at every notification that
/// finds no command running, so that a wedge fails the test that produced
/// it rather than a later one.
class _RestingGuard {
  _RestingGuard(this.controller) {
    controller.addListener(_check);
  }

  final AppController controller;
  final violations = <VpnStatus>[];
  static const _resting = {
    VpnStatus.disconnected,
    VpnStatus.connected,
    VpnStatus.blocked,
    VpnStatus.error,
  };

  void _check() {
    if (!controller.isConnectionBusy &&
        !_resting.contains(controller.vpnStatus)) {
      violations.add(controller.vpnStatus);
    }
  }

  /// Nothing runs, the state rests and nothing was thrown: Connect,
  /// Disconnect and Retry can all begin from here.
  void expectResting(WidgetTester tester) {
    expect(tester.takeException(), isNull);
    expect(violations, isEmpty);
    expect(controller.isConnectionBusy, isFalse);
    expect(_resting, contains(controller.vpnStatus));
  }
}

void main() {
  testWidgets(
    'regroupe les événements réseau et reconnecte WireGuard une fois',
    (tester) async {
      final clock = _Clock();
      final window = _ConnectivityWindow();
      final wireGuard = _RecoveryWireGuard()..connected = true;
      final openVpn = _RecoveryOpenVpn();
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: 'wireguard'),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: window,
        now: clock.call,
      );
      await controller.initialize();
      expect(controller.activeProtocol, VpnProtocol.wireGuard);
      clock.advance(const Duration(seconds: 11));

      // A hint is no evidence against a tunnel the runtime reports up: a
      // healthy tunnel is never torn down and rebuilt for it.
      for (var event = 0; event < 3; event++) {
        await window.emit(WindowsConnectivityEvent.networkAvailable);
      }
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(wireGuard.connectCalls, 0);
      expect(controller.vpnStatus, VpnStatus.connected);

      // The runtime reports the tunnel down before the health monitor has
      // confirmed it: the hints then reconnect it, once.
      wireGuard.connected = false;
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();

      expect(wireGuard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.wireGuard);
      controller.dispose();
    },
  );

  testWidgets(
    'a cached reconnect retains its warning until exclusions recover',
    (tester) async {
      final clock = _Clock();
      final window = _ConnectivityWindow();
      final wireGuard = _RecoveryWireGuard()..connected = true;
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: 'wireguard'),
        wireguard: wireGuard,
        openVpn: _RecoveryOpenVpn(),
        window: window,
        now: clock.call,
      );
      await controller.initialize();
      controller.splitTunnel = SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedApps: [SplitTunnelApp.tryParse(r'C:\Apps\game.exe')!],
      );
      clock.advance(const Duration(seconds: 11));
      wireGuard
        ..connected = false
        ..splitTunnelAppsUnavailable = true
        ..appsState = 'partial';
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(wireGuard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.errorMessage, isNull);
      expect(controller.splitTunnelNotice, isNotNull);
      wireGuard.appsState = 'applied';
      await controller.checkTunnelHealthNow();
      expect(controller.splitTunnelNotice, isNull);
      wireGuard.appsState = 'unavailable';
      await controller.checkTunnelHealthNow();
      expect(controller.splitTunnelNotice, isNotNull);
      controller.dispose();
    },
  );

  group('AUDIT8516-237 blocked IPv6 ranges notice', () {
    final includedIpv6 = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      mode: SplitTunnelMode.include,
      includedRanges: [SplitTunnelRange.tryParse('2606:4700::/32')!],
    );
    const dualStackLocation = Location(
      id: 'frankfurt-01',
      city: 'Frankfurt',
      countryCode: 'DE',
      displayName: 'Frankfurt 1',
      supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
      supportedIpFamilies: {IpFamily.ipv4, IpFamily.ipv6},
    );
    AppController controllerFor(
      _RecoveryWireGuard wireGuard, {
      _RecoveryOpenVpn? openVpn,
      _RecoveryApi? api,
      SplitTunnelSettings? settings,
    }) {
      return AppController(
        api: api ?? _RecoveryApi(),
        store: _RecoveryStore(
          protocol: openVpn == null ? 'wireguard' : 'openvpn',
        )..splitTunnelSetting = settings ?? includedIpv6,
        wireguard: wireGuard,
        openVpn: openVpn ?? _RecoveryOpenVpn(),
        window: _ConnectivityWindow(),
        now: _Clock().call,
      );
    }

    for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
      testWidgets('a ${protocol.name} tunnel found running on a location '
          'without IPv6 keeps it', (tester) async {
        final direct = protocol == VpnProtocol.wireGuard;
        final controller = controllerFor(
          _RecoveryWireGuard()..connected = direct,
          openVpn: direct
              ? null
              : (_RecoveryOpenVpn()
                  ..available = true
                  ..connected = true),
        );
        await controller.initialize();
        await tester.pump();
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.activeProtocol, protocol);
        final notice = controller.splitTunnelNotice;
        controller.dispose();
        expect(notice, splitTunnelRangesUnroutedMessage);
      });
    }

    testWidgets('nothing is claimed when the location carries IPv6 or no '
        'IPv6 range is included', (tester) async {
      final dualStack = controllerFor(
        _RecoveryWireGuard()..connected = true,
        api: _RecoveryApi()
          ..deviceLocation = dualStackLocation
          ..catalogue = const [dualStackLocation],
      );
      await dualStack.initialize();
      expect(dualStack.vpnStatus, VpnStatus.connected);
      expect(dualStack.splitTunnelNotice, isNull);
      dualStack.dispose();

      final ipv4Ranges = controllerFor(
        _RecoveryWireGuard()..connected = true,
        settings: includedIpv6.copyWith(
          includedRanges: [SplitTunnelRange.tryParse('198.51.100.0/24')!],
        ),
      );
      await ipv4Ranges.initialize();
      expect(ipv4Ranges.vpnStatus, VpnStatus.connected);
      expect(ipv4Ranges.splitTunnelNotice, isNull);
      ipv4Ranges.dispose();
    });

    testWidgets('a connection whose reply was lost keeps it', (tester) async {
      final wireGuard = _RecoveryWireGuard()..loseConnectReply = true;
      final controller = controllerFor(
        wireGuard,
        // Not derived from the location: the activation tells it.
        api: _RecoveryApi()..catalogue = const [dualStackLocation],
      );
      await controller.initialize();
      final connecting = controller.quickConnect();
      await tester.pump(const Duration(seconds: 1));
      await connecting;
      expect(wireGuard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      final notice = controller.splitTunnelNotice;
      controller.dispose();
      expect(notice, splitTunnelRangesUnroutedMessage);
    });

    for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
      // The location alone claims nothing here, then the wrong thing.
      for (final (location, ranges, expected) in const [
        (dualStackLocation, ['2606:4700::/32'], splitTunnelRangesUnroutedMessage),
        (null, <String>[], null),
      ]) {
        testWidgets('the state of a ${protocol.name} tunnel found running '
            'settles it (${ranges.length} blocked)', (tester) async {
          final direct = protocol == VpnProtocol.wireGuard;
          final wireGuard = _RecoveryWireGuard()
            ..connected = direct
            ..protectionActive = direct
            ..unroutedRangesInStatus = ranges;
          final openVpn = direct
              ? null
              : (_RecoveryOpenVpn()
                  ..available = true
                  ..connected = true
                  ..protectionActive = true
                  ..unroutedRangesInStatus = ranges);
          final api = _RecoveryApi();
          if (location != null) {
            api
              ..deviceLocation = location
              ..catalogue = [location];
          }
          final controller = controllerFor(
            wireGuard,
            openVpn: openVpn,
            api: api,
          );
          await controller.initialize();
          await tester.pump();
          expect(controller.vpnStatus, VpnStatus.connected);
          expect(controller.activeProtocol, protocol);
          final notice = controller.splitTunnelNotice;
          controller.dispose();
          expect(notice, expected);
        });
      }
    }

    testWidgets('the state settles it for a connection whose reply was lost, '
        'and never for the tunnel of another account', (tester) async {
      for (final foreign in [false, true]) {
        final wireGuard = _RecoveryWireGuard()
          ..loseConnectReply = true
          // The activation has no IPv6, but every listed range has a route.
          ..unroutedRangesInStatus = const [];
        final controller = controllerFor(wireGuard);
        await controller.initialize();
        final connecting = controller.quickConnect();
        await tester.pump(const Duration(seconds: 1));
        await connecting;
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
        if (foreign) {
          // Of the list of that account.
          wireGuard
            ..ownedByAnotherUser = true
            ..unroutedRangesInStatus = const ['2606:4700::/32'];
        }
        var notified = 0;
        controller.addListener(() => notified++);
        await controller.checkTunnelHealthNow();
        expect(controller.runtimeOwnedByAnotherUser, foreign);
        expect(controller.splitTunnelNotice, isNull);
        expect(notified, greaterThan(0));

        // The next connection answers for itself.
        if (!foreign) {
          wireGuard
            ..loseConnectReply = false
            ..unroutedSplitTunnelRanges = const ['2606:4700::/32'];
          await controller.disconnectVpn();
          await controller.quickConnect();
          expect(
            controller.splitTunnelNotice,
            splitTunnelRangesUnroutedMessage,
          );
        }
        controller.dispose();
      }
    });

    testWidgets('the engine reply prevails over what the location says', (
      tester,
    ) async {
      final wireGuard = _RecoveryWireGuard();
      final controller = controllerFor(wireGuard);
      await controller.initialize();
      wireGuard.unroutedSplitTunnelRanges = const [];
      await controller.quickConnect();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.splitTunnelNotice, isNull);
      controller.dispose();
    });
  });

  testWidgets(
    'reprend OpenVPN après la sortie de veille sans changer de protocole',
    (tester) async {
      final clock = _Clock();
      final window = _ConnectivityWindow();
      final wireGuard = _RecoveryWireGuard();
      final openVpn = _RecoveryOpenVpn()
        ..available = true
        ..connected = true;
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: 'openvpn'),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: window,
        now: clock.call,
      );
      await controller.initialize();
      expect(controller.activeProtocol, VpnProtocol.openVpn);
      clock.advance(const Duration(seconds: 11));

      await window.emit(WindowsConnectivityEvent.systemResumed);
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();

      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.openVpn);
      controller.dispose();
    },
  );

  testWidgets('AUDIT8516-155 un PC retiré du compte n’est pas réinscrit par la '
      'reconnexion automatique OpenVPN', (tester) async {
    final clock = _Clock();
    final window = _ConnectivityWindow();
    final api = _RecoveryApi()
      ..createFailure = const ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: 'device_identity_revoked',
      );
    final wireGuard = _RecoveryWireGuard();
    final openVpn = _RecoveryOpenVpn()
      ..available = true
      ..connected = true;
    final controller = AppController(
      api: api,
      store: _RecoveryStore(protocol: 'openvpn', killSwitch: false),
      wireguard: wireGuard,
      openVpn: openVpn,
      window: window,
      now: clock.call,
    );
    await controller.initialize();
    expect(controller.activeProtocol, VpnProtocol.openVpn);
    clock.advance(const Duration(seconds: 11));

    openVpn.connected = false;
    await window.emit(WindowsConnectivityEvent.networkAvailable);
    await tester.pump(const Duration(seconds: 3));
    await tester.pump(const Duration(minutes: 5));
    expect(api.createCalls, 1);
    expect(api.registerCalls, 0);
    expect(wireGuard.recreations, 0);
    expect(openVpn.deleteProfileCalls, 0);
    expect(
      controller.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.deviceRemoved,
    );
    controller.dispose();
  });

  group('AUDIT8516-328 fin de la veille moderne', () {
    Future<(AppController, _ConnectivityWindow, _Clock)> start(
      _RecoveryWireGuard wireGuard,
      _RecoveryOpenVpn openVpn,
      String protocol,
    ) async {
      final clock = _Clock();
      final window = _ConnectivityWindow();
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: protocol),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: window,
        now: clock.call,
      );
      await controller.initialize();
      clock.advance(const Duration(seconds: 13));
      return (controller, window, clock);
    }

    Future<void> pumpSeconds(WidgetTester tester, int seconds) async {
      for (var second = 0; second < seconds; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
    }

    testWidgets('un tunnel qui reçoit encore n’est jamais coupé', (
      tester,
    ) async {
      final openVpn = _RecoveryOpenVpn()
        ..available = true
        ..connected = true
        ..received = 1000;
      final (controller, window, _) = await start(
        _RecoveryWireGuard(),
        openVpn,
        'openvpn',
      );
      unawaited(window.emit(WindowsConnectivityEvent.standbyEnded));
      await pumpSeconds(tester, 8);
      openVpn.received = 1100; // The server's keepalive.
      await pumpSeconds(tester, 30);

      expect(openVpn.importCalls + openVpn.reconnectCalls, 0);
      expect(openVpn.prepareCalls, 0);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });

    testWidgets('un tunnel qui ne reçoit plus rien reprend une fois', (
      tester,
    ) async {
      final openVpn = _RecoveryOpenVpn()
        ..available = true
        ..connected = true
        ..received = 1000;
      final (controller, window, _) = await start(
        _RecoveryWireGuard(),
        openVpn,
        'openvpn',
      );
      // Windows announces one wake-up with two messages.
      unawaited(window.emit(WindowsConnectivityEvent.standbyEnded));
      await tester.pump(const Duration(milliseconds: 300));
      unawaited(window.emit(WindowsConnectivityEvent.standbyEnded));
      await pumpSeconds(tester, 5);
      expect(openVpn.importCalls + openVpn.reconnectCalls, 0);
      await pumpSeconds(tester, 40);

      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.openVpn);
      controller.dispose();
    });

    testWidgets('WireGuard, qui se rétablit seul, n’est pas relancé', (
      tester,
    ) async {
      final wireGuard = _RecoveryWireGuard()..connected = true;
      final (controller, window, _) = await start(
        wireGuard,
        _RecoveryOpenVpn(),
        'wireguard',
      );
      unawaited(window.emit(WindowsConnectivityEvent.standbyEnded));
      await pumpSeconds(tester, 40);

      expect(wireGuard.connectCalls, 0);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });

    testWidgets('une déconnexion demandée pendant la vérification est gardée', (
      tester,
    ) async {
      final openVpn = _RecoveryOpenVpn()
        ..available = true
        ..connected = true;
      final (controller, window, _) = await start(
        _RecoveryWireGuard(),
        openVpn,
        'openvpn',
      );
      unawaited(window.emit(WindowsConnectivityEvent.standbyEnded));
      await pumpSeconds(tester, 3);
      await runCommand(tester, controller.disconnectVpn());
      expect(controller.vpnStatus, VpnStatus.disconnected);
      await pumpSeconds(tester, 40);

      expect(openVpn.importCalls + openVpn.reconnectCalls, 0);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      controller.dispose();
    });

    testWidgets('un kill switch retenu retrouve ses essais', (tester) async {
      final openVpn = _RecoveryOpenVpn()
        ..available = true
        ..connected = true
        ..protectionActive = true
        ..failConnect = true;
      final (controller, window, clock) = await start(
        _RecoveryWireGuard(),
        openVpn,
        'openvpn',
      );
      await window.emit(WindowsConnectivityEvent.systemResumed);
      for (var second = 0; second < 300; second++) {
        clock.advance(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      expect(controller.vpnStatus, VpnStatus.blocked);
      // Every restart that network changes may bring is used up too.
      for (var restart = 0; restart < 6; restart++) {
        await window.emit(WindowsConnectivityEvent.networkAvailable);
        for (var second = 0; second < 200; second++) {
          clock.advance(const Duration(seconds: 1));
          await tester.pump(const Duration(seconds: 1));
        }
      }
      openVpn.failConnect = false;
      expect(controller.vpnStatus, VpnStatus.blocked);

      await window.emit(WindowsConnectivityEvent.standbyEnded);
      await pumpSeconds(tester, 5);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });
  });

  testWidgets('ne reconnecte pas lorsque la préférence est désactivée', (
    tester,
  ) async {
    final clock = _Clock();
    final window = _ConnectivityWindow();
    final wireGuard = _RecoveryWireGuard()..connected = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard', automaticReconnect: false),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: window,
      now: clock.call,
    );
    await controller.initialize();
    clock.advance(const Duration(seconds: 11));
    await window.emit(WindowsConnectivityEvent.networkAvailable);
    await tester.pump(const Duration(seconds: 4));

    expect(wireGuard.connectCalls, 0);
    controller.dispose();
  });

  testWidgets('conserve le kill switch après une reconnexion WireGuard ratée', (
    tester,
  ) async {
    final clock = _Clock();
    final window = _ConnectivityWindow();
    final wireGuard = _RecoveryWireGuard()
      ..connected = true
      ..protectionActive = true
      ..failConnect = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: window,
      now: clock.call,
    );
    await controller.initialize();
    clock.advance(const Duration(seconds: 11));

    // Only a tunnel the runtime reports down is reconnected on a hint.
    wireGuard.connected = false;
    await window.emit(WindowsConnectivityEvent.networkAvailable);
    await tester.pump(const Duration(seconds: 3));
    await pumpNativeRecovery(tester);

    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.activeProtocol, isNull);
    expect(controller.requiresExplicitDisconnect, isTrue);
    expect(wireGuard.protectionActive, isTrue);
    expect(wireGuard.disconnectCalls, 0);

    wireGuard.failConnect = false;
    await window.emit(WindowsConnectivityEvent.networkAvailable);
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.activeProtocol, VpnProtocol.wireGuard);
    expect(wireGuard.disconnectCalls, 0);

    await controller.disconnectVpn();
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(wireGuard.protectionActive, isFalse);
    expect(wireGuard.disconnectCalls, 1);
    controller.dispose();
  });

  testWidgets('conserve le kill switch après une reconnexion OpenVPN ratée', (
    tester,
  ) async {
    final clock = _Clock();
    final window = _ConnectivityWindow();
    final openVpn = _RecoveryOpenVpn()
      ..available = true
      ..connected = true
      ..protectionActive = true
      ..failConnect = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'openvpn'),
      wireguard: _RecoveryWireGuard(),
      openVpn: openVpn,
      window: window,
      now: clock.call,
    );
    await controller.initialize();
    clock.advance(const Duration(seconds: 11));

    await window.emit(WindowsConnectivityEvent.systemResumed);
    await tester.pump(const Duration(seconds: 2));
    await pumpNativeRecovery(tester);

    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.activeProtocol, isNull);
    expect(openVpn.protectionActive, isTrue);
    expect(openVpn.disconnectCalls, 0);
    controller.dispose();
  });

  for (final protocol in ['wireguard', 'openvpn']) {
    Future<
      (
        AppController,
        _ConnectivityWindow,
        _Clock,
        _RecoveryWireGuard,
        _RecoveryOpenVpn,
      )
    >
    connected() async {
      final clock = _Clock();
      final window = _ConnectivityWindow();
      final wireGuard = _RecoveryWireGuard()
        ..connected = protocol == 'wireguard'
        ..protectionActive = protocol == 'wireguard';
      final openVpn = _RecoveryOpenVpn()
        ..available = true
        ..connected = protocol == 'openvpn'
        ..protectionActive = protocol == 'openvpn';
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: protocol),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: window,
        now: clock.call,
      );
      await controller.initialize();
      expect(controller.vpnStatus, VpnStatus.connected);
      clock.advance(const Duration(seconds: 11));
      return (controller, window, clock, wireGuard, openVpn);
    }

    Future<void> elapse(WidgetTester tester, _Clock clock, int seconds) async {
      for (var second = 0; second < seconds; second++) {
        clock.advance(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      await pumpNativeRecovery(tester);
    }

    testWidgets('AUDIT151-72 le retour de la personne après le réveil ne coupe '
        'pas un tunnel $protocol sain', (tester) async {
      final (controller, window, clock, wireGuard, openVpn) = await connected();
      int restarts() => wireGuard.connectCalls + openVpn.importCalls;

      // Windows wakes up by itself, then someone sits down 20 minutes later.
      await window.emit(WindowsConnectivityEvent.systemResumed);
      await elapse(tester, clock, 5);
      expect(restarts(), 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      await elapse(tester, clock, 20 * 60);
      expect(restarts(), 1);
      await window.emit(WindowsConnectivityEvent.userResumed);
      await elapse(tester, clock, 30);
      expect(restarts(), 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });

    testWidgets('AUDIT151-72 les deux signaux d’un même réveil ne relancent '
        'le tunnel $protocol qu’une fois', (tester) async {
      final (controller, window, clock, wireGuard, openVpn) = await connected();
      await window.emit(WindowsConnectivityEvent.systemResumed);
      await window.emit(WindowsConnectivityEvent.userResumed);
      await elapse(tester, clock, 30);
      expect(wireGuard.connectCalls + openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });

    testWidgets('AUDIT151-72 le retour de la personne relance un tunnel '
        '$protocol tombé', (tester) async {
      final (controller, window, clock, wireGuard, openVpn) = await connected();
      wireGuard.connected = false;
      openVpn.connected = false;
      await window.emit(WindowsConnectivityEvent.userResumed);
      await elapse(tester, clock, 3);
      expect(wireGuard.connectCalls + openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });
  }

  testWidgets('restaure au démarrage un kill switch sans tunnel', (
    tester,
  ) async {
    final openVpn = _RecoveryOpenVpn()
      ..available = true
      ..cacheAvailable = false
      ..protectionActive = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'openvpn'),
      wireguard: _RecoveryWireGuard(),
      openVpn: openVpn,
      window: _ConnectivityWindow(),
    );

    await controller.initialize();

    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.requiresExplicitDisconnect, isTrue);
    await controller.disconnectVpn();
    expect(openVpn.disconnectCalls, 1);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    controller.dispose();
  });

  // Another account's interrupted attempt left its block: this account armed
  // no kill switch, but nothing passes unless its own attempt is prepared.
  testWidgets('AUDIT8516-261 prépare la tentative sous un blocage laissé en place', (
    tester,
  ) async {
    final trace = <String>[];
    final wireGuard = _RecoveryWireGuard(trace: trace);
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard', killSwitch: false),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: _ConnectivityWindow(),
    );
    await controller.initialize();
    expect(controller.profile, isNotNull);

    // The service restarts with the block. This account knows of none yet, so
    // its first attempt prepares nothing and fails.
    wireGuard
      ..protectionActive = true
      ..failConnect = true;
    var connection = controller.quickConnect();
    await pumpNativeRecovery(tester);
    await connection;
    expect(trace, ['wireguard.connect']);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.canRetryConnection, isTrue);

    trace.clear();
    wireGuard.failConnect = false;
    connection = controller.retryConnection();
    await pumpNativeRecovery(tester);
    await connection;
    expect(trace, ['wireguard.prepare', 'wireguard.connect']);
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('un échec initial conserve le pré-blocage WFP', (tester) async {
    final wireGuard = _RecoveryWireGuard()..failConnect = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: _ConnectivityWindow(),
    );
    await controller.initialize();

    final connection = controller.quickConnect();
    await pumpNativeRecovery(tester);
    await connection;

    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.requiresExplicitDisconnect, isTrue);
    expect(wireGuard.protectionActive, isTrue);
    controller.dispose();
  });

  testWidgets('prépare WFP avant le premier appel API de connexion', (
    tester,
  ) async {
    final trace = <String>[];
    final wireGuard = _RecoveryWireGuard(trace: trace);
    final api = _RecoveryApi(trace: trace);
    final controller = AppController(
      api: api,
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(trace: trace),
      window: _ConnectivityWindow(),
    );
    await controller.initialize();
    trace.clear();

    await controller.quickConnect();

    expect(trace.indexOf('wireguard.prepare'), 0);
    expect(
      trace.indexOf('api.register'),
      greaterThan(trace.indexOf('wireguard.prepare')),
    );
    expect(
      trace.indexOf('wireguard.connect'),
      greaterThan(trace.indexOf('api.register')),
    );
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('un échec de préparation empêche API et moteur natif', (
    tester,
  ) async {
    final trace = <String>[];
    final wireGuard = _RecoveryWireGuard(trace: trace)..failPrepare = true;
    final api = _RecoveryApi(trace: trace);
    final controller = AppController(
      api: api,
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(trace: trace),
      window: _ConnectivityWindow(),
    );
    await controller.initialize();
    trace.clear();

    await controller.quickConnect();

    expect(trace, ['wireguard.prepare']);
    expect(api.registerCalls, 0);
    expect(wireGuard.connectCalls, 0);
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.requiresExplicitDisconnect, isFalse);
    controller.dispose();
  });

  testWidgets('prépare OpenVPN avant tout appel API de connexion', (
    tester,
  ) async {
    final trace = <String>[];
    final openVpn = _RecoveryOpenVpn(trace: trace)..available = true;
    final controller = AppController(
      api: _RecoveryApi(trace: trace),
      store: _RecoveryStore(protocol: 'openvpn'),
      wireguard: _RecoveryWireGuard(trace: trace),
      openVpn: openVpn,
      window: _ConnectivityWindow(),
    );
    await controller.initialize();
    trace.clear();

    await controller.quickConnect();

    expect(trace.first, 'openvpn.prepare');
    expect(
      trace.indexOf('api.devices'),
      greaterThan(trace.indexOf('openvpn.prepare')),
    );
    expect(
      trace.indexOf('openvpn.csr'),
      greaterThan(trace.indexOf('api.devices')),
    );
    expect(
      trace.indexOf('api.openvpn_profile'),
      greaterThan(trace.indexOf('openvpn.csr')),
    );
    expect(
      trace.indexOf('openvpn.connect'),
      greaterThan(trace.indexOf('api.openvpn_profile')),
    );
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('un échec OpenVPN initial conserve le pré-blocage WFP', (
    tester,
  ) async {
    final openVpn = _RecoveryOpenVpn()
      ..available = true
      ..failConnect = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'openvpn'),
      wireguard: _RecoveryWireGuard(),
      openVpn: openVpn,
      window: _ConnectivityWindow(),
    );
    await controller.initialize();

    final connection = controller.quickConnect();
    await pumpNativeRecovery(tester);
    await connection;

    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.requiresExplicitDisconnect, isTrue);
    expect(openVpn.protectionActive, isTrue);
    controller.dispose();
  });

  testWidgets('sans kill switch le contrôleur ne pose aucun pré-blocage', (
    tester,
  ) async {
    final wireGuard = _RecoveryWireGuard();
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard', killSwitch: false),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: _ConnectivityWindow(),
    );
    await controller.initialize();

    await controller.quickConnect();

    expect(wireGuard.prepareCalls, 0);
    expect(wireGuard.connectCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    controller.dispose();
  });

  testWidgets('reste bloqué si la déconnexion explicite échoue', (
    tester,
  ) async {
    final wireGuard = _RecoveryWireGuard()
      ..cacheAvailable = false
      ..protectionActive = true
      ..failDisconnect = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: _ConnectivityWindow(),
    );
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.blocked);

    final disconnect = controller.disconnectVpn();
    await pumpNativeRecovery(tester);
    await disconnect;

    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(wireGuard.protectionActive, isTrue);
    expect(controller.errorMessage, contains('kill switch bloque toujours'));
    expect(controller.requiresExplicitDisconnect, isTrue);
    controller.dispose();
  });

  testWidgets(
    'libère le propriétaire WFP natif si le protocole UI est obsolète',
    (tester) async {
      final wireGuard = _RecoveryWireGuard()
        ..connected = true
        ..protectionActive = true;
      final openVpn = _RecoveryOpenVpn()..available = true;
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: 'wireguard'),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: _ConnectivityWindow(),
      );
      await controller.initialize();
      expect(controller.activeProtocol, VpnProtocol.wireGuard);

      // Reproduce an interrupted cross-protocol preparation: native WFP has
      // already moved to OpenVPN while the UI still remembers WireGuard.
      wireGuard.protectionActive = false;
      openVpn.protectionActive = true;

      await controller.disconnectVpn();

      expect(wireGuard.disconnectCalls, 1);
      expect(openVpn.disconnectCalls, 1);
      expect(wireGuard.protectionActive, isFalse);
      expect(openVpn.protectionActive, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.requiresExplicitDisconnect, isFalse);
      controller.dispose();
    },
  );

  testWidgets('tente l’autre propriétaire WFP si son statut est indisponible', (
    tester,
  ) async {
    final wireGuard = _RecoveryWireGuard()
      ..connected = true
      ..protectionActive = true;
    final openVpn = _RecoveryOpenVpn()
      ..available = true
      ..protectionActive = true
      ..failProtectionReads = 1;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: openVpn,
      window: _ConnectivityWindow(),
    );
    await controller.initialize();

    await controller.disconnectVpn();

    expect(wireGuard.disconnectCalls, 1);
    expect(openVpn.disconnectCalls, 1);
    expect(openVpn.protectionActive, isFalse);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    controller.dispose();
  });

  testWidgets(
    'Automatique conserve le coupe-circuit après un échec WireGuard sans démarrer OpenVPN',
    (tester) async {
      final wireGuard = _RecoveryWireGuard()..failConnect = true;
      final openVpn = _RecoveryOpenVpn()..available = true;
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(protocol: 'auto'),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: _ConnectivityWindow(),
      );
      await controller.initialize();

      final connection = controller.quickConnect();
      await pumpNativeRecovery(tester);
      await connection;

      expect(wireGuard.disconnectCalls, 0);
      expect(wireGuard.prepareCalls, 1);
      expect(wireGuard.protectionActive, isTrue);
      expect(openVpn.prepareCalls, 0);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.activeProtocol, isNull);
      controller.dispose();
    },
  );

  test('renouvelle OpenVPN sous pré-blocage avant le CSR et l’API', () async {
    final trace = <String>[];
    final api = _RecoveryApi(trace: trace);
    final openVpn = _RecoveryOpenVpn(trace: trace)
      ..available = true
      ..connected = true
      ..protectionActive = true;
    final controller = AppController(
      api: api,
      store: _RecoveryStore(protocol: 'openvpn'),
      wireguard: _RecoveryWireGuard(trace: trace),
      openVpn: openVpn,
      window: _ConnectivityWindow(),
    );
    addTearDown(controller.dispose);
    await controller.initialize();
    trace.clear();

    await controller.renewOpenVpnProfile();

    expect(trace, [
      'openvpn.prepare',
      'openvpn.suspend',
      'openvpn.renew_csr',
      'api.openvpn_renew',
      'openvpn.connect',
    ]);
    expect(openVpn.disconnectCalls, 0);
    expect(openVpn.suspendCalls, 1);
    expect(controller.vpnStatus, VpnStatus.connected);
    expect(controller.activeProtocol, VpnProtocol.openVpn);
  });

  test('garde le pré-blocage si le renouvellement OpenVPN échoue', () async {
    final trace = <String>[];
    final api = _RecoveryApi(trace: trace)..failRenew = true;
    final openVpn = _RecoveryOpenVpn(trace: trace)
      ..available = true
      ..connected = true
      ..protectionActive = true;
    final controller = AppController(
      api: api,
      store: _RecoveryStore(protocol: 'openvpn'),
      wireguard: _RecoveryWireGuard(trace: trace),
      openVpn: openVpn,
      window: _ConnectivityWindow(),
    );
    addTearDown(controller.dispose);
    await controller.initialize();
    trace.clear();

    await controller.renewOpenVpnProfile();

    expect(
      trace,
      containsAllInOrder([
        'openvpn.prepare',
        'openvpn.suspend',
        'openvpn.renew_csr',
        'api.openvpn_renew',
      ]),
    );
    expect(openVpn.importCalls, 0);
    expect(openVpn.protectionActive, isTrue);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.requiresExplicitDisconnect, isTrue);
  });

  testWidgets(
    'reporte l’actualisation des adresses API jusqu’à la fin de la connexion',
    (tester) async {
      final clock = _Clock();
      final window = _ConnectivityWindow();
      final api = _RecoveryApi();
      final gate = Completer<void>();
      final wireGuard = _RecoveryWireGuard()..connectGate = gate;
      final controller = AppController(
        api: api,
        store: _RecoveryStore(protocol: 'wireguard'),
        wireguard: wireGuard,
        openVpn: _RecoveryOpenVpn(),
        window: window,
        now: clock.call,
      );
      await controller.initialize();
      expect(controller.isConnectionBusy, isFalse);

      // Idle: a connectivity hint still refreshes the cache at once.
      var expected = api.bootstrapInvalidations + 1;
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      expect(api.bootstrapInvalidations, expected);

      final connecting = controller.quickConnect();
      for (var turn = 0; turn < 20 && wireGuard.connectCalls == 0; turn++) {
        await tester.pump();
      }
      expect(wireGuard.connectCalls, 1);
      expect(controller.isConnectionBusy, isTrue);

      // The adapter coming up fires hints while the native connect still
      // holds the privileged worker: a forced resolution would queue there.
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      await window.emit(WindowsConnectivityEvent.networkAvailable);
      expect(api.bootstrapInvalidations, expected);

      gate.complete();
      await connecting;
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.isConnectionBusy, isFalse);
      expect(api.bootstrapInvalidations, ++expected);
      controller.dispose();
    },
  );

  testWidgets('confirme deux fois une interruption avant de changer l’état', (
    tester,
  ) async {
    final window = _ConnectivityWindow();
    final wireGuard = _RecoveryWireGuard()..connected = true;
    final controller = AppController(
      api: _RecoveryApi(),
      store: _RecoveryStore(protocol: 'wireguard'),
      wireguard: wireGuard,
      openVpn: _RecoveryOpenVpn(),
      window: window,
    );
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.connected);

    wireGuard.connected = false;
    await tester.pump(const Duration(seconds: 4));
    expect(controller.vpnStatus, VpnStatus.connected);
    await tester.pump(const Duration(seconds: 4));
    await tester.pump();

    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.activeProtocol, isNull);
    expect(controller.errorMessage, contains('interrompue'));
    controller.dispose();
  });

  group('certificat OpenVPN à renouveler', () {
    Future<AppController> connectOpenVpn(
      _Clock clock,
      _RecoveryApi api,
      _RecoveryOpenVpn openVpn, {
      required bool killSwitch,
      _ConnectivityWindow? window,
      _RecoveryStore? store,
    }) async {
      openVpn.server = api;
      final controller = AppController(
        api: api,
        store:
            store ??
            _RecoveryStore(protocol: 'openvpn', killSwitch: killSwitch),
        wireguard: _RecoveryWireGuard(),
        openVpn: openVpn..available = true,
        window: window ?? _ConnectivityWindow(),
        now: clock.call,
      );
      await controller.initialize();
      await controller.quickConnect();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.openVpn);
      return controller;
    }

    List<String> openVpnTrace(String event) => DiagnosticLog.recentLines
        .where((line) => line.contains(' area=openvpn event=$event '))
        .toList();

    String mode(bool killSwitch) =>
        'kill switch ${killSwitch ? 'actif' : 'inactif'}';

    for (final killSwitch in [true, false]) {
      testWidgets('après une coupure, la reconnexion automatique renouvelle un '
          'certificat expiré sans création ni rejeu du cache natif '
          '(${mode(killSwitch)})', (tester) async {
        final clock = _Clock();
        final trace = <String>[];
        final api = _RecoveryApi(trace: trace, clock: clock)
          ..storedNotAfter = clock.value.add(const Duration(days: 20));
        final openVpn = _RecoveryOpenVpn(trace: trace);
        final controller = await connectOpenVpn(
          clock,
          api,
          openVpn,
          killSwitch: killSwitch,
        );
        final guard = _RestingGuard(controller);
        final creates = api.createCalls;
        final statuses = <VpnStatus>[];
        controller.addListener(() => statuses.add(controller.vpnStatus));

        // The PC slept past the expiry; the server then dropped the tunnel.
        clock.advance(const Duration(days: 21));
        openVpn.connected = false;
        trace.clear();
        for (var second = 0; second < 20; second++) {
          await tester.pump(const Duration(seconds: 1));
        }
        await pumpNativeRecovery(tester);

        // Neither the broker's expired copy nor a creation the server would
        // count and refuse: the known expiry renews directly.
        guard.expectResting(tester);
        expect(openVpn.reconnectCalls, 0);
        expect(api.createCalls, creates);
        expect(
          trace,
          containsAllInOrder([
            'openvpn.renew_csr',
            'api.openvpn_renew',
            'openvpn.connect',
          ]),
        );
        expect(api.countedRenewals, 1);
        expect(openVpn.importedNotAfter.last, api.renewedNotAfter);
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.errorMessage, isNull);
        expect(openVpn.disconnectCalls, 0);
        if (killSwitch) {
          // The protection was never released meanwhile.
          expect(statuses, contains(VpnStatus.blocked));
          expect(statuses, isNot(contains(VpnStatus.disconnected)));
          expect(openVpn.protectionActive, isTrue);
        }
        expect(
          openVpnTrace('started').last,
          contains('code=certificate_expired stage=certificate_renewal'),
        );
        controller.dispose();
      });

      testWidgets('AUDIT8516-155 la reconnexion automatique qui apprend le '
          'retrait du PC ne l’inscrit pas de nouveau (${mode(killSwitch)})', (
        tester,
      ) async {
        final clock = _Clock();
        final api = _RecoveryApi(clock: clock)
          ..storedNotAfter = clock.value.add(const Duration(days: 20));
        final openVpn = _RecoveryOpenVpn();
        final controller = await connectOpenVpn(
          clock,
          api,
          openVpn,
          killSwitch: killSwitch,
        );
        final guard = _RestingGuard(controller);
        clock.advance(const Duration(days: 21));
        api
          ..removed = true
          ..storedCsr = null
          ..storedNotAfter = clock.value.add(const Duration(days: 60));
        openVpn.connected = false;
        for (var second = 0; second < 120; second++) {
          await tester.pump(const Duration(seconds: 1));
        }
        await pumpNativeRecovery(tester);

        guard.expectResting(tester);
        expect(api.registerCalls, 0);
        expect(controller.currentDeviceId, isNull);
        expect(controller.removedDeviceNotice, isNotNull);
        expect(
          controller.vpnStatus,
          killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
        );
        expect(
          controller.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.deviceRemoved,
        );
        expect(openVpn.protectionActive, killSwitch);
        expect(openVpn.disconnectCalls, 0);

        // The person's own request adds this PC again.
        await (killSwitch
            ? controller.retryConnection()
            : controller.quickConnect());
        expect(api.registerCalls, 1);
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.removedDeviceNotice, isNull);
        controller.dispose();
      });

      testWidgets(
        'un événement réseau reconnecte par un renouvellement un certificat '
        'qui expire dans les 14 jours (${mode(killSwitch)})',
        (tester) async {
          final clock = _Clock();
          final window = _ConnectivityWindow();
          final api = _RecoveryApi(clock: clock)
            ..storedNotAfter = clock.value.add(const Duration(days: 30));
          final openVpn = _RecoveryOpenVpn();
          final controller = await connectOpenVpn(
            clock,
            api,
            openVpn,
            killSwitch: killSwitch,
            window: window,
          );
          final guard = _RestingGuard(controller);
          final creates = api.createCalls;
          clock.advance(const Duration(days: 20));
          openVpn.connected = false;

          await window.emit(WindowsConnectivityEvent.systemResumed);
          for (var second = 0; second < 10; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          await pumpNativeRecovery(tester);

          guard.expectResting(tester);
          expect(openVpn.reconnectCalls, 0);
          expect(api.createCalls, creates);
          expect(api.countedRenewals, 1);
          expect(openVpn.importedNotAfter.last, api.renewedNotAfter);
          expect(controller.vpnStatus, VpnStatus.connected);
          expect(openVpn.disconnectCalls, 0);
          controller.dispose();
        },
      );

      testWidgets(
        'un certificat valide plus de 14 jours reprend par le cache natif '
        'sans aucune requête (${mode(killSwitch)})',
        (tester) async {
          final clock = _Clock();
          final window = _ConnectivityWindow();
          final api = _RecoveryApi(clock: clock)
            ..storedNotAfter = clock.value.add(const Duration(days: 60));
          final openVpn = _RecoveryOpenVpn();
          final controller = await connectOpenVpn(
            clock,
            api,
            openVpn,
            killSwitch: killSwitch,
            window: window,
          );
          final guard = _RestingGuard(controller);
          final creates = api.createCalls;
          clock.advance(const Duration(days: 1));
          openVpn.connected = false;

          await window.emit(WindowsConnectivityEvent.systemResumed);
          for (var second = 0; second < 10; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          await pumpNativeRecovery(tester);

          guard.expectResting(tester);
          expect(api.renewCalls, 0);
          expect(openVpn.renewCsrCalls, 0);
          // Without the kill switch nothing is retained, so the cache cannot
          // be replayed and the free creation reconnects it.
          if (killSwitch) {
            expect(openVpn.reconnectCalls, 1);
            expect(api.createCalls, creates);
          } else {
            expect(api.createCalls, creates + 1);
            expect(api.countedCreates, 1);
          }
          expect(controller.vpnStatus, VpnStatus.connected);
          controller.dispose();
        },
      );

      testWidgets(
        'un tunnel rattaché que le serveur refuse comme expiré est renouvelé '
        'par la tentative automatique suivante (${mode(killSwitch)})',
        (tester) async {
          // The window opened while the service kept the tunnel up: nothing
          // tells it the certificate's date.
          final clock = _Clock();
          final window = _ConnectivityWindow();
          final store = _RecoveryStore(
            protocol: 'openvpn',
            killSwitch: killSwitch,
          );
          final api = _RecoveryApi(clock: clock)
            ..storedCsr = 'csr-not-logged'
            ..storedNotAfter = clock.value.add(const Duration(hours: 1));
          final openVpn = _RecoveryOpenVpn()
            ..server = api
            ..available = true
            ..connected = true
            ..protectionActive = killSwitch;
          final controller = AppController(
            api: api,
            store: store,
            wireguard: _RecoveryWireGuard(),
            openVpn: openVpn,
            window: window,
            now: clock.call,
          );
          await controller.initialize();
          expect(controller.vpnStatus, VpnStatus.connected);
          final guard = _RestingGuard(controller);

          clock.advance(const Duration(hours: 2));
          openVpn
            ..connected = false
            ..reconnectFailureCode = 'openvpn_certificate_expired';
          await window.emit(WindowsConnectivityEvent.systemResumed);
          for (var second = 0; second < 30; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          await pumpNativeRecovery(tester);

          guard.expectResting(tester);
          if (killSwitch) {
            // The broker replayed its copy once, which the server refused:
            // the next attempt renews without creating the profile.
            expect(openVpn.reconnectCalls, 1);
            expect(api.createCalls, 0);
          } else {
            // Nothing retained, no copy to replay: the creation the server
            // refuses for the expired certificate leads to the renewal.
            expect(api.countedCreates, 1);
          }
          expect(api.countedRenewals, 1);
          expect(openVpn.importedNotAfter.last, api.renewedNotAfter);
          expect(controller.vpnStatus, VpnStatus.connected);
          expect(openVpn.disconnectCalls, 0);
          controller.dispose();
        },
      );

      testWidgets(
        'une réponse perdue pendant la reconnexion automatique est rejouée '
        'avec le même CSR par la tentative suivante, sans renouvellement '
        'compté (${mode(killSwitch)})',
        (tester) async {
          final clock = _Clock();
          final store = _RecoveryStore(
            protocol: 'openvpn',
            killSwitch: killSwitch,
          );
          final api = _RecoveryApi(clock: clock)
            ..storedNotAfter = clock.value.add(const Duration(days: 20))
            ..lostRenewAnswers = 1;
          final openVpn = _RecoveryOpenVpn();
          final controller = await connectOpenVpn(
            clock,
            api,
            openVpn,
            killSwitch: killSwitch,
            store: store,
          );
          final guard = _RestingGuard(controller);
          clock.advance(const Duration(days: 10));
          openVpn.connected = false;

          for (var second = 0; second < 60; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          await pumpNativeRecovery(tester);

          guard.expectResting(tester);
          expect(api.renewedCsrs, hasLength(2));
          expect(api.renewedCsrs.toSet(), hasLength(1));
          expect(api.countedRenewals, 1);
          expect(openVpn.importedNotAfter.last, api.renewedNotAfter);
          expect(controller.vpnStatus, VpnStatus.connected);
          expect(store.renewalDevice, isNull);
          expect(openVpn.deleteProfileCalls, 0);
          controller.dispose();
        },
      );

      testWidgets(
        'un renouvellement livré dont l’import échoue est rejoué gratuitement '
        'par la tentative suivante (${mode(killSwitch)})',
        (tester) async {
          final clock = _Clock();
          final store = _RecoveryStore(
            protocol: 'openvpn',
            killSwitch: killSwitch,
          );
          final api = _RecoveryApi(clock: clock)
            ..storedNotAfter = clock.value.add(const Duration(days: 20));
          final openVpn = _RecoveryOpenVpn();
          final controller = await connectOpenVpn(
            clock,
            api,
            openVpn,
            killSwitch: killSwitch,
            store: store,
          );
          final guard = _RestingGuard(controller);
          // The node is restarting: the first import of the renewal fails.
          var failures = 1;
          openVpn.importFailureCode = (activation) =>
              activation.notAfter == api.renewedNotAfter && failures-- > 0
              ? 'openvpn_connection_timeout'
              : null;
          clock.advance(const Duration(days: 10));
          openVpn.connected = false;

          for (var second = 0; second < 60; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          await pumpNativeRecovery(tester);

          guard.expectResting(tester);
          expect(api.renewedCsrs, hasLength(2));
          expect(api.renewedCsrs.toSet(), hasLength(1));
          expect(api.countedRenewals, 1);
          expect(controller.vpnStatus, VpnStatus.connected);
          expect(store.renewalDevice, isNull);
          controller.dispose();
        },
      );

      testWidgets('après un 429, aucun renouvellement n’est renvoyé avant '
          'l’instant donné, et le certificat encore valide porte le tunnel '
          '(${mode(killSwitch)})', (tester) async {
        final clock = _Clock();
        final api = _RecoveryApi(clock: clock)
          ..storedNotAfter = clock.value.add(const Duration(days: 20))
          ..renewFailures = [
            const ApiException(
              statusCode: 429,
              errorCode: 'rate_limited',
              observedHttpStatus: 429,
              retryAfterSeconds: 1800,
            ),
          ];
        final openVpn = _RecoveryOpenVpn();
        final controller = await connectOpenVpn(
          clock,
          api,
          openVpn,
          killSwitch: killSwitch,
        );
        final guard = _RestingGuard(controller);
        clock.advance(const Duration(days: 10));
        openVpn.connected = false;

        // The whole automatic cycle runs within the half hour.
        for (var second = 0; second < 180; second++) {
          await tester.pump(const Duration(seconds: 1));
        }
        await pumpNativeRecovery(tester);

        guard.expectResting(tester);
        expect(api.renewCalls, 1);
        // Ten days of validity are left: that certificate reconnects.
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.deviceEnrollmentIssue, isNull);
        expect(openVpn.disconnectCalls, 0);

        // Within the half hour, a new connection sends no renewal.
        await runCommand(tester, controller.disconnectVpn());
        await runCommand(tester, controller.quickConnect());
        guard.expectResting(tester);
        expect(api.renewCalls, 1);
        expect(controller.vpnStatus, VpnStatus.connected);

        // Past the instant, the next connection sends it again.
        clock.advance(const Duration(minutes: 31));
        await runCommand(tester, controller.disconnectVpn());
        await runCommand(tester, controller.quickConnect());
        guard.expectResting(tester);
        expect(api.renewCalls, 2);
        expect(controller.vpnStatus, VpnStatus.connected);
        controller.dispose();
      });

      testWidgets(
        'un profil révoqué arrête les reconnexions automatiques sur sa carte, '
        'qui se résout en un clic (${mode(killSwitch)})',
        (tester) async {
          final clock = _Clock();
          final api = _RecoveryApi(clock: clock)
            ..storedNotAfter = clock.value.add(const Duration(days: 20))
            ..renewFailures = [
              const ApiException(
                statusCode: 409,
                errorCode: 'openvpn_profile_revoked',
                observedHttpStatus: 409,
              ),
            ];
          final openVpn = _RecoveryOpenVpn();
          final controller = await connectOpenVpn(
            clock,
            api,
            openVpn,
            killSwitch: killSwitch,
          );
          final guard = _RestingGuard(controller);
          clock.advance(const Duration(days: 10));
          openVpn.connected = false;

          for (var second = 0; second < 180; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          await pumpNativeRecovery(tester);

          // One request: the same one would get the same answer.
          guard.expectResting(tester);
          expect(api.renewCalls, 1);
          expect(
            controller.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.openVpnProfileRevoked,
          );
          expect(openVpn.disconnectCalls, 0);
          if (killSwitch) {
            expect(controller.vpnStatus, VpnStatus.blocked);
            expect(openVpn.protectionActive, isTrue);
          }

          // The server removed the revoked profile: a new key enrolls.
          api.storedCsr = null;
          await runCommand(tester, controller.replaceRevokedOpenVpnProfile());
          guard.expectResting(tester);
          expect(openVpn.deleteProfileCalls, 1);
          expect(controller.vpnStatus, VpnStatus.connected);
          expect(controller.deviceEnrollmentIssue, isNull);
          controller.dispose();
        },
      );
    }

    testWidgets('AUDIT8516-332 une identité OpenVPN illisible arrête les '
        'reconnexions automatiques sur sa carte', (tester) async {
      final clock = _Clock();
      final api = _RecoveryApi(clock: clock);
      final openVpn = _RecoveryOpenVpn();
      final controller = await connectOpenVpn(
        clock,
        api,
        openVpn,
        killSwitch: false,
      );
      final guard = _RestingGuard(controller);
      final reads = openVpn.csrCalls;
      // Without the broker's own copy, the profile is created again.
      openVpn
        ..cacheAvailable = false
        ..csrFailureCode = 'openvpn_local_identity_failed'
        ..connected = false;

      for (var second = 0; second < 180; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      await pumpNativeRecovery(tester);

      // Reading the same key again would fail the same way.
      guard.expectResting(tester);
      expect(openVpn.csrCalls, reads + 1);
      expect(
        controller.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.openVpnIdentityUnreadable,
      );
      expect(controller.canRenewOpenVpnProfile, isTrue);
      expect(controller.vpnStatus, VpnStatus.error);
      controller.dispose();
    });

    testWidgets(
      'une réponse perdue est rejouée avec le même CSR après un redémarrage '
      'de l’application',
      (tester) async {
        final clock = _Clock();
        final store = _RecoveryStore(protocol: 'openvpn', killSwitch: false);
        final api = _RecoveryApi(clock: clock)
          ..storedNotAfter = clock.value.add(const Duration(days: 10))
          ..lostRenewAnswers = 1;
        // The server revoked the previous certificate when it issued the
        // renewal whose answer was lost: only the renewed one is accepted.
        final openVpn = _RecoveryOpenVpn()
          ..server = api
          ..importFailureCode = (activation) =>
              activation.notAfter == api.renewedNotAfter
              ? null
              : 'openvpn_client_certificate_rejected';
        final controller = AppController(
          api: api,
          store: store,
          wireguard: _RecoveryWireGuard(),
          openVpn: openVpn..available = true,
          window: _ConnectivityWindow(),
          now: clock.call,
        );
        await controller.initialize();
        await runCommand(tester, controller.quickConnect());
        expect(api.countedRenewals, 1);
        expect(controller.vpnStatus, isNot(VpnStatus.connected));
        expect(store.renewalDevice, 'device-1');
        final pendingCsr = api.renewedCsrs.single;
        expect(store.renewalCsrSha256, _sha256(pendingCsr));
        controller.dispose();

        // The application starts again and connects at launch.
        store.autoConnect = true;
        final restarted = AppController(
          api: api,
          store: store,
          wireguard: _RecoveryWireGuard(),
          openVpn: openVpn,
          window: _ConnectivityWindow(),
          now: clock.call,
        );
        await restarted.initialize();
        await pumpNativeRecovery(tester);

        expect(restarted.vpnStatus, VpnStatus.connected);
        expect(api.renewedCsrs, [pendingCsr, pendingCsr]);
        expect(api.countedRenewals, 1);
        expect(openVpn.importedNotAfter.last, api.renewedNotAfter);
        expect(store.renewalDevice, isNull);
        restarted.dispose();
      },
    );

    testWidgets(
      'un changement d’emplacement renouvelle avant de connecter le nouveau '
      'nœud un certificat qui expire dans les 14 jours',
      (tester) async {
        final clock = _Clock();
        final api = _RecoveryApi(clock: clock)
          ..catalogue = const [location, otherLocation]
          ..storedNotAfter = clock.value.add(const Duration(days: 20));
        final openVpn = _RecoveryOpenVpn();
        final controller = await connectOpenVpn(
          clock,
          api,
          openVpn,
          killSwitch: true,
        );
        final guard = _RestingGuard(controller);
        clock.advance(const Duration(days: 10));

        expect(
          await controller.prepareLocationChange(otherLocation),
          LocationChangePreparation.confirmationRequired,
        );
        await runCommand(tester, controller.confirmPreparedLocationChange());
        await pumpNativeRecovery(tester);

        guard.expectResting(tester);
        expect(api.migrationCalls, 1);
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(api.countedRenewals, 1);
        expect(openVpn.importedEndpoints.last, '203.0.113.20');
        expect(openVpn.importedNotAfter.last, api.renewedNotAfter);
        controller.dispose();
      },
    );

    testWidgets('AUDIT8516-219 choosing another server under the kill switch '
        'moves the OpenVPN device, then connects', (tester) async {
      final clock = _Clock();
      final api = _RecoveryApi(clock: clock)
        ..catalogue = const [location, otherLocation];
      final openVpn = _RecoveryOpenVpn();
      final controller = await connectOpenVpn(
        clock,
        api,
        openVpn,
        killSwitch: true,
      );
      final guard = _RestingGuard(controller);
      openVpn.connected = false;
      await controller.checkTunnelHealthNow();
      await controller.checkTunnelHealthNow();
      expect(controller.vpnStatus, VpnStatus.blocked);

      expect(
        await controller.prepareLocationChange(otherLocation),
        LocationChangePreparation.confirmationRequired,
      );
      await runCommand(tester, controller.confirmPreparedLocationChange());
      await pumpNativeRecovery(tester);

      guard.expectResting(tester);
      expect(api.migrationCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.tunnelLocationId, otherLocation.id);
      expect(openVpn.importedEndpoints.last, '203.0.113.20');
      expect(openVpn.reconnectCalls, 0);
      expect(openVpn.disconnectCalls, 0);
      expect(openVpn.protectionActive, isTrue);
      controller.dispose();
    });

    testWidgets('AUDIT8516-219 a window opened again moves the OpenVPN device '
        'to the chosen server, once', (tester) async {
      final clock = _Clock();
      final store = _RecoveryStore(protocol: 'openvpn');
      final api = _RecoveryApi(clock: clock)
        ..catalogue = const [location, otherLocation];
      final openVpn = _RecoveryOpenVpn();
      final first = await connectOpenVpn(
        clock,
        api,
        openVpn,
        killSwitch: true,
        store: store,
      );
      openVpn.connected = false;
      await first.checkTunnelHealthNow();
      await first.checkTunnelHealthNow();
      api.offline = true;
      expect(
        await first.prepareLocationChange(otherLocation),
        LocationChangePreparation.confirmationRequired,
      );
      await runCommand(tester, first.confirmPreparedLocationChange());
      expect(first.vpnStatus, VpnStatus.blocked);
      first.dispose();
      final imports = openVpn.importCalls;

      // The server takes a few seconds to move the device.
      api
        ..offline = false
        ..migrationPolls = [
          LocationMigrationStatus.activating,
          LocationMigrationStatus.ready,
        ];
      final controller = AppController(
        api: api,
        store: store,
        wireguard: _RecoveryWireGuard(),
        openVpn: openVpn,
        window: _ConnectivityWindow(),
        now: clock.call,
      );
      final guard = _RestingGuard(controller);
      await runCommand(tester, controller.initialize());
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.isWaitingForLocationChange, isTrue);
      expect(controller.errorMessage, startsWith('Le changement de serveur'));
      for (var second = 0; second < 180; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      await pumpNativeRecovery(tester);

      guard.expectResting(tester);
      expect(api.migrationCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.tunnelLocationId, otherLocation.id);
      expect(openVpn.importedEndpoints.last, '203.0.113.20');
      // The move ends the recovery: the new tunnel is not started again.
      expect(openVpn.importCalls, imports + 1);
      expect(openVpn.reconnectCalls, 0);
      expect(openVpn.disconnectCalls, 0);
      controller.dispose();
    });
  });

  // AUDIT151-87. With the kill switch and the automatic reconnect on, an
  // outage longer than the five attempts must not leave the client blocked
  // for good once the network is back. No connectivity event is emitted here:
  // whether Windows withholds it under the kill switch is not shown by these
  // tests, only what the controller does without it.
  group('reprise après une longue coupure', () {
    Future<
      ({
        AppController controller,
        _ConnectivityWindow window,
        List<Duration> attempts,
        void Function({required bool down}) setNetwork,
        Future<void> Function(Duration duration) pass,
      })
    >
    startOutage(
      WidgetTester tester, {
      required VpnProtocol protocol,
      bool wake = false,
    }) async {
      DateTime now() => tester.binding.clock.now();
      final attempts = <Duration>[];
      late final DateTime dropped;
      void onAttempt() => attempts.add(now().difference(dropped));

      final wireGuard = _TimedWireGuard(onAttempt);
      final openVpn = _TimedOpenVpn(onAttempt)..available = true;
      if (protocol == VpnProtocol.wireGuard) {
        wireGuard
          ..connected = true
          ..protectionActive = true;
      } else {
        openVpn
          ..connected = true
          ..protectionActive = true;
      }
      final window = _ConnectivityWindow();
      final controller = AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(
          protocol: protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn',
        ),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: window,
        now: now,
      );
      await controller.initialize();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, protocol);
      expect(controller.killSwitchEnabled, isTrue);
      expect(controller.automaticReconnectEnabled, isTrue);
      Future<void> pass(Duration duration) async {
        const step = Duration(seconds: 1);
        for (var spent = Duration.zero; spent < duration; spent += step) {
          await tester.pump(step);
        }
      }

      await pass(const Duration(seconds: 20));
      void setNetwork({required bool down}) {
        wireGuard.failConnect = down;
        openVpn.failConnect = down;
      }

      setNetwork(down: true);
      dropped = now();
      if (wake) {
        // The PC wakes up with no network: the runtime still reports the
        // tunnel of before the sleep, and Windows only reports the resume.
        await window.emit(WindowsConnectivityEvent.systemResumed);
      } else {
        wireGuard.connected = false;
        openVpn.connected = false;
      }
      return (
        controller: controller,
        window: window,
        attempts: attempts,
        setNetwork: setNetwork,
        pass: pass,
      );
    }

    for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
      testWidgets('AUDIT151-87 témoin : une coupure de 60 s se répare seule '
          '(${protocol.name})', (tester) async {
        final outage = await startOutage(tester, protocol: protocol);
        try {
          await outage.pass(const Duration(seconds: 60));
          expect(outage.controller.vpnStatus, VpnStatus.blocked);
          outage.setNetwork(down: false);
          await outage.pass(const Duration(minutes: 5));
          expect(outage.controller.vpnStatus, VpnStatus.connected);
          expect(outage.attempts.length, lessThanOrEqualTo(5));
        } finally {
          outage.controller.dispose();
        }
      });

      testWidgets('AUDIT151-87 témoin : après une longue coupure, un événement '
          'réseau suffit à reconnecter (${protocol.name})', (tester) async {
        final outage = await startOutage(tester, protocol: protocol);
        try {
          await outage.pass(const Duration(minutes: 30));
          expect(outage.controller.vpnStatus, VpnStatus.blocked);
          outage.setNetwork(down: false);
          await outage.window.emit(WindowsConnectivityEvent.networkAvailable);
          await outage.pass(const Duration(seconds: 10));
          expect(outage.controller.vpnStatus, VpnStatus.connected);
          expect(outage.controller.activeProtocol, protocol);
        } finally {
          outage.controller.dispose();
        }
      });

      for (final wake in [false, true]) {
        testWidgets(
          'AUDIT151-87 le réseau revenu après une longue coupure, la '
          'reconnexion automatique reprend sans événement réseau '
          '(${protocol.name}, ${wake ? 'réveil sans réseau' : 'tunnel perdu'})',
          (tester) async {
            final outage = await startOutage(
              tester,
              protocol: protocol,
              wake: wake,
            );
            try {
              await outage.pass(const Duration(minutes: 30));
              final during = outage.attempts.length;
              final before = outage.controller.vpnStatus;
              outage.setNetwork(down: false);
              await outage.pass(const Duration(hours: 4));
              expect(before, VpnStatus.blocked);
              expect(
                (
                  retriedAfterReturn: outage.attempts.length > during,
                  status: outage.controller.vpnStatus,
                ),
                (retriedAfterReturn: true, status: VpnStatus.connected),
              );
            } finally {
              outage.controller.dispose();
            }
          },
        );
      }
    }

    testWidgets('AUDIT151-87 après les cinq premiers essais, un seul essai '
        'suit toutes les 60 à 120 s', (tester) async {
      final outage = await startOutage(tester, protocol: VpnProtocol.wireGuard);
      try {
        await outage.pass(const Duration(minutes: 30));
        final gaps = [
          for (var i = 1; i < outage.attempts.length; i++)
            (outage.attempts[i] - outage.attempts[i - 1]).inSeconds,
        ];
        expect(gaps.take(4), [6, 12, 24, 48]);
        expect(gaps.length, greaterThan(15));
        expect(gaps.skip(4), everyElement(inInclusiveRange(60, 120)));
      } finally {
        outage.controller.dispose();
      }
    });
  });

  // AUDIT151-88. With the automatic reconnect off, a tunnel that the native
  // side restores by itself after an interruption must be shown again: this
  // is an observation, not a reconnection.
  group('tunnel rétabli par le moteur', () {
    // The protection the runtime keeps while the tunnel is down. Without the
    // kill switch a silent WireGuard adapter stays up, so its policy stays;
    // OpenVPN releases its own.
    bool keptWhileDown(VpnProtocol protocol, bool killSwitch) =>
        killSwitch || protocol == VpnProtocol.wireGuard;

    Future<
      ({
        AppController controller,
        AppController Function() restart,
        _ConnectivityWindow window,
        int Function() reads,
        int Function() commands,
        void Function({required bool up}) setTunnel,
      })
    >
    connected(
      WidgetTester tester, {
      required VpnProtocol protocol,
      required bool killSwitch,
      required bool automaticReconnect,
    }) async {
      final isWireGuard = protocol == VpnProtocol.wireGuard;
      final wireGuard = _TimedWireGuard(() {})..appliedKillSwitch = killSwitch;
      final openVpn = _TimedOpenVpn(() {})
        ..available = true
        ..appliedKillSwitch = killSwitch;
      void setTunnel({required bool up}) {
        final protection = up || keptWhileDown(protocol, killSwitch);
        if (isWireGuard) {
          wireGuard
            ..connected = up
            ..protectionActive = protection;
        } else {
          openVpn
            ..connected = up
            ..protectionActive = protection;
        }
      }

      setTunnel(up: true);
      final window = _ConnectivityWindow();
      AppController build(_ConnectivityWindow window) => AppController(
        api: _RecoveryApi(),
        store: _RecoveryStore(
          protocol: isWireGuard ? 'wireguard' : 'openvpn',
          automaticReconnect: automaticReconnect,
          killSwitch: killSwitch,
        ),
        wireguard: wireGuard,
        openVpn: openVpn,
        window: window,
        now: () => tester.binding.clock.now(),
      );
      final controller = build(window);
      await controller.initialize();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, protocol);
      await tester.pump(const Duration(seconds: 20));
      return (
        controller: controller,
        restart: () => build(_ConnectivityWindow()),
        window: window,
        reads: () => isWireGuard ? wireGuard.stateReads : openVpn.stateReads,
        commands: () => isWireGuard
            ? wireGuard.connectCalls + wireGuard.disconnectCalls
            : openVpn.importCalls + openVpn.disconnectCalls,
        setTunnel: setTunnel,
      );
    }

    // Two negative readings: the monitor reads every four seconds.
    Future<void> interrupt(WidgetTester tester) async {
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 4));
      await tester.pump();
    }

    for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
      for (final killSwitch in [true, false]) {
        final label =
            '${protocol.name}, kill switch ${killSwitch ? 'actif' : 'inactif'}';

        testWidgets('AUDIT151-88 témoin : une seule lecture négative puis le '
            'tunnel revenu reste affiché connecté ($label)', (tester) async {
          final run = await connected(
            tester,
            protocol: protocol,
            killSwitch: killSwitch,
            automaticReconnect: false,
          );
          try {
            final before = run.reads();
            run.setTunnel(up: false);
            await tester.pump(const Duration(seconds: 4));
            expect(run.reads(), greaterThan(before));
            run.setTunnel(up: true);
            await tester.pump(const Duration(minutes: 1));
            expect(run.controller.vpnStatus, VpnStatus.connected);
            expect(run.controller.canDisconnectVpn, isTrue);
            expect(run.commands(), 0);
          } finally {
            run.controller.dispose();
          }
        });

        testWidgets('AUDIT151-88 témoin : avec la reconnexion automatique, la '
            'même interruption finit connectée ($label)', (tester) async {
          final run = await connected(
            tester,
            protocol: protocol,
            killSwitch: killSwitch,
            automaticReconnect: true,
          );
          try {
            run.setTunnel(up: false);
            await interrupt(tester);
            expect(run.controller.vpnStatus, isNot(VpnStatus.connected));
            run.setTunnel(up: true);
            await tester.pump(const Duration(minutes: 1));
            await tester.pump();
            expect(run.controller.vpnStatus, VpnStatus.connected);
            expect(run.controller.canDisconnectVpn, isTrue);
          } finally {
            run.controller.dispose();
          }
        });

        testWidgets('AUDIT151-88 sans reconnexion automatique, un tunnel '
            'rétabli par le moteur est de nouveau affiché connecté ($label)', (
          tester,
        ) async {
          final run = await connected(
            tester,
            protocol: protocol,
            killSwitch: killSwitch,
            automaticReconnect: false,
          );
          AppController? restarted;
          try {
            run.setTunnel(up: false);
            await interrupt(tester);
            final interrupted = run.controller.vpnStatus;
            expect(interrupted, isNot(VpnStatus.connected));

            run.setTunnel(up: true);
            for (var minute = 0; minute < 60; minute++) {
              await tester.pump(const Duration(minutes: 1));
            }
            await run.window.emit(WindowsConnectivityEvent.networkAvailable);
            await run.window.emit(WindowsConnectivityEvent.systemResumed);
            await tester.pump(const Duration(minutes: 1));
            await tester.pump();

            // The same native answers, read by a restarted application: they
            // do describe a connected tunnel.
            restarted = run.restart();
            await restarted.initialize();
            expect(restarted.vpnStatus, VpnStatus.connected);
            expect(restarted.canDisconnectVpn, isTrue);

            // Nothing reconnected: only the display is at stake.
            expect(run.commands(), 0);
            expect(
              (
                status: run.controller.vpnStatus,
                protocol: run.controller.activeProtocol,
                canDisconnect: run.controller.canDisconnectVpn,
              ),
              (
                status: VpnStatus.connected,
                protocol: protocol,
                canDisconnect: true,
              ),
            );
          } finally {
            restarted?.dispose();
            run.controller.dispose();
          }
        });
      }
    }

    testWidgets('AUDIT151-88 la relecture est passive, toutes les 10 à 15 s, '
        'et cesse après un arrêt demandé', (tester) async {
      final run = await connected(
        tester,
        protocol: VpnProtocol.openVpn,
        killSwitch: true,
        automaticReconnect: false,
      );
      try {
        run.setTunnel(up: false);
        await interrupt(tester);
        expect(run.controller.vpnStatus, VpnStatus.blocked);
        final message = run.controller.errorMessage;
        final before = run.reads();
        await tester.pump(const Duration(minutes: 2));
        // One read every 10 to 15 seconds, which changes nothing meanwhile.
        expect(run.reads() - before, inInclusiveRange(8, 12));
        expect(run.controller.vpnStatus, VpnStatus.blocked);
        expect(run.controller.errorMessage, message);
        expect(run.commands(), 0);

        await run.controller.disconnectVpn();
        expect(run.controller.vpnStatus, VpnStatus.disconnected);
        final stopped = run.reads();
        await tester.pump(const Duration(minutes: 2));
        expect(run.reads(), stopped);
      } finally {
        run.controller.dispose();
      }
    });
  });
}

class _Clock {
  DateTime value = DateTime.utc(2026, 8, 25);
  DateTime call() => value;
  void advance(Duration duration) => value = value.add(duration);
}

class _ConnectivityWindow extends WindowBridge {
  @override
  Future<String?> physicalNetworkId() async => null;

  Future<void> Function(WindowsConnectivityEvent event)? listener;

  @override
  Future<String> deviceName() async => 'FuzeVPN 0.1.0 -- Windows';

  @override
  Future<bool> isLaunchAtStartupEnabled() async => false;

  @override
  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) {
    listener = handler;
  }

  @override
  void stopConnectivityListener() => listener = null;

  Future<void> emit(WindowsConnectivityEvent event) async {
    await listener?.call(event);
  }
}

class _RecoveryStore extends SecureStore {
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

  @override
  Future<bool> ipv4Only() async => false;

  _RecoveryStore({
    required this.protocol,
    bool automaticReconnect = true,
    bool killSwitch = true,
  }) : automaticReconnectSetting = automaticReconnect,
       killSwitchSetting = killSwitch;

  final String protocol;
  final bool automaticReconnectSetting;
  final bool killSwitchSetting;
  bool autoConnect = false;
  // The persisted renewal marker: a device id and its pending CSR's SHA-256.
  String? renewalDevice;
  String? renewalCsrSha256;

  @override
  Future<String?> openVpnRenewalDeviceId() async => renewalDevice;
  @override
  Future<String?> openVpnRenewalCsrSha256() async =>
      renewalDevice == null ? null : renewalCsrSha256;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {
    renewalDevice = deviceId;
    renewalCsrSha256 = csrSha256;
  }

  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {
    renewalDevice = null;
    renewalCsrSha256 = null;
  }

  String savedLocation = location.id;
  List<String> savedRecents = const [];
  @override
  Future<void> saveSelectedLocation(String value) async =>
      savedLocation = value;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async {}
  @override
  Future<void> clearLocationMigration() async {}

  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: automaticReconnectSetting,
  );
  SplitTunnelSettings splitTunnelSetting = SplitTunnelSettings.disabled;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => splitTunnelSetting;

  @override
  Future<String?> token() async => 'session-not-logged';
  @override
  Future<String?> selectedLocation() async => savedLocation;
  @override
  Future<String?> currentDeviceId() async => device.deviceId;
  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<String?> themeMode() async => 'light';
  @override
  Future<String?> appLanguage() async => 'fr';
  @override
  Future<String?> killSwitch() async => killSwitchSetting ? 'true' : 'false';
  @override
  Future<String?> dnsProtection() async => 'true';
  @override
  Future<String?> automaticReconnect() async =>
      automaticReconnectSetting ? 'true' : 'false';
  @override
  Future<String?> autoConnectOnLaunch() async => autoConnect ? 'true' : 'false';
  @override
  Future<String?> windowsNotifications() async => 'true';
  @override
  Future<List<String>> favoriteLocationIds() async => const [];
  @override
  Future<List<String>> recentLocationIds() async => savedRecents;
  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) async =>
      savedRecents = values.toList();
  @override
  Future<StoredLocationMigration?> locationMigration() async => null;
  @override
  Future<void> saveCurrentDeviceId(String value) async {}
  @override
  Future<void> clearCurrentDeviceId() async {}
  @override
  Future<void> saveVpnProtocol(String value) async {}
}

class _RecoveryApi extends ApiClient {
  _RecoveryApi({this.trace, this.clock})
    : super(baseUri: Uri.parse('http://localhost/'));

  @override
  Future<Subscription> subscription(String token) async {
    if (offline) throw const SocketException('Simulated offline');
    return const Subscription(
      status: SubscriptionStatus.active,
      hasAccess: true,
      renewsAutomatically: false,
      cancelAtPeriodEnd: false,
    );
  }

  final List<String>? trace;
  final _Clock? clock;
  int registerCalls = 0;
  int bootstrapInvalidations = 0;
  bool failRenew = false;
  ApiException? createFailure;

  // The device's OpenVPN profile as the server keeps it: the certificate
  // issued for one CSR. That exact CSR replays it for free while it is
  // valid (exact-CSR recovery); any other creation or renewal counts
  // against the server's limit.
  String? storedCsr;
  // The expiry of the certificate a creation issues, then of the stored one.
  // Far from expiry by default, whatever the real date.
  DateTime storedNotAfter = DateTime.utc(2099);
  DateTime renewedNotAfter = DateTime.utc(2099, 6);
  int serial = 0;
  final csrBySerial = <int, String>{};
  int createCalls = 0;
  int renewCalls = 0;
  int countedCreates = 0;
  int countedRenewals = 0;
  final renewedCsrs = <String>[];
  // Answers given to the next counted renewals, before anything is issued.
  List<ApiException> renewFailures = [];
  // Answers lost once the server issued the renewal.
  int lostRenewAnswers = 0;
  // The location, hence the node, the device is assigned to. A location
  // migration moves it at once (the migration answers ready).
  Location deviceLocation = location;
  List<Location> catalogue = const [location];
  int migrationCalls = 0;
  // Another client removed this PC, whose key would be accepted again.
  bool removed = false;
  // What each poll of a migration that is not ready at once answers.
  List<LocationMigrationStatus> migrationPolls = [];
  LocationMigration? _migration;
  bool offline = false;

  bool get _storedValid =>
      storedNotAfter.isAfter(clock?.call() ?? DateTime.now());

  String get _nodeEndpoint =>
      deviceLocation.id == location.id ? '198.51.100.10' : '203.0.113.20';

  String csrOf(OpenVpnActivation activation) =>
      csrBySerial[int.parse(activation.certificatePem.split('-')[1])] ?? '';

  OpenVpnActivation _activation(String deviceId) => OpenVpnActivation(
    deviceId: deviceId,
    protocol: 'openvpn',
    certificatePem: 'certificate-$serial-not-logged',
    caCertificatePem: 'ca-not-logged',
    tlsCryptV2ClientKey: 'tls-key-not-logged',
    endpoint: _nodeEndpoint,
    dns: const ['10.10.0.1'],
    address: '10.10.0.2/24',
    serverName: 'frankfurt-01.openvpn.fuzevpn.internal',
    remoteCertTlsServer: true,
    ciphers: const ['AES-256-GCM'],
    notAfter: storedNotAfter,
  );

  OpenVpnActivation _issue(String deviceId, String csrPem) {
    serial++;
    storedCsr = csrPem;
    csrBySerial[serial] = csrPem;
    return _activation(deviceId);
  }

  @override
  void invalidateBootstrapCache() {
    bootstrapInvalidations++;
    super.invalidateBootstrapCache();
  }

  @override
  Future<List<Location>> locations() async => catalogue;
  @override
  Future<UserProfile> me(String token) async => profile;
  @override
  Future<DeviceList> devices(String token) async {
    if (offline) throw const SocketException('Simulated offline');
    trace?.add('api.devices');
    return DeviceList(
      limit: 2,
      devices: [
        if (!removed)
          VpnDevice(
            deviceId: device.deviceId,
            name: device.name,
            location: deviceLocation,
            createdAt: null,
          ),
      ],
    );
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    migrationCalls++;
    final source = deviceLocation;
    deviceLocation = catalogue.firstWhere((item) => item.id == locationId);
    return _migration = LocationMigration(
      migrationId: 'migration-$migrationCalls',
      deviceId: deviceId,
      sourceLocationId: source.id,
      targetLocationId: locationId,
      status: migrationPolls.isEmpty
          ? LocationMigrationStatus.ready
          : LocationMigrationStatus.draining,
      retryAfterSeconds: 2,
    );
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async => LocationMigration(
    migrationId: migrationId,
    deviceId: deviceId,
    sourceLocationId: _migration!.sourceLocationId,
    targetLocationId: _migration!.targetLocationId,
    status: migrationPolls.removeAt(0),
    retryAfterSeconds: 2,
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registerCalls++;
    trace?.add('api.register');
    return const DeviceConfiguration(
      deviceId: 'device-1',
      address: '10.10.0.2/24',
      dns: ['10.10.0.1'],
      serverPublicKey: 'public-key-not-logged',
      endpoint: '198.51.100.10:51820',
      allowedIps: ['0.0.0.0/0'],
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    createCalls++;
    trace?.add('api.openvpn_profile');
    if (createFailure case final failure?) throw failure;
    if (csrPem == storedCsr && _storedValid) return _activation(deviceId);
    countedCreates++;
    if (storedCsr != null) {
      // Another key, or a certificate that expired: the server no longer
      // recovers it.
      throw const ApiException(
        statusCode: 409,
        errorCode: 'openvpn_profile_exists',
        observedHttpStatus: 409,
      );
    }
    return _issue(deviceId, csrPem);
  }

  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    renewCalls++;
    renewedCsrs.add(csrPem);
    trace?.add('api.openvpn_renew');
    if (failRenew) {
      throw const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
    }
    if (csrPem == storedCsr && _storedValid) return _activation(deviceId);
    countedRenewals++;
    if (renewFailures.isNotEmpty) throw renewFailures.removeAt(0);
    storedNotAfter = renewedNotAfter;
    final renewed = _issue(deviceId, csrPem);
    if (lostRenewAnswers > 0) {
      lostRenewAnswers--;
      throw const ApiException(statusCode: 408, errorCode: 'request_timeout');
    }
    return renewed;
  }
}

class _RecoveryWireGuard extends WireGuardBridge
    with NativeProtectionStatusFixture {
  @override
  Future<bool> isAmneziaWgAvailable() async => false;

  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  _RecoveryWireGuard({this.trace});

  String? appsState;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (appsState == null) return super.networkProtectionStatus();
    return NetworkProtectionStatus.fromMap({
      'active': true,
      'killSwitch': true,
      'phase': 'tunnel',
      'splitTunnelAppsState': appsState,
    });
  }

  final List<String>? trace;
  bool cacheAvailable = true;
  bool connected = false;
  bool protectionActive = false;
  bool failConnect = false;
  bool loseConnectReply = false;
  bool failPrepare = false;
  bool failDisconnect = false;
  int prepareCalls = 0;
  int connectCalls = 0;
  int disconnectCalls = 0;
  int recreations = 0;
  Completer<void>? connectGate;

  @override
  Future<void> recreateIdentityForAccount(String accountId) async =>
      recreations++;

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    trace?.add('wireguard.prepare');
    if (failPrepare) {
      throw PlatformException(code: 'network_protection_failed');
    }
    protectionActive = true;
  }

  @override
  Future<bool> reconnect() async {
    if (!protectionActive || !cacheAvailable) return false;
    connectCalls++;
    if (failConnect) {
      connected = false;
      throw PlatformException(code: 'wireguard_start_failed');
    }
    connected = true;
    return true;
  }

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async => protectionActive;
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'public-key-not-logged';
  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    trace?.add('wireguard.connect');
    await connectGate?.future;
    if (failConnect) {
      connected = false;
      throw PlatformException(code: 'wireguard_start_failed');
    }
    connected = true;
    protectionActive = true;
    if (loseConnectReply) {
      throw PlatformException(code: 'broker_response_timeout');
    }
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    if (failDisconnect) {
      throw PlatformException(code: 'broker_response_timeout');
    }
    connected = false;
    protectionActive = false;
  }
}

class _RecoveryOpenVpn extends OpenVpnBridge
    with NativeProtectionStatusFixture {
  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  _RecoveryOpenVpn({this.trace});

  final List<String>? trace;
  bool cacheAvailable = true;
  bool available = false;
  bool connected = false;
  bool protectionActive = false;
  bool failConnect = false;
  bool failPrepare = false;
  bool failDisconnect = false;
  int failProtectionReads = 0;
  int prepareCalls = 0;
  int importCalls = 0;
  int disconnectCalls = 0;
  int suspendCalls = 0;
  int reconnectCalls = 0;
  int renewCsrCalls = 0;
  int deleteProfileCalls = 0;
  int received = 0;

  @override
  Future<TrafficStatistics?> trafficStatistics() async =>
      connected ? TrafficStatistics(received: received, sent: 0) : null;

  // The OpenVPN server's verdict on the certificate the broker replays.
  String? reconnectFailureCode;
  String? Function(OpenVpnActivation activation)? importFailureCode;
  // Why the active key cannot be read.
  String? csrFailureCode;
  int csrCalls = 0;
  final importedNotAfter = <DateTime>[];
  final importedEndpoints = <String>[];

  // The native identity keeps one active and at most one pending key; a
  // tunnel that connects with the pending key's certificate promotes it.
  _RecoveryApi? server;
  String activeCsr = 'csr-not-logged';
  String? pendingCsr;
  int _keys = 0;

  @override
  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
    bool ipv4Only = false,
  }) {
    super.configureNetworkProtection(
      killSwitch: killSwitch,
      dnsProtection: dnsProtection,
      webRtcProtection: webRtcProtection,
      ipv4Only: ipv4Only,
    );
    appliedKillSwitch = killSwitch;
  }

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    trace?.add('openvpn.prepare');
    if (failPrepare) {
      throw PlatformException(code: 'network_protection_failed');
    }
    protectionActive = true;
  }

  @override
  Future<bool> reconnect() async {
    if (!protectionActive || !cacheAvailable) return false;
    reconnectCalls++;
    importCalls++;
    trace?.add('openvpn.reconnect');
    if (reconnectFailureCode case final code?) {
      connected = false;
      throw PlatformException(code: code);
    }
    if (failConnect) {
      connected = false;
      throw PlatformException(code: 'openvpn_connection_timeout');
    }
    connected = true;
    return true;
  }

  @override
  Future<bool> isAvailable() async => available;
  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async {
    if (failProtectionReads > 0) {
      failProtectionReads--;
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return protectionActive;
  }

  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async {
    trace?.add('openvpn.csr');
    csrCalls++;
    if (csrFailureCode case final code?) throw PlatformException(code: code);
    return activeCsr;
  }

  @override
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async {
    renewCsrCalls++;
    trace?.add('openvpn.renew_csr');
    return pendingCsr ??= 'renew-csr-${++_keys}-not-logged';
  }

  @override
  Future<void> suspendForMigration() async {
    suspendCalls++;
    trace?.add('openvpn.suspend');
    connected = false;
  }

  /// Deletes the local identity: the next GetCsr mints a new active key.
  @override
  Future<void> deleteProfile() async {
    deleteProfileCalls++;
    trace?.add('openvpn.delete_profile');
    connected = false;
    activeCsr = 'csr-${++_keys}-not-logged';
    pendingCsr = null;
  }

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    trace?.add('openvpn.connect');
    importedNotAfter.add(activation.notAfter);
    importedEndpoints.add(activation.endpoint);
    if (importFailureCode?.call(activation) case final code?) {
      connected = false;
      throw PlatformException(code: code);
    }
    if (failConnect) {
      connected = false;
      throw PlatformException(code: 'openvpn_connection_timeout');
    }
    connected = true;
    protectionActive = appliedKillSwitch;
    // CONNECTED promotes the pending key whose certificate this is.
    final csr = server?.csrOf(activation);
    if (csr != null && csr == pendingCsr) {
      activeCsr = csr;
      pendingCsr = null;
    }
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    if (failDisconnect) {
      throw PlatformException(code: 'broker_response_timeout');
    }
    connected = false;
    protectionActive = false;
  }
}

/// Reports each native attempt before it runs, and counts the state reads.
class _TimedWireGuard extends _RecoveryWireGuard {
  _TimedWireGuard(this.onAttempt);

  final void Function() onAttempt;
  int stateReads = 0;

  @override
  Future<bool> isConnected() {
    stateReads++;
    return super.isConnected();
  }

  @override
  Future<bool> reconnect() async {
    onAttempt();
    return super.reconnect();
  }
}

class _TimedOpenVpn extends _RecoveryOpenVpn {
  _TimedOpenVpn(this.onAttempt);

  final void Function() onAttempt;
  int stateReads = 0;

  @override
  Future<bool> isConnected() {
    stateReads++;
    return super.isConnected();
  }

  @override
  Future<bool> reconnect() async {
    onAttempt();
    return super.reconnect();
  }
}
