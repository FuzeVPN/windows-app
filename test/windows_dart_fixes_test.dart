// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';

// Reuse the audit's local doubles without invoking its diagnostic test main.
// The assertions here require the corrected behavior, independently of the
// historical audit probes (which intentionally describe the old defects).
import 'support/audit_fixtures.dart' as audit;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final (initial, updates, stop, expectedCalls) in const [
    (false, [false], false, 0),
    (false, [true], false, 0),
    (true, [true], false, 1),
    (true, [false], false, 0),
    (true, [false, true], false, 0),
    (true, [true], true, 0),
  ]) {
    testWidgets(
      'AUDIT-R5 offline launch with auto-connect $initial then $updates, stop=$stop',
      (tester) async {
        final api = audit.ProbeApi()..offline = true;
        final store = _AuditLaunchStore()..autoConnect = initial;
        final window = audit.ProbeWindow();
        final wg = audit.ProbeWireGuard();
        final controller = audit.makeController(
          api: api,
          store: store,
          window: window,
          wg: wg,
        );
        try {
          await controller.initialize();
          expect(controller.profile, isNull);
          expect(controller.autoConnectOnLaunch, initial);
          controller.automaticReconnectEnabled = false;
          for (final value in updates) {
            await controller.setAutoConnectOnLaunch(value);
            expect(controller.autoConnectOnLaunch, value);
          }
          if (stop) await controller.disconnectVpn();
          api.offline = false;
          await window.listener!(WindowsConnectivityEvent.networkAvailable);
          expect(controller.profile, audit.account);
          expect(wg.connectCalls, expectedCalls);
        } finally {
          controller.dispose();
        }
      },
    );
  }

  for (final failPersistence in [false, true]) {
    test(
      'server change keeps WFP throughout pending storage (failure=$failPersistence)',
      () async {
        final wg = audit.ProbeWireGuard()
          ..connected = true
          ..protectionActive = true;
        final store = audit.ProbeStore()..selectionGate = Completer<void>();
        final controller = audit.makeController(wg: wg, store: store)
          ..profile = audit.account
          ..currentDeviceId = audit.device.deviceId
          ..devices = [audit.device]
          ..locations = [audit.source, audit.target]
          ..selectedLocation = audit.source
          ..realDeviceLocation = audit.source
          ..activeProtocol = VpnProtocol.wireGuard
          ..vpnStatus = VpnStatus.connected;
        addTearDown(controller.dispose);
        await controller.prepareLocationChange(audit.target);
        final changing = controller.confirmPreparedLocationChange();
        for (var i = 0; i < 100 && !store.selectionWriteStarted; i++) {
          await Future<void>.delayed(Duration.zero);
        }
        expect(store.selectionWriteStarted, isTrue);
        expect(wg.connected, isFalse);
        expect(wg.protectionActive, isTrue);
        expect(wg.suspendCalls, 1);
        expect(wg.disconnectCalls, 0);
        expect(wg.prepareCalls, 1);
        if (failPersistence) {
          store.selectionGate!.completeError(
            StateError('Local storage failed'),
          );
        } else {
          store.selectionGate!.complete();
        }
        await changing;
        expect(wg.protectionActive, isTrue);
        expect(
          controller.vpnStatus,
          failPersistence ? VpnStatus.blocked : VpnStatus.connected,
        );
        expect(controller.requiresExplicitDisconnect, isTrue);
      },
    );
  }

  testWidgets(
    'health loss schedules its first reconnect without a Windows event',
    (tester) async {
      final wg = audit.ProbeWireGuard()
        ..connected = true
        ..protectionActive = true;
      final controller = audit.makeController(wg: wg);
      await controller.initialize();
      wg.connected = false;
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 4));
      expect(controller.vpnStatus, VpnStatus.blocked);
      await tester.pump(const Duration(seconds: 2));
      expect(wg.reconnectCalls, 0);
      await tester.pump(const Duration(seconds: 1));
      expect(wg.reconnectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    },
  );

  testWidgets('automatic recovery uses bounded backoff and leaves WFP active', (
    tester,
  ) async {
    final wg = _FailingReconnectWireGuard()
      ..connected = true
      ..protectionActive = true;
    final controller = audit.makeController(wg: wg);
    await controller.initialize();
    wg.connected = false;
    await tester.pump(const Duration(seconds: 4));
    await tester.pump(const Duration(seconds: 4));
    var attempts = 0;
    for (final seconds in [3, 6, 12, 24, 48]) {
      await tester.pump(Duration(seconds: seconds));
      await tester.pump();
      expect(wg.reconnectCalls, ++attempts);
      expect(wg.protectionActive, isTrue);
    }
    // The kill switch still blocks the network: a slow attempt follows.
    for (var slow = 0; slow < 4; slow++) {
      await tester.pump(const Duration(seconds: 59));
      expect(wg.reconnectCalls, attempts);
      await tester.pump(const Duration(seconds: 31));
      await tester.pump();
      expect(wg.reconnectCalls, ++attempts);
      expect(wg.protectionActive, isTrue);
      expect(controller.vpnStatus, VpnStatus.blocked);
    }
    controller.dispose();
  });

  testWidgets('explicit disconnect cancels a delayed health recovery', (
    tester,
  ) async {
    final wg = audit.ProbeWireGuard()
      ..connected = true
      ..protectionActive = true;
    final controller = audit.makeController(wg: wg);
    await controller.initialize();
    wg.connected = false;
    await tester.pump(const Duration(seconds: 4));
    await tester.pump(const Duration(seconds: 4));
    await controller.disconnectVpn();
    await tester.pump(const Duration(minutes: 2));
    expect(wg.reconnectCalls, 0);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    controller.dispose();
  });

  testWidgets(
    'network return restores saved account and startup auto-connect',
    (tester) async {
      final api = audit.ProbeApi()..offline = true;
      final store = audit.ProbeStore()..autoConnect = true;
      final window = audit.ProbeWindow();
      final wg = audit.ProbeWireGuard();
      final controller = audit.makeController(
        api: api,
        store: store,
        window: window,
        wg: wg,
      );
      await controller.initialize();
      expect(controller.profile, isNull);
      api.offline = false;
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      expect(api.meCalls, 2);
      expect(controller.profile, audit.account);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(wg.connectCalls, 1);
      controller.dispose();
    },
  );

  test(
    'remote revoke remains successful and both local storage cleanups are attempted',
    () async {
      final api = audit.ProbeApi();
      final store = _FailingCleanupStore();
      final controller = audit.makeController(api: api, store: store)
        ..profile = audit.account
        ..devices = [audit.device]
        ..currentDeviceId = audit.device.deviceId;
      addTearDown(controller.dispose);
      expect(
        await controller.revokeDevice(audit.device),
        DeviceRevocationResult.revokedWithLocalCleanupWarning,
      );
      expect(api.revoked, isTrue);
      expect(controller.devices, isEmpty);
      expect(store.cleanupCalls, ['device', 'migration']);
      expect(controller.deviceErrorMessage, contains('a été retiré'));
    },
  );

  for (final appliedKillSwitch in [false, true]) {
    testWidgets(
      'retained state uses native full-block flag ($appliedKillSwitch), not saved preference',
      (tester) async {
        final wg = audit.ProbeWireGuard()
          ..connected = true
          ..protectionActive = true
          ..appliedKillSwitch = appliedKillSwitch;
        final store = audit.ProbeStore()
          ..killSwitchSetting = !appliedKillSwitch;
        final controller = audit.makeController(wg: wg, store: store);
        await controller.initialize();
        wg.connected = false;
        await tester.pump(const Duration(seconds: 4));
        await tester.pump(const Duration(seconds: 4));
        expect(
          controller.vpnStatus,
          appliedKillSwitch ? VpnStatus.blocked : VpnStatus.error,
        );
        expect(controller.requiresExplicitDisconnect, isTrue);
        if (!appliedKillSwitch) {
          // A tunnel-phase policy without the kill switch blocks everything
          // outside the tunnel for as long as WireGuard keeps its interface:
          // neither "partial" nor a kill switch claim.
          expect(
            controller.errorMessage,
            contains('reste bloqué jusqu’à votre déconnexion'),
          );
          expect(controller.errorMessage, isNot(contains('partielles')));
          expect(
            controller.errorMessage,
            isNot(contains('kill switch bloque')),
          );
        }
        controller.dispose();
      },
    );
  }

  for (final (protocol, untilDisconnect) in const [
    (VpnProtocol.wireGuard, true),
    (VpnProtocol.openVpn, false),
  ]) {
    testWidgets(
      'AUDIT151-13 a lost ${protocol.name} tunnel says how long traffic stays '
      'blocked without the kill switch',
      (tester) async {
        // Its status still reports the tunnel's policy once the tunnel no
        // longer answers. The WireGuard family keeps its interface then, and
        // the service releases the block only when the interface is gone.
        final wg = audit.ProbeWireGuard()
          ..connected = untilDisconnect
          ..protectionActive = untilDisconnect
          ..appliedKillSwitch = false;
        final openVpn = _AvailableOpenVpn()
          ..connected = !untilDisconnect
          ..protectionActive = !untilDisconnect
          ..appliedKillSwitch = false;
        final controller = AppController(
          api: audit.ProbeApi(),
          store: _NoReconnectStore()..killSwitchSetting = false,
          window: audit.ProbeWindow(),
          wireguard: wg,
          openVpn: openVpn,
        );
        try {
          await controller.initialize();
          expect(controller.activeProtocol, protocol);
          wg.connected = false;
          openVpn.connected = false;
          await tester.pump(const Duration(seconds: 4));
          await tester.pump(const Duration(seconds: 4));
          expect(controller.vpnStatus, VpnStatus.error);
          expect(controller.requiresExplicitDisconnect, isTrue);
          expect(
            controller.errorMessage,
            untilDisconnect
                ? 'Le tunnel VPN est interrompu, mais le trafic réseau reste bloqué jusqu’à votre déconnexion.'
                : 'La connexion VPN s’est interrompue. Sans kill switch, le trafic reste bloqué quelques secondes, puis passe sans protection VPN.',
          );
          expect(controller.shownErrorMessage, controller.errorMessage);
          // What is outside the list never went through this tunnel.
          controller.splitTunnel = SplitTunnelSettings.disabled.copyWith(
            enabled: true,
            mode: SplitTunnelMode.include,
            includedRanges: [SplitTunnelRange.tryParse('192.0.2.0/24')!],
          );
          expect(
            controller.shownErrorMessage,
            'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
          );
          await tester.pump(const Duration(minutes: 5));
          expect(controller.requiresExplicitDisconnect, isTrue);
          await controller.disconnectVpn();
          expect(controller.vpnStatus, VpnStatus.disconnected);
          expect(controller.errorMessage, isNull);
        } finally {
          controller.dispose();
        }
      },
    );
  }

  testWidgets(
    'unavailable structured status never promotes filter presence into a full-block claim',
    (tester) async {
      final wg = _LegacyStatusWireGuard()
        ..connected = true
        ..protectionActive = true;
      final controller = audit.makeController(wg: wg);
      await controller.initialize();
      wg.connected = false;
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 4));
      expect(controller.vpnStatus, VpnStatus.error);
      expect(controller.requiresExplicitDisconnect, isTrue);
      expect(controller.errorMessage, contains('ne peut pas être confirmé'));
      controller.dispose();
    },
  );

  for (final byAdministrator in [false, true]) {
    final how = byAdministrator ? 'an administrator' : 'the other account';

    testWidgets('AUDIT151-71 the notice about another account ends when $how '
        'releases the VPN', (tester) async {
      final wg = audit.ProbeWireGuard()
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
      final controller = audit.makeController(wg: wg);
      try {
        await controller.initialize();
        expect(controller.runtimeOwnedByAnotherUser, isTrue);
        expect(controller.errorMessage, otherSessionMessage);
        wg
          ..connected = false
          ..protectionActive = false
          ..ownedByAnotherUser = false;
        if (byAdministrator) {
          await controller.releaseRuntimeAsAdministrator(
            bridge: const _Released(),
          );
        } else {
          await tester.pump(const Duration(seconds: 4));
        }
        expect(controller.runtimeOwnedByAnotherUser, isFalse);
        expect(controller.vpnStatus, VpnStatus.disconnected);
        expect(controller.errorMessage, isNull);
        expect(wg.disconnectCalls, 0);
      } finally {
        controller.dispose();
      }
    });

    testWidgets('AUDIT151-71 the saved session is verified once $how '
        'releases the VPN', (tester) async {
      final api = audit.ProbeApi();
      final wg = audit.ProbeWireGuard()
        ..protectionActive = true
        ..ownedByAnotherUser = true;
      final controller = audit.makeController(wg: wg, api: api);
      try {
        await controller.initialize();
        expect(controller.vpnStatus, VpnStatus.blocked);
        await tester.pump(const Duration(minutes: 1));
        // Nothing is sent into the other account's block.
        expect(api.meCalls, 0);
        wg
          ..protectionActive = false
          ..ownedByAnotherUser = false;
        if (byAdministrator) {
          await controller.releaseRuntimeAsAdministrator(
            bridge: const _Released(),
          );
        }
        await tester.pump(const Duration(seconds: 4));
        await tester.pump(const Duration(seconds: 30));
        expect(controller.vpnStatus, VpnStatus.disconnected);
        expect(controller.profile, audit.account);
        expect(controller.savedSessionVerificationPending, isFalse);
        expect(controller.locations, isNotEmpty);
        // Nobody asked for a connection.
        expect(wg.connectCalls + wg.reconnectCalls, 0);
      } finally {
        controller.dispose();
      }
    });
  }

  test(
    'another Windows owner prevents account preparation and connection mutations',
    () async {
      final wg = audit.ProbeWireGuard()
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
      final api = _TrackingLoginApi();
      final controller = audit.makeController(wg: wg, api: api);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.runtimeOwnedByAnotherUser, isTrue);
      await controller.quickConnect();
      expect(wg.disconnectCalls, 0);
      expect(wg.connectCalls, 0);
      expect(
        await controller.signIn(
          email: 'audit@example.invalid',
          password: 'test-only',
        ),
        isFalse,
      );
      expect(api.loginCalls, 0);
      expect(controller.errorMessage, contains('autre session Windows'));
    },
  );
}

/// The service answered that an administrator released the other account.
class _Released extends RuntimeReleaseBridge {
  const _Released();

  @override
  Future<({RuntimeReleaseStatus status, int? windowsError})>
  releaseRuntimeAsAdministrator() async =>
      (status: RuntimeReleaseStatus.released, windowsError: null);
}

class _AvailableOpenVpn extends audit.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

class _NoReconnectStore extends audit.ProbeStore {
  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: false,
  );
}

class _FailingReconnectWireGuard extends audit.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    throw PlatformException(code: 'wireguard_start_failed');
  }
}

class _FailingCleanupStore extends audit.ProbeStore {
  final List<String> cleanupCalls = [];
  @override
  Future<void> clearCurrentDeviceId() async {
    cleanupCalls.add('device');
    throw PlatformException(code: 'secure_store_error');
  }

  @override
  Future<void> clearLocationMigration() async {
    cleanupCalls.add('migration');
    throw PlatformException(code: 'secure_store_error');
  }
}

class _LegacyStatusWireGuard extends audit.ProbeWireGuard {
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      throw MissingPluginException();
}

class _TrackingLoginApi extends audit.ProbeApi {
  int loginCalls = 0;
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    loginCalls++;
    return const AuthSession(accessToken: 'synthetic-only');
  }
}

class _AuditLaunchStore extends audit.ProbeStore {
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) async => autoConnect = value;
}
