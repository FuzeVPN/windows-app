// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/backend_support_vocabulary.dart';

class _UnavailableWireGuard extends fixtures.ProbeWireGuard {
  @override
  Future<bool> isConnected() async => throw PlatformException(
    code: 'broker_unavailable',
    message: 'private-endpoint.example.invalid',
    details: {'token': 'private-synthetic-token'},
  );

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      throw PlatformException(code: 'runtime_status_unavailable');

  @override
  Future<bool> isNetworkProtectionActive() async =>
      throw PlatformException(code: 'broker_unavailable');
}

/// A runtime this window does not drive: another Windows session owns it, or
/// none runs under a protection a previous one left in Windows.
class _FollowedWireGuard extends fixtures.ProbeWireGuard {
  _FollowedWireGuard({this.runtimeAbsent = false});
  bool runtimeAbsent;
  bool unreadable = false;
  int reads = 0;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    reads++;
    if (unreadable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return NetworkProtectionStatus(
      active: protectionActive,
      killSwitch: appliedKillSwitch,
      phase: protectionActive ? 'tunnel' : 'inactive',
      ownedByAnotherUser: ownedByAnotherUser,
      runtimeAbsent: runtimeAbsent,
    );
  }
}

/// Both engines read the same runtime.
class _FollowedOpenVpn extends fixtures.ProbeOpenVpn {
  _FollowedOpenVpn(this.runtime);
  final _FollowedWireGuard runtime;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: false,
        killSwitch: false,
        phase: 'inactive',
        ownedByAnotherUser: runtime.ownedByAnotherUser,
        runtimeAbsent: runtime.runtimeAbsent,
      );
}

class _Release extends RuntimeReleaseBridge {
  const _Release(this.status, this.windowsError);
  final RuntimeReleaseStatus status;
  final int? windowsError;

  @override
  Future<({RuntimeReleaseStatus status, int? windowsError})>
  releaseRuntimeAsAdministrator() async =>
      (status: status, windowsError: windowsError);
}

class _NoUpdateCheck extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'startup trace captures native failure stage without private details',
    () async {
      final events = <({String area, String event, String? code})>[];
      final stop = DiagnosticLog.observe((area, event, code) {
        events.add((area: area, event: event, code: code));
      });
      addTearDown(stop);
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        wireguard: _UnavailableWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        window: fixtures.ProbeWindow(),
        updates: _NoUpdateCheck(),
      );
      addTearDown(app.dispose);
      await app.initialize();
      final trace = events.where((e) => e.area == 'runtime_state').toList();
      final startupFailure = trace.singleWhere(
        (entry) => entry.event == 'startup_wireguard_connected_failed',
      );
      expect(startupFailure.code, 'broker_unavailable');
      expect(
        trace,
        contains((
          area: 'runtime_state',
          event: 'recovery_wireguard_connected',
          code: 'unknown',
        )),
      );
      expect(
        trace,
        contains((
          area: 'runtime_state',
          event: 'recovery_openvpn_connected',
          code: 'false',
        )),
      );
      expect(
        trace,
        contains((
          area: 'runtime_state',
          event: 'recovery_wireguard_protection_snapshot_failed',
          code: 'runtime_status_unavailable',
        )),
      );
      expect(
        trace,
        contains((
          area: 'runtime_state',
          event: 'recovery_wireguard_protection_fallback',
          code: 'unknown',
        )),
      );
      expect(
        trace,
        contains((
          area: 'runtime_state',
          event: 'recovery_openvpn_protection_snapshot',
          code: 'false',
        )),
      );
      expect(trace.toString(), isNot(contains('private')));
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.requiresExplicitDisconnect, isFalse);
      expect(app.runtimeVerificationPending, isTrue);
      expect(app.runtimeVerificationErrorCode, 'broker_unavailable');
      expect(app.profile, isNull);
      await DiagnosticLog.flush();
    },
  );

  test('AUDIT8516-193 the window traces an administrator release', () async {
    for (final (status, event, windowsError) in [
      (RuntimeReleaseStatus.released, 'completed', null),
      (RuntimeReleaseStatus.cancelled, 'cancelled', 1223),
      (RuntimeReleaseStatus.refused, 'rejected', null),
      (RuntimeReleaseStatus.unsupported, 'skipped', null),
      (RuntimeReleaseStatus.failed, 'failed', 2),
    ]) {
      final wireGuard = _FollowedWireGuard()
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        wireguard: wireGuard,
        openVpn: _FollowedOpenVpn(wireGuard),
        window: fixtures.ProbeWindow(),
        updates: _NoUpdateCheck(),
      );
      addTearDown(app.dispose);
      await app.initialize();
      final last = DiagnosticLog.recentLines.last;
      expect(
        await app.releaseRuntimeAsAdministrator(
          bridge: _Release(status, windowsError),
        ),
        status,
      );
      final line = DiagnosticLog.recentLines
          .skipWhile((line) => line != last)
          .singleWhere((line) => line.contains('stage=administrator_release'));
      expect(
        line,
        contains(
          'area=runtime_state event=$event '
          'code=runtime_owned_by_another_user',
        ),
      );
      final traced = LocalDiagnosticTrace.sanitizeEvent({
        for (final part in line.split(' ').skip(1))
          part.split('=').first: switch (part.split('=').last) {
            final value => int.tryParse(value) ?? value,
          },
        'timestamp': line.split(' ').first,
      });
      final reported = LocalDiagnosticTrace.supportEvent(traced!)!;
      expect(reported['stage'], 'disconnect');
      expect(reported['windows_error'], windowsError);
      expect(
        backendSupportViolations({'source': 'application', ...reported}),
        isEmpty,
      );
    }
    await DiagnosticLog.flush();
  });

  group('AUDIT8516-199 a followed runtime', () {
    late List<String> trace;
    late int notifications;

    Future<AppController> follow(_FollowedWireGuard wireGuard) async {
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        wireguard: wireGuard,
        openVpn: _FollowedOpenVpn(wireGuard),
        window: fixtures.ProbeWindow(),
        updates: _NoUpdateCheck(),
      );
      addTearDown(app.dispose);
      await app.initialize();
      await pumpEventQueue();
      trace = [];
      notifications = 0;
      addTearDown(
        DiagnosticLog.observe((area, event, code) => trace.add('$event=$code')),
      );
      app.addListener(() => notifications++);
      return app;
    }

    Future<void> observe(AppController app, [int times = 1]) async {
      for (var i = 0; i < times; i++) {
        await app.checkTunnelHealthNow();
        await pumpEventQueue();
      }
    }

    test('owned by another session is only traced when it changes', () async {
      final wireGuard = _FollowedWireGuard()
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
      final app = await follow(wireGuard);
      expect(app.runtimeOwnedByAnotherUser, isTrue);
      expect(app.vpnStatus, VpnStatus.connected);
      final reads = wireGuard.reads;
      await observe(app, 5);
      expect(wireGuard.reads, reads + 5);
      expect(trace, isEmpty);
      expect(notifications, 0);

      // The other session loses its tunnel, then its protection.
      wireGuard.connected = false;
      await observe(app);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(trace, contains('startup_wireguard_connected=false'));
      expect(notifications, greaterThan(0));
      trace.clear();
      notifications = 0;
      await observe(app, 5);
      expect(trace, isEmpty);
      expect(notifications, 0);

      wireGuard
        ..protectionActive = false
        ..ownedByAnotherUser = false;
      await observe(app);
      expect(app.runtimeOwnedByAnotherUser, isFalse);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(trace, contains('startup_wireguard_protection_snapshot=false'));
      expect(notifications, greaterThan(0));
    });

    test('that does not run is only traced when it changes', () async {
      final wireGuard = _FollowedWireGuard(runtimeAbsent: true)
        ..protectionActive = true;
      final app = await follow(wireGuard);
      expect(app.vpnStatus, VpnStatus.blocked);
      final reads = wireGuard.reads;
      await observe(app, 5);
      expect(wireGuard.reads, reads + 5);
      expect(trace, isEmpty);
      expect(notifications, 0);

      wireGuard.runtimeAbsent = false;
      wireGuard.protectionActive = false;
      await observe(app);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(trace, contains('startup_wireguard_protection_snapshot=false'));
      expect(notifications, greaterThan(0));
    });

    test('that stops answering leaves its failure once', () async {
      final wireGuard = _FollowedWireGuard(runtimeAbsent: true)
        ..protectionActive = true;
      final app = await follow(wireGuard);
      wireGuard.unreadable = true;
      await observe(app);
      const failure =
          'startup_wireguard_protection_snapshot_failed='
          'runtime_status_unavailable';
      expect(trace.where((entry) => entry == failure), hasLength(1));
      trace.clear();
      notifications = 0;
      await observe(app, 5);
      expect(trace, isEmpty);
      expect(notifications, 0);
      wireGuard.unreadable = false;
      await observe(app);
      expect(trace, contains('startup_wireguard_protection_snapshot=true'));
    });
  });
}
