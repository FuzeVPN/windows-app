// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_bridge.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/diagnostics_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/l10n/generated_catalogs.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _Snapshot extends DiagnosticsBridge {
  Completer<void>? gate;
  int calls = 0;
  int supportCalls = 0;
  bool otherUser = false;
  bool cleanup = false;
  // An answer the snapshot contract refuses.
  bool invalid = false;
  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async => {
    'service': {
      'name': 'FuzeVPNService',
      'state': 'stopped',
      'query_stage': 'completed',
      // Distinguish freshly recollected evidence from the previous report.
      'service_exit_code': ++supportCalls,
    },
    'native_log': {
      'status': 'absent',
      'truncated': false,
      'discarded_lines': 0,
      'events': [],
    },
  };
  @override
  Future<Map<String, Object?>> collectSnapshot() async {
    calls++;
    await gate?.future;
    return {
      'runtime': {
        'presence': 'present',
        'owned_by_another_user': otherUser,
        'cleanup_eligible': cleanup,
      },
      'snapshot': {'kill_switch_verified': true, 'freshness_ms': 12},
      'checks': [
        {'id': 'routing', 'result': 'passed', 'age_ms': 12},
        {'id': 'dns', 'result': 'unknown'},
        {'id': 'cleanup', 'result': cleanup ? 'failed' : 'skipped'},
        if (invalid) {'id': 'not_a_check', 'result': 'passed'},
      ],
    };
  }
}

// The native encoder's result for this user's idle runtime with readable
// filters and no FuzeVPN protection.
class _DisconnectedSnapshot extends _Snapshot {
  @override
  Future<Map<String, Object?>> collectSnapshot() async {
    calls++;
    return {
      'runtime': {
        'presence': 'present',
        'owned_by_another_user': otherUser,
        'cleanup_eligible': false,
      },
      'checks': [
        {'id': 'service_availability', 'result': 'passed', 'age_ms': 3},
        {'id': 'kill_switch', 'result': 'skipped', 'age_ms': 3},
        {'id': 'tunnel_connection', 'result': 'skipped', 'age_ms': 3},
        {'id': 'driver_availability', 'result': 'skipped', 'age_ms': 3},
      ],
    };
  }
}

class _RefusedSnapshot extends _Snapshot {
  @override
  Future<Map<String, Object?>> collectSnapshot() async =>
      throw PlatformException(
        code: 'broker_unavailable',
        details: {'win32_error': 5},
      );
}

class _UiController extends AppController {
  _UiController(_Snapshot snapshot)
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        diagnosticsBridge: snapshot,
      ) {
    language = AppLanguage.french;
  }
  @override
  Future<void> initialize() async {}
}

class _RecordingDiagnostics extends DiagnosticsController {
  final terminalErrors = <DiagnosticError>[];
  @override
  void recordTerminalError(
    DiagnosticError error, {
    String protocol = 'unknown',
    String state = 'error',
    bool terminal = true,
  }) {
    if (terminal) terminalErrors.add(error);
  }
}

class _NoUpdateChecks extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _UpdateDiagnosticsFixture extends WindowsUpdateController {
  WindowsUpdateFailure? failure;
  @override
  WindowsUpdateFailure? get error => failure;
  void fail(String code, {int? statusCode}) {
    failure = WindowsUpdateFailure(code, statusCode: statusCode);
    notifyListeners();
  }
}

class _CleanupWireGuard extends fixtures.ProbeWireGuard {
  bool cleanupFails = false;
  bool verificationFails = false;
  bool presenceFails = false;
  void Function()? afterDisconnect;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
  @override
  Future<void> disconnect() async {
    if (cleanupFails) {
      disconnectCalls++;
      throw PlatformException(code: 'cleanup_failed');
    }
    await super.disconnect();
    afterDisconnect?.call();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (presenceFails) throw PlatformException(code: 'broker_unavailable');
    return super.isNetworkProtectionActive();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (verificationFails) throw PlatformException(code: 'broker_unavailable');
    return super.networkProtectionStatus();
  }
}

class _FailingReconnectWireGuard extends fixtures.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async =>
      throw PlatformException(code: 'tunnel_handshake_timeout');
}

class _BusyAfterRepairController extends AppController {
  _BusyAfterRepairController(_CleanupWireGuard wireguard, _Snapshot bridge)
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: wireguard,
        openVpn: fixtures.ProbeOpenVpn(),
        diagnosticsBridge: bridge,
      );
  bool blockRecollection = false;
  @override
  bool get isConnectionBusy => blockRecollection || super.isConnectionBusy;
}

class _SwitchAccountApi extends fixtures.ProbeApi {
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-second-token');
  @override
  Future<UserProfile> me(String token) async => const UserProfile(
    userId: 'second-test-account',
    email: 'second@example.invalid',
    firstName: 'Second',
    emailVerified: true,
  );
}

class _SwitchAccountStore extends fixtures.ProbeStore {
  @override
  Future<void> saveToken(String value) async {}
}

void main() {
  test(
    'AUDIT-D01 AmneziaWG must not be diagnosed as classic WireGuard',
    () async {
      final app = _UiController(_Snapshot())
        ..activeProtocol = VpnProtocol.amneziaWg
        ..vpnStatus = VpnStatus.connected;
      addTearDown(app.dispose);
      await app.runCompleteDiagnostic();
      final report = app.preparedDiagnosticReport!.json;
      expect(report['state'], 'connected');
      expect(report['protocol'], anyOf('amneziawg', 'unknown'));
    },
  );

  test('AUDIT-D02 a busy report cannot display the preceding checks', () async {
    final bridge = _Snapshot()..cleanup = true;
    final app = _BusyAfterRepairController(_CleanupWireGuard(), bridge);
    addTearDown(app.dispose);
    await app.runCompleteDiagnostic();
    expect(app.diagnosticChecks, isNotEmpty);
    expect(app.canRepairDiagnosticCleanup, isTrue);
    final oldId = app.preparedDiagnosticReport!.reportId;
    app.blockRecollection = true;
    await app.runCompleteDiagnostic();
    final report = app.preparedDiagnosticReport!;
    expect(report.reportId, isNot(oldId));
    final support = (report.json['windows'] as Map)['support'] as Map;
    expect((support['collection'] as Map)['report'], 'busy');
    expect(report.json['checks'], isNull);
    app.blockRecollection = false;
    expect(app.diagnosticChecks.map((c) => c.id).toList(), isEmpty);
    expect(app.canRepairDiagnosticCleanup, isFalse);
  });

  test('AUDIT-D03 repair evidence should be sendable before another diagnostic replaces it', () async {
    final bridge = _Snapshot()..cleanup = true;
    final wg = _CleanupWireGuard()
      ..connected = true
      ..protectionActive = true;
    final app = _BusyAfterRepairController(wg, bridge)
      ..activeProtocol = VpnProtocol.wireGuard
      ..profile = fixtures.account;
    addTearDown(app.dispose);
    await app.runCompleteDiagnostic();
    expect(app.canSendCompleteDiagnostic, isTrue);
    expect(app.canRepairDiagnosticCleanup, isTrue);
    final previous = app.preparedDiagnosticReport!.reportId;
    bridge.cleanup = false;
    await app.repairDiagnosticCleanup();
    final report = app.preparedDiagnosticReport!;
    expect(report.reportId, isNot(previous));
    expect(
      (report.json['repairs'] as List).single,
      containsPair('after', 'passed'),
    );
    expect(app.canSendCompleteDiagnostic, isTrue);
  });

  test(
    'AUDIT-D04 sign-out invalidates the displayed report confirmation',
    () async {
      final app = _UiController(_Snapshot())..profile = fixtures.account;
      addTearDown(app.dispose);
      await app.runCompleteDiagnostic();
      expect(app.preparedDiagnosticReport, isNotNull);
      final confirmation = app.diagnosticMessage;
      expect(confirmation, isNotNull);
      await app.signOut();
      expect(app.profile, isNull);
      expect(app.preparedDiagnosticReport, isNull);
      expect(app.diagnosticMessage, isNot(confirmation));
    },
  );

  test('AUDIT-D06 an anonymous report cannot still prompt sign-in after successful login', () async {
    final app = AppController(
      api: _SwitchAccountApi(),
      store: _SwitchAccountStore(),
      window: fixtures.ProbeWindow(),
      wireguard: _CleanupWireGuard(),
      openVpn: fixtures.ProbeOpenVpn(),
      updates: _NoUpdateChecks(),
      diagnosticsBridge: _Snapshot(),
    );
    addTearDown(app.dispose);
    await app.runCompleteDiagnostic();
    final prompt = app.diagnosticMessage;
    expect(prompt, isNotNull);
    expect(app.hasUnsentCompleteDiagnostic, isFalse);
    expect(
      await app.signIn(email: 'second@example.invalid', password: 'synthetic'),
      isTrue,
    );
    expect(app.profile, isNotNull);
    expect(
      app.hasUnsentCompleteDiagnostic || app.diagnosticMessage != prompt,
      isTrue,
    );
  });

  test('AUDIT8516-187 a signed-out report is not promised for delivery', () async {
    final app = AppController(
      api: _SwitchAccountApi(),
      store: _SwitchAccountStore(),
      window: fixtures.ProbeWindow(),
      wireguard: _CleanupWireGuard(),
      openVpn: fixtures.ProbeOpenVpn(),
      updates: _NoUpdateChecks(),
      diagnosticsBridge: _Snapshot(),
    );
    addTearDown(app.dispose);
    await app.runCompleteDiagnostic();
    expect(app.preparedDiagnosticReport, isNotNull);
    expect(
      app.diagnosticMessage,
      'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier. Pour en envoyer un, connectez-vous à votre compte, puis relancez le diagnostic.',
    );
    expect(
      await app.signIn(email: 'second@example.invalid', password: 'synthetic'),
      isTrue,
    );
    // Signing in clears that report: only a new run can be sent, as announced.
    expect(app.preparedDiagnosticReport, isNull);
    expect(app.canSendCompleteDiagnostic, isFalse);
    await app.runCompleteDiagnostic();
    expect(app.canSendCompleteDiagnostic, isTrue);
  });

  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('fuzevpn/update'),
          (call) async => {
            'version': '0.1.0',
            'windows_build': 22631,
            'arch': 'x64',
            'installation_mode': 'portable',
          },
        );
  });
  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('fuzevpn/update'), null);
  });

  test(
    'update cancellation and portable restrictions are not automatic incidents',
    () {
      final diagnostic = _RecordingDiagnostics();
      final updates = _UpdateDiagnosticsFixture();
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        diagnostics: diagnostic,
        updates: updates,
      )..profile = fixtures.account;
      addTearDown(app.dispose);
      for (final code in [
        'update_cancelled',
        'update_uac_cancelled',
        'update_busy',
        'update_changed',
        'update_portable_manual',
        'update_installer_manual',
        'update_unsupported',
        'update_not_prepared',
      ]) {
        updates.fail(code);
      }
      expect(diagnostic.terminalErrors, isEmpty);
      updates.fail('update_verification_failed');
      expect(diagnostic.terminalErrors.single.operation, 'update');
      expect(
        diagnostic.terminalErrors.single.code,
        'update_verification_failed',
      );
    },
  );

  test('precise update failures preserve the existing report contract', () {
    final diagnostic = _RecordingDiagnostics();
    final updates = _UpdateDiagnosticsFixture();
    final app = AppController(
      api: fixtures.ProbeApi(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: fixtures.ProbeWireGuard(),
      openVpn: fixtures.ProbeOpenVpn(),
      diagnostics: diagnostic,
      updates: updates,
    )..profile = fixtures.account;
    addTearDown(app.dispose);
    final traces = <String>[];
    final stop = DiagnosticLog.observe((area, event, code) {
      if (area == 'update' && event == 'failed') traces.add(code!);
    });
    addTearDown(stop);

    updates.fail('update_hash_mismatch');
    updates.fail('update_hash_mismatch');
    updates.fail('update_download_http_error', statusCode: 503);
    updates.fail('update_application_signature_invalid');

    expect(traces, [
      'update_hash_mismatch',
      'update_download_http_error',
      'update_application_signature_invalid',
    ]);
    expect(diagnostic.terminalErrors.map((error) => error.code), [
      'update_verification_failed',
      'update_download_failed',
      'update_unsigned_application',
    ]);
    expect(diagnostic.terminalErrors[1].httpStatus, 503);
    expect(diagnosticCodes.length, 206);
  });

  testWidgets('AUDIT151-87 les réessais lents ne répètent pas le rapport de '
      'la même coupure', (tester) async {
    final diagnostic = _RecordingDiagnostics();
    final wg = _FailingReconnectWireGuard()
      ..connected = true
      ..protectionActive = true;
    final app = AppController(
      api: fixtures.ProbeApi(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: wg,
      openVpn: fixtures.ProbeOpenVpn(),
      updates: _NoUpdateChecks(),
      diagnostics: diagnostic,
    );
    await app.initialize();
    wg.connected = false;
    for (var second = 0; second < 1200; second++) {
      await tester.pump(const Duration(seconds: 1));
    }
    expect(wg.reconnectCalls, greaterThan(10));
    // Each attempt ends with the connection it asked a configuration for.
    expect(diagnostic.terminalErrors.map((error) => error.code), [
      'tunnel_handshake_timeout',
    ]);
    app.dispose();
  });

  testWidgets('AUDIT8516-113 l’échec d’une connexion demandée est signalé même '
      'si la reprise automatique continue', (tester) async {
    final diagnostic = _RecordingDiagnostics();
    final wg = _FailingReconnectWireGuard()..connected = true;
    final app = AppController(
      api: fixtures.ProbeApi(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: wg,
      openVpn: fixtures.ProbeOpenVpn(),
      updates: _NoUpdateChecks(),
      diagnostics: diagnostic,
    );
    await app.initialize();
    wg.connected = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    await tester.pump(const Duration(seconds: 4));
    // It goes on with a connection that asks for a configuration.
    for (var tick = 0; tick < 20 && app.isConnectionBusy; tick++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(wg.reconnectCalls, 1);
    // An attempt of the cycle is not reported while others follow it.
    expect(diagnostic.terminalErrors, isEmpty);
    expect(app.canRetryConnection, isTrue);
    unawaited(app.retryConnection());
    // Less than the pause before the next automatic attempt.
    for (var tick = 0; tick < 20 && app.isConnectionBusy; tick++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(app.isConnectionBusy, isFalse);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(diagnostic.terminalErrors, hasLength(1));
    await tester.pump(const Duration(seconds: 4));
    expect(diagnostic.terminalErrors, hasLength(1));
    app.dispose();
  });

  test(
    'portable update failures preserve local codes and API v1 categories',
    () {
      final updates = _UpdateDiagnosticsFixture();
      final diagnostic = _RecordingDiagnostics();
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        updates: updates,
        diagnostics: diagnostic,
      )..profile = fixtures.account;
      addTearDown(app.dispose);
      updates.fail('update_archive_unsafe');
      updates.fail('update_archive_extract_failed');
      updates.fail('update_portable_replace_failed');
      expect(diagnostic.terminalErrors.map((error) => error.code), [
        'update_verification_failed',
        'update_storage_failed',
        'update_install_failed',
      ]);
      expect(diagnosticCodes.length, 206);
    },
  );

  test(
    'local diagnostics collect observations without sending or mutating VPN',
    () async {
      final bridge = _Snapshot();
      final wg = fixtures.ProbeWireGuard();
      final ovpn = fixtures.ProbeOpenVpn();
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: wg,
        openVpn: ovpn,
        diagnosticsBridge: bridge,
      );
      addTearDown(app.dispose);
      await app.runCompleteDiagnostic();
      // No account => no sending, even if requested: an attempt would leave a
      // failure.
      await app.sendCompleteDiagnostic();
      expect(app.diagnostics.lastFailure, isNull);
      expect(bridge.calls, 1);
      expect(app.preparedDiagnosticReport, isNotNull);
      expect(app.diagnostics.pendingReports, isEmpty);
      expect(app.diagnostics.receipts, isEmpty);
      expect(
        app.preparedDiagnosticReport!.json.containsKey('runtime'),
        isFalse,
      );
      expect(
        app.preparedDiagnosticReport!.json.toString(),
        isNot(contains('audit-user')),
      );
      expect(
        app.diagnosticChecks
            .firstWhere((c) => c.label == 'Configuration DNS')
            .result,
        'unknown',
      );
      expect(
        app.diagnosticChecks
            .firstWhere((c) => c.label == 'Accès Internet')
            .result,
        'passed',
      );
      expect(wg.connectCalls, 0);
      expect(wg.disconnectCalls, 0);
      expect(ovpn.importCalls, 0);
      expect(ovpn.disconnectCalls, 0);
      expect(app.vpnStatus, VpnStatus.disconnected);
    },
  );

  for (final offline in [false, true]) {
    test(
      'disconnected diagnostics give reasons instead of unknowns ($offline)',
      () async {
        final app = AppController(
          api: fixtures.ProbeApi()..offline = offline,
          store: fixtures.ProbeStore(),
          window: fixtures.ProbeWindow(),
          wireguard: fixtures.ProbeWireGuard(),
          openVpn: fixtures.ProbeOpenVpn(),
          diagnosticsBridge: _DisconnectedSnapshot(),
        );
        addTearDown(app.dispose);
        await app.runUserDiagnostic();
        final checks = {
          for (final check in app.diagnosticChecks) check.id: check,
        };
        expect(checks.values.where((c) => c.result == 'unknown'), isEmpty);
        expect(checks['service_availability']!.result, 'passed');
        expect(
          checks['api_reachability']!.result,
          offline ? 'failed' : 'passed',
        );
        expect(
          checks['tunnel_connection']!.note,
          'Aucun tunnel VPN n’est actif.',
        );
        for (final id in ['driver_availability', 'kill_switch']) {
          expect(checks[id]!.result, 'skipped');
          expect(checks[id]!.note, 'Nécessite une connexion VPN active.');
        }
        // Internet access needs neither an account nor a VPN connection.
        final internet = checks['connectivity']!;
        expect(internet.label, 'Accès Internet');
        expect(internet.result, offline ? 'failed' : 'passed');
        expect(internet.code, offline ? 'network_error' : isNull);
        expect(internet.note, isNull);
        expect(
          (app.preparedDiagnosticReport!.json['checks'] as List).firstWhere(
            (check) => (check as Map)['id'] == 'connectivity',
          ),
          {
            'id': 'connectivity',
            'result': offline ? 'failed' : 'passed',
            if (offline) 'code': 'network_error',
          },
        );
        expect(app.profile, isNull);
      },
    );
  }

  test(
    'sign out invalidates a slow collection and cannot leave a sendable report',
    () async {
      final bridge = _Snapshot()..gate = Completer<void>();
      final app = _UiController(bridge);
      addTearDown(app.dispose);
      final collecting = app.runUserDiagnostic();
      while (bridge.calls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      await app.signOut();
      bridge.gate!.complete();
      await collecting;
      expect(app.preparedDiagnosticReport, isNull);
      expect(app.diagnosticResults, isNull);
      expect(app.diagnosticRunning, isFalse);
    },
  );

  test(
    'direct account replacement invalidates an in-progress collection',
    () async {
      final bridge = _Snapshot()..gate = Completer<void>();
      final app = AppController(
        api: _SwitchAccountApi(),
        store: _SwitchAccountStore(),
        window: fixtures.ProbeWindow(),
        wireguard: _CleanupWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        diagnosticsBridge: bridge,
      )..profile = fixtures.account;
      addTearDown(app.dispose);
      await app.diagnostics.sessionChanged(
        accountId: fixtures.account.userId,
        tokenProvider: () async => 'synthetic-first-token',
      );
      final collecting = app.runCompleteDiagnostic();
      while (bridge.calls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(
        await app.signIn(
          email: 'second@example.invalid',
          password: 'synthetic',
        ),
        isTrue,
      );
      bridge.gate!.complete();
      await collecting;
      await app.sendCompleteDiagnostic();
      expect(app.profile!.userId, 'second-test-account');
      expect(app.preparedDiagnosticReport, isNull);
      expect(app.diagnosticResults, isNull);
      expect(app.diagnostics.pendingReports, isEmpty);
    },
  );

  test('a refused native check keeps its code and its Windows error', () async {
    final app = _UiController(_RefusedSnapshot());
    addTearDown(app.dispose);
    await app.runUserDiagnostic();
    final check = app.diagnosticChecks.firstWhere(
      (check) => check.id == 'service_availability',
    );
    expect(
      (check.result, check.code, check.windowsError),
      ('unknown', 'broker_unavailable', 5),
    );
  });

  test('another Windows owner is never offered cleanup', () async {
    final bridge = _Snapshot()
      ..otherUser = true
      ..cleanup = true;
    final app = _UiController(bridge);
    addTearDown(app.dispose);
    await app.runUserDiagnostic();
    expect(app.canRepairDiagnosticCleanup, isFalse);
    await app.repairDiagnosticCleanup();
    expect(app.diagnosticRepairRunning, isFalse);
  });

  for (final (state, status, ownNote) in [
    ('blocked', VpnStatus.blocked, 'Trafic bloqué par le kill switch'),
    (
      'partial',
      VpnStatus.error,
      'Le tunnel VPN est interrompu, mais le trafic réseau reste bloqué jusqu’à votre déconnexion.',
    ),
    (
      'without its details',
      VpnStatus.error,
      'L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.',
    ),
    (
      'unconfirmed',
      VpnStatus.error,
      'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.',
    ),
  ]) {
    for (final otherUser in [false, true]) {
      test('AUDIT8516-196 only a protection read as blocking is said to block '
          '($state${otherUser ? ', another user' : ''})', () async {
        // This account cannot disconnect the VPN of another one.
        final note = otherUser && state != 'blocked'
            ? otherSessionMessage
            : ownNote;
        final wg = _CleanupWireGuard()
          ..ownedByAnotherUser = otherUser
          ..connected = true
          ..protectionActive = true
          ..cleanupFails = true
          ..reportDisconnected = true
          ..appliedKillSwitch = state == 'blocked'
          ..verificationFails = state == 'without its details'
          ..presenceFails = state == 'unconfirmed';
        final app =
            AppController(
                api: fixtures.ProbeApi(),
                store: fixtures.ProbeStore(),
                window: fixtures.ProbeWindow(),
                wireguard: wg,
                openVpn: fixtures.ProbeOpenVpn()
                  ..ownedByAnotherUser = otherUser,
                diagnosticsBridge: _DisconnectedSnapshot()
                  ..otherUser = otherUser,
              )
              ..activeProtocol = VpnProtocol.wireGuard
              ..vpnStatus = VpnStatus.connected;
        addTearDown(app.dispose);
        expect(app.killSwitchEnabled, isTrue);
        await app.disconnectVpn();
        expect(app.vpnStatus, status);
        expect(app.requiresExplicitDisconnect, isTrue);
        expect(app.runtimeOwnedByAnotherUser, otherUser);
        if (otherUser) expect(app.errorMessage, otherSessionMessage);
        await app.runUserDiagnostic();
        final checks = {
          for (final check in app.diagnosticChecks) check.id: check,
        };
        for (final id in ['kill_switch', 'connectivity']) {
          expect(checks[id]!.result, 'skipped', reason: id);
          expect(checks[id]!.note, note, reason: id);
        }
        // AUDIT8516-511: what is outside the list is not blocked.
        app.splitTunnel = SplitTunnelSettings.disabled.copyWith(
          enabled: true,
          mode: SplitTunnelMode.include,
          includedRanges: [SplitTunnelRange.tryParse('192.0.2.0/24')!],
        );
        final partial = otherUser
            ? note
            : switch (state) {
                'blocked' =>
                  'Le kill switch reste actif. Déconnecter lève le blocage.',
                'partial' => 'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
                _ => note,
              };
        for (final check in app.diagnosticChecks) {
          if (const {'kill_switch', 'connectivity'}.contains(check.id)) {
            expect(check.note, partial, reason: check.id);
          }
        }
      });
    }
  }

  testWidgets(
    'AUDIT8516-190 a slow native collection keeps what the service answered',
    (tester) async {
      const channel = MethodChannel('com.fuzevpn/windows_diagnostics');
      final messenger = tester.binding.defaultBinaryMessenger;
      // The service answers every poll; only its passive reads are not done.
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => call.method != 'collectSnapshot'
            ? throw PlatformException(code: 'broker_unavailable')
            : {
                'runtime': {
                  'presence': 'present',
                  'owned_by_another_user': false,
                  'cleanup_eligible': false,
                  'collection_pending': true,
                },
                'snapshot': {'owned_by_another_user': false},
                'checks': [
                  {'id': 'service_availability', 'result': 'passed'},
                  {'id': 'kill_switch', 'result': 'unknown'},
                  {'id': 'tunnel_connection', 'result': 'unknown'},
                ],
              },
      );
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      );
      addTearDown(app.dispose);
      final position = DiagnosticLog.recentLines.length;
      var done = false;
      final run = app.runUserDiagnostic().whenComplete(() => done = true);
      for (var step = 0; step < 200 && !done; step++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(done, isTrue);
      await run;
      final checks = {
        for (final check in app.diagnosticChecks) check.id: check,
      };
      expect(checks['service_availability']!.result, 'passed');
      expect(checks['service_availability']!.code, isNull);
      // What was not read says so, on screen and in the report.
      for (final id in ['kill_switch', 'tunnel_connection']) {
        expect(checks[id]!.result, 'unknown', reason: id);
        expect(checks[id]!.code, 'request_timeout', reason: id);
      }
      expect(
        app.preparedDiagnosticReport!.json['checks'],
        containsAll([
          {'id': 'service_availability', 'result': 'passed'},
          {'id': 'kill_switch', 'result': 'unknown', 'code': 'request_timeout'},
        ]),
      );
      expect(
        DiagnosticLog.recentLines
            .skip(position)
            .where((line) => line.contains('stage=native_snapshot')),
        [contains('code=request_timeout')],
      );
    },
  );

  for (final verificationFails in [false, true]) {
    test(
      'cleanup repair verifies protection release ($verificationFails)',
      () async {
        final bridge = _Snapshot()..cleanup = true;
        final wg = _CleanupWireGuard()
          ..connected = true
          ..protectionActive = true
          ..verificationFails = verificationFails;
        final app = AppController(
          api: fixtures.ProbeApi(),
          store: fixtures.ProbeStore(),
          window: fixtures.ProbeWindow(),
          wireguard: wg,
          openVpn: fixtures.ProbeOpenVpn(),
          diagnosticsBridge: bridge,
        )..activeProtocol = VpnProtocol.wireGuard;
        addTearDown(app.dispose);
        await app.runUserDiagnostic();
        final before = app.preparedDiagnosticReport!.reportId;
        expect(
          (((app.preparedDiagnosticReport!.json['windows'] as Map)['support']
                  as Map)['service']
              as Map)['service_exit_code'],
          1,
        );
        expect(app.canRepairDiagnosticCleanup, isTrue);
        await app.repairDiagnosticCleanup();
        expect(wg.disconnectCalls, 1);
        expect(bridge.calls, 2);
        final report = app.preparedDiagnosticReport!;
        expect(report.reportId, isNot(before));
        final repair = (report.json['repairs'] as List).single as Map;
        expect(repair['after'], verificationFails ? 'unknown' : 'passed');
        final support = (report.json['windows'] as Map)['support'] as Map;
        expect((support['service'] as Map)['service_exit_code'], 2);
        expect(support['timeline'], isA<List>());
        expect((support['collection'] as Map)['report'], 'ok');
        expect(bridge.supportCalls, 2);
        expect(jsonDecode(app.diagnosticLocalExport), report.json);
        expect(app.diagnostics.pendingReports, isEmpty);
        expect(app.diagnostics.receipts, isEmpty);
        expect(
          app.diagnosticMessage,
          verificationFails
              ? 'Le nettoyage reste non confirmé.'
              : 'La déconnexion et le nettoyage sont confirmés.',
        );
      },
    );
  }

  test('finishing the disconnection from diagnostics is an explicit '
      'stop: the launch connection never follows it', () async {
    final bridge = _Snapshot()..cleanup = true;
    final wg = _CleanupWireGuard()
      ..connected = true
      ..protectionActive = true;
    // The saved session cannot be verified at launch: it is retried later,
    // with the launch connection it may start.
    final api = fixtures.ProbeApi()..offline = true;
    final window = fixtures.ProbeWindow();
    final app = AppController(
      api: api,
      store: fixtures.ProbeStore()..autoConnect = true,
      window: window,
      wireguard: wg,
      openVpn: fixtures.ProbeOpenVpn(),
      diagnosticsBridge: bridge,
      updates: _NoUpdateChecks(),
    );
    await app.initialize();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.savedSessionVerificationPending, isTrue);
    await app.runUserDiagnostic();
    expect(app.canRepairDiagnosticCleanup, isTrue);
    await app.repairDiagnosticCleanup();
    expect(app.vpnStatus, VpnStatus.disconnected);

    api.offline = false;
    // The hint validates the saved session, which may start the launch
    // connection; it waits for that whole recovery.
    await window.listener!(WindowsConnectivityEvent.networkAvailable);
    expect(app.profile, isNotNull);
    expect(wg.connectCalls, 0);
    expect(app.vpnStatus, VpnStatus.disconnected);
    app.dispose();
  });

  test('an explicit stop joins the cleanup repair instead of cancelling '
      'it', () async {
    final bridge = _Snapshot()..cleanup = true;
    final wg = _CleanupWireGuard()
      ..connected = true
      ..protectionActive = true;
    final app = AppController(
      api: fixtures.ProbeApi(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: wg,
      openVpn: fixtures.ProbeOpenVpn(),
      diagnosticsBridge: bridge,
    )..activeProtocol = VpnProtocol.wireGuard;
    addTearDown(app.dispose);
    await app.runUserDiagnostic();
    Future<void>? joined;
    bool? commandRunning;
    bool? cancellable;
    bool? stopStarted;
    // In the middle of the repair, which only disconnects. The values are
    // checked afterwards: the repair swallows whatever its bridge throws.
    wg.afterDisconnect = () {
      commandRunning = app.isConnectionCommandRunning;
      cancellable = app.canCancelConnection;
      joined = app.disconnectVpn();
      stopStarted = app.isStoppingVpn;
    };
    await app.repairDiagnosticCleanup();
    await joined;

    expect(commandRunning, isTrue);
    expect(cancellable, isFalse);
    expect(stopStarted, isFalse);
    // One disconnect sequence, the repair's own, with its verdict.
    expect(wg.disconnectCalls, 1);
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(
      app.diagnosticMessage,
      'La déconnexion et le nettoyage sont confirmés.',
    );
  });

  test(
    'cleanup cannot attach repair results to an unavailable recollection',
    () async {
      final bridge = _Snapshot()..cleanup = true;
      final wireguard = _CleanupWireGuard()..connected = true;
      final app = _BusyAfterRepairController(wireguard, bridge)
        ..activeProtocol = VpnProtocol.wireGuard;
      addTearDown(app.dispose);
      await app.runUserDiagnostic();
      expect(app.preparedDiagnosticReport, isNotNull);
      wireguard.afterDisconnect = () => app.blockRecollection = true;
      await app.repairDiagnosticCleanup();
      expect(bridge.calls, 1);
      expect(bridge.supportCalls, 1);
      expect(app.diagnosticResults, isNull);
      expect(app.preparedDiagnosticReport, isNull);
      expect(app.diagnosticMessage, 'Le diagnostic est incomplet. Réessayez.');
    },
  );

  for (final interrupted in [false, true]) {
    test(
      'AUDIT8516-197 a repair whose checks did not run again is not called '
      'finished (${interrupted ? 'new connection' : 'refused answer'})',
      () async {
        final bridge = _Snapshot()..cleanup = true;
        final wg = _CleanupWireGuard()
          ..connected = true
          ..protectionActive = true;
        final app =
            AppController(
                api: fixtures.ProbeApi(),
                store: fixtures.ProbeStore(),
                window: fixtures.ProbeWindow(),
                wireguard: wg,
                openVpn: fixtures.ProbeOpenVpn(),
                diagnosticsBridge: bridge,
              )
              ..profile = fixtures.account
              ..activeProtocol = VpnProtocol.wireGuard;
        addTearDown(app.dispose);
        await app.runUserDiagnostic();
        expect(app.canRepairDiagnosticCleanup, isTrue);
        final gate = Completer<void>();
        wg.afterDisconnect = () =>
            interrupted ? bridge.gate = gate : bridge.invalid = true;
        final repair = app.repairDiagnosticCleanup();
        while (bridge.calls < 2) {
          await Future<void>.delayed(Duration.zero);
        }
        final connection = interrupted ? app.quickConnect() : null;
        gate.complete();
        await repair;
        expect(app.diagnosticChecks, isEmpty);
        expect(
          app.diagnosticMessage,
          'Le diagnostic est incomplet. Réessayez.',
        );
        await connection;
      },
    );
  }

  for (final terminalFailure in [false, true]) {
    test(
      'disconnect reports only unrecovered failure ($terminalFailure)',
      () async {
        final diagnostic = _RecordingDiagnostics();
        final wg = _CleanupWireGuard()
          ..connected = true
          ..protectionActive = true
          ..cleanupFails = terminalFailure
          ..loseDisconnectAcknowledgement = !terminalFailure;
        final app =
            AppController(
                api: fixtures.ProbeApi(),
                store: fixtures.ProbeStore(),
                window: fixtures.ProbeWindow(),
                wireguard: wg,
                openVpn: fixtures.ProbeOpenVpn(),
                diagnostics: diagnostic,
              )
              ..profile = fixtures.account
              ..activeProtocol = VpnProtocol.wireGuard
              ..vpnStatus = VpnStatus.connected;
        addTearDown(app.dispose);
        await app.disconnectVpn();
        expect(diagnostic.terminalErrors.length, terminalFailure ? 1 : 0);
        if (terminalFailure) {
          expect(diagnostic.terminalErrors.single.operation, 'disconnect');
        } else {
          expect(app.vpnStatus, VpnStatus.disconnected);
        }
      },
    );
  }

  test(
    'slow diagnostic does not delay disconnect and discards stale results',
    () async {
      final bridge = _Snapshot()..gate = Completer<void>();
      final wg = _CleanupWireGuard()
        ..connected = true
        ..protectionActive = true;
      final app =
          AppController(
              api: fixtures.ProbeApi(),
              store: fixtures.ProbeStore(),
              window: fixtures.ProbeWindow(),
              wireguard: wg,
              openVpn: fixtures.ProbeOpenVpn(),
              diagnosticsBridge: bridge,
            )
            ..activeProtocol = VpnProtocol.wireGuard
            ..vpnStatus = VpnStatus.connected;
      addTearDown(app.dispose);
      final collecting = app.runUserDiagnostic();
      while (bridge.calls == 0) {
        await Future<void>.delayed(Duration.zero);
      }
      await app.disconnectVpn().timeout(const Duration(seconds: 2));
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(bridge.gate!.isCompleted, isFalse);
      bridge.gate!.complete();
      await collecting;
      expect(app.preparedDiagnosticReport, isNull);
    },
  );

  test('diagnostic consent and cleanup messages cover all 70 languages', () {
    const messages = [
      'Diagnostic',
      'Diagnostic complet',
      'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier. Pour en envoyer un, connectez-vous à votre compte, puis relancez le diagnostic.',
      'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier ou l’envoyer à l’assistance.',
      'Le bouton Diagnostic collecte les vérifications, l’état du service, les compteurs de trafic et les journaux techniques sur cet appareil. Ils ne sont transmis à l’assistance FuzeVPN que lorsque vous appuyez sur « Envoyer ». Les secrets et l’historique de navigation sont exclus. Conservation sur le serveur : 30 jours.',
      'Copier',
      'Envoyer',
      'Diagnostic local copié.',
      'Le diagnostic local n’a pas pu être copié. Réessayez.',
      'Cette action réessaie l’arrêt du VPN et son nettoyage. Si elle réussit, le tunnel et ses protections sont retirés. Votre connexion Internet habituelle peut reprendre.',
    ];
    expect(translationCatalogs, hasLength(70));
    for (final key in messages) {
      expect(sourceCatalog, contains(key), reason: key);
      for (final language in AppLanguage.values.where(
        (value) => value != AppLanguage.system,
      )) {
        final translated = translationCatalogs[language.storageValue]![key];
        expect(
          translated?.trim(),
          isNotEmpty,
          reason: '${language.name}: $key',
        );
        expect(AppStrings.forLanguage(language).text(key), translated);
      }
    }
    // The description names the explicit send button by its own label.
    for (final language in AppLanguage.values) {
      final strings = AppStrings.forLanguage(language);
      expect(
        strings.text(messages[4]),
        contains(strings.text('Envoyer')),
        reason: language.name,
      );
      expect(
        strings.text(messages[4]),
        contains('FuzeVPN'),
        reason: language.name,
      );
    }
  });

  testWidgets('local diagnostic is accessible while sign-in remains required', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(800, 600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final app = _UiController(_Snapshot())..isInitialized = true;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text('Diagnostic local').hitTestable(), findsOneWidget);
    await tester.tap(find.text('Diagnostic local'));
    await tester.pumpAndSettle();
    expect(find.byType(CheckboxListTile), findsNothing);
    expect(find.widgetWithText(FilledButton, 'Diagnostic'), findsOneWidget);
    await tester.tap(find.text('Fermer').last);
    await tester.pumpAndSettle();
    expect(find.byType(TextField), findsNWidgets(2));
    expect(app.profile, isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('diagnostic controls fit supported sizes, themes and languages', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    for (final size in [const Size(640, 360), const Size(1280, 720)]) {
      tester.view.physicalSize = size;
      for (final language in AppLanguage.values.where(
        (l) => l != AppLanguage.system,
      )) {
        for (final theme in [ThemeMode.light, ThemeMode.dark]) {
          final app = _UiController(_Snapshot())
            ..profile = fixtures.account
            ..section = AppSection.help
            ..language = language
            ..themeMode = theme;
          await tester.pumpWidget(FuzeVpnApp(controller: app));
          await tester.pump();
          final action = find.widgetWithText(
            FilledButton,
            AppStrings.forLanguage(language).text('Diagnostic'),
          );
          expect(action, findsOneWidget);
          expect(tester.widget<FilledButton>(action).onPressed, isNotNull);
          expect(find.byType(CheckboxListTile), findsNothing);
          expect(
            tester.takeException(),
            isNull,
            reason: '$size $language $theme',
          );
          await tester.pumpWidget(const SizedBox.shrink());
          app.dispose();
        }
      }
    }
  });
}
