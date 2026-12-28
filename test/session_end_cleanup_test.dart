// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _Window extends fixtures.ProbeWindow {
  final calls = <String>[];
  @override
  Future<void> beginSessionEndCleanup(String reason) async =>
      calls.add('begin');
  @override
  Future<void> endSessionEndCleanup() async => calls.add('end');

  /// Whether Windows still ends the session.
  bool ending = false;
  @override
  bool get isSessionEnding => ending;

  final notifications = <(String, String)>[];
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add((title, message));
}

class _Api extends fixtures.ProbeApi {
  final revokeStarted = Completer<void>();
  final revokeReply = Completer<void>();

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    revokeStarted.complete();
    await revokeReply.future;
  }
}

class _WireGuard extends fixtures.ProbeWireGuard {
  final disconnectStarted = Completer<void>();
  final disconnectReply = Completer<void>();

  @override
  Future<void> disconnect() async {
    if (!disconnectStarted.isCompleted) disconnectStarted.complete();
    await disconnectReply.future;
    await super.disconnect();
  }
}

/// No published update: only the native installation mode is read.
class _NoReleaseApi extends ApiClient {
  @override
  Future<WindowsUpdateRelease?> latestWindowsUpdate({
    String arch = 'x64',
    String channel = 'stable',
    WindowsUpdatePackage package = WindowsUpdatePackage.installer,
    bool revalidate = false,
  }) async => null;
}

/// The automatic resume of a retained protection, waiting for its reply.
class _ResumingWireGuard extends fixtures.ProbeWireGuard {
  final reconnectStarted = Completer<void>();
  final reconnectReply = Completer<bool>();

  @override
  Future<bool> reconnect() {
    reconnectCalls++;
    if (!reconnectStarted.isCompleted) reconnectStarted.complete();
    return reconnectReply.future;
  }
}

/// The interface over a retained kill switch, its session-end handler wired
/// as main() does. [readMode] answers the native installation-mode read.
class _Startup {
  _Startup(Future<String> Function() readMode) {
    const updateChannel = MethodChannel('fuzevpn/update');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(updateChannel, (call) async {
      expect(call.method, 'getEnvironment');
      return {
        'version': '1.0.0',
        'windows_build': 22631,
        'arch': 'x64',
        'installation_mode': await readMode(),
      };
    });
    const WindowBridge().setSessionEndingHandler(
      () => cleanUpForSessionEnd(controller, window: window),
    );
    addTearDown(() {
      const WindowBridge().setSessionEndingHandler(null);
      controller.dispose();
      messenger.setMockMethodCallHandler(updateChannel, null);
    });
  }

  final window = _Window();
  final wireGuard = _ResumingWireGuard()..protectionActive = true;
  final updates = WindowsUpdateController(api: _NoReleaseApi());
  late final controller = AppController(
    api: fixtures.ProbeApi(),
    store: fixtures.ProbeStore(),
    window: window,
    wireguard: wireGuard,
    openVpn: fixtures.ProbeOpenVpn(),
    updates: updates,
  );

  late final Future<void> _starting;

  /// Returns once the resume of the retained kill switch is in flight.
  Future<void> start() async {
    _starting = controller.initialize();
    await wireGuard.reconnectStarted.future;
    expect(controller.isInitialized, isFalse);
    expect(controller.vpnStatus, VpnStatus.connecting);
    expect((wireGuard.disconnectCalls, wireGuard.protectionActive), (0, true));
  }

  /// Completes when Windows receives the answer it waits for.
  Future<void> endSession() {
    final answered = Completer<void>();
    unawaited(
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(
            'fuzevpn/window',
            const StandardMethodCodec().encodeMethodCall(
              const MethodCall('sessionEnding'),
            ),
            (_) => answered.complete(),
          ),
    );
    return answered.future;
  }

  /// Lets the resume fail, as on a network that filters the VPN, then
  /// returns the disconnects sent, whether the kill switch is still there
  /// and the calls that make Windows wait.
  Future<(int, bool, String)> outcome() async {
    wireGuard.reconnectReply.complete(false);
    await _starting;
    await pumpEventQueue();
    return (
      wireGuard.disconnectCalls,
      wireGuard.protectionActive,
      window.calls.join(','),
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final (mode, expected) in const [
    ('installed', (0, true, '')),
    ('portable', (1, false, 'begin,end')),
  ]) {
    test('$mode copy: startup reads the mode before it resumes the kill '
        'switch', () async {
      final startup = _Startup(() async => mode);
      await startup.start();
      expect(startup.updates.installationModeKnown, isTrue);
      await startup.endSession();
      expect(await startup.outcome(), expected);
    });

    test(
      '$mode copy: a session end waits for a mode still being read',
      () async {
        final reply = Completer<String>();
        final startup = _Startup(() => reply.future);
        await startup.start();
        final answered = startup.endSession();
        await pumpEventQueue();
        expect(startup.wireGuard.disconnectCalls, 0);
        expect(startup.window.calls, isEmpty);
        reply.complete(mode);
        await answered;
        expect(await startup.outcome(), expected);
      },
    );
  }

  test('a copy whose mode cannot be read still releases its kill switch '
      'before the session ends', () async {
    var reads = 0;
    final startup = _Startup(() {
      reads++;
      throw PlatformException(code: 'update_environment_unavailable');
    });
    await startup.start();
    await startup.endSession();
    expect(reads, greaterThan(0));
    expect(await startup.outcome(), (1, false, 'begin,end'));
  });

  test('a mode read without an answer holds neither startup nor the session '
      'end', () async {
    final startup = _Startup(() => Completer<String>().future);
    await startup.start();
    final waited = Stopwatch()..start();
    final answered = startup.endSession();
    await pumpEventQueue();
    expect(startup.window.calls, isEmpty);
    await answered;
    // Windows gives up on the answer after that delay.
    expect(waited.elapsed, lessThan(const Duration(seconds: 3)));
    expect(await startup.outcome(), (1, false, 'begin,end'));
    expect(startup.controller.isInitialized, isTrue);
  });

  test('an update check in progress does not make an installed copy look '
      'portable', () async {
    final mode = Completer<String>();
    final startup = _Startup(() => mode.future);
    startup.controller
      ..isInitialized = true
      ..vpnStatus = VpnStatus.connected;
    final check = startup.updates.checkForUpdates();
    expect(startup.updates.isBusy, isTrue);
    final answered = startup.endSession();
    await pumpEventQueue();
    mode.complete('installed');
    await answered;
    await check;
    await pumpEventQueue();
    expect(startup.wireGuard.disconnectCalls, 0);
    expect(startup.window.calls, isEmpty);
  });

  late _Api api;
  late _Window window;
  late _WireGuard wireGuard;
  late AppController controller;

  setUp(() {
    api = _Api();
    window = _Window();
    wireGuard = _WireGuard()
      ..connected = true
      ..protectionActive = true;
    controller =
        fixtures.makeController(api: api, window: window, wg: wireGuard)
          ..isInitialized = true
          ..profile = fixtures.account
          ..currentDeviceId = fixtures.device.deviceId
          ..activeProtocol = VpnProtocol.wireGuard
          ..vpnStatus = VpnStatus.connected;
    addTearDown(controller.dispose);
  });

  test('session end joins the pending stop of a connected tunnel', () async {
    final pending = controller.disconnectVpn();
    await wireGuard.disconnectStarted.future;
    expect(controller.vpnStatus, VpnStatus.disconnecting);
    expect(controller.requiresExplicitDisconnect, isFalse);
    await cleanUpForSessionEnd(controller, window: window);
    await pumpEventQueue();
    expect(window.calls, ['begin']);
    wireGuard.disconnectReply.complete();
    await pending;
    await pumpEventQueue();
    expect(wireGuard.disconnectCalls, 1);
    expect(window.calls, ['begin', 'end']);
  });

  test(
    'a refused local revocation still owes a stop before session end',
    () async {
      final removal = controller.revokeDevice(fixtures.device);
      await api.revokeStarted.future;
      await cleanUpForSessionEnd(controller, window: window);
      await pumpEventQueue();
      expect(window.calls, ['begin']);
      expect(wireGuard.disconnectStarted.isCompleted, isFalse);
      api.revokeReply.completeError(StateError('refused'));
      expect(await removal, DeviceRevocationResult.failed);
      await pumpEventQueue();
      expect(wireGuard.disconnectStarted.isCompleted, isTrue);
      expect(window.calls, ['begin']);
      wireGuard.disconnectReply.complete();
      await pumpEventQueue();
      expect(wireGuard.disconnectCalls, 1);
      expect(window.calls, ['begin', 'end']);
    },
  );

  group('AUDIT8516-313 a shutdown cancelled after the VPN was stopped', () {
    const unprotected = ('VPN déconnecté', 'VPN : non protégé');
    var waited = Completer<void>();

    setUp(() {
      waited = Completer<void>();
      controller.language = AppLanguage.french;
    });

    /// Ends the session: the VPN is stopped and Windows is told so.
    Future<void> endSession() async {
      await cleanUpForSessionEnd(
        controller,
        window: window,
        nextSurvivalCheck: () => (waited = Completer<void>()).future,
      );
      if (!wireGuard.disconnectReply.isCompleted) {
        wireGuard.disconnectReply.complete();
      }
      await pumpEventQueue();
      expect(window.calls, ['begin', 'end']);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(window.notifications, isEmpty);
    }

    /// The process is still there a few seconds later.
    Future<void> survive() async {
      if (!waited.isCompleted) waited.complete();
      await pumpEventQueue();
    }

    test('says once that the VPN is off, and does not reconnect', () async {
      await endSession();
      await survive();
      expect(window.notifications, [unprotected]);
      await survive();
      expect(window.notifications, [unprotected]);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect((wireGuard.connectCalls, wireGuard.reconnectCalls), (0, 0));
    });

    test('says nothing as long as Windows ends the session', () async {
      window.ending = true;
      await endSession();
      await survive();
      await survive();
      expect(window.notifications, isEmpty);
      window.ending = false;
      await survive();
      expect(window.notifications, [unprotected]);
    });

    test('says nothing once the VPN was turned on again', () async {
      window.ending = true;
      await endSession();
      controller
        ..vpnStatus = VpnStatus.connected
        ..notifyListeners();
      window.ending = false;
      await survive();
      expect(window.notifications, isEmpty);
    });

    test('leaves out a VPN turned on, then off again', () async {
      window.ending = true;
      await endSession();
      controller
        ..vpnStatus = VpnStatus.connected
        ..notifyListeners()
        ..vpnStatus = VpnStatus.disconnected
        ..notifyListeners();
      window.ending = false;
      await survive();
      expect(window.notifications, isEmpty);
    });

    test('says nothing with the notifications turned off', () async {
      controller.windowsNotificationsEnabled = false;
      await endSession();
      await survive();
      expect(window.notifications, isEmpty);
    });

    test('says nothing of a stop the user had asked for', () async {
      final pending = controller.disconnectVpn();
      await wireGuard.disconnectStarted.future;
      await endSession();
      await pending;
      await survive();
      expect(window.notifications, isEmpty);
    });
  });

  test('the running Windows session is not ending', () {
    expect(const WindowBridge().isSessionEnding, isFalse);
  });

  test('AUDIT8516-521 Windows says how slow a double click may be', () {
    expect(
      const WindowBridge().doubleClickTime.inMilliseconds,
      inInclusiveRange(1, 5000),
    );
  });

  test('the session deadline also bounds the wait for revocation', () async {
    final removal = controller.revokeDevice(fixtures.device);
    await api.revokeStarted.future;
    await cleanUpForSessionEnd(
      controller,
      window: window,
      deadline: Duration.zero,
    );
    await pumpEventQueue();
    expect(window.calls, ['begin', 'end']);
    api.revokeReply.completeError(StateError('refused'));
    await removal;
    await pumpEventQueue();
    expect(wireGuard.disconnectStarted.isCompleted, isFalse);
    expect(window.calls, ['begin', 'end']);
  });
}
