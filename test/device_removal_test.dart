// SPDX-License-Identifier: MPL-2.0
// This PC leaving its account: signed out and forgotten from here, removed
// from another device, or bound to an earlier account.
// Synthetic fixtures only: no network, no Windows change.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/stealth_cache.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart' show FuzeVpnApp;

import 'support/audit_fixtures.dart' as f;

const _otherDevice = VpnDevice(
  deviceId: 'other-device',
  name: 'Other',
  location: f.source,
  createdAt: null,
);
const _revokedIdentity = ApiException(
  statusCode: HttpStatus.conflict,
  observedHttpStatus: HttpStatus.conflict,
  errorCode: 'device_identity_revoked',
);
const _removedNotice =
    'Ce PC a été retiré de votre compte : son accès au VPN prend fin. Relancez la connexion VPN pour l’ajouter de nouveau.';

class _Api extends f.ProbeApi {
  List<VpnDevice> deviceList = const [f.device];
  final revokedIds = <String>[];
  Object? revokeFailure;
  Object? profileFailure;
  // Answers of the next registrations; the later ones succeed.
  final registrationFailures = <Object>[];
  int registrations = 0;
  Completer<void>? registerGate;
  final registerReached = Completer<void>();

  @override
  Future<UserProfile> me(String token) async {
    if (profileFailure case final failure?) throw failure;
    return super.me(token);
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-new-session');

  @override
  Future<DeviceList> devices(String token) async =>
      DeviceList(limit: 3, devices: deviceList);

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registrations++;
    if (!registerReached.isCompleted) registerReached.complete();
    await registerGate?.future;
    if (registrationFailures.isNotEmpty) {
      throw registrationFailures.removeAt(0);
    }
    deviceList = [...deviceList, f.device];
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    revokedIds.add(deviceId);
    if (revokeFailure case final failure?) throw failure;
    deviceList = deviceList
        .where((item) => item.deviceId != deviceId)
        .toList(growable: false);
  }
}

class _Store extends f.ProbeStore {
  String? storedToken = 'audit-synthetic-token';
  String? deviceId = f.device.deviceId;
  ({String deviceId, String userId})? owner;
  String protocol = 'wireguard';

  @override
  Future<String?> token() async => storedToken;
  @override
  Future<void> saveToken(String value) async => storedToken = value;
  @override
  Future<void> clearToken() async => storedToken = null;
  @override
  Future<String?> currentDeviceId() async => deviceId;
  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;
  @override
  Future<void> clearCurrentDeviceId() async => deviceId = null;
  @override
  Future<String?> deviceAccount(String deviceId) async =>
      owner?.deviceId == deviceId ? owner!.userId : null;
  @override
  Future<void> saveDeviceAccount(String deviceId, String userId) async =>
      owner = (deviceId: deviceId, userId: userId);
  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<StealthCache?> stealthCache() async => null;
  @override
  Future<void> saveStealthCache(StealthCache value) async {}
  @override
  Future<void> clearStealthCache() async {}
  @override
  Future<String?> automaticNetworkMemory() async => null;
  @override
  Future<void> saveAutomaticNetworkMemory(String? value) async {}
}

class _WireGuard extends f.ProbeWireGuard {
  int resets = 0;
  int amneziaResets = 0;
  int recreations = 0;
  bool amneziaAvailable = false;
  bool canReconnect = true;
  // The person reads the list again while a connection is prepared.
  Future<void> Function()? onPublicKey;

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    await onPublicKey?.call();
    return super.getOrCreatePublicKey(accountId: accountId);
  }

  // A server that never answers: the connect only ends when interrupted.
  bool silentServer = false;
  int cancelCalls = 0;
  final connectReached = Completer<void>();
  final _interrupted = Completer<void>();

  @override
  Future<bool> isAmneziaWgAvailable() async => amneziaAvailable;

  @override
  Future<bool> cancelConnect() async {
    cancelCalls++;
    if (!_interrupted.isCompleted) _interrupted.complete();
    return true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    if (!silentServer) return super.connect(configuration);
    connectCalls++;
    if (!connectReached.isCompleted) connectReached.complete();
    await _interrupted.future;
    throw PlatformException(code: 'connection_cancelled');
  }

  @override
  Future<bool> reconnect() async {
    if (canReconnect) return super.reconnect();
    reconnectCalls++;
    return false;
  }

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
  @override
  Future<void> recreateIdentityForAccount(String accountId) async =>
      recreations++;

  @override
  Future<void> resetIdentity() async {
    resets++;
    await super.resetIdentity();
  }

  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async =>
      amneziaResets++;
}

class _OpenVpn extends f.ProbeOpenVpn {
  int cancelCalls = 0;
  @override
  Future<bool> cancelConnect() async {
    cancelCalls++;
    return false;
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}

  /// The cleanup runs, then the installer is refused.
  @override
  Future<bool> installPreparedUpdate({
    Future<void> Function()? beforeInstall,
  }) async {
    await beforeInstall?.call();
    return false;
  }
}

class _Controller extends AppController {
  _Controller({
    required _Api super.api,
    required _Store super.store,
    required _WireGuard super.wireguard,
    required _OpenVpn super.openVpn,
    required f.ProbeWindow super.window,
    required DateTime Function() super.now,
  }) : super(updates: _NoUpdates()) {
    language = AppLanguage.french;
  }

  DeviceForgetResult? forgetResult;
  @override
  Future<DeviceForgetResult> signOutAndForgetDevice() async =>
      forgetResult ?? await super.signOutAndForgetDevice();

  Future<void> bootstrap() => super.initialize();
  @override
  Future<void> initialize() async {}
}

class _Fixture {
  _Fixture({bool tunnelUp = false}) {
    wireGuard
      ..connected = tunnelUp
      ..protectionActive = tunnelUp;
    app = _Controller(
      api: api,
      store: store,
      wireguard: wireGuard,
      openVpn: openVpn,
      window: window,
      now: () => now,
    );
  }

  DateTime now = DateTime.utc(2026, 12, 23, 12);
  final api = _Api();
  final store = _Store();
  final wireGuard = _WireGuard();
  final openVpn = _OpenVpn();
  final window = f.ProbeWindow();
  late final _Controller app;

  bool _disposed = false;

  Future<void> start() async {
    addTearDown(_dispose);
    await app.bootstrap();
  }

  void _dispose() {
    if (_disposed) return;
    _disposed = true;
    app.dispose();
  }

  /// A widget test ends without a pending timer.
  Future<void> finish(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    _dispose();
  }

  /// Another device of the account removes this PC, and the list is read.
  Future<void> removeElsewhere() async {
    api.deviceList = const [_otherDevice];
    await app.refreshDevices();
    expect(app.currentDeviceId, isNull);
  }

  Future<void> dropTunnel({required bool protectionKept}) async {
    wireGuard
      ..connected = false
      ..protectionActive = protectionKept;
    now = now.add(const Duration(minutes: 1));
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
  }

  Future<void> emit(WindowsConnectivityEvent event) async =>
      window.listener?.call(event);
}

const _unanswered = Duration(seconds: 2);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('AUDIT8516-157 sign out and forget this device', () {
    test('during the first connection stops it and removes this PC', () async {
      final h = _Fixture()
        ..store.deviceId = null
        ..api.deviceList = const [_otherDevice];
      await h.start();
      h.api.registerGate = Completer<void>();
      final connecting = h.app.quickConnect();
      await h.api.registerReached.future;
      expect(h.app.currentDeviceId, isNull);

      final forgetting = h.app.signOutAndForgetDevice();
      await pumpEventQueue();
      // The server enrolls this PC although the connection was stopped.
      h.api.registerGate!.complete();
      await connecting;
      expect(await forgetting, DeviceForgetResult.forgotten);
      expect(h.api.revokedIds, [f.device.deviceId]);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.resets, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.currentDeviceId, isNull);
      expect(h.app.profile, isNull);
      expect(h.store.storedToken, isNull);
      expect(h.store.deviceId, isNull);
    });

    test('during an enrollment that fails erases the local identity', () async {
      final h = _Fixture()
        ..store.deviceId = null
        ..api.deviceList = const [];
      await h.start();
      h.api
        ..registerGate = Completer<void>()
        ..registrationFailures.add(const SocketException('Synthetic offline'));
      final connecting = h.app.quickConnect();
      await h.api.registerReached.future;
      final forgetting = h.app.signOutAndForgetDevice();
      await pumpEventQueue();
      h.api.registerGate!.complete();
      await connecting;
      expect(await forgetting, DeviceForgetResult.forgottenLocallyOnly);
      expect(h.api.revokedIds, isEmpty);
      expect(h.wireGuard.resets, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.profile, isNull);
    });

    test('while a preference is being saved waits for it', () async {
      final h = _Fixture()
        ..store.deviceId = null
        ..api.deviceList = const [];
      await h.start();
      h.store.selectionGate = Completer<void>();
      final saving = h.app.selectLocation(f.target);
      await pumpEventQueue();
      expect(h.store.selectionWriteStarted, isTrue);
      final forgetting = h.app.signOutAndForgetDevice();
      await pumpEventQueue();
      h.store.selectionGate!.complete();
      await saving;
      expect(await forgetting, DeviceForgetResult.forgottenLocallyOnly);
      expect(h.wireGuard.resets, 1);
      expect(h.app.profile, isNull);
    });

    testWidgets('never fails without a message', (tester) async {
      final h = _Fixture()..app.forgetResult = DeviceForgetResult.failed;
      await h.start();
      await _pump(tester, h.app);
      expect(h.app.errorMessage, isNull);
      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pumpAndSettle();
      final forget = find.byKey(const ValueKey('account-forget-device'));
      await tester.ensureVisible(forget);
      await tester.tap(forget);
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('account-forget-device-confirm')),
      );
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.',
        ),
        findsOneWidget,
      );
      await h.finish(tester);
    });
  });

  group('AUDIT151-46 a device the account no longer has', () {
    final gone = ApiException.fromResponse(
      statusCode: HttpStatus.notFound,
      body: '{"error":"not_found"}',
    );

    test('is removed from the list, not a connection failure', () async {
      final h = _Fixture()..api.deviceList = const [f.device, _otherDevice];
      await h.start();
      expect(h.app.devices, hasLength(2));
      // Another client removed it meanwhile.
      h.api
        ..deviceList = const [f.device]
        ..revokeFailure = gone;
      expect(
        await h.app.revokeDevice(_otherDevice),
        DeviceRevocationResult.revoked,
      );
      expect(h.app.devices.single.deviceId, f.device.deviceId);
      expect(h.app.deviceErrorMessage, isNull);
    });

    test('can still be forgotten on this PC', () async {
      final h = _Fixture(tunnelUp: true);
      await h.start();
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.api
        ..deviceList = const []
        ..revokeFailure = gone;
      expect(
        await h.app.signOutAndForgetDevice(),
        DeviceForgetResult.forgotten,
      );
      expect(h.wireGuard.resets, 1);
      expect(h.wireGuard.connected, isFalse);
      expect(h.app.profile, isNull);
      expect(h.app.deviceErrorMessage, isNull);
    });

    for (final failure in const [
      // Neither is the answer of the account about this device.
      ApiException(statusCode: HttpStatus.notFound, errorCode: 'not_found'),
      ApiException(
        statusCode: HttpStatus.notFound,
        observedHttpStatus: HttpStatus.notFound,
        errorCode: 'api_error',
      ),
    ]) {
      test('is not told by $failure '
          '(${failure.observedHttpStatus ?? 'local'})', () async {
        final h = _Fixture(tunnelUp: true);
        await h.start();
        h.api.revokeFailure = failure;
        expect(
          await h.app.revokeDevice(f.device),
          DeviceRevocationResult.failed,
        );
        expect(h.app.deviceErrorMessage, contains('n’a pas pu être retiré'));
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.wireGuard.resets, 0);
      });
    }
  });

  group('AUDIT8516-166 the AmneziaWG key goes with the device', () {
    test('without a known binding nor its engine', () async {
      final h = _Fixture()
        ..store.deviceId = null
        ..api.deviceList = const [];
      await h.start();
      expect(
        await h.app.signOutAndForgetDevice(),
        DeviceForgetResult.forgottenLocallyOnly,
      );
      expect(h.wireGuard.resets, 1);
      expect(h.wireGuard.amneziaResets, 1);
    });

    test('for a bound device without an announced profile', () async {
      final h = _Fixture();
      await h.start();
      expect(h.app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(
        await h.app.signOutAndForgetDevice(),
        DeviceForgetResult.forgotten,
      );
      expect(h.wireGuard.amneziaResets, 1);
    });
  });

  group('AUDIT8516-167 a connect in flight is interrupted', () {
    test('by the account sign-out', () async {
      final h = _Fixture()..wireGuard.silentServer = true;
      await h.start();
      final connecting = h.app.quickConnect();
      await h.wireGuard.connectReached.future;
      await h.app.signOut().timeout(_unanswered);
      await connecting;
      expect(h.wireGuard.cancelCalls, 1);
      expect(h.openVpn.cancelCalls, 1);
      expect(h.app.profile, isNull);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.isConnectionBusy, isFalse);
    });

    test('by the removal of this PC', () async {
      final h = _Fixture()..wireGuard.silentServer = true;
      await h.start();
      final connecting = h.app.quickConnect();
      await h.wireGuard.connectReached.future;
      expect(
        await h.app.revokeDevice(f.device).timeout(_unanswered),
        DeviceRevocationResult.revoked,
      );
      await connecting;
      expect(h.wireGuard.cancelCalls, 1);
      expect(h.openVpn.cancelCalls, 1);
      expect(h.wireGuard.resets, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.isConnectionBusy, isFalse);
    });

    test('but never a command that only disconnects', () async {
      final h = _Fixture(tunnelUp: true);
      await h.start();
      final stopping = h.app.disconnectVpn();
      await h.app.signOut();
      await stopping;
      expect(h.wireGuard.cancelCalls, 0);
      expect(h.app.profile, isNull);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    });
  });

  group('AUDIT8516-155 this PC removed from another device', () {
    testWidgets('says so, keeps the tunnel and never enrolls it unasked', (
      tester,
    ) async {
      final h = _Fixture(tunnelUp: true);
      await h.start();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.removedDeviceNotice, isNull);

      await h.removeElsewhere();
      expect(h.app.removedDeviceNotice, _removedNotice);
      // Stopping the tunnel would let traffic out without the person's say.
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.disconnectCalls, 0);

      h.wireGuard.canReconnect = false;
      await h.dropTunnel(protectionKept: true);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      await h.emit(WindowsConnectivityEvent.networkAvailable);
      await h.emit(WindowsConnectivityEvent.systemResumed);
      await tester.pump(const Duration(minutes: 5));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.api.registrations, 0);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.removedDeviceNotice, _removedNotice);

      await h.app.disconnectVpn();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.removedDeviceNotice, isNull);
      await h.app.quickConnect();
      expect(h.api.registrations, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.removedDeviceNotice, isNull);
      expect(h.store.removedDeviceAccountValue, isNull);
      await h.finish(tester);
    });

    testWidgets('keeps the reason once the tunnel is lost without a kill '
        'switch', (tester) async {
      final h = _Fixture(tunnelUp: true)..store.killSwitchSetting = false;
      await h.start();
      await h.removeElsewhere();
      await h.dropTunnel(protectionKept: false);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, contains('n’est plus protégé'));
      expect(h.app.removedDeviceNotice, _removedNotice);
      await tester.pump(const Duration(minutes: 5));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.api.registrations, 0);
      await h.finish(tester);
    });

    testWidgets('refused by the server during an automatic reconnection is '
        'not enrolled with a new identity', (tester) async {
      final h = _Fixture(tunnelUp: true)..store.killSwitchSetting = false;
      await h.start();
      // The list still shows it: only the refusal tells the removal.
      h.api.registrationFailures.add(_revokedIdentity);
      h.wireGuard.canReconnect = false;
      await h.dropTunnel(protectionKept: false);
      await tester.pump(const Duration(minutes: 5));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.api.registrations, 1);
      expect(h.wireGuard.recreations, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(
        h.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.deviceRemoved,
      );

      // The person's own request still replaces the identity.
      h.api.registrationFailures.add(_revokedIdentity);
      await h.app.quickConnect();
      expect(h.wireGuard.recreations, 1);
      expect(h.api.registrations, 3);
      expect(h.app.vpnStatus, VpnStatus.connected);
      await h.finish(tester);
    });

    testWidgets('learned during an automatic reconnection is not enrolled '
        'either', (tester) async {
      final h = _Fixture(tunnelUp: true)..store.killSwitchSetting = false;
      await h.start();
      h.api.deviceList = const [_otherDevice];
      h.wireGuard
        ..canReconnect = false
        ..onPublicKey = h.app.refreshDevices;
      await h.dropTunnel(protectionKept: false);
      await tester.pump(const Duration(minutes: 5));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.api.registrations, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(
        h.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.deviceRemoved,
      );
      expect(h.app.removedDeviceNotice, _removedNotice);

      await h.app.quickConnect();
      expect(h.api.registrations, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.removedDeviceNotice, isNull);
      await h.finish(tester);
    });

    testWidgets('explains why an abandoned update does not bring the VPN '
        'back', (tester) async {
      final h = _Fixture(tunnelUp: true);
      await h.start();
      await h.removeElsewhere();
      await h.app.installPreparedUpdate();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.removedDeviceNotice, _removedNotice);
      await tester.pump(const Duration(minutes: 5));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.api.registrations, 0);

      await h.app.quickConnect();
      expect(h.api.registrations, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.removedDeviceNotice, isNull);
      await h.finish(tester);
    });

    testWidgets('is told once, by the card that adds it again', (tester) async {
      final h = _Fixture(tunnelUp: true)..store.killSwitchSetting = false;
      await h.start();
      h.api
        ..deviceList = const [_otherDevice]
        ..registrationFailures.add(_revokedIdentity);
      h.wireGuard.canReconnect = false;
      await h.dropTunnel(protectionKept: false);
      await tester.pump(const Duration(minutes: 5));
      expect(h.app.removedDeviceNotice, _removedNotice);
      await _pump(tester, h.app);
      expect(find.text('PC retiré de votre compte'), findsOneWidget);
      expect(find.text(_removedNotice), findsNothing);
      await h.finish(tester);
    });

    testWidgets('is explained on the connection and device pages', (
      tester,
    ) async {
      final h = _Fixture(tunnelUp: true);
      await h.start();
      await _pump(tester, h.app);
      expect(find.text(_removedNotice), findsNothing);
      h.api.deviceList = const [];
      await h.app.refreshDevices();
      await tester.pumpAndSettle();
      expect(find.text(_removedNotice), findsOneWidget);
      h.app.selectSection(AppSection.devices);
      await tester.pumpAndSettle();
      expect(find.text(_removedNotice), findsOneWidget);
      // Nothing asks to turn on a VPN that is still on.
      expect(find.text('Aucun appareil VPN'), findsNothing);
      await h.finish(tester);
    });
  });

  group('AUDIT8516-156 a binding left by an earlier account', () {
    const rejected = ApiException(
      statusCode: HttpStatus.unauthorized,
      observedHttpStatus: HttpStatus.unauthorized,
      errorCode: 'unauthorized',
    );

    Future<_Fixture> signInAfterRejection({String? owner}) async {
      final h = _Fixture()
        ..wireGuard.amneziaAvailable = true
        ..store.protocol = 'automatic'
        ..api.deviceList = const [_otherDevice]
        ..api.profileFailure = rejected;
      if (owner != null) {
        h.store.owner = (deviceId: f.device.deviceId, userId: owner);
      }
      await h.start();
      expect(h.app.profile, isNull);
      expect(h.app.currentDeviceId, f.device.deviceId);
      h.api.profileFailure = null;
      expect(
        await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
        isTrue,
      );
      await pumpEventQueue();
      await h.app.prepareConnectionProfiles();
      return h;
    }

    test('is no removal for the account that signs in next', () async {
      final h = await signInAfterRejection(owner: 'earlier-user');
      expect(h.store.removedDeviceAccountValue, isNull);
      expect(h.api.registrations, 1);
      expect(h.app.currentDeviceId, f.device.deviceId);
      expect(h.store.owner, (
        deviceId: f.device.deviceId,
        userId: f.account.userId,
      ));
    });

    for (final owner in [f.account.userId, null]) {
      test('is a removal for ${owner ?? 'an unknown owner'}', () async {
        final h = await signInAfterRejection(owner: owner);
        expect(h.store.removedDeviceAccountValue, f.account.userId);
        expect(h.api.registrations, 0);
        expect(h.app.currentDeviceId, isNull);
      });
    }

    test('records its account from the device list and an enrollment', () async {
      final listed = _Fixture();
      await listed.start();
      await pumpEventQueue();
      expect(listed.store.owner?.userId, f.account.userId);

      final enrolled = _Fixture()
        ..store.deviceId = null
        ..api.deviceList = const [];
      await enrolled.start();
      expect(enrolled.store.owner, isNull);
      await enrolled.app.quickConnect();
      expect(enrolled.store.owner?.userId, f.account.userId);
    });
  });
}

Future<void> _pump(WidgetTester tester, _Controller controller) async {
  tester.view.physicalSize = const Size(1280, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}
