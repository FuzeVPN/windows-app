// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show SizedBox, ValueKey;
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/amneziawg_models.dart';
import 'package:fuzevpn_windows/core/answers.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/dns_filter.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/stealth_cache.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/main.dart' show FuzeVpnApp;

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'support/audit_fixtures.dart' as audit;

const _deviceId = 'device-test';
const _publicKey = 'synthetic-amneziawg-public-key';
const _unauthorizedProfile = ApiException(
  statusCode: HttpStatus.unauthorized,
  observedHttpStatus: HttpStatus.unauthorized,
  errorCode: 'unauthorized',
);
const _localProfileFailure = ApiException(
  statusCode: HttpStatus.unauthorized,
  errorCode: 'unauthorized',
  localErrorCode: 'broker_unavailable',
);
const _revokedWireGuardKey = ApiException(
  statusCode: HttpStatus.conflict,
  observedHttpStatus: HttpStatus.conflict,
  errorCode: 'device_identity_revoked',
);
const _legacy = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const _advertised = {..._legacy, VpnProtocol.amneziaWg};
const _source = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _advertised,
);
const _sourceDualStack = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _advertised,
  amneziaWgDualStack: true,
);
const _target = Location(
  id: 'target',
  city: 'Target',
  countryCode: 'DE',
  displayName: 'Target',
  supportedProtocols: _advertised,
);
const _sourceWithoutAmneziaWg = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _legacy,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('AUDIT-F61 a new attempt replaces the device quota card', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final api = _AmneziaApi()
      ..registerError = const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_limit',
      );
    final app = AppController(
      api: api,
      wireguard: _AmneziaWireGuard(),
      store: _AmneziaStore()
        ..killSwitchSetting = false
        ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true),
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      await app.quickConnect();
      await tester.pumpAndSettle();
      expect(find.text('Retirez un appareil existant'), findsOneWidget);

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      await tester.pumpAndSettle();
      expect(app.deviceEnrollmentIssue, isNull);
      expect(find.text('Retirez un appareil existant'), findsNothing);
      expect(
        find.text('Désactivez le tunnel fractionné pour utiliser AmneziaWG.'),
        findsOneWidget,
      );
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  for (final connecting in [false, true]) {
    test(
      'a profile 401 requires passive sign-in (connecting $connecting)',
      () async {
        final api = _AmneziaApi()..amneziaProfile = true;
        final bridge = _AmneziaWireGuard();
        final store = _AmneziaStore()..deviceId = _deviceId;
        final app = await _initialize(api, bridge, store);
        api.onGet = () => throw _unauthorizedProfile;
        if (connecting) {
          await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
          await app.quickConnect();
        } else {
          await app.refreshDevices();
        }
        await pumpEventQueue();
        expect(app.profile, isNull);
        expect(store.deviceId, isNull);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(app.isLoadingDevices, isFalse);
        expect(app.isConnectionBusy, isFalse);
        expect(app.takeResumeConnectionAfterSignIn(), isFalse);
        expect(api.attachCalls, 0);
        expect(bridge.amneziaConnects, 0);
      },
    );
  }

  test('a local profile read failure keeps the session', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, _AmneziaWireGuard(), store);
    api.onGet = () => throw _localProfileFailure;
    await app.refreshDevices();
    expect(app.profile, isNotNull);
    expect(app.takeSignInPrompt(), isFalse);
    expect(store.deviceId, _deviceId);
  });

  for (final local in [false, true]) {
    test(
      'a refused profile release expires only a refused session (local $local)',
      () async {
        final api = _AmneziaApi()
          ..amneziaProfile = true
          ..revocationError = local
              ? _localProfileFailure
              : _unauthorizedProfile;
        final bridge = _AmneziaWireGuard();
        final store = _AmneziaStore()..deviceId = _deviceId;
        final app = await _initialize(api, bridge, store);
        await app.selectLocation(audit.target);
        await app.quickConnect();
        await pumpEventQueue();
        expect(api.revokeProfileCalls, 1);
        expect(app.profile != null, local);
        expect(store.deviceId, local ? _deviceId : null);
        expect(app.takeSignInPrompt(), !local);
        if (local) {
          expect(
            app.errorMessage,
            'Le changement de serveur n’a pas pu être effectué.',
          );
        }
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(bridge.amneziaResets, 0);
        expect(bridge.connectCalls, 0);
        expect(api.wireGuardRegistrations, 0);
        expect(api.amneziaProfile, isTrue);
      },
    );
  }

  for (final error in [
    _unauthorizedProfile,
    const ApiException(
      statusCode: HttpStatus.notFound,
      observedHttpStatus: HttpStatus.notFound,
      errorCode: 'not_found',
    ),
  ]) {
    test(
      'a late direct profile ${error.statusCode} cannot undo a newer refresh',
      () async {
        final api = _OverlappingDetailApi()
          ..legacyProfile = true
          ..includeProfileMetadata = false
          ..registerError = const ApiException(
            statusCode: HttpStatus.conflict,
            observedHttpStatus: HttpStatus.conflict,
            errorCode: 'device_location_locked',
          );
        final app = await _initialize(
          api,
          _AmneziaWireGuard(),
          _AmneziaStore()..deviceId = _deviceId,
        );
        final older = Completer<AmneziaWgProfile>();
        api.nextDetail = older;
        final connecting = app.quickConnect();
        await api.detailStarted.future;
        api.amneziaProfile = true;
        await app.refreshDevices();
        expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
        older.completeError(error);
        await connecting;
        // The newer refresh stands: the profile it reported is the one
        // given back to lift the refusal, and no other profile is touched.
        expect(api.revokeProfileCalls, 1);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.profile, isNotNull);
        expect(app.takeSignInPrompt(), isFalse);
        expect(api.revokeOpenVpnCalls, 0);
      },
    );
  }

  test('AUDIT8516-141 the stop never waits for the profile read after a '
      'refused registration', () async {
    final api = _OverlappingDetailApi()
      ..legacyProfile = true
      ..includeProfileMetadata = false
      ..registerError = const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_location_locked',
      );
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    final read = Completer<AmneziaWgProfile>();
    api.nextDetail = read;
    final connecting = app.quickConnect();
    await api.detailStarted.future;
    final registrations = api.wireGuardRegistrations;

    final stopping = app.disconnectVpn();
    await pumpEventQueue();
    final early = (app.isConnectionBusy, app.vpnStatus);
    read.completeError(
      const ApiException(
        statusCode: HttpStatus.notFound,
        observedHttpStatus: HttpStatus.notFound,
        errorCode: 'not_found',
      ),
    );
    await Future.wait([connecting, stopping]);
    await pumpEventQueue();
    expect(early, (false, VpnStatus.disconnected));
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(api.revokeProfileCalls, 0);
    expect(api.revokeOpenVpnCalls, 0);
    expect(api.wireGuardRegistrations, registrations);
    expect(bridge.connectCalls, 0);
  });

  test('a late detail 404 cannot undo a newer account refresh', () async {
    final api = _OverlappingDetailApi()
      ..legacyProfile = true
      ..includeProfileMetadata = false;
    final app = await _initialize(
      api,
      _AmneziaWireGuard(),
      _AmneziaStore()..deviceId = _deviceId,
    );
    final older = Completer<AmneziaWgProfile>();
    api.nextDetail = older;
    final first = app.refreshDevices();
    await api.detailStarted.future;
    api.amneziaProfile = true;
    await app.refreshDevices();
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    older.completeError(
      const ApiException(
        statusCode: HttpStatus.notFound,
        observedHttpStatus: HttpStatus.notFound,
        errorCode: 'not_found',
      ),
    );
    await first;
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.isLoadingDevices, isFalse);
  });

  test(
    'Devices includes this PC after its first AmneziaWG connection',
    () async {
      final api = _AmneziaApi()..additionalDevices = 1;
      final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
      expect(app.devices, hasLength(1));
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      app.selectSection(AppSection.devices);
      await pumpEventQueue();
      expect(app.devices.where(app.isCurrentDevice), hasLength(1));
      expect(app.deviceLimit - app.devices.length, 3);
    },
  );

  test(
    'AUDIT-P6 full AmneziaWG node is not offered when refresh fails',
    () async {
      final api = _AuditFullNode();
      final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
      app.killSwitchEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      expect(app.selectedLocation?.id, _source.id);
      api.unavailable = true;
      await app.quickConnect();
      await pumpEventQueue();
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.serverFull,
      );
      expect(api.locationReads, 1);
      expect(app.apiReachable, isFalse);
      expect(app.selectedLocation?.id, isNot(_source.id));
      expect(app.locations.any((item) => item.id == _source.id), isFalse);
    },
  );

  testWidgets('AUDIT-P5 a released profile must cancel its pending reconnect', (
    tester,
  ) async {
    final api = _AmneziaApi()..legacyProfile = true;
    final bridge = _AuditNoReplay();
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: _AmneziaStore()..deviceId = _deviceId,
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    try {
      await app.initialize();
      app.killSwitchEnabled = false;
      app.automaticReconnectEnabled = true;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(api.attachCalls, 1);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      bridge.connected = false;
      bridge.protectionActive = false;
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      expect(app.activeProtocol, isNull);
      expect(app.requiresExplicitDisconnect, isFalse);
      // The user moves on to another server with WireGuard: the profile is
      // given back on the way, and nothing reconnects AmneziaWG behind it.
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      await app.selectLocation(audit.target);
      await app.quickConnect();
      expect(api.revokeProfileCalls, 1);
      expect(api.amneziaProfile, isFalse);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      await tester.pump(const Duration(seconds: 4));
      for (var i = 0; i < 10; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      final state = (
        api.attachCalls,
        bridge.reconnectCalls,
        api.amneziaProfile,
      );
      expect(state, (1, 0, false));
    } finally {
      app.dispose();
    }
  });

  for (final killSwitch in [false, true]) {
    testWidgets('AUDIT8516-103 a split tunnel turned on since the connection '
        'refuses the AmneziaWG resume like a connection '
        '(kill switch turned on too: $killSwitch)', (tester) async {
      final bridge = _AmneziaWireGuard();
      final app = AppController(
        api: _AmneziaApi(),
        wireguard: bridge,
        store: _AmneziaStore(),
        window: audit.ProbeWindow(),
        openVpn: audit.ProbeOpenVpn(),
        updates: _NoUpdates(),
      );
      try {
        await app.initialize();
        app.killSwitchEnabled = false;
        app.automaticReconnectEnabled = true;
        await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        bridge.connected = false;
        bridge.protectionActive = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.canChangeNetworkProtection, isTrue);

        app.killSwitchEnabled = killSwitch;
        app.splitTunnel = SplitTunnelSettings.disabled.copyWith(
          enabled: true,
          excludedRanges: [SplitTunnelRange.tryParse('198.51.100.0/24')!],
        );
        await tester.pump(const Duration(seconds: 3));
        await tester.pumpAndSettle();
        expect(app.vpnStatus, VpnStatus.error);
        expect(
          app.errorMessage,
          'Désactivez le tunnel fractionné pour utiliser AmneziaWG.',
        );
        // Refused before anything is prepared, like a connection.
        expect(bridge.reconnectCalls, 0);
        expect(bridge.protectionActive, isFalse);

        // Turned off again, the next attempt resumes the tunnel.
        app.splitTunnel = SplitTunnelSettings.disabled;
        await tester.pump(const Duration(seconds: 6));
        await tester.pumpAndSettle();
        expect(bridge.reconnectCalls, 1);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        expect(app.errorMessage, isNull);
      } finally {
        app.dispose();
      }
    });
  }

  test(
    'AUDIT-P3 a lost reply after native success does not revoke a new profile',
    () async {
      final api = _AmneziaApi();
      final bridge = _AuditLostReply();
      final app = await _initialize(api, bridge, _AmneziaStore());
      app.killSwitchEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(bridge.amneziaConnects, 1);
      expect(bridge.connected, isTrue);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(api.revokeProfileCalls, 0);
      expect(bridge.amneziaResets, 0);
    },
  );

  test('AUDIT-P4 unsupported AmneziaWG alone does not advertise WireGuard', () {
    final node = Location.fromJson({
      'id': 'only-v4',
      'city': 'Paris',
      'country_code': 'FR',
      'display_name': 'test',
      'supported_protocols': ['amneziawg'],
      'protocol_capabilities': {
        'amneziawg': {
          'protocol_versions': ['4.0'],
          'supported_ip_families': ['ipv4'],
        },
      },
    });
    expect(node.supportedProtocols, isNot(contains(VpnProtocol.wireGuard)));
  });

  test(
    'AUDIT-P1 preserve the advertised profile on a failed detail read',
    () async {
      final api = _AmneziaApi()
        ..legacyProfile = true
        ..amneziaProfile = true
        ..onGet = () => throw const FormatException('details unavailable');
      final store = _AmneziaStore()..deviceId = _deviceId;
      final bridge = _AmneziaWireGuard()..failAmnezia = true;
      final app = await _initialize(api, bridge, store);
      app.killSwitchEnabled = false;
      expect(app.devices.single.hasAmneziaWgProfile, isTrue);
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(api.profileReads, greaterThanOrEqualTo(2));
      expect(bridge.amneziaConnects, 1);
      expect(api.revokeProfileCalls, 0);
      expect(bridge.amneziaResets, 0);
      expect(api.amneziaProfile, isTrue);
    },
  );

  test(
    'AUDIT-P2 a connected server change gives the AmneziaWG profile back',
    () async {
      final api = _AmneziaApi()..amneziaProfile = true;
      final bridge = _AmneziaWireGuard()..available = false;
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = _deviceId,
      );
      app.killSwitchEnabled = false;
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.devices.single.hasAmneziaWgProfile, isTrue);
      final result = await app.prepareLocationChange(audit.target);
      expect(result, LocationChangePreparation.confirmationRequired);
      await app.confirmPreparedLocationChange();
      // Nobody removed anything by hand: the profile that held the old
      // server is gone and the same device now sits on the new one.
      expect(api.revokeProfileCalls, 1);
      expect(api.deviceLocation.id, audit.target.id);
      expect(app.pendingTargetLocation, isNull);
      expect(app.errorMessage, isNull);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.selectedLocation?.id, audit.target.id);
      expect(app.currentDeviceId, _deviceId);
    },
  );

  test('a server change under AmneziaWG attaches the profile again', () async {
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..targetAdvertised = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(api.attachCalls, 1);

    final result = await app.prepareLocationChange(_target);
    expect(result, LocationChangePreparation.confirmationRequired);
    await app.confirmPreparedLocationChange();

    expect(app.errorMessage, isNull);
    expect(api.revokeProfileCalls, 1);
    expect(bridge.amneziaResets, 1);
    expect(api.deviceLocation.id, _target.id);
    expect(api.attachCalls, 2);
    expect(api.createCalls, 0);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(app.selectedLocation?.id, _target.id);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.currentDeviceId, _deviceId);
    expect(store.deviceId, _deviceId);
  });

  test('a profile the server keeps stops the server change cleanly', () async {
    final api = _AmneziaApi()
      ..amneziaProfile = true
      ..failRevocation = true;
    final bridge = _AmneziaWireGuard()..available = false;
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    await app.selectLocation(audit.target);
    await app.quickConnect();

    expect(api.revokeProfileCalls, 1);
    expect(api.wireGuardRegistrations, 0);
    expect(bridge.connectCalls, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    // The message never asks the user to remove a profile.
    expect(
      app.errorMessage,
      'Le changement de serveur n’a pas pu être effectué.',
    );
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.currentDeviceId, _deviceId);
  });

  for (final cut in <Object>[
    const SocketException('connection reset'),
    const HttpException('connection closed'),
    TimeoutException('no answer'),
  ]) {
    test(
      'AUDIT151-43 une coupure pendant le changement de serveur est annoncée (${cut.runtimeType})',
      () async {
        final api = _MoveCutApi()
          ..legacyProfile = true
          ..targetAdvertised = true
          ..cut = cut;
        final bridge = _AmneziaWireGuard();
        final app = await _initialize(
          api,
          bridge,
          _AmneziaStore()
            ..deviceId = _deviceId
            ..killSwitchSetting = false,
        );
        await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        await app.selectLocation(_target);
        await app.quickConnect();
        expect(api.moves, 1);
        expect(app.vpnStatus, VpnStatus.error);
        expect(
          app.errorMessage,
          'Le changement de serveur n’a pas pu être effectué.',
        );
        expect(bridge.amneziaConnects, 0);

        // Nothing is left behind: the next attempt goes through.
        api.cut = null;
        await app.quickConnect();
        expect(app.errorMessage, isNull);
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        expect(app.tunnelLocationId, _target.id);
      },
    );
  }

  for (final (name, deviceRemoved, protocol) in [
    ('profil déjà rendu', false, VpnProtocolPreference.wireGuard),
    ('PC retiré du compte', true, VpnProtocolPreference.wireGuard),
    ('profil déjà rendu', false, VpnProtocolPreference.amneziaWg),
    ('PC retiré du compte', true, VpnProtocolPreference.amneziaWg),
  ]) {
    test(
      'AUDIT8516-145 changer de serveur aboutit : $name (${protocol.name})',
      () async {
        final api = _AmneziaApi()
          ..amneziaProfile = true
          ..legacyProfile = true
          ..targetAdvertised = true;
        final bridge = _AmneziaWireGuard();
        final store = _AmneziaStore()..deviceId = _deviceId;
        final app = await _initialize(api, bridge, store);
        await app.setProtocolPreference(protocol);
        expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
        // The server no longer holds the profile; nothing told this app.
        api
          ..amneziaProfile = false
          ..legacyProfile = !deviceRemoved
          ..revocationError = const ApiException(
            statusCode: HttpStatus.notFound,
            observedHttpStatus: HttpStatus.notFound,
            errorCode: 'not_found',
          );
        if (deviceRemoved) api.enrollmentLocation = _target;
        await app.selectLocation(_target);
        await app.quickConnect();
        expect(app.errorMessage, isNull);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, audit.target.id);
        expect(api.revokeProfileCalls, 1);
        expect(bridge.amneziaResets, 1);
        expect(app.currentDeviceId, _deviceId);
        expect(store.deviceId, _deviceId);
      },
    );
  }

  test(
    'AUDIT8516-145 a 404 the API did not write gives nothing back',
    () async {
      final api = _AmneziaApi()
        ..amneziaProfile = true
        ..revocationError = const ApiException(
          statusCode: HttpStatus.notFound,
          observedHttpStatus: HttpStatus.notFound,
          errorCode: 'api_error',
        );
      final bridge = _AmneziaWireGuard()..available = false;
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = _deviceId,
      );
      await app.selectLocation(audit.target);
      await app.quickConnect();
      expect(
        app.errorMessage,
        'Le changement de serveur n’a pas pu être effectué.',
      );
      expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
      expect(bridge.amneziaResets, 0);
      expect(api.wireGuardRegistrations, 0);
    },
  );

  testWidgets(
    'AUDIT8516-145 an automatic reconnection never enrolls a removed PC again',
    (tester) async {
      final api = _RemovedPcApi()
        ..amneziaProfile = true
        ..legacyProfile = true;
      final bridge = _AuditNoReplay()..available = false;
      final app = AppController(
        api: api,
        wireguard: bridge,
        store: _AmneziaStore()
          ..deviceId = _deviceId
          ..killSwitchSetting = false,
        window: audit.ProbeWindow(),
        openVpn: audit.ProbeOpenVpn(),
        updates: _NoUpdates(),
      );
      try {
        await app.initialize();
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        await app.selectLocation(audit.target);
        // Another client removes this PC, and its tunnel dies.
        api
          ..amneziaProfile = false
          ..legacyProfile = false;
        bridge
          ..connected = false
          ..protectionActive = false;
        final registrations = api.wireGuardRegistrations;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        for (final seconds in [3, 6, 12, 24, 48, 120]) {
          await tester.pump(Duration(seconds: seconds));
          await tester.pump();
        }
        // The attempt goes to the server chosen since, never back to the
        // former tunnel.
        expect(bridge.reconnectCalls, 0);
        // The device list tells the removal before anything is asked for.
        expect(api.revokeProfileCalls, 0);
        expect(app.currentDeviceId, isNull);
        expect(api.wireGuardRegistrations, registrations);
        expect(app.vpnStatus, isNot(VpnStatus.connected));

        await app.quickConnect();
        expect(api.wireGuardRegistrations, registrations + 1);
        expect(app.vpnStatus, VpnStatus.connected);
      } finally {
        app.dispose();
      }
    },
  );

  test(
    'an unreadable profile detail without metadata is not an absence',
    () async {
      final api = _AmneziaApi()
        ..amneziaProfile = true
        ..includeProfileMetadata = false
        ..onGet = () => throw const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
        );
      final bridge = _AmneziaWireGuard()..failAmnezia = true;
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = _deviceId,
      );
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(bridge.amneziaConnects, 1);
      expect(api.revokeProfileCalls, 0);
      expect(bridge.amneziaResets, 0);
    },
  );

  test('a profile restored by key survives a failed connection', () async {
    final api = _AmneziaApi()..acknowledgeCreation = false;
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final store = _AmneziaStore();
    final app = await _initialize(api, bridge, store);
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 0);
    expect(bridge.amneziaResets, 0);
    expect(store.deviceId, _deviceId);
  });

  test('an unconfirmed native state prevents automatic withdrawal', () async {
    final api = _AmneziaApi();
    final bridge = _UnknownState()..failAmnezia = true;
    final app = await _initialize(api, bridge, _AmneziaStore());
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 0);
    expect(bridge.amneziaResets, 0);
  });

  test('the native engine and the catalogue both gate AmneziaWG', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard()..available = false;
    final app = await _initialize(api, bridge, _AmneziaStore());

    // The catalogue stays as published; the missing engine hides the choice.
    expect(app.locations.first.supportedProtocols, _advertised);
    expect(app.amneziaWgAvailable, isFalse);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(api.createCalls, 0);
    expect(bridge.amneziaConnects, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('a refreshed catalogue adds and withdraws AmneziaWG', () async {
    final api = _AmneziaApi()..advertised = false;
    final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());

    expect(app.amneziaWgAvailable, isFalse);
    expect(app.locations.first.supportedProtocols, _legacy);
    expect(app.selectedLocation?.id, _source.id);

    api.advertised = true;
    await app.refreshLocations();
    expect(app.amneziaWgAvailable, isTrue);
    expect(app.locations.map((location) => location.id), [
      _source.id,
      audit.target.id,
    ]);
    expect(app.locations.first.supportedProtocols, _advertised);
    expect(
      app.locations.last.supportedProtocols,
      audit.target.supportedProtocols,
    );

    api.advertised = false;
    await app.refreshLocations();
    expect(app.amneziaWgAvailable, isFalse);
  });

  test('a brief node wait repeats the same enrollment', () async {
    final api = _AmneziaApi()..nodeWaits = 2;
    final store = _AmneziaStore();
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.createCalls, 3);
    expect(store.deviceId, _deviceId);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(bridge.amneziaConnects, 1);
  });

  test('a node that stays unavailable ends the attempt', () async {
    final api = _AmneziaApi()..nodeWaits = 3;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.createCalls, 3);
    expect(bridge.amneziaConnects, 0);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.nodeUnavailable,
    );
  });

  test('a location announcing IPv6 receives a dual-stack request', () async {
    final api = _AmneziaApi()..dualStackAnnounced = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [true]);
    expect(bridge.dualStackConnects, [true]);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
  });

  test('an IPv4 announcement keeps the IPv4 request', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [false]);
    expect(bridge.dualStackConnects, [false]);
  });

  test('a lost IPv6 exit falls back to an IPv4 profile once', () async {
    final api = _AmneziaApi()
      ..dualStackAnnounced = true
      ..ipv6Unavailable = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());
    final catalogueReads = api.locationReads;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [true, false]);
    expect(api.locationReads, greaterThan(catalogueReads));
    expect(bridge.dualStackConnects, [false]);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
  });

  test('a dual-stack profile is read back instead of reduced', () async {
    // The announcement was withdrawn, so the request asks for IPv4 alone.
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..amneziaProfile = true
      ..dualStackProfile = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    // The refused IPv4 request is not repeated: the profile the tunnel
    // receives is the stored dual-stack one.
    expect(api.dualStackRequests, [false]);
    expect(api.attachCalls, 1);
    expect(bridge.dualStackConnects, [true]);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
  });

  test('the same key restores a dual-stack profile of an unknown device', () async {
    final api = _AmneziaApi()..dualStackProfile = true;
    final store = _AmneziaStore();
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [false, true]);
    expect(api.profileReads, 0);
    expect(store.deviceId, _deviceId);
    expect(bridge.dualStackConnects, [true]);
  });

  test('a dual-stack profile without its IPv6 exit stays protected', () async {
    final api = _AmneziaApi()
      ..dualStackProfile = true
      ..ipv6Unavailable = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    // IPv4 is refused for this key and dual stack has no exit: no third try.
    expect(api.dualStackRequests, [false, true]);
    expect(bridge.amneziaConnects, 0);
    expect(app.activeProtocol, isNull);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test(
    'the first enrollment persists the device before polling activation',
    () async {
      final api = _AmneziaApi()..pendingOnCreation = true;
      final store = _AmneziaStore();
      final bridge = _AmneziaWireGuard();
      final app = await _initialize(api, bridge, store);
      api.onGet = () {
        expect(store.deviceId, _deviceId);
        expect(bridge.amneziaConnects, 0);
      };

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();

      expect(api.createCalls, 1);
      expect(api.profileReads, 1);
      expect(api.attachCalls, 0);
      expect(store.deviceId, _deviceId);
      expect(store.preferredProtocol, 'amneziawg');
      expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(bridge.amneziaConnects, 1);
      expect(bridge.connectCalls, 0);
    },
  );

  test(
    'attach and release preserve the logical device and its WireGuard profile',
    () async {
      final api = _AmneziaApi()..legacyProfile = true;
      final store = _AmneziaStore()..deviceId = _deviceId;
      final bridge = _AmneziaWireGuard();
      final app = await _initialize(api, bridge, store);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(api.createCalls, 0);
      expect(api.attachCalls, 1);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.currentDeviceHasAmneziaWgProfile, isTrue);

      // Leaving for a server without AmneziaWG, with WireGuard.
      await app.disconnectVpn();
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      await app.selectLocation(audit.target);
      await app.quickConnect();
      expect(api.revokeProfileCalls, 1);
      expect(api.revoked, isFalse);
      expect(bridge.amneziaResets, 1);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.currentDeviceId, _deviceId);
      expect(app.devices.single.hasWireGuardProfile, isTrue);
      expect(store.deviceId, _deviceId);
    },
  );

  for (final (catalogue, expected) in [
    ('dual stack', [dualStackIpFamilies]),
    ('IPv6 unavailable', [dualStackIpFamilies, null]),
    ('IPv4 only', [null]),
    ('missing location', [null]),
  ]) {
    test('WireGuard IPv6 after AmneziaWG enrollment ($catalogue)', () async {
      final api = _AmneziaApi()
        ..wireGuardIpv6 = catalogue != 'IPv4 only'
        ..ipv6Unavailable = catalogue == 'IPv6 unavailable';
      final bridge = _RecordingWireGuard();
      final app = await _initialize(api, bridge, _AmneziaStore());
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(api.createCalls, 1);
      await app.disconnectVpn();
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      if (catalogue == 'missing location') app.locations = [audit.target];
      final reads = api.locationReads;

      await app.quickConnect();

      expect(api.wireGuardFamilies, expected);
      expect(api.locationReads, reads);
      expect(api.wireGuardRegistrations, 0);
      expect(bridge.configuration.deviceId, _deviceId);
      expect(bridge.configuration.supportsIpv6, catalogue == 'dual stack');
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.errorMessage, isNull);
      expect(app.deviceEnrollmentIssue, isNull);
    });
  }

  test('WireGuard IPv6 fallback stops with the connection', () async {
    final api = _AmneziaApi()
      ..amneziaProfile = true
      ..wireGuardIpv6 = true
      ..ipv6Unavailable = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    final gate = api.attachmentGate = Completer<void>();
    final connecting = app.quickConnect();
    await pumpEventQueue();
    expect(api.wireGuardFamilies, hasLength(1));
    final stopping = app.disconnectVpn();
    gate.complete();
    await connecting;
    await stopping;
    expect(api.wireGuardFamilies, hasLength(1));
    expect(bridge.connectCalls, 0);
    expect(app.activeProtocol, isNull);
  });

  test('switches protocols on the same device at the account limit', () async {
    final api = _AmneziaApi()
      ..amneziaProfile = true
      ..includeProfileMetadata = false
      ..additionalDevices = 4;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);
    expect(app.devices, hasLength(app.deviceLimit));

    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(bridge.wireGuardDeviceIds, [_deviceId]);

    await app.disconnectVpn();
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(api.attachCalls, 1);

    await app.disconnectVpn();
    await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(bridge.wireGuardDeviceIds, [_deviceId, _deviceId]);
    expect(api.wireGuardAttachments.map((call) => call.deviceId), [
      _deviceId,
      _deviceId,
    ]);
    expect(api.wireGuardRegistrations, 0);
    expect(api.createCalls, 0);
    expect(api.revokeProfileCalls, 0);
    expect(api.revoked, isFalse);
    expect(api.amneziaProfile, isTrue);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.currentDeviceId, _deviceId);
    expect(store.deviceId, _deviceId);
  });

  test('detects an AmneziaWG profile from the device catalogue', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final bridge = _AmneziaWireGuard()..available = false;
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    expect(api.profileReads, 0);

    await app.quickConnect();

    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(api.wireGuardAttachments.single.deviceId, _deviceId);
    expect(api.wireGuardRegistrations, 0);
    expect(api.revokeProfileCalls, 0);
  });

  /// An AmneziaWG tunnel lost without a kill switch, whose automatic
  /// reconnection asks the account again.
  Future<(AppController, _AmneziaStore)> lostTunnel(
    WidgetTester tester,
    _AmneziaApi api, {
    Future<void> Function(AppController app)? meanwhile,
  }) async {
    final bridge = _AuditNoReplay();
    final store = _AmneziaStore();
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: store,
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    await app.initialize();
    app.killSwitchEnabled = false;
    app.automaticReconnectEnabled = true;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    bridge.connected = false;
    bridge.protectionActive = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.activeProtocol, isNull);
    await meanwhile?.call(app);
    // Unlike a pump, this lets the fakes check what they receive.
    for (var second = 0; second < 120; second++) {
      await tester.binding.delayed(const Duration(seconds: 1));
    }
    return (app, store);
  }

  testWidgets('AUDIT8516-155 a removal learned by an automatic reconnection '
      'does not create the device again', (tester) async {
    final api = _AmneziaApi();
    final (app, store) = await lostTunnel(
      tester,
      api,
      meanwhile: (_) async => api.amneziaProfile = false,
    );
    expect(api.createCalls, 1);
    expect(app.currentDeviceId, isNull);
    // The card asks first: a removal is no failure of the connection.
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.deviceRemoved,
    );
    expect(app.removedDeviceNotice, isNotNull);
    expect(store.removedDeviceAccountValue, audit.account.userId);

    await app.quickConnect();
    expect(api.createCalls, 2);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(app.removedDeviceNotice, isNull);
    app.dispose();
  });

  testWidgets('AUDIT8516-155 a profile given back by an automatic '
      'reconnection is no removal of this PC', (tester) async {
    final api = _AmneziaApi()..targetAdvertised = true;
    final (app, store) = await lostTunnel(
      tester,
      api,
      meanwhile: (app) => app.selectLocation(_target),
    );
    expect(api.revokeProfileCalls, 1);
    expect(app.removedDeviceNotice, isNull);
    expect(store.removedDeviceAccountValue, isNull);
    expect(api.createCalls, 2);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    app.dispose();
  });

  // Unlike a pump, this lets the fakes check what they receive.
  Future<void> elapse(WidgetTester tester, int seconds) async {
    for (var second = 0; second < seconds; second++) {
      await tester.binding.delayed(const Duration(seconds: 1));
    }
  }

  /// Lets [work] and the pauses it makes run to their end in fake time.
  Future<void> drive(WidgetTester tester, Future<void> work) async {
    var done = false;
    unawaited(work.whenComplete(() => done = true));
    for (var tick = 0; tick < 600 && !done; tick++) {
      await tester.binding.delayed(const Duration(milliseconds: 100));
    }
    expect(done, isTrue);
  }

  /// A tunnel to [_source] lost under the kill switch. The API then answers
  /// the window only once the service has prepared a connection and, when the
  /// loss is [silent], stopped that tunnel.
  Future<(AppController, _ConfinedApi, _ConfinedWireGuard, audit.ProbeWindow)>
  confined(
    WidgetTester tester, {
    required VpnProtocolPreference preference,
    required bool overAmnezia,
    bool automaticReconnect = true,
    bool killSwitch = true,
    bool ipv4Only = false,
    bool silent = false,
    bool savedProfiles = false,
    Future<void> Function(AppController app)? beforeLoss,
    _ConfinedStore? store,
    audit.ProbeOpenVpn Function(_ConfinedWireGuard bridge)? openVpn,
  }) async {
    final bridge = _ConfinedWireGuard()..appliedKillSwitch = killSwitch;
    final api = _ConfinedApi(bridge)
      ..targetAdvertised = true
      ..legacyProfile = preference == VpnProtocolPreference.automatic
      ..amneziaProfile = true;
    final window = audit.ProbeWindow();
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: (store ?? _ConfinedStore())
        ..deviceId = _deviceId
        ..ipv4OnlySetting = ipv4Only,
      window: window,
      openVpn: openVpn?.call(bridge) ?? audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    await drive(tester, app.initialize());
    app.automaticReconnectEnabled = automaticReconnect;
    app.killSwitchEnabled = killSwitch;
    if (savedProfiles) {
      // Automatic keeps on this PC what the next connections need.
      await drive(
        tester,
        app.setProtocolPreference(VpnProtocolPreference.automatic),
      );
      await drive(tester, app.prepareConnectionProfiles());
      expect(app.canResumeOffline, isTrue);
    }
    await drive(tester, app.setProtocolPreference(preference));
    await drive(tester, app.prepareConnectionProfiles());
    bridge.failConnect = overAmnezia;
    await drive(tester, app.quickConnect());
    bridge.failConnect = false;
    expect(
      app.activeProtocol,
      overAmnezia ? VpnProtocol.amneziaWg : VpnProtocol.wireGuard,
    );
    expect(app.tunnelLocationId, _source.id);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    await beforeLoss?.call(app);
    bridge.dropTunnel(silent: silent);
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
    expect(app.requiresExplicitDisconnect, isTrue);
    expect(bridge.reachesApi, isFalse);
    return (app, api, bridge, window);
  }

  Future<void> choose(
    WidgetTester tester,
    AppController app,
    Location target,
  ) async {
    expect(
      await app.prepareLocationChange(target),
      LocationChangePreparation.confirmationRequired,
    );
    await drive(tester, app.confirmPreparedLocationChange());
  }

  testWidgets('AUDIT8516-373 under the kill switch, a server chosen after a '
      'drop is reached although this PC holds an AmneziaWG profile', (
    tester,
  ) async {
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
      automaticReconnect: false,
    );
    await choose(tester, app, _target);

    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    expect(api.revokeProfileCalls, 1);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  testWidgets('AUDIT8516-373 a server confirmed before the first automatic '
      'attempt, without any network, is reached once it is back', (
    tester,
  ) async {
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
    );
    api.network = false;
    await choose(tester, app, _target);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(
      app.errorMessage,
      'Le changement de serveur n’a pas pu être effectué.',
    );
    api.network = true;
    await elapse(tester, 10);

    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    expect(bridge.reconnectCalls, 0);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  testWidgets('AUDIT8516-373 an access that expired under the block is '
      'renewed once the API can be reached', (tester) async {
    final store = _ConfinedStore();
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
      automaticReconnect: false,
      store: store,
    );
    final expired = DateTime.now().subtract(const Duration(minutes: 1));
    store.session = RenewableSession(
      tokens: SessionTokens(
        accessToken: 'a' * 43,
        expiresAt: expired,
        refreshToken: 'synthetic-refresh-token',
        refreshExpiresAt: expired.add(const Duration(days: 365)),
      ),
    );
    api.acceptedToken = 'b' * 43;
    await choose(tester, app, _target);

    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    expect(store.session!.accessToken, api.acceptedToken);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  testWidgets('AUDIT8516-373 a silent AmneziaWG engine does not keep its key '
      'once its profile is given back', (tester) async {
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.amneziaWg,
      overAmnezia: true,
      automaticReconnect: false,
    );
    // The server stopped answering: the engine is still there.
    expect(bridge.engineRunning, isTrue);
    await choose(tester, app, _target);

    expect(app.deviceEnrollmentIssue, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(app.tunnelLocationId, _target.id);
    expect(api.revokeProfileCalls, 1);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  testWidgets('AUDIT8516-373 a stop during the early preparation ends the '
      'attempt', (tester) async {
    final (app, api, bridge, window) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
    );
    final gate = bridge.prepareGate = Completer<void>();
    final requests = api.requests;
    await app.prepareLocationChange(_target);
    unawaited(app.confirmPreparedLocationChange());
    await elapse(tester, 1);
    expect(bridge.waiting, isTrue);
    expect(api.requests, requests);
    unawaited(app.disconnectVpn());
    await elapse(tester, 1);
    gate.complete();
    await elapse(tester, 300);
    await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
    await elapse(tester, 300);

    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(bridge.protectionActive, isFalse);
    expect(bridge.connectCalls + bridge.amneziaConnects, 1);
    expect(bridge.reconnectCalls, 0);
    expect(api.revokeProfileCalls, 0);
    app.dispose();
  });

  testWidgets('AUDIT8516-373 without a retained block, the account is still '
      'asked before anything is blocked', (tester) async {
    final bridge = _ConfinedWireGuard();
    final api = _ConfinedApi(bridge)
      ..targetAdvertised = true
      ..legacyProfile = true
      ..amneziaProfile = true;
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: _ConfinedStore()..deviceId = _deviceId,
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    await drive(tester, app.initialize());
    await app.selectLocation(_target);
    final prepared = <bool>[];
    api.onRevoke = () => prepared.add(bridge.protectionActive);
    await drive(tester, app.quickConnect());
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    expect(prepared, [false]);
    app.dispose();
  });

  const lostOver = [
    (VpnProtocolPreference.automatic, false),
    (VpnProtocolPreference.amneziaWg, true),
  ];

  for (final (preference, overAmnezia) in lostOver) {
    for (final ipv4Only in [false, true]) {
      testWidgets('AUDIT8516-392 without a kill switch, a server chosen in '
          'the list before the first automatic attempt is reached '
          '(${preference.name}, IPv4 only $ipv4Only)', (tester) async {
        final (app, api, bridge, _) = await confined(
          tester,
          preference: preference,
          overAmnezia: overAmnezia,
          killSwitch: false,
          ipv4Only: ipv4Only,
          silent: true,
        );
        expect(
          await app.prepareLocationChange(_target),
          LocationChangePreparation.selectedLocally,
        );
        await elapse(tester, 10);

        expect(app.errorMessage, isNull);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, _target.id);
        expect(api.revokeProfileCalls, 1);
        // IPv6 stays blocked from one tunnel to the next.
        expect(bridge.releasedBlock, !ipv4Only);
        app.dispose();
      });
    }
  }

  for (final (preference, overAmnezia) in lostOver) {
    for (final automaticReconnect in [true, false]) {
      for (final (killSwitch, ipv4Only) in [
        (false, false),
        (false, true),
        (true, false),
      ]) {
        testWidgets('AUDIT8516-392 a server confirmed after the loss of a '
            'silent tunnel is reached (${preference.name}, automatic '
            'reconnection $automaticReconnect, kill switch $killSwitch, IPv4 '
            'only $ipv4Only)', (tester) async {
          final (app, api, bridge, _) = await confined(
            tester,
            preference: preference,
            overAmnezia: overAmnezia,
            automaticReconnect: automaticReconnect,
            killSwitch: killSwitch,
            ipv4Only: ipv4Only,
            silent: true,
            beforeLoss: (app) async => expect(
              await app.prepareLocationChange(_target),
              LocationChangePreparation.confirmationRequired,
            ),
          );
          await drive(tester, app.confirmPreparedLocationChange());

          expect(app.errorMessage, isNull);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, _target.id);
          expect(api.revokeProfileCalls, 1);
          expect(bridge.releasedBlock, !killSwitch && !ipv4Only);
          app.dispose();
        });
      }
    }
  }

  testWidgets('AUDIT8516-392 without a kill switch, a chosen server that '
      'cannot be asked for leaves Internet open and is reached later', (
    tester,
  ) async {
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
      killSwitch: false,
      silent: true,
    );
    api.network = false;
    await app.prepareLocationChange(_target);
    await elapse(tester, 4);
    expect(app.vpnStatus, VpnStatus.error);
    expect(bridge.protectionActive, isFalse);
    expect(app.requiresExplicitDisconnect, isFalse);
    api.network = true;
    await elapse(tester, 60);

    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    app.dispose();
  });

  for (final killSwitch in [false, true]) {
    testWidgets('AUDIT8516-392 a lost tunnel that does not stop still blocks '
        'Internet, which the window says, until the next attempt (kill switch '
        '$killSwitch)', (tester) async {
      final (app, api, bridge, _) = await confined(
        tester,
        preference: VpnProtocolPreference.automatic,
        overAmnezia: false,
        killSwitch: killSwitch,
        silent: true,
        beforeLoss: (app) => app.prepareLocationChange(_target),
      );
      final requests = api.requests;
      bridge.failDisconnect = true;
      await drive(tester, app.confirmPreparedLocationChange());

      expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
      expect(
        app.errorMessage,
        killSwitch
            ? 'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.'
            : 'Le tunnel VPN est interrompu, mais le trafic réseau reste bloqué jusqu’à votre déconnexion.',
      );
      expect(app.requiresExplicitDisconnect, isTrue);
      expect(api.requests, requests);
      bridge.failDisconnect = false;
      await elapse(tester, 10);

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, _target.id);
      expect(bridge.releasedBlock, !killSwitch);
      app.dispose();
    });
  }

  for (final ipv4Only in [false, true]) {
    testWidgets('AUDIT8516-370 AUDIT8516-392 cancelling after an attempt that '
        'stopped the silent tunnel leaves nothing behind (IPv4 only '
        '$ipv4Only)', (tester) async {
      final (app, api, bridge, window) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
        killSwitch: false,
        ipv4Only: ipv4Only,
        silent: true,
      );
      api.network = false;
      await app.prepareLocationChange(_target);
      await elapse(tester, 4);
      expect(bridge.engineRunning, isFalse);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.requiresExplicitDisconnect, ipv4Only);
      expect(app.canDisconnectVpn, isTrue);
      await drive(tester, app.disconnectVpn());
      expect(app.canDisconnectVpn, isFalse);
      expect(app.requiresExplicitDisconnect, isFalse);
      expect(bridge.protectionActive, isFalse);

      api.network = true;
      await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
      await elapse(tester, 300);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(bridge.amneziaConnects, 1);
      expect(bridge.reconnectCalls, 0);
      app.dispose();
    });
  }

  testWidgets('AUDIT8516-234 AUDIT8516-392 once the silent tunnel is stopped, '
      'the cause of the failed recovery is shown', (tester) async {
    final (app, _, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.amneziaWg,
      overAmnezia: true,
      killSwitch: false,
      silent: true,
    );
    bridge
      ..failAmnezia = true
      ..amneziaFailure = 'runtime_unavailable';
    await app.prepareLocationChange(_target);
    await elapse(tester, 120);
    expect(bridge.amneziaConnects, greaterThan(1));
    expect(app.vpnStatus, VpnStatus.error);
    expect(app.errorMessage, installedFileMissingMessage);
    app.dispose();
  });

  Future<AppController> reopen(
    WidgetTester tester,
    AppController app, {
    required _ConfinedApi api,
    required _ConfinedWireGuard bridge,
    required _ConfinedStore store,
  }) async {
    app.dispose();
    final next = AppController(
      api: api,
      wireguard: bridge,
      store: store..killSwitchSetting = bridge.appliedKillSwitch,
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    await drive(tester, next.initialize());
    return next;
  }

  testWidgets('AUDIT8516-392 a window opened after a silent loss under the '
      'kill switch, with nothing saved, connects with Retry', (tester) async {
    final store = _ConfinedStore();
    final (first, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
      silent: true,
      store: store,
    );
    store
      ..cache = null
      ..automaticReconnectSetting = false;
    final app = await reopen(
      tester,
      first,
      api: api,
      bridge: bridge,
      store: store,
    );
    expect(app.profile, isNull);
    expect(app.offersRetryWhileBlocked, isTrue);
    await drive(tester, app.retryConnection());

    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.profile, isNotNull);
    expect(bridge.reconnectCalls, 0);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  testWidgets('AUDIT8516-392 without a kill switch, a server chosen after a '
      'silent loss is reached by a window that could not read the account', (
    tester,
  ) async {
    final store = _ConfinedStore();
    final (first, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
      killSwitch: false,
      store: store,
    );
    await drive(tester, first.disconnectVpn());
    api.accountDown = true;
    final app = await reopen(
      tester,
      first,
      api: api,
      bridge: bridge,
      store: store,
    );
    await drive(tester, app.quickConnect());
    expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
    expect(app.profile, isNull);
    bridge.dropTunnel(silent: true);
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.vpnStatus, VpnStatus.error);
    api.accountDown = false;
    await app.prepareLocationChange(_target);
    await elapse(tester, 10);

    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    app.dispose();
  });

  testWidgets('AUDIT8516-392 a stop asked for while the lost tunnel is '
      'replaced ends the attempt', (tester) async {
    final (app, api, bridge, window) = await confined(
      tester,
      preference: VpnProtocolPreference.automatic,
      overAmnezia: false,
      killSwitch: false,
      silent: true,
    );
    final gate = bridge.disconnectGate = Completer<void>();
    final requests = api.requests;
    await app.prepareLocationChange(_target);
    await elapse(tester, 4);
    expect(bridge.waiting, isTrue);
    expect(api.requests, requests);
    unawaited(app.disconnectVpn());
    await elapse(tester, 1);
    gate.complete();
    await elapse(tester, 300);
    await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
    await elapse(tester, 300);

    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(bridge.protectionActive, isFalse);
    expect(bridge.connectCalls + bridge.amneziaConnects, 1);
    expect(bridge.reconnectCalls, 0);
    expect(api.revokeProfileCalls, 0);
    app.dispose();
  });

  for (final (retry, keyFailure) in [
    ('none', null),
    ('one that could not read the key', 'storage_failure'),
    ('one that lost the key', 'key_unavailable'),
  ]) {
    testWidgets('AUDIT8516-393 OpenVPN chosen after the silent loss of an '
        'AmneziaWG tunnel replaces its engine (retry before: $retry)', (
      tester,
    ) async {
      late _ConfinedOpenVpn openVpn;
      final (app, _, bridge, _) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
        automaticReconnect: false,
        silent: true,
        savedProfiles: true,
        openVpn: (bridge) => openVpn = _ConfinedOpenVpn(bridge),
      );
      if (keyFailure != null) {
        // The service only prepared the protection: it replaced nothing.
        bridge.keyFailure = keyFailure;
        await drive(tester, app.retryConnection());
        expect(app.vpnStatus, VpnStatus.blocked);
        bridge.keyFailure = null;
      }
      expect(bridge.engineRunning, isTrue);
      expect(app.canSwitchFromBlockedAmneziaWg, isTrue);
      await drive(
        tester,
        app.chooseAmneziaWgAlternative(VpnProtocolPreference.openVpn),
      );

      expect(app.errorMessage, isNull);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(openVpn.importCalls, 1);
      expect(bridge.engineRunning, isFalse);
      // Nothing was let out from one engine to the other.
      expect(bridge.releasedBlock, isFalse);
      app.dispose();
    });
  }

  for (final delay in [100, 200, 400]) {
    testWidgets('AUDIT8516-415 a double click on another protocol does not '
        'lift the block of AmneziaWG ($delay ms)', (tester) async {
      await tester.runAsync(() async {
        final font = await File('assets/fonts/Archivo-Variable.ttf')
            .readAsBytes();
        await (FontLoader(
          'Archivo',
        )..addFont(Future.value(ByteData.sublistView(font)))).load();
      });
      tester.view.physicalSize = const Size(1064, 641);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      late _ConfinedOpenVpn openVpn;
      final (app, _, bridge, _) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
        automaticReconnect: false,
        silent: true,
        savedProfiles: true,
        // Opened first: the API answers nobody once the tunnel is lost.
        beforeLoss: (app) async {
          await tester.pumpWidget(FuzeVpnApp(controller: app));
          await tester.pumpAndSettle();
        },
        openVpn: (bridge) => openVpn = _ConfinedOpenVpn(bridge),
      );
      bridge.failReconnect = bridge.failAmnezia = true;
      await drive(tester, app.retryConnection());
      expect(app.vpnStatus, VpnStatus.blocked);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Protocole VPN'));
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 1));
      final place = Offset(410, tester.getCenter(find.text('OpenVPN')).dy);
      final gate = bridge.prepareGate = Completer<void>();
      await tester.tapAt(place);
      for (var spent = 0; spent < delay; spent += 50) {
        await tester.pump(const Duration(milliseconds: 50));
      }
      expect(app.isConnectionBusy, isTrue);
      // The page has put the stop under the pointer.
      final stop = find.byKey(const ValueKey('connection-primary-action'));
      expect(
        find.descendant(of: stop, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      expect(tester.getRect(stop).contains(place), isTrue);
      await tester.tapAt(place);
      await tester.pump(const Duration(milliseconds: 100));
      gate.complete();
      bridge.prepareGate = null;
      await elapse(tester, 5);
      await tester.pump(const Duration(seconds: 1));
      expect(bridge.releasedBlock, isFalse);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(openVpn.importCalls, 1);

      // A press of its own still stops it.
      await tester.tap(stop);
      await elapse(tester, 5);
      await tester.pump(const Duration(seconds: 1));
      expect(app.vpnStatus, VpnStatus.disconnected);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });
  }

  for (final (choice, protocol) in [
    (VpnProtocolPreference.wireGuard, VpnProtocol.wireGuard),
    (VpnProtocolPreference.openVpn, VpnProtocol.openVpn),
  ]) {
    /// The network goes down with the AmneziaWG tunnel, whose recovery is
    /// waiting between two attempts when [choice] is made.
    Future<
      (
        AppController,
        _ConfinedApi,
        _ConfinedWireGuard,
        _ConfinedOpenVpn,
        audit.ProbeWindow,
      )
    >
    outage(
      WidgetTester tester, {
      bool automaticReconnect = true,
      bool serviceRestarted = false,
    }) async {
      late _ConfinedOpenVpn openVpn;
      final (app, api, bridge, window) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
        automaticReconnect: automaticReconnect,
        savedProfiles: true,
        openVpn: (bridge) => openVpn = _ConfinedOpenVpn(bridge),
      );
      api.network = false;
      bridge
        ..failReconnect = !serviceRestarted
        ..resumeCache = !serviceRestarted
        ..failConnect = true
        ..failAmnezia = true;
      await elapse(tester, 5);
      if (serviceRestarted) {
        // The attempt gave it back the configuration saved on this PC.
        expect(bridge.amneziaConnects, 2);
        bridge
          ..failReconnect = true
          ..resumeCache = true;
      }
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(bridge.reconnectCalls, automaticReconnect ? 1 : 0);
      expect(app.isConnectionBusy, isFalse);
      expect(app.canSwitchFromBlockedAmneziaWg, isTrue);
      return (app, api, bridge, openVpn, window);
    }

    void networkBack(_ConfinedApi api, _ConfinedWireGuard bridge) {
      api.network = true;
      bridge.failReconnect = bridge.failConnect = bridge.failAmnezia = false;
    }

    for (final before in ['nothing', 'a failed retry', 'a service restart']) {
      testWidgets(
        'AUDIT8516-398 ${choice.name} chosen during an outage is what '
        'the recovery of AmneziaWG then connects with (before: $before)',
        (tester) async {
          final (app, api, bridge, openVpn, window) = await outage(
            tester,
            serviceRestarted: before == 'a service restart',
          );
          if (before == 'a failed retry') {
            await drive(tester, app.retryConnection());
            expect(bridge.amneziaConnects, 2);
            expect(app.vpnStatus, VpnStatus.blocked);
          }
          await drive(tester, app.chooseAmneziaWgAlternative(choice));
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.protocolPreference, choice);
          await elapse(tester, 120);
          expect(app.vpnStatus, VpnStatus.blocked);
          final amnezia = bridge.amneziaConnects;

          networkBack(api, bridge);
          await window.listener?.call(
            WindowsConnectivityEvent.networkAvailable,
          );
          await elapse(tester, 60);
          expect(app.errorMessage, isNull);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.activeProtocol, protocol);
          expect(app.tunnelLocationId, _source.id);
          // The service still held the AmneziaWG configuration.
          expect(bridge.reconnectCalls, 1);
          expect(bridge.amneziaConnects, amnezia);
          expect(openVpn.importCalls, protocol == VpnProtocol.openVpn ? 1 : 0);
          expect(bridge.releasedBlock, isFalse);
          app.dispose();
        },
      );
    }

    testWidgets('AUDIT8516-398 ${choice.name} chosen during an outage without '
        'the automatic reconnection waits for the user', (tester) async {
      final (app, api, bridge, openVpn, window) = await outage(
        tester,
        automaticReconnect: false,
      );
      await drive(tester, app.chooseAmneziaWgAlternative(choice));
      expect(app.vpnStatus, VpnStatus.blocked);
      final connects = bridge.connectCalls;
      networkBack(api, bridge);
      await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
      await elapse(tester, 300);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(bridge.connectCalls, connects);
      expect(bridge.reconnectCalls + openVpn.importCalls, 0);
      await drive(tester, app.retryConnection());
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, protocol);
      app.dispose();
    });

    for (final attempt in ['fails', 'connects', 'is stopped']) {
      testWidgets('${choice.name} chosen while the next attempt runs behind '
          'the dialog, which then $attempt', (tester) async {
        final (app, api, bridge, _, window) = await outage(tester);
        // Only AmneziaWG still goes unanswered.
        networkBack(api, bridge);
        bridge.failReconnect = bridge.failAmnezia = true;
        final gate = bridge.prepareGate = Completer<void>();
        await elapse(tester, 10);
        expect(bridge.waiting, isTrue);

        final choosing = app.chooseAmneziaWgAlternative(choice);
        await tester.pump();
        if (attempt == 'connects') bridge.failAmnezia = false;
        if (attempt == 'is stopped') unawaited(app.disconnectVpn());
        gate.complete();
        bridge.prepareGate = null;
        await drive(tester, choosing);
        await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
        await elapse(tester, 60);

        // The person stopped the VPN, or AmneziaWG goes through again.
        final chosen = attempt == 'fails';
        final stopped = attempt == 'is stopped';
        expect(
          app.vpnStatus,
          stopped ? VpnStatus.disconnected : VpnStatus.connected,
        );
        expect(
          app.activeProtocol,
          stopped
              ? isNull
              : chosen
              ? protocol
              : VpnProtocol.amneziaWg,
        );
        expect(
          app.protocolPreference,
          chosen ? choice : VpnProtocolPreference.amneziaWg,
        );
        expect(app.errorMessage, isNull);
        expect(bridge.releasedBlock, stopped);
        app.dispose();
      });
    }

    testWidgets('without a kill switch, ${choice.name} chosen while the next '
        'attempt runs behind the dialog leaves the recovery going', (
      tester,
    ) async {
      final (app, api, bridge, _) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
        killSwitch: false,
        savedProfiles: true,
        openVpn: _ConfinedOpenVpn.new,
      );
      // Only AmneziaWG goes unanswered, and the service resumes nothing.
      bridge
        ..resumeCache = false
        ..failAmnezia = true;
      await elapse(tester, 5);
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.requiresExplicitDisconnect, isFalse);
      final failure = app.errorMessage;
      final gate = api.devicesGate = Completer<void>();
      await elapse(tester, 10);
      expect(app.isConnectionBusy, isTrue);

      final choosing = app.chooseAmneziaWgAlternative(choice);
      await tester.pump();
      expect(
        app.errorMessage,
        'Déconnectez-vous avant de modifier le protocole VPN.',
      );
      gate.complete();
      api.devicesGate = null;
      await drive(tester, choosing);
      await elapse(tester, 1);
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, failure);
      bridge.failAmnezia = false;
      await elapse(tester, 60);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.protocolPreference, VpnProtocolPreference.amneziaWg);
      app.dispose();
    });

    for (final stop in ['during the attempt', 'after it']) {
      testWidgets('AUDIT8516-398 a stop asked for $stop with ${choice.name} '
          'ends the recovery', (tester) async {
        final (app, api, bridge, openVpn, window) = await outage(tester);
        final choosing = app.chooseAmneziaWgAlternative(choice);
        if (stop == 'after it') {
          await drive(tester, choosing);
          expect(app.vpnStatus, VpnStatus.blocked);
        } else {
          final gate = bridge.prepareGate = Completer<void>();
          await tester.pump();
          expect(app.isConnectionBusy, isTrue);
          unawaited(app.disconnectVpn());
          await elapse(tester, 1);
          gate.complete();
          bridge.prepareGate = null;
          await drive(tester, choosing);
        }
        await drive(tester, app.disconnectVpn());
        expect(app.vpnStatus, VpnStatus.disconnected);
        final connects = bridge.connectCalls;
        networkBack(api, bridge);
        await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
        await elapse(tester, 300);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.protocolPreference, choice);
        expect(bridge.connectCalls, connects);
        expect(bridge.reconnectCalls, 1);
        expect(openVpn.importCalls, 0);
        expect(bridge.protectionActive, isFalse);
        app.dispose();
      });
    }
  }

  for (final killSwitch in [true, false]) {
    for (final stops in [true, false]) {
      testWidgets('AUDIT8516-393 a window that never saw the AmneziaWG engine '
          'running replaces it with OpenVPN (kill switch $killSwitch, engine '
          'that stops: $stops)', (tester) async {
        final bridge = _ConfinedWireGuard()
          ..appliedKillSwitch = killSwitch
          ..engineRunning = true
          ..failDisconnect = !stops;
        final api = _ConfinedApi(bridge)..amneziaProfile = true;
        final openVpn = _ConfinedOpenVpn(bridge);
        final app = AppController(
          api: api,
          wireguard: bridge,
          store: _ConfinedStore()
            ..deviceId = _deviceId
            ..preferredProtocol = 'openvpn'
            ..killSwitchSetting = killSwitch,
          window: audit.ProbeWindow(),
          openVpn: openVpn,
          updates: _NoUpdates(),
        );
        await drive(tester, app.initialize());
        expect(app.vpnStatus, VpnStatus.disconnected);
        await drive(tester, app.quickConnect());

        expect(
          app.vpnStatus,
          stops ? VpnStatus.connected : isNot(VpnStatus.connected),
          reason: app.errorMessage,
        );
        expect(app.errorMessage, stops ? isNull : isNotNull);
        expect(openVpn.importCalls, stops ? 1 : 0);
        expect(bridge.engineRunning, !stops);
        app.dispose();
      });
    }
  }

  for (final block in [
    'found at the launch',
    'of a lost tunnel',
    'of a failed connection',
  ]) {
    for (final refusal in ['server_full', 'still_activating']) {
      testWidgets('AUDIT8516-385 a block $block, ended by a disconnection, '
          'prepares nothing without a kill switch ($refusal)', (tester) async {
        final bridge = _CountingWireGuard();
        final api = _RefusingApi();
        final app = AppController(
          api: api,
          wireguard: bridge,
          store: _AmneziaStore(),
          window: audit.ProbeWindow(),
          openVpn: audit.ProbeOpenVpn(),
          updates: _NoUpdates(),
        );
        if (block == 'found at the launch') {
          bridge
            ..protectionActive = true
            .._active = VpnProtocol.wireGuard;
        }
        await drive(tester, app.initialize());
        switch (block) {
          case 'of a lost tunnel':
            await drive(tester, app.quickConnect());
            expect(app.vpnStatus, VpnStatus.connected);
            bridge.connected = false;
            await app.checkTunnelHealthNow();
            await app.checkTunnelHealthNow();
            expect(app.vpnStatus, VpnStatus.blocked);
            await elapse(tester, 4);
            expect(app.vpnStatus, VpnStatus.connected);
          case 'of a failed connection':
            bridge.failConnect = true;
            await drive(tester, app.quickConnect());
            bridge.failConnect = false;
            expect(app.vpnStatus, VpnStatus.blocked);
          default:
            expect(app.vpnStatus, VpnStatus.connected);
        }
        await drive(tester, app.disconnectVpn());
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(bridge.protectionActive, isFalse);

        app.killSwitchEnabled = false;
        bridge.appliedKillSwitch = false;
        api.refusal = refusal;
        await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        await drive(tester, app.quickConnect());
        await elapse(tester, 60);

        expect(bridge.amneziaPreparations, 0);
        expect(bridge.protectionActive, isFalse);
        expect(app.requiresExplicitDisconnect, isFalse);
        expect(app.vpnStatus, VpnStatus.error);
        if (refusal == 'server_full') {
          expect(
            app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.serverFull,
          );
        } else {
          expect(
            app.errorMessage,
            'Le profil AmneziaWG est en cours d’activation. Réessayez dans quelques instants.',
          );
        }
        app.dispose();
      });
    }
  }

  for (final (preference, killSwitch) in [
    (VpnProtocolPreference.amneziaWg, true),
    (VpnProtocolPreference.automatic, true),
    (VpnProtocolPreference.amneziaWg, false),
  ]) {
    testWidgets('AUDIT8516-374 a recovery that gives the AmneziaWG profile '
        'back goes on after a failure (${preference.name}, kill switch '
        '$killSwitch)', (tester) async {
      final (app, api, bridge, _) = await confined(
        tester,
        preference: preference,
        overAmnezia: true,
      );
      if (killSwitch) {
        // The outage: the first attempt goes to the lost server.
        api.network = false;
        bridge.failReconnect = bridge.failConnect = bridge.failAmnezia = true;
        await elapse(tester, 4);
        await choose(tester, app, _target);
        expect(app.vpnStatus, VpnStatus.blocked);
        bridge.failReconnect = bridge.failConnect = bridge.failAmnezia = false;
      } else {
        app.killSwitchEnabled = false;
        bridge
          ..appliedKillSwitch = false
          ..protectionActive = false;
        await app.selectLocation(_target);
      }
      expect(api.revokeProfileCalls, 0);
      final replays = bridge.reconnectCalls;
      // The network is back, and the server refuses once more for a moment.
      api
        ..network = true
        ..busyAnswers = 1;
      for (var s = 0; s < 60 && api.busyAnswers > 0; s++) {
        await elapse(tester, 1);
      }
      expect(api.busyAnswers, 0);
      expect(api.amneziaProfile, isFalse);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      await elapse(tester, 60);

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, _target.id);
      expect(app.removedDeviceNotice, isNull);
      // Never the configuration of the profile given back.
      expect(bridge.reconnectCalls, replays);
      if (killSwitch) expect(bridge.releasedBlock, isFalse);
      app.dispose();
    });
  }

  testWidgets('AUDIT8516-374 a chosen server refused for a moment, on a PC '
      'that only had the AmneziaWG profile, is reached by the recovery', (
    tester,
  ) async {
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.amneziaWg,
      overAmnezia: true,
    );
    api.busyAnswers = 1;
    await choose(tester, app, _target);
    expect(api.revokeProfileCalls, 1);
    expect(app.currentDeviceId, isNull);
    expect(app.vpnStatus, VpnStatus.blocked);
    await elapse(tester, 60);

    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, _target.id);
    expect(app.removedDeviceNotice, isNull);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  for (final byRecovery in [true, false]) {
    testWidgets('AUDIT8516-374 back to the former server, the profile given '
        'back is not resumed (given back by '
        '${byRecovery ? 'the recovery' : 'the choice'})', (tester) async {
      final (app, api, bridge, _) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
      );
      if (byRecovery) {
        api.network = false;
        bridge.failReconnect = true;
        await elapse(tester, 4);
        await choose(tester, app, _target);
        bridge.failReconnect = false;
        api
          ..network = true
          ..busyAnswers = 1;
        for (var s = 0; s < 60 && api.busyAnswers > 0; s++) {
          await elapse(tester, 1);
        }
      } else {
        api.busyAnswers = 1;
        await choose(tester, app, _target);
      }
      expect(api.amneziaProfile, isFalse);
      final replays = bridge.reconnectCalls;
      // The service still holds the configuration, which nothing answers.
      bridge.failReconnect = true;
      await app.selectLocation(_source);
      await elapse(tester, 60);

      expect(bridge.reconnectCalls, replays);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, _source.id);
      expect(bridge.releasedBlock, isFalse);
      app.dispose();
    });
  }

  for (final during in ['the pause', 'the device list']) {
    testWidgets('AUDIT8516-374 a stop during $during ends the recovery that '
        'gave the profile back', (tester) async {
      final (app, api, bridge, window) = await confined(
        tester,
        preference: VpnProtocolPreference.amneziaWg,
        overAmnezia: true,
      );
      await app.selectLocation(_target);
      final gate = Completer<void>();
      if (during == 'the pause') {
        api.busyAnswers = 1;
      } else {
        api.onRevoke = () => api.devicesGate = gate;
      }
      for (var s = 0; s < 60 && api.revokeProfileCalls == 0; s++) {
        await elapse(tester, 1);
      }
      expect(api.revokeProfileCalls, 1);
      expect(app.isConnectionBusy, during != 'the pause');
      unawaited(app.disconnectVpn());
      await elapse(tester, 1);
      gate.complete();
      await elapse(tester, 300);
      await window.listener?.call(WindowsConnectivityEvent.networkAvailable);
      await elapse(tester, 300);

      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.activeProtocol, isNull);
      expect(bridge.protectionActive, isFalse);
      expect(bridge.amneziaConnects, 1);
      expect(app.removedDeviceNotice, isNull);
      app.dispose();
    });
  }

  testWidgets('AUDIT8516-374 a recovery that finds this PC removed from the '
      'account stops there, and enrolls nothing', (tester) async {
    final (app, api, bridge, _) = await confined(
      tester,
      preference: VpnProtocolPreference.amneziaWg,
      overAmnezia: true,
    );
    await app.selectLocation(_target);
    api.amneziaProfile = false;
    api.revocationError = const ApiException(
      statusCode: HttpStatus.notFound,
      observedHttpStatus: HttpStatus.notFound,
      errorCode: 'not_found',
    );
    final enrollments = api.createCalls;
    await elapse(tester, 300);

    // The device list tells the removal before anything is asked for.
    expect(api.revokeProfileCalls, 0);
    expect(api.createCalls, enrollments);
    expect(app.removedDeviceNotice, isNotNull);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(bridge.releasedBlock, isFalse);
    app.dispose();
  });

  test('another server is reached by giving the profile back first', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    await app.selectLocation(audit.target);
    expect(app.selectedLocation?.id, audit.target.id);

    await app.quickConnect();

    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(api.revokeProfileCalls, 1);
    expect(api.wireGuardRegistrations, 1);
    expect(api.deviceLocation.id, audit.target.id);
    expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
    expect(app.currentDeviceId, _deviceId);
  });

  for (final (status, code, message) in [
    (
      HttpStatus.notFound,
      'not_found',
      'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
    ),
    (
      HttpStatus.conflict,
      'wireguard_profile_exists',
      'Cet appareil possède déjà un profil WireGuard associé à une autre clé.',
    ),
    (
      HttpStatus.conflict,
      'device_location_locked',
      'Le changement de serveur est en cours. Réessayez dans quelques instants.',
    ),
    (
      HttpStatus.conflict,
      'location_migration_pending',
      'Le changement de serveur est en cours. Réessayez dans quelques instants.',
    ),
  ]) {
    test('an attachment failure preserves the device ($code)', () async {
      final api = _AmneziaApi()..amneziaProfile = true;
      api.attachmentErrors.add(
        ApiException(
          statusCode: status,
          observedHttpStatus: status,
          errorCode: code,
        ),
      );
      final bridge = _AmneziaWireGuard();
      final store = _AmneziaStore()..deviceId = _deviceId;
      final app = await _initialize(api, bridge, store);

      await app.quickConnect();

      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.deviceEnrollmentIssue?.message, message);
      expect(api.wireGuardAttachments.single.deviceId, _deviceId);
      expect(api.wireGuardRegistrations, 0);
      expect(api.revokeProfileCalls, 0);
      expect(api.revokeOpenVpnCalls, 0);
      expect(api.revoked, isFalse);
      expect(api.amneziaProfile, isTrue);
      expect(bridge.wireGuardResets, 0);
      expect(bridge.amneziaResets, 0);
      expect(bridge.connectCalls, 0);
      expect(store.deviceId, _deviceId);
      expect(app.currentDeviceId, _deviceId);
    });
  }

  test(
    'AUDIT8516-144 une clé illisible propose une nouvelle identité, même avec un profil AmneziaWG',
    () async {
      final api = _AmneziaApi()..amneziaProfile = true;
      final bridge = _AmneziaWireGuard()..keyUnavailable = true;
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = _deviceId,
      );
      await app.quickConnect();
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.localIdentityUnavailable,
      );
      expect(api.revoked, isFalse);
      expect(app.currentDeviceId, _deviceId);

      await app.retryAfterIdentityReset(replaceCurrentDevice: true);
      expect(api.revoked, isTrue);
      expect(bridge.wireGuardResets, 1);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
    },
  );

  test('AUDIT151-77 a lost key offers a new identity while a profile is '
      'added', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final bridge = _AmneziaWireGuard()..keyUnavailable = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, bridge, store);

    await app.quickConnect();

    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(api.wireGuardAttachments, isEmpty);
    expect(api.revoked, isFalse);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.localIdentityUnavailable,
    );

    await app.retryAfterIdentityReset(replaceCurrentDevice: true);

    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.deviceEnrollmentIssue, isNull);
    expect(bridge.wireGuardResets, 1);
    expect(api.revoked, isTrue);
    expect(api.wireGuardRegistrations, 1);
  });

  test('a revoked WireGuard key retries the same attachment once', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    api.attachmentErrors.add(_revokedWireGuardKey);
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, bridge, store);

    await app.quickConnect();

    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(api.wireGuardAttachments.map((call) => call.deviceId), [
      _deviceId,
      _deviceId,
    ]);
    expect(
      api.wireGuardAttachments.first.publicKey,
      isNot(api.wireGuardAttachments.last.publicKey),
    );
    expect(api.wireGuardRegistrations, 0);
    expect(api.revokeProfileCalls, 0);
    expect(api.revoked, isFalse);
    expect(bridge.wireGuardResets, 1);
    expect(bridge.amneziaResets, 0);
    expect(store.deviceId, _deviceId);
  });

  test('a second refused key ends the attachment attempt', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    api.attachmentErrors.addAll([
      _revokedWireGuardKey,
      _revokedWireGuardKey,
    ]);
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, bridge, store);

    await app.quickConnect();

    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(api.wireGuardAttachments, hasLength(2));
    expect(api.wireGuardRegistrations, 0);
    expect(bridge.wireGuardResets, 1);
    expect(bridge.connectCalls, 0);
    expect(store.deviceId, _deviceId);
  });

  test('a WireGuard-only device keeps using the registration path', () async {
    final api = _AmneziaApi()..legacyProfile = true;
    final app = await _initialize(
      api,
      _AmneziaWireGuard(),
      _AmneziaStore()..deviceId = _deviceId,
    );

    await app.quickConnect();

    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(api.wireGuardRegistrations, 1);
    expect(api.wireGuardAttachments, isEmpty);
  });

  test(
    'a failed AmneziaWG connection can switch while protection is armed',
    () async {
      final api = _AmneziaApi()..legacyProfile = true;
      final store = _AmneziaStore()..deviceId = _deviceId;
      final bridge = _AmneziaWireGuard()..failAmnezia = true;
      final app = await _initialize(api, bridge, store);

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canSwitchFromBlockedAmneziaWg, isTrue);
      expect(bridge.protectionActive, isTrue);

      // The profile this attempt attached is withdrawn; the device and its
      // WireGuard profile stay.
      expect(api.revokeProfileCalls, 1);
      expect(bridge.amneziaResets, 1);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.currentDeviceId, _deviceId);
      expect(store.deviceId, _deviceId);

      await app.chooseAmneziaWgAlternative(VpnProtocolPreference.wireGuard);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(bridge.disconnectCalls, 0);
      expect(bridge.prepareCalls, 1);
      expect(bridge.protectionActive, isTrue);
    },
  );

  for (final killSwitch in [true, false]) {
    test('a protocol chosen on the connection page that cannot be saved is '
        'explained there each time, and only then (kill switch: $killSwitch)',
        () async {
      final store = _AmneziaStore()
        ..deviceId = _deviceId
        ..themeUnreadable = true;
      final app = await _initialize(
        _AmneziaApi()..legacyProfile = true,
        _AmneziaWireGuard()..failAmnezia = true,
        store,
      );
      app.killSwitchEnabled = killSwitch;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
      expect(app.requiresExplicitDisconnect, killSwitch);

      store.protocolWritable = false;
      for (var press = 1; press <= 2; press++) {
        final answered = app.answers[Asked.connection];
        await app.chooseAmneziaWgAlternative(VpnProtocolPreference.wireGuard);
        expect(
          app.errorMessage,
          'Le protocole VPN n’a pas pu être enregistré sur cet ordinateur.',
        );
        expect(app.answers[Asked.connection], isNot(answered));
        expect(app.protocolPreference, VpnProtocolPreference.amneziaWg);
      }

      // What the Settings say of the unreadable theme stays there.
      store.protocolWritable = true;
      await app.chooseAmneziaWgAlternative(VpnProtocolPreference.wireGuard);
      expect(app.protocolPreference, VpnProtocolPreference.wireGuard);
      expect(app.settingsPageError, isNotNull);
      expect(app.errorMessage, isNull);
      expect(
        app.vpnStatus,
        killSwitch ? VpnStatus.connected : VpnStatus.disconnected,
      );
    });
  }

  for (final existing in [false, true]) {
    test('AUDIT8516-376 an AmneziaWG engine removed since the start asks to '
        'check the quarantine (profile already there: $existing)', () async {
      final api = _AmneziaApi()..amneziaProfile = existing;
      final bridge = _AmneziaWireGuard()
        ..failAmnezia = true
        ..amneziaFailure = 'runtime_unavailable';
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = existing ? _deviceId : null,
      );
      app.killSwitchEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();

      expect(bridge.amneziaConnects, 1);
      expect(app.vpnStatus, VpnStatus.error);
      expect(
        app.errorMessage,
        'Un fichier de FuzeVPN manque sur cet ordinateur. Vérifiez la quarantaine de votre antivirus, puis réinstallez FuzeVPN depuis son site.',
      );
    });
  }

  for (final (code, stage, cause) in [
    ('tunnel_handshake_timeout', 'other_vpn_active', otherVpnActiveMessage),
    ('runtime_unavailable', null, installedFileMissingMessage),
    ('broker_unavailable', null, localServiceUnavailableMessage),
    (portableFileUnavailableCode, null, portableFileUnavailableMessage),
    ('tunnel_failure', null, null),
  ]) {
    testWidgets('AUDIT8516-234 AUDIT8516-279 an AmneziaWG recovery that fails '
        '($code, $stage) ${cause == null ? 'keeps the general phrase' : 'says '
                  'what to do'}', (tester) async {
      final bridge = _AmneziaWireGuard();
      final app = AppController(
        api: _AmneziaApi(),
        wireguard: bridge,
        store: _AmneziaStore(),
        window: audit.ProbeWindow(),
        openVpn: audit.ProbeOpenVpn(),
        updates: _NoUpdates(),
      );
      await app.initialize();
      app
        ..killSwitchEnabled = false
        ..automaticReconnectEnabled = true;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      bridge
        ..connected = false
        ..protectionActive = false
        ..reconnectError = PlatformException(
          code: code,
          details: stage == null ? null : {'stage': stage},
        );
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();
      expect(bridge.reconnectCalls, 1);
      expect(app.vpnStatus, VpnStatus.error);
      expect(
        app.errorMessage,
        cause ??
            'La reconnexion automatique n’a pas pu être terminée. Réessayez.',
      );
      app.dispose();
    });
  }

  testWidgets('AUDIT8516-234 AUDIT8516-304 a recovery refused to a copy opened '
      'from a network share says to move its folder', (tester) async {
    final actual = applicationPath;
    applicationPath = r'\\server\share\FuzeVPN\fuzevpn_windows.exe';
    addTearDown(() => applicationPath = actual);
    for (final killSwitch in [true, false]) {
      for (final preference in [
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.amneziaWg,
      ]) {
        final bridge = _AmneziaWireGuard();
        final app = AppController(
          api: _AmneziaApi(),
          wireguard: bridge,
          store: _AmneziaStore(),
          window: audit.ProbeWindow(),
          openVpn: audit.ProbeOpenVpn(),
          updates: _NoUpdates(),
        );
        await app.initialize();
        app
          ..killSwitchEnabled = killSwitch
          ..automaticReconnectEnabled = true;
        await app.setProtocolPreference(preference);
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        bridge
          ..connected = false
          ..protectionActive = killSwitch
          ..appliedKillSwitch = killSwitch
          ..reconnectError = PlatformException(code: 'broker_unavailable');
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        await tester.pump(const Duration(minutes: 5));
        await tester.pumpAndSettle();
        expect(bridge.reconnectCalls, greaterThan(0));
        expect(
          app.vpnStatus,
          killSwitch ? VpnStatus.blocked : VpnStatus.error,
        );
        expect(
          app.errorMessage,
          contains(portableFolderUnsupportedMessage),
          reason: '$preference, kill switch $killSwitch',
        );
        app.dispose();
      }
    }
  });

  test('a new device whose first connection fails gives its place back', () async {
    final api = _AmneziaApi();
    final store = _AmneziaStore();
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.createCalls, 1);
    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 1);
    expect(bridge.amneziaResets, 1);
    expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
    expect(app.currentDeviceId, isNull);
    expect(store.deviceId, isNull);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('a profile the device already held survives a failed connection', () async {
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..amneziaProfile = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 0);
    expect(bridge.amneziaResets, 0);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
  });

  test('a profile the server keeps after a failure stays on the device', () async {
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..failRevocation = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.revokeProfileCalls, 1);
    expect(bridge.amneziaResets, 0);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
  });

  test('an enabled split tunnel refuses AmneziaWG, even with an empty list', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
    final app = await _initialize(api, bridge, store);
    expect(app.splitTunnel.enabled, isTrue);
    expect(app.splitTunnel.isActive, isFalse);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(
      app.errorMessage,
      'Désactivez le tunnel fractionné pour utiliser AmneziaWG.',
    );
    expect(api.createCalls, 0);
    expect(bridge.amneziaConnects, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('a split tunnel that only lists a domain refuses AmneziaWG', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedDomains: [SplitTunnelDomain.tryParse('example.com')!],
      );
    final app = await _initialize(api, bridge, store);
    expect(app.splitTunnel.isActive, isTrue);
    expect(app.splitTunnel.excludedRanges, isEmpty);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(
      app.errorMessage,
      'Désactivez le tunnel fractionné pour utiliser AmneziaWG.',
    );
    expect(api.createCalls, 0);
    expect(bridge.amneziaConnects, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  for (final killSwitch in [false, true]) {
    test('AUDIT8516-273 a lost AmneziaWG key offers a new identity '
        '(kill switch $killSwitch)', () async {
      final bridge = _AmneziaWireGuard()..keyFailure = 'key_unavailable';
      final app = await _initialize(_AmneziaApi(), bridge, _AmneziaStore());
      app.killSwitchEnabled = killSwitch;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.errorMessage, localIdentityUnavailableMessage);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.localIdentityUnavailable,
      );
      expect(bridge.amneziaResets, 0);

      await app.retryAfterIdentityReset(replaceCurrentDevice: true);
      expect(bridge.amneziaResets, 1);
      expect(bridge.wireGuardResets, 0);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(app.errorMessage, isNull);
    });
  }

  for (final dismissedAt in ['key', 'reset']) {
    for (final killSwitch in [false, true]) {
      test('a dismissed Windows prompt ends a new AmneziaWG identity calmly '
          '($dismissedAt, kill switch $killSwitch)', () async {
        final bridge = _DismissedPrompt()..keyFailure = 'key_unavailable';
        final app = await _initialize(_AmneziaApi(), bridge, _AmneziaStore());
        app.killSwitchEnabled = killSwitch;
        await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        await app.quickConnect();
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.localIdentityUnavailable,
        );

        bridge.dismissedAt = dismissedAt;
        await app.retryAfterIdentityReset(replaceCurrentDevice: true);
        expect(bridge.amneziaResets, 0);
        expect(bridge.amneziaConnects, 0);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(
          (app.vpnStatus, app.errorMessage),
          killSwitch
              ? (VpnStatus.blocked, connectionCancelledBlockedMessage)
              : (VpnStatus.disconnected, null),
        );
      });
    }
  }

  test('AUDIT8516-273 a passing AmneziaWG key read failure only asks to '
      'try again', () async {
    final bridge = _AmneziaWireGuard()..keyFailure = 'storage_failure';
    final app = await _initialize(_AmneziaApi(), bridge, _AmneziaStore());
    app.killSwitchEnabled = false;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(
      app.errorMessage,
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
    );
    expect(app.deviceEnrollmentIssue, isNull);
    expect(bridge.amneziaResets, 0);
  });

  for (final (cut, code, message) in const <(Object, String, String)>[
    (
      SocketException('private-network-failure'),
      'network_error',
      'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
    ),
    (
      HandshakeException('private-tls-failure'),
      'tls_handshake_failed',
      'La connexion sécurisée au service n’a pas pu être vérifiée.',
    ),
  ]) {
    for (final killSwitch in [false, true]) {
      test('an AmneziaWG enrollment without an answer names the service '
          '($code, kill switch $killSwitch)', () async {
        final api = _EnrollmentCutApi()..cut = cut;
        final bridge = _AmneziaWireGuard();
        final app = await _initialize(api, bridge, _AmneziaStore());
        app.killSwitchEnabled = killSwitch;
        await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        final trace = <(String, String?)>[];
        addTearDown(
          DiagnosticLog.observe((_, event, code) => trace.add((event, code))),
        );

        await app.quickConnect();

        expect(api.createCalls, 1);
        expect(bridge.amneziaConnects, 0);
        expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
        expect(app.errorMessage, message);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(trace, contains(('api_enrollment_failed', code)));
        expect(
          trace.map((step) => step.$1),
          isNot(contains('connection_failed')),
        );

        // The network is back: the next attempt goes through.
        api.cut = null;
        await app.retryConnection();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        expect(app.errorMessage, isNull);
      });
    }
  }

  test('a stop during an AmneziaWG enrollment hides its failure', () async {
    final api = _EnrollmentCutApi()
      ..cut = const SocketException('private-network-failure');
    final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    final trace = <String>[];
    addTearDown(DiagnosticLog.observe((_, event, _) => trace.add(event)));
    Future<void>? stopping;
    api.onCut = () => stopping = app.disconnectVpn();

    await app.quickConnect();
    await stopping;

    expect(api.createCalls, 1);
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(app.errorMessage, isNull);
    expect(trace, isNot(contains('api_enrollment_failed')));
  });

  for (final (name, lost, lostProfiles, reads)
      in const <(String, Set<int>, Set<int>, int)>[
        // The start of the window reads them, then the connection.
        ('once', {}, {}, 2),
        ('again when their answer is lost', {2}, {}, 3),
        ('again when the profile is not known', {}, {2}, 3),
      ]) {
    test('the AmneziaWG launch connection reads the devices $name', () async {
      final api = _CountedDevicesApi()
        ..legacyProfile = true
        ..lostReads = lost
        ..lostProfileReads = lostProfiles;
      final app = await _initialize(
        api,
        _AmneziaWireGuard(),
        _AmneziaLaunchStore()..deviceId = _deviceId,
      );
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(api.attachCalls, 1);
      expect(api.deviceReads, reads);
    });
  }

  test('Retry-After prevents a second AmneziaWG enrollment', () async {
    final api = _AmneziaApi()..rateLimited = true;
    final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
    app.killSwitchEnabled = false;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);

    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.rateLimited,
    );

    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(app.deviceEnrollmentIssue?.retryAfterSeconds, greaterThan(0));
  });

  test('AUDIT8516-133 une horloge Windows reculée ne change pas l’attente '
      'demandée pour AmneziaWG', () async {
    final api = _AmneziaApi()..rateLimited = true;
    var now = DateTime.utc(2026, 12, 23, 14);
    final app = await _initialize(
      api,
      _AmneziaWireGuard(),
      _AmneziaStore(),
      now: () => now,
    );
    app.killSwitchEnabled = false;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(api.createCalls, 1);

    now = now.add(const Duration(seconds: 10));
    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(app.deviceEnrollmentIssue?.retryAfterSeconds, 20);

    // Windows sets its clock right, one hour back.
    now = now.subtract(const Duration(hours: 1));
    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(app.deviceEnrollmentIssue?.retryAfterSeconds, 20);
    now = now.add(const Duration(seconds: 20));
    api.rateLimited = false;
    await app.quickConnect();
    expect(api.createCalls, 2);
    expect(app.vpnStatus, VpnStatus.connected);
  });

  for (final replayed in [false, true]) {
    test('AUDIT8516-140 un moteur OpenVPN encore en marche dans le service '
        'n’empêche pas AmneziaWG (${replayed ? 'profil préparé' : 'nouveau profil'})', () async {
      final openVpn = _LingeringOpenVpn();
      final bridge = _AmneziaWireGuard()..openVpn = openVpn;
      final app = await _initialize(
        _AmneziaApi(),
        bridge,
        _AmneziaStore(),
        openVpn: openVpn,
      );
      app.killSwitchEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      if (replayed) {
        await app.quickConnect();
        await app.disconnectVpn();
      }
      // Left by an OpenVPN tunnel lost before this window opened.
      openVpn.engineRunning = true;
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(openVpn.engineRunning, isFalse);

      // One that cannot be stopped shows no tunnel either, so its stop passes
      // for done: AmneziaWG is tried once more, refused again, and that is all.
      await app.disconnectVpn();
      openVpn
        ..engineRunning = true
        ..stuck = true;
      final refusals = bridge.refusals;
      await app.quickConnect();
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(bridge.refusals, refusals + 2);
    });
  }

  test(
    'AUDIT8516-112 AmneziaWG change de serveur malgré un profil OpenVPN sur l’appareil',
    () async {
      Future<(AppController, _OpenVpnHeldApi)> changeServer(
        VpnProtocolPreference preference, {
        required bool openVpnProfile,
      }) async {
        final api = _OpenVpnHeldApi()
          ..openVpnProfile = openVpnProfile
          ..legacyProfile = true
          ..targetAdvertised = true;
        final app = await _initialize(
          api,
          _AmneziaWireGuard(),
          _AmneziaStore()..deviceId = _deviceId,
        );
        app.killSwitchEnabled = false;
        await app.setProtocolPreference(preference);
        await app.selectLocation(_target);
        expect(app.selectedLocation?.id, _target.id);
        await app.quickConnect();
        return (app, api);
      }

      // Témoin : sans profil OpenVPN, le même changement aboutit.
      var (app, api) = await changeServer(
        VpnProtocolPreference.amneziaWg,
        openVpnProfile: false,
      );
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(api.deviceLocation.id, _target.id);
      expect(api.revokeOpenVpnCalls, 0);

      // Témoin : avec le profil OpenVPN, WireGuard le rend et aboutit.
      (app, api) = await changeServer(
        VpnProtocolPreference.wireGuard,
        openVpnProfile: true,
      );
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(api.deviceLocation.id, _target.id);
      expect(api.revokeOpenVpnCalls, 1);

      (app, api) = await changeServer(
        VpnProtocolPreference.amneziaWg,
        openVpnProfile: true,
      );
      final messages = [
        app.deviceEnrollmentIssue?.message ?? app.errorMessage,
      ];
      if (app.activeProtocol == null) {
        await app.quickConnect();
        messages.add(app.deviceEnrollmentIssue?.message ?? app.errorMessage);
      }
      expect(
        (app.activeProtocol, api.revokeOpenVpnCalls, api.deviceLocation.id),
        (VpnProtocol.amneziaWg, 1, _target.id),
        reason:
            'messages : $messages ; inscriptions refusées : '
            '${api.wireGuardRegistrations} ; rattachements AmneziaWG : '
            '${api.attachCalls}',
      );
      expect(app.selectedLocation?.id, _target.id);
      expect(app.currentDeviceId, _deviceId);
    },
  );

  test(
    'AUDIT8516-112 giving the OpenVPN profile back never releases a retained kill switch',
    () async {
      final api = _OpenVpnHeldApi()
        ..legacyProfile = true
        ..targetAdvertised = true;
      final bridge = _AmneziaWireGuard();
      final openVpn = _RetainedOpenVpn(() => bridge.protectionActive);
      final app = AppController(
        api: api,
        wireguard: bridge,
        store: _AmneziaStore()..deviceId = _deviceId,
        window: audit.ProbeWindow(),
        openVpn: openVpn,
        updates: _NoUpdates(),
      );
      addTearDown(app.dispose);
      await app.initialize();
      app.automaticReconnectEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.openVpn);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.openVpn);
      // The tunnel drops: OpenVPN's kill switch stays.
      openVpn.connected = false;
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      expect(app.vpnStatus, VpnStatus.blocked);
      app
        ..protocolPreference = VpnProtocolPreference.amneziaWg
        ..vpnProtocol = VpnProtocol.amneziaWg
        ..selectedLocation = _target;
      await app.retryConnection();
      expect(openVpn.coveredStops, [true]);
      expect(api.revokeOpenVpnCalls, 1);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(api.deviceLocation.id, _target.id);
    },
  );
}

/// An engine without a tunnel: nothing but a stop or a refusal tells of it.
class _LingeringOpenVpn extends audit.ProbeOpenVpn {
  bool engineRunning = false;
  bool stuck = false;

  void _stop() {
    if (stuck) throw PlatformException(code: 'openvpn_stop_timeout');
    engineRunning = false;
  }

  @override
  Future<void> disconnect() async {
    _stop();
    await super.disconnect();
  }

  @override
  Future<void> suspendForMigration() async => _stop();
}

/// Records whether another engine already held the protection when OpenVPN
/// was stopped.
class _RetainedOpenVpn extends audit.ProbeOpenVpn {
  _RetainedOpenVpn(this.covered);
  final bool Function() covered;
  final coveredStops = <bool>[];

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<void> disconnect() async {
    coveredStops.add(covered());
    await super.disconnect();
  }
}

Future<AppController> _initialize(
  _AmneziaApi api,
  _AmneziaWireGuard bridge,
  _AmneziaStore store, {
  DateTime Function()? now,
  audit.ProbeOpenVpn? openVpn,
}) async {
  final app = AppController(
    api: api,
    wireguard: bridge,
    store: store,
    window: audit.ProbeWindow(),
    openVpn: openVpn ?? audit.ProbeOpenVpn(),
    updates: _NoUpdates(),
    now: now,
  );
  addTearDown(app.dispose);
  await app.initialize();
  expect(app.profile?.userId, audit.account.userId);
  return app;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _AmneziaApi extends audit.ProbeApi {
  bool acknowledgeCreation = true;
  bool advertised = true;
  bool rateLimited = false;
  bool pendingOnCreation = false;
  bool legacyProfile = false;
  bool amneziaProfile = false;
  bool includeProfileMetadata = true;
  // The catalogue announces IPv6 for AmneziaWG at the source.
  bool dualStackAnnounced = false;
  bool wireGuardIpv6 = false;
  final wireGuardFamilies = <List<IpFamily>?>[];
  List<IpFamily> deviceFamilies = const [IpFamily.ipv4];
  Completer<void>? attachmentGate;
  // The node has no IPv6 exit: dual-stack requests are refused.
  bool ipv6Unavailable = false;
  // The key already holds a dual-stack profile, which is never reduced.
  bool dualStackProfile = false;
  bool failRevocation = false;
  ApiException? revocationError;
  // The destination also offers AmneziaWG.
  bool targetAdvertised = false;
  // As on the server, the device follows a WireGuard registration, which
  // is refused while an AmneziaWG profile holds its server.
  Location deviceLocation = _source;
  // Where a device enrolled by AmneziaWG alone is expected.
  Location enrollmentLocation = _source;
  int nodeWaits = 0;
  int createCalls = 0;
  int attachCalls = 0;
  int profileReads = 0;
  int revokeProfileCalls = 0;
  int revokeOpenVpnCalls = 0;
  int locationReads = 0;
  int additionalDevices = 0;
  int wireGuardRegistrations = 0;
  final wireGuardAttachments = <({String deviceId, String publicKey})>[];
  final attachmentErrors = <ApiException>[];
  final dualStackRequests = <bool>[];
  void Function()? onGet;

  @override
  Future<List<Location>> locations() async {
    locationReads++;
    return [
      !advertised
          ? _sourceWithoutAmneziaWg
          : wireGuardIpv6
          ? const Location(
              id: 'source',
              city: 'Source',
              countryCode: 'DE',
              displayName: 'Source',
              supportedProtocols: _advertised,
              supportedIpFamilies: {...dualStackIpFamilies},
            )
          : dualStackAnnounced
          ? _sourceDualStack
          : _source,
      targetAdvertised ? _target : audit.target,
    ];
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) async =>
      const DnsFilterSettings(adBlocking: false, available: false);

  void _refuseEnrollment(bool dualStack) {
    dualStackRequests.add(dualStack);
    if (nodeWaits > 0) {
      nodeWaits--;
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'node_unavailable',
        retryAfterSeconds: 1,
      );
    }
    if (dualStackProfile && !dualStack) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'amneziawg_ipv6_profile_locked',
      );
    }
    if (ipv6Unavailable && dualStack) {
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'ipv6_unavailable',
      );
    }
    dualStackProfile = dualStack;
  }

  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 5,
    devices: [
      if (legacyProfile || amneziaProfile)
        VpnDevice.fromJson({
          'device_id': _deviceId,
          'name': 'FuzeVPN — Windows',
          'location': {
            'id': deviceLocation.id,
            'city': deviceLocation.city,
            'country_code': deviceLocation.countryCode,
            'display_name': deviceLocation.displayName,
          },
          if (includeProfileMetadata)
            'profiles': [
              if (legacyProfile) {'protocol': 'wireguard', 'status': 'active'},
              if (amneziaProfile) {'protocol': 'amneziawg', 'status': 'active'},
            ],
        }),
      for (var index = 0; index < additionalDevices; index++)
        VpnDevice(
          deviceId: 'other-device-$index',
          name: 'Other device',
          location: _source,
          createdAt: null,
        ),
    ],
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardRegistrations++;
    final moves = locationId != deviceLocation.id;
    if (moves && amneziaProfile) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_location_locked',
      );
    }
    final configuration = await super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
    if (moves) {
      deviceLocation = locationId == _source.id
          ? _source
          : targetAdvertised
          ? _target
          : audit.target;
      legacyProfile = true;
    }
    return configuration;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardAttachments.add((deviceId: deviceId, publicKey: publicKey));
    expect(deviceId, _deviceId);
    wireGuardFamilies.add(ipFamilies);
    await attachmentGate?.future;
    if (attachmentErrors.isNotEmpty) throw attachmentErrors.removeAt(0);
    if (ipv6Unavailable && ipFamilies?.contains(IpFamily.ipv6) == true) {
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'ipv6_unavailable',
      );
    }
    deviceFamilies = ipFamilies ?? deviceFamilies;
    final dual = deviceFamilies.contains(IpFamily.ipv6);
    legacyProfile = true;
    return DeviceConfiguration(
      deviceId: _deviceId,
      address: '10.0.0.2/32',
      ipFamilies: deviceFamilies,
      addresses: ['10.0.0.2/32', if (dual) 'fd00::2/128'],
      dns: const ['10.0.0.1'],
      serverPublicKey: 'synthetic-wireguard-server-key',
      endpoint: '192.0.2.1:51820',
      allowedIps: ['0.0.0.0/0', if (dual) '::/0'],
    );
  }

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    revokeOpenVpnCalls++;
  }

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    createCalls++;
    expect(name, isNotEmpty);
    expect(publicKey, _publicKey);
    // Without another profile, the device is created on the chosen server.
    if (!legacyProfile && locationId == _target.id && targetAdvertised) {
      enrollmentLocation = _target;
    }
    expect(locationId, enrollmentLocation.id);
    deviceLocation = enrollmentLocation;
    if (rateLimited) {
      throw const ApiException(
        statusCode: HttpStatus.tooManyRequests,
        observedHttpStatus: HttpStatus.tooManyRequests,
        errorCode: 'rate_limited',
        retryAfterSeconds: 30,
      );
    }
    _refuseEnrollment(dualStack);
    amneziaProfile = true;
    return _profile(
      ready: !pendingOnCreation,
      created: !pendingOnCreation && acknowledgeCreation,
    );
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    attachCalls++;
    expect(deviceId, _deviceId);
    expect(publicKey, _publicKey);
    expect(locationId, deviceLocation.id);
    _refuseEnrollment(dualStack);
    amneziaProfile = true;
    return _profile(created: acknowledgeCreation);
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    profileReads++;
    expect(deviceId, _deviceId);
    if (locationId != null) expect(locationId, deviceLocation.id);
    if (!amneziaProfile) {
      throw const ApiException(
        statusCode: HttpStatus.notFound,
        errorCode: 'not_found',
        observedHttpStatus: HttpStatus.notFound,
      );
    }
    onGet?.call();
    return _profile();
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    revokeProfileCalls++;
    expect(deviceId, _deviceId);
    if (revocationError case final error?) throw error;
    if (failRevocation) {
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'node_unavailable',
      );
    }
    amneziaProfile = false;
    // The refusal went with the profile that caused it.
    if (registerError?.errorCode == 'device_location_locked') {
      registerError = null;
    }
  }

  AmneziaWgProfile _profile({bool ready = true, bool created = false}) =>
      AmneziaWgProfile.fromJson(
        {
          ...amneziaWgProfileJson(ready: ready, dualStack: dualStackProfile),
          'device_id': _deviceId,
          'location_id': deviceLocation.id,
        },
        retryAfterSeconds: 1,
        createdByRequest: created,
      );
}

// AUDIT8516-112 : comme sur le serveur, un profil OpenVPN retient l'appareil
// sur son serveur jusqu'à ce qu'il soit rendu.
class _OpenVpnHeldApi extends _AmneziaApi {
  bool openVpnProfile = true;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    if (openVpnProfile && locationId != deviceLocation.id) {
      wireGuardRegistrations++;
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_location_locked',
      );
    }
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    await super.revokeOpenVpnProfile(token: token, deviceId: deviceId);
    expect(deviceId, _deviceId);
    openVpnProfile = false;
  }
}

// The network drops while the device moves to its new server.
class _MoveCutApi extends _AmneziaApi {
  Object? cut;
  int moves = 0;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    moves++;
    if (cut case final error?) throw error;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

// The network drops while the server is asked for an AmneziaWG profile.
class _EnrollmentCutApi extends _AmneziaApi {
  Object? cut;
  void Function()? onCut;

  @override
  void _refuseEnrollment(bool dualStack) {
    if (cut case final error?) {
      onCut?.call();
      throw error;
    }
    super._refuseEnrollment(dualStack);
  }
}

class _CountedDevicesApi extends _AmneziaApi {
  int deviceReads = 0;
  // The reads that get no answer, counted from 1.
  Set<int> lostReads = const {};
  Set<int> lostProfileReads = const {};

  @override
  Future<DeviceList> devices(String token) async {
    if (lostReads.contains(++deviceReads)) {
      throw const SocketException('Simulated offline');
    }
    return super.devices(token);
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    final profile = super.getAmneziaWgProfile(
      token: token,
      deviceId: deviceId,
      locationId: locationId,
    );
    if (!lostProfileReads.contains(profileReads)) return profile;
    profile.ignore();
    throw const SocketException('Simulated offline');
  }
}

class _OverlappingDetailApi extends _AmneziaApi {
  Completer<AmneziaWgProfile>? nextDetail;
  final detailStarted = Completer<void>();

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) {
    final pending = nextDetail;
    if (pending == null) {
      return super.getAmneziaWgProfile(
        token: token,
        deviceId: deviceId,
        locationId: locationId,
      );
    }
    nextDetail = null;
    detailStarted.complete();
    return pending.future;
  }
}

class _AmneziaStore extends audit.ProbeStore {
  String? deviceId;
  String? preferredProtocol;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;

  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => splitTunnel;

  @override
  Future<String?> currentDeviceId() async => deviceId;

  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;

  @override
  Future<void> clearCurrentDeviceId() async => deviceId = null;

  bool protocolWritable = true;
  @override
  Future<void> saveVpnProtocol(String value) async => protocolWritable
      ? preferredProtocol = value
      : throw PlatformException(code: 'storage_io_error');

  bool themeUnreadable = false;
  @override
  Future<String?> themeMode() async => themeUnreadable
      ? throw PlatformException(code: 'storage_io_error')
      : super.themeMode();
}

class _AmneziaLaunchStore extends _AmneziaStore {
  @override
  Future<String?> vpnProtocol() async => 'amneziawg';
  @override
  Future<String?> autoConnectOnLaunch() async => 'true';
}

class _AmneziaWireGuard extends audit.ProbeWireGuard {
  bool available = true;
  bool failAmnezia = false;
  String amneziaFailure = 'tunnel_handshake_timeout';
  // Why the stored AmneziaWG key cannot be read, until it is replaced.
  String? keyFailure;
  // Like the service, AmneziaWG is refused while this engine still runs.
  _LingeringOpenVpn? openVpn;
  int refusals = 0;
  int amneziaConnects = 0;
  int amneziaResets = 0;
  int wireGuardResets = 0;
  final wireGuardDeviceIds = <String>[];
  final dualStackConnects = <bool>[];
  VpnProtocol? _active;

  @override
  Future<bool> isAmneziaWgAvailable() async => available;

  @override
  Future<VpnProtocol?> activeProtocol() async => _active;

  bool keyUnavailable = false;
  PlatformException? reconnectError;

  @override
  Future<bool> reconnect() async {
    final resumed = await super.reconnect();
    if (reconnectError case final error?) {
      connected = false;
      throw error;
    }
    return resumed;
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    if (keyUnavailable) throw PlatformException(code: 'key_unavailable');
    return 'synthetic-wireguard-public-key-$wireGuardResets';
  }

  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    expect(accountId, audit.account.userId);
    wireGuardResets++;
    keyUnavailable = false;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await super.connect(configuration);
    wireGuardDeviceIds.add(configuration.deviceId);
    _active = VpnProtocol.wireGuard;
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async {
    expect(accountId, audit.account.userId);
    if (keyFailure case final code?) throw PlatformException(code: code);
    return _publicKey;
  }

  @override
  Future<void> prepareAmneziaWgConnection() async {
    protectionActive = true;
    _active = VpnProtocol.amneziaWg;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    if (openVpn?.engineRunning == true) {
      refusals++;
      throw PlatformException(code: 'tunnel_active');
    }
    amneziaConnects++;
    dualStackConnects.add(configuration.dualStack);
    expect(configuration.deviceId, _deviceId);
    expect(accountId, audit.account.userId);
    if (failAmnezia) throw PlatformException(code: amneziaFailure);
    _active = VpnProtocol.amneziaWg;
    connected = true;
  }

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    _active = null;
  }

  // Like the native reset, this erases the identity alone: the tunnel and
  // its network protection are stopped by a disconnection.
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    amneziaResets++;
    keyFailure = null;
    expect(accountId, audit.account.userId);
  }
}

/// The portable copy asks Windows again to start its service, and the person
/// dismisses that prompt.
class _DismissedPrompt extends _AmneziaWireGuard {
  String? dismissedAt;

  void _ask(String call) {
    if (call == dismissedAt) {
      throw PlatformException(code: connectionCancelledCode);
    }
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    _ask('key');
    return super.getOrCreatePublicKey(accountId: accountId);
  }

  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    _ask('reset');
    await super.resetAmneziaWgIdentity(accountId: accountId);
  }
}

class _RecordingWireGuard extends _AmneziaWireGuard {
  late DeviceConfiguration configuration;

  @override
  Future<void> connect(DeviceConfiguration configuration) {
    this.configuration = configuration;
    return super.connect(configuration);
  }
}

class _CountingWireGuard extends _AmneziaWireGuard {
  int amneziaPreparations = 0;

  // The service confines the PC for AmneziaWG, even without a kill switch.
  @override
  Future<void> prepareAmneziaWgConnection() async {
    amneziaPreparations++;
    await super.prepareAmneziaWgConnection();
  }
}

// The AmneziaWG enrollment never ends with a usable profile.
class _RefusingApi extends _AmneziaApi {
  String? refusal;

  @override
  void _refuseEnrollment(bool dualStack) {
    if (refusal == 'server_full') {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'server_full',
      );
    }
    super._refuseEnrollment(dualStack);
  }

  // Not before the end of the wait for its activation.
  @override
  AmneziaWgProfile _profile({bool ready = true, bool created = false}) =>
      refusal == null
      ? super._profile(ready: ready, created: created)
      : AmneziaWgProfile.fromJson({
          ...amneziaWgProfileJson(ready: false),
          'device_id': _deviceId,
          'location_id': deviceLocation.id,
        }, retryAfterSeconds: 30);
}

class _UnknownState extends _AmneziaWireGuard {
  @override
  Future<bool> isConnected() async {
    if (amneziaConnects > 0) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }
}

class _AuditFullNode extends _AmneziaApi {
  bool unavailable = false;
  @override
  Future<List<Location>> locations() async {
    if (unavailable) {
      throw const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
    }
    return super.locations();
  }

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    throw const ApiException(
      statusCode: 409,
      observedHttpStatus: 409,
      errorCode: 'server_full',
    );
  }
}

// Outside this widget test's own zone, `expect` cannot run while it pumps.
class _RemovedPcApi extends _AmneziaApi {
  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    revokeProfileCalls++;
    if (!amneziaProfile) {
      throw const ApiException(
        statusCode: HttpStatus.notFound,
        observedHttpStatus: HttpStatus.notFound,
        errorCode: 'not_found',
      );
    }
    amneziaProfile = false;
  }
}

class _AuditNoReplay extends _AmneziaWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

/// As in the service, the policy of a tunnel lets only that tunnel through:
/// the window reaches the API again once a connection is prepared.
class _ConfinedWireGuard extends _AmneziaWireGuard {
  bool _admitsWindow = false;
  bool failReconnect = false;
  // The block was lifted, even for a moment, since the tunnel was lost.
  bool releasedBlock = false;
  bool _lost = false;
  // The interface of a tunnel that no longer answers stays, and its routes
  // still take what this window sends.
  bool _silent = false;
  bool waiting = false;
  Completer<void>? prepareGate;
  Completer<void>? disconnectGate;
  // A tunnel that no longer answers keeps its engine, and that engine its key.
  bool engineRunning = false;
  int _keys = 0;

  bool get reachesApi =>
      connected || (!_silent && (!protectionActive || _admitsWindow));

  void dropTunnel({bool silent = false}) {
    connected = false;
    protectionActive = true;
    _admitsWindow = false;
    _lost = true;
    _silent = silent;
  }

  Future<void> _wait(Completer<void>? gate) async {
    if (gate == null) return;
    waiting = true;
    await gate.future;
    waiting = false;
  }

  Future<void> _prepare() async {
    await _wait(prepareGate);
    protectionActive = true;
    _admitsWindow = true;
  }

  // A connection stops the lost tunnel. Without a protection prepared for it,
  // the policy of that tunnel goes too.
  void _replaceTunnel() {
    engineRunning = _silent = false;
    if (!appliedKillSwitch && !_admitsWindow) protectionActive = false;
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final status = await super.networkProtectionStatus();
    return status.active && _admitsWindow
        ? NetworkProtectionStatus(
            active: true,
            killSwitch: status.killSwitch,
            phase: 'prepared',
          )
        : status;
  }

  @override
  Future<void> prepareNetworkProtection() async {
    await _prepare();
    await super.prepareNetworkProtection();
  }

  @override
  Future<void> prepareAmneziaWgConnection() async {
    await _prepare();
    await super.prepareAmneziaWgConnection();
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async {
    final key = await super.getOrCreateAmneziaWgPublicKey(accountId);
    return _keys == 0 ? key : '$key-$_keys';
  }

  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    if (engineRunning) throw PlatformException(code: 'tunnel_active');
    await super.resetAmneziaWgIdentity(accountId: accountId);
    _keys++;
  }

  @override
  Future<void> suspendForMigration() async {
    await super.suspendForMigration();
    engineRunning = _silent = false;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    _replaceTunnel();
    if (failConnect) throw PlatformException(code: 'tunnel_handshake_timeout');
    await super.connect(configuration);
    _admitsWindow = false;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    _replaceTunnel();
    await super.connectAmneziaWg(configuration, accountId: accountId);
    engineRunning = true;
    protectionActive = true;
    _admitsWindow = false;
  }

  @override
  Future<bool> reconnect() async {
    if (failReconnect) {
      engineRunning = false;
      reconnectCalls++;
      throw PlatformException(code: 'tunnel_handshake_timeout');
    }
    return super.reconnect();
  }

  @override
  Future<void> disconnect() async {
    await _wait(disconnectGate);
    await super.disconnect();
    if (_lost) releasedBlock = true;
    engineRunning = _silent = _admitsWindow = false;
  }
}

/// As the service, refuses OpenVPN while the AmneziaWG engine still runs.
class _ConfinedOpenVpn extends audit.ProbeOpenVpn {
  _ConfinedOpenVpn(this.native);
  final _ConfinedWireGuard native;

  void _refuse() {
    if (native.engineRunning) throw PlatformException(code: 'tunnel_active');
  }

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<void> prepareNetworkProtection() async {
    await native._wait(native.prepareGate);
    _refuse();
    await super.prepareNetworkProtection();
    // The policy changes hands: the window still reaches the API.
    protectionActive = true;
    native
      ..protectionActive = false
      .._active = null
      .._admitsWindow = true;
  }

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    _refuse();
    await super.importAndConnect(activation);
  }
}

// Keeps the activations in memory, as this suite's other settings.
class _ConfinedStore extends _AmneziaStore {
  StealthCache? cache;
  RenewableSession? session;
  bool ipv4OnlySetting = false;

  @override
  Future<String?> vpnProtocol() async =>
      preferredProtocol ?? await super.vpnProtocol();

  @override
  Future<bool> ipv4Only() async => ipv4OnlySetting;

  @override
  Future<String?> token() async => session?.accessToken ?? await super.token();
  @override
  Future<RenewableSession?> renewableSession() async => session;
  @override
  Future<void> saveRenewableSession(RenewableSession value) async =>
      session = value;

  @override
  Future<StealthCache?> stealthCache() async => cache;
  @override
  Future<void> saveStealthCache(StealthCache value) async => cache = value;
  @override
  Future<void> clearStealthCache() async => cache = null;
}

class _ConfinedApi extends _AmneziaApi {
  _ConfinedApi(this.native);
  final _ConfinedWireGuard native;
  bool network = true;
  bool accountDown = false;
  // The enrollments the server still refuses for a passing reason.
  int busyAnswers = 0;
  int requests = 0;
  void Function()? onRevoke;
  Completer<void>? devicesGate;
  // The only access the server takes; null when the tests do not look at it.
  String? acceptedToken;
  // The keys whose profile was withdrawn: the server refuses them.
  final _withdrawnKeys = <String>{};
  String? _profileKey;

  void _reach() {
    requests++;
    if (!network || !native.reachesApi) throw const SocketException('offline');
  }

  /// The client presents an access the server refused once more, renewed.
  Future<void> _authorize(String token) async {
    _reach();
    if (acceptedToken == null || token == acceptedToken) return;
    if (await retryTokenAfterUnauthorized!(token) == acceptedToken) return;
    throw _unauthorizedProfile;
  }

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    _reach();
    final expires = DateTime.now().add(const Duration(hours: 1));
    return SessionTokens(
      accessToken: acceptedToken!,
      expiresAt: expires,
      refreshToken: 'synthetic-refresh-token-2',
      refreshExpiresAt: expires.add(const Duration(days: 365)),
    );
  }

  Future<void> _enroll(String token, {String? amneziaKey}) async {
    await _authorize(token);
    if (_withdrawnKeys.contains(amneziaKey)) throw _revokedWireGuardKey;
    if (amneziaKey != null) _profileKey = amneziaKey;
    if (busyAnswers == 0) return;
    busyAnswers--;
    throw const ApiException(
      statusCode: HttpStatus.serviceUnavailable,
      observedHttpStatus: HttpStatus.serviceUnavailable,
      errorCode: 'service_unavailable',
    );
  }

  @override
  Future<UserProfile> me(String token) async {
    _reach();
    if (accountDown) throw const SocketException('offline');
    return super.me(token);
  }

  @override
  Future<List<Location>> locations() async {
    _reach();
    return super.locations();
  }

  @override
  Future<Subscription> subscription(String token) async {
    await _authorize(token);
    return super.subscription(token);
  }

  @override
  Future<DeviceList> devices(String token) async {
    await _authorize(token);
    await devicesGate?.future;
    return super.devices(token);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    await _enroll(token);
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    await _authorize(token);
    return super.attachWireGuardProfile(
      token: token,
      deviceId: deviceId,
      publicKey: publicKey,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    await _enroll(token, amneziaKey: publicKey);
    if (locationId == _source.id) enrollmentLocation = _source;
    return super.createAmneziaWgDevice(
      token: token,
      name: name,
      publicKey: _publicKey,
      locationId: locationId,
      dualStack: dualStack,
    );
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    await _enroll(token, amneziaKey: publicKey);
    return super.attachAmneziaWgProfile(
      token: token,
      deviceId: deviceId,
      publicKey: _publicKey,
      locationId: locationId,
      dualStack: dualStack,
    );
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    await _authorize(token);
    return super.getAmneziaWgProfile(
      token: token,
      deviceId: deviceId,
      locationId: locationId,
    );
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    await _authorize(token);
    await super.revokeAmneziaWgProfile(token: token, deviceId: deviceId);
    if (_profileKey case final key?) _withdrawnKeys.add(key);
    onRevoke?.call();
  }
}

class _AuditLostReply extends _AmneziaWireGuard {
  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    await super.connectAmneziaWg(configuration, accountId: accountId);
    throw PlatformException(code: 'broker_response_timeout');
  }
}
