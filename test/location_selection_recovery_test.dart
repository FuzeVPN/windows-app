// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/controller/location_migration_tracker.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

import 'native_protection_status_fixture.dart';

const _dual = Location(
  id: 'dual',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Dual',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const _wireGuardOnly = Location(
  id: 'wg-only',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'WireGuard',
  supportedProtocols: {VpnProtocol.wireGuard},
);
const _openVpnOnly = Location(
  id: 'ovpn-only',
  city: 'London',
  countryCode: 'GB',
  displayName: 'OpenVPN',
  supportedProtocols: {VpnProtocol.openVpn},
);
const _otherOpenVpn = Location(
  id: 'ovpn-other',
  city: 'Rome',
  countryCode: 'IT',
  displayName: 'Other OpenVPN',
  supportedProtocols: {VpnProtocol.openVpn},
);
const _profile = UserProfile(
  userId: 'user-1',
  email: 'client@example.test',
  firstName: 'Client',
  emailVerified: true,
);

LocationMigration _migration(
  String target, {
  LocationMigrationStatus status = LocationMigrationStatus.ready,
}) => LocationMigration(
  migrationId: 'migration-1',
  deviceId: 'device-1',
  sourceLocationId: _dual.id,
  targetLocationId: target,
  status: status,
  retryAfterSeconds: 120,
);
VpnDevice _device(Location? location) => VpnDevice(
  deviceId: 'device-1',
  name: 'Synthetic device',
  location: location,
  createdAt: null,
);

class _Harness {
  _Harness({DateTime Function()? now}) {
    app =
        AppController(
            api: api,
            store: store,
            wireguard: wireguard,
            openVpn: openVpn,
            now: now,
          )
          ..profile = _profile
          ..locations = const [_dual, _wireGuardOnly, _openVpnOnly]
          ..selectedLocation = _dual
          ..currentDeviceId = 'device-1'
          ..devices = [_device(_dual)]
          ..realDeviceLocation = _dual
          ..openVpnRuntimeAvailable = true
          ..isLoadingLocations = false;
  }
  final api = _Api();
  final store = _Store();
  final wireguard = _WireGuard();
  final openVpn = _OpenVpn();
  late final AppController app;

  void connected(VpnProtocol protocol) {
    app
      ..protocolPreference = VpnProtocolPreference.automatic
      ..vpnProtocol = protocol
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = protocol
      ..tunnelLocationId = _dual.id;
    if (protocol == VpnProtocol.wireGuard) {
      wireguard.connected = true;
      wireguard.protectionActive = true;
    } else {
      openVpn.connected = true;
      openVpn.protectionActive = true;
    }
  }

  /// Connect asks the server for the change. Nothing blocks meanwhile, as
  /// the kill switch is off.
  Future<void> pendingMigration() async {
    app.killSwitchEnabled = false;
    app.protocolPreference = VpnProtocolPreference.openVpn;
    app.vpnProtocol = VpnProtocol.openVpn;
    api.startResult = _migration(
      _openVpnOnly.id,
      status: LocationMigrationStatus.draining,
    );
    await app.prepareLocationChange(_openVpnOnly);
    await app.quickConnect();
    expect(store.marker, isNotNull);
    expect(app.isLocationMigrationActive, isTrue);
    // That connection read the devices and stopped any tunnel first.
    api
      ..deviceCalls = 0
      ..devicesStarted = Completer<void>();
    openVpn.disconnectCalls = 0;
    wireguard.disconnectCalls = 0;
  }

  /// The session expires while [pendingMigration] is followed.
  Future<void> expireDuringMigration() async {
    await pendingMigration();
    api.pollFailure = const ApiException(
      statusCode: 401,
      observedHttpStatus: 401,
      errorCode: 'unauthorized',
    );
    await app.pollLocationMigrationNow();
    expect(app.profile, isNull);
    expect(app.currentDeviceId, isNull);
    expect(store.marker, isNotNull);
    api.pollFailure = null;
    api.pollResults = [
      _migration(_openVpnOnly.id, status: LocationMigrationStatus.draining),
    ];
  }

  Future<bool> signIn() =>
      app.signIn(email: 'client@example.test', password: 'synthetic');

  /// The person signs in again: a change the store remembers is followed.
  Future<void> signInAgain() async {
    app.profile = null;
    expect(await signIn(), isTrue);
  }

  void dispose() {
    app.dispose();
    api.close();
  }
}

void main() {
  for (final (label, preference, protocol, message) in [
    (
      'AUDIT151-81 a missing OpenVPN engine',
      VpnProtocolPreference.openVpn,
      VpnProtocol.openVpn,
      'Le composant OpenVPN intégré n’a pas pu être préparé sur cet ordinateur. Fermez puis rouvrez FuzeVPN et acceptez la demande Windows.',
    ),
    (
      'AUDIT8516-239 a missing AmneziaWG engine',
      VpnProtocolPreference.amneziaWg,
      VpnProtocol.amneziaWg,
      'AmneziaWG est indisponible sur cet ordinateur.',
    ),
  ]) {
    for (final selected in [_dual, null]) {
      test('$label is named instead of the location '
          '(${selected == null ? 'none selected' : 'one selected'})', () async {
        final h = _Harness();
        addTearDown(h.dispose);
        h.app
          ..locations = [
            const Location(
              id: 'dual',
              city: 'Frankfurt',
              countryCode: 'DE',
              displayName: 'Dual',
              supportedProtocols: {
                VpnProtocol.wireGuard,
                VpnProtocol.openVpn,
                VpnProtocol.amneziaWg,
              },
            ),
          ]
          ..selectedLocation = selected
          ..protocolPreference = preference
          ..vpnProtocol = protocol
          ..openVpnRuntimeAvailable = false;
        final section = h.app.section;
        await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.error);
        expect(
          h.app.deviceEnrollmentIssue?.message ?? h.app.errorMessage,
          message,
        );
        // No other location can help: the page does not change either.
        expect(h.app.section, section);
      });
    }
  }

  test(
    'AUDIT151-81 a location change names a missing OpenVPN engine',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h
        ..connected(VpnProtocol.openVpn)
        ..app.protocolPreference = VpnProtocolPreference.openVpn
        ..app.openVpnRuntimeAvailable = false;
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, h.app.protocolEngineIssue);
      expect(h.openVpn.suspendCalls + h.openVpn.disconnectCalls, 0);
    },
  );

  test('AUDIT8516-238 a connection stopped by a missing file asks to repair '
      'FuzeVPN', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.wireguard
      ..failPrepare = true
      ..prepareFailure = 'runtime_unavailable';
    await h.app.quickConnect();
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(
      h.app.errorMessage,
      'Un fichier de FuzeVPN manque sur cet ordinateur. Vérifiez la quarantaine de votre antivirus, puis réinstallez FuzeVPN depuis son site.',
    );
  });

  // OpenVPN enrolls this PC with its WireGuard identity: a failure there comes
  // from the other native channel.
  for (final killSwitch in [false, true]) {
    for (final (code, message) in [
      (
        'key_unavailable',
        'L’identité VPN enregistrée sur ce PC est illisible. Créez-en une nouvelle pour cet appareil uniquement.',
      ),
      (
        'storage_failure',
        'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
      ),
    ]) {
      test('AUDIT8516-241 OpenVPN names the unreadable identity of this PC '
          '($code, kill switch $killSwitch)', () async {
        final h = _Harness();
        addTearDown(h.dispose);
        h.app
          ..killSwitchEnabled = killSwitch
          ..protocolPreference = VpnProtocolPreference.openVpn
          ..vpnProtocol = VpnProtocol.openVpn
          ..currentDeviceId = null
          ..devices = const []
          ..realDeviceLocation = null;
        h.wireguard
          ..failPublicKey = true
          ..publicKeyFailure = code;
        await h.app.quickConnect();
        expect(
          h.app.vpnStatus,
          killSwitch ? VpnStatus.blocked : VpnStatus.error,
        );
        expect(h.openVpn.importCalls, 0);
        final issue = h.app.deviceEnrollmentIssue;
        // Only an identity that is lost for good is offered a replacement.
        if (code == 'key_unavailable') {
          expect(
            issue?.kind,
            DeviceEnrollmentIssueKind.localIdentityUnavailable,
          );
          expect(issue?.message, message);
        } else {
          expect(issue, isNull);
          expect(h.app.errorMessage, message);
        }
      });
    }
  }

  test(
    'AUDIT-M1 a blocked migration does not consume the next destination',
    () async {
      const next = Location(
        id: 'next',
        city: 'Rome',
        countryCode: 'IT',
        displayName: 'Next',
        supportedProtocols: {VpnProtocol.openVpn},
      );
      final h = _Harness();
      addTearDown(h.dispose);
      h.api.catalogue = const [_dual, _openVpnOnly, next];
      h.app.locations = h.api.catalogue;
      await h.pendingMigration();
      h.api.pollResults = [
        _migration(_openVpnOnly.id, status: LocationMigrationStatus.blocked),
      ];
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isFalse);
      h.api.startResult = _migration(
        next.id,
        status: LocationMigrationStatus.draining,
      );
      h.app.protocolPreference = VpnProtocolPreference.openVpn;
      h.app.vpnProtocol = VpnProtocol.openVpn;
      await h.app.prepareLocationChange(next);
      expect(h.app.selectedLocation?.id, next.id);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      await h.app.quickConnect();
      expect(h.api.startCalls, 2);
      expect(h.store.marker?.targetLocationId, next.id);
    },
  );

  test(
    'AUDIT-M2 automatic keeps the confirmed server after key failure',
    () async {
      const otherDual = Location(
        id: 'dual-2',
        city: 'Amsterdam',
        countryCode: 'NL',
        displayName: 'Dual 2',
        supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
      );
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.api.catalogue = const [_dual, otherDual];
      h.app.locations = h.api.catalogue;
      h.wireguard.failPublicKey = true;
      h.api.startResult = _migration(
        otherDual.id,
        status: LocationMigrationStatus.draining,
      );
      await h.app.prepareLocationChange(otherDual);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.selectedLocation?.id, otherDual.id);
      expect(h.api.startCalls, 0);
      expect(h.openVpn.importCalls, 0);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.app.vpnStatus, VpnStatus.blocked);
    },
  );

  test('a manual WireGuard move never falls back to OpenVPN', () async {
    const target = Location(
      id: 'other',
      city: 'Rome',
      countryCode: 'IT',
      displayName: 'Other',
      supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
    );
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.wireGuard);
    h.app.protocolPreference = VpnProtocolPreference.wireGuard;
    h.api.catalogue = const [_dual, target];
    h.app.locations = h.api.catalogue;
    h.wireguard.failPublicKey = true;
    await h.app.prepareLocationChange(target);
    await h.app.confirmPreparedLocationChange();
    expect(h.app.selectedLocation?.id, target.id);
    expect(h.api.startCalls, 0);
    expect(h.openVpn.importCalls, 0);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('blocked restart waits for a device read before clearing its marker', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.store.marker = const StoredLocationMigration(
      migrationId: 'migration-1',
      deviceId: 'device-1',
      targetLocationId: 'ovpn-only',
      userId: 'user-1',
    );
    h.api.pollResults = [
      _migration(_openVpnOnly.id, status: LocationMigrationStatus.blocked),
    ];
    h.api.deviceFailure = const ApiException(
      statusCode: 503,
      errorCode: 'service_unavailable',
    );
    await h.signInAgain();
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
    expect(
      await h.app.prepareLocationChange(_wireGuardOnly),
      LocationChangePreparation.migrationInProgress,
    );
    h.api.deviceFailure = null;
    await h.app.pollLocationMigrationNow();
    expect(h.api.pollCalls, 1);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.store.marker, isNull);
    expect(h.app.selectedLocation, _dual);
    expect(h.openVpn.importCalls, 0);
  });

  test('LOC01 manual OpenVPN resolves destination before stopping WireGuard', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.wireGuard);
    h.app
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnProtocol = VpnProtocol.openVpn;
    h.api.startResult = _migration(_openVpnOnly.id);
    h.api.deviceAfterStart = _device(_openVpnOnly);
    expect(
      await h.app.prepareLocationChange(_openVpnOnly),
      LocationChangePreparation.confirmationRequired,
    );
    await h.app.confirmPreparedLocationChange();
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.wireguard.suspendCalls, 1);
    expect(h.wireguard.disconnectCalls, 0);
    expect(h.wireguard.resetCalls, 0);
    expect(h.openVpn.importCalls, 1);
    expect(h.api.startCalls, 1);
  });

  test(
    'LOC01 switching from manual OpenVPN to automatic suspends the actual source',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.openVpn);
      expect(
        await h.app.prepareLocationChange(_wireGuardOnly),
        LocationChangePreparation.confirmationRequired,
      );
      await h.app.confirmPreparedLocationChange();
      expect(h.app.selectedLocation?.id, _wireGuardOnly.id);
      expect(h.app.activeProtocol, VpnProtocol.wireGuard);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.openVpn.suspendCalls, 1);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.wireguard.connectCalls, 1);
      expect(h.api.startCalls, 0);
    },
  );

  test(
    'LOC01 failed cross-protocol migration retains the prepared source protection',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnProtocol = VpnProtocol.openVpn;
      h.api.startFailure = const ApiException(
        statusCode: 503,
        observedHttpStatus: 503,
        errorCode: 'target_unavailable',
      );
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      expect(h.wireguard.protectionActive, isTrue);
      expect(h.wireguard.connected, isFalse);
      expect(h.wireguard.disconnectCalls, 0);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
      expect(h.app.selectedLocation?.id, _dual.id);
    },
  );

  test(
    'LOC01 incompatible destination is rejected before interrupting active tunnel',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.app.protocolPreference = VpnProtocolPreference.wireGuard;
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.wireguard.connected, isTrue);
      expect(h.wireguard.suspendCalls, 0);
      expect(h.wireguard.disconnectCalls, 0);
      expect(h.api.startCalls, 0);
    },
  );

  for (final preference in [
    VpnProtocolPreference.wireGuard,
    VpnProtocolPreference.automatic,
    VpnProtocolPreference.openVpn,
  ]) {
    test(
      'LOC02 refreshLocations then quickConnect respects $preference without saved selection',
      () async {
        final h = _Harness();
        addTearDown(h.dispose);
        h.app
          ..selectedLocation = null
          ..protocolPreference = preference
          ..vpnProtocol = preference == VpnProtocolPreference.openVpn
              ? VpnProtocol.openVpn
              : VpnProtocol.wireGuard;
        h.api.catalogue = preference == VpnProtocolPreference.openVpn
            ? const [_wireGuardOnly, _openVpnOnly]
            : const [_openVpnOnly, _wireGuardOnly];
        // There is no enrolled logical device during the first connection.
        h.app.currentDeviceId = null;
        h.app.devices = const [];
        await h.app.refreshLocations();
        await h.app.quickConnect();
        final expectedProtocol = preference == VpnProtocolPreference.openVpn
            ? VpnProtocol.openVpn
            : VpnProtocol.wireGuard;
        expect(h.app.activeProtocol, expectedProtocol);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(
          h.app.selectedLocation?.id,
          expectedProtocol == VpnProtocol.openVpn
              ? _openVpnOnly.id
              : _wireGuardOnly.id,
        );
      },
    );
  }

  test('LOC02 explicit incompatible saved choice is preserved', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.app.selectedLocation = null;
    h.api.catalogue = const [_openVpnOnly, _wireGuardOnly];
    await h.app.refreshLocations(_openVpnOnly.id);
    await h.app.quickConnect();
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.wireguard.connectCalls, 0);
    expect(h.openVpn.importCalls, 0);
  });

  test(
    'LOC03 missing migration reconciles confirmed source and retains network protection',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.openVpn.protectionActive = true;
      h.app.vpnStatus = VpnStatus.blocked;
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.api.deviceCalls, 1);
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.app.realDeviceLocation?.id, _dual.id);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.openVpn.protectionActive, isTrue);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.wireguard.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
    },
  );

  test(
    'LOC03 missing migration accepts confirmed destination without reconnecting',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.currentDevice = _device(_openVpnOnly);
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.openVpn.importCalls, 0);
    },
  );

  test('LOC03 missing migration keeps recovery marker while device state is unavailable', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.api.deviceFailure = const ApiException(
      statusCode: 503,
      errorCode: 'service_unavailable',
    );
    h.api.currentDevice = _device(null);
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    await h.app.pollLocationMigrationNow();
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.openVpn.disconnectCalls, 0);
  });

  testWidgets(
    'LOC03 a migration kept after an unconfirmed 404 is followed again',
    (tester) async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.deviceFailure = const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isTrue);
      final devicesBefore = h.api.deviceCalls;
      // It still refuses connections, so it is never left without a poll: once
      // the device list answers, the 404 is reconciled.
      h.api.deviceFailure = null;
      await tester.pump(const Duration(seconds: 31));
      await tester.pump();
      expect(h.api.deviceCalls, greaterThan(devicesBefore));
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
    },
  );

  test(
    'LOC03 missing migration of a device listed without location ends it',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.currentDevice = _device(null);
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      // The server has no migration and no location to confirm: keeping the
      // marker would refuse every connection until the next launch.
      expect(h.app.locationMigration, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.app.locationMigrationError, isNotNull);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
    },
  );

  test(
    'LOC03 terminal reconciliation clears a persisted marker after restart',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.store.marker = const StoredLocationMigration(
        migrationId: 'migration-1',
        deviceId: 'device-1',
        targetLocationId: 'ovpn-only',
        userId: 'user-1',
      );
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.signInAgain();
      // The sign-in read the devices, then the lost change read them again.
      expect(h.api.deviceCalls, 2);
      expect(h.store.marker, isNull);
      expect(h.app.locationMigration, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.openVpn.disconnectCalls, 0);
    },
  );

  test(
    'LOC03 cannot discard recovery state when protected marker deletion fails',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.store.failMarkerClear = true;
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
      h.store.failMarkerClear = false;
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
    },
  );

  test(
    'LOC03 locally synthesized not_found cannot discard the recovery marker',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.api.deviceCalls, 0);
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
    },
  );

  test(
    'LOC03 confirmed deleted device clears binding without releasing protection',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.currentDevice = null;
      h.openVpn.protectionActive = true;
      h.app.vpnStatus = VpnStatus.blocked;
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.currentDeviceId, isNull);
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.openVpn.protectionActive, isTrue);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.wireguard.resetCalls, 0);
    },
  );

  test(
    'LOC03 delayed reconciliation cannot commit to a different account',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.devicesGate = Completer<void>();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      final poll = h.app.pollLocationMigrationNow();
      await h.api.devicesStarted.future;
      h.app.profile = const UserProfile(
        userId: 'user-2',
        email: 'other@example.test',
        firstName: 'Other',
        emailVerified: true,
      );
      h.api.devicesGate!.complete();
      await poll;
      expect(h.store.marker, isNotNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.openVpn.disconnectCalls, 0);
    },
  );

  test('LOC03 delayed reconciliation cannot erase a newer migration', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.api.devicesGate = Completer<void>();
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    final poll = h.app.pollLocationMigrationNow();
    await h.api.devicesStarted.future;
    final newer = LocationMigration(
      migrationId: 'migration-2',
      deviceId: 'device-1',
      sourceLocationId: _dual.id,
      targetLocationId: _wireGuardOnly.id,
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 120,
    );
    h.app.locationMigration = newer;
    h.store.marker = const StoredLocationMigration(
      migrationId: 'migration-2',
      deviceId: 'device-1',
      targetLocationId: 'wg-only',
      userId: 'user-1',
    );
    h.api.devicesGate!.complete();
    await poll;
    expect(h.app.locationMigration, same(newer));
    expect(h.store.marker?.migrationId, 'migration-2');
  });

  test(
    'LOC03 discarded device response cannot confirm an old cached location',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.devicesGate = Completer<void>();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      final poll = h.app.pollLocationMigrationNow();
      await h.api.devicesStarted.future;
      // Re-enrollment can retain the same logical id while invalidating reads.
      h.app.currentDeviceId = 'device-1';
      h.api.devicesGate!.complete();
      await poll;
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    },
  );

  test(
    'LOC03 device mutation during durable selection cannot erase migration marker',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.store.selectedWriteGate = Completer<void>();
      h.store.selectedWriteStarted = Completer<void>();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      final poll = h.app.pollLocationMigrationNow();
      await h.store.selectedWriteStarted!.future;
      // The accepted device snapshot ceases to attest the current binding while
      // its confirmed location is still being written to protected storage.
      h.app.currentDeviceId = 'device-1';
      h.store.selectedWriteGate!.complete();
      await poll;
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    },
  );
  // Audit v1.3.1: a failed suspension during a location change.
  test('AUD a source tunnel that survives its stop stays connected, never '
      'orphaned in disconnecting (kill switch off)', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.openVpn);
    h.app
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..killSwitchEnabled = false;
    h.openVpn.tunnelSurvivesStop = true;
    expect(
      await h.app.prepareLocationChange(_openVpnOnly),
      LocationChangePreparation.confirmationRequired,
    );
    await h.app.confirmPreparedLocationChange();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
    expect(h.app.isConnectionBusy, isFalse);
    expect(h.api.startCalls, 0);
    expect(h.app.locationMigration, isNull);
    expect(h.app.locationMigrationMessage, isNull);
    expect(h.app.locationMigrationError, isNotNull);
    expect(h.app.errorMessage, isNotNull);
  });

  for (final (cause, protocol, lose, message)
      in <(String, VpnProtocol, FutureOr<void> Function(_Harness), String)>[
        (
          'an unreadable session',
          VpnProtocol.openVpn,
          (h) => h.store.tokenUnavailable = true,
          'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.',
        ),
        (
          'a device this PC no longer knows',
          VpnProtocol.openVpn,
          (h) => h.app.currentDeviceId = null,
          'Impossible de vérifier cet appareil pour le moment.',
        ),
        for (final protocol in const [
          VpnProtocol.openVpn,
          VpnProtocol.wireGuard,
        ]) ...[
          (
            'an expired session',
            protocol,
            (h) {
              h.api.deviceFailure = const ApiException(
                statusCode: 401,
                observedHttpStatus: 401,
                errorCode: 'unauthorized',
              );
              return h.app.refreshDevices();
            },
            'Déconnectez le VPN avant de vous connecter à votre compte.',
          ),
          (
            'a device removed from the account',
            protocol,
            (h) {
              h.api.currentDevice = null;
              return h.app.refreshDevices();
            },
            'Ce PC a été retiré de votre compte : son accès au VPN prend fin. Relancez la connexion VPN pour l’ajouter de nouveau.',
          ),
        ],
      ]) {
    test('AUDIT8516-158 a confirmed change that cannot start over $cause '
        'says why (${protocol.name})', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(protocol);
      h.app.protocolPreference = protocol == VpnProtocol.openVpn
          ? VpnProtocolPreference.openVpn
          : VpnProtocolPreference.wireGuard;
      final target = protocol == VpnProtocol.openVpn
          ? _openVpnOnly
          : _wireGuardOnly;
      expect(
        await h.app.prepareLocationChange(target),
        LocationChangePreparation.confirmationRequired,
      );
      // Lost while the confirmation was open.
      await lose(h);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.locationMigrationError, message);
      expect(h.app.locationMigrationMessage, isNull);
      expect(h.app.pendingTargetLocation, isNull);
      expect(h.app.isConnectionBusy, isFalse);
      // The tunnel is untouched.
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.activeProtocol, protocol);
      expect(h.openVpn.suspendCalls, 0);
      expect(h.wireguard.suspendCalls, 0);
      expect(h.api.startCalls, 0);
    });
  }

  group('AUDIT8516-159 a server change that stopped the tunnel for nothing', () {
    const unprotected = 'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.';

    /// Confirms a change from an OpenVPN tunnel, as the dialog does.
    Future<_Harness> confirmed({
      required bool killSwitch,
      required ApiException failure,
      void Function(_Harness h)? before,
    }) async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.openVpn);
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..killSwitchEnabled = killSwitch;
      h.openVpn.protectionActive = killSwitch;
      h.api.startFailure = failure;
      await h.app.prepareLocationChange(_openVpnOnly);
      before?.call(h);
      await h.app.confirmPreparedLocationChange();
      expect(h.api.startCalls, 1);
      expect(h.app.isConnectionBusy, isFalse);
      expect(h.app.isLocationMigrationActive, isFalse);
      return h;
    }

    const refused = ApiException(
      statusCode: 503,
      observedHttpStatus: 503,
      errorCode: 'target_unavailable',
    );
    const lost = ApiException(statusCode: 408, errorCode: 'request_timeout');

    for (final killSwitch in const [true, false]) {
      final mode = 'kill switch ${killSwitch ? 'on' : 'off'}';
      for (final (name, failure) in const [
        ('refused', refused),
        (
          'full',
          ApiException(
            statusCode: 409,
            observedHttpStatus: 409,
            errorCode: 'server_full',
          ),
        ),
        ('unanswered', lost),
        (
          'never sent',
          ApiException(
            statusCode: 503,
            errorCode: 'api_resolution_unavailable',
            localErrorCode: 'api_bootstrap_unavailable',
          ),
        ),
      ]) {
        test('is $name: the former server is connected again ($mode)', () async {
          final h = await confirmed(killSwitch: killSwitch, failure: failure);
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.app.activeProtocol, VpnProtocol.openVpn);
          expect(h.app.tunnelLocationId, _dual.id);
          expect(h.app.selectedLocation?.id, _dual.id);
          expect(h.openVpn.importCalls, 1);
          expect(h.app.errorMessage, isNull);
          // The person still learns that the change did not happen.
          expect(h.app.locationMigrationError, isNotNull);
          expect(h.app.locationMigrationMessage, isNull);
          if (killSwitch) {
            // Never released between the two tunnels.
            expect(h.openVpn.disconnectCalls, 0);
            expect(h.openVpn.protectedImports, 1);
          }
          expect(h.wireguard.connectCalls, 0);
        });
      }

      test('went through although its answer was lost: the new server is '
          'connected ($mode)', () async {
        final h = await confirmed(
          killSwitch: killSwitch,
          failure: lost,
          before: (h) => h.api.currentDevice = _device(_openVpnOnly),
        );
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.tunnelLocationId, _openVpnOnly.id);
        expect(h.app.selectedLocation?.id, _openVpnOnly.id);
        expect(h.app.locationMigrationError, isNull);
        expect(h.openVpn.importCalls, 1);
      });

      for (final (name, failure, before)
          in <(String, ApiException, void Function(_Harness))>[
            (
              'the server cannot be reached',
              lost,
              (h) => h.api.deviceFailure = lost,
            ),
            (
              'this PC is on another server',
              refused,
              (h) => h.api.currentDevice = _device(_wireGuardOnly),
            ),
            (
              'another change is running',
              const ApiException(
                statusCode: 409,
                observedHttpStatus: 409,
                errorCode: 'location_migration_pending',
              ),
              (_) {},
            ),
          ]) {
        test('is not followed by a connection when $name ($mode)', () async {
          final h = await confirmed(
            killSwitch: killSwitch,
            failure: failure,
            before: before,
          );
          expect(h.openVpn.importCalls, 0);
          expect(h.app.activeProtocol, isNull);
          expect(h.app.selectedLocation?.id, _dual.id);
          expect(h.app.locationMigrationError, isNotNull);
          if (killSwitch) {
            expect(h.app.vpnStatus, VpnStatus.blocked);
            expect(h.openVpn.protectionActive, isTrue);
            expect(h.app.errorMessage, h.app.locationMigrationError);
          } else {
            expect(h.app.vpnStatus, VpnStatus.disconnected);
            expect(h.app.errorMessage, unprotected);
          }
        });
      }

      test('says why the former server cannot be connected again '
          '($mode)', () async {
        final h = await confirmed(
          killSwitch: killSwitch,
          failure: refused,
          before: (h) => h.openVpn.importFailure = 'openvpn_connect_failed',
        );
        expect(h.openVpn.importCalls, 1);
        expect(
          h.app.vpnStatus,
          killSwitch ? VpnStatus.blocked : VpnStatus.error,
        );
        expect(h.openVpn.protectionActive, killSwitch);
        expect(h.app.locationMigrationError, contains('indisponible'));
        expect(h.app.errorMessage, isNotNull);
        expect(h.app.errorMessage, isNot(h.app.locationMigrationError));
      });
    }

    test('says that this PC was removed', () async {
      final h = await confirmed(
        killSwitch: false,
        failure: refused,
        before: (h) => h.api.currentDevice = null,
      );
      expect(h.openVpn.importCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, unprotected);
      expect(h.app.removedDeviceNotice, isNotNull);
    });

    test('says so without a kill switch when another protocol was up', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.wireguard.protectionActive = false;
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnProtocol = VpnProtocol.openVpn
        ..killSwitchEnabled = false;
      h.api.startFailure = refused;
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, unprotected);
      expect(h.app.locationMigrationError, isNotNull);
    });

    test('leaves the last word to an explicit stop', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.openVpn);
      h.app.protocolPreference = VpnProtocolPreference.openVpn;
      h.api
        ..startFailure = refused
        ..devicesGate = Completer<void>();
      await h.app.prepareLocationChange(_openVpnOnly);
      final change = h.app.confirmPreparedLocationChange();
      await h.api.devicesStarted.future;
      expect(h.app.canCancelConnection, isTrue);
      final stop = h.app.disconnectVpn();
      h.api.devicesGate!.complete();
      await change;
      await stop;
      expect(h.openVpn.importCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.openVpn.protectionActive, isFalse);
    });
  });

  test('AUD a kill switch that cannot be prepared for a location change leaves '
      'the working tunnel connected', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.wireGuard);
    h.wireguard.failPrepare = true;
    expect(
      await h.app.prepareLocationChange(_wireGuardOnly),
      LocationChangePreparation.confirmationRequired,
    );
    await h.app.confirmPreparedLocationChange();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    expect(h.app.tunnelLocationId, isNot(_wireGuardOnly.id));
    expect(h.app.retainsBlockingProtection, isFalse);
    expect(h.app.pendingTargetLocation, isNull);
    expect(h.app.isConnectionBusy, isFalse);
    expect(h.wireguard.connected, isTrue);
    expect(h.wireguard.suspendCalls, 0);
    expect(h.wireguard.disconnectCalls, 0);
    expect(h.wireguard.connectCalls, 0);
    expect(
      h.app.errorMessage,
      'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
    );
  });

  test(
    'AUDIT-R1 a protocol change cancels only the queued reconnect',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.app.protocolPreference = VpnProtocolPreference.openVpn;
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      await h.app.setProtocolPreference(VpnProtocolPreference.wireGuard);

      h.api.deviceAfterStart = _device(_openVpnOnly);
      h.api.pollResults = [_migration(_openVpnOnly.id)];
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.app.vpnProtocol, VpnProtocol.wireGuard);
      expect(h.openVpn.importCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    },
  );

  // Audit v1.3.1: a Connect click during a migration is kept.
  test('AUDIT8516-172 a tunnel that starts or stops leaves the connections '
      'kept to the API', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.app
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnProtocol = VpnProtocol.openVpn;
    await h.app.quickConnect();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.api.renewals, 1);

    // The server is asked to move the device once the tunnel is down.
    h.api.startResult = _migration(
      _openVpnOnly.id,
      status: LocationMigrationStatus.draining,
    );
    await h.app.prepareLocationChange(_openVpnOnly);
    await h.app.confirmPreparedLocationChange();
    expect(h.api.startCalls, 1);
    expect(h.api.renewalsAtStart, 2);

    final before = h.api.renewals;
    h.connected(VpnProtocol.openVpn);
    await h.app.disconnectVpn();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.api.renewals, before + 1);
  });

  test('AUD Connect during a migration connects once it is ready', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.protocolPreference = VpnProtocolPreference.openVpn;
    await h.app.quickConnect();
    expect(h.app.errorMessage, h.app.locationMigrationMessage);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.openVpn.importCalls, 0);
    expect(h.app.isConnectionBusy, isFalse);

    h.api.deviceAfterStart = _device(_openVpnOnly);
    h.api.pollResults = [_migration(_openVpnOnly.id)];
    await h.app.pollLocationMigrationNow();
    for (var turn = 0; turn < 20 && h.app.isConnectionBusy; turn++) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(h.app.locationMigration, isNull);
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.openVpn.importCalls, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
  });

  // Audit v1.3.1: every path that keeps a migration keeps following it.
  testWidgets('AUD an explicit stop during finalization finalizes the '
      'migration again, without reconnecting', (tester) async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.app.protocolPreference = VpnProtocolPreference.openVpn;
    await h.app.quickConnect();
    expect(h.app.errorMessage, h.app.locationMigrationMessage);
    h.api.deviceAfterStart = _device(_openVpnOnly);
    h.api.pollResults = [_migration(_openVpnOnly.id)];
    h.store.selectedWriteGate = Completer<void>();
    h.store.selectedWriteStarted = Completer<void>();
    final poll = h.app.pollLocationMigrationNow();
    await h.store.selectedWriteStarted!.future;
    expect(h.app.canCancelConnection, isTrue);
    final stop = h.app.disconnectVpn();
    h.store.selectedWriteGate!.complete();
    h.store.selectedWriteGate = null;
    await poll;
    await stop;
    // The cancelled finalization leaves the ready migration followed.
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(h.app.locationMigration, isNull);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.store.marker, isNull);
    // The stop cancelled the reconnection the Connect click had queued.
    expect(h.openVpn.importCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
  });

  testWidgets('AUD a migration is still followed after two minutes, slowly', (
    tester,
  ) async {
    var now = DateTime.utc(2026, 12, 5, 12);
    final h = _Harness(now: () => now);
    await h.pendingMigration();
    final draining = LocationMigration(
      migrationId: 'migration-1',
      deviceId: 'device-1',
      sourceLocationId: _dual.id,
      targetLocationId: _openVpnOnly.id,
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 2,
    );
    h.api.pollResults = [draining];
    now = now.add(const Duration(seconds: 130));
    await h.app.pollLocationMigrationNow();
    final polls = h.api.pollCalls;
    expect(h.app.isLocationMigrationActive, isTrue);
    await tester.pump(const Duration(seconds: 5));
    expect(h.api.pollCalls, polls);
    await tester.pump(const Duration(seconds: 30));
    await tester.pump();
    expect(h.api.pollCalls, polls + 1);
    expect(h.app.isLocationMigrationActive, isTrue);
    h.dispose();
  });

  for (final (received, waited) in const [(600, 600), (86400, 600)]) {
    testWidgets('AUDIT8516-168 a server that asks to wait $received s is '
        'asked again after $waited s', (tester) async {
      final h = _Harness();
      await h.pendingMigration();
      h.api.pollFailure = ApiException(
        statusCode: 429,
        observedHttpStatus: 429,
        errorCode: 'rate_limited',
        retryAfterSeconds: received,
      );
      await h.app.pollLocationMigrationNow();
      expect(h.api.pollCalls, 1);
      expect(h.app.isLocationMigrationActive, isTrue);
      await tester.pump(Duration(seconds: waited - 1));
      expect(h.api.pollCalls, 1);
      // The person can still ask at once.
      await h.app.pollLocationMigrationNow();
      expect(h.api.pollCalls, 2);
      await tester.pump(Duration(seconds: waited + 1));
      await tester.pump();
      expect(h.api.pollCalls, 3);
      h.dispose();
    });
  }

  testWidgets('AUDIT8516-168 the normal pace keeps its two-minute limit', (
    tester,
  ) async {
    final tracker = LocationMigrationTracker(elapsed: () => Duration.zero);
    var polls = 0;
    tracker.schedulePoll(600, () => polls++);
    await tester.pump(const Duration(seconds: 121));
    expect(polls, 1);
  });

  group('AUDIT151-84 a server change whose identifier never arrived', () {
    const pending = ApiException(
      statusCode: 409,
      observedHttpStatus: 409,
      errorCode: 'location_migration_pending',
    );
    const lost = ApiException(statusCode: 408, errorCode: 'request_timeout');
    const inProgress = 'Le changement de serveur est en cours. Réessayez dans quelques instants.';

    /// A change confirmed from an OpenVPN tunnel under the kill switch, or
    /// started by Connect while disconnected.
    Future<_Harness> unidentified(
      ApiException failure, {
      bool connected = false,
    }) async {
      final h = _Harness();
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnProtocol = VpnProtocol.openVpn
        ..killSwitchEnabled = connected;
      h.api.startFailure = failure;
      if (connected) {
        h.connected(VpnProtocol.openVpn);
        h.app.protocolPreference = VpnProtocolPreference.openVpn;
        // The list answers again later.
        h.api.deviceFailure = lost;
        await h.app.prepareLocationChange(_openVpnOnly);
        await h.app.confirmPreparedLocationChange();
        h.api.deviceFailure = null;
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(h.app.selectedLocation?.id, _dual.id);
      } else {
        await h.app.prepareLocationChange(_openVpnOnly);
        await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.disconnected);
      }
      expect(h.api.startCalls, 1);
      expect(h.openVpn.importCalls, 0);
      return h;
    }

    testWidgets('promises nothing this PC cannot do', (tester) async {
      final h = await unidentified(pending);
      expect(h.app.locationMigrationError, inProgress);
      h.dispose();
    });

    for (final (name, failure) in const [
      ('announced by the server', pending),
      ('hidden by a lost answer', lost),
      (
        'AUDIT8516-544 hidden by the page of a filter',
        ApiException(
          statusCode: 403,
          observedHttpStatus: 403,
          errorCode: 'api_error',
        ),
      ),
    ]) {
      testWidgets('is adopted once the device is there ($name)', (
        tester,
      ) async {
        final h = await unidentified(failure, connected: true);
        final reads = h.api.deviceCalls;
        await tester.pump(const Duration(seconds: 11));
        await tester.pump();
        expect(h.api.deviceCalls, reads + 1);
        expect(h.app.selectedLocation?.id, _dual.id);
        expect(h.app.locationMigrationError, isNotNull);

        h.api.currentDevice = _device(_openVpnOnly);
        await tester.pump(const Duration(seconds: 11));
        await tester.pump();
        expect(h.app.selectedLocation?.id, _openVpnOnly.id);
        expect(h.app.realDeviceLocation?.id, _openVpnOnly.id);
        expect(h.app.locationMigrationError, isNull);
        // Nothing connects unasked, and the kill switch is not released.
        expect(h.openVpn.importCalls, 0);
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(h.openVpn.protectionActive, isTrue);
        expect(
          h.app.errorMessage,
          'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
        );

        // The next connection does not move the device back.
        await h.app.retryConnection();
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.tunnelLocationId, _openVpnOnly.id);
        expect(h.api.startCalls, 1);
        final settled = h.api.deviceCalls;
        await tester.pump(const Duration(minutes: 5));
        expect(h.api.deviceCalls, settled);
        h.dispose();
      });
    }

    testWidgets('is followed for ten minutes at most', (tester) async {
      final h = await unidentified(pending);
      final reads = h.api.deviceCalls;
      for (var minute = 0; minute < 12; minute++) {
        await tester.pump(const Duration(minutes: 1));
        await tester.pump();
      }
      final last = h.api.deviceCalls;
      expect(last - reads, inInclusiveRange(10, 30));
      expect(
        h.app.locationMigrationError,
        'Le changement de serveur n’a pas pu être effectué.',
      );
      await tester.pump(const Duration(minutes: 5));
      expect(h.api.deviceCalls, last);
      h.dispose();
    });

    testWidgets('gives way to another choice', (tester) async {
      final h = await unidentified(pending);
      h.app.protocolPreference = VpnProtocolPreference.wireGuard;
      h.app.vpnProtocol = VpnProtocol.wireGuard;
      await h.app.prepareLocationChange(_wireGuardOnly);
      final reads = h.api.deviceCalls;
      h.api.currentDevice = _device(_openVpnOnly);
      await tester.pump(const Duration(minutes: 2));
      await tester.pump();
      expect(h.app.selectedLocation?.id, _wireGuardOnly.id);
      expect(h.app.locationMigrationError, isNull);
      expect(h.api.deviceCalls, reads);
      h.dispose();
    });

    /// The answer was lost, but the list still shows this PC on its former
    /// server, which is connected again.
    Future<_Harness> resumed({bool killSwitch = true}) async {
      final h = _Harness();
      h.connected(VpnProtocol.openVpn);
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..killSwitchEnabled = killSwitch;
      h.openVpn.protectionActive = killSwitch;
      h.api.startFailure = lost;
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.api.startCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.tunnelLocationId, _dual.id);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.app.locationMigrationError, isNotNull);
      return h;
    }

    for (final killSwitch in const [true, false]) {
      testWidgets('is adopted under the former server connected again '
          '(kill switch ${killSwitch ? 'on' : 'off'})', (tester) async {
        final h = await resumed(killSwitch: killSwitch);
        final reads = h.api.deviceCalls;
        final stops = (h.openVpn.suspendCalls, h.openVpn.disconnectCalls);
        await tester.pump(const Duration(seconds: 11));
        await tester.pump();
        expect(h.api.deviceCalls, reads + 1);
        expect(h.app.selectedLocation?.id, _dual.id);
        expect(h.app.locationMigrationError, isNotNull);

        h.api.currentDevice = _device(_openVpnOnly);
        await tester.pump(const Duration(seconds: 11));
        await tester.pump();
        expect(h.app.selectedLocation?.id, _openVpnOnly.id);
        expect(h.app.locationMigrationError, isNull);
        // The running tunnel is left alone.
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.tunnelLocationId, _dual.id);
        final settled = h.api.deviceCalls;
        await tester.pump(const Duration(minutes: 5));
        expect(h.api.deviceCalls, settled);
        expect(h.openVpn.importCalls, 1);
        expect((h.openVpn.suspendCalls, h.openVpn.disconnectCalls), stops);

        await h.app.disconnectVpn();
        await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.tunnelLocationId, _openVpnOnly.id);
        expect(h.api.startCalls, 1);
        h.dispose();
      });
    }

    testWidgets('is adopted by a connection made before the next check', (
      tester,
    ) async {
      final h = await resumed();
      h.api.currentDevice = _device(_openVpnOnly);
      await h.app.disconnectVpn();
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.tunnelLocationId, _openVpnOnly.id);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.app.locationMigrationError, isNull);
      expect(h.api.startCalls, 1);
      final reads = h.api.deviceCalls;
      await tester.pump(const Duration(minutes: 5));
      expect(h.api.deviceCalls, reads);
      h.dispose();
    });

    testWidgets('leaves a newer choice to move the device', (tester) async {
      final h = await resumed();
      await h.app.disconnectVpn();
      h.api.catalogue = const [_dual, _openVpnOnly, _otherOpenVpn];
      h.app.locations = h.api.catalogue;
      await h.app.prepareLocationChange(_otherOpenVpn);
      h.api
        ..currentDevice = _device(_openVpnOnly)
        ..startFailure = null
        ..startResult = _migration(_otherOpenVpn.id)
        ..deviceAfterStart = _device(_otherOpenVpn);
      await h.app.quickConnect();
      expect(h.api.startCalls, 2);
      expect(h.app.tunnelLocationId, _otherOpenVpn.id);
      expect(h.app.selectedLocation?.id, _otherOpenVpn.id);
      h.dispose();
    });

    testWidgets('does not cancel a change waiting for its confirmation', (
      tester,
    ) async {
      final h = await resumed();
      h.api.catalogue = const [_dual, _openVpnOnly, _otherOpenVpn];
      h.app.locations = h.api.catalogue;
      expect(
        await h.app.prepareLocationChange(_otherOpenVpn),
        LocationChangePreparation.confirmationRequired,
      );
      h.api.currentDevice = _device(_openVpnOnly);
      await tester.pump(const Duration(seconds: 11));
      await tester.pump();
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      h.api
        ..startFailure = null
        ..startResult = _migration(_otherOpenVpn.id)
        ..deviceAfterStart = _device(_otherOpenVpn);
      await h.app.confirmPreparedLocationChange();
      expect(h.api.startCalls, 2);
      expect(h.app.tunnelLocationId, _otherOpenVpn.id);
      expect(h.app.locationMigrationError, isNull);
      h.dispose();
    });

    testWidgets('no longer shows its failure once the person connects', (
      tester,
    ) async {
      final h = await resumed();
      await h.app.disconnectVpn();
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.tunnelLocationId, _dual.id);
      expect(h.app.locationMigrationError, isNull);
      for (var minute = 0; minute < 12; minute++) {
        await tester.pump(const Duration(minutes: 1));
        await tester.pump();
      }
      expect(h.app.locationMigrationError, isNull);
      expect(h.api.startCalls, 1);
      h.dispose();
    });

    testWidgets('is not looked for after a plain refusal', (tester) async {
      final h = await unidentified(
        const ApiException(
          statusCode: 503,
          observedHttpStatus: 503,
          errorCode: 'target_unavailable',
        ),
      );
      final reads = h.api.deviceCalls;
      await tester.pump(const Duration(minutes: 5));
      expect(h.api.deviceCalls, reads);
      h.dispose();
    });
  });

  group('AUDIT8516-160 a session that expires during a server change', () {
    test('is followed by the same change after the next sign-in', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.expireDuringMigration();
      expect(
        h.app.locationMigrationError,
        'Votre session a expiré. Connectez-vous de nouveau.',
      );
      final polls = h.api.pollCalls;
      expect(await h.signIn(), isTrue);
      expect(h.app.locationMigrationError, isNull);
      expect(h.app.currentDeviceId, 'device-1');
      expect(h.store.savedDeviceId, 'device-1');
      expect(h.api.pollCalls, polls + 1);
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.app.locationMigrationMessage, isNotNull);
      expect(h.api.startCalls, 1);

      h.api.deviceAfterStart = _device(_openVpnOnly);
      h.api.pollResults = [_migration(_openVpnOnly.id)];
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.store.marker, isNull);
      // Signing in again is no request to connect.
      expect(h.openVpn.importCalls, 0);
    });

    test('leaves no notice when the change is no longer known', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.expireDuringMigration();
      h.store.marker = null;
      expect(await h.signIn(), isTrue);
      expect(h.app.locationMigrationError, isNull);
      expect(h.app.currentDeviceId, isNull);
    });

    test('takes back no device the account no longer lists', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.expireDuringMigration();
      final polls = h.api.pollCalls;
      h.api.currentDevice = null;
      expect(await h.signIn(), isTrue);
      expect(h.app.locationMigrationError, isNull);
      expect(h.app.currentDeviceId, isNull);
      expect(h.api.pollCalls, polls);
    });

    test('takes back no device once another account signed in', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.expireDuringMigration();
      final polls = h.api.pollCalls;
      h.api.account = const UserProfile(
        userId: 'user-2',
        email: 'other@example.test',
        firstName: 'Other',
        emailVerified: true,
      );
      expect(await h.signIn(), isTrue);
      expect(h.app.currentDeviceId, isNull);
      // This account replaced the key of the device: the first account can
      // no longer follow its change on this PC either.
      h.api.account = _profile;
      expect(await h.signIn(), isTrue);
      expect(h.app.currentDeviceId, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.api.pollCalls, polls);
    });

    test('takes back no device whose key was lost', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.expireDuringMigration();
      final polls = h.api.pollCalls;
      h.wireguard.identityFailure = 'key_unavailable';
      expect(await h.signIn(), isFalse);
      expect(h.app.canSignInWithNewIdentity, isTrue);
      h.wireguard.identityFailure = null;
      expect(await h.app.signInWithNewIdentity(), isTrue);
      expect(h.wireguard.resetCalls, 1);
      expect(h.app.currentDeviceId, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.store.marker, isNull);
      expect(h.api.pollCalls, polls);
    });

    test('takes back no device forgotten on this PC meanwhile', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.expireDuringMigration();
      final polls = h.api.pollCalls;
      // The list cannot be read: the device stays unknown here.
      h.api.deviceFailure = const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
      expect(await h.signIn(), isTrue);
      expect(h.app.currentDeviceId, isNull);
      expect(h.store.marker, isNotNull);
      expect(
        await h.app.signOutAndForgetDevice(),
        DeviceForgetResult.forgottenLocallyOnly,
      );
      expect(h.wireguard.resetCalls, 1);
      expect(h.store.marker, isNull);

      h.api.deviceFailure = null;
      expect(await h.signIn(), isTrue);
      expect(h.app.currentDeviceId, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.api.pollCalls, polls);
    });
  });

  testWidgets('AUD an unreadable session postpones following a migration, '
      'never abandons it', (tester) async {
    final h = _Harness();
    await h.pendingMigration();
    h.api.pollResults = [
      LocationMigration(
        migrationId: 'migration-1',
        deviceId: 'device-1',
        sourceLocationId: _dual.id,
        targetLocationId: _openVpnOnly.id,
        status: LocationMigrationStatus.draining,
        retryAfterSeconds: 2,
      ),
    ];
    h.store.tokenUnavailable = true;
    await h.app.pollLocationMigrationNow();
    expect(h.api.pollCalls, 0);
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.app.locationMigrationError, isNotNull);
    h.store.tokenUnavailable = false;
    await tester.pump(const Duration(seconds: 6));
    await tester.pump();
    expect(h.api.pollCalls, 1);
    h.dispose();
  });

  test('AUD a 404 over a retained kill switch no longer says the change '
      'continues', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.openVpn.protectionActive = true;
    h.app
      ..vpnStatus = VpnStatus.blocked
      ..errorMessage =
          'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.';
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    await h.app.pollLocationMigrationNow();
    expect(h.app.locationMigration, isNull);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(
      h.app.errorMessage,
      'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
    );
    expect(h.app.canRetryConnection, isTrue);
  });

  for (final code in const [
    'location_migration_conflict',
    'location_migration_blocked',
    'target_unavailable',
  ]) {
    test('AUD a terminal $code poll error ends the migration through the '
        'device list instead of refusing connections for good', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.pollFailure = ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: code,
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.app.locationMigrationError, isNotNull);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
    });
  }

  test('AUD a terminal poll error with an unreachable device list keeps the '
      'migration', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.api
      ..deviceFailure = const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      )
      ..pollFailure = const ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: 'location_migration_conflict',
      );
    await h.app.pollLocationMigrationNow();
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
  });

  testWidgets('AUD a 404 reconciliation superseded by another device list is '
      'followed again', (tester) async {
    final h = _Harness();
    await h.pendingMigration();
    h.api.devicesGate = Completer<void>();
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    final poll = h.app.pollLocationMigrationNow();
    await h.api.devicesStarted.future;
    // Another device read (the Devices page, for example) supersedes the
    // snapshot this reconciliation waits for.
    h.app.currentDeviceId = 'device-1';
    h.api.devicesGate!.complete();
    await poll;
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
    await tester.pump(const Duration(seconds: 31));
    await tester.pump();
    expect(h.app.locationMigration, isNull);
    expect(h.store.marker, isNull);
    expect(h.app.selectedLocation?.id, _dual.id);
    h.dispose();
  });

  test('AUD a tunnel that comes up after an unconfirmed connect never shows '
      'the location of the previous tunnel', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.app
      ..protocolPreference = VpnProtocolPreference.wireGuard
      ..vpnProtocol = VpnProtocol.wireGuard;
    await h.app.quickConnect();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.tunnelLocationId, _dual.id);
    await h.app.disconnectVpn();
    expect(h.app.vpnStatus, VpnStatus.disconnected);

    // The device now belongs to another location; its connect is not
    // confirmed although the runtime then reports the tunnel up.
    h.api.currentDevice = _device(_wireGuardOnly);
    h.app
      ..devices = [_device(_wireGuardOnly)]
      ..realDeviceLocation = _wireGuardOnly
      ..selectedLocation = _wireGuardOnly;
    h.wireguard.connectFailure = PlatformException(
      code: 'broker_response_timeout',
    );
    await h.app.quickConnect();
    expect(h.wireguard.connectCalls, 2);
    // The running tunnel is shown (A-PrepFail), but every native connect
    // forgets the cached location first: unknown, never the previous one.
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    expect(h.app.tunnelLocationId, isNull);
  });

  test('AUD automatic never requests an OpenVPN migration after a key '
      'failure at a new location', () async {
    const otherDual = Location(
      id: 'dual-2',
      city: 'Amsterdam',
      countryCode: 'NL',
      displayName: 'Dual 2',
      supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
    );
    final h = _Harness();
    addTearDown(h.dispose);
    h.api.catalogue = const [_dual, otherDual];
    h.app
      ..locations = const [_dual, otherDual]
      ..protocolPreference = VpnProtocolPreference.automatic
      ..selectedLocation = otherDual;
    // The server still holds this device on [_dual]: the WireGuard attempt
    // failed before it could register the new location.
    h.wireguard.failPublicKey = true;
    h.api.startResult = _migration(
      otherDual.id,
      status: LocationMigrationStatus.draining,
    );
    await h.app.quickConnect();
    expect(h.wireguard.connectCalls, 0);
    expect(h.openVpn.importCalls, 0);
    expect(h.api.startCalls, 0);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.app.selectedLocation, same(otherDual));
    expect(h.app.vpnStatus, isNot(VpnStatus.connected));
    expect(h.app.tunnelLocationId, isNull);
  });
}

class _Api extends ApiClient {
  _Api() : super(baseUri: Uri.parse('http://synthetic.invalid/'));
  List<Location> catalogue = const [_dual, _wireGuardOnly, _openVpnOnly];
  VpnDevice? currentDevice = _device(_dual);
  VpnDevice? deviceAfterStart;
  LocationMigration? startResult;
  ApiException? pollFailure;
  // Answers of successive polls; the last one repeats.
  List<LocationMigration> pollResults = const [];
  int pollCalls = 0;
  ApiException? deviceFailure;
  ApiException? startFailure;
  int deviceCalls = 0;
  int startCalls = 0;
  int renewals = 0;
  int? renewalsAtStart;
  @override
  void renewConnections() {
    renewals++;
    super.renewConnections();
  }

  Completer<void>? devicesGate;
  Completer<void> devicesStarted = Completer<void>();
  UserProfile account = _profile;
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-token');
  @override
  Future<UserProfile> me(String token) async => account;
  @override
  Future<List<Location>> locations() async => catalogue;
  @override
  Future<Subscription> subscription(String token) async => const Subscription(
    status: SubscriptionStatus.active,
    hasAccess: true,
    renewsAutomatically: false,
    cancelAtPeriodEnd: false,
  );
  @override
  Future<DeviceList> devices(String token) async {
    deviceCalls++;
    if (!devicesStarted.isCompleted) devicesStarted.complete();
    await devicesGate?.future;
    if (deviceFailure case final failure?) throw failure;
    return DeviceList(
      limit: 2,
      devices: currentDevice == null ? const [] : [currentDevice!],
    );
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    startCalls++;
    renewalsAtStart = renewals;
    if (startFailure case final failure?) throw failure;
    if (deviceAfterStart != null) currentDevice = deviceAfterStart;
    return startResult!;
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    pollCalls++;
    if (pollFailure case final failure?) throw failure;
    if (pollResults.isNotEmpty) {
      final result = pollResults.first;
      if (pollResults.length > 1) pollResults = pollResults.sublist(1);
      if (result.status == LocationMigrationStatus.ready &&
          deviceAfterStart != null) {
        currentDevice = deviceAfterStart;
      }
      return result;
    }
    throw StateError('No synthetic migration update configured');
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    currentDevice = _device(
      catalogue.firstWhere((location) => location.id == locationId),
    );
    return const DeviceConfiguration(
      deviceId: 'device-1',
      address: '10.20.0.2/24',
      dns: ['1.1.1.1'],
      serverPublicKey: 'synthetic-key',
      endpoint: '198.51.100.1:51820',
      allowedIps: ['0.0.0.0/0'],
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async => OpenVpnActivation(
    deviceId: 'device-1',
    protocol: 'openvpn',
    certificatePem: 'synthetic',
    caCertificatePem: 'synthetic',
    tlsCryptV2ClientKey: 'synthetic',
    endpoint: '198.51.100.1',
    dns: const ['1.1.1.1'],
    address: '10.20.0.2/24',
    serverName: 'synthetic.invalid',
    remoteCertTlsServer: true,
    ciphers: const ['AES-256-GCM'],
    notAfter: DateTime.utc(2030),
  );
}

class _Store extends SecureStore {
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

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  @override
  Future<void> clearStealthCache() async {}
  StoredLocationMigration? marker;
  bool failMarkerClear = false;
  bool tokenUnavailable = false;
  Completer<void>? selectedWriteGate;
  Completer<void>? selectedWriteStarted;
  @override
  Future<String?> token() async {
    if (tokenUnavailable) throw StateError('Synthetic unreadable session');
    return 'synthetic-token';
  }

  @override
  Future<void> saveToken(String value) async {}
  @override
  Future<void> clearToken() async {}
  @override
  Future<void> saveVpnProtocol(String value) async {}
  @override
  Future<void> saveSelectedLocation(String id) async {
    final started = selectedWriteStarted;
    if (started != null && !started.isCompleted) started.complete();
    await selectedWriteGate?.future;
  }

  String? savedDeviceId;
  @override
  Future<void> saveCurrentDeviceId(String id) async => savedDeviceId = id;
  @override
  Future<void> clearCurrentDeviceId() async => savedDeviceId = null;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async =>
      marker = value;
  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> clearLocationMigration() async {
    if (failMarkerClear) {
      throw StateError('Synthetic protected storage failure');
    }
    marker = null;
  }
}

class _WireGuard extends WireGuardBridge with NativeProtectionStatusFixture {
  @override
  Future<bool> isAmneziaWgAvailable() async => false;

  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  bool connected = false;
  bool protectionActive = false;
  bool failPrepare = false;
  String prepareFailure = 'network_protection_failed';
  bool failPublicKey = false;
  String publicKeyFailure = 'storage_failure';
  int suspendCalls = 0;
  int disconnectCalls = 0;
  int resetCalls = 0;
  int connectCalls = 0;
  String? identityFailure;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    if (identityFailure case final code?) throw PlatformException(code: code);
  }

  @override
  Future<void> prepareNetworkProtection() async {
    if (failPrepare) throw PlatformException(code: prepareFailure);
    protectionActive = true;
  }

  @override
  Future<void> suspendForMigration() async {
    suspendCalls++;
    connected = false;
  }

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async => protectionActive;
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    if (failPublicKey) throw PlatformException(code: publicKeyFailure);
    return 'synthetic-key';
  }

  // A confirmation that never arrives although the tunnel comes up.
  PlatformException? connectFailure;
  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    connected = true;
    protectionActive = true;
    if (connectFailure case final failure?) throw failure;
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    connected = false;
    protectionActive = false;
  }

  @override
  Future<void> resetIdentity() async => resetCalls++;
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {}
}

class _OpenVpn extends OpenVpnBridge with NativeProtectionStatusFixture {
  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  bool connected = false;
  bool protectionActive = false;
  // A stop the runtime acknowledges while its tunnel keeps running.
  bool tunnelSurvivesStop = false;
  int suspendCalls = 0;
  int disconnectCalls = 0;
  int importCalls = 0;
  @override
  Future<void> prepareNetworkProtection() async => protectionActive = true;
  @override
  Future<void> suspendForMigration() async {
    suspendCalls++;
    if (!tunnelSurvivesStop) connected = false;
  }

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async => protectionActive;
  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async => 'synthetic-csr';
  String? importFailure;
  // Connections that started under an active protection.
  int protectedImports = 0;
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    if (protectionActive) protectedImports++;
    if (importFailure case final code?) throw PlatformException(code: code);
    connected = true;
    protectionActive = true;
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    if (tunnelSurvivesStop) return;
    connected = false;
    protectionActive = false;
  }

  @override
  Future<void> deleteProfile() async {}
}
