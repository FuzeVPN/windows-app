// SPDX-License-Identifier: MPL-2.0
import 'native_protection_status_fixture.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

const frankfurt1 = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const frankfurt2 = Location(
  id: 'frankfurt-02',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 2',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const testProfile = UserProfile(
  userId: 'user-1',
  email: 'client@example.test',
  firstName: 'Client',
  emailVerified: true,
);

void main() {
  test(
    'AUDIT-M3 keep tracking a migration accepted while cancelling connection',
    () async {
      final api = _AuditDelayedMigration();
      final store = MigrationStore();
      final controller =
          _controller(api: api, store: store, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      final connecting = controller.quickConnect();
      await api.sent.future.timeout(const Duration(seconds: 5));
      expect(controller.canCancelConnection, isTrue);
      final stopping = controller.disconnectVpn();
      api.response.complete(_migration('draining'));
      await Future.wait([connecting, stopping]);
      expect(api.startCalls, 1);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(store.marker, isNotNull);
      expect(controller.isLocationMigrationActive, isTrue);
    },
  );

  test(
    'AUDIT-M4 retain OpenVPN for a ready target with abbreviated metadata',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('ready')];
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      expect(controller.pendingTargetLocation, frankfurt2);
      controller.locations = const [frankfurt1];
      api.device = _device(
        Location.fromJson({
          'id': frankfurt2.id,
          'display_name': frankfurt2.displayName,
          'city': frankfurt2.city,
          'country_code': frankfurt2.countryCode,
        }),
      );
      await controller.pollLocationMigrationNow();
      expect(controller.selectedLocation?.id, frankfurt2.id);
      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
    },
  );

  test(
    'AUDIT-M5 retain the resume warning after a successful progress poll',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('activating')];
      final store = MigrationStore()..failMigrationSave = true;
      final controller =
          _controller(api: api, store: store, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      expect(controller.locationMigrationError, isNotNull);
      await controller.pollLocationMigrationNow();
      expect(controller.isLocationMigrationActive, isTrue);
      expect(store.marker, isNull);
      expect(
        controller.locationMigrationError,
        contains('Laissez l’application ouverte'),
      );
      expect(controller.locationMigrationMessage, contains('Activation'));
      api.device = _device(frankfurt2);
      api.pollResults = [_migration('ready')];
      await controller.pollLocationMigrationNow();
      expect(controller.locationMigrationError, isNull);
      expect(controller.isLocationMigrationActive, isFalse);
    },
  );

  test(
    'un arrêt pendant la sauvegarde suit la migration sans reconnecter',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('ready')];
      final store = MigrationStore()..markerSaveGate = Completer<void>();
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(
              api: api,
              store: store,
              openVpn: openVpn,
              device: _device(frankfurt1),
            )
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      final connecting = controller.quickConnect();
      await store.markerSaveStarted.future;
      final stopping = controller.disconnectVpn();
      store.markerSaveGate!.complete();
      await Future.wait([connecting, stopping]);
      expect(controller.isLocationMigrationActive, isTrue);
      expect(store.marker?.targetLocationId, frankfurt2.id);
      api.device = _device(frankfurt2);
      await controller.pollLocationMigrationNow();
      expect(controller.selectedLocation, frankfurt2);
      expect(store.marker, isNull);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(openVpn.importCalls, 0);
    },
  );

  test('un POST de la session précédente ne crée pas de marqueur', () async {
    final api = _AuditDelayedMigration();
    final store = MigrationStore();
    final controller =
        _controller(api: api, store: store, device: _device(frankfurt1))
          ..openVpnRuntimeAvailable = true
          ..protocolPreference = VpnProtocolPreference.openVpn
          ..vpnProtocol = VpnProtocol.openVpn;
    addTearDown(controller.dispose);
    await controller.prepareLocationChange(frankfurt2);
    final connecting = controller.quickConnect();
    await api.sent.future;
    controller.profile = null;
    api.response.complete(_migration('draining'));
    await connecting;
    expect(controller.locationMigration, isNull);
    expect(store.marker, isNull);
  });

  for (final withdrawn in [false, true]) {
    test(
      'reprise sans catalogue, retrait explicite OpenVPN = $withdrawn',
      () async {
        final api = MigrationApi(device: _device(frankfurt1))
          ..startResult = _migration('draining')
          ..pollResults = [
            _migration('draining'),
            _migration('activating'),
            _migration('ready'),
          ];
        final store = MigrationStore();
        final first =
            _controller(api: api, store: store, device: _device(frankfurt1))
              ..openVpnRuntimeAvailable = true
              ..protocolPreference = VpnProtocolPreference.openVpn
              ..vpnProtocol = VpnProtocol.openVpn;
        await first.prepareLocationChange(frankfurt2);
        await first.quickConnect();
        first.dispose();
        expect(store.marker?.targetProtocols, frankfurt2.supportedProtocols);
        final controller =
            _controller(api: api, store: store, device: _device(frankfurt1))
              ..locations = const []
              ..vpnProtocol = VpnProtocol.openVpn;
        addTearDown(controller.dispose);
        api.catalogue = const [];
        await signInAgain(controller);
        expect(
          controller.locationMigrationMessage,
          'Retrait de l’accès au serveur VPN…',
        );
        await controller.pollLocationMigrationNow();
        expect(
          controller.locationMigrationMessage,
          'Activation sur le serveur VPN…',
        );
        api.device = _device(
          Location.fromJson({
            'id': frankfurt2.id,
            'display_name': frankfurt2.displayName,
            'city': frankfurt2.city,
            'country_code': frankfurt2.countryCode,
            if (withdrawn) 'supported_protocols': ['wireguard'],
          }),
        );
        await controller.pollLocationMigrationNow();
        expect(controller.selectedLocation?.id, frankfurt2.id);
        expect(
          controller.selectedLocation?.supportedProtocols.contains(
            VpnProtocol.openVpn,
          ),
          !withdrawn,
        );
        expect(controller.vpnStatus, VpnStatus.disconnected);
        expect(store.marker, isNull);
      },
    );
  }

  for (final delayed in [false, true]) {
    test(
      'blocage de migration libère la préparation IPv4 seule, différé = $delayed',
      () async {
        final api = MigrationApi(device: _device(frankfurt1))
          ..startResult = _migration(delayed ? 'draining' : 'blocked')
          ..pollResults = [_migration('blocked')];
        final store = MigrationStore();
        final openVpn = MigrationOpenVpn()..appliedKillSwitch = false;
        final controller =
            _controller(
                api: api,
                store: store,
                openVpn: openVpn,
                device: _device(frankfurt1),
              )
              ..openVpnRuntimeAvailable = true
              ..vpnProtocol = VpnProtocol.openVpn
              ..protocolPreference = VpnProtocolPreference.openVpn
              ..killSwitchEnabled = false;
        addTearDown(controller.dispose);
        await controller.setIpv4Only(true);
        expect(controller.ipv4OnlyEnabled, isTrue);
        await controller.prepareLocationChange(frankfurt2);
        await controller.quickConnect();
        if (delayed) {
          expect(openVpn.protectionActive, isTrue);
          expect(openVpn.disconnectCalls, 0);
          await controller.pollLocationMigrationNow();
        }
        expect(controller.isLocationMigrationActive, isFalse);
        expect(store.marker, isNull);
        expect(openVpn.disconnectCalls, 1);
        expect(openVpn.protectionActive, isFalse);
        expect(controller.requiresExplicitDisconnect, isFalse);
        expect(openVpn.importCalls, 0);
      },
    );
  }

  test(
    'la fiche appareil peut retirer OpenVPN malgré un ancien catalogue',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('ready')];
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      api.device = _device(
        Location.fromJson({
          'id': frankfurt2.id,
          'display_name': frankfurt2.displayName,
          'city': frankfurt2.city,
          'country_code': frankfurt2.countryCode,
          'supported_protocols': ['wireguard'],
        }),
      );
      await controller.pollLocationMigrationNow();
      expect(controller.selectedLocation?.id, frankfurt2.id);
      expect(controller.selectedLocation?.supportedProtocols, {
        VpnProtocol.wireGuard,
      });
      expect(openVpn.importCalls, 0);
      expect(controller.isLocationMigrationActive, isFalse);
    },
  );

  // GET /v1/devices names the server of a device without its protocols: the
  // field is null there, and only GET /v1/locations lists them.
  for (final (shape, field) in [
    ('une liste nulle', {'supported_protocols': null}),
    ('aucune liste', <String, Object?>{}),
  ]) {
    test(
      'OpenVPN repart sur le nouveau serveur, fiche d’appareil avec $shape',
      () async {
        final api = MigrationApi(device: _device(frankfurt1))
          ..startResult = _migration('draining')
          ..pollResults = [_migration('ready')];
        final openVpn = MigrationOpenVpn();
        final controller =
            _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
              ..openVpnRuntimeAvailable = true
              ..protocolPreference = VpnProtocolPreference.openVpn
              ..vpnProtocol = VpnProtocol.openVpn;
        addTearDown(controller.dispose);
        await controller.prepareLocationChange(frankfurt2);
        await controller.quickConnect();
        api.device = _device(
          Location.ofDevice({
            'id': frankfurt2.id,
            'display_name': frankfurt2.displayName,
            'city': frankfurt2.city,
            'country_code': frankfurt2.countryCode,
            'latency_url': null,
            ...field,
          })!,
        );
        await controller.pollLocationMigrationNow();
        expect(controller.errorMessage, isNull);
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(openVpn.importCalls, 1);
        expect(controller.selectedLocation?.id, frankfurt2.id);
        expect(
          controller.selectedLocation?.supportedProtocols,
          frankfurt2.supportedProtocols,
        );
        expect(controller.isLocationMigrationActive, isFalse);
      },
    );
  }

  for (final missing in [false, true]) {
    test('OpenVPN repart sur le serveur d’origine après un changement '
        '${missing ? 'introuvable' : 'bloqué puis réglé'}', () async {
      final api = MigrationApi(
        device: _device(
          Location.ofDevice({
            'id': frankfurt1.id,
            'display_name': frankfurt1.displayName,
            'city': frankfurt1.city,
            'country_code': frankfurt1.countryCode,
            'supported_protocols': null,
          })!,
        ),
      )..startResult = _migration('draining');
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      if (missing) {
        api.migrationPollFailure = const ApiException(
          statusCode: HttpStatus.notFound,
          errorCode: 'not_found',
          observedHttpStatus: HttpStatus.notFound,
        );
      } else {
        // No profile is issued until the server has settled this change.
        api
          ..pollResults = [_migration('blocked')]
          ..openVpnFailure = const ApiException(
            statusCode: HttpStatus.conflict,
            errorCode: 'location_migration_pending',
            observedHttpStatus: HttpStatus.conflict,
          );
      }
      await controller.pollLocationMigrationNow();
      expect(controller.isLocationMigrationActive, isFalse);
      expect(controller.selectedLocation?.id, frankfurt1.id);
      expect(
        controller.selectedLocation?.supportedProtocols,
        frankfurt1.supportedProtocols,
      );
      expect(openVpn.importCalls, 0);
      await controller.retryConnection();
      if (!missing) {
        expect(controller.errorMessage, contains('La connexion VPN a échoué'));
        api.openVpnFailure = null;
        await controller.retryConnection();
      }
      expect(controller.errorMessage, isNull);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(openVpn.importCalls, 1);
    });
  }

  test('parse strictement les quatre états de migration', () {
    for (final value in ['draining', 'activating', 'ready', 'blocked']) {
      final migration = LocationMigration.fromJson(
        _migrationJson(value),
        expectedDeviceId: 'device-1',
      );
      expect(migration.status, isNotNull);
      expect(migration.retryAfterSeconds, 2);
    }
  });

  test('le client envoie le POST attendu et impose no-store', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    final received = Completer<void>();
    unawaited(
      server.forEach((request) async {
        expect(request.method, 'POST');
        expect(request.uri.path, '/v1/devices/device-1/location-migrations');
        expect(
          request.headers.value(HttpHeaders.authorizationHeader),
          'Bearer session-not-logged',
        );
        expect(
          await utf8.decoder.bind(request).join(),
          '{"location_id":"frankfurt-02"}',
        );
        request.response.headers.set(
          HttpHeaders.cacheControlHeader,
          'no-store',
        );
        request.response.statusCode = HttpStatus.accepted;
        request.response.write(jsonEncode(_migrationJson('draining')));
        await request.response.close();
        received.complete();
      }),
    );
    final api = ApiClient(
      baseUri: Uri.parse('http://${server.address.address}:${server.port}/'),
    );

    final result = await api.startLocationMigration(
      token: 'session-not-logged',
      deviceId: 'device-1',
      locationId: 'frankfurt-02',
    );
    await received.future;
    expect(result.status, LocationMigrationStatus.draining);
  });

  test('refuse une réponse de migration sans Cache-Control no-store', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    unawaited(
      server.forEach((request) async {
        request.response.statusCode = HttpStatus.ok;
        request.response.write(jsonEncode(_migrationJson('ready')));
        await request.response.close();
      }),
    );
    final api = ApiClient(
      baseUri: Uri.parse('http://${server.address.address}:${server.port}/'),
    );
    await expectLater(
      api.startLocationMigration(
        token: 'session-not-logged',
        deviceId: 'device-1',
        locationId: 'frankfurt-02',
      ),
      throwsA(isA<ApiException>()),
    );
  });

  test(
    'un appareil sans device_id sélectionne localement sans migration',
    () async {
      final api = MigrationApi();
      final controller = _controller(api: api, device: null);
      final outcome = await controller.prepareLocationChange(frankfurt2);
      expect(outcome, LocationChangePreparation.selectedLocally);
      expect(controller.selectedLocation, frankfurt2);
      expect(api.startCalls, 0);
      controller.dispose();
    },
  );

  test('un appareil déjà sur la cible ne crée pas de migration', () async {
    final api = MigrationApi(device: _device(frankfurt2));
    final controller = _controller(api: api, device: _device(frankfurt2))
      ..vpnProtocol = VpnProtocol.openVpn;
    final outcome = await controller.prepareLocationChange(frankfurt2);
    expect(outcome, LocationChangePreparation.selectedLocally);
    expect(api.startCalls, 0);
    controller.dispose();
  });

  test(
    'une ancienne sélection locale ne bloque pas la première connexion',
    () async {
      final api = MigrationApi(device: _device(frankfurt1));
      final wireguard = MigrationWireGuard();
      final controller = _controller(
        api: api,
        wireguard: wireguard,
        device: _device(frankfurt1),
      )..selectedLocation = frankfurt2;

      await controller.quickConnect();

      expect(controller.selectedLocation, frankfurt2);
      expect(controller.errorMessage, isNull);
      expect(wireguard.connectCalls, 1);
      controller.dispose();
    },
  );

  test('WireGuard déconnecté sélectionne sans confirmation', () async {
    final api = MigrationApi(device: _device(frankfurt1));
    final controller = _controller(api: api, device: _device(frankfurt1));

    final preparation = await controller.prepareLocationChange(frankfurt2);

    expect(preparation, LocationChangePreparation.selectedLocally);
    expect(controller.selectedLocation, frankfurt2);
    expect(api.startCalls, 0);
    controller.dispose();
  });

  test(
    'WireGuard connecté demande confirmation puis change et se reconnecte',
    () async {
      final api = MigrationApi(device: _device(frankfurt1));
      final wireguard = MigrationWireGuard()..connected = true;
      final controller =
          _controller(
              api: api,
              wireguard: wireguard,
              device: _device(frankfurt1),
            )
            ..vpnStatus = VpnStatus.connected
            ..activeProtocol = VpnProtocol.wireGuard;

      expect(
        await controller.prepareLocationChange(frankfurt2),
        LocationChangePreparation.confirmationRequired,
      );
      expect(controller.selectedLocation, frankfurt1);
      await controller.confirmPreparedLocationChange();
      expect(controller.selectedLocation, frankfurt2);
      expect(api.startCalls, 0);
      expect(wireguard.suspendCalls, 1);
      expect(wireguard.disconnectCalls, 0);
      expect(wireguard.connectCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    },
  );

  test(
    'deux confirmations rapides ne lancent qu’un changement WireGuard',
    () async {
      final api = MigrationApi(device: _device(frankfurt1));
      final wireguard = MigrationWireGuard()..connected = true;
      final controller =
          _controller(
              api: api,
              wireguard: wireguard,
              device: _device(frankfurt1),
            )
            ..vpnStatus = VpnStatus.connected
            ..activeProtocol = VpnProtocol.wireGuard;

      await controller.prepareLocationChange(frankfurt2);
      final first = controller.confirmPreparedLocationChange();
      final second = controller.confirmPreparedLocationChange();
      expect(identical(first, second), isTrue);
      await Future.wait([first, second]);

      expect(wireguard.suspendCalls, 1);
      expect(wireguard.disconnectCalls, 0);
      expect(wireguard.connectCalls, 1);
      expect(controller.selectedLocation, frankfurt2);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    },
  );

  test('OpenVPN est suspendu sous pré-blocage pendant la migration', () async {
    final api = MigrationApi(device: _device(frankfurt1))
      ..startResult = _migration('draining');
    final openVpn = MigrationOpenVpn()..connected = true;
    final controller =
        _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
          ..openVpnRuntimeAvailable = true
          ..protocolPreference = VpnProtocolPreference.openVpn
          ..vpnProtocol = VpnProtocol.openVpn
          ..vpnStatus = VpnStatus.connected
          ..activeProtocol = VpnProtocol.openVpn;
    await controller.prepareLocationChange(frankfurt2);
    await controller.confirmPreparedLocationChange();
    expect(openVpn.prepareCalls, 1);
    expect(openVpn.suspendCalls, 1);
    expect(openVpn.disconnectCalls, 0);
    expect(openVpn.protectionActive, isTrue);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(api.renewCalls, 0);
    controller.dispose();
  });

  test(
    'une déconnexion explicite annule la reconnexion de migration',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('ready')];
      final openVpn = MigrationOpenVpn()..connected = true;
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn
            ..vpnStatus = VpnStatus.connected
            ..activeProtocol = VpnProtocol.openVpn;

      await controller.prepareLocationChange(frankfurt2);
      await controller.confirmPreparedLocationChange();
      expect(controller.vpnStatus, VpnStatus.blocked);

      await controller.disconnectVpn();
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(openVpn.protectionActive, isFalse);

      api.device = _device(frankfurt2);
      await controller.pollLocationMigrationNow();
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      controller.dispose();
    },
  );

  for (final entry in ['un changement de serveur', 'Connexion rapide']) {
    test('AUDIT8516-137 sans kill switch, la reconnexion prévue après $entry '
        's’annule', () async {
      final fromTunnel = entry != 'Connexion rapide';
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('ready')];
      final openVpn = MigrationOpenVpn()..connected = fromTunnel;
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..killSwitchEnabled = false
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn
            ..vpnStatus = fromTunnel
                ? VpnStatus.connected
                : VpnStatus.disconnected
            ..activeProtocol = fromTunnel ? VpnProtocol.openVpn : null;
      addTearDown(controller.dispose);

      await controller.prepareLocationChange(frankfurt2);
      if (fromTunnel) {
        await controller.confirmPreparedLocationChange();
      } else {
        await controller.quickConnect();
      }
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.isLocationMigrationActive, isTrue);
      expect(controller.requiresExplicitDisconnect, isFalse);
      expect(controller.canCancelPlannedConnection, isTrue);
      expect(controller.canDisconnectVpn, isTrue);

      await controller.disconnectVpn();
      expect(controller.canCancelPlannedConnection, isFalse);
      expect(controller.canDisconnectVpn, isFalse);
      // The change itself goes on.
      expect(controller.isLocationMigrationActive, isTrue);

      api.device = _device(frankfurt2);
      await controller.pollLocationMigrationNow();
      expect(controller.isLocationMigrationActive, isFalse);
      expect(controller.selectedLocation, frankfurt2);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.disconnected);

      // Only the user connects again.
      await controller.quickConnect();
      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
    });
  }

  test(
    'OpenVPN déconnecté attend le bouton Connecter avant la migration',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('activating'), _migration('ready')];
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;

      final preparation = await controller.prepareLocationChange(frankfurt2);
      expect(preparation, LocationChangePreparation.selectedLocally);
      expect(controller.selectedLocation, frankfurt2);
      expect(api.startCalls, 0);

      await controller.quickConnect();
      expect(api.startCalls, 1);
      expect(controller.isLocationMigrationActive, isTrue);
      expect(openVpn.importCalls, 0);

      await controller.pollLocationMigrationNow();
      api.device = _device(frankfurt2);
      await controller.pollLocationMigrationNow();
      expect(controller.selectedLocation, frankfurt2);
      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    },
  );

  test(
    'une erreur DPAPI après le 202 ne prétend pas que la migration a échoué',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining');
      final store = MigrationStore()..failMigrationSave = true;
      final controller =
          _controller(api: api, store: store, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;

      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();

      expect(api.startCalls, 1);
      expect(controller.isLocationMigrationActive, isTrue);
      expect(controller.locationMigrationError, contains('a bien démarré'));
      expect(
        controller.locationMigrationError,
        isNot(contains('n’a pas pu être démarré')),
      );
      controller.dispose();
    },
  );

  test(
    'OpenVPN reprend le même protocole après ready, sans nouvel appareil',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('ready')
        ..deviceAfterStart = _device(frankfurt2);
      final openVpn = MigrationOpenVpn()..connected = true;
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn
            ..vpnStatus = VpnStatus.connected
            ..activeProtocol = VpnProtocol.openVpn;
      await controller.prepareLocationChange(frankfurt2);
      await controller.confirmPreparedLocationChange();
      expect(controller.currentDeviceId, 'device-1');
      expect(controller.selectedLocation, frankfurt2);
      expect(controller.activeProtocol, VpnProtocol.openVpn);
      expect(openVpn.importCalls, 1);
      expect(api.renewCalls, 0);
      controller.dispose();
    },
  );

  test(
    'une migration ready finit si sa cible a disparu du catalogue',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..pollResults = [_migration('ready')];
      final store = MigrationStore();
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(
              api: api,
              store: store,
              openVpn: openVpn,
              device: _device(frankfurt1),
            )
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);

      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      expect(store.marker, isNotNull);
      expect(controller.pendingTargetLocation, frankfurt2);

      // A full target disappears from the public catalogue after acceptance.
      controller.locations = const [frankfurt1];
      api.device = _device(frankfurt2);
      await controller.pollLocationMigrationNow();

      expect(api.startCalls, 1);
      expect(api.pollCalls, 1);
      expect(controller.locations, const [frankfurt1]);
      expect(controller.selectedLocation, frankfurt2);
      expect(controller.realDeviceLocation, frankfurt2);
      expect(controller.currentDeviceId, 'device-1');
      expect(controller.locationMigration, isNull);
      expect(controller.pendingTargetLocation, isNull);
      expect(controller.locationMigrationError, isNull);
      expect(store.marker, isNull);
      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
    },
  );

  test(
    'un marqueur reprend sa cible absente via les appareils authentifiés',
    () async {
      final api = MigrationApi(device: _device(frankfurt2))
        ..pollResults = [_migration('ready')];
      final store = MigrationStore(
        marker: const StoredLocationMigration(
          migrationId: 'migration-1',
          deviceId: 'device-1',
          targetLocationId: 'frankfurt-02',
          userId: 'user-1',
        ),
      );
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(
              api: api,
              store: store,
              openVpn: openVpn,
              device: _device(frankfurt1),
            )
            ..locations = const [frankfurt1]
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);
      expect(controller.pendingTargetLocation, isNull);

      api.catalogue = const [frankfurt1];
      await signInAgain(controller);
      // Finished once the sign-in is over.
      await controller.pollLocationMigrationNow();

      expect(api.startCalls, 0);
      expect(api.pollCalls, 1);
      expect(controller.locations, const [frankfurt1]);
      expect(controller.devices.single.location, frankfurt2);
      expect(controller.selectedLocation, frankfurt2);
      expect(controller.realDeviceLocation, frankfurt2);
      expect(controller.currentDeviceId, 'device-1');
      expect(controller.locationMigration, isNull);
      expect(controller.pendingTargetLocation, isNull);
      expect(controller.locationMigrationError, isNull);
      expect(store.marker, isNull);
      expect(openVpn.importCalls, 0);
    },
  );

  test(
    'un poll capacity_unavailable conserve la migration et son marqueur',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startResult = _migration('draining')
        ..migrationPollFailure = const ApiException(
          statusCode: 503,
          errorCode: 'capacity_unavailable',
          retryAfterSeconds: 60,
        )
        ..pollResults = [_migration('ready')];
      final store = MigrationStore();
      final controller =
          _controller(api: api, store: store, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);

      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      final marker = store.marker;
      expect(marker, isNotNull);
      await controller.pollLocationMigrationNow();

      expect(api.startCalls, 1);
      expect(api.pollCalls, 1);
      expect(controller.isLocationMigrationActive, isTrue);
      expect(controller.locationMigration?.migrationId, 'migration-1');
      expect(controller.pendingTargetLocation, frankfurt2);
      expect(controller.locationMigrationError, contains('momentanément'));
      expect(identical(store.marker, marker), isTrue);
      expect(controller.currentDeviceId, 'device-1');

      api.migrationPollFailure = null;
      api.device = _device(frankfurt2);
      await controller.pollLocationMigrationNow();

      expect(api.startCalls, 1);
      expect(api.pollCalls, 2);
      expect(controller.selectedLocation, frankfurt2);
      expect(controller.locationMigration, isNull);
      expect(controller.locationMigrationError, isNull);
      expect(store.marker, isNull);
    },
  );

  test(
    'un marqueur est repris pour le même compte, jamais pour un autre',
    () async {
      final marker = const StoredLocationMigration(
        migrationId: 'migration-1',
        deviceId: 'device-1',
        targetLocationId: 'frankfurt-02',
        userId: 'user-1',
      );
      final sameAccountApi = MigrationApi(device: _device(frankfurt1))
        ..pollResults = [_migration('activating')];
      final sameStore = MigrationStore(marker: marker);
      final same = _controller(
        api: sameAccountApi,
        store: sameStore,
        device: _device(frankfurt1),
      );
      await signInAgain(same);
      expect(sameAccountApi.pollCalls, 1);
      expect(
        same.locationMigration?.status,
        LocationMigrationStatus.activating,
      );
      same.dispose();

      final otherApi = MigrationApi(device: _device(frankfurt1));
      final otherStore = MigrationStore(
        marker: const StoredLocationMigration(
          migrationId: 'migration-1',
          deviceId: 'device-1',
          targetLocationId: 'frankfurt-02',
          userId: 'different-user',
        ),
      )..failMarkerClear = true;
      final other = _controller(
        api: otherApi,
        store: otherStore,
        device: _device(frankfurt1),
      );
      await signInAgain(other);
      expect(otherApi.pollCalls, 0);
      // Even when the protected storage could not forget it.
      expect(otherStore.marker, isNotNull);
      other.dispose();
    },
  );

  test('AUDIT8516-544 la page d’un filtre ne fait pas passer un changement '
      'suivi pour un changement refusé', () async {
    final api = MigrationApi(device: _device(frankfurt1))
      ..startResult = _migration('draining')
      ..pollResults = [_migration('ready')];
    final controller =
        _controller(
            api: api,
            store: MigrationStore(),
            device: _device(frankfurt1),
          )
          ..openVpnRuntimeAvailable = true
          ..protocolPreference = VpnProtocolPreference.openVpn
          ..vpnProtocol = VpnProtocol.openVpn;
    addTearDown(controller.dispose);
    await controller.prepareLocationChange(frankfurt2);
    await controller.quickConnect();
    for (final status in const [302, 400, 403, 404, 409]) {
      api.migrationPollFailure = ApiException(
        statusCode: status,
        errorCode: 'api_error',
        observedHttpStatus: status,
      );
      await controller.pollLocationMigrationNow();
      expect(controller.isLocationMigrationActive, isTrue);
      expect(
        controller.locationMigrationError,
        'La progression du changement de serveur est momentanément indisponible.',
      );
    }
    api
      ..migrationPollFailure = null
      ..device = _device(frankfurt2);
    await controller.pollLocationMigrationNow();
    expect(controller.selectedLocation, frankfurt2);
    expect(controller.locationMigrationError, isNull);
  });

  test(
    'une erreur cible conserve le choix visuel et ne réinitialise rien',
    () async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startError = const ApiException(
          statusCode: 503,
          errorCode: 'target_unavailable',
        );
      final wireguard = MigrationWireGuard();
      final controller =
          _controller(
              api: api,
              wireguard: wireguard,
              device: _device(frankfurt1),
            )
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      expect(controller.selectedLocation, frankfurt2);
      expect(controller.locationMigrationError, contains('indisponible'));
      expect(wireguard.resetCalls, 0);
      expect(api.renewCalls, 0);
      controller.dispose();
    },
  );

  test('AUDIT8516-179 un changement de serveur abandonné faute de session '
      'lisible dit pourquoi', () async {
    final api = MigrationApi(device: _device(frankfurt1));
    final store = _UnreadableTokenStore();
    final controller =
        _controller(api: api, store: store, device: _device(frankfurt1))
          ..openVpnRuntimeAvailable = true
          ..protocolPreference = VpnProtocolPreference.openVpn
          ..vpnProtocol = VpnProtocol.openVpn;
    addTearDown(controller.dispose);
    await controller.prepareLocationChange(frankfurt2);
    await controller.quickConnect();
    expect(api.startCalls, 0);
    expect(controller.isConnectionBusy, isFalse);
    expect(
      controller.errorMessage,
      'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.',
    );
  });

  group('AUDIT8516-165 un changement de serveur refusé', () {
    Future<AppController> refused({MigrationOpenVpn? openVpn}) async {
      final api = MigrationApi(device: _device(frankfurt1))
        ..startError = const ApiException(
          statusCode: 503,
          errorCode: 'target_unavailable',
        );
      final controller =
          _controller(
              api: api,
              openVpn: openVpn,
              device: _device(frankfurt1),
            )
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn
            ..killSwitchEnabled = false;
      addTearDown(controller.dispose);
      await controller.prepareLocationChange(frankfurt2);
      await controller.quickConnect();
      expect(controller.locationMigrationError, contains('indisponible'));
      return controller;
    }

    test('n’est plus affiché après une connexion réussie', () async {
      final openVpn = MigrationOpenVpn();
      final controller = await refused(openVpn: openVpn);
      controller.selectedLocation = frankfurt1;
      await controller.quickConnect();
      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.locationMigrationError, isNull);
    });

    test('n’est plus affiché après un nouveau choix en WireGuard', () async {
      final controller = await refused();
      controller
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard;
      expect(
        await controller.prepareLocationChange(frankfurt1),
        LocationChangePreparation.selectedLocally,
      );
      expect(controller.selectedLocation, frankfurt1);
      expect(controller.locationMigrationError, isNull);
    });
  });

  for (final rejection in [
    (
      status: 409,
      code: 'server_full',
      message: 'n’a plus de place',
      removesTarget: true,
    ),
    (
      status: 503,
      code: 'capacity_unavailable',
      message: 'ne peut pas être confirmée',
      removesTarget: false,
    ),
  ]) {
    for (final source in [null, VpnProtocol.openVpn, VpnProtocol.wireGuard]) {
      test('${rejection.code} refuse la migration sans attendre le catalogue '
          '(tunnel en place : ${source?.name ?? 'aucun'})', () async {
        final api = _CapacityRejectionMigrationApi()
          ..startError = ApiException(
            statusCode: rejection.status,
            errorCode: rejection.code,
          );
        final store = MigrationStore();
        final wireguard = _CapacityRejectionWireGuard()
          ..connected = source == VpnProtocol.wireGuard;
        final openVpn = MigrationOpenVpn()
          ..connected = source == VpnProtocol.openVpn;
        final controller =
            _controller(
                api: api,
                store: store,
                wireguard: wireguard,
                openVpn: openVpn,
                device: _device(frankfurt1),
              )
              ..openVpnRuntimeAvailable = true
              ..protocolPreference = VpnProtocolPreference.openVpn
              ..vpnProtocol = VpnProtocol.openVpn
              ..vpnStatus = source == null
                  ? VpnStatus.disconnected
                  : VpnStatus.connected
              ..activeProtocol = source;
        addTearDown(() {
          controller.dispose();
          if (!api.capacityCatalogueResponse.isCompleted) {
            api.capacityCatalogueResponse.complete(const [frankfurt1]);
          }
        });

        await controller.prepareLocationChange(frankfurt2);
        final change = source == null
            ? controller.quickConnect()
            : controller.confirmPreparedLocationChange();
        await change.timeout(const Duration(seconds: 2));

        // Cleanup must finish while the refreshed catalogue is still pending.
        expect(api.capacityCatalogueCalls, 1);
        expect(api.capacityCatalogueResponse.isCompleted, isFalse);
        expect(controller.isLoadingLocations, isTrue);
        expect(controller.isConnectionBusy, isFalse);
        expect(api.startCalls, 1);
        expect(api.pollCalls, 0);
        expect(controller.locationMigrationError, contains(rejection.message));
        expect(
          controller.locationMigrationError,
          contains('Choisissez un autre emplacement'),
        );
        expect(controller.locationMigrationMessage, isNull);
        expect(controller.locationMigration, isNull);
        expect(controller.pendingTargetLocation, isNull);
        expect(controller.isLocationMigrationActive, isFalse);
        expect(store.marker, isNull);
        expect(controller.currentDeviceId, 'device-1');
        expect(controller.realDeviceLocation, frankfurt1);
        expect(controller.profile, same(testProfile));
        expect(wireguard.resetCalls, 0);
        expect(wireguard.connectCalls, 0);
        // Only a former server of the chosen protocol is connected again.
        final resumed = source == VpnProtocol.openVpn;
        expect(openVpn.importCalls, resumed ? 1 : 0);
        expect(api.renewCalls, 0);
        expect(
          controller.locations.any((location) => location.id == frankfurt2.id),
          !rejection.removesTarget,
        );
        expect(
          controller.selectedLocation,
          source != null
              ? frankfurt1
              : rejection.removesTarget
              ? isNull
              : frankfurt2,
        );
        // The press prepared the kill switch, which goes on blocking.
        expect(
          controller.vpnStatus,
          resumed ? VpnStatus.connected : VpnStatus.blocked,
        );
        final fromWireGuard = source == VpnProtocol.wireGuard;
        expect(wireguard.suspendCalls, fromWireGuard ? 1 : 0);
        expect(openVpn.suspendCalls, fromWireGuard ? 0 : 1);
        expect(wireguard.disconnectCalls + openVpn.disconnectCalls, 0);
        expect(wireguard.protectionActive, fromWireGuard);
        expect(openVpn.protectionActive, !fromWireGuard);
        expect(controller.requiresExplicitDisconnect, isTrue);
        if (!resumed) {
          expect(controller.errorMessage, contains(rejection.message));
        }
        expect(controller.errorMessage ?? '', isNot(contains('continue')));
      });
    }
  }

  test(
    'un échec de vérification OpenVPN conserve sa cause sous protection',
    () async {
      final api = _UnavailableDeviceMigrationApi();
      final openVpn = MigrationOpenVpn();
      final controller =
          _controller(api: api, openVpn: openVpn, device: _device(frankfurt1))
            ..openVpnRuntimeAvailable = true
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn;
      addTearDown(controller.dispose);

      await controller.quickConnect();

      expect(openVpn.prepareCalls, 1);
      expect(openVpn.importCalls, 0);
      expect(api.startCalls, 0);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.requiresExplicitDisconnect, isTrue);
      expect(
        controller.errorMessage,
        'Impossible de vérifier l’emplacement de cet appareil.',
      );
      expect(controller.errorMessage, isNot(contains('continue')));

      await controller.disconnectVpn();

      expect(openVpn.protectionActive, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.requiresExplicitDisconnect, isFalse);
      expect(controller.errorMessage, isNull);
    },
  );

  test('les exceptions de migration ne contiennent aucun secret de tunnel', () {
    const exception = ApiException(
      statusCode: 503,
      errorCode: 'target_unavailable',
    );
    expect(exception.toString(), isNot(contains('private')));
    expect(exception.toString(), isNot(contains('198.51.100.1')));
    expect(exception.toString(), isNot(contains('token')));
  });
}

Map<String, dynamic> _migrationJson(String status) => {
  'migration_id': 'migration-1',
  'device_id': 'device-1',
  'source_location_id': 'frankfurt-01',
  'target_location_id': 'frankfurt-02',
  'status': status,
  'retry_after_seconds': 2,
};

LocationMigration _migration(String status) => LocationMigration.fromJson(
  _migrationJson(status),
  expectedDeviceId: 'device-1',
);

VpnDevice _device(Location location) => VpnDevice(
  deviceId: 'device-1',
  name: 'FuzeVPN — Windows',
  location: location,
  createdAt: DateTime.utc(2026, 8, 20),
);

/// The person signs in again: a server change the store remembers is followed.
Future<void> signInAgain(AppController controller) async {
  controller.profile = null;
  expect(
    await controller.signIn(email: testProfile.email, password: 'not-observed'),
    isTrue,
  );
}

AppController _controller({
  required MigrationApi api,
  MigrationStore? store,
  MigrationWireGuard? wireguard,
  MigrationOpenVpn? openVpn,
  VpnDevice? device,
}) {
  final actualStore = store ?? MigrationStore();
  return AppController(
      api: api,
      store: actualStore,
      wireguard: wireguard ?? MigrationWireGuard(),
      openVpn: openVpn ?? MigrationOpenVpn(),
    )
    ..profile = testProfile
    ..locations = const [frankfurt1, frankfurt2]
    ..selectedLocation = frankfurt1
    ..currentDeviceId = device?.deviceId
    ..devices = device == null ? const [] : [device]
    ..realDeviceLocation = device?.location
    ..isLoadingLocations = false;
}

class MigrationApi extends ApiClient {
  MigrationApi({this.device}) : super(baseUri: Uri.parse('http://localhost/'));

  @override
  Future<Subscription> subscription(String token) async => const Subscription(
    status: SubscriptionStatus.active,
    hasAccess: true,
    renewsAutomatically: false,
    cancelAtPeriodEnd: false,
  );

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'session-not-logged');
  @override
  Future<UserProfile> me(String token) async => testProfile;
  List<Location> catalogue = const [frankfurt1, frankfurt2];
  @override
  Future<List<Location>> locations() async => catalogue;

  VpnDevice? device;
  VpnDevice? deviceAfterStart;
  LocationMigration? startResult;
  ApiException? startError;
  ApiException? migrationPollFailure;
  ApiException? openVpnFailure;
  List<LocationMigration> pollResults = [];
  int startCalls = 0;
  int pollCalls = 0;
  int renewCalls = 0;

  @override
  Future<DeviceList> devices(String token) async =>
      DeviceList(limit: 2, devices: device == null ? const [] : [device!]);

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    startCalls++;
    if (startError != null) throw startError!;
    if (deviceAfterStart != null) device = deviceAfterStart;
    return startResult!;
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    pollCalls++;
    if (migrationPollFailure != null) throw migrationPollFailure!;
    return pollResults.removeAt(0);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async => const DeviceConfiguration(
    deviceId: 'device-1',
    address: 'not-observed',
    dns: [],
    serverPublicKey: 'not-observed',
    endpoint: 'not-observed',
    allowedIps: [],
  );

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    if (openVpnFailure != null) throw openVpnFailure!;
    return OpenVpnActivation(
      deviceId: 'device-1',
      protocol: 'openvpn',
      certificatePem: 'not-observed',
      caCertificatePem: 'not-observed',
      tlsCryptV2ClientKey: 'not-observed',
      endpoint: '198.51.100.1',
      dns: const ['1.1.1.1'],
      address: '10.20.0.2/24',
      serverName: 'frankfurt-01.openvpn.internal',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      // Far from expiry: an activation due for renewal would be renewed first.
      notAfter: DateTime.utc(2099),
    );
  }
}

class _UnavailableDeviceMigrationApi extends MigrationApi {
  _UnavailableDeviceMigrationApi() : super(device: _device(frankfurt1));

  @override
  Future<DeviceList> devices(String token) async => throw const ApiException(
    statusCode: 503,
    errorCode: 'service_unavailable',
  );
}

class _CapacityRejectionMigrationApi extends MigrationApi {
  _CapacityRejectionMigrationApi() : super(device: _device(frankfurt1));

  final capacityCatalogueResponse = Completer<List<Location>>();
  int capacityCatalogueCalls = 0;

  @override
  Future<List<Location>> locations() {
    capacityCatalogueCalls++;
    return capacityCatalogueResponse.future;
  }
}

class _CapacityRejectionWireGuard extends MigrationWireGuard {
  @override
  Future<void> recreateIdentityForAccount(String accountId) async =>
      resetCalls++;
}

class _UnreadableTokenStore extends MigrationStore {
  @override
  Future<String?> token() async =>
      throw PlatformException(code: 'storage_error');
}

class MigrationStore extends SecureStore {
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
  Future<void> saveIpv4Only(bool value) async {}
  final markerSaveStarted = Completer<void>();
  Completer<void>? markerSaveGate;

  @override
  Future<bool> ipv4Only() async => false;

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
  MigrationStore({this.marker});
  StoredLocationMigration? marker;
  bool failMigrationSave = false;
  bool failMarkerClear = false;

  @override
  Future<String?> token() async => 'session-not-logged';
  @override
  Future<void> saveToken(String value) async {}
  @override
  Future<void> saveSelectedLocation(String value) async {}
  @override
  Future<void> saveCurrentDeviceId(String value) async {}
  @override
  Future<void> clearCurrentDeviceId() async {}
  @override
  Future<void> clearStealthCache() async {}
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async {
    if (!markerSaveStarted.isCompleted) markerSaveStarted.complete();
    await markerSaveGate?.future;
    if (failMigrationSave) throw StateError('simulated secure-store failure');
    marker = value;
  }

  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> clearLocationMigration() async {
    if (failMarkerClear) throw StateError('simulated secure-store failure');
    marker = null;
  }
}

class MigrationWireGuard extends WireGuardBridge
    with NativeProtectionStatusFixture {
  @override
  Future<bool> isAmneziaWgAvailable() async => false;

  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  bool connected = false;
  bool protectionActive = false;
  int suspendCalls = 0;
  int disconnectCalls = 0;
  int connectCalls = 0;
  int resetCalls = 0;

  @override
  Future<void> prepareNetworkProtection() async => protectionActive = true;
  @override
  Future<void> suspendForMigration() async {
    suspendCalls++;
    connected = false;
  }

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async =>
      protectionActive || connected;
  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    connected = false;
    protectionActive = false;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    connected = true;
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'public-key-not-logged';
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
  @override
  Future<void> resetIdentity() async => resetCalls++;
}

class MigrationOpenVpn extends OpenVpnBridge
    with NativeProtectionStatusFixture {
  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  bool connected = false;
  bool protectionActive = false;
  int disconnectCalls = 0;
  int prepareCalls = 0;
  int suspendCalls = 0;
  int importCalls = 0;

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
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
  Future<void> disconnect() async {
    disconnectCalls++;
    connected = false;
    protectionActive = false;
  }

  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async => 'csr-not-logged';
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    connected = true;
    protectionActive = true;
  }

  @override
  Future<bool> isNetworkProtectionActive() async => protectionActive;
}

class _AuditDelayedMigration extends MigrationApi {
  _AuditDelayedMigration() : super(device: _device(frankfurt1));
  final sent = Completer<void>();
  final response = Completer<LocationMigration>();
  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    startCalls++;
    sent.complete();
    return response.future;
  }
}
