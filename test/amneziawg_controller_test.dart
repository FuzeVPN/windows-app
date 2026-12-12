// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/amneziawg_models.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/dns_filter.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'support/audit_fixtures.dart' as audit;

const _deviceId = 'device-test';
const _publicKey = 'synthetic-amneziawg-public-key';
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
const _sourceWithoutAmneziaWg = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _legacy,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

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
    'attach and revoke preserve the logical device and its WireGuard profile',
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

      expect(
        await app.revokeCurrentAmneziaWgProfile(),
        DeviceRevocationResult.revoked,
      );
      expect(api.revokeProfileCalls, 1);
      expect(api.revoked, isFalse);
      expect(bridge.amneziaResets, 1);
      expect(bridge.connected, isFalse);
      expect(app.activeProtocol, isNull);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.currentDeviceId, _deviceId);
      expect(app.devices.single.hasWireGuardProfile, isTrue);
      expect(store.deviceId, _deviceId);
    },
  );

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

  test('WireGuard attachment uses the current device location', () async {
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

    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(app.errorMessage, 'Sélectionnez le serveur actuel de cet appareil.');
    expect(bridge.prepareCalls, 0);
    expect(bridge.connectCalls, 0);
    expect(api.wireGuardAttachments, isEmpty);
    expect(api.wireGuardRegistrations, 0);
    expect(api.revokeProfileCalls, 0);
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
}

Future<AppController> _initialize(
  _AmneziaApi api,
  _AmneziaWireGuard bridge,
  _AmneziaStore store,
) async {
  final app = AppController(
    api: api,
    wireguard: bridge,
    store: store,
    window: audit.ProbeWindow(),
    openVpn: audit.ProbeOpenVpn(),
    updates: _NoUpdates(),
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
  bool advertised = true;
  bool rateLimited = false;
  bool pendingOnCreation = false;
  bool legacyProfile = false;
  bool amneziaProfile = false;
  bool includeProfileMetadata = true;
  // The catalogue announces IPv6 for AmneziaWG at the source.
  bool dualStackAnnounced = false;
  // The node has no IPv6 exit: dual-stack requests are refused.
  bool ipv6Unavailable = false;
  // The key already holds a dual-stack profile, which is never reduced.
  bool dualStackProfile = false;
  bool failRevocation = false;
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
          : dualStackAnnounced
          ? _sourceDualStack
          : _source,
      audit.target,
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
            'id': _source.id,
            'city': _source.city,
            'country_code': _source.countryCode,
            'display_name': _source.displayName,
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
  }) {
    wireGuardRegistrations++;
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
    wireGuardAttachments.add((deviceId: deviceId, publicKey: publicKey));
    expect(deviceId, _deviceId);
    expect(ipFamilies, isNull);
    if (attachmentErrors.isNotEmpty) throw attachmentErrors.removeAt(0);
    legacyProfile = true;
    return const DeviceConfiguration(
      deviceId: _deviceId,
      address: '10.0.0.2/32',
      dns: ['10.0.0.1'],
      serverPublicKey: 'synthetic-wireguard-server-key',
      endpoint: '192.0.2.1:51820',
      allowedIps: ['0.0.0.0/0'],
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
    expect(locationId, _source.id);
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
    return _profile(ready: !pendingOnCreation);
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
    expect(locationId, _source.id);
    _refuseEnrollment(dualStack);
    amneziaProfile = true;
    return _profile();
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    profileReads++;
    expect(deviceId, _deviceId);
    if (locationId != null) expect(locationId, _source.id);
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
    if (failRevocation) {
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'node_unavailable',
      );
    }
    amneziaProfile = false;
  }

  AmneziaWgProfile _profile({bool ready = true}) => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(ready: ready, dualStack: dualStackProfile),
    'device_id': _deviceId,
    'location_id': _source.id,
  }, retryAfterSeconds: 1);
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

  @override
  Future<void> saveVpnProtocol(String value) async => preferredProtocol = value;
}

class _AmneziaWireGuard extends audit.ProbeWireGuard {
  bool available = true;
  bool failAmnezia = false;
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

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'synthetic-wireguard-public-key-$wireGuardResets';

  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    expect(accountId, audit.account.userId);
    wireGuardResets++;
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
    amneziaConnects++;
    dualStackConnects.add(configuration.dualStack);
    expect(configuration.deviceId, _deviceId);
    expect(accountId, audit.account.userId);
    if (failAmnezia) throw PlatformException(code: 'handshake_failed');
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
    expect(accountId, audit.account.userId);
  }
}
