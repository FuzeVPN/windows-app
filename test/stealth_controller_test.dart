// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/amneziawg_models.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/diagnostics_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/stealth_cache.dart';
import 'package:fuzevpn_windows/core/stealth_models.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'support/audit_fixtures.dart' as audit;

const _version = '26.11.9';
const _raw = 'vless-reality-raw';
const _xhttp = 'vless-reality-xhttp';
const _notFound = ApiException(
  statusCode: HttpStatus.notFound,
  observedHttpStatus: HttpStatus.notFound,
  errorCode: 'not_found',
);
const _busyService = ApiException(
  statusCode: HttpStatus.serviceUnavailable,
  observedHttpStatus: HttpStatus.serviceUnavailable,
  errorCode: 'service_unavailable',
);
final _clientKey = base64.encode(List.filled(32, 1));
final _amneziaKey = base64.encode(List.filled(32, 4));
const _allProtocols = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {
    VpnProtocol.wireGuard,
    VpnProtocol.amneziaWg,
    VpnProtocol.openVpn,
  },
);
final _activation = DeviceConfiguration(
  deviceId: audit.device.deviceId,
  address: '10.0.0.2/32',
  dns: const ['10.0.0.1'],
  serverPublicKey: base64.encode(List.filled(32, 2)),
  endpoint: '198.51.100.10:51820',
  allowedIps: const ['0.0.0.0/0'],
);

// Every answer of the API is decoded into an object of its own, and may carry
// a newer attestation of the same server.
int _answers = 0;
DeviceConfiguration _answer({bool dualStack = false}) => DeviceConfiguration(
  deviceId: _activation.deviceId,
  address: _activation.address,
  addresses: [_activation.address, if (dualStack) 'fd00::2/128'],
  ipFamilies: dualStack ? dualStackIpFamilies : const [IpFamily.ipv4],
  dns: [..._activation.dns],
  serverPublicKey: _activation.serverPublicKey,
  endpoint: _activation.endpoint,
  allowedIps: [..._activation.allowedIps, if (dualStack) '::/0'],
  serverAuthorization: ServerAuthorization(
    keyId: 'test',
    expires: '${2000000000 + _answers++}',
    signature: 'c2lnbmF0dXJl',
  ),
);

StealthGrant _grant({
  String shortId = 'cafe',
  String refreshAfter = '2030-01-03T00:00:00Z',
  String validUntil = '2030-01-15T00:00:00Z',
}) => StealthGrant.fromJson({
  'device_id': audit.device.deviceId,
  'wireguard': {'persistent_keepalive': 19},
  'entries': [
    for (final i in [1, 2])
      {
        'entry_id': 'ent_$i',
        'address': '203.0.113.$i',
        if (i == 1) 'address_ipv6': '2001:db8::1',
        'port': 443,
        'transports': [
          for (final type in [_raw, if (i == 1) _xhttp])
            {
              'type': type,
              'uuid': 'e62a1d9a-3afb-4d15-b3d4-0dd48541a1b$i',
              'server_name': 'relay.example.test',
              'public_key': base64Url
                  .encode(List.filled(32, 3))
                  .replaceAll('=', ''),
              'short_id': shortId,
              'fingerprint': 'chrome',
              if (type == _xhttp) ...{'path': '/test', 'mode': 'auto'},
            },
        ],
      },
  ],
  'policy': {'max_parallel_connections': 2, 'order': 'as_listed'},
  'refresh_after': refreshAfter,
  'valid_until': validUntil,
});

const _endedSubscription = Subscription(
  status: SubscriptionStatus.inactive,
  hasAccess: false,
  renewsAutomatically: false,
  cancelAtPeriodEnd: false,
);

class _Api extends audit.ProbeApi {
  bool enabled = true;
  bool advertiseAll = false;
  Location catalogueSource = _allProtocols;
  bool ipv6Unavailable = false;
  bool wireGuardDualStack = false;
  final wireGuardFamilies = <List<IpFamily>?>[];
  bool hasWireGuard = false;
  bool hasAmnezia = false;
  // Where a registration moved the device; the server refuses the move
  // while an AmneziaWG profile holds the device on its server.
  String? movedTo;
  List<String> locationsOffered = [audit.source.id];
  bool failLocations = false;
  int locationsCalls = 0;
  String minimum = _version;
  ApiException? getError;
  ApiException? postError;
  ApiException? amneziaError;
  int requests = 0;
  int availabilityReads = 0;
  int subscriptionReads = 0;
  Subscription? access;
  Completer<void>? subscriptionGate;
  Completer<void>? availabilityGate;
  int newAmneziaDevices = 0;
  Completer<void>? registerGate;
  Completer<void>? grantGate;
  Completer<void>? attachGate;
  Completer<void>? amneziaGate;
  Completer<void>? amneziaReadGate;
  Exception? attachError;
  final amneziaAttachments = <String>[];
  final wireGuardAttachments = <String>[];
  final registrations = <String>[];
  StealthGrant grant = _grant();

  @override
  Future<List<Location>> locations() async {
    locationsCalls++;
    if (offline || failLocations) throw const SocketException('offline');
    return [advertiseAll ? catalogueSource : audit.source, audit.target];
  }

  @override
  Future<DeviceList> devices(String token) async {
    if (offline) throw const SocketException('offline');
    if (!advertiseAll) return super.devices(token);
    return DeviceList(
      limit: 1,
      devices: [
        if (hasWireGuard || hasAmnezia)
          VpnDevice(
            deviceId: audit.device.deviceId,
            name: audit.device.name,
            location: movedTo == audit.target.id
                ? audit.target
                : _allProtocols,
            hasWireGuardProfile: hasWireGuard,
            hasAmneziaWgProfile: hasAmnezia,
            createdAt: null,
          ),
      ],
    );
  }

  @override
  Future<Subscription> subscription(String token) async {
    subscriptionReads++;
    await subscriptionGate?.future;
    if (offline) throw const SocketException('offline');
    return access ?? await super.subscription(token);
  }

  @override
  Future<StealthAvailability> getStealth(String token) async {
    availabilityReads++;
    await availabilityGate?.future;
    if (getError case final error?) throw error;
    if (offline) throw const SocketException('offline');
    if (!enabled) return const StealthAvailability.unavailable();
    return StealthAvailability.fromJson({
      'available': true,
      'location_ids': locationsOffered,
      'transports': [_raw, _xhttp],
      'engine': {'name': 'xray-core', 'min_version': minimum},
    });
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registrations.add(locationId);
    await registerGate?.future;
    if (offline) throw const SocketException('offline');
    if (registerError case final error?) throw error;
    expectSync(publicKey, _clientKey);
    if (advertiseAll && locationId != (movedTo ?? _allProtocols.id)) {
      if (hasAmnezia) {
        throw const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_location_locked',
        );
      }
      movedTo = locationId;
    }
    hasWireGuard = true;
    return _answer();
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    await super.revokeDevice(token: token, deviceId: deviceId);
    hasWireGuard = false;
    wireGuardDualStack = false;
    hasAmnezia = false;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardAttachments.add(deviceId);
    wireGuardFamilies.add(ipFamilies);
    await attachGate?.future;
    if (attachError case final error?) throw error;
    if (offline) throw const SocketException('offline');
    expectSync(publicKey, _clientKey);
    if (ipFamilies != null) {
      if (ipv6Unavailable && ipFamilies.contains(IpFamily.ipv6)) {
        throw const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'ipv6_unavailable',
        );
      }
      wireGuardDualStack = ipFamilies.contains(IpFamily.ipv6);
    }
    hasWireGuard = true;
    return _answer(dualStack: wireGuardDualStack);
  }

  AmneziaWgProfile get _amnezia => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(),
    'device_id': audit.device.deviceId,
    'location_id': _allProtocols.id,
  });

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    newAmneziaDevices++;
    throw StateError('AmneziaWG must attach to this PC’s existing device.');
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    amneziaAttachments.add(deviceId);
    await amneziaGate?.future;
    if (offline) throw const SocketException('offline');
    if (amneziaError case final error?) throw error;
    expectSync(publicKey, _amneziaKey);
    expectSync(locationId, _allProtocols.id);
    hasAmnezia = true;
    return _amnezia;
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    await amneziaReadGate?.future;
    if (offline) throw const SocketException('offline');
    if (!hasAmnezia) throw _notFound;
    return _amnezia;
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    hasAmnezia = false;
  }

  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    requests++;
    await grantGate?.future;
    expectSync(deviceId, audit.device.deviceId);
    expectSync(engineVersion, _version);
    if (offline) throw const SocketException('offline');
    if (postError case final error?) throw error;
    return grant;
  }
}

class _Store extends audit.ProbeStore {
  String? deviceId;
  String preference = 'wireguard';
  StealthCache? cache;
  bool signedIn = true;
  String? savedLocation = audit.source.id;
  String? networkMemory;
  List<String> recent = const [];
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;
  bool failToken = false;
  bool failCacheRead = false;
  bool failDeviceRead = false;
  bool failCacheClear = false;

  @override
  Future<String?> selectedLocation() async => savedLocation;
  @override
  Future<String?> token() async {
    if (failToken) throw PlatformException(code: 'secure_store_error');
    return signedIn ? super.token() : null;
  }

  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => splitTunnel;
  @override
  Future<List<String>> recentLocationIds() async => recent;
  @override
  Future<String?> automaticNetworkMemory() async => networkMemory;
  @override
  Future<void> saveAutomaticNetworkMemory(String? value) async =>
      networkMemory = value;

  @override
  Future<String?> currentDeviceId() async {
    if (failDeviceRead) throw PlatformException(code: 'secure_store_error');
    return deviceId;
  }

  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;
  @override
  Future<void> clearCurrentDeviceId() async => deviceId = null;
  @override
  Future<String?> vpnProtocol() async => preference;
  @override
  Future<void> saveVpnProtocol(String value) async => preference = value;
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) async => autoConnect = value;
  @override
  Future<StealthCache?> stealthCache() async {
    if (failCacheRead) throw const FormatException('unreadable');
    return cache;
  }

  @override
  Future<void> saveStealthCache(StealthCache value) async => cache = value;
  @override
  Future<void> clearStealthCache() async {
    if (failCacheClear) throw PlatformException(code: 'secure_store_error');
    cache = null;
  }
}

class _Network extends audit.ProbeWindow {
  String? network = 'physical-1';

  @override
  Future<String?> physicalNetworkId() async => network;
}

class _NotifiedWindow extends _Network {
  final notifications = <String>[];

  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
}

class _OpenVpn extends audit.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<void> suspendForMigration() async => connected = false;
}

class _Bridge extends audit.ProbeWireGuard {
  final attempts = <Map<String, Object>>[];
  final sequence = <VpnProtocol>[];
  bool amneziaAvailable = false;
  String localKey = _clientKey;
  String? version = _version;
  bool failDirect = false;
  bool failAmnezia = false;
  PlatformException? directFailure;
  PlatformException? amneziaFailure;
  PlatformException? stealthFailure;
  int identityCalls = 0;
  int failures = 0;
  final started = Completer<void>();
  VpnProtocol _backend = VpnProtocol.wireGuard;

  @override
  Future<String?> stealthEngineVersion() async => version;
  @override
  Future<void> prepareStealthConnection() => prepareNetworkProtection();
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    identityCalls++;
    return localKey;
  }

  @override
  Future<bool> isAmneziaWgAvailable() async => amneziaAvailable;
  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async {
    identityCalls++;
    return _amneziaKey;
  }

  int amneziaResets = 0;
  void Function()? onAmneziaReset;
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    amneziaResets++;
    onAmneziaReset?.call();
  }

  @override
  Future<void> prepareAmneziaWgConnection() => prepareNetworkProtection();
  @override
  Future<VpnProtocol?> activeProtocol() async => connected ? _backend : null;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    sequence.add(VpnProtocol.wireGuard);
    if (directFailure case final failure?) throw failure;
    if (failDirect) throw PlatformException(code: 'tunnel_handshake_timeout');
    await super.connect(configuration);
    _backend = VpnProtocol.wireGuard;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    sequence.add(VpnProtocol.amneziaWg);
    expectSync(configuration.deviceId, audit.device.deviceId);
    expectSync(accountId, audit.account.userId);
    if (amneziaFailure case final failure?) throw failure;
    if (failAmnezia) throw PlatformException(code: 'tunnel_handshake_timeout');
    _backend = VpnProtocol.amneziaWg;
    connected = true;
  }

  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    sequence.add(VpnProtocol.stealth);
    // Also called while a widget test pumps a reconnection timer.
    expectSync(configuration.endpoint, _activation.endpoint);
    expectSync(configuration.allowedIps, _activation.allowedIps);
    expectSync(configuration.serverPublicKey, _activation.serverPublicKey);
    expectSync(accountId, audit.account.userId);
    expectSync(clientPublicKey, _clientKey);
    attempts.add(attempt);
    if (!started.isCompleted) started.complete();
    await connectGate?.future;
    if (stealthFailure case final failure?) throw failure;
    if (failures > 0) {
      failures--;
      throw PlatformException(code: 'tunnel_handshake_timeout');
    }
    _backend = VpnProtocol.stealth;
    connected = true;
  }
}

class _Diagnostics extends DiagnosticsController {
  final terminal = <DiagnosticError>[];

  @override
  void recordTerminalError(
    DiagnosticError error, {
    String protocol = 'unknown',
    String state = 'error',
    bool terminal = true,
  }) => this.terminal.add(error);
}

/// The server of the AmneziaWG tunnel does not answer a resumed one either.
class _SilentAmneziaBridge extends _Bridge {
  @override
  Future<bool> reconnect() async {
    if (!failAmnezia) return super.reconnect();
    reconnectCalls++;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }
}

/// Holds the first direct negotiation, then fails it like an unanswered
/// handshake. Later negotiations go through.
class _HeldDirectBridge extends _Bridge {
  final directStarted = Completer<void>();
  final failure = Completer<void>();

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    if (failure.isCompleted) return super.connect(configuration);
    sequence.add(VpnProtocol.wireGuard);
    if (!directStarted.isCompleted) directStarted.complete();
    await failure.future;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }
}

// Le serveur ne répond qu'à une configuration qu'il connaît encore.
class _SelectiveBridge extends _Bridge {
  _SelectiveBridge(this.accepts);
  final bool Function(DeviceConfiguration configuration) accepts;
  final offeredServerKeys = <String>[];
  Completer<void>? answerGate;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    offeredServerKeys.add(configuration.serverPublicKey);
    await answerGate?.future;
    if (!accepts(configuration)) {
      sequence.add(VpnProtocol.wireGuard);
      throw PlatformException(code: 'tunnel_handshake_timeout');
    }
    await super.connect(configuration);
  }
}

// The server answers this PC only while the account holds it.
class _RemovedDeviceBridge extends _KeyBridge {
  _RemovedDeviceBridge(this.listed);
  final bool Function() listed;
  Completer<void>? answerGate;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await answerGate?.future;
    failDirect = failAmnezia = !listed();
    await super.connect(configuration);
  }
}

final _renewedServerKey = base64.encode(List.filled(32, 9));

// Le même serveur (même identifiant) a changé de clé publique.
class _RenewedServerApi extends _Api {
  DeviceConfiguration _renewed(DeviceConfiguration old) => DeviceConfiguration(
    deviceId: old.deviceId,
    address: old.address,
    dns: old.dns,
    serverPublicKey: _renewedServerKey,
    endpoint: old.endpoint,
    allowedIps: old.allowedIps,
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async => _renewed(
    await super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    ),
  );

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async => _renewed(
    await super.attachWireGuardProfile(
      token: token,
      deviceId: deviceId,
      publicKey: publicKey,
      ipFamilies: ipFamilies,
    ),
  );
}

// The server never finishes activating the AmneziaWG profile.
class _ActivatingApi extends _Api {
  @override
  AmneziaWgProfile get _amnezia => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(ready: false),
    'device_id': audit.device.deviceId,
    'location_id': _allProtocols.id,
  }, retryAfterSeconds: 20);
}

// Comme sur le serveur, un profil WireGuard appartient à une seule clé, une
// clé retirée du compte ne se réinscrit pas, et un appareil absent est refusé.
class _KeyBoundApi extends _Api {
  String? profileKey;
  final revokedKeys = <String>{};
  final revokedDevices = <String>[];

  bool get _listed => hasWireGuard || hasAmnezia;

  @override
  Future<DeviceList> devices(String token) async => _listed
      ? await super.devices(token)
      : const DeviceList(limit: 1, devices: []);

  void removeDevice() {
    hasWireGuard = false;
    hasAmnezia = false;
    if (profileKey case final key?) revokedKeys.add(key);
    profileKey = null;
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    revokedDevices.add(deviceId);
    removeDevice();
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registrations.add(locationId);
    if (revokedKeys.contains(publicKey)) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_identity_revoked',
      );
    }
    movedTo = locationId;
    profileKey = publicKey;
    hasWireGuard = true;
    return _answer();
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardAttachments.add(deviceId);
    if (!_listed) throw _notFound;
    if (profileKey != publicKey) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'wireguard_profile_exists',
      );
    }
    return _answer();
  }
}

final _newClientKey = base64.encode(List.filled(32, 7));

class _KeyBridge extends _Bridge {
  Completer<void>? recreateGate;
  int recreations = 0;

  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    recreations++;
    await recreateGate?.future;
    localKey = base64.encode(List.filled(32, 20 + recreations));
    connected = false;
  }
}

// The AmneziaWG side of the same server moved to another address.
class _MovedAmneziaApi extends _Api {
  bool moved = false;

  @override
  AmneziaWgProfile get _amnezia => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(),
    'device_id': audit.device.deviceId,
    'location_id': _allProtocols.id,
    if (moved) 'endpoint': '192.0.2.77:51821',
  });
}

class _MovedAmneziaBridge extends _Bridge {
  _MovedAmneziaBridge(this.endpoint);
  final String Function() endpoint;

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) {
    failAmnezia = configuration.endpoint != endpoint();
    return super.connectAmneziaWg(configuration, accountId: accountId);
  }
}

// Giving the AmneziaWG profile back removes it: the next one has another
// address, and the old one gets no answer.
class _ReleaseApi extends _MovedAmneziaApi {
  Completer<void>? releaseGate;
  bool loseAnswer = false;
  int releases = 0;

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    releases++;
    hasAmnezia = false;
    moved = true;
    await releaseGate?.future;
    if (loseAnswer) throw const SocketException('answer lost');
  }
}

const _everyProtocolFailed =
    'Aucun des protocoles essayés n’a pu se connecter. Réessayez, ou changez de serveur ou de réseau.';

const _allProtocolsTarget = Location(
  id: 'target',
  city: 'Target',
  countryCode: 'DE',
  displayName: 'Target',
  supportedProtocols: {
    VpnProtocol.wireGuard,
    VpnProtocol.amneziaWg,
    VpnProtocol.openVpn,
  },
);

// Un compte que l'on peut quitter puis rouvrir. Comme dans [_Api], un profil
// AmneziaWG retient l'appareil sur son serveur.
class _AccountApi extends _Api {
  bool sessionRefused = false;
  // Another device of the account, listed before this PC.
  VpnDevice? phone;
  bool listUnavailable = false;
  // Another client gives the profile back, or removes this PC, just before
  // this app asks for it.
  String? removedMeanwhile;
  final amneziaRequests = <String>[];
  final migrations = <String>[];

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    expect(hasAmnezia, isFalse);
    migrations.add(locationId);
    return LocationMigration(
      migrationId: 'synthetic-migration',
      deviceId: deviceId,
      sourceLocationId: _deviceLocationId,
      targetLocationId: locationId,
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 30,
    );
  }

  String get _deviceLocationId => movedTo ?? _allProtocols.id;

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    hasAmnezia = false;
    if (removedMeanwhile == 'device') hasWireGuard = false;
    if (removedMeanwhile != null) throw _notFound;
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'audit-synthetic-token');

  @override
  Future<List<Location>> locations() async => [
    (await super.locations()).first,
    _allProtocolsTarget,
  ];

  @override
  Future<DeviceList> devices(String token) async {
    if (sessionRefused) {
      throw const ApiException(
        statusCode: HttpStatus.unauthorized,
        observedHttpStatus: HttpStatus.unauthorized,
        errorCode: 'unauthorized',
      );
    }
    if (listUnavailable) throw const SocketException('offline');
    final list = await super.devices(token);
    return DeviceList(
      limit: list.limit + (phone == null ? 0 : 1),
      devices: [?phone, ...list.devices],
    );
  }

  @override
  AmneziaWgProfile get _amnezia => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(),
    'device_id': audit.device.deviceId,
    'location_id': _deviceLocationId,
  });

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    amneziaRequests.add(locationId);
    expect(publicKey, _amneziaKey);
    if (locationId != _deviceLocationId) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_location_locked',
      );
    }
    hasAmnezia = true;
    return _amnezia;
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    amneziaAttachments.add(deviceId);
    expect(publicKey, _amneziaKey);
    expect(locationId, _deviceLocationId);
    hasAmnezia = true;
    return _amnezia;
  }
}

class _AccountStore extends _Store {
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async {}
  @override
  Future<void> saveToken(String value) async => signedIn = true;
  @override
  Future<void> clearToken() async => signedIn = false;
}

// Le même compte se reconnecte : la clé locale de ce PC est conservée.
class _AccountBridge extends _Bridge {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async =>
      expect(accountId, audit.account.userId);
}

// As on the server, a PC that the account no longer has gets neither a
// WireGuard profile nor a Stealth access.
class _RemovedPcApi extends _AccountApi {
  _RemovedPcApi() {
    advertiseAll = true;
    hasWireGuard = true;
  }

  Completer<void>? listGate;
  int listReads = 0;

  @override
  Future<DeviceList> devices(String token) async {
    listReads++;
    await listGate?.future;
    return super.devices(token);
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    if (!hasWireGuard) throw _notFound;
    return super.attachWireGuardProfile(
      token: token,
      deviceId: deviceId,
      publicKey: publicKey,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    if (hasWireGuard) {
      return super.requestStealth(
        token,
        deviceId: deviceId,
        engineVersion: engineVersion,
      );
    }
    requests++;
    throw _notFound;
  }
}

// Without a kill switch, a lost tunnel leaves nothing behind.
class _UnprotectedBridge extends _Bridge {
  @override
  Future<void> prepareNetworkProtection() async => prepareCalls++;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

// The service restarted: the resume configuration it kept in memory is gone.
class _LostNativeCacheBridge extends _Bridge {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

// The service process exists, but does not answer any call yet.
class _StartingServiceBridge extends _Bridge {
  bool starting = true;
  VpnProtocol? retained;
  int amneziaPreparations = 0;

  T _answer<T>(T value) => starting
      ? throw PlatformException(code: 'broker_unavailable')
      : value;

  @override
  Future<String?> stealthEngineVersion() async => _answer(version);
  @override
  Future<bool> isAmneziaWgAvailable() async => _answer(amneziaAvailable);
  @override
  Future<VpnProtocol?> activeProtocol() async =>
      _answer(connected ? _backend : retained);
  @override
  Future<bool> isConnected() async => _answer(await super.isConnected());
  @override
  Future<bool> isNetworkProtectionActive() async =>
      _answer(await super.isNetworkProtectionActive());
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      _answer(await super.networkProtectionStatus());
  @override
  Future<void> prepareAmneziaWgConnection() async => amneziaPreparations++;

  // Without the checks of [_Bridge], which a widget test refuses in a timer.
  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    sequence.add(VpnProtocol.stealth);
    _backend = VpnProtocol.stealth;
    connected = true;
  }
}

// The service runs, but this PC has no network yet: no server answers, and
// the service keeps nothing from the attempts that failed.
class _LateNetworkBridge extends _StartingServiceBridge {
  _LateNetworkBridge() {
    starting = false;
  }

  bool online = false;
  Completer<void>? cancelled;

  @override
  Future<bool> cancelConnect() async {
    if (cancelled case final attempt? when !attempt.isCompleted) {
      attempt.complete();
      return true;
    }
    return false;
  }

  Future<void> _reachServer(VpnProtocol protocol) async {
    if (online) return;
    sequence.add(protocol);
    if (cancelled case final attempt?) {
      await attempt.future;
      throw PlatformException(code: 'connection_cancelled');
    }
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await _reachServer(VpnProtocol.wireGuard);
    await super.connect(configuration);
  }

  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    await _reachServer(VpnProtocol.stealth);
    await super.connectStealth(
      configuration,
      accountId: accountId,
      clientPublicKey: clientPublicKey,
      attempt: attempt,
    );
    protectionActive = true;
  }
}

// A kill switch left by a lost tunnel, with a service that kept nothing: this
// window reaches the API through a tunnel, or once a preparation admits it.
class _ConfinedBridge extends _LostNativeCacheBridge {
  _ConfinedBridge() {
    protectionActive = true;
  }

  bool admitsWindow = false;
  bool Function(DeviceConfiguration configuration) accepts = (_) => true;
  Completer<void>? answerGate;
  String? amneziaEndpoint;
  VpnProtocol? retained;
  // The service still runs: it resumes the configuration it last connected.
  bool keepsCache = false;

  @override
  Future<bool> reconnect() async {
    if (!keepsCache) return super.reconnect();
    reconnectCalls++;
    if (!accepts(_activation)) {
      throw PlatformException(code: 'tunnel_handshake_timeout');
    }
    connected = true;
    admitsWindow = false;
    return true;
  }

  @override
  Future<VpnProtocol?> activeProtocol() async =>
      connected ? _backend : retained;

  bool get reachesApi => connected || !protectionActive || admitsWindow;

  /// The kill switch then lets this tunnel alone out, not even this window.
  Future<void> dropTunnel(AppController app) async {
    connected = false;
    protectionActive = true;
    admitsWindow = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.vpnStatus, VpnStatus.blocked);
  }

  @override
  Future<void> prepareNetworkProtection() async {
    await super.prepareNetworkProtection();
    admitsWindow = true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await answerGate?.future;
    failDirect = !accepts(configuration);
    await super.connect(configuration);
    admitsWindow = false;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    failAmnezia = configuration.endpoint != amneziaEndpoint;
    await super.connectAmneziaWg(configuration, accountId: accountId);
    admitsWindow = false;
  }
}

class _ConfinedApi extends _RenewedServerApi {
  _ConfinedApi(this.native);
  final _ConfinedBridge native;
  bool keyChanged = false;
  bool amneziaMoved = false;
  bool sessionRefused = false;
  Completer<void>? accountGate;
  LocationMigration? change;
  int calls = 0;

  @override
  bool get offline {
    calls++;
    return super.offline || !native.reachesApi;
  }

  @override
  DeviceConfiguration _renewed(DeviceConfiguration old) =>
      keyChanged ? super._renewed(old) : old;

  @override
  Future<UserProfile> me(String token) async {
    final account = await super.me(token);
    await accountGate?.future;
    if (!sessionRefused) return account;
    throw const ApiException(
      statusCode: HttpStatus.unauthorized,
      observedHttpStatus: HttpStatus.unauthorized,
      errorCode: 'unauthorized',
    );
  }

  @override
  AmneziaWgProfile get _amnezia => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(),
    'device_id': audit.device.deviceId,
    'location_id': _allProtocols.id,
    if (amneziaMoved) 'endpoint': '192.0.2.77:51821',
  });

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async => offline ? throw const SocketException('offline') : change!;
}

// Like the service, resumes the last configuration it connected, whatever was
// saved on this PC since.
class _ResumingBridge extends _ConfinedBridge {
  _ResumingBridge() {
    protectionActive = false;
  }

  bool Function()? _heldAnswers;
  Completer<void>? resumeGate;

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    await resumeGate?.future;
    if (_heldAnswers?.call() != true) {
      throw PlatformException(code: 'tunnel_handshake_timeout');
    }
    connected = true;
    admitsWindow = false;
    return true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await super.connect(configuration);
    _heldAnswers = () => accepts(configuration);
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    await super.connectAmneziaWg(configuration, accountId: accountId);
    _heldAnswers = () => configuration.endpoint == amneziaEndpoint;
  }

  // The entries lead nowhere while the server has no profile of this PC.
  bool Function() relays = () => true;
  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    failures = relays() ? 0 : 1000;
    await super.connectStealth(
      configuration,
      accountId: accountId,
      clientPublicKey: clientPublicKey,
      attempt: attempt,
    );
    protectionActive = true;
    admitsWindow = false;
  }
}

// The device list can fail or come late, and Stealth is refused to a device
// without a WireGuard profile.
class _ListedApi extends _ConfinedApi {
  _ListedApi(super.native) {
    advertiseAll = hasWireGuard = hasAmnezia = true;
  }

  int listFailures = 0;
  int listReads = 0;
  Completer<void>? listGate;

  @override
  Future<DeviceList> devices(String token) async {
    listReads++;
    await listGate?.future;
    if (listFailures > 0) {
      listFailures--;
      throw _busyService;
    }
    return super.devices(token);
  }

  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    if (!hasWireGuard) {
      requests++;
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_not_wireguard',
      );
    }
    return super.requestStealth(
      token,
      deviceId: deviceId,
      engineVersion: engineVersion,
    );
  }
}

class _MovingStore extends _Store {
  @override
  Future<StoredLocationMigration?> locationMigration() async =>
      StoredLocationMigration(
        migrationId: 'synthetic-migration',
        deviceId: audit.device.deviceId,
        targetLocationId: audit.target.id,
        userId: audit.account.userId,
      );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _Api api;
  late _Bridge bridge;
  late _Store store;
  late DateTime now;
  late _Network window;
  late _OpenVpn openVpn;
  late _Diagnostics diagnostics;
  AppController? running;

  setUp(() {
    api = _Api();
    bridge = _Bridge();
    store = _Store();
    window = _Network();
    openVpn = _OpenVpn();
    now = DateTime.utc(2030);
  });

  tearDown(() {
    running?.dispose();
    running = null;
  });

  Future<AppController> initialize() async {
    running?.dispose();
    diagnostics = _Diagnostics();
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: store,
      window: window,
      openVpn: openVpn,
      diagnostics: diagnostics,
      updates: _NoUpdates(),
      now: () => now,
    );
    running = app;
    await app.initialize();
    await pumpEventQueue();
    return app;
  }

  var marks = 0;

  /// Traces of a failed connection written while [action] runs.
  Future<List<String>> connectFailures(Future<void> Function() action) async {
    // The buffer is a full ring by now, and two lines of the same instant can
    // be identical: only a numbered line marks a position.
    final mark = ' event=test_mark count=${++marks}';
    await DiagnosticLog.record(area: 'test', event: 'test_mark', count: marks);
    await action();
    final lines = DiagnosticLog.recentLines;
    expect(lines.where((line) => line.endsWith(mark)), hasLength(1));
    return lines
        .skipWhile((line) => !line.endsWith(mark))
        .where((line) => line.contains(' event=native_connect_failed '))
        .toList();
  }

  Future<AppController> selectStealth() async {
    final app = await initialize();
    expect(app.stealthAvailable, isTrue);
    await app.setProtocolPreference(VpnProtocolPreference.stealth);
    expect(store.preference, 'stealth');
    return app;
  }

  void seedCache({String? accountId}) {
    store
      ..deviceId = audit.device.deviceId
      ..preference = 'stealth'
      ..cache = StealthCache(
        accountId: accountId ?? audit.account.userId,
        publicKey: _clientKey,
        location: audit.source,
        configuration: _activation,
        grant: api.grant,
      );
  }

  test('AUDIT refresh with a still valid but overdue grant is bounded', () async {
    seedCache();
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    final app = await initialize();
    await app.quickConnect();
    // The local API double always returns the same still valid grant.
    await pumpEventQueue(times: 12);
    final observed = api.requests;
    api.grant = _grant(refreshAfter: '2030-01-06T00:00:00Z');
    await pumpEventQueue(times: 3);
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(observed, 1, reason: 'Defer the next refresh after the first response.');
  });

  for (final answer in ['comes', 'refuses the session', 'fails']) {
    test('AUDIT8516-141 the stop never waits for a Stealth access, and an '
        'answer that $answer later connects nothing', () async {
      seedCache();
      final app = await initialize();
      expect(app.killSwitchEnabled, isTrue);
      // The saved access has just expired: the connection asks for another.
      now = api.grant.validUntil.add(const Duration(minutes: 1));
      final gate = api.grantGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      final asked = api.requests;
      expect(asked, greaterThan(0));
      expect(app.isConnectionBusy, isTrue);

      final stopping = app.disconnectVpn();
      await pumpEventQueue();
      final early = (
        app.isConnectionBusy,
        app.vpnStatus,
        bridge.protectionActive,
      );
      if (answer == 'refuses the session') {
        api.postError = const ApiException(
          statusCode: HttpStatus.unauthorized,
          observedHttpStatus: HttpStatus.unauthorized,
          errorCode: 'unauthorized',
        );
      }
      api.offline = answer == 'fails';
      gate.complete();
      await Future.wait([connecting, stopping]);
      await pumpEventQueue();
      expect(early, (false, VpnStatus.disconnected, false));
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(bridge.sequence, isEmpty);
      expect(api.requests, asked);
      expect(app.errorMessage, isNull);
    });
  }

  for (final automatic in [false, true]) {
    for (final (num, entries, shortId) in [
      (394, 'expired', 'dd22'),
      // The same entries, with new dates only.
      (402, 'expired', 'cafe'),
      (394, 'no longer answer', 'dd22'),
    ]) {
      for (final second in ['comes', 'is refused', 'fails']) {
        test('AUDIT8516-$num a connection asked for right after a stop uses '
            'the Stealth access that the stopped one had requested (automatic '
            '$automatic, saved entries that $entries, then $shortId, second '
            'answer that $second)', () async {
          seedCache();
          if (automatic) {
            store.preference = 'auto';
            bridge.failDirect = true;
          }
          final app = await initialize();
          final expired = entries == 'expired';
          if (expired) {
            now = api.grant.validUntil.add(const Duration(minutes: 1));
          } else {
            // Both connections try every saved entry first.
            bridge.failures = 2 * api.grant.attempts.length;
          }
          api.grant = _grant(
            shortId: shortId,
            refreshAfter: '2030-02-03T00:00:00Z',
            validUntil: '2030-02-15T00:00:00Z',
          );
          final asked = api.requests;
          final first = api.grantGate = Completer<void>();
          final stopped = app.quickConnect();
          await pumpEventQueue();
          expect(api.requests, asked + 1);
          await app.disconnectVpn();
          expect(app.vpnStatus, VpnStatus.disconnected);

          final last = api.grantGate = Completer<void>();
          final connecting = app.quickConnect();
          await pumpEventQueue();
          expect(api.requests, asked + 2);
          first.complete();
          await pumpEventQueue();
          expect(store.cache?.grant?.validUntil, api.grant.validUntil);
          if (second == 'is refused') {
            api.postError = const ApiException(
              statusCode: HttpStatus.serviceUnavailable,
              observedHttpStatus: HttpStatus.serviceUnavailable,
              errorCode: 'service_unavailable',
            );
          }
          api.offline = second == 'fails';
          last.complete();
          await Future.wait([stopped, connecting]);
          await pumpEventQueue();

          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.activeProtocol, VpnProtocol.stealth);
          expect(app.errorMessage, isNull);
          expect(api.requests, asked + 2);
        });
      }
    }
  }

  group('Automatic', () {
    const wg = VpnProtocol.wireGuard;
    const awg = VpnProtocol.amneziaWg;
    const stealth = VpnProtocol.stealth;

    setUp(() {
      api.advertiseAll = true;
      bridge.amneziaAvailable = true;
      store.preference = 'auto';
    });

    Future<AppController> prepare() async {
      final app = await initialize();
      await app.prepareConnectionProfiles();
      return app;
    }

    StealthCache persisted(StealthCache cache) => StealthCache.fromJson(
      jsonDecode(jsonEncode(cache.toJson())) as Map<String, dynamic>,
    );

    void seedPreparedCache() {
      store
        ..deviceId = audit.device.deviceId
        ..cache = persisted(
          StealthCache(
            accountId: audit.account.userId,
            publicKey: _clientKey,
            location: _allProtocols,
            configuration: _activation,
            amneziaWg: api._amnezia.configuration,
            amneziaPublicKey: _amneziaKey,
            grant: api.grant,
          ),
        );
    }

    final dualStackSource = Location(
      id: _allProtocols.id,
      city: _allProtocols.city,
      countryCode: _allProtocols.countryCode,
      displayName: _allProtocols.displayName,
      supportedProtocols: _allProtocols.supportedProtocols,
      supportedIpFamilies: dualStackIpFamilies.toSet(),
    );

    Future<AppController> ipv4Device({bool connect = false}) async {
      seedPreparedCache();
      api
        ..hasWireGuard = true
        ..hasAmnezia = true;
      final app = await prepare();
      if (connect) {
        await app.quickConnect();
        expect(app.activeProtocol, wg);
      }
      expect(store.cache!.configuration.supportsIpv6, isFalse);
      expect(app.realDeviceLocation!.supportsIpv6, isFalse);
      api.catalogueSource = dualStackSource;
      await app.refreshLocations();
      return app;
    }

    test('WireGuard IPv6 upgrades the cache once, keeping both profiles', () async {
      final app = await ipv4Device();
      final before = store.cache!;
      await app.prepareConnectionProfiles();
      expect(api.wireGuardFamilies, [dualStackIpFamilies]);
      final after = store.cache!;
      expect(persisted(after).configuration.supportsIpv6, isTrue);
      expect(after.grant, same(before.grant!));
      expect(after.amneziaWg, same(before.amneziaWg!));
      expect(after.amneziaPublicKey, _amneziaKey);
      await app.prepareConnectionProfiles();
      expect(api.wireGuardFamilies, [dualStackIpFamilies]);
      expect(api.requests, 0);
      expect(api.amneziaAttachments, isEmpty);
      expect(api.registrations, isEmpty);
    });

    test('WireGuard IPv6 retries a 503 on the next preparation', () async {
      final app = await ipv4Device();
      api.ipv6Unavailable = true;
      await app.prepareConnectionProfiles();
      await pumpEventQueue();
      expect(api.wireGuardFamilies, [dualStackIpFamilies, null]);
      expect(store.cache!.configuration.supportsIpv6, isFalse);
      expect(store.cache!.grant, isNotNull);
      expect(store.cache!.amneziaWg, isNotNull);
      api.ipv6Unavailable = false;
      await app.prepareConnectionProfiles();
      expect(api.wireGuardFamilies, [
        dualStackIpFamilies,
        null,
        dualStackIpFamilies,
      ]);
      expect(store.cache!.configuration.supportsIpv6, isTrue);
    });

    test('WireGuard IPv6 failure still allows both alternatives', () async {
      seedPreparedCache();
      store.cache = store.cache!.withGrant(null).withAmnezia(null, null);
      final original = store.cache!.configuration;
      api
        ..hasWireGuard = true
        ..catalogueSource = dualStackSource
        ..attachError = _busyService;
      await initialize();
      expect(api.wireGuardFamilies, [dualStackIpFamilies]);
      expect(store.cache!.configuration, same(original));
      expect(store.cache!.grant, isNotNull);
      expect(store.cache!.amneziaWg, isNotNull);
    });

    test('WireGuard IPv6 preparation leaves a running tunnel alone', () async {
      final app = await ipv4Device(connect: true);
      await app.prepareConnectionProfiles();
      expect(app.activeProtocol, wg);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(bridge.sequence, [wg]);
      expect(bridge.disconnectCalls, 0);
      expect(bridge.reconnectCalls, 0);
      expect(bridge.suspendCalls, 0);
    });

    test('WireGuard IPv6 background fallback survives Disconnect', () async {
      final app = await ipv4Device(connect: true);
      api
        ..ipv6Unavailable = true
        ..attachGate = Completer<void>();
      final preparing = app.prepareConnectionProfiles();
      await pumpEventQueue();
      expect(api.wireGuardFamilies, [dualStackIpFamilies]);
      await app.disconnectVpn();
      api.attachGate!.complete();
      await preparing;
      expect(api.wireGuardFamilies, [dualStackIpFamilies, null]);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(store.cache!.configuration.supportsIpv6, isFalse);
    });

    test(
      'a missing active WireGuard profile must be restored before a new grant',
      () async {
        api.postError = const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_not_wireguard',
        );
        final app = await initialize();
        expect(app.stealthAvailable, isFalse);
        expect(api.requests, 1);
        expect(store.cache?.grant, isNull);
        api.postError = null;
        await app.refreshDevices();
        await app.prepareConnectionProfiles();
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(api.requests, 2);
        expect(store.cache?.grant, isNotNull);
        expect(api.registrations, [audit.source.id]);
        expect(api.newAmneziaDevices, 0);
      },
    );

    for (final listed in [true, false]) {
      test(
        'AUDIT8516-526 a PC refused by a 404 is not left without Stealth: '
        'the next Connect reads the devices (still listed $listed)',
        () async {
          final account = _RemovedPcApi();
          api = account;
          seedPreparedCache();
          store.killSwitchSetting = false;
          bridge.appliedKillSwitch = false;
          final app = await prepare();
          now = api.grant.validUntil;
          if (listed) {
            api.postError = _notFound;
          } else {
            account
              ..hasWireGuard = false
              ..hasAmnezia = false;
          }
          bridge
            ..failDirect = true
            ..failAmnezia = true;
          await app.quickConnect();
          expect(app.activeProtocol, isNull);
          if (listed) expect(app.errorMessage, _everyProtocolFailed);

          api
            ..postError = null
            ..grant = _grant(
              refreshAfter: '2031-02-03T00:00:00Z',
              validUntil: '2031-02-15T00:00:00Z',
            );
          bridge.sequence.clear();
          await app.quickConnect();
          expect(app.activeProtocol, stealth, reason: app.errorMessage);
          expect(app.errorMessage, isNull);
          expect(bridge.sequence.last, stealth);
          // Removed, it is enrolled again: the person asked to connect.
          expect(api.registrations, hasLength(listed ? 0 : 1));
        },
      );
    }

    // Each attempt of the cycle can ask again after `stealth_unavailable`.
    for (final (status, code) in [
      (HttpStatus.notFound, 'not_found'),
      (HttpStatus.conflict, 'device_not_wireguard'),
    ]) {
      final refusal = ApiException(
        statusCode: status,
        observedHttpStatus: status,
        errorCode: code,
      );
      for (final lasts in [false, true]) {
        testWidgets('AUDIT8516-526 without the kill switch, the automatic '
            'reconnection tries once more when the refusal may be over '
            '($code${lasts ? ', still refused' : ''})', (tester) async {
          store.killSwitchSetting = false;
          bridge.appliedKillSwitch = false;
          final app = AppController(
            api: api,
            wireguard: bridge,
            store: store,
            window: window,
            openVpn: openVpn,
            updates: _NoUpdates(),
            now: () => now,
          );
          await app.initialize();
          await app.prepareConnectionProfiles();
          await app.quickConnect();
          expect(app.activeProtocol, wg);

          Future<void> elapse(int seconds) async {
            for (var second = 0; second < seconds; second++) {
              now = now.add(const Duration(seconds: 1));
              await tester.pump(const Duration(seconds: 1));
            }
            await tester.pump();
          }

          // The entries are gone, and only Stealth passes on this network.
          now = api.grant.validUntil;
          api.postError = refusal;
          bridge
            ..failDirect = true
            ..failAmnezia = true
            ..connected = false
            ..protectionActive = false
            ..sequence.clear();
          await app.checkTunnelHealthNow();
          await app.checkTunnelHealthNow();
          await elapse(120);
          expect(app.vpnStatus, VpnStatus.error);
          final attempts = bridge.sequence.length;
          final asked = api.requests;
          api
            ..postError = lasts ? refusal : null
            ..grant = _grant(
              refreshAfter: '2031-02-03T00:00:00Z',
              validUntil: '2031-02-15T00:00:00Z',
            );
          await elapse(300);
          expect(api.requests, asked + 1);
          expect(app.activeProtocol, lasts ? null : stealth);
          // One more only: the network is not tried for ever.
          await elapse(900);
          expect(api.requests, asked + 1);
          if (lasts) expect(bridge.sequence, hasLength(attempts + 2));
          app.dispose();
        });
      }
    }

    for (final (code, repairs) in [
      ('stealth_unavailable', 0),
      ('device_not_wireguard', 1),
    ]) {
      final refusal = ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: code,
      );

      Future<AppController> refused() async {
        api.postError = refusal;
        final app = await initialize();
        expect(api.requests, 1);
        expect(store.cache?.grant, isNull);
        expect(store.cache?.amneziaWg, isNotNull);
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        return app;
      }

      test(
        'AUDIT8516-150 un refus passager ne retire pas Furtif d’une connexion demandée ($code)',
        () async {
          final app = await refused();
          api.postError = null;
          await app.quickConnect();
          expect(bridge.sequence, [wg, awg, stealth]);
          expect(app.activeProtocol, stealth);
          expect(api.requests, 2);
          expect(api.wireGuardAttachments, hasLength(repairs));
          expect(api.registrations, [audit.source.id]);
          expect(store.cache?.grant, isNotNull);
        },
      );

      test(
        'AUDIT8516-150 un refus répété est redemandé une seule fois par connexion ($code)',
        () async {
          final app = await refused();
          await app.quickConnect();
          expect(bridge.sequence, [wg, awg]);
          expect(api.requests, 2);
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.errorMessage, _everyProtocolFailed);
        },
      );

      test(
        'AUDIT8516-150 après un refus, WireGuard direct n’attend pas Furtif mémorisé ($code)',
        () async {
          final app = await prepare();
          bridge
            ..failDirect = true
            ..failAmnezia = true;
          await app.quickConnect();
          expect(app.activeProtocol, stealth);
          await app.disconnectVpn();
          // Its entries expire, then the API refuses new ones.
          now = api.grant.validUntil;
          api.postError = refusal;
          await app.prepareConnectionProfiles();
          final requests = api.requests;
          bridge
            ..failDirect = false
            ..sequence.clear();
          await app.quickConnect();
          expect(bridge.sequence, [wg]);
          expect(api.requests, requests);
        },
      );

      testWidgets(
        'AUDIT8516-150 une reconnexion automatique reprend Furtif après un refus passager ($code)',
        (tester) async {
          api.postError = refusal;
          final app = AppController(
            api: api,
            wireguard: bridge,
            store: store,
            window: window,
            openVpn: openVpn,
            updates: _NoUpdates(),
            now: () => now,
          );
          try {
            await app.initialize();
            await app.prepareConnectionProfiles();
            await app.quickConnect();
            expect(app.activeProtocol, wg);
            expect(api.requests, 1);

            bridge
              ..failDirect = true
              ..failAmnezia = true
              ..connected = false
              ..sequence.clear();
            await app.checkTunnelHealthNow();
            await app.checkTunnelHealthNow();
            for (final seconds in [3, 6, 12]) {
              await tester.pump(Duration(seconds: seconds));
              await tester.pump();
            }
            expect(bridge.sequence, contains(awg));
            expect(bridge.sequence, isNot(contains(stealth)));
            // A failed attempt reads the availability again, which reopens
            // the question for the node: one request per attempt at most.
            // Nothing says that the WireGuard profile is back.
            expect(api.requests, lessThanOrEqualTo(repairs == 0 ? 4 : 1));

            final asked = api.requests;
            api.postError = null;
            now = now.add(const Duration(minutes: 5));
            for (final seconds in [24, 48]) {
              await tester.pump(Duration(seconds: seconds));
              await tester.pump();
            }
            expect(api.requests, asked + 1);
            expect(app.activeProtocol, stealth);
          } finally {
            app.dispose();
          }
        },
      );

      testWidgets(
        'AUDIT8516-150 une longue connexion Furtif renouvelle ses accès après un refus ($code)',
        (tester) async {
          bridge
            ..failDirect = true
            ..failAmnezia = true;
          final app = AppController(
            api: api,
            wireguard: bridge,
            store: store,
            window: window,
            openVpn: openVpn,
            updates: _NoUpdates(),
            now: () => now,
          );
          try {
            await app.initialize();
            await app.prepareConnectionProfiles();
            await app.quickConnect();
            expect(app.activeProtocol, stealth);
            // The check that follows the silence of direct WireGuard.
            await app.prepareConnectionProfiles();
            expect(api.requests, 1);

            api.postError = refusal;
            final attached = api.wireGuardAttachments.length;
            final untilRefresh = api.grant.refreshAfter.difference(now);
            now = api.grant.refreshAfter;
            await tester.pump(untilRefresh);
            await tester.pump();
            expect(api.requests, 2);

            api
              ..postError = null
              ..grant = _grant(
                shortId: 'dd22',
                refreshAfter: '2030-01-06T00:00:00Z',
              );
            now = now.add(const Duration(minutes: 4));
            await tester.pump(const Duration(minutes: 4));
            await tester.pump();
            expect(api.requests, 2);
            now = now.add(const Duration(minutes: 1));
            await tester.pump(const Duration(minutes: 1));
            await tester.pump();
            expect(api.requests, 3);
            expect(api.wireGuardAttachments, hasLength(attached + repairs));
            expect(store.cache?.grant?.attempts.first['shortId'], 'dd22');
            expect(app.activeProtocol, stealth);
            expect(app.vpnStatus, VpnStatus.connected);
          } finally {
            app.dispose();
          }
        },
      );
    }

    for (final retry in ['« Connecter »', '« Réessayer »']) {
      test(
        'AUDIT8516-150 Furtif choisi à la main rattache le profil WireGuard manquant par $retry',
        () async {
          store.preference = 'stealth';
          api.postError = const ApiException(
            statusCode: HttpStatus.conflict,
            observedHttpStatus: HttpStatus.conflict,
            errorCode: 'device_not_wireguard',
          );
          final app = await prepare();
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.blocked);
          final attached = api.wireGuardAttachments.length;
          api.postError = null;
          if (retry == '« Réessayer »') {
            await app.retryConnection();
          } else {
            await app.disconnectVpn();
            await app.quickConnect();
          }
          expect(api.wireGuardAttachments, hasLength(attached + 1));
          expect(app.activeProtocol, stealth);
          expect(app.errorMessage, isNull);
        },
      );
    }

    test(
      'prepares three transports on one device without opening a tunnel',
      () async {
        final app = await initialize();
        expect(store.cache?.grant, isNotNull);
        expect(store.cache?.amneziaWg, isNotNull);
        await app.prepareConnectionProfiles();
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(api.registrations, [audit.source.id]);
        expect(api.newAmneziaDevices, 0);
        expect(api.amneziaAttachments, [audit.device.deviceId]);
        expect(api.requests, 1);
        expect(store.deviceId, audit.device.deviceId);
        expect(store.cache?.configuration.deviceId, store.deviceId);
        expect(store.cache?.amneziaWg?.deviceId, store.deviceId);
        expect(store.cache?.grant?.deviceId, store.deviceId);
        expect(bridge.sequence, isEmpty);
        expect(bridge.prepareCalls, 0);
        expect(openVpn.importCalls, 0);
      },
    );

    test('a pending grant never delays an available direct tunnel', () async {
      final gate = api.grantGate = Completer<void>();
      final app = await initialize();
      expect(api.requests, 1);
      expect(store.cache?.grant, isNull);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      try {
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, wg);
      } finally {
        gate.complete();
      }
      await connecting;
      await app.prepareConnectionProfiles();
      expect(api.requests, 1);
      expect(store.cache?.amneziaWg, isNotNull);
      expect(store.cache?.grant, isNotNull);
    });

    test('quick connect joins an enrollment already in progress', () async {
      api.registerGate = Completer<void>();
      final app = await initialize();
      expect(api.registrations, [audit.source.id]);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, isEmpty);
      api.registerGate!.complete();
      await connecting;
      expect(bridge.sequence, [wg]);
      expect(api.registrations, [audit.source.id]);
      expect(api.newAmneziaDevices, 0);
      expect(api.amneziaAttachments, [audit.device.deviceId]);
      expect(api.requests, 1);
    });

    test(
      'a changed WireGuard key stops fallback before any tunnel starts',
      () async {
        final app = await prepare();
        bridge.localKey = base64.encode(List.filled(32, 7));
        await app.quickConnect();
        expect(bridge.sequence, isEmpty);
        expect(app.activeProtocol, isNull);
        expect(openVpn.importCalls, 0);
        expect(api.registrations, [audit.source.id]);
      },
    );

    test(
      'AUDIT8516-141 WireGuard part dès l’inscription terminée, sans attendre les autres profils',
      () async {
        api.registerGate = Completer<void>();
        final app = await initialize();
        final connecting = app.quickConnect();
        await pumpEventQueue();
        expect(bridge.sequence, isEmpty);
        final gate = api.grantGate = Completer<void>();
        api.registerGate!.complete();
        await pumpEventQueue();
        final early = [...bridge.sequence];
        final requests = api.requests;
        gate.complete();
        await connecting;
        await app.prepareConnectionProfiles();
        expect(requests, 1);
        expect(early, [wg]);
        expect(app.activeProtocol, wg);
        expect(api.registrations, [audit.source.id]);
        expect(api.requests, 1);
        expect(api.amneziaAttachments, [audit.device.deviceId]);
        expect(store.cache?.amneziaWg, isNotNull);
        expect(store.cache?.grant, isNotNull);
      },
    );

    test(
      'AUDIT8516-141 changer de serveur lance WireGuard avant les autres profils',
      () async {
        final app = await prepare();
        await app.selectLocation(audit.target);
        final gate = api.grantGate = Completer<void>();
        final connecting = app.quickConnect();
        await pumpEventQueue();
        final early = [...bridge.sequence];
        gate.complete();
        await connecting;
        await app.prepareConnectionProfiles();
        expect(early, [wg]);
        expect(app.activeProtocol, wg);
        expect(app.tunnelLocationId, audit.target.id);
        // The entries of the new server are still fetched behind the tunnel.
        expect(store.cache?.location.id, audit.target.id);
        expect(store.cache?.grant, isNotNull);
      },
    );

    for (final stage in ['inscription', 'accès Furtif']) {
      test(
        'AUDIT8516-141 « Déconnecter » n’attend pas la préparation ($stage)',
        () async {
          final gate = Completer<void>();
          if (stage == 'inscription') {
            api.registerGate = gate;
          } else {
            store.preference = 'stealth';
            api.grantGate = gate;
          }
          final app = await initialize();
          final connecting = app.quickConnect();
          await pumpEventQueue();
          expect(app.vpnStatus, VpnStatus.preparing);
          var stopped = false;
          final stopping = app.disconnectVpn().whenComplete(
            () => stopped = true,
          );
          await pumpEventQueue();
          final early = (stopped, app.vpnStatus);
          gate.complete();
          await Future.wait([connecting, stopping]);
          await app.prepareConnectionProfiles();
          expect(early, (true, VpnStatus.disconnected));
          expect(bridge.sequence, isEmpty);
          expect(app.vpnStatus, VpnStatus.disconnected);
          // The preparation went on, for the next connection.
          expect(store.cache?.grant, isNotNull);
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(api.registrations, [audit.source.id]);
        },
      );
    }

    test(
      'AUDIT8516-147 « Déconnecter » n’attend pas la préparation après l’échec de WireGuard',
      () async {
        final gate = api.grantGate = Completer<void>();
        bridge.failDirect = true;
        final app = await initialize();
        expect(app.killSwitchEnabled, isTrue);
        final connecting = app.quickConnect();
        await pumpEventQueue();
        // WireGuard has failed: the other profiles are now waited for, with
        // the kill switch in place.
        expect(bridge.sequence, [wg]);
        expect(app.isConnectionBusy, isTrue);
        expect(bridge.protectionActive, isTrue);
        final stopping = app.disconnectVpn();
        await pumpEventQueue();
        final early = (
          app.isConnectionBusy,
          app.vpnStatus,
          bridge.protectionActive,
        );
        gate.complete();
        await Future.wait([connecting, stopping]);
        await app.prepareConnectionProfiles();
        expect(early, (false, VpnStatus.disconnected, false));
        expect(bridge.sequence, [wg]);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(store.cache?.grant, isNotNull);
      },
    );

    test(
      'AUDIT8516-141 a first connection still falls back once WireGuard failed',
      () async {
        final app = await prepare();
        await app.selectLocation(audit.target);
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.sequence, [wg, stealth]);
        expect(app.activeProtocol, stealth);
        expect(app.tunnelLocationId, audit.target.id);
        expect(api.requests, 2);
      },
    );

    testWidgets(
      'AUDIT8516-141 a cancelled connection leaves the AmneziaWG activation wait',
      (tester) async {
        api = _ActivatingApi()
          ..advertiseAll = true
          ..amneziaError = const ApiException(
            statusCode: HttpStatus.serviceUnavailable,
            observedHttpStatus: HttpStatus.serviceUnavailable,
            errorCode: 'node_unavailable',
          );
        bridge.failDirect = true;
        final app = AppController(
          api: api,
          wireguard: bridge,
          store: store,
          window: window,
          openVpn: openVpn,
          updates: _NoUpdates(),
          now: () => now,
        );
        try {
          await app.initialize();
          await app.prepareConnectionProfiles();
          expect(store.cache, isNotNull);
          expect(store.cache?.amneziaWg, isNull);
          api.amneziaError = null;
          final connecting = app.quickConnect();
          await tester.pump(const Duration(milliseconds: 100));
          expect(bridge.sequence, [wg]);
          expect(api.hasAmnezia, isTrue);
          expect(app.isConnectionBusy, isTrue);
          // The server asked to wait 20 seconds before the next read.
          final stopping = app.disconnectVpn();
          await tester.pump(const Duration(milliseconds: 100));
          final early = (app.isConnectionBusy, app.vpnStatus);
          await tester.pump(const Duration(seconds: 30));
          await Future.wait([connecting, stopping]);
          expect(early, (false, VpnStatus.disconnected));
          expect(bridge.sequence, [wg]);
        } finally {
          app.dispose();
        }
      },
    );

    test(
      'enriches an existing AmneziaWG device without consuming a second slot',
      () async {
        store.deviceId = audit.device.deviceId;
        api.hasAmnezia = true;
        await prepare();
        expect(api.registrations, isEmpty);
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(api.newAmneziaDevices, 0);
        expect(store.cache?.amneziaWg?.deviceId, audit.device.deviceId);
        expect(store.cache?.grant?.deviceId, audit.device.deviceId);
      },
    );

    test(
      'gives the AmneziaWG profile back to reach another server',
      () async {
        final app = await prepare();
        expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
        // The prepared profile holds the device on its server. Choosing
        // another one is enough: nothing is removed by hand.
        await app.selectLocation(audit.target);
        await app.quickConnect();
        await pumpEventQueue();
        expect(app.errorMessage, isNull);
        expect(api.hasAmnezia, isFalse);
        expect(api.hasWireGuard, isTrue);
        expect(api.registrations, [audit.source.id, audit.target.id]);
        expect(api.movedTo, audit.target.id);
        expect(app.activeProtocol, wg);
        expect(app.tunnelLocationId, audit.target.id);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(app.currentDeviceId, audit.device.deviceId);
        expect(store.cache?.configuration.deviceId, audit.device.deviceId);
        expect(store.cache?.location.id, audit.target.id);
        expect(store.cache?.amneziaWg, isNull);
        expect(store.cache?.amneziaRemoved, isFalse);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'switching to Automatic prepares AmneziaWG on a manually enrolled device',
      () async {
        store.preference = 'wireguard';
        bridge.version = null;
        final app = await initialize();
        await app.quickConnect();
        await app.disconnectVpn();
        await pumpEventQueue();
        expect(api.registrations, [audit.source.id]);
        expect(api.amneziaAttachments, isEmpty);
        await app.setProtocolPreference(VpnProtocolPreference.automatic);
        await pumpEventQueue();
        expect(api.amneziaAttachments, [audit.device.deviceId]);
        expect(store.cache?.amneziaWg, isNotNull);
        // The first network that blocks direct WireGuard already has its
        // fallback.
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.sequence, [wg, wg, awg]);
        expect(app.activeProtocol, awg);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'attaches AmneziaWG during the attempt when none was prepared',
      () async {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
        );
        final app = await prepare();
        expect(store.cache?.amneziaWg, isNull);
        api.amneziaError = null;
        final attempts = api.amneziaAttachments.length;
        bridge.failDirect = true;
        await app.quickConnect();
        expect(api.amneziaAttachments, hasLength(attempts + 1));
        expect(bridge.sequence, [wg, awg]);
        expect(app.activeProtocol, awg);
        expect(app.tunnelLocationId, audit.source.id);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'a removed device is enrolled again by a requested connection only',
      () async {
        var app = await prepare();
        expect(api.registrations, hasLength(1));
        await app.refreshDevices();
        final device = app.devices.singleWhere(
          (item) => item.deviceId == app.currentDeviceId,
        );
        expect(await app.revokeDevice(device), DeviceRevocationResult.revoked);
        expect(app.currentDeviceId, isNull);

        // Opening the Devices page again must not put the PC back.
        await app.refreshDevices();
        await app.prepareConnectionProfiles();
        await pumpEventQueue();
        expect(api.registrations, hasLength(1));
        expect(app.devices, isEmpty);

        // Nor does the next launch.
        app = await prepare();
        expect(api.registrations, hasLength(1));
        expect(app.currentDeviceId, isNull);

        await app.quickConnect();
        expect(api.registrations, hasLength(2));
        expect(app.currentDeviceId, audit.device.deviceId);
        expect(store.removedDeviceAccountValue, isNull);
      },
    );

    test(
      'a device removed from another client is not enrolled again unasked',
      () async {
        final app = await prepare();
        expect(api.registrations, hasLength(1));
        api
          ..hasWireGuard = false
          ..hasAmnezia = false;
        await app.refreshDevices();
        expect(app.currentDeviceId, isNull);
        await app.prepareConnectionProfiles();
        await pumpEventQueue();
        expect(api.registrations, hasLength(1));
        expect(store.removedDeviceAccountValue, audit.account.userId);
      },
    );

    for (final (origin, preference) in [
      ('un autre appareil', 'auto'),
      ('un autre appareil', 'wireguard'),
      ('un autre appareil', 'openvpn'),
      ('sa page Appareils', 'auto'),
    ]) {
      test('AUDIT8516-138 un PC retiré du compte depuis $origin ne s’y '
          'réinscrit pas seul au lancement ($preference)', () async {
        var app = await prepare();
        expect(api.registrations, hasLength(1));
        if (origin == 'un autre appareil') {
          api
            ..hasWireGuard = false
            ..hasAmnezia = false;
        } else {
          await app.refreshDevices();
          expect(
            await app.revokeDevice(app.devices.single),
            DeviceRevocationResult.revoked,
          );
        }
        store
          ..preference = preference
          ..autoConnect = true;
        app = await prepare();
        expect(api.registrations, hasLength(1));
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.currentDeviceId, isNull);
        expect(bridge.sequence, isEmpty);
        expect(store.removedDeviceAccountValue, audit.account.userId);
        // The person is told why, and only their action adds the PC back.
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.deviceRemoved,
        );
        expect(app.errorMessage, isNull);
        expect(app.canRetryConnection, isTrue);
        if (preference == 'openvpn') return;
        await app.retryConnection();
        expect(api.registrations, hasLength(2));
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(store.removedDeviceAccountValue, isNull);
      });
    }

    test(
      'a revoked AmneziaWG identity is renewed once for Automatic',
      () async {
        const revoked = ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_identity_revoked',
        );
        api.amneziaError = revoked;
        final app = await prepare();
        // The account refuses every key: one renewal, however many times
        // the preparation runs.
        expect(store.cache?.amneziaWg, isNull);
        expect(bridge.amneziaResets, 1);
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.amneziaResets, 1);
        // AmneziaWG stays out of reach and the sequence moves on.
        expect(bridge.sequence, [wg, VpnProtocol.stealth]);
        expect(app.activeProtocol, VpnProtocol.stealth);
      },
    );

    test(
      'a renewed AmneziaWG identity lets Automatic reach AmneziaWG',
      () async {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_identity_revoked',
        );
        bridge.onAmneziaReset = () => api.amneziaError = null;
        final app = await prepare();
        expect(bridge.amneziaResets, 1);
        expect(store.cache?.amneziaWg, isNotNull);
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.amneziaResets, 1);
        expect(bridge.sequence, [wg, awg]);
        expect(app.activeProtocol, awg);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'an AmneziaWG profile that cannot be attached reports the WireGuard failure',
      () async {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
        );
        api.enabled = false;
        final app = await prepare();
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, isNotNull);
        expect(openVpn.importCalls, 0);
      },
    );

    test(
      'an adapter Windows is still preparing is named as such',
      () async {
        bridge
          ..failDirect = true
          ..amneziaFailure = PlatformException(
            code: 'tunnel_failure',
            details: const {'stage': 'adapter_pending'},
          );
        // Stealth is tried too: this message is for when it fails as well.
        bridge.failures = 100;
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.sequence.toSet(), {wg, awg, stealth});
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, contains('Windows prépare encore'));
        expect(app.errorMessage, isNot(contains('changez de')));

        // Any other start failure keeps the general advice.
        await app.disconnectVpn();
        bridge.amneziaFailure = PlatformException(
          code: 'tunnel_failure',
          details: const {'stage': 'adapter_create'},
        );
        await app.quickConnect();
        expect(app.errorMessage, _everyProtocolFailed);
      },
    );

    for (final failure in [
      PlatformException(
        code: 'tunnel_failure',
        details: const {'stage': 'adapter_create'},
      ),
      PlatformException(
        code: 'tunnel_failure',
        details: const {'stage': 'adapter_pending'},
      ),
      PlatformException(code: 'runtime_unavailable'),
    ]) {
      final cause = '${failure.code} ${failure.details ?? ''}';

      test(
        'AUDIT8516-148 Furtif est essayé quand AmneziaWG ne démarre pas sur ce PC ($cause)',
        () async {
          bridge
            ..failDirect = true
            ..amneziaFailure = failure;
          final app = await prepare();
          await app.quickConnect();
          expect(bridge.sequence, [wg, awg, stealth]);
          expect(app.activeProtocol, stealth);
          expect(app.errorMessage, isNull);
        },
      );

      for (final remembered in [awg, stealth]) {
        test(
          'AUDIT8516-148 un moteur mémorisé qui ne démarre plus laisse la suite aux autres (${remembered.name}, $cause)',
          () async {
            bridge
              ..failDirect = true
              ..failAmnezia = remembered == stealth;
            final app = await prepare();
            await app.quickConnect();
            expect(app.activeProtocol, remembered);
            await app.disconnectVpn();

            bridge
              ..sequence.clear()
              ..failDirect = false
              ..failAmnezia = false;
            if (remembered == awg) {
              bridge.amneziaFailure = failure;
            } else {
              bridge.stealthFailure = failure;
            }
            await app.quickConnect();
            expect(bridge.sequence, [remembered, wg]);
            expect(app.activeProtocol, wg);
            expect(app.errorMessage, isNull);

            // Direct WireGuard works here: the hint is gone.
            await app.disconnectVpn();
            bridge.sequence.clear();
            await app.quickConnect();
            expect(bridge.sequence, [wg]);
          },
        );
      }
    }

    test(
      'AUDIT8516-148 un moteur WireGuard qui ne démarre pas laisse sa place sans être mémorisé',
      () async {
        bridge.directFailure = PlatformException(code: 'tunnel_failure');
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.sequence, [wg, awg]);
        expect(app.activeProtocol, awg);
        await app.disconnectVpn();

        // This PC failed, not the network: WireGuard still goes first.
        bridge
          ..directFailure = null
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, wg);
      },
    );

    for (final code in [
      'connection_cancelled',
      'key_unavailable',
      'network_protection_failed',
      'storage_failure',
      'permission_denied',
    ]) {
      test(
        'AUDIT8516-148 $code arrête toujours la suite',
        () async {
          bridge
            ..failDirect = true
            ..amneziaFailure = PlatformException(code: code);
          final app = await prepare();
          await app.quickConnect();
          expect(bridge.sequence, [wg, awg]);
          expect(app.activeProtocol, isNull);
          expect(app.errorMessage, isNot(_everyProtocolFailed));
        },
      );
    }

    for (final killSwitch in [true, false]) {
      test(
        'AUDIT8516-149 l’échec de tous les protocoles ne cite pas le seul mode furtif (kill switch : $killSwitch)',
        () async {
          store.killSwitchSetting = killSwitch;
          bridge
            ..failDirect = true
            ..failAmnezia = true
            ..failures = 100;
          final app = await prepare();
          await app.quickConnect();
          expect(bridge.sequence.toSet(), {wg, awg, stealth});
          expect(app.activeProtocol, isNull);
          expect(
            app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          expect(app.errorMessage, _everyProtocolFailed);
        },
      );

      test(
        'AUDIT8516-149 un PC tout juste inscrit reçoit le même texte (kill switch : $killSwitch)',
        () async {
          store
            ..killSwitchSetting = killSwitch
            ..removedDeviceAccountValue = audit.account.userId;
          bridge
            ..failDirect = true
            ..failAmnezia = true
            ..failures = 100;
          final app = await initialize();
          expect(api.registrations, isEmpty);
          await app.quickConnect();
          expect(api.registrations, [audit.source.id]);
          expect(bridge.sequence.toSet(), {wg, awg, stealth});
          expect(
            app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          expect(app.errorMessage, _everyProtocolFailed);
          expect(app.deviceEnrollmentIssue, isNull);
        },
      );
    }

    test(
      'AUDIT8516-149 un accès Furtif impossible à obtenir donne le même texte',
      () async {
        api.postError = _busyService;
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.sequence, [wg, awg]);
        expect(app.errorMessage, _everyProtocolFailed);
        expect(app.deviceEnrollmentIssue, isNull);
      },
    );

    test(
      'AUDIT8516-149 choisi à la main, Furtif reste nommé',
      () async {
        store.preference = 'stealth';
        bridge.failures = 100;
        final app = await prepare();
        await app.quickConnect();
        expect(app.errorMessage, 'La connexion en mode furtif a échoué.');
      },
    );

    test('AUDIT8516-283 another VPN that carries the route is named by the '
        'last transport', () async {
      const details = {'stage': 'other_vpn_active'};
      api.enabled = false;
      bridge
        ..failDirect = true
        ..amneziaFailure = PlatformException(
          code: 'tunnel_handshake_timeout',
          details: details,
        );
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, awg]);
      expect(app.errorMessage, contains('Un autre VPN semble actif'));

      // Without that stage, the general advice stays.
      await app.disconnectVpn();
      bridge.amneziaFailure = PlatformException(
        code: 'tunnel_handshake_timeout',
      );
      await app.quickConnect();
      expect(app.errorMessage, _everyProtocolFailed);
    });

    test('AUDIT8516-304 a folder the VPN cannot start from is named, not '
        'the protocol', () async {
      bridge
        ..failDirect = true
        ..amneziaFailure = PlatformException(
          code: 'portable_folder_unsupported',
        );
      final app = await prepare();
      await app.quickConnect();
      expect(app.activeProtocol, isNull);
      expect(
        app.errorMessage,
        contains('sur un disque de cet ordinateur'),
      );
      expect(app.errorMessage, isNot(contains('choisissez un autre')));
    });

    test('AUDIT8516-304 a copy opened from a network share is told to move, '
        'whatever the protocol', () async {
      final actual = applicationPath;
      applicationPath = r'\\server\share\FuzeVPN\fuzevpn_windows.exe';
      addTearDown(() => applicationPath = actual);
      bridge
        ..failDirect = true
        ..amneziaFailure = PlatformException(code: 'broker_unavailable');
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, awg]);
      expect(app.activeProtocol, isNull);
      expect(app.errorMessage, portableFolderUnsupportedMessage);
    });

    for (final entry in {
      'portable_file_unavailable': 'quarantaine de votre antivirus',
      'installed_copy_active': 'version installée de FuzeVPN',
      'runtime_owned_by_another_user': 'autre session Windows',
      'broker_busy': 'composant Windows de FuzeVPN',
    }.entries) {
      test('AUDIT8516-305 ${entry.key} is named, not the protocol', () async {
        bridge
          ..failDirect = true
          ..amneziaFailure = PlatformException(code: entry.key);
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, contains(entry.value));
        expect(app.errorMessage, isNot(contains('choisissez un autre')));
      });
    }

    test('reattaches WireGuard when devices explicitly reports its absence despite a matching cache', () async {
      seedPreparedCache();
      api
        ..hasAmnezia = true
        ..hasWireGuard = false;
      final app = await prepare();
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
      expect(api.hasWireGuard, isTrue);
      await app.quickConnect();
      expect(bridge.sequence, [wg]);
      expect(app.activeProtocol, wg);
      expect(app.tunnelLocationId, _allProtocols.id);
      expect(api.registrations, isEmpty);
      expect(api.newAmneziaDevices, 0);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
    });

    test(
      'no token means no identity, registration or profile requests',
      () async {
        store.signedIn = false;
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.identityCalls, 0);
        expect(bridge.sequence, isEmpty);
        expect(api.registrations, isEmpty);
        expect(api.wireGuardAttachments, isEmpty);
        expect(api.amneziaAttachments, isEmpty);
        expect(api.newAmneziaDevices, 0);
        expect(api.requests, 0);
        expect(api.availabilityReads, 0);
      },
    );

    for (final (winner, order) in [
      (wg, [wg]),
      (awg, [wg, awg]),
      (stealth, [wg, awg, stealth]),
    ]) {
      test(
        'stops at the first successful handshake (${winner.name})',
        () async {
          bridge
            ..failDirect = winner != wg
            ..failAmnezia = winner == stealth;
          final app = await prepare();
          await app.quickConnect();
          expect(bridge.sequence, order);
          expect(app.activeProtocol, winner);
          expect(app.tunnelLocationId, audit.source.id);
          expect(app.protocolPreference, VpnProtocolPreference.automatic);
          expect(api.newAmneziaDevices, 0);
          expect(api.registrations, [audit.source.id]);
          expect(openVpn.importCalls, 0);
        },
      );
    }

    test('no OpenVPN fallback when every eligible protocol fails', () async {
      api.enabled = false;
      bridge
        ..failDirect = true
        ..failAmnezia = true;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, awg]);
      expect(openVpn.importCalls, 0);
      expect(app.activeProtocol, isNull);
      expect(api.requests, 0);
    });

    test(
      'a failed last transport triggers one refresh and no OpenVPN',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true
          ..failures = 15;
        final app = await prepare();
        expect(api.requests, 1);
        await app.quickConnect();
        expect(bridge.sequence, [wg, awg, ...List.filled(5, stealth)]);
        expect(api.requests, 2);
        expect(app.activeProtocol, isNull);
        expect(openVpn.importCalls, 0);
        await app.disconnectVpn();
        // Asked for by the person: the service may give others by now.
        await app.quickConnect();
        expect(bridge.attempts, hasLength(10));
        expect(api.requests, 3);
        expect(openVpn.importCalls, 0);
      },
    );

    test(
      'AUDIT8516-181 a failure of every protocol leaves one trace and one report',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true
          ..failures = 15;
        final app = await prepare();
        final lines = await connectFailures(app.quickConnect);
        expect(bridge.sequence, [wg, awg, ...List.filled(5, stealth)]);
        expect(lines, hasLength(1));
        expect(
          lines.single,
          contains(
            'area=wireguard event=native_connect_failed '
            'code=tunnel_handshake_timeout',
          ),
        );
        expect(diagnostics.terminal, hasLength(1));
        expect(diagnostics.terminal.single.code, 'tunnel_handshake_timeout');
        expect(diagnostics.terminal.single.stage, 'tunnel_start');
        expect(diagnostics.terminal.single.operation, 'connect');
      },
    );

    test(
      'AUDIT8516-181 the direct failure is reported when Stealth has no entry',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        final app = await prepare();
        store.cache = null;
        api.postError = const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'stealth_unavailable',
        );
        now = DateTime.utc(2030, 1, 16);
        final lines = await connectFailures(app.quickConnect);
        expect(bridge.sequence, [wg, awg]);
        expect(lines, hasLength(1));
        expect(lines.single, contains(' code=tunnel_handshake_timeout'));
        expect(diagnostics.terminal, hasLength(1));
      },
    );

    test('AUDIT8516-181 a successful fallback is no incident', () async {
      bridge
        ..failDirect = true
        ..failAmnezia = true
        ..failures = 2;
      final app = await prepare();
      final lines = await connectFailures(app.quickConnect);
      expect(app.activeProtocol, stealth);
      expect(lines, isEmpty);
      expect(diagnostics.terminal, isEmpty);
    });

    test('split tunnelling skips the unsupported AmneziaWG attempt', () async {
      store.splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
      bridge.failDirect = true;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, stealth]);
      expect(app.activeProtocol, stealth);
      expect(openVpn.importCalls, 0);
    });

    for (final reset in ['network change', '24 hours', 'unknown network']) {
      test('reuses the winner on this network until $reset', () async {
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, awg);
        await app.disconnectVpn();
        bridge
          ..failDirect = false
          ..sequence.clear();
        now = now.add(const Duration(minutes: 5));
        await app.quickConnect();
        expect(bridge.sequence, [awg]);
        await app.disconnectVpn();
        bridge.sequence.clear();
        switch (reset) {
          case 'network change':
            window.network = 'physical-2';
          case 'unknown network':
            window.network = null;
          case '24 hours':
            now = now.add(const Duration(hours: 24));
        }
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, wg);
      });
    }

    test(
      'a remembered AmneziaWG that stops working falls back to WireGuard',
      () async {
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, awg);
        await app.disconnectVpn();
        // The network now blocks AmneziaWG only.
        bridge
          ..failDirect = false
          ..failAmnezia = true
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [awg, wg]);
        expect(app.activeProtocol, wg);
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
        expect(store.networkMemory, isNull);
        expect(openVpn.importCalls, 0);
        await app.disconnectVpn();
        bridge.sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
      },
    );

    test(
      'a remembered step that fails keeps its place while nothing else works',
      () async {
        api.enabled = false;
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, awg);
        final remembered = store.networkMemory;
        await app.disconnectVpn();
        bridge
          ..failAmnezia = true
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [awg, wg]);
        expect(app.activeProtocol, isNull);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(store.networkMemory, remembered);
        expect(openVpn.importCalls, 0);
      },
    );

    test(
      'a remembered Stealth that stops working falls back to the direct steps',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, stealth);
        final since =
            (jsonDecode(store.networkMemory!) as Map<String, dynamic>)['since'];
        await app.disconnectVpn();
        // Every entry now fails; AmneziaWG is reachable again.
        bridge
          ..failAmnezia = false
          ..failures = 100
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence.first, stealth);
        expect(bridge.sequence.where((step) => step != stealth), [wg, awg]);
        expect(app.activeProtocol, awg);
        final memory = jsonDecode(store.networkMemory!) as Map<String, dynamic>;
        expect(memory['step'], 1);
        // The daily direct attempt is not postponed by the new winner.
        expect(memory['since'], since);
        expect(openVpn.importCalls, 0);
      },
    );

    for (final preference in ['auto', 'wireguard']) {
      for (final removed in [false, true]) {
        test(
          'AUDIT151-40 a failed attempt never stays on screen as a connection '
          'in progress ($preference, device removed meanwhile: $removed)',
          () async {
            store
              ..killSwitchSetting = false
              ..preference = preference;
            final held = bridge = _HeldDirectBridge()
              ..amneziaAvailable = true
              ..failAmnezia = true;
            api.enabled = false;
            final app = await prepare();
            expect(store.cache, isNotNull);
            final connecting = app.quickConnect();
            await held.directStarted.future;
            expect(app.vpnStatus, VpnStatus.connecting);
            if (removed) {
              api
                ..hasWireGuard = false
                ..hasAmnezia = false;
              await app.refreshDevices();
              expect(app.currentDeviceId, isNull);
            }
            held.failure.complete();
            await connecting;

            expect(app.isConnectionBusy, isFalse);
            // The user asked for this connection: a removed PC is enrolled
            // again on the way.
            if (!removed) {
              expect(app.vpnStatus, VpnStatus.error);
              expect(app.errorMessage, isNotNull);
              // Connect works again at once.
              await app.quickConnect();
            }
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.activeProtocol, wg);
          },
        );
      }
    }

    for (final (name, cut) in <(String, void Function())>[
      ('unreachable', () => api.offline = true),
      (
        'HTTP 503',
        () => api.postError = const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'service_unavailable',
        ),
      ),
      (
        'HTTP 429',
        () => api.postError = const ApiException(
          statusCode: HttpStatus.tooManyRequests,
          observedHttpStatus: HttpStatus.tooManyRequests,
          errorCode: 'rate_limited',
          retryAfterSeconds: 120,
        ),
      ),
    ]) {
      for (final saved in [true, false]) {
        test(
          'AUDIT151-39 a remembered Stealth gives way when the API is '
          'temporarily out ($name, saved entries: $saved)',
          () async {
            bridge
              ..failDirect = true
              ..failAmnezia = true;
            final app = await prepare();
            await app.quickConnect();
            expect(app.activeProtocol, stealth);
            await app.disconnectVpn();
            // Every entry now fails; AmneziaWG is reachable again.
            bridge
              ..failAmnezia = false
              ..failures = 100
              ..sequence.clear();
            cut();
            if (!saved) {
              // The entries expired: only the API can issue others.
              now = api.grant.validUntil;
              store.networkMemory = jsonEncode({
                ...jsonDecode(store.networkMemory!) as Map<String, dynamic>,
                'since': now.millisecondsSinceEpoch,
              });
            }
            await app.quickConnect();
            expect(
              bridge.sequence.where((step) => step != stealth),
              [wg, awg],
              reason: app.errorMessage,
            );
            expect(bridge.sequence.contains(stealth), saved);
            expect(app.activeProtocol, awg);
            expect(app.vpnStatus, VpnStatus.connected);
          },
        );
      }
    }

    test(
      'AUDIT151-39 an expired session still ends a remembered Stealth',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, stealth);
        await app.disconnectVpn();
        bridge
          ..failures = 100
          ..sequence.clear();
        api.postError = const ApiException(
          statusCode: HttpStatus.unauthorized,
          observedHttpStatus: HttpStatus.unauthorized,
          errorCode: 'unauthorized',
        );
        await app.quickConnect();
        await pumpEventQueue();
        expect(bridge.sequence.toSet(), {stealth});
        expect(app.profile, isNull);
        expect(app.activeProtocol, isNull);
      },
    );

    test('remembers stealth on this network but always restarts with first RAW entry', () async {
      bridge
        ..failDirect = true
        ..failAmnezia = true
        ..failures = 4;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.attempts.last['address'], '203.0.113.2');
      await app.disconnectVpn();
      bridge.sequence.clear();
      await app.quickConnect();
      expect(bridge.sequence, [stealth]);
      expect(bridge.attempts.last, bridge.attempts.first);
    });

    for (final (winner, order) in [
      (wg, [wg]),
      (awg, [wg, awg]),
      (stealth, [wg, awg, stealth]),
    ]) {
      test(
        'cold offline startup can reach ${winner.name} from the same cache',
        () async {
          seedPreparedCache();
          api.offline = true;
          bridge
            ..failDirect = winner != wg
            ..failAmnezia = winner == stealth;
          final app = await prepare();
          expect(app.canResumeOffline, isTrue);
          await app.quickConnect();
          expect(bridge.sequence, order, reason: app.errorMessage);
          expect(app.activeProtocol, winner);
          expect(app.tunnelLocationId, audit.source.id);
          expect(api.registrations, isEmpty);
          expect(api.amneziaAttachments, isEmpty);
          expect(api.requests, 0);
          expect(api.subscriptionReads, 0);
        },
      );
    }
  });

  test(
    'native bridge forwards one attempt alongside the unchanged activation',
    () async {
      const channel = MethodChannel('com.fuzevpn/windows_wireguard');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final realBridge = WireGuardBridge();
      final attempt = api.grant.attempts.first;
      await realBridge.prepareStealthConnection();
      await realBridge.connect(_activation);
      await realBridge.connectStealth(
        _activation,
        accountId: audit.account.userId,
        clientPublicKey: _clientKey,
        attempt: attempt,
      );
      expect(calls.map((call) => call.method), [
        'prepareConnection',
        'connect',
        'connectStealth',
      ]);
      expect(calls.first.arguments, containsPair('stealth', true));
      expect(calls.last.arguments, {
        ...calls[1].arguments as Map<Object?, Object?>,
        'accountId': audit.account.userId,
        'clientPublicKey': _clientKey,
        'stealth': attempt,
      });
    },
  );

  test(
    'stealth filters only new locations, preserving the public catalogue',
    () async {
      final app = await selectStealth();
      expect(app.preferredLocation([audit.source]), audit.source);
      expect(app.preferredLocation([audit.target]), isNull);
      final prepared = api.requests;
      await app.setProtocolPreference(VpnProtocolPreference.automatic);
      expect(app.preferredLocation([audit.target]), audit.target);
      expect(api.requests, prepared);
    },
  );

  test('already enrolled device can use an empty location list', () async {
    store.deviceId = audit.device.deviceId;
    api.locationsOffered = [];
    final app = await selectStealth();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(api.requests, 1);
    expect(bridge.connectCalls, 0);
  });

  test(
    'switching from WireGuard reuses its activation without enrollment',
    () async {
      final app = await initialize();
      await app.prepareConnectionProfiles();
      expect(api.requests, 1);
      expect(bridge.sequence, isEmpty);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(api.requests, 1);
      await app.disconnectVpn();
      await app.setProtocolPreference(VpnProtocolPreference.stealth);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.registrations, [audit.source.id]);
      expect(api.requests, 1);
      expect(bridge.connectCalls, 1);
      expect(bridge.attempts, hasLength(1));
    },
  );

  test(
    'overdue refresh waits for the cached handshake and preserves the tunnel',
    () async {
      seedCache();
      now = api.grant.refreshAfter.add(const Duration(hours: 1));
      api.grant = _grant(shortId: 'dd22', refreshAfter: '2030-01-06T00:00:00Z');
      bridge.connectGate = Completer<void>();
      final app = await initialize();
      final connecting = app.quickConnect();
      await bridge.started.future.timeout(const Duration(seconds: 3));
      await pumpEventQueue();
      expect(api.requests, 0);
      expect(bridge.attempts.single['shortId'], 'cafe');
      bridge.connectGate!.complete();
      await connecting;
      await pumpEventQueue();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.requests, 1);
      expect(store.cache?.grant?.attempts.first['shortId'], 'dd22');
      expect(bridge.attempts, hasLength(1));
      expect(bridge.disconnectCalls, 0);
    },
  );

  test('a different account cannot use the saved grant', () async {
    seedCache(accountId: 'other-user');
    api.enabled = false;
    final app = await initialize();
    expect(app.stealthAvailable, isFalse);
    await app.quickConnect();
    expect(api.requests, 0);
    expect(bridge.attempts, isEmpty);
    expect(bridge.connectCalls, 0);
  });

  test('offline startup replays only the stored device activation', () async {
    seedCache();
    api.offline = true;
    final app = await initialize();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.tunnelLocationId, audit.source.id);
    expect(api.requests, 0);
    expect(api.registrations, isEmpty);
    expect(bridge.attempts, hasLength(1));
    expect(bridge.connectCalls, 0);
    // The resume never waits for the catalogue that failed at launch.
    expect(api.locationsCalls, 1);
  });

  test(
    'a stealth quick connect loads the locations missing since launch',
    () async {
      store.preference = 'stealth';
      api.failLocations = true;
      final app = await initialize();
      expect(app.stealthAvailable, isTrue);
      expect(app.selectedLocation, isNull);
      api.failLocations = false;
      await app.quickConnect();
      expect(api.locationsCalls, 2);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.tunnelLocationId, audit.source.id);
    },
  );

  test(
    'a retained kill switch resumes stealth without plain WireGuard',
    () async {
      seedCache();
      api.offline = true;
      bridge.protectionActive = true;
      final app = await initialize();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(bridge.attempts, hasLength(1));
      expect(bridge.reconnectCalls, 0);
      expect(bridge.disconnectCalls, 0);
      expect(api.requests, 0);
    },
  );

  test('sign-out removes the activation and its relay credentials', () async {
    seedCache();
    final app = await initialize();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    await app.signOut();
    expect(app.profile, isNull);
    expect(app.stealthAvailable, isFalse);
    expect(bridge.connected, isFalse);
    expect(store.cache, isNull);
  });

  for (final unread in ['moteurs absents', 'cache illisible']) {
    for (final exit in [
      'une déconnexion du compte',
      'une session expirée',
      'l’oubli de cet appareil',
    ]) {
      test(
        'AUDIT8516-151 $exit efface aussi une activation jamais chargée ($unread)',
        () async {
          final account = api = _AccountApi();
          store = _AccountStore();
          seedCache();
          store.preference = 'wireguard';
          if (unread == 'moteurs absents') {
            bridge.version = null;
          } else {
            store.failCacheRead = true;
            // Nothing prepares another activation meanwhile.
            account.listUnavailable = true;
          }
          final app = await initialize();
          expect(app.profile, isNotNull);
          expect(app.currentDeviceId, audit.device.deviceId);
          // Still signed in on this device: the record is kept.
          expect(store.cache, isNotNull);
          switch (exit) {
            case 'une session expirée':
              account.sessionRefused = true;
              await app.refreshDevices();
            case 'l’oubli de cet appareil':
              expect(
                await app.signOutAndForgetDevice(),
                DeviceForgetResult.forgotten,
              );
            default:
              await app.signOut();
          }
          await pumpEventQueue();
          expect(app.profile, isNull);
          expect(store.cache, isNull);
        },
      );
    }
  }

  test(
    'AUDIT8516-151 une activation liée à un autre appareil est effacée au lancement',
    () async {
      seedCache();
      store.deviceId = 'other-device';
      api.offline = true;
      final app = await initialize();
      expect(app.currentDeviceId, 'other-device');
      expect(app.stealthAvailable, isFalse);
      expect(store.cache, isNull);
    },
  );

  test(
    'AUDIT8516-151 un lancement sans session efface une activation oubliée',
    () async {
      seedCache();
      store
        ..signedIn = false
        ..deviceId = null;
      final app = await initialize();
      expect(app.profile, isNull);
      expect(store.cache, isNull);
    },
  );

  for (final engines in [true, false]) {
    test(
      'AUDIT8516-151 un lancement sans appareil connu efface une activation oubliée (moteurs présents : $engines)',
      () async {
        seedCache();
        store.deviceId = null;
        if (!engines) bridge.version = null;
        api.offline = true;
        final app = await initialize();
        expect(app.savedSessionVerificationPending, isTrue);
        expect(app.currentDeviceId, isNull);
        expect(store.cache, isNull);
      },
    );
  }

  for (final unread in ['session', 'device']) {
    test(
      'AUDIT8516-151 a $unread that cannot be read keeps the activation',
      () async {
        seedCache();
        store
          ..failToken = unread == 'session'
          ..failDeviceRead = unread == 'device';
        api.offline = unread == 'device';
        final app = await initialize();
        expect(app.currentDeviceId, unread == 'device' ? isNull : isNotNull);
        expect(store.cache, isNotNull);
      },
    );
  }

  for (final bound in [true, false]) {
    test(
      'AUDIT8516-151 oublier cet appareil signale une activation qui reste sur le disque (appareil connu : $bound)',
      () async {
        api = _AccountApi();
        store = _AccountStore();
        seedCache();
        store.preference = 'wireguard';
        if (!bound) store.deviceId = null;
        bridge.version = null;
        final app = await initialize();
        store.failCacheClear = true;
        expect(
          await app.signOutAndForgetDevice(),
          DeviceForgetResult.forgottenWithLocalCleanupWarning,
        );
        expect(app.profile, isNull);
        expect(
          app.errorMessage,
          'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.',
        );
      },
    );
  }

  test('a different location requires its own activation and grant', () async {
    seedCache();
    api.locationsOffered = [audit.target.id];
    api.grant = _grant(shortId: 'ba10');
    final app = await initialize();
    await app.selectLocation(audit.target);
    await app.quickConnect();
    expect(api.registrations, [audit.target.id]);
    expect(api.requests, 1);
    expect(bridge.attempts.single['shortId'], 'ba10');
    expect(store.cache?.location.id, audit.target.id);
    expect(app.tunnelLocationId, audit.target.id);
  });

  test('AUDIT8516-219 the automatic reconnection leaves the stored stealth '
      'server for the one chosen since', () async {
    seedCache();
    api.locationsOffered = [audit.source.id, audit.target.id];
    final app = await initialize();
    await app.quickConnect();
    expect(app.tunnelLocationId, audit.source.id);
    bridge.connected = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.activeProtocol, isNull);
    api.grant = _grant(shortId: 'ba10');
    await app.selectLocation(audit.target);
    for (var wait = 0; wait < 60 && app.activeProtocol == null; wait++) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.tunnelLocationId, audit.target.id);
    expect(bridge.attempts.last['shortId'], 'ba10');
    expect(bridge.reconnectCalls, 0);
  });

  test('AUDIT8516-219 a chosen server that becomes full never brings back the '
      'stored stealth server', () async {
    seedCache();
    api.locationsOffered = [audit.source.id, audit.target.id];
    final app = await initialize();
    await app.quickConnect();
    final attempts = bridge.attempts.length;
    bridge.connected = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    api.registerError = const ApiException(
      statusCode: HttpStatus.conflict,
      observedHttpStatus: HttpStatus.conflict,
      errorCode: 'server_full',
    );
    await app.selectLocation(audit.target);
    for (var wait = 0; wait < 60 && api.registrations.isEmpty; wait++) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    await pumpEventQueue();
    // The next attempt would have started by now.
    await Future<void>.delayed(const Duration(seconds: 7));
    expect(api.registrations, [audit.target.id]);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.serverFull,
    );
    expect(bridge.attempts, hasLength(attempts));
    expect(bridge.reconnectCalls, 0);
    expect(bridge.disconnectCalls, 0);
  });

  test('AUDIT8516-219 a window opened again under the kill switch leaves the '
      'stored stealth server for the saved choice', () async {
    seedCache();
    store.savedLocation = audit.target.id;
    api
      ..locationsOffered = [audit.source.id, audit.target.id]
      ..grant = _grant(shortId: 'ba10');
    bridge.protectionActive = true;
    final app = await initialize();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.tunnelLocationId, audit.target.id);
    expect(bridge.attempts.single['shortId'], 'ba10');
    expect(bridge.reconnectCalls, 0);
    expect(bridge.disconnectCalls, 0);
  });

  test('AUDIT8516-219 without any network, a window opened again never brings '
      'back the stored stealth server', () async {
    seedCache();
    store.savedLocation = audit.target.id;
    api.offline = true;
    bridge.protectionActive = true;
    final app = await initialize();
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(bridge.attempts, isEmpty);
    expect(bridge.reconnectCalls, 0);
    expect(bridge.disconnectCalls, 0);
  });

  test(
    'new device uses WireGuard and attempts entry, transport, then family',
    () async {
      bridge.failures = 4;
      final app = await selectStealth();
      await app.quickConnect();
      expect(api.registrations, [audit.source.id]);
      expect(api.requests, 1);
      expect(bridge.connectCalls, 0);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.tunnelLocationId, audit.source.id);
      expect(store.cache?.grant?.deviceId, audit.device.deviceId);
      expect(bridge.attempts.map((a) => (a['address'], a['type'])), [
        ('203.0.113.1', _raw),
        ('2001:db8::1', _raw),
        ('203.0.113.1', _xhttp),
        ('2001:db8::1', _xhttp),
        ('203.0.113.2', _raw),
      ]);
      expect(bridge.attempts[2]['path'], '/test');
      for (final attempt in bridge.attempts) {
        expect(attempt['persistentKeepalive'], 19);
        expect(attempt['maxParallelConnections'], 2);
      }
      await app.disconnectVpn();
      final previousReads = api.subscriptionReads;
      api.offline = true;
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(bridge.attempts.last, bridge.attempts.first);
      expect(api.registrations, [audit.source.id]);
      expect(api.requests, 1);
      expect(api.subscriptionReads, previousReads);
    },
  );

  for (final (code, attempts, reported) in [
    ('tunnel_handshake_timeout', 5, 'tunnel_handshake_timeout'),
    ('stealth_transport_failed', 5, 'tunnel_failure'),
    ('network_protection_failed', 1, 'network_protection_failed'),
  ]) {
    test('AUDIT8516-181 a Stealth connection lost to $code is traced', () async {
      final app = await selectStealth();
      bridge
        ..failures = 100
        ..stealthFailure = PlatformException(code: code);
      final lines = await connectFailures(app.quickConnect);
      expect(app.activeProtocol, isNull);
      expect(bridge.attempts.length, attempts);
      expect(lines, hasLength(1));
      expect(lines.single, contains(' area=wireguard '));
      expect(lines.single, contains(' code=$code'));
      expect(diagnostics.terminal, hasLength(1));
      expect(diagnostics.terminal.single.code, reported);
    });
  }

  test('AUDIT8516-181 a cancelled Stealth connection is no incident', () async {
    final app = await selectStealth();
    bridge
      ..failures = 100
      ..stealthFailure = PlatformException(code: 'connection_cancelled');
    expect(await connectFailures(app.quickConnect), isEmpty);
    expect(diagnostics.terminal, isEmpty);
  });

  test('available=false keeps a valid grant only for its own location until expiry', () async {
    seedCache();
    api.enabled = false;
    final app = await initialize();
    expect(app.protocolPreference, VpnProtocolPreference.stealth);
    expect(app.stealthAvailable, isTrue);
    expect(app.preferredLocation([audit.target]), isNull);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(api.registrations, isEmpty);
    expect(api.requests, 0);
    await app.disconnectVpn();
    now = api.grant.validUntil;
    await app.quickConnect();
    expect(app.activeProtocol, isNull);
    expect(bridge.attempts, hasLength(1));
    expect(bridge.connectCalls, 0);
    expect(api.requests, 0);
  });

  for (final outdated in [false, true]) {
    test(
      'availability refuses cached stealth with ${outdated ? 'an old engine' : 'HTTP 404'}',
      () async {
        seedCache();
        if (outdated) {
          api.minimum = '26.11.10';
        } else {
          api.getError = _notFound;
        }
        final app = await initialize();
        expect(app.stealthAvailable, isFalse);
        expect(app.stealthUpdateRequired, outdated);
        await app.quickConnect();
        expect(api.requests, 0);
        expect(bridge.attempts, isEmpty);
        expect(bridge.connectCalls, 0);
      },
    );
  }

  test(
    'a refused device stops further requests, until the next connection',
    () async {
      api.postError = _notFound;
      store.preference = 'stealth';
      final app = await initialize();
      expect(api.requests, 1);
      await app.refreshStealth();
      expect(api.requests, 1);
      // The refusal may be over by the time the person asks.
      await app.quickConnect();
      expect(api.requests, 2);
      await app.disconnectVpn();
      await app.refreshStealth();
      expect(api.requests, 2);
      expect(bridge.attempts, isEmpty);
      expect(bridge.connectCalls, 0);
    },
  );

  group('AUDIT8516-443 the device list read while Stealth connects brings '
      'another AmneziaWG address', () {
    /// The list is asked for before the connection, and answers during it.
    Future<AppController> listAsked() async {
      final server = _MovedAmneziaApi()
        ..advertiseAll = true
        ..hasWireGuard = true
        ..hasAmnezia = true;
      api = server;
      bridge.amneziaAvailable = true;
      seedCache();
      store.cache = store.cache!.withAmnezia(
        server._amnezia.configuration,
        _amneziaKey,
      );
      final app = await initialize();
      server
        ..moved = true
        ..amneziaReadGate = Completer<void>();
      unawaited(app.refreshDevices());
      await pumpEventQueue();
      return app;
    }

    Future<void> answer() async {
      final before = store.cache?.amneziaWg?.endpoint;
      api.amneziaReadGate!.complete();
      await pumpEventQueue();
      expect(store.cache?.amneziaWg?.endpoint, isNot(before));
    }

    test('the next entries are still tried', () async {
      final app = await listAsked();
      final entries = api.grant.attempts.length;
      bridge
        ..connectGate = Completer<void>()
        ..failures = entries - 1;
      final connecting = app.quickConnect();
      await bridge.started.future;
      await answer();
      bridge.connectGate!.complete();
      await connecting;
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(bridge.attempts, hasLength(entries));
      expect(api.requests, 0);
    });

    test('the entries asked for meanwhile are kept', () async {
      final app = await listAsked();
      bridge.failures = api.grant.attempts.length;
      api
        ..grant = _grant(shortId: 'beef')
        ..grantGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(api.requests, 1);
      await answer();
      final endpoint = store.cache?.amneziaWg?.endpoint;
      api.grantGate!.complete();
      await connecting;
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(bridge.attempts.last.toString(), contains('beef'));
      expect(store.cache?.grant, api.grant);
      expect(store.cache?.amneziaWg?.endpoint, endpoint);
    });
  });

  test('AUDIT8516-444 saved Stealth entries do not wait for the AmneziaWG '
      'profile that the window still prepares', () async {
    api
      ..advertiseAll = true
      ..hasWireGuard = true
      ..amneziaGate = Completer<void>();
    bridge.amneziaAvailable = true;
    seedCache();
    final app = await initialize();
    expect(api.amneziaAttachments, hasLength(1));
    await app.quickConnect().timeout(const Duration(seconds: 2));
    expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
    expect(app.activeProtocol, VpnProtocol.stealth);
    api.amneziaGate!.complete();
    await pumpEventQueue();
    expect(store.cache?.amneziaWg, isNotNull);
    expect(app.vpnStatus, VpnStatus.connected);
  });

  group('AUDIT8516-404 a Stealth access refused to a PC the account no longer '
      'has:', () {
    late _RemovedPcApi removal;

    setUp(() {
      api = removal = _RemovedPcApi();
      seedCache();
    });

    /// The saved entries are out of date, and the preparation in the
    /// background asks for others once Windows reports the network again.
    Future<AppController> refusedWhileIdle() async {
      store.killSwitchSetting = false;
      bridge = _UnprotectedBridge();
      final app = await initialize();
      expect(app.stealthAvailable, isTrue);
      removal.hasWireGuard = false;
      now = api.grant.validUntil.add(const Duration(minutes: 1));
      api.grant = _grant(
        refreshAfter: '2030-02-03T00:00:00Z',
        validUntil: '2030-02-15T00:00:00Z',
      );
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      await pumpEventQueue();
      expect(api.requests, 1);
      expect(app.stealthAvailable, isFalse);
      return app;
    }

    for (final listFails in [false, true]) {
      test(
        'Connect adds it again (list that fails first: $listFails)',
        () async {
          final app = await refusedWhileIdle();
          if (listFails) {
            removal.listUnavailable = true;
            final reads = removal.listReads;
            await app.quickConnect();
            // Asked once per command.
            expect(removal.listReads, reads + 1);
            expect(app.vpnStatus, VpnStatus.error);
            expect(app.errorMessage, 'Le mode furtif est indisponible.');
            expect(api.registrations, isEmpty);
            removal.listUnavailable = false;
          }
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.activeProtocol, VpnProtocol.stealth);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(api.registrations, [audit.source.id]);
        },
      );
    }

    test('a stop does not wait for the list', () async {
      final app = await refusedWhileIdle();
      final gate = removal.listGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.preparing);
      await app.disconnectVpn().timeout(const Duration(seconds: 2));
      await connecting.timeout(const Duration(seconds: 2));
      expect(app.vpnStatus, VpnStatus.disconnected);
      gate.complete();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(api.registrations, isEmpty);
      expect(bridge.sequence, isEmpty);
    });

    for (final killSwitch in [true, false]) {
      for (final slow in [false, true]) {
        for (final asked in [false, true]) {
          testWidgets('a tunnel lost by the removal '
              '(${asked ? 'connection asked for' : 'automatic recovery'}, '
              'kill switch $killSwitch, list that '
              '${slow ? 'fails after a long wait' : 'fails'})', (tester) async {
            store.killSwitchSetting = killSwitch;
            if (!killSwitch) bridge = _UnprotectedBridge();
            final app = AppController(
              api: api,
              wireguard: bridge,
              store: store,
              window: window,
              openVpn: openVpn,
              updates: _NoUpdates(),
              now: () => now,
            );
            Future<void> elapse(int seconds) async {
              for (var second = 0; second < seconds; second++) {
                await tester.pump(const Duration(seconds: 1));
              }
              await tester.pump();
            }

            final lost = killSwitch ? VpnStatus.blocked : VpnStatus.error;
            try {
              await app.initialize();
              await app.quickConnect();
              expect(app.activeProtocol, VpnProtocol.stealth);
              expect(api.requests, 0);

              // Another client removes this PC, and its tunnel dies.
              removal
                ..hasWireGuard = false
                ..listUnavailable = true;
              if (slow) removal.listGate = Completer<void>();
              bridge
                ..failures = 100
                ..connected = false;
              await app.checkTunnelHealthNow();
              await app.checkTunnelHealthNow();
              await elapse(5);
              expect(api.requests, 1);
              if (slow) {
                await elapse(10);
                removal.listGate!.complete();
              }
              await elapse(1);
              expect(app.vpnStatus, lost);
              expect(app.deviceEnrollmentIssue, isNull);

              removal.listUnavailable = false;
              bridge.failures = 0;
              if (!asked) {
                await elapse(180);
                // The kill switch stays, and the card names the reason.
                expect(
                  app.vpnStatus,
                  killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
                );
                expect(
                  app.deviceEnrollmentIssue?.kind,
                  DeviceEnrollmentIssueKind.deviceRemoved,
                );
                expect(app.currentDeviceId, isNull);
                expect(api.registrations, isEmpty);
                final reads = removal.listReads;
                await elapse(180);
                expect(removal.listReads, reads);
              }
              killSwitch
                  ? await app.retryConnection()
                  : await app.quickConnect();
              expect(
                app.vpnStatus,
                VpnStatus.connected,
                reason: app.errorMessage,
              );
              expect(app.activeProtocol, VpnProtocol.stealth);
              expect(app.deviceEnrollmentIssue, isNull);
              expect(api.registrations, [audit.source.id]);
              if (killSwitch) expect(bridge.disconnectCalls, 0);
            } finally {
              app.dispose();
            }
          });
        }
      }
    }
  });

  group('AUDIT8516-441 a Stealth offer closed, then opened again', () {
    for (final (name, close, open) in <(String, void Function(), void Function())>[
      (
        'for the account',
        () => api.enabled = false,
        () => api.enabled = true,
      ),
      (
        'on the chosen server',
        () => api.locationsOffered = [],
        () => api.locationsOffered = [audit.source.id],
      ),
      (
        'with an older engine again',
        () => api.minimum = '99.0.0',
        () => api.minimum = _version,
      ),
    ]) {
      test('$name: the next Connect asks again', () async {
        store
          ..preference = 'stealth'
          // The device is on the other server.
          ..deviceId = audit.device.deviceId;
        api
          ..advertiseAll = true
          ..hasWireGuard = true
          ..movedTo = audit.target.id;
        close();
        final app = await initialize();
        final reads = api.availabilityReads;
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.error);
        expect(app.errorMessage, isNotNull);
        // Asked once per command.
        expect(api.availabilityReads, reads + 1);
        expect(api.registrations, isEmpty);
        open();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(app.activeProtocol, VpnProtocol.stealth);
        expect(api.registrations, [audit.source.id]);
      });

      test('$name: so does Retry under the kill switch', () async {
        final removal = _RemovedPcApi();
        api = removal;
        final native = bridge = _ConfinedBridge()..protectionActive = false;
        seedCache();
        final app = await initialize();
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.stealth);
        // The account loses this PC and the offer closes, then the tunnel ends.
        removal.hasWireGuard = false;
        close();
        native.failures = 1000;
        await native.dropTunnel(app);
        await app.retryConnection();
        expect(app.vpnStatus, VpnStatus.blocked);
        await app.retryConnection();
        expect(app.vpnStatus, VpnStatus.blocked);
        open();
        native.failures = 0;
        await app.retryConnection();
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(api.registrations, [audit.source.id]);
        expect(native.disconnectCalls, 0);
      });
    }
  });

  test('POST requiring a newer engine blocks further requests', () async {
    api.postError = const ApiException(
      statusCode: HttpStatus.conflict,
      observedHttpStatus: HttpStatus.conflict,
      errorCode: 'stealth_engine_outdated',
    );
    store.preference = 'stealth';
    final app = await initialize();
    await app.quickConnect();
    expect(app.stealthUpdateRequired, isTrue);
    expect(app.stealthAvailable, isFalse);
    await app.disconnectVpn();
    await app.quickConnect();
    expect(api.requests, 1);
    expect(bridge.attempts, isEmpty);
    expect(bridge.connectCalls, 0);
  });

  test(
    'Retry-After prevents a second grant request until the delay ends',
    () async {
      api.postError = const ApiException(
        statusCode: HttpStatus.tooManyRequests,
        observedHttpStatus: HttpStatus.tooManyRequests,
        errorCode: 'rate_limited',
        retryAfterSeconds: 30,
      );
      final app = await selectStealth();
      await app.quickConnect();
      expect(api.requests, 1);
      await app.disconnectVpn();
      api.postError = null;
      now = now.add(const Duration(seconds: 29));
      await app.quickConnect();
      expect(api.requests, 1);
      await app.disconnectVpn();
      now = now.add(const Duration(seconds: 1));
      await app.quickConnect();
      expect(api.requests, 2);
      expect(app.activeProtocol, VpnProtocol.stealth);
    },
  );

  test('AUDIT8516-133 une horloge Windows reculée ne change pas l’attente '
      'demandée pour le mode furtif', () async {
    api.postError = const ApiException(
      statusCode: HttpStatus.tooManyRequests,
      observedHttpStatus: HttpStatus.tooManyRequests,
      errorCode: 'rate_limited',
      retryAfterSeconds: 30,
    );
    final app = await selectStealth();
    await app.quickConnect();
    expect(api.requests, 1);
    await app.disconnectVpn();
    api.postError = null;
    now = now.subtract(const Duration(hours: 1));
    await app.quickConnect();
    expect(api.requests, 1);
    await app.disconnectVpn();
    now = now.add(const Duration(seconds: 30));
    await app.quickConnect();
    expect(api.requests, 2);
    expect(app.activeProtocol, VpnProtocol.stealth);
  });

  test(
    'AUDIT8516-110 WireGuard redemande sa configuration quand la clé du serveur a changé',
    () async {
      void newServerKey() {
        api = _RenewedServerApi();
        store = _Store();
        bridge = _SelectiveBridge(
          (configuration) => configuration.serverPublicKey == _renewedServerKey,
        );
      }

      // Témoin : le même PC, sans configuration enregistrée, reçoit la
      // nouvelle clé de l'API et se connecte.
      newServerKey();
      store.deviceId = audit.device.deviceId;
      var app = await initialize();
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);

      newServerKey();
      seedCache();
      store.preference = 'wireguard';
      app = await initialize();
      expect(app.apiReachable, isTrue);
      await app.quickConnect();
      final firstMessage = app.errorMessage;
      if (app.activeProtocol == null) {
        await app.disconnectVpn();
        await app.quickConnect();
      }
      if (app.activeProtocol == null) {
        // Relancer l'application relit la même configuration enregistrée.
        await app.disconnectVpn();
        app = await initialize();
        await app.quickConnect();
      }
      final offered = (bridge as _SelectiveBridge).offeredServerKeys;
      expect(offered.first, _activation.serverPublicKey);
      expect(
        app.activeProtocol,
        VpnProtocol.wireGuard,
        reason:
            '${offered.length} essais, dont '
            '${offered.where((key) => key == _renewedServerKey).length} avec '
            'la nouvelle clé ; inscriptions : ${api.registrations.length} ; '
            'rattachements : ${api.wireGuardAttachments.length} ; '
            'message : $firstMessage',
      );
      expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
    },
  );

  test(
    'AUDIT8516-110 un PC retiré du compte est réinscrit par la connexion demandée',
    () async {
      api.advertiseAll = true;
      bridge = _SelectiveBridge((_) => api.hasWireGuard);
      final app = await initialize();
      await app.prepareConnectionProfiles();
      expect(api.registrations, [audit.source.id]);
      // Témoin : tant que le PC est au compte, sa configuration convient.
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      await app.disconnectVpn();

      // Un autre client retire ce PC ; l'application reste ouverte.
      api.hasWireGuard = false;
      await app.quickConnect();
      final firstMessage = app.errorMessage;
      if (app.activeProtocol == null) {
        await app.disconnectVpn();
        await app.quickConnect();
      }
      final observed = (app.activeProtocol, api.registrations.length);

      // Témoin : après une relecture manuelle des appareils, le même faux
      // serveur accepte la réinscription et la connexion.
      if (app.activeProtocol == null) {
        await app.disconnectVpn();
        await app.refreshDevices();
        await app.quickConnect();
      }
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(api.registrations, [audit.source.id, audit.source.id]);

      expect(
        observed,
        (VpnProtocol.wireGuard, 2),
        reason: 'premier message : $firstMessage',
      );
    },
  );

  test(
    'AUDIT8516-110 an unchanged configuration is read once and not retried',
    () async {
      seedCache();
      store.preference = 'wireguard';
      bridge.failDirect = true;
      final app = await initialize();
      await app.quickConnect();
      expect(bridge.sequence, [VpnProtocol.wireGuard]);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
      expect(api.registrations, isEmpty);
      expect(app.activeProtocol, isNull);
      // The state already says that the traffic is blocked: the text keeps
      // the cause.
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(
        app.errorMessage,
        'Le serveur WireGuard n’a pas confirmé la connexion sécurisée.',
      );
      expect(store.cache?.configuration.endpoint, _activation.endpoint);
      expect(store.cache?.grant, isNotNull);
    },
  );

  test(
    'AUDIT8516-110 an unreachable API keeps the saved configuration',
    () async {
      seedCache();
      store.preference = 'wireguard';
      bridge.failDirect = true;
      final app = await initialize();
      expect(app.profile, isNotNull);
      api.offline = true;
      await app.quickConnect();
      expect(bridge.sequence, [VpnProtocol.wireGuard]);
      expect(api.wireGuardAttachments, isEmpty);
      expect(app.activeProtocol, isNull);
      expect(store.cache?.configuration, _activation);
      // The server answers again: no API is needed to reuse the copy.
      await app.disconnectVpn();
      bridge.failDirect = false;
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(api.registrations, isEmpty);
    },
  );

  test(
    'AUDIT8516-110 Automatic starts over with the changed server once every step failed',
    () async {
      api = _RenewedServerApi()..advertiseAll = true;
      store.preference = 'auto';
      bridge =
          _SelectiveBridge(
              (configuration) =>
                  configuration.serverPublicKey == _renewedServerKey,
            )
            ..amneziaAvailable = true
            ..failAmnezia = true
            ..failures = 100;
      api
        ..hasWireGuard = true
        ..hasAmnezia = true;
      store
        ..deviceId = audit.device.deviceId
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
          amneziaWg: api._amnezia.configuration,
          amneziaPublicKey: _amneziaKey,
          grant: api.grant,
        );
      final app = await initialize();
      await app.quickConnect();
      expect(bridge.sequence.first, VpnProtocol.wireGuard);
      expect(bridge.sequence.last, VpnProtocol.wireGuard);
      expect(
        bridge.sequence.where((step) => step == VpnProtocol.wireGuard),
        hasLength(2),
      );
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.errorMessage, isNull);
      expect(api.registrations, isEmpty);
      expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
      expect(store.cache?.amneziaWg, isNotNull);
    },
  );

  test(
    'AUDIT8516-110 a configuration nobody answered is checked behind the protocol that won',
    () async {
      api = _RenewedServerApi()
        ..advertiseAll = true
        ..hasWireGuard = true
        ..hasAmnezia = true;
      bridge = _SelectiveBridge(
        (configuration) => configuration.serverPublicKey == _renewedServerKey,
      )..amneziaAvailable = true;
      store
        ..preference = 'auto'
        ..deviceId = audit.device.deviceId
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
          amneziaWg: api._amnezia.configuration,
          amneziaPublicKey: _amneziaKey,
          grant: api.grant,
        );
      final app = await initialize();
      await app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, [VpnProtocol.wireGuard, VpnProtocol.amneziaWg]);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
      expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
      expect(store.cache?.amneziaWg, isNotNull);
    },
  );

  group('AUDIT8516-110 while the unanswered configuration is read again,', () {
    const wg = VpnProtocol.wireGuard;
    const awg = VpnProtocol.amneziaWg;

    void seedAutomatic(_Api server, _Bridge tunnels) {
      api = server
        ..advertiseAll = true
        ..hasWireGuard = true
        ..hasAmnezia = true;
      bridge = tunnels..amneziaAvailable = true;
      store
        ..preference = 'auto'
        ..deviceId = audit.device.deviceId
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
          amneziaWg: api._amnezia.configuration,
          amneziaPublicKey: _amneziaKey,
          grant: api.grant,
        );
    }

    // WireGuard gets no answer, AmneziaWG connects, then the user
    // disconnects before the API has returned the configuration.
    Future<AppController> disconnectedMeanwhile() async {
      api.attachGate = Completer<void>();
      final app = await initialize();
      await app.quickConnect();
      await pumpEventQueue();
      expect(app.activeProtocol, awg);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
      await app.disconnectVpn();
      bridge.sequence.clear();
      return app;
    }

    for (final killSwitch in [true, false]) {
      for (final (remembered, changed, sequence) in [
        (true, false, [awg]),
        (false, false, [wg, awg]),
        (true, true, [awg]),
        (false, true, [wg, wg]),
      ]) {
        test(
          'a new connection goes on (kill switch: $killSwitch, AmneziaWG '
          'remembered: $remembered, server changed: $changed)',
          () async {
            store.killSwitchSetting = killSwitch;
            if (!remembered) window.network = null;
            changed
                ? seedAutomatic(
                    _RenewedServerApi(),
                    _SelectiveBridge(
                      (configuration) =>
                          configuration.serverPublicKey == _renewedServerKey,
                    ),
                  )
                : seedAutomatic(_Api(), _Bridge()..failDirect = true);
            final app = await disconnectedMeanwhile();
            final stops = bridge.disconnectCalls;
            final connecting = app.quickConnect();
            await pumpEventQueue();
            expect(app.isConnectionBusy, isTrue);
            api.attachGate!.complete();
            await connecting;
            expect(bridge.sequence, sequence);
            expect(app.activeProtocol, sequence.last);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.errorMessage, isNull);
            // Starting over never lifts the protection in between.
            expect(bridge.disconnectCalls, stops);
            expect(api.registrations, isEmpty);
            expect(
              store.cache?.configuration.serverPublicKey,
              changed ? _renewedServerKey : _activation.serverPublicKey,
            );
          },
        );
      }

      for (final answered in [true, false]) {
        test(
          'a tunnel being opened with the old one is '
          '${answered ? 'kept' : 'opened again'} (kill switch: $killSwitch)',
          () async {
            store.killSwitchSetting = killSwitch;
            window.network = null;
            var oldKeyWorks = false;
            final tunnels = _SelectiveBridge(
              (configuration) =>
                  oldKeyWorks ||
                  configuration.serverPublicKey == _renewedServerKey,
            );
            seedAutomatic(_RenewedServerApi(), tunnels);
            final app = await disconnectedMeanwhile();
            tunnels.offeredServerKeys.clear();
            oldKeyWorks = answered;
            final gate = tunnels.answerGate = Completer<void>();
            final connecting = app.quickConnect();
            await pumpEventQueue();
            api.attachGate!.complete();
            await pumpEventQueue();
            expect(
              store.cache?.configuration.serverPublicKey,
              _renewedServerKey,
            );
            gate.complete();
            await connecting;
            expect(tunnels.offeredServerKeys, [
              _activation.serverPublicKey,
              if (!answered) _renewedServerKey,
            ]);
            expect(app.activeProtocol, wg);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.errorMessage, isNull);
          },
        );
      }
    }
  });

  for (final killSwitch in [true, false]) {
    for (final entry in ['« Connecter »', '« Créer une nouvelle identité »']) {
      test(
        'AUDIT8516-110 un PC retiré du compte pendant la connexion est réinscrit ($entry, kill switch : $killSwitch)',
        () async {
          final account = _KeyBoundApi()..advertiseAll = true;
          api = account;
          final tunnels = _RemovedDeviceBridge(() => account.hasWireGuard)
            ..amneziaAvailable = true;
          bridge = tunnels;
          store
            ..preference = 'auto'
            ..killSwitchSetting = killSwitch;
          final app = await initialize();
          await app.prepareConnectionProfiles();
          account.registrations.clear();
          final gate = tunnels.answerGate = Completer<void>();
          final connecting = entry == '« Connecter »'
              ? app.quickConnect()
              : app.retryAfterIdentityReset();
          await pumpEventQueue();
          expect(app.vpnStatus, VpnStatus.connecting);
          final enrolled = account.registrations.length;
          account
            ..hasWireGuard = false
            ..hasAmnezia = false;
          await app.refreshDevices();
          expect(app.currentDeviceId, isNull);
          gate.complete();
          await connecting;
          expect(account.registrations, hasLength(enrolled + 1));
          expect(app.currentDeviceId, audit.device.deviceId);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.errorMessage, isNull);
        },
      );
    }

    testWidgets(
      'AUDIT8516-110 un PC retiré pendant une reconnexion automatique n’est pas réinscrit (kill switch : $killSwitch)',
      (tester) async {
        final account = _KeyBoundApi()..advertiseAll = true;
        api = account;
        final tunnels = _RemovedDeviceBridge(() => account.hasWireGuard)
          ..amneziaAvailable = true;
        bridge = tunnels;
        store
          ..preference = 'auto'
          ..killSwitchSetting = killSwitch;
        final app = AppController(
          api: api,
          wireguard: bridge,
          store: store,
          window: window,
          openVpn: openVpn,
          updates: _NoUpdates(),
          now: () => now,
        );
        try {
          await app.initialize();
          await app.prepareConnectionProfiles();
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected);
          account.registrations.clear();
          final gate = tunnels.answerGate = Completer<void>();
          bridge
            ..connected = false
            ..protectionActive = killSwitch;
          await app.checkTunnelHealthNow();
          await app.checkTunnelHealthNow();
          await tester.pump(const Duration(seconds: 3));
          await tester.pump();
          expect(app.vpnStatus, VpnStatus.connecting);
          account
            ..hasWireGuard = false
            ..hasAmnezia = false;
          await app.refreshDevices();
          expect(app.currentDeviceId, isNull);
          gate.complete();
          await tester.pump();
          await tester.pump(const Duration(minutes: 5));
          expect(app.isConnectionBusy, isFalse);
          expect(
            app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
          );
          expect(
            app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.deviceRemoved,
          );
          expect(account.registrations, isEmpty);
        } finally {
          app.dispose();
        }
      },
    );
  }

  for (final (name, failure, asksAgain) in <(String, Exception, bool)>[
    ('connexion coupée', const HttpException('connection closed'), true),
    ('HTTP 503', _busyService, true),
    ('HTTP 404', _notFound, false),
  ]) {
    test(
      'AUDIT8516-110 la configuration sans réponse est relue jusqu’à ce que l’API réponde ($name)',
      () async {
        api = _RenewedServerApi()
          ..advertiseAll = true
          ..hasWireGuard = true
          ..hasAmnezia = true
          ..attachError = failure;
        bridge = _SelectiveBridge(
          (configuration) => configuration.serverPublicKey == _renewedServerKey,
        )..amneziaAvailable = true;
        store
          ..preference = 'auto'
          ..deviceId = audit.device.deviceId
          ..cache = StealthCache(
            accountId: audit.account.userId,
            publicKey: _clientKey,
            location: _allProtocols,
            configuration: _activation,
            amneziaWg: api._amnezia.configuration,
            amneziaPublicKey: _amneziaKey,
            grant: api.grant,
          );
        final app = await initialize();
        await app.quickConnect();
        await pumpEventQueue();
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        expect(api.wireGuardAttachments, hasLength(1));
        expect(
          store.cache?.configuration.serverPublicKey,
          _activation.serverPublicKey,
        );

        // Nothing asks again by itself: the next preparation does.
        api.attachError = null;
        await app.refreshLocations();
        await pumpEventQueue();
        expect(api.wireGuardAttachments, hasLength(asksAgain ? 2 : 1));
        expect(
          store.cache?.configuration.serverPublicKey,
          asksAgain ? _renewedServerKey : _activation.serverPublicKey,
        );

        // Once answered, the question is closed.
        await app.refreshDevices();
        await app.prepareConnectionProfiles();
        expect(api.wireGuardAttachments, hasLength(asksAgain ? 2 : 1));
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
      },
    );
  }

  test(
    'AUDIT8516-110 a saved AmneziaWG profile follows its server',
    () async {
      final server = _MovedAmneziaApi()..advertiseAll = true;
      api = server;
      store.preference = 'amneziawg';
      bridge = _MovedAmneziaBridge(
        () => server._amnezia.configuration!.endpoint,
      )..amneziaAvailable = true;
      final app = await initialize();
      await app.prepareConnectionProfiles();
      final saved = store.cache!.amneziaWg!.endpoint;
      server.moved = true;
      await app.quickConnect();
      expect(bridge.sequence, [VpnProtocol.amneziaWg, VpnProtocol.amneziaWg]);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(store.cache?.amneziaWg?.endpoint, isNot(saved));
      expect(api.hasAmnezia, isTrue);
      expect(api.registrations, [audit.source.id]);
      expect(api.wireGuardAttachments, isEmpty);
    },
  );

  for (final preference in ['amneziawg', 'auto']) {
    Future<(AppController, _ReleaseApi)> prepared() async {
      final server = _ReleaseApi()..advertiseAll = true;
      api = server;
      store.preference = preference;
      bridge = _MovedAmneziaBridge(
        () => server._amnezia.configuration!.endpoint,
      )..amneziaAvailable = true;
      final app = await initialize();
      await app.prepareConnectionProfiles();
      expect(store.cache?.amneziaWg, isNotNull);
      return (app, server);
    }

    test(
      'AUDIT8516-146 annuler pendant le retrait oublie le profil AmneziaWG rendu ($preference)',
      () async {
        final (app, server) = await prepared();
        await app.selectLocation(audit.target);
        if (preference == 'amneziawg') {
          await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        }
        final gate = server.releaseGate = Completer<void>();
        final connecting = app.quickConnect();
        await pumpEventQueue();
        expect(server.releases, 1);
        final stopping = app.disconnectVpn();
        await pumpEventQueue();
        gate.complete();
        await Future.wait([connecting, stopping]);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(bridge.sequence, isEmpty);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(store.cache?.amneziaWg, isNull);
        expect(store.cache?.configuration, isNotNull);
        expect(bridge.amneziaResets, 1);

        await app.selectLocation(_allProtocols);
        if (preference == 'amneziawg') {
          await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        }
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.sequence, [
          if (preference == 'auto') VpnProtocol.wireGuard,
          VpnProtocol.amneziaWg,
        ]);
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        expect(server.hasAmnezia, isTrue);
      },
    );

    for (final (name, applied, reachable) in [
      ('retiré', true, true),
      ('conservé', false, true),
      ('API injoignable', false, false),
    ]) {
      test(
        'AUDIT8516-146 un retrait sans réponse est vérifié avant de réutiliser le profil ($name, $preference)',
        () async {
          final (app, server) = await prepared();
          await app.selectLocation(audit.target);
          await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
          server.loseAnswer = true;
          await app.quickConnect();
          expect(server.releases, 1);
          expect(
            app.errorMessage,
            'Le changement de serveur n’a pas pu être effectué.',
          );
          expect(store.cache?.amneziaWg, isNotNull);
          if (!applied) {
            server
              ..hasAmnezia = true
              ..moved = false;
          }

          await app.selectLocation(_allProtocols);
          await app.setProtocolPreference(
            preference == 'auto'
                ? VpnProtocolPreference.automatic
                : VpnProtocolPreference.amneziaWg,
          );
          await pumpEventQueue();
          bridge
            ..failDirect = true
            ..sequence.clear();
          server.offline = !reachable;
          await app.quickConnect();
          // The profile the server removed is never tried again.
          expect(
            bridge.sequence.where((step) => step == VpnProtocol.amneziaWg),
            hasLength(1),
          );
          expect(app.activeProtocol, VpnProtocol.amneziaWg);
          expect(
            server.amneziaAttachments,
            hasLength(applied ? greaterThan(1) : 1),
          );
        },
      );
    }
  }

  for (final (preference, sequence) in [
    ('wireguard', [VpnProtocol.wireGuard]),
    ('amneziawg', [VpnProtocol.amneziaWg]),
    ('auto', [VpnProtocol.wireGuard, VpnProtocol.amneziaWg]),
  ]) {
    test(
      'AUDIT8516-142 un abonnement terminé est nommé après l’échec d’un profil enregistré ($preference)',
      () async {
        api
          ..advertiseAll = true
          // Without Stealth, no later step asks the account.
          ..enabled = false;
        bridge.amneziaAvailable = true;
        store.preference = preference;
        final app = await initialize();
        await app.prepareConnectionProfiles();
        final saved = store.cache;
        expect(saved?.amneziaWg, isNotNull);
        // Témoin : le profil enregistré convient tant que l'accès existe.
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(api.subscriptionReads, 0);
        await app.disconnectVpn();

        api.access = _endedSubscription;
        bridge
          ..failDirect = true
          ..failAmnezia = true
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, sequence);
        expect(api.subscriptionReads, 1);
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.subscriptionRequired,
        );
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(bridge.protectionActive, isTrue);
        expect(app.isConnectionBusy, isFalse);
        // The profile is kept: it works again with the subscription.
        expect(store.cache?.configuration, saved?.configuration);
        expect(app.currentDeviceId, audit.device.deviceId);

        api.access = null;
        bridge
          ..failDirect = false
          ..failAmnezia = false;
        await app.retryConnection();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.deviceEnrollmentIssue, isNull);
      },
    );
  }

  testWidgets(
    'AUDIT8516-142 a silent account does not hold the failure back',
    (tester) async {
      seedCache();
      store.preference = 'wireguard';
      bridge.failDirect = true;
      final gate = Completer<void>();
      final app = AppController(
        api: api,
        wireguard: bridge,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      try {
        await app.initialize();
        api
          ..subscriptionGate = gate
          ..access = _endedSubscription;
        final connecting = app.quickConnect();
        await tester.pump(const Duration(seconds: 1));
        expect(app.isConnectionBusy, isTrue);
        await tester.pump(const Duration(seconds: 10));
        await connecting;
        expect(app.isConnectionBusy, isFalse);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(
          app.errorMessage,
          'Le serveur WireGuard n’a pas confirmé la connexion sécurisée.',
        );
        // The late answer no longer belongs to a connection.
        gate.complete();
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.isLoadingSubscription, isFalse);
      } finally {
        app.dispose();
      }
    },
  );

  // This PC's WireGuard key changed without a word, as when the native store
  // lost a value and created another pair. The first card was ignored.
  Future<(AppController, _KeyBoundApi)> withAnotherKey() async {
    final account = _KeyBoundApi();
    api = account;
    final keys = bridge = _KeyBridge();
    final app = await initialize();
    await app.prepareConnectionProfiles();
    expect(account.profileKey, _clientKey);
    keys.localKey = _newClientKey;
    await app.quickConnect();
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.localIdentityUnavailable,
    );
    expect(app.currentDeviceId, audit.device.deviceId);
    expect(bridge.sequence, isEmpty);
    return (app, account);
  }

  test(
    'AUDIT8516-144 une clé recréée garde le bouton qui débloque ce PC',
    () async {
      final (app, account) = await withAnotherKey();
      for (final attempt in ['bouton principal', 'Réessayer', 'relance']) {
        if (attempt == 'relance') {
          await app.disconnectVpn();
          await initialize();
        }
        attempt == 'Réessayer'
            ? await running!.retryConnection()
            : await running!.disconnectVpn();
        if (attempt != 'Réessayer') await running!.quickConnect();
        expect(
          running!.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.localIdentityUnavailable,
          reason: attempt,
        );
        expect(
          running!.deviceEnrollmentIssue?.message,
          'Cet appareil possède déjà un profil WireGuard associé à une autre clé.',
        );
        expect(running!.currentDeviceId, audit.device.deviceId);
        expect(account.revokedDevices, isEmpty);
      }
      // The action of that card retires the old device, then enrolls.
      await running!.retryAfterIdentityReset(replaceCurrentDevice: true);
      expect(account.revokedDevices, [audit.device.deviceId]);
      expect(running!.activeProtocol, VpnProtocol.wireGuard);
      expect(running!.deviceEnrollmentIssue, isNull);
      expect(account.profileKey, bridge.localKey);
    },
  );

  test(
    'AUDIT8516-144 un ancien appareil absent du compte est oublié, puis ce PC réinscrit',
    () async {
      final (app, account) = await withAnotherKey();
      final registrations = account.registrations.length;
      // Another client removed the old device in the meantime.
      account.removeDevice();
      await app.disconnectVpn();
      await app.quickConnect();
      expect(account.wireGuardAttachments, hasLength(1));
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(account.registrations, hasLength(registrations + 1));
      expect(account.profileKey, _newClientKey);
    },
  );

  for (final path in ['nouvelle identité demandée', 'clé retirée du compte']) {
    test(
      'AUDIT8516-144 annuler pendant la recréation oublie l’ancien appareil ($path)',
      () async {
        final account = _KeyBoundApi();
        api = account;
        final keys = bridge = _KeyBridge();
        final app = await initialize();
        await app.prepareConnectionProfiles();
        expect(store.deviceId, audit.device.deviceId);
        account.revokedKeys.add(_clientKey);
        final gate = keys.recreateGate = Completer<void>();
        if (path == 'clé retirée du compte') {
          await app.selectLocation(audit.target);
        }
        final connecting = path == 'clé retirée du compte'
            ? app.quickConnect()
            : app.retryAfterIdentityReset();
        await pumpEventQueue();
        expect(keys.recreations, 1);
        final stopping = app.disconnectVpn();
        await pumpEventQueue();
        gate.complete();
        await Future.wait([connecting, stopping]);
        expect(app.vpnStatus, VpnStatus.disconnected);
        // The new key belongs to no device yet.
        expect(app.currentDeviceId, isNull);
        expect(store.deviceId, isNull);

        final registrations = account.registrations.length;
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(account.registrations, hasLength(registrations + 1));
        expect(account.wireGuardAttachments, isEmpty);
      },
    );
  }

  for (final (stage, message) in [
    (
      'adapter_pending',
      'Windows prépare encore le composant réseau du VPN. Patientez quelques minutes, puis réessayez.',
    ),
    ('adapter_create', _everyProtocolFailed),
  ]) {
    for (final killSwitch in [true, false]) {
      test(
        'AUDIT8516-152 un PC tout juste inscrit nomme l’échec AmneziaWG ($stage, kill switch : $killSwitch)',
        () async {
          api.advertiseAll = true;
          bridge
            ..amneziaAvailable = true
            ..failDirect = true
            ..failures = 100
            ..amneziaFailure = PlatformException(
              code: 'tunnel_failure',
              details: {'stage': stage},
            );
          store
            ..preference = 'auto'
            ..killSwitchSetting = killSwitch
            // Only the connection the user asks for enrolls this PC.
            ..removedDeviceAccountValue = audit.account.userId;
          final app = await initialize();
          expect(api.registrations, isEmpty);
          await app.quickConnect();
          expect(api.registrations, [audit.source.id]);
          expect(bridge.sequence.take(2), [
            VpnProtocol.wireGuard,
            VpnProtocol.amneziaWg,
          ]);
          expect(bridge.sequence.skip(2).toSet(), {VpnProtocol.stealth});
          expect(app.activeProtocol, isNull);
          expect(app.errorMessage, message);
          expect(app.deviceEnrollmentIssue, isNull);
        },
      );
    }
  }

  const unavailable = 'Le mode furtif est indisponible.';
  const unverified =
      'La disponibilité du mode furtif n’a pas pu être vérifiée. Réessayez dans quelques instants.';

  for (final retry in ['« Connecter »', '« Réessayer »']) {
    test(
      'AUDIT8516-153 une disponibilité jamais lue est relue par $retry',
      () async {
        store.preference = 'stealth';
        api.getError = _busyService;
        final app = await initialize();
        expect(app.stealthAvailable, isFalse);
        final reads = api.availabilityReads;
        await app.quickConnect();
        expect(api.availabilityReads, reads + 1);
        expect(app.errorMessage, unverified);
        expect(bridge.sequence, isEmpty);

        api.getError = null;
        retry == '« Réessayer »'
            ? await app.retryConnection()
            : await app.quickConnect();
        expect(app.errorMessage, isNull);
        expect(app.activeProtocol, VpnProtocol.stealth);
      },
    );
  }

  test(
    'AUDIT8516-153 « Déconnecter » n’attend pas la réponse sur la disponibilité',
    () async {
      store.preference = 'stealth';
      api.getError = _busyService;
      final app = await initialize();
      final gate = api.availabilityGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.preparing);
      await app.disconnectVpn().timeout(const Duration(seconds: 2));
      await connecting.timeout(const Duration(seconds: 2));
      expect(app.vpnStatus, VpnStatus.disconnected);
      gate.complete();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(bridge.sequence, isEmpty);
    },
  );

  test(
    'AUDIT8516-153 a service that answered stays the one named',
    () async {
      store.preference = 'stealth';
      api.enabled = false;
      final app = await initialize();
      await app.quickConnect();
      expect(app.errorMessage, unavailable);
    },
  );

  testWidgets(
    'AUDIT8516-110 an automatic reconnection never enrolls a removed PC again',
    (tester) async {
      api.advertiseAll = true;
      store.preference = 'auto';
      bridge = _SelectiveBridge((_) => api.hasWireGuard);
      final app = AppController(
        api: api,
        wireguard: bridge,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      try {
        await app.initialize();
        await app.prepareConnectionProfiles();
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(api.registrations, [audit.source.id]);

        // Another client removes this PC, and its tunnel dies.
        api.hasWireGuard = false;
        bridge
          ..failures = 100
          ..connected = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.blocked);
        final attempts = bridge.sequence.length;
        for (final seconds in [3, 6, 12, 24, 48, 120]) {
          await tester.pump(Duration(seconds: seconds));
          await tester.pump();
        }
        expect(bridge.sequence.length, greaterThan(attempts));
        expect(api.registrations, [audit.source.id]);
        expect(app.currentDeviceId, isNull);
        expect(app.vpnStatus, VpnStatus.blocked);

        // Asked for by the user, the same connection enrolls it.
        await app.retryConnection();
        expect(api.registrations, [audit.source.id, audit.source.id]);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
      } finally {
        app.dispose();
      }
    },
  );

  for (final (preference, exit) in [
    ('auto', 'une déconnexion du compte'),
    ('auto', 'une session expirée'),
    ('amneziawg', 'une déconnexion du compte'),
  ]) {
    test(
      'AUDIT8516-111 changer de serveur reste possible après $exit ($preference)',
      () async {
        Future<AppController> prepared() async {
          api = _AccountApi()..advertiseAll = true;
          store = _AccountStore()..preference = preference;
          bridge = _AccountBridge()..amneziaAvailable = true;
          final app = await initialize();
          await app.prepareConnectionProfiles();
          expect(api.hasAmnezia, isTrue);
          expect(app.currentDeviceId, audit.device.deviceId);
          return app;
        }

        final protocol = preference == 'auto'
            ? VpnProtocol.wireGuard
            : VpnProtocol.amneziaWg;

        // Témoin : l'identifiant de l'appareil est encore connu, le profil
        // AmneziaWG est rendu et le changement de serveur aboutit.
        var app = await prepared();
        await app.selectLocation(_allProtocolsTarget);
        await app.quickConnect();
        expect(app.errorMessage, isNull);
        expect(app.activeProtocol, protocol);
        expect(app.tunnelLocationId, audit.target.id);
        expect(api.movedTo, audit.target.id);

        app = await prepared();
        final account = api as _AccountApi;
        if (exit == 'une session expirée') {
          account.sessionRefused = true;
          await app.refreshDevices();
          account.sessionRefused = false;
        } else {
          await app.signOut();
        }
        expect(app.profile, isNull);
        expect(store.signedIn, isFalse);
        expect(store.deviceId, isNull);
        expect(
          await app.signIn(email: audit.account.email, password: 'synthetic'),
          isTrue,
        );
        await pumpEventQueue();
        // Le PC occupe toujours sa place dans le compte.
        expect(app.devices.single.deviceId, audit.device.deviceId);
        await app.selectLocation(_allProtocolsTarget);
        final attempts = <Object?>[];
        for (var attempt = 0; attempt < 2; attempt++) {
          await app.quickConnect();
          attempts.add(
            app.activeProtocol ??
                app.deviceEnrollmentIssue?.message ??
                app.errorMessage,
          );
          if (app.activeProtocol != null) break;
          await app.disconnectVpn();
        }
        final observed = (app.activeProtocol, app.tunnelLocationId);
        final requested = [...api.registrations, ...account.amneziaRequests];

        // Témoin : revenir à l'ancien serveur suffit, la nouvelle session
        // et l'inscription sont donc valides.
        if (app.activeProtocol == null) {
          await app.selectLocation(_allProtocols);
          await app.quickConnect();
          expect(app.activeProtocol, protocol, reason: app.errorMessage);
          expect(app.tunnelLocationId, audit.source.id);
        }

        expect(
          observed,
          (protocol, audit.target.id),
          reason: 'essais : $attempts ; serveurs demandés : $requested',
        );
      },
    );
  }

  // This PC is signed in again without knowing its device, which an
  // AmneziaWG profile still holds on the source server.
  Future<(AppController, _AccountApi)> signedInAgain(String preference) async {
    final account = _AccountApi()
      ..advertiseAll = true
      ..hasWireGuard = true
      ..hasAmnezia = true
      ..phone = const VpnDevice(
        deviceId: 'phone-test',
        name: 'Phone',
        location: Location(
          id: 'elsewhere',
          city: 'Elsewhere',
          countryCode: 'DE',
          displayName: 'Elsewhere',
        ),
        createdAt: null,
        hasWireGuardProfile: true,
      );
    api = account;
    store = _AccountStore()..preference = preference;
    bridge = _AccountBridge()..amneziaAvailable = true;
    final app = await initialize();
    expect(app.currentDeviceId, isNull);
    expect(api.registrations, isEmpty);
    await app.selectLocation(_allProtocolsTarget);
    return (app, account);
  }

  test(
    'AUDIT8516-111 the lookup skips the servers of other devices',
    () async {
      final (app, account) = await signedInAgain('wireguard');
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.tunnelLocationId, audit.target.id);
      expect(app.currentDeviceId, audit.device.deviceId);
      expect(store.deviceId, audit.device.deviceId);
      expect(account.hasAmnezia, isFalse);
      expect(api.registrations, [
        audit.target.id,
        'elsewhere',
        audit.source.id,
        audit.target.id,
      ]);
    },
  );

  test(
    'AUDIT8516-111 OpenVPN finds this PC, then starts the server change',
    () async {
      final (app, account) = await signedInAgain('openvpn');
      await app.quickConnect();
      expect(app.currentDeviceId, audit.device.deviceId);
      expect(account.migrations, [audit.target.id]);
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.deviceEnrollmentIssue, isNull);
      expect(app.locationMigrationError, isNull);
      expect(app.locationMigrationMessage, isNotNull);
      expect(openVpn.importCalls, 0);
    },
  );

  for (final removed in ['profile', 'device']) {
    test(
      'AUDIT8516-145 un changement de serveur OpenVPN survit à un retrait concurrent ($removed)',
      () async {
        final account = _AccountApi()
          ..advertiseAll = true
          ..hasWireGuard = true
          ..hasAmnezia = true
          ..removedMeanwhile = removed;
        api = account;
        store = _AccountStore()
          ..preference = 'openvpn'
          ..deviceId = audit.device.deviceId;
        bridge = _AccountBridge()..amneziaAvailable = true;
        final app = await initialize();
        await app.quickConnect();
        expect(app.activeProtocol, VpnProtocol.openVpn);
        expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
        expect(
          await app.prepareLocationChange(_allProtocolsTarget),
          LocationChangePreparation.confirmationRequired,
        );
        await app.confirmPreparedLocationChange();
        expect(account.hasAmnezia, isFalse);
        if (removed == 'profile') {
          expect(account.migrations, [audit.target.id]);
          expect(app.locationMigrationError, isNull);
          expect(app.isLocationMigrationActive, isTrue);
          return;
        }
        // Nothing is left to move: the attempt ends in a named state, and
        // the kill switch still holds.
        expect(account.migrations, isEmpty);
        expect(app.currentDeviceId, isNull);
        expect(app.isLocationMigrationActive, isFalse);
        expect(app.isConnectionBusy, isFalse);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.locationMigrationMessage, isNull);
        expect(
          app.locationMigrationError,
          'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.',
        );
      },
    );
  }

  test(
    'AUDIT8516-145 OpenVPN enrolls again a PC removed just before the change',
    () async {
      final (app, account) = await signedInAgain('openvpn');
      account.removedMeanwhile = 'device';
      await app.quickConnect();
      expect(account.migrations, isEmpty);
      expect(account.registrations.last, audit.target.id);
      expect(app.activeProtocol, VpnProtocol.openVpn);
    },
  );

  for (final preference in ['wireguard', 'amneziawg', 'openvpn']) {
    test(
      'AUDIT8516-111 a PC that cannot be found names the way out ($preference)',
      () async {
        final (app, account) = await signedInAgain(preference);
        account.listUnavailable = true;
        await app.quickConnect();
        expect(app.activeProtocol, isNull);
        expect(app.currentDeviceId, isNull);
        expect(
          app.deviceEnrollmentIssue?.message,
          'Sélectionnez le serveur actuel de cet appareil.',
        );
        expect(
          [...api.registrations, ...account.amneziaRequests],
          [audit.target.id],
        );
        expect(app.isConnectionBusy, isFalse);
      },
    );
  }

  test('a failed cache replay retries the rotated grant once', () async {
    seedCache();
    bridge.failures = 5;
    api.grant = _grant(shortId: 'bead');
    final app = await initialize();
    await app.quickConnect();
    expect(api.requests, 1);
    expect(bridge.attempts, hasLength(6));
    expect(bridge.attempts.first['shortId'], 'cafe');
    expect(bridge.attempts.last['shortId'], 'bead');
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(bridge.connectCalls, 0);
  });

  test('AUDIT8516-283 another VPN that carries the route to the Stealth '
      'entries is named', () async {
    seedCache();
    bridge
      ..failures = 5
      ..stealthFailure = PlatformException(
        code: 'tunnel_handshake_timeout',
        details: const {'stage': 'other_vpn_active'},
      );
    final app = await initialize();
    await app.quickConnect();
    expect(bridge.attempts, hasLength(5));
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(app.errorMessage, contains('Un autre VPN semble actif'));

    // The next connection forgets it.
    await app.disconnectVpn();
    bridge
      ..failures = 5
      ..stealthFailure = PlatformException(code: 'tunnel_handshake_timeout');
    await app.quickConnect();
    expect(app.errorMessage, 'La connexion en mode furtif a échoué.');
  });

  test(
    'unchanged entries after a failed replay suppress early refresh',
    () async {
      seedCache();
      bridge.failures = 20;
      final app = await initialize();
      await app.quickConnect();
      expect(api.requests, 1);
      expect(bridge.attempts, hasLength(5));
      await app.refreshStealth();
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      await pumpEventQueue();
      expect(api.requests, 1);
      expect(bridge.connectCalls, 0);
    },
  );

  test('AUDIT8516-452 entries that failed, given again by the service, are '
      'asked for again at the next connection', () async {
    seedCache();
    bridge.failures = 10;
    final app = await initialize();
    await app.quickConnect();
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(api.requests, 1);

    // Replaced long before the date of their renewal.
    api.grant = _grant(shortId: 'bead');
    await app.disconnectVpn();
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
    expect(api.requests, 2);
    expect(bridge.attempts.last['shortId'], 'bead');
  });

  test(
    'cancelled handshake stops candidate iteration without refreshing',
    () async {
      seedCache();
      bridge
        ..failures = 1
        ..connectGate = Completer<void>();
      final app = await initialize();
      final connecting = app.quickConnect();
      await bridge.started.future.timeout(const Duration(seconds: 3));
      final stopping = app.disconnectVpn();
      bridge.connectGate!.complete();
      await Future.wait([connecting, stopping]);
      expect(api.requests, 0);
      expect(bridge.attempts, hasLength(1));
      expect(bridge.connectCalls, 0);
      expect(app.vpnStatus, VpnStatus.disconnected);
    },
  );

  test('AUDIT8516-107 WireGuard choisi reprend avec la configuration enregistrée après un redémarrage', () async {
    Future<AppController> restartWindows(String preference) async {
      api = _Api()..offline = true;
      store = _Store();
      bridge = _LostNativeCacheBridge()..protectionActive = true;
      seedCache();
      store.preference = preference;
      return initialize();
    }

    // Witness: in Automatic, the same situation recovers by itself with
    // the same saved configuration, without lifting the protection.
    var app = await restartWindows('auto');
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(bridge.connectCalls, 1);
    expect(bridge.disconnectCalls, 0);
    expect(api.registrations, isEmpty);

    app = await restartWindows('wireguard');
    expect(store.cache?.configuration, _activation);
    expect(bridge.disconnectCalls, 0);
    final observed = (app.vpnStatus, bridge.connectCalls);
    final details =
        'reprises natives : ${bridge.reconnectCalls} ; '
        'Réessayer proposé : ${app.canRetryConnection} ; '
        'message : ${app.errorMessage}';

    // Witness: once the protection is lifted, the same saved configuration
    // connects WireGuard without the API.
    if (app.vpnStatus != VpnStatus.connected) {
      await app.disconnectVpn();
      await app.quickConnect();
    }
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(bridge.connectCalls, 1);
    expect(api.registrations, isEmpty);
    expect(api.wireGuardAttachments, isEmpty);

    expect(observed, (VpnStatus.connected, 1), reason: details);
  });

  testWidgets(
    'AUDIT8516-107 les essais automatiques de WireGuard finissent par rétablir la connexion',
    (tester) async {
      api.offline = true;
      final native = bridge = _LostNativeCacheBridge()..protectionActive = true;
      seedCache();
      store.preference = 'wireguard';
      final app = AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      try {
        await app.initialize();
        for (final seconds in [3, 6, 12, 24, 48]) {
          await tester.pump(Duration(seconds: seconds));
          await tester.pump();
        }
        // Witness: the scheduled attempts did run, unless the first one was
        // enough.
        expect(
          native.reconnectCalls + native.connectCalls,
          app.vpnStatus == VpnStatus.connected ? greaterThan(0) : 6,
        );
        expect(
          (app.vpnStatus, native.connectCalls),
          (VpnStatus.connected, 1),
          reason:
              'reprises natives : ${native.reconnectCalls} ; '
              'message : ${app.errorMessage}',
        );
      } finally {
        app.dispose();
      }
    },
  );

  test('AUDIT8516-136 en Automatique, le serveur choisi pendant la reprise '
      'passe avant l’activation enregistrée', () async {
    seedCache();
    store.preference = 'auto';
    final app = await initialize();
    await app.quickConnect();
    expect(app.tunnelLocationId, audit.source.id);
    bridge
      ..connected = false
      ..protectionActive = true;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.vpnStatus, VpnStatus.blocked);
    await app.selectLocation(audit.target);
    // The first attempt comes after three seconds.
    await Future<void>.delayed(const Duration(milliseconds: 3500));
    await pumpEventQueue();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, audit.target.id);
    expect(api.registrations, [audit.target.id]);
  });

  test('AUDIT8516-279 in Automatic, a recovery that fails under the kill '
      'switch names the other VPN', () async {
    seedCache();
    store.preference = 'auto';
    final app = await initialize();
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.connected);
    bridge
      ..connected = false
      ..protectionActive = true;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.vpnStatus, VpnStatus.blocked);
    final failure = PlatformException(
      code: 'tunnel_handshake_timeout',
      details: const {'stage': 'other_vpn_active'},
    );
    bridge
      ..directFailure = failure
      ..amneziaFailure = failure
      ..stealthFailure = failure;
    final tried = bridge.sequence.length;
    // The first attempt comes after three seconds.
    await Future<void>.delayed(const Duration(milliseconds: 3500));
    await pumpEventQueue();
    expect(bridge.sequence.length, greaterThan(tried));
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(app.errorMessage, otherVpnActiveMessage);
  });

  for (final reached in [false, true]) {
    test('AUDIT8516-136 au lancement sous kill switch, la reprise vise le '
        'serveur demandé, pas celui que le service garde '
        '(${reached ? 'même serveur' : 'autre serveur'})', () async {
      // The last request, for this server, failed: the service still keeps
      // the one it reached before.
      api.offline = true;
      bridge.protectionActive = true;
      seedCache();
      store
        ..preference = 'wireguard'
        ..recent = [if (!reached) audit.target.id, audit.source.id];
      final app = await initialize();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.selectedLocation?.id, audit.source.id);
      expect(bridge.reconnectCalls, reached ? 1 : 0);
      expect(bridge.connectCalls, reached ? 0 : 1);
      if (!reached) expect(app.tunnelLocationId, audit.source.id);
      expect(bridge.disconnectCalls, 0);
    });
  }

  test('AUDIT8516-134 le mode furtif, qui partage la clé WireGuard, explique '
      'aussi un recul de l’horloge', () async {
    seedCache();
    final app = await initialize();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    await app.disconnectVpn();
    now = now.subtract(const Duration(hours: 1));
    bridge.failures = 20;
    await app.quickConnect();
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(app.errorMessage, startsWith('L’heure de ce PC a reculé'));
  });

  group('AUDIT8516-134 AmneziaWG and a clock set back', () {
    final explained = startsWith('L’heure de ce PC a reculé');

    setUp(() {
      api.advertiseAll = true;
      bridge = _SilentAmneziaBridge()..amneziaAvailable = true;
      store.preference = 'amneziawg';
    });

    Future<AppController> connected() async {
      final app = await initialize();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      return app;
    }

    test('a connection asked for says it', () async {
      final app = await connected();
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      await app.disconnectVpn();
      now = now.subtract(const Duration(hours: 1));
      bridge.failAmnezia = true;
      await app.quickConnect();
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.errorMessage, explained);
      // At the right time, the same silence has another cause.
      now = now.add(const Duration(hours: 1));
      await app.disconnectVpn();
      await app.quickConnect();
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.errorMessage, isNot(explained));
    });

    test('an automatic attempt under the kill switch says it', () async {
      final app = await connected();
      now = now.subtract(const Duration(hours: 1));
      bridge
        ..failAmnezia = true
        ..connected = false
        ..protectionActive = true;
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      expect(app.vpnStatus, VpnStatus.blocked);
      // The first attempt comes after three seconds.
      await Future<void>.delayed(const Duration(milliseconds: 3500));
      await pumpEventQueue();
      expect(bridge.reconnectCalls, 1);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, explained);
    });

    test('a new key has no past', () async {
      api = _ReleaseApi()..advertiseAll = true;
      final app = await connected();
      await app.disconnectVpn();
      // Another server: the profile is given back and the key replaced.
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      await app.selectLocation(audit.target);
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(bridge.amneziaResets, greaterThan(0));
      await app.disconnectVpn();
      await app.selectLocation(_allProtocols);
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      now = now.subtract(const Duration(hours: 1));
      bridge.failAmnezia = true;
      await app.quickConnect();
      expect(bridge.sequence, [
        VpnProtocol.amneziaWg,
        VpnProtocol.wireGuard,
        VpnProtocol.amneziaWg,
      ]);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.errorMessage, isNot(explained));
    });

    test('the clock of the WireGuard key says nothing about it', () async {
      store.preference = 'wireguard';
      final app = await connected();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      await app.disconnectVpn();
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      now = now.subtract(const Duration(hours: 1));
      bridge.failAmnezia = true;
      await app.quickConnect();
      expect(bridge.sequence.last, VpnProtocol.amneziaWg);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.errorMessage, isNot(explained));
    });
  });

  testWidgets('AUDIT8516-129 un kill switch AmneziaWG retrouvé à la deuxième '
      'lecture est repris comme tel', (tester) async {
    api.offline = true;
    final native = bridge = _StartingServiceBridge()
      ..amneziaAvailable = true
      ..protectionActive = true
      ..retained = VpnProtocol.amneziaWg;
    store.preference = 'amneziawg';
    final app = AppController(
      api: api,
      wireguard: native,
      store: store,
      window: window,
      openVpn: openVpn,
      updates: _NoUpdates(),
      now: () => now,
    );
    await app.initialize();
    expect(app.runtimeVerificationPending, isTrue);
    native.starting = false;
    await tester.pump(const Duration(milliseconds: 250));
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.blocked);
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(native.amneziaPreparations, 1);
    expect(native.prepareCalls, 0);
    app.dispose();
  });

  for (final (preference, expected) in [
    ('stealth', VpnProtocol.stealth),
    ('auto', VpnProtocol.wireGuard),
    ('wireguard', VpnProtocol.wireGuard),
  ]) {
    testWidgets('AUDIT8516-130 connexion au lancement ($preference) avec '
        'l’accès enregistré quand le service démarre en retard et que l’API '
        'est bloquée', (tester) async {
      for (final late in [false, true]) {
        api = _Api()..offline = true;
        store = _Store();
        seedCache();
        store
          ..preference = preference
          ..autoConnect = true;
        final native = bridge = _StartingServiceBridge()..starting = late;
        final app = AppController(
          api: api,
          wireguard: native,
          store: store,
          window: window,
          openVpn: openVpn,
          updates: _NoUpdates(),
          now: () => now,
        );
        await app.initialize();
        if (late) {
          expect(app.runtimeVerificationPending, isTrue);
          expect(native.sequence, isEmpty);
          native.starting = false;
          await tester.pump(const Duration(milliseconds: 250));
          await tester.pump();
        }
        expect(app.vpnStatus, VpnStatus.connected, reason: 'tardif : $late');
        expect(app.activeProtocol, expected);
        expect(native.sequence, [expected]);
        expect(app.tunnelLocationId, audit.source.id);
        expect(api.registrations, isEmpty);
        // The launch request is served once.
        await app.disconnectVpn();
        await tester.pump(const Duration(minutes: 6));
        expect(native.sequence, [expected]);
        expect(app.vpnStatus, VpnStatus.disconnected);
        app.dispose();
      }
    });
  }

  for (final preference in ['stealth', 'auto', 'wireguard']) {
    for (final killSwitch in [false, true]) {
      testWidgets('AUDIT8516-132 connecté avec l’accès enregistré, compte pas '
          'encore vérifié : une coupure est reprise ($preference, kill switch '
          '$killSwitch)', (tester) async {
        api.offline = true;
        seedCache();
        store
          ..preference = preference
          ..killSwitchSetting = killSwitch
          ..autoConnect = true;
        final native = bridge = _StartingServiceBridge()
          ..starting = false
          ..appliedKillSwitch = killSwitch;
        final app = AppController(
          api: api,
          wireguard: native,
          store: store,
          window: window,
          openVpn: openVpn,
          updates: _NoUpdates(),
          now: () => now,
        );
        await app.initialize();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.profile, isNull);
        expect(app.savedSessionVerificationPending, isTrue);
        final protocol = app.activeProtocol;

        native
          ..connected = false
          ..protectionActive = killSwitch;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        await tester.pump(const Duration(seconds: 3));
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, protocol);
        expect(api.registrations, isEmpty);
        expect(native.disconnectCalls, 0);
        app.dispose();
      });
    }
  }

  group('AUDIT8516-370 connexion au démarrage sans réseau', () {
    late _LateNetworkBridge native;

    AppController prepare(
      String preference, {
      required bool killSwitch,
      bool automaticReconnect = true,
    }) {
      api = _Api()..offline = true;
      store = _Store();
      seedCache();
      store
        ..preference = preference
        ..killSwitchSetting = killSwitch
        ..automaticReconnectSetting = automaticReconnect
        ..autoConnect = true;
      bridge = native = _LateNetworkBridge()..appliedKillSwitch = killSwitch;
      return AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
    }

    Future<AppController> launch(
      String preference, {
      required bool killSwitch,
      bool automaticReconnect = true,
    }) async {
      final app = prepare(
        preference,
        killSwitch: killSwitch,
        automaticReconnect: automaticReconnect,
      );
      await app.initialize();
      expect(app.profile, isNull);
      expect(app.savedSessionVerificationPending, isTrue);
      expect(native.sequence, isNotEmpty);
      expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
      return app;
    }

    Future<void> elapse(WidgetTester tester, Duration duration) async {
      for (var second = 0; second < duration.inSeconds; second++) {
        now = now.add(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      await tester.pump();
    }

    void networkBack() {
      api.offline = false;
      native.online = true;
    }

    for (final preference in ['wireguard', 'auto', 'stealth']) {
      for (final killSwitch in [false, true]) {
        testWidgets('elle est reprise au retour du réseau ($preference, kill '
            'switch $killSwitch)', (tester) async {
          final app = await launch(preference, killSwitch: killSwitch);
          // A phone shares its connection minutes later.
          await elapse(tester, const Duration(minutes: 5));
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(app.requiresExplicitDisconnect, killSwitch);

          networkBack();
          await window.listener!(WindowsConnectivityEvent.networkAvailable);
          await elapse(tester, const Duration(seconds: 10));
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.tunnelLocationId, audit.source.id);
          expect(app.errorMessage, isNull);
          expect(native.disconnectCalls, 0);
          app.dispose();
        });
      }
    }

    testWidgets('sous blocage, elle est reprise même sans signal de Windows', (
      tester,
    ) async {
      final app = await launch('wireguard', killSwitch: true);
      await elapse(tester, const Duration(minutes: 5));
      expect(app.vpnStatus, VpnStatus.blocked);
      networkBack();
      await elapse(tester, const Duration(seconds: 95));
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(native.disconnectCalls, 0);
      app.dispose();
    });

    testWidgets('sous blocage, « Déconnecter » entre deux essais arrête la '
        'reprise', (tester) async {
      final app = await launch('wireguard', killSwitch: true);
      await elapse(tester, const Duration(seconds: 4));
      await app.disconnectVpn();
      expect(app.vpnStatus, VpnStatus.disconnected);
      final attempts = native.sequence.length;
      networkBack();
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      await elapse(tester, const Duration(minutes: 3));
      expect(native.sequence, hasLength(attempts));
      expect(app.vpnStatus, VpnStatus.disconnected);
      app.dispose();
    });

    for (final killSwitch in [false, true]) {
      testWidgets('rien ne repart après « Déconnecter » pendant l’essai (kill '
          'switch $killSwitch)', (tester) async {
        final app = prepare('wireguard', killSwitch: killSwitch);
        native.cancelled = Completer<void>();
        final started = app.initialize();
        for (var tick = 0; tick < 20 && native.sequence.isEmpty; tick++) {
          await tester.pump(const Duration(milliseconds: 100));
        }
        expect(native.sequence, [VpnProtocol.wireGuard]);
        await app.disconnectVpn();
        await started;
        expect(app.vpnStatus, VpnStatus.disconnected);
        final attempts = native.sequence.length;
        networkBack();
        await window.listener!(WindowsConnectivityEvent.networkAvailable);
        await elapse(tester, const Duration(minutes: 3));
        expect(native.sequence, hasLength(attempts));
        expect(native.reconnectCalls, 0);
        expect(app.vpnStatus, VpnStatus.disconnected);
        app.dispose();
      });

      testWidgets('elle reste le seul essai quand la reconnexion automatique '
          'est désactivée (kill switch $killSwitch)', (tester) async {
        final app = await launch(
          'wireguard',
          killSwitch: killSwitch,
          automaticReconnect: false,
        );
        final attempts = native.sequence.length;
        networkBack();
        await window.listener!(WindowsConnectivityEvent.networkAvailable);
        await elapse(tester, const Duration(minutes: 3));
        expect(native.sequence, hasLength(attempts));
        expect(native.reconnectCalls, 0);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(app.requiresExplicitDisconnect, killSwitch);
        if (killSwitch) expect(app.canRetryConnection, isTrue);
        app.dispose();
      });
    }
  });

  group('AUDIT8516-383 a window opened under a kill switch, whose saved '
      'activation no server answers,', () {
    late _ConfinedBridge native;
    late _ConfinedApi server;

    void restartWindows(
      String preference, {
      required bool launch,
      bool automaticReconnect = true,
    }) {
      store = _Store();
      bridge = native = _ConfinedBridge()..failures = 1000;
      api = server = _ConfinedApi(native)
        ..advertiseAll = true
        ..hasWireGuard = true;
      native.accepts = (_) => false;
      seedCache();
      store
        ..preference = preference
        ..automaticReconnectSetting = automaticReconnect
        ..autoConnect = launch;
    }

    Future<AppController> connect({required bool launch}) async {
      final app = await initialize();
      if (!launch) {
        // The attempts nobody asked for send nothing.
        expect(server.calls, 0);
        expect(app.offersRetryWhileBlocked, isTrue);
        await app.retryConnection();
        await pumpEventQueue();
      }
      expect(native.disconnectCalls, 0);
      expect(native.protectionActive, isTrue);
      return app;
    }

    for (final preference in ['wireguard', 'auto']) {
      for (final launch in [true, false]) {
        final by = launch ? 'the launch connection' : 'Retry';
        test('reads the new key of the server ($preference, $by)', () async {
          restartWindows(preference, launch: launch);
          server.keyChanged = true;
          native.accepts = (configuration) =>
              configuration.serverPublicKey == _renewedServerKey;
          final app = await connect(launch: launch);
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.activeProtocol, VpnProtocol.wireGuard);
          expect(app.profile, isNotNull);
          expect(api.registrations, isEmpty);
          expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
        });

        test('names an ended subscription ($preference, $by)', () async {
          restartWindows(preference, launch: launch);
          api.access = _endedSubscription;
          final app = await connect(launch: launch);
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(
            app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.subscriptionRequired,
            reason: app.errorMessage,
          );
          // The card has the reason: no server nor network is blamed.
          expect(
            app.errorMessage,
            endsWith('Le kill switch bloque toujours le trafic réseau.'),
          );
          expect(api.wireGuardAttachments, isEmpty);
          expect(store.cache, isNotNull);
        });

        test('learns that this PC was removed ($preference, $by)', () async {
          restartWindows(preference, launch: launch);
          api.hasWireGuard = false;
          native.accepts = (_) => api.hasWireGuard;
          final app = await connect(launch: launch);
          if (launch) {
            // Only the person may add it again.
            expect(app.vpnStatus, VpnStatus.blocked);
            expect(
              app.deviceEnrollmentIssue?.kind,
              DeviceEnrollmentIssueKind.deviceRemoved,
              reason: app.errorMessage,
            );
            expect(api.registrations, isEmpty);
          } else {
            expect(
              app.vpnStatus,
              VpnStatus.connected,
              reason: app.errorMessage,
            );
            expect(api.registrations, [audit.source.id]);
          }
        });

        test('says that the session expired ($preference, $by)', () async {
          restartWindows(preference, launch: launch);
          server.sessionRefused = true;
          final app = await connect(launch: launch);
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(
            app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.sessionExpired,
            reason: app.errorMessage,
          );
          expect(app.sessionExpiredWhileBlocked, isTrue);
          expect(app.takeResumeConnectionAfterSignIn(), !launch);
          expect(api.meCalls, 1);
        });

        test('keeps it when the API does not answer ($preference, '
            '$by)', () async {
          restartWindows(preference, launch: launch);
          api.offline = true;
          final app = await connect(launch: launch);
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(app.savedSessionVerificationPending, isTrue);
          expect(store.cache?.configuration, _activation);
          expect(app.offersRetryWhileBlocked, isTrue);
          // The server answers again: no API is needed.
          native.accepts = (_) => true;
          await app.retryConnection();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(api.registrations, isEmpty);
          expect(api.wireGuardAttachments, isEmpty);
          expect(native.disconnectCalls, 0);
        });
      }
    }

    test('reads the new address of the server (AmneziaWG, Retry)', () async {
      restartWindows('amneziawg', launch: false);
      native
        ..amneziaAvailable = true
        ..retained = VpnProtocol.amneziaWg;
      server.hasAmnezia = true;
      store.cache = StealthCache(
        accountId: audit.account.userId,
        publicKey: _clientKey,
        location: _allProtocols,
        configuration: _activation,
        amneziaWg: server._amnezia.configuration,
        amneziaPublicKey: _amneziaKey,
        grant: api.grant,
      );
      server.amneziaMoved = true;
      native.amneziaEndpoint = server._amnezia.configuration!.endpoint;
      final app = await connect(launch: false);
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.profile, isNotNull);
      expect(api.registrations, isEmpty);
      expect(store.cache?.amneziaWg?.endpoint, native.amneziaEndpoint);
    });

    test('reads the new key when the service itself kept the old one (the '
        'launch connection)', () async {
      restartWindows('wireguard', launch: true);
      server.keyChanged = true;
      native
        ..keepsCache = true
        ..accepts = (configuration) =>
            configuration.serverPublicKey == _renewedServerKey;
      final app = await connect(launch: true);
      expect(native.reconnectCalls, 1);
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.profile, isNotNull);
      expect(api.registrations, isEmpty);
      expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
    });

    test('names an ended subscription when the service itself kept the '
        'configuration (the launch connection)', () async {
      restartWindows('wireguard', launch: true);
      api.access = _endedSubscription;
      native.keepsCache = true;
      final app = await connect(launch: true);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.subscriptionRequired,
        reason: app.errorMessage,
      );
    });

    for (final expired in [false, true]) {
      test('reads the account after the first attempt already, when the window '
          'opened without the API (expired session: $expired)', () async {
        restartWindows('wireguard', launch: false, automaticReconnect: false);
        native.protectionActive = false;
        server
          ..offline = true
          ..keyChanged = true
          ..sessionRefused = expired;
        native.accepts = (configuration) =>
            configuration.serverPublicKey == _renewedServerKey;
        final app = await initialize();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.savedSessionVerificationPending, isTrue);
        server.offline = false;
        // The connection itself prepares the block of the kill switch.
        await app.quickConnect();
        await pumpEventQueue();
        expect(
          app.vpnStatus,
          expired ? VpnStatus.blocked : VpnStatus.connected,
          reason: app.errorMessage,
        );
        expect(
          app.deviceEnrollmentIssue?.kind,
          expired ? DeviceEnrollmentIssueKind.sessionExpired : isNull,
        );
        expect(app.sessionExpiredWhileBlocked, expired);
        expect(native.disconnectCalls, 0);
      });
    }

    for (final killSwitch in [true, false]) {
      testWidgets('reads the new key when the service keeps the old one after '
          'a lost tunnel (kill switch $killSwitch)', (tester) async {
        restartWindows('wireguard', launch: false);
        store.killSwitchSetting = killSwitch;
        native
          ..protectionActive = false
          ..appliedKillSwitch = killSwitch
          ..keepsCache = true
          ..accepts = (_) => true;
        final app = AppController(
          api: api,
          wireguard: native,
          store: store,
          window: window,
          openVpn: openVpn,
          updates: _NoUpdates(),
          now: () => now,
        );
        await app.initialize();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        server.keyChanged = true;
        native
          ..accepts = ((configuration) =>
              configuration.serverPublicKey == _renewedServerKey)
          ..connected = false
          ..protectionActive = killSwitch
          ..admitsWindow = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        await tester.pump(const Duration(seconds: 3));
        await tester.pump();
        expect(native.reconnectCalls, 1);
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
        expect(native.disconnectCalls, 0);
        app.dispose();
      });
    }

    testWidgets('does not go back to what the service kept once the new key '
        'is known, although its first connection failed', (tester) async {
      restartWindows('wireguard', launch: true);
      server.keyChanged = true;
      // The network is cut again just as the new key was read.
      native
        ..keepsCache = true
        ..accepts = (_) => false;
      final app = AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(store.cache?.configuration.serverPublicKey, _renewedServerKey);
      final replays = native.reconnectCalls;
      native.accepts = (configuration) =>
          configuration.serverPublicKey == _renewedServerKey;
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(native.reconnectCalls, replays);
      expect(native.disconnectCalls, 0);
      app.dispose();
    });

    test('waits for the server change it finds on the way', () async {
      restartWindows('wireguard', launch: false);
      final saved = store.cache;
      store = _MovingStore()
        ..deviceId = audit.device.deviceId
        ..cache = saved;
      server.change = LocationMigration(
        migrationId: 'synthetic-migration',
        deviceId: audit.device.deviceId,
        sourceLocationId: audit.source.id,
        targetLocationId: audit.target.id,
        status: LocationMigrationStatus.draining,
        retryAfterSeconds: 30,
      );
      final app = await connect(launch: false);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.isWaitingForLocationChange, isTrue);
      expect(api.wireGuardAttachments, isEmpty);
      expect(api.registrations, isEmpty);
    });

    testWidgets('waits ten seconds at most for a silent API', (tester) async {
      restartWindows('wireguard', launch: false);
      server.accountGate = Completer<void>();
      final app = AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      await app.initialize();
      final retry = app.retryConnection();
      await tester.pump(const Duration(seconds: 9));
      expect(api.meCalls, 1);
      expect(app.isConnectionBusy, isTrue);
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
      await retry;
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(store.cache?.configuration, _activation);
      expect(native.disconnectCalls, 0);

      // The answer comes late: the next attempt uses it.
      server
        ..keyChanged = true
        ..accountGate!.complete();
      native.accepts = (configuration) =>
          configuration.serverPublicKey == _renewedServerKey;
      await tester.pump();
      expect(app.profile, isNotNull);
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(api.meCalls, 1);
      expect(native.disconnectCalls, 0);
      app.dispose();
    });

    for (final signedOut in [false, true]) {
      testWidgets('says that the session expired when that answer comes after '
          'the attempt (${signedOut ? 'signed out meanwhile' : 'idle'})', (
        tester,
      ) async {
        restartWindows('wireguard', launch: false, automaticReconnect: false);
        server
          ..sessionRefused = true
          ..accountGate = Completer<void>();
        final app = AppController(
          api: api,
          wireguard: native,
          store: store,
          window: window,
          openVpn: openVpn,
          updates: _NoUpdates(),
          now: () => now,
        );
        await app.initialize();
        final retry = app.retryConnection();
        await tester.pump(const Duration(seconds: 10));
        await tester.pump();
        await retry;
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.deviceEnrollmentIssue, isNull);
        if (signedOut) {
          await app.signOut();
          expect(app.vpnStatus, VpnStatus.disconnected);
        }
        server.accountGate!.complete();
        await tester.pump();
        await tester.pump();
        expect(
          app.deviceEnrollmentIssue?.kind,
          signedOut ? isNull : DeviceEnrollmentIssueKind.sessionExpired,
        );
        if (!signedOut) {
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.requiresExplicitDisconnect, isTrue);
          await app.disconnectVpn();
        }
        expect(app.vpnStatus, VpnStatus.disconnected);
        app.dispose();
      });
    }

    testWidgets('reads the account once, whatever the number of attempts', (
      tester,
    ) async {
      restartWindows('wireguard', launch: true);
      final app = AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      await app.initialize();
      for (var second = 0; second < 360; second++) {
        now = now.add(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(api.meCalls, 1);
      expect(
        api.wireGuardAttachments.length,
        lessThanOrEqualTo(native.sequence.length),
      );
      expect(native.disconnectCalls, 0);
      app.dispose();
    });
  });

  group('AUDIT8516-440 a window opened while the API was down, without a kill '
      'switch, whose saved activation no server answers,', () {
    late _ConfinedBridge native;
    late _ConfinedApi server;

    Future<AppController> open(String preference) async {
      store = _Store();
      bridge = native = _ConfinedBridge()
        ..protectionActive = false
        ..amneziaAvailable = true
        ..failures = 1000
        ..accepts = (_) => false;
      api = server = _ConfinedApi(native)
        ..offline = true
        ..advertiseAll = true
        ..hasWireGuard = true
        ..hasAmnezia = preference == 'amneziawg';
      store
        ..deviceId = audit.device.deviceId
        ..preference = preference
        ..killSwitchSetting = false
        ..automaticReconnectSetting = false
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
          amneziaWg: server._amnezia.configuration,
          amneziaPublicKey: _amneziaKey,
          grant: api.grant,
        );
      final app = await initialize();
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.canResumeOffline, isTrue);
      server.offline = false;
      return app;
    }

    for (final preference in ['wireguard', 'amneziawg', 'auto', 'stealth']) {
      test('Connect names an ended subscription ($preference)', () async {
        final app = await open(preference);
        api.access = _endedSubscription;
        // The automatic check may already have asked, on a loaded computer.
        final asked = api.meCalls;
        await app.quickConnect();
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.subscriptionRequired,
          reason: app.errorMessage,
        );
        expect(app.vpnStatus, VpnStatus.error);
        // Once more, after the failure.
        expect(api.meCalls, asked + 1);
        expect(store.cache, isNotNull);
      });

      test('Connect says that the session is over ($preference)', () async {
        final app = await open(preference);
        server.sessionRefused = true;
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.error);
        expect(
          app.errorMessage,
          'Connectez-vous à votre compte avant de vous connecter.',
        );
        expect(app.savedSessionVerificationPending, isFalse);
        expect(app.canResumeOffline, isFalse);
        await app.quickConnect();
        expect(app.takeSignInPrompt(), isTrue);
      });

      test('Connect keeps the activation while the API is still down '
          '($preference)', () async {
        final app = await open(preference);
        server.offline = true;
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.error);
        expect(app.savedSessionVerificationPending, isTrue);
        expect(app.canResumeOffline, isTrue);
        expect(store.cache?.configuration, _activation);
      });
    }

    for (final preference in ['wireguard', 'auto', 'stealth']) {
      test('Connect adds back a PC removed meanwhile ($preference)', () async {
        final app = await open(preference);
        api
          ..hasWireGuard = false
          ..hasAmnezia = false;
        native
          ..accepts = ((_) => api.hasWireGuard)
          ..failures = api.grant.attempts.length;
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(app.profile, isNotNull);
        expect(api.registrations, [audit.source.id]);
      });
    }

    test('Connect gets other Stealth entries', () async {
      final app = await open('stealth');
      api.grant = _grant(shortId: 'beef');
      native.failures = api.grant.attempts.length;
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.requests, 1);
      expect(native.attempts.last.toString(), contains('beef'));
      expect(api.registrations, isEmpty);
    });
  });

  group('a launch connection that starts before the network', () {
    late _ConfinedBridge native;
    late _ConfinedApi server;

    /// Opens the window without any network. A kill switch blocks already when
    /// Windows restarted during a connection ([blocked]).
    Future<AppController> launch(
      String preference, {
      required bool blocked,
      bool stealthExpired = false,
    }) async {
      store = _Store();
      bridge = native = _ConfinedBridge()
        ..protectionActive = blocked
        ..failures = 1000
        ..accepts = (_) => false;
      api = server = _ConfinedApi(native)
        ..offline = true
        ..advertiseAll = !stealthExpired
        ..hasWireGuard = true;
      seedCache();
      if (stealthExpired) {
        store.cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: audit.source,
          configuration: _activation,
          grant: _grant(
            refreshAfter: '2029-12-01T00:00:00Z',
            validUntil: '2029-12-13T00:00:00Z',
          ),
        );
      }
      store
        ..preference = preference
        ..autoConnect = true;
      final app = AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.savedSessionVerificationPending, isTrue);
      return app;
    }

    Future<void> elapse(WidgetTester tester, Duration duration) async {
      for (var second = 0; second < duration.inSeconds; second++) {
        now = now.add(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      await tester.pump();
    }

    /// The server answers the activation of this PC again, or the new one
    /// once its key changed.
    void networkBack(String change) {
      server
        ..offline = false
        ..keyChanged = change == 'key'
        ..sessionRefused = change == 'session';
      if (change == 'subscription') api.access = _endedSubscription;
      if (change == 'device') api.hasWireGuard = false;
      if (change == 'none') native.failures = 0;
      native.accepts = (configuration) =>
          change == 'none' ||
          change == 'key' && configuration.serverPublicKey == _renewedServerKey;
    }

    for (final preference in ['wireguard', 'auto']) {
      for (final (change, issue) in [
        ('key', null),
        ('subscription', DeviceEnrollmentIssueKind.subscriptionRequired),
        ('device', DeviceEnrollmentIssueKind.deviceRemoved),
        ('session', DeviceEnrollmentIssueKind.sessionExpired),
      ]) {
        testWidgets('AUDIT8516-389 reads the account once the API answers, '
            'although it prepared the block itself ($preference, $change)', (
          tester,
        ) async {
          final app = await launch(preference, blocked: false);
          await elapse(tester, const Duration(minutes: 2));
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.deviceEnrollmentIssue, isNull);
          networkBack(change);
          await elapse(tester, const Duration(seconds: 95));
          expect(
            app.vpnStatus,
            issue == null ? VpnStatus.connected : VpnStatus.blocked,
            reason: app.errorMessage,
          );
          expect(app.deviceEnrollmentIssue?.kind, issue);
          expect(api.registrations, isEmpty);
          expect(native.disconnectCalls, 0);
          expect(native.protectionActive, isTrue);
          app.dispose();
        });
      }
    }

    testWidgets('AUDIT8516-389 asks the account nothing more once the option '
        'is turned off', (tester) async {
      final app = await launch('wireguard', blocked: false);
      await app.setAutoConnectOnLaunch(false);
      final asked = api.meCalls;
      networkBack('key');
      await elapse(tester, const Duration(minutes: 3));
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(api.meCalls, asked);
      expect(native.disconnectCalls, 0);
      app.dispose();
    });

    for (final (preference, change) in [
      ('wireguard', 'key'),
      ('auto', 'key'),
      ('stealth', 'none'),
    ]) {
      for (final blocked in [true, if (change == 'key') false]) {
        testWidgets('AUDIT8516-390 still connects by itself after a Retry that '
            'came too early ($preference, blocked at launch: $blocked)', (
          tester,
        ) async {
          final app = await launch(
            preference,
            blocked: blocked,
            stealthExpired: preference == 'stealth',
          );
          await app.retryConnection();
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(app.savedSessionVerificationPending, isTrue);
          await elapse(tester, const Duration(minutes: 2));
          networkBack(change);
          await elapse(tester, const Duration(seconds: 95));
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.profile, isNotNull);
          expect(api.registrations, isEmpty);
          expect(native.disconnectCalls, 0);
          app.dispose();
        });
      }
    }

    testWidgets('AUDIT8516-390 connects no more after a Retry, then '
        '« Déconnecter »', (tester) async {
      final app = await launch('wireguard', blocked: true);
      await app.retryConnection();
      await app.disconnectVpn();
      expect(app.vpnStatus, VpnStatus.disconnected);
      final attempts = native.sequence.length;
      networkBack('none');
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      await elapse(tester, const Duration(minutes: 3));
      expect(native.sequence, hasLength(attempts));
      expect(app.vpnStatus, VpnStatus.disconnected);
      app.dispose();
    });

    testWidgets('AUDIT8516-390 asks the account nothing after a Retry when the '
        'option is turned off meanwhile', (tester) async {
      final app = await launch('wireguard', blocked: true);
      final answer = native.answerGate = Completer<void>();
      final retry = app.retryConnection();
      await tester.pump();
      expect(app.isConnectionBusy, isTrue);
      await app.setAutoConnectOnLaunch(false);
      answer.complete();
      await retry;
      final asked = api.meCalls;
      networkBack('key');
      await elapse(tester, const Duration(minutes: 3));
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(api.meCalls, asked);
      app.dispose();
    });
  });

  group('AUDIT8516-384 Stealth chosen by hand, whose saved entries expired '
      'while Windows was off,', () {
    late _ConfinedBridge native;
    late _ConfinedApi server;

    Future<AppController> restartWindows({
      required bool launch,
      required bool automaticReconnect,
      bool offline = false,
    }) async {
      bridge = native = _ConfinedBridge();
      api = server = _ConfinedApi(native)..offline = offline;
      store = _Store()
        ..preference = 'stealth'
        ..deviceId = audit.device.deviceId
        ..automaticReconnectSetting = automaticReconnect
        ..autoConnect = launch
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: audit.source,
          configuration: _activation,
          grant: _grant(
            refreshAfter: '2029-12-01T00:00:00Z',
            validUntil: '2029-12-13T00:00:00Z',
          ),
        );
      final app = await initialize();
      expect(native.disconnectCalls, 0);
      expect(native.protectionActive, isTrue);
      return app;
    }

    for (final automaticReconnect in [false, true]) {
      test('connects at launch under the kill switch (automatic reconnection '
          '$automaticReconnect)', () async {
        final app = await restartWindows(
          launch: true,
          automaticReconnect: automaticReconnect,
        );
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(app.activeProtocol, VpnProtocol.stealth);
        expect(app.tunnelLocationId, audit.source.id);
        expect(app.profile, isNotNull);
        expect(app.errorMessage, isNull);
        expect(api.requests, greaterThan(0));
        expect(native.sequence, [VpnProtocol.stealth]);
        expect(native.disconnectCalls, 0);
      });

      test('sends nothing when the launch asks for no connection (automatic '
          'reconnection $automaticReconnect)', () async {
        final app = await restartWindows(
          launch: false,
          automaticReconnect: automaticReconnect,
        );
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(native.prepareCalls, 0);
        expect(server.calls, 0);
        expect(app.offersRetryWhileBlocked, isTrue);
      });
    }

    test('stays blocked, with a retry, when the API is unreachable', () async {
      final app = await restartWindows(
        launch: true,
        automaticReconnect: false,
        offline: true,
      );
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.offersRetryWhileBlocked, isTrue);
      expect(native.sequence, isEmpty);
      server.offline = false;
      await app.retryConnection();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(native.disconnectCalls, 0);
    });
  });

  group('after a tunnel is lost,', () {
    late _ResumingBridge native;
    late _ListedApi server;
    late AppController app;

    Future<void> open(
      WidgetTester tester,
      String preference, {
      required bool killSwitch,
      bool launch = false,
      int listFailures = 0,
      PlatformException? failure,
    }) async {
      bridge = native = _ResumingBridge()
        ..amneziaAvailable = true
        ..protectionActive = launch && killSwitch
        ..stealthFailure = failure
        ..appliedKillSwitch = killSwitch;
      api = server = _ListedApi(native)..listFailures = listFailures;
      native
        ..amneziaEndpoint = server._amnezia.configuration!.endpoint
        ..accepts = ((_) => server.hasWireGuard)
        ..relays = (() => server.hasWireGuard);
      store = _Store()
        ..deviceId = audit.device.deviceId
        ..preference = preference
        ..killSwitchSetting = killSwitch
        ..autoConnect = launch
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
          amneziaWg: server._amnezia.configuration,
          amneziaPublicKey: _amneziaKey,
          grant: api.grant,
        );
      app = AppController(
        api: api,
        wireguard: native,
        store: store,
        window: window,
        openVpn: openVpn,
        updates: _NoUpdates(),
        now: () => now,
      );
      await app.initialize();
      await tester.pump();
      if (launch) return;
      await app.quickConnect();
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      native.disconnectCalls = 0;
    }

    Future<void> lose(WidgetTester tester) async {
      native
        ..connected = false
        ..protectionActive = native.appliedKillSwitch
        ..admitsWindow = false;
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      await tester.pump();
      expect(app.vpnStatus, isNot(VpnStatus.connected));
    }

    Future<void> elapse(WidgetTester tester, int seconds) async {
      for (var second = 0; second < seconds; second++) {
        now = now.add(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      await tester.pump();
    }

    void endConnected(VpnProtocol protocol) {
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, protocol);
      expect(native.disconnectCalls, 0);
      expect(api.registrations, isEmpty);
      expect(server.newAmneziaDevices, 0);
      app.dispose();
    }

    for (final killSwitch in [true, false]) {
      final mode = _label(killSwitch);
      testWidgets('AUDIT8516-409 the new AmneziaWG address read by the device '
          'list during the first attempt is used by the next one ($mode)', (
        tester,
      ) async {
        await open(tester, 'amneziawg', killSwitch: killSwitch);
        server.amneziaMoved = true;
        native.amneziaEndpoint = server._amnezia.configuration!.endpoint;
        await lose(tester);
        native.resumeGate = Completer<void>();
        await elapse(tester, 3);
        expect(native.reconnectCalls, 1);
        // The person opens Devices while the service waits for an answer.
        await app.refreshDevices();
        await tester.pump();
        expect(store.cache?.amneziaWg?.endpoint, native.amneziaEndpoint);
        native.resumeGate!.complete();
        native.resumeGate = null;
        await elapse(tester, 10);
        endConnected(VpnProtocol.amneziaWg);
        expect(native.reconnectCalls, 1);
      });

      testWidgets('AUDIT8516-409 the new AmneziaWG address that comes after '
          'the ten seconds of the first attempt is used by the next one '
          '($mode)', (tester) async {
        await open(tester, 'amneziawg', killSwitch: killSwitch);
        server
          ..amneziaMoved = true
          ..listGate = Completer<void>();
        native.amneziaEndpoint = server._amnezia.configuration!.endpoint;
        await lose(tester);
        await elapse(tester, 14);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        server.listGate!.complete();
        server.listGate = null;
        await elapse(tester, 15);
        endConnected(VpnProtocol.amneziaWg);
      });

      testWidgets('AUDIT8516-409 a window opened again does not trust the '
          'copy of the service over the one it saved ($mode)', (tester) async {
        await open(tester, 'amneziawg', killSwitch: killSwitch);
        server.amneziaMoved = true;
        native.amneziaEndpoint = server._amnezia.configuration!.endpoint;
        // Saved by a window closed since, which the service knows nothing of.
        await app.refreshDevices();
        await tester.pump();
        expect(store.cache?.amneziaWg?.endpoint, native.amneziaEndpoint);
        await lose(tester);
        await elapse(tester, 12);
        endConnected(VpnProtocol.amneziaWg);
      });

      for (final preference in ['wireguard', 'auto']) {
        testWidgets('AUDIT8516-409 a WireGuard profile the list no longer has '
            'is asked for again ($preference, $mode)', (tester) async {
          await open(tester, preference, killSwitch: killSwitch);
          server
            ..hasWireGuard = false
            ..hasAmnezia = preference == 'wireguard'
            ..attachError = _busyService;
          if (preference == 'auto') {
            // Still listed, so that only its WireGuard profile is missing.
            server.hasAmnezia = true;
            native.amneziaEndpoint = 'silent.invalid:1';
            native.relays = () => server.hasWireGuard;
          }
          await app.refreshDevices();
          await tester.pump();
          expect(store.cache, isNull);
          await lose(tester);
          await elapse(tester, 4);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          server.attachError = null;
          await elapse(tester, 12);
          endConnected(VpnProtocol.wireGuard);
        });
      }

      testWidgets('AUDIT8516-409 without a saved copy nor the API, the '
          'service still resumes its own once the server answers ($mode)', (
        tester,
      ) async {
        await open(tester, 'wireguard', killSwitch: killSwitch);
        server.hasWireGuard = false;
        server.attachError = _busyService;
        await app.refreshDevices();
        await tester.pump();
        expect(store.cache, isNull);
        api.offline = true;
        await lose(tester);
        await elapse(tester, 4);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        native.accepts = (_) => true;
        await elapse(tester, 30);
        endConnected(VpnProtocol.wireGuard);
      });

      testWidgets('AUDIT8516-410 Stealth attaches again the WireGuard profile '
          'whose absence the device list confirms ($mode)', (tester) async {
        await open(tester, 'stealth', killSwitch: killSwitch);
        expect(app.activeProtocol, VpnProtocol.stealth);
        server.hasWireGuard = false;
        await lose(tester);
        await elapse(tester, 12);
        endConnected(VpnProtocol.stealth);
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
      });

      testWidgets('AUDIT8516-410 a connection asked for does so too, when '
          'the first attachment failed ($mode)', (tester) async {
        await open(tester, 'stealth', killSwitch: killSwitch);
        store.automaticReconnectSetting = false;
        app.automaticReconnectEnabled = false;
        server
          ..hasWireGuard = false
          ..attachError = _busyService;
        await lose(tester);
        await (killSwitch ? app.retryConnection() : app.quickConnect());
        await tester.pump();
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        server.attachError = null;
        await (killSwitch ? app.retryConnection() : app.quickConnect());
        await tester.pump();
        endConnected(VpnProtocol.stealth);
      });
    }

    testWidgets('AUDIT8516-409 the chosen server is kept when the device was '
        'moved elsewhere and prepared there meanwhile', (tester) async {
      await open(tester, 'wireguard', killSwitch: false);
      native.accepts = (_) => server.movedTo != audit.target.id;
      server
        ..hasAmnezia = false
        ..movedTo = audit.target.id;
      await lose(tester);
      await app.refreshDevices();
      await app.prepareConnectionProfiles();
      await tester.pump();
      expect(store.cache?.location.id, audit.target.id);
      // Within the first attempt, not after others spent on that server.
      await elapse(tester, 5);
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.tunnelLocationId, _allProtocols.id);
      expect(api.registrations, [_allProtocols.id]);
      expect(native.reconnectCalls, 1);
      app.dispose();
    });

    testWidgets('AUDIT8516-411 an automatic attempt reads the unknown server '
        'of this PC again', (tester) async {
      // The key could not be read, nor the list, as Windows started.
      await open(
        tester,
        'stealth',
        killSwitch: true,
        launch: true,
        listFailures: 1,
        failure: PlatformException(code: 'key_unavailable'),
      );
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(store.cache, isNull);
      native.stealthFailure = null;
      await elapse(tester, 40);
      endConnected(VpnProtocol.stealth);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
    });
  });

  for (final preference in ['stealth', 'wireguard', 'auto']) {
    for (final killSwitch in [true, false]) {
      final mode = '$preference, ${_label(killSwitch)}';
      late _ResumingBridge native;
      late _ListedApi server;

      /// The list failed once at launch, then the local key could not be read:
      /// nothing says any more which server holds this PC.
      Future<AppController> loseLocation() async {
        bridge = native = _ResumingBridge()..amneziaAvailable = true;
        api = server = _ListedApi(native)..listFailures = 1;
        native.amneziaEndpoint = server._amnezia.configuration!.endpoint;
        store = _Store()
          ..deviceId = audit.device.deviceId
          ..preference = preference
          ..killSwitchSetting = killSwitch
          ..automaticReconnectSetting = false
          ..cache = StealthCache(
            accountId: audit.account.userId,
            publicKey: _clientKey,
            location: _allProtocols,
            configuration: _activation,
            amneziaWg: server._amnezia.configuration,
            amneziaPublicKey: _amneziaKey,
            grant: api.grant,
          );
        final app = await initialize();
        expect(app.profile, isNotNull);
        expect(app.devicesReachable, isFalse);
        if (preference == 'stealth') {
          native.stealthFailure = PlatformException(code: 'key_unavailable');
        } else {
          native.localKey = _newClientKey;
        }
        await app.quickConnect();
        await pumpEventQueue();
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.localIdentityUnavailable,
        );
        expect(store.cache, isNull);
        native
          ..stealthFailure = null
          ..localKey = _clientKey;
        return app;
      }

      Future<void> press(AppController app) async {
        await (app.vpnStatus == VpnStatus.blocked
            ? app.retryConnection()
            : app.quickConnect());
        await pumpEventQueue();
      }

      test('AUDIT8516-411 the server of this PC is read again when it is '
          'unknown ($mode)', () async {
        final app = await loseLocation();
        await press(app);
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(api.registrations, isEmpty);
        expect(native.disconnectCalls, 0);
      });

      test('AUDIT8516-411 a server that stays unknown is still refused '
          '($mode)', () async {
        final app = await loseLocation();
        server.listFailures = 1;
        final reads = server.listReads;
        await press(app);
        expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
        expect(
          app.errorMessage,
          'Impossible de vérifier l’emplacement de cet appareil.',
        );
        expect(server.listReads, reads + 1);
        expect(api.wireGuardAttachments, isEmpty);
        expect(native.disconnectCalls, 0);
      });

      test('AUDIT8516-411 a PC the account no longer has is enrolled again '
          'when asked ($mode)', () async {
        final app = await loseLocation();
        server.hasWireGuard = server.hasAmnezia = false;
        await press(app);
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(api.registrations, [_allProtocols.id]);
        expect(api.wireGuardAttachments, isEmpty);
      });

      test(
        'AUDIT8516-411 a stop does not wait for that reading ($mode)',
        () async {
          final app = await loseLocation();
          final gate = server.listGate = Completer<void>();
          final reads = server.listReads;
          final attempts = [...native.sequence];
          final connecting = press(app);
          await pumpEventQueue();
          expect(server.listReads, reads + 1);
          await app.disconnectVpn();
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.isConnectionBusy, isFalse);
          gate.complete();
          await connecting;
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(native.sequence, attempts);
          expect(native.protectionActive, isFalse);
        },
      );
    }
  }

  group('AUDIT8516-387 under the block a lost tunnel left, Stealth', () {
    late _ConfinedBridge native;

    /// Connected with the saved entries, which then expire, while the
    /// availability of Stealth could never be read.
    Future<AppController> loseTunnel() async {
      bridge = native = _ConfinedBridge()..protectionActive = false;
      api = _ConfinedApi(native)..getError = _busyService;
      store = _Store();
      seedCache();
      store.automaticReconnectSetting = false;
      final app = await initialize();
      expect(app.profile, isNotNull);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.requests, 0);
      now = api.grant.validUntil.add(const Duration(days: 1));
      api.grant = _grant(
        refreshAfter: '2030-02-03T00:00:00Z',
        validUntil: '2030-02-15T00:00:00Z',
      );
      await native.dropTunnel(app);
      native.prepareCalls = 0;
      return app;
    }

    test('is asked about once the connection is prepared', () async {
      final app = await loseTunnel();
      api.getError = null;
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.errorMessage, isNull);
      expect(api.requests, 1);
      expect(native.prepareCalls, 1);
      expect(native.disconnectCalls, 0);
    });

    test('is refused, the block kept, when the API gives no answer', () async {
      final app = await loseTunnel();
      final asked = api.availabilityReads;
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(
        app.errorMessage,
        'La disponibilité du mode furtif n’a pas pu être vérifiée. Réessayez dans quelques instants.',
      );
      expect(api.availabilityReads, asked + 1);
      expect(app.offersRetryWhileBlocked, isTrue);
      expect(native.disconnectCalls, 0);
    });

    test('gives way to a stop while it is asked about', () async {
      final app = await loseTunnel();
      api
        ..getError = null
        ..availabilityGate = Completer<void>();
      final asked = api.availabilityReads;
      final retry = app.retryConnection();
      while (api.availabilityReads == asked) {
        await pumpEventQueue();
      }
      expect(native.prepareCalls, 1);
      await app.disconnectVpn();
      api.availabilityGate!.complete();
      await retry;
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(native.protectionActive, isFalse);
      expect(native.sequence, [VpnProtocol.stealth]);
    });

    test('is asked about again when an earlier question was lost in the '
        'block', () async {
      final app = await loseTunnel();
      final lost = api.availabilityGate = Completer<void>();
      unawaited(app.refreshStealth());
      await pumpEventQueue();
      final retry = app.retryConnection();
      await pumpEventQueue();
      api
        ..getError = null
        ..availabilityGate = null;
      lost.completeError(const SocketException('blocked'));
      await retry;
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(native.disconnectCalls, 0);
    });

    test('gets its missing WireGuard profile back once prepared', () async {
      bridge = native = _ConfinedBridge()..protectionActive = false;
      api = _ConfinedApi(native)
        ..postError = const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_not_wireguard',
        );
      seedCache();
      store.automaticReconnectSetting = false;
      // Its entries are due for renewal, which says so while connected.
      now = api.grant.refreshAfter.add(const Duration(hours: 1));
      final app = await initialize();
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.stealth);
      await pumpEventQueue();
      expect(api.requests, 1);
      expect(store.cache?.grant, isNull);
      api.postError = null;
      await native.dropTunnel(app);
      native.prepareCalls = 0;
      expect(api.wireGuardAttachments, isEmpty);

      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
      expect(native.prepareCalls, 1);
      expect(native.disconnectCalls, 0);
    });
  });

  for (final (killSwitch, released) in [
    (true, false),
    (true, true),
    (false, false),
  ]) {
    test('AUDIT8516-391 a session refused while Automatic asks for the '
        'AmneziaWG profile is notified (kill switch $killSwitch, released '
        'meanwhile: $released)', () async {
      if (!Platform.isWindows) return;
      const channel = MethodChannel('tray_manager');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (_) async => null);
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final notified = window = _NotifiedWindow();
      api
        ..advertiseAll = true
        ..hasWireGuard = true
        ..enabled = false
        ..amneziaError = _busyService;
      bridge
        ..amneziaAvailable = true
        ..failDirect = true
        ..appliedKillSwitch = killSwitch;
      store
        ..preference = 'auto'
        ..killSwitchSetting = killSwitch
        ..deviceId = audit.device.deviceId
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
        );
      final app = await initialize();
      app.windowsNotificationsEnabled = true;
      expect(app.profile, isNotNull);
      final tray = TrayController(app, window: notified);
      addTearDown(tray.dispose);
      await tray.initialize();
      final asked = api.amneziaAttachments.length;
      api.amneziaError = const ApiException(
        statusCode: HttpStatus.unauthorized,
        observedHttpStatus: HttpStatus.unauthorized,
        errorCode: 'unauthorized',
      );
      if (released) {
        app.addListener(() {
          if (app.profile == null) bridge.protectionActive = false;
        });
      }
      await app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, [VpnProtocol.wireGuard]);
      expect(api.amneziaAttachments, hasLength(asked + 1));
      expect(app.profile, isNull);
      expect(app.isConnectionBusy, isFalse);
      expect(
        app.vpnStatus,
        killSwitch && !released ? VpnStatus.blocked : VpnStatus.disconnected,
      );
      final failure = killSwitch && !released
          ? 'Connexion VPN impossible|Votre session a expiré. Connectez-vous de nouveau.\n'
                'Internet est bloqué par les protections du VPN.'
          : 'Connexion VPN impossible|FuzeVPN n’a pas pu établir ou rétablir la protection.';
      expect(notified.notifications, [failure]);

      // A stop on purpose adds nothing.
      await app.disconnectVpn();
      await pumpEventQueue();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(notified.notifications, [failure]);
    });
  }

  for (final launch in [false, true]) {
    test('a session refused while Automatic asks for the AmneziaWG profile '
        'resumes only a connection asked for (launch $launch)', () async {
      api
        ..advertiseAll = true
        ..hasWireGuard = true
        ..enabled = false
        ..amneziaError = _busyService;
      // The session ends while the server gives no answer to WireGuard.
      bridge = _SelectiveBridge((_) {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.unauthorized,
          observedHttpStatus: HttpStatus.unauthorized,
          errorCode: 'unauthorized',
        );
        return false;
      })..amneziaAvailable = true;
      store
        ..preference = 'auto'
        ..autoConnect = launch
        ..deviceId = audit.device.deviceId
        ..cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: _allProtocols,
          configuration: _activation,
        );
      final app = await initialize();
      if (!launch) await app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, [VpnProtocol.wireGuard]);
      expect(app.profile, isNull);
      expect(app.takeResumeConnectionAfterSignIn(), !launch);
    });
  }

  test('AUDIT8516-278 a Stealth start that Windows has not finished is named '
      'as such', () async {
    seedCache();
    bridge = _PendingAdapterBridge();
    final app = await initialize();
    app.killSwitchEnabled = false;
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.error);
    expect(app.errorMessage, contains('Windows prépare encore'));
  });
}

String _label(bool killSwitch) => 'kill switch ${killSwitch ? 'on' : 'off'}';

class _PendingAdapterBridge extends _Bridge {
  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async => throw PlatformException(
    code: 'tunnel_failure',
    details: const {'stage': 'adapter_pending'},
  );
}
