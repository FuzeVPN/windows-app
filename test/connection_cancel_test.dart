// SPDX-License-Identifier: MPL-2.0
// An explicit stop is always available: it cancels a running connection,
// reconnection or renewal, then disconnects, and only that releases the
// protections. Synthetic fixtures only: no network, no Windows change.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';
import 'package:fuzevpn_windows/main.dart';

import 'device_enrollment_error_test.dart' as enrollment;
import 'support/controller_source.dart';

const _location = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const _otherLocation = Location(
  id: 'paris-01',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const _profile = UserProfile(
  userId: 'user-cancel',
  email: 'cancel@example.invalid',
  firstName: 'Test',
  emailVerified: true,
);
const _device = VpnDevice(
  deviceId: 'device-cancel',
  name: 'FuzeVPN — Windows',
  location: _location,
  createdAt: null,
);
const _configuration = DeviceConfiguration(
  deviceId: 'device-cancel',
  address: 'address-not-logged',
  dns: [],
  serverPublicKey: 'public-material-not-logged',
  endpoint: 'endpoint-not-logged',
  allowedIps: [],
);
final _activation = OpenVpnActivation(
  deviceId: 'device-cancel',
  protocol: 'openvpn',
  certificatePem: 'certificate-not-logged',
  caCertificatePem: 'ca-not-logged',
  tlsCryptV2ClientKey: 'secret-not-logged',
  endpoint: '198.51.100.10',
  dns: const ['1.1.1.1'],
  address: '10.20.0.2/24',
  serverName: 'frankfurt-01.openvpn.internal',
  remoteCertTlsServer: true,
  ciphers: const ['AES-256-GCM'],
  // Far from expiry, whatever the real date: no renewal unless a test asks.
  notAfter: DateTime.utc(2099),
);
const _profilePending = ApiException(
  statusCode: 409,
  errorCode: 'openvpn_operation_pending',
  observedHttpStatus: 409,
  retryAfterSeconds: 10,
);

const _serverFull = ApiException(
  statusCode: 409,
  errorCode: 'server_full',
  observedHttpStatus: 409,
);

const _removedMessage =
    'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';
const _progressMessage =
    'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
const _interruptedMessage =
    'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
const _stillBlockedMessage =
    'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.';
const _stillConnectedMessage =
    'Le tunnel VPN est toujours actif. Réessayez la déconnexion.';
const _unconfirmedMessage =
    'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';

const _clockSetBackMessage =
    'L’heure de ce PC a reculé depuis la dernière connexion : le serveur peut refuser le VPN. Vérifiez la date et l’heure de Windows. Si elles sont exactes, choisissez un autre emplacement.';

/// Holds a call until the test releases it, and tells when it began.
class _Gate {
  Completer<void> _reached = Completer<void>();
  Completer<void>? _release;
  bool _once = false;

  /// With [once], only the first call that arrives is held.
  void arm({bool once = false}) {
    _reached = Completer<void>();
    _release = Completer<void>();
    _once = once;
  }

  /// Completes once a call is waiting here.
  Future<void> get reached => _reached.future;
  bool get holding => _release != null && _reached.isCompleted;

  Future<void> pass() async {
    final release = _release;
    if (release == null) return;
    if (_once) {
      if (_reached.isCompleted) return;
      _held = release;
      _release = null;
    }
    if (!_reached.isCompleted) _reached.complete();
    await release.future;
  }

  Completer<void>? _held;

  void open() {
    final release = _release ?? _held;
    _release = null;
    _held = null;
    release?.complete();
  }
}

class _Clock {
  DateTime value = DateTime.utc(2026, 11, 12, 8);
  DateTime call() => value;
  void advance(Duration duration) {
    value = value.add(duration);
    if (!duration.isNegative) elapsed += duration;
  }

  /// A clock set back takes none of the time spent away.
  Duration elapsed = Duration.zero;
}

/// Every command, stop and automatic attempt ends in a state the next
/// command can begin from: checked at every notification that finds nothing
/// running, so that a wedge fails the test that produced it.
class _RestingGuard {
  _RestingGuard(this.controller) {
    controller.addListener(_check);
  }

  final AppController controller;
  final violations = <VpnStatus>[];
  static const _resting = {
    VpnStatus.disconnected,
    VpnStatus.connected,
    VpnStatus.blocked,
    VpnStatus.error,
  };

  void _check() {
    if (!controller.isConnectionBusy &&
        !_resting.contains(controller.vpnStatus)) {
      violations.add(controller.vpnStatus);
    }
  }

  void expectResting([WidgetTester? tester]) {
    if (tester != null) expect(tester.takeException(), isNull);
    expect(violations, isEmpty);
    expect(controller.isConnectionBusy, isFalse);
    expect(_resting, contains(controller.vpnStatus));
  }
}

class _CancelApi extends ApiClient {
  _CancelApi(this.log) : super(baseUri: Uri.parse('http://localhost/'));

  final List<String> log;
  final subscriptionGate = _Gate();
  final devicesGate = _Gate();
  final meGate = _Gate();
  final locationsGate = _Gate();
  final registerGate = _Gate();
  final createGate = _Gate();
  final revokeGate = _Gate();
  final releaseGate = _Gate();
  final moveReadGate = _Gate();
  // Answers of the profile creation, in order; the last one repeats.
  List<Object> createResults = [_activation];
  // Answers of the device registration, in order; the last one repeats.
  List<Object> registerResults = const [_configuration];
  // The server this PC is on, and what the server says of a move, in order;
  // the last answer repeats.
  Location deviceLocation = _location;
  List<String> moveStatuses = const ['draining'];
  int moveCalls = 0;
  int createCalls = 0;
  int registerCalls = 0;
  int meCalls = 0;
  List<Location> catalogue = const [_location, _otherLocation];
  bool offline = false;
  bool unavailable = false;
  bool unauthorized = false;

  void _reach() {
    if (offline) throw const SocketException('Simulated offline');
    if (unavailable) {
      throw const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
        observedHttpStatus: 503,
      );
    }
    if (unauthorized) {
      throw const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
    }
  }

  @override
  Future<Subscription> subscription(String token) async {
    log.add('api.subscription');
    await subscriptionGate.pass();
    _reach();
    return const Subscription(
      status: SubscriptionStatus.active,
      hasAccess: true,
      renewsAutomatically: false,
      cancelAtPeriodEnd: false,
    );
  }

  @override
  Future<List<Location>> locations() async {
    log.add('api.locations');
    await locationsGate.pass();
    _reach();
    return catalogue;
  }

  @override
  Future<UserProfile> me(String token) async {
    log.add('api.me');
    meCalls++;
    await meGate.pass();
    _reach();
    return _profile;
  }

  @override
  Future<DeviceList> devices(String token) async {
    log.add('api.devices');
    await devicesGate.pass();
    _reach();
    return DeviceList(
      limit: 2,
      devices: [
        VpnDevice(
          deviceId: _device.deviceId,
          name: _device.name,
          location: deviceLocation,
          createdAt: null,
        ),
      ],
    );
  }

  LocationMigration _move() => LocationMigration.fromJson({
    'migration_id': 'migration-cancel',
    'device_id': _device.deviceId,
    'source_location_id': _location.id,
    'target_location_id': _otherLocation.id,
    'status': moveStatuses.first,
    'retry_after_seconds': 2,
  }, expectedDeviceId: _device.deviceId);

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    log.add('api.move');
    moveCalls++;
    _reach();
    return _move();
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    await moveReadGate.pass();
    _reach();
    if (moveStatuses.length > 1) moveStatuses = moveStatuses.sublist(1);
    if (moveStatuses.first == 'ready') deviceLocation = _otherLocation;
    return _move();
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    log.add('api.register');
    registerCalls++;
    final result = registerCalls <= registerResults.length
        ? registerResults[registerCalls - 1]
        : registerResults.last;
    await registerGate.pass();
    _reach();
    if (result is DeviceConfiguration) return result;
    throw result;
  }

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    log.add('api.release');
    await releaseGate.pass();
    _reach();
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    log.add('api.create');
    createCalls++;
    final result = createCalls <= createResults.length
        ? createResults[createCalls - 1]
        : createResults.last;
    await createGate.pass();
    _reach();
    if (result is OpenVpnActivation) return result;
    throw result;
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    log.add('api.revoke');
    await revokeGate.pass();
    _reach();
  }
}

class _CancelStore extends SecureStore {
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

  DateTime? tunnelClockValue;
  @override
  Future<DateTime?> tunnelClock() async => tunnelClockValue;
  @override
  Future<void> saveTunnelClock(DateTime value) async =>
      tunnelClockValue = value;

  bool ipv4OnlySetting = false;
  @override
  Future<bool> ipv4Only() async => ipv4OnlySetting;

  _CancelStore({
    required this.protocol,
    required this.killSwitchSetting,
    required this.autoConnect,
    this.automaticReconnectSetting = true,
  });

  final String protocol;
  final bool killSwitchSetting;
  final bool automaticReconnectSetting;
  bool autoConnect;
  String? savedToken = 'session-not-logged';

  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  String? savedLocation = _location.id;
  StoredLocationMigration? savedMove;
  List<String> savedRecents = const [];
  @override
  Future<void> saveSelectedLocation(String value) async =>
      savedLocation = value;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async {}
  @override
  Future<void> clearLocationMigration() async => savedMove = null;
  @override
  Future<void> clearToken() async => savedToken = null;
  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: automaticReconnectSetting,
  );
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async =>
      SplitTunnelSettings.disabled;
  // Holds the write of the theme until the test releases it.
  final themeGate = _Gate();
  @override
  Future<void> saveThemeMode(String value) => themeGate.pass();
  // Holds the write of a security preference until the test releases it.
  final settingsGate = _Gate();
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) =>
      settingsGate.pass();
  // Holds the session, as a renewal the server does not answer would.
  final tokenGate = _Gate();
  @override
  Future<String?> token() async {
    await tokenGate.pass();
    return savedToken;
  }

  @override
  Future<String?> selectedLocation() async => savedLocation;
  @override
  Future<String?> currentDeviceId() async => _device.deviceId;
  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<String?> themeMode() async => 'light';
  @override
  Future<String?> appLanguage() async => 'fr';
  @override
  Future<String?> autoConnectOnLaunch() async => autoConnect ? 'true' : 'false';
  @override
  Future<String?> windowsNotifications() async => 'false';
  @override
  Future<List<String>> favoriteLocationIds() async => const [];
  @override
  Future<List<String>> recentLocationIds() async => failRecents
      ? throw PlatformException(code: 'secure_store_error')
      : savedRecents;
  bool failRecents = false;
  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) async =>
      failRecents
      ? throw PlatformException(code: 'secure_store_error')
      : savedRecents = values.toList();
  @override
  Future<StoredLocationMigration?> locationMigration() async => savedMove;
  @override
  Future<void> saveCurrentDeviceId(String value) async {}
  @override
  Future<void> clearCurrentDeviceId() async {}
  @override
  Future<void> clearStealthCache() async {}
  @override
  Future<void> saveVpnProtocol(String value) async {}
}

class _CancelWindow extends WindowBridge {
  @override
  Future<String?> physicalNetworkId() async => null;

  Future<void> Function(WindowsConnectivityEvent event)? listener;
  int quits = 0;
  final notifications = <String>[];

  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
  @override
  Future<String> deviceName() async => 'FuzeVPN 0.1.0 -- Windows';
  @override
  Future<bool> isLaunchAtStartupEnabled() async => false;
  @override
  Future<void> quit() async => quits++;
  @override
  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) {
    listener = handler;
  }

  @override
  void stopConnectivityListener() => listener = null;

  Future<void> emit(WindowsConnectivityEvent event) async {
    await listener?.call(event);
  }
}

/// The update check is skipped; an installation runs the VPN cleanup the
/// controller hands it and then reports that nothing was launched.
class _Updates extends WindowsUpdateController {
  bool portable = false;
  WindowsUpdateRelease? _offered;

  @override
  WindowsUpdateRelease? get release => _offered ?? super.release;
  @override
  WindowsUpdateStatus get status =>
      _offered == null ? super.status : WindowsUpdateStatus.available;

  /// A newer version is found, or no longer offered.
  void offer(bool available) {
    _offered = available
        ? WindowsUpdateRelease(
            version: WindowsUpdateVersion.parse('99.0.0'),
            downloadUrl: Uri.parse('https://example.invalid/update.exe'),
            sha256: '0' * 64,
            releaseNotes: '',
          )
        : null;
    notifyListeners();
  }

  @override
  bool get isPortable => portable;

  @override
  Future<void> checkForUpdates() async {}

  @override
  Future<bool> installPreparedUpdate({
    Future<void> Function()? beforeInstall,
  }) async {
    await beforeInstall?.call();
    return false;
  }
}

/// The state both native fakes keep: a tunnel, a WFP policy and, when no
/// runtime process exists, the persisted policy the interface reads itself.
mixin _NativeState {
  List<String> get log;
  String get tag;
  bool connected = false;
  bool protectionActive = false;
  // What the applied policy does, whatever the saved preference says.
  bool appliedKillSwitch = true;
  bool ownedByAnotherUser = false;
  // No privileged runtime process exists (see runtime_absent_policy.h).
  bool runtimeAbsent = false;
  // The policy is still the one of a tunnel that was lost, not of a prepared
  // connection.
  bool lostTunnelPolicy = false;
  // Every status read fails.
  bool statusUnavailable = false;
  // Windows does not let the persisted policy be read: the tunnel reads
  // still answer, the protection reads do not.
  bool protectionUnreadable = false;
  bool cacheAvailable = true;
  bool failReconnect = false;
  String reconnectFailure = 'broker_response_timeout';
  bool failDisconnect = false;
  // The disconnect is acknowledged, but the policy stays.
  bool keepProtectionOnDisconnect = false;
  int prepareCalls = 0;
  int reconnectCalls = 0;
  int disconnectCalls = 0;
  int suspendCalls = 0;
  // Reads of the tunnel or of the policy, whether they answer or not.
  int statusReads = 0;
  final reconnectGate = _Gate();
  final disconnectGate = _Gate();
  final suspendGate = _Gate();
  // Holds a read of the tunnel state, as a slow broker would.
  final connectedReadGate = _Gate();

  void _readable() {
    statusReads++;
    if (statusUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
  }

  /// What the service adds to the code of a failed connection.
  Map<String, Object>? failureDetails;

  Future<void> nativePrepare() async {
    prepareCalls++;
    log.add('$tag.prepare');
    // Like a connection, this starts the runtime that does not exist.
    runtimeAbsent = false;
    lostTunnelPolicy = false;
    protectionActive = true;
  }

  Future<bool> nativeReconnect() async {
    reconnectCalls++;
    log.add('$tag.reconnect');
    await reconnectGate.pass();
    // No runtime process: nothing to reconnect, and nothing is started.
    if (runtimeAbsent || !cacheAvailable) return false;
    if (lostTunnelPolicy) {
      // The lost tunnel is replaced: without a kill switch, its policy goes.
      lostTunnelPolicy = false;
      protectionActive = appliedKillSwitch;
    }
    if (failReconnect) {
      connected = false;
      throw PlatformException(code: reconnectFailure, details: failureDetails);
    }
    connected = true;
    log.add('$tag.reconnect:done');
    return true;
  }

  Future<bool> nativeIsConnected() async {
    _readable();
    // Like the broker, the answer is the state when the read began.
    final answer = connected;
    await connectedReadGate.pass();
    return answer;
  }

  Future<bool> nativeIsProtectionActive() async {
    _readable();
    if (protectionUnreadable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return protectionActive;
  }

  Future<NetworkProtectionStatus> nativeProtectionStatus() async {
    _readable();
    if (protectionUnreadable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return NetworkProtectionStatus.fromMap({
      'active': protectionActive,
      'killSwitch': appliedKillSwitch,
      'phase': !protectionActive
          ? 'inactive'
          : connected || lostTunnelPolicy
          ? 'tunnel'
          : 'prepared',
      'ownedByAnotherUser': ownedByAnotherUser,
      // Only the interface's own answer ever carries this key.
      if (runtimeAbsent) 'runtimeAbsent': true,
    });
  }

  Future<void> nativeDisconnect() async {
    disconnectCalls++;
    log.add('$tag.disconnect');
    await disconnectGate.pass();
    if (failDisconnect) {
      throw PlatformException(code: 'broker_response_timeout');
    }
    // The explicit stop is forwarded to a runtime started for it.
    runtimeAbsent = false;
    connected = false;
    // The resume configuration lives in the memory of the service, and an
    // explicit disconnect erases it.
    cacheAvailable = false;
    if (!keepProtectionOnDisconnect) protectionActive = false;
  }

  Future<void> nativeSuspend() async {
    suspendCalls++;
    log.add('$tag.suspend');
    await suspendGate.pass();
    connected = false;
  }
}

class _CancelWireGuard extends WireGuardBridge with _NativeState {
  @override
  Future<String?> stealthEngineVersion() async => null;

  @override
  Future<VpnProtocol?> activeProtocol() async => null;

  @override
  Future<bool> isAmneziaWgAvailable() async => false;

  // No connect interruption here (an older service or portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  _CancelWireGuard(this.log);

  @override
  final List<String> log;
  @override
  String get tag => 'wg';
  bool failConnect = false;
  String connectFailure = 'wireguard_start_failed';
  int connectCalls = 0;
  final connectGate = _Gate();

  @override
  Future<void> prepareNetworkProtection() => nativePrepare();
  @override
  Future<bool> reconnect() => nativeReconnect();
  @override
  Future<bool> isConnected() => nativeIsConnected();
  @override
  Future<bool> isNetworkProtectionActive() => nativeIsProtectionActive();
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() =>
      nativeProtectionStatus();
  @override
  Future<void> disconnect() => nativeDisconnect();
  @override
  Future<void> suspendForMigration() => nativeSuspend();
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'public-key-not-logged';
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {}
  @override
  Future<void> resetIdentity() async {
    connected = false;
    protectionActive = false;
  }

  int identityRecreations = 0;
  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    identityRecreations++;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    log.add('wg.connect');
    await connectGate.pass();
    if (failConnect) {
      connected = false;
      throw PlatformException(code: connectFailure, details: failureDetails);
    }
    runtimeAbsent = false;
    connected = true;
    cacheAvailable = true;
    protectionActive = true;
    log.add('wg.connect:done');
  }
}

class _CancelOpenVpn extends OpenVpnBridge with _NativeState {
  // No connect interruption here (an older service or portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  _CancelOpenVpn(this.log);

  @override
  final List<String> log;
  @override
  String get tag => 'ovpn';
  String? importFailure;
  int importCalls = 0;
  final importGate = _Gate();

  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<void> prepareNetworkProtection() => nativePrepare();
  @override
  Future<bool> reconnect() => nativeReconnect();
  @override
  Future<bool> isConnected() => nativeIsConnected();
  @override
  Future<bool> isNetworkProtectionActive() => nativeIsProtectionActive();
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() =>
      nativeProtectionStatus();
  @override
  Future<void> disconnect() => nativeDisconnect();
  @override
  Future<void> suspendForMigration() => nativeSuspend();
  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async => 'csr-not-logged';
  @override
  Future<void> deleteProfile() async {}

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    log.add('ovpn.import');
    await importGate.pass();
    if (importFailure case final code?) {
      connected = false;
      throw PlatformException(code: code, details: failureDetails);
    }
    runtimeAbsent = false;
    connected = true;
    cacheAvailable = true;
    protectionActive = true;
    log.add('ovpn.import:done');
  }
}

class _Harness {
  _Harness({
    required bool killSwitch,
    String protocol = 'wireguard',
    bool autoConnect = false,
    bool automaticReconnect = true,
  }) : store = _CancelStore(
         protocol: protocol,
         killSwitchSetting: killSwitch,
         autoConnect: autoConnect,
         automaticReconnectSetting: automaticReconnect,
       ) {
    api = _CancelApi(log);
    wireGuard = _CancelWireGuard(log)..appliedKillSwitch = killSwitch;
    openVpn = _CancelOpenVpn(log)..appliedKillSwitch = killSwitch;
    _open();
  }

  void _open() {
    controller = AppController(
      api: api,
      store: store,
      wireguard: wireGuard,
      openVpn: openVpn,
      window: window,
      updates: updates,
      now: clock.call,
      elapsed: () => clock.elapsed,
    );
    controller.addListener(() => statuses.add(controller.vpnStatus));
    guard = _RestingGuard(controller);
  }

  final log = <String>[];
  final statuses = <VpnStatus>[];
  final clock = _Clock();
  final window = _CancelWindow();
  var updates = _Updates();
  final _CancelStore store;
  late final _CancelApi api;
  late final _CancelWireGuard wireGuard;
  late final _CancelOpenVpn openVpn;
  late AppController controller;
  late _RestingGuard guard;

  Iterable<String> get apiCalls => log.where((call) => call.startsWith('api.'));

  /// What reached the API or changed a tunnel or a policy since [mark].
  List<String> since(int mark) => log.skip(mark).toList();

  Future<void> start() => controller.initialize();

  /// The window is closed, then opened again over the same native state.
  Future<void> reopen(WidgetTester tester) async {
    controller.dispose();
    // The closed window disposed of its own updates.
    updates = _Updates()..portable = updates.portable;
    _open();
    var started = false;
    unawaited(start().whenComplete(() => started = true));
    for (var tick = 0; tick < 80 && !started; tick++) {
      await tester.pump(const Duration(milliseconds: 200));
    }
    expect(started, isTrue);
    await tester.pump();
  }

  /// A tunnel connected before this window opened.
  void attachTunnel(VpnProtocol protocol, {required bool killSwitch}) {
    final _NativeState native = protocol == VpnProtocol.wireGuard
        ? wireGuard
        : openVpn;
    native
      ..connected = true
      ..protectionActive = killSwitch;
  }

  /// The tunnel is lost while no window is open. Its policy stays, without a
  /// kill switch too: the adapter of a silent peer is still there.
  void loseTunnelUnseen(VpnProtocol protocol) {
    final _NativeState native = protocol == VpnProtocol.wireGuard
        ? wireGuard
        : openVpn;
    native
      ..connected = false
      ..protectionActive = true
      ..lostTunnelPolicy = true;
  }

  /// The tunnel monitor finds the tunnel down twice, as its timer would.
  Future<void> dropTunnel(VpnProtocol protocol) async {
    final _NativeState native = protocol == VpnProtocol.wireGuard
        ? wireGuard
        : openVpn;
    native.connected = false;
    await controller.checkTunnelHealthNow();
    await controller.checkTunnelHealthNow();
  }

  void expectReleased() {
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.requiresExplicitDisconnect, isFalse);
    expect(controller.activeProtocol, isNull);
    expect(wireGuard.connected, isFalse);
    expect(openVpn.connected, isFalse);
    expect(wireGuard.protectionActive, isFalse);
    expect(openVpn.protectionActive, isFalse);
  }
}

/// Lets [duration] pass second by second, the application clock included.
Future<void> _elapse(WidgetTester tester, _Harness h, Duration duration) async {
  for (var second = 0; second < duration.inSeconds; second++) {
    h.clock.advance(const Duration(seconds: 1));
    await tester.pump(const Duration(seconds: 1));
  }
  await _settle(tester, h.controller);
}

/// Lets a command, a stop or a native recovery run to its end in fake time.
Future<void> _settle(WidgetTester tester, AppController controller) async {
  for (var tick = 0; tick < 80 && controller.isConnectionBusy; tick++) {
    await tester.pump(const Duration(milliseconds: 200));
  }
  await tester.pump();
}

/// Waits for a call to be held at [gate], without hanging when none comes.
Future<void> _held(WidgetTester tester, _Gate gate) async {
  for (var tick = 0; tick < 100 && !gate.holding; tick++) {
    await tester.pump(const Duration(milliseconds: 20));
  }
  expect(gate.holding, isTrue);
}

String _label(bool killSwitch) =>
    killSwitch ? 'kill switch actif' : 'kill switch inactif';

void main() {
  testWidgets('AUDIT-R1 changing protocol supersedes a pending retry', (
    tester,
  ) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    try {
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.isConnectionBusy, isFalse);
      expect(h.controller.requiresExplicitDisconnect, isFalse);
      await h.controller.setProtocolPreference(VpnProtocolPreference.openVpn);
      expect(h.controller.protocolPreference, VpnProtocolPreference.openVpn);
      h.wireGuard.failReconnect = false;
      await tester.pump(const Duration(seconds: 6));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.activeProtocol, isNull);
      await h.controller.quickConnect();
      expect(h.controller.activeProtocol, VpnProtocol.openVpn);
      expect(h.openVpn.importCalls, 1);
    } finally {
      h.controller.dispose();
    }
  });

  testWidgets('AUDIT8516-106 une lecture d’état sans réponse pendant le '
      'démarrage du service n’annule pas la reprise automatique', (
    tester,
  ) async {
    // Windows has just restarted: the kill switch blocks traffic and no
    // service runs yet. Only the unanswered read tells the case from its
    // witness.
    Future<_Harness> restart({required bool unansweredRead}) async {
      final h = _Harness(killSwitch: true);
      h.wireGuard
        ..protectionActive = true
        ..runtimeAbsent = true;
      h.openVpn.runtimeAbsent = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      await _elapse(tester, h, const Duration(seconds: 8));
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.log, isEmpty);

      if (unansweredRead) {
        // The service process exists but does not answer yet: one period of
        // the four-second monitor falls at that moment.
        final reads = h.wireGuard.statusReads;
        h.wireGuard.statusUnavailable = true;
        h.openVpn.statusUnavailable = true;
        await _elapse(tester, h, const Duration(seconds: 4));
        expect(h.wireGuard.statusReads, greaterThan(reads));
        // Traffic is still blocked: nothing advises to lift the kill switch.
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(h.controller.errorMessage, _interruptedMessage);
        h.wireGuard.statusUnavailable = false;
        h.openVpn.statusUnavailable = false;
      }

      // The service answers, under the same protection.
      h.wireGuard.runtimeAbsent = false;
      h.openVpn.runtimeAbsent = false;
      await _elapse(tester, h, const Duration(seconds: 10));
      // A wide margin, and a network hint that could restart the resume.
      await _elapse(tester, h, const Duration(seconds: 120));
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(seconds: 60));
      return h;
    }

    // Witness: without that read, the resume runs and succeeds.
    final witness = await restart(unansweredRead: false);
    expect(witness.wireGuard.reconnectCalls, 1);
    expect(witness.controller.vpnStatus, VpnStatus.connected);
    witness.controller.dispose();

    final h = await restart(unansweredRead: true);
    // The block is still in place: Internet only comes back through the VPN.
    expect(h.wireGuard.protectionActive, isTrue);
    expect(
      h.wireGuard.reconnectCalls,
      1,
      reason:
          'plus de trois minutes après la réponse du service : état '
          '${h.controller.vpnStatus}, message « ${h.controller.errorMessage} »',
    );
    expect(h.controller.vpnStatus, VpnStatus.connected);
    h.controller.dispose();
  });

  for (final portable in [false, true]) {
    testWidgets('AUDIT8516-259 without the kill switch, the automatic '
        'reconnect ${portable ? 'never elevates a portable runtime' : 'starts the installed service again'}', (
      tester,
    ) async {
      final h = _Harness(killSwitch: false, protocol: 'openvpn')
        ..attachTunnel(VpnProtocol.openVpn, killSwitch: false);
      h.updates.portable = portable;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      // The runtime died with its tunnel, and nothing is retained.
      h.wireGuard.runtimeAbsent = true;
      h.openVpn.runtimeAbsent = true;
      await h.dropTunnel(VpnProtocol.openVpn);
      expect(h.controller.vpnStatus, VpnStatus.disconnected);
      expect(
        h.controller.errorMessage,
        'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.',
      );
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      if (!portable) {
        expect(h.openVpn.importCalls, 1);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        h.controller.dispose();
        return;
      }

      // Nor after a network change, however long the user waits.
      h.clock.advance(const Duration(seconds: 60));
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await h.window.emit(WindowsConnectivityEvent.systemResumed);
      await tester.pump(const Duration(seconds: 120));
      await _settle(tester, h.controller);
      expect(h.openVpn.reconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.controller.vpnStatus, VpnStatus.disconnected);
      h.guard.expectResting(tester);

      // The user's own request starts the runtime as before.
      await h.controller.quickConnect();
      expect(h.openVpn.importCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.controller.dispose();
    });
  }

  testWidgets('AUDIT8516-259 a portable runtime that dies before a scheduled '
      'attempt is not elevated by it', (tester) async {
    final h = _Harness(killSwitch: false, protocol: 'openvpn')
      ..attachTunnel(VpnProtocol.openVpn, killSwitch: false);
    h.updates.portable = true;
    await h.start();
    await h.dropTunnel(VpnProtocol.openVpn);
    expect(h.controller.vpnStatus, VpnStatus.disconnected);
    h.wireGuard.runtimeAbsent = true;
    h.openVpn.runtimeAbsent = true;
    await tester.pump(const Duration(seconds: 3));
    await _settle(tester, h.controller);
    await tester.pump(const Duration(seconds: 120));
    expect(h.openVpn.importCalls, 0);
    expect(h.controller.vpnStatus, VpnStatus.error);
    expect(
      h.controller.errorMessage,
      'La reconnexion automatique n’a pas pu être terminée. Réessayez.',
    );
    h.guard.expectResting(tester);
    h.controller.dispose();
  });

  testWidgets('a portable runtime that died while the PC slept leaves no VPN '
      'to disconnect', (tester) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    h.updates.portable = true;
    await h.start();
    h.wireGuard
      ..connected = false
      ..runtimeAbsent = true;
    h.openVpn.runtimeAbsent = true;
    // Nothing had seen that the tunnel was gone.
    h.clock.advance(const Duration(hours: 2));
    await h.window.emit(WindowsConnectivityEvent.systemResumed);
    await tester.pump(const Duration(seconds: 2));
    await _settle(tester, h.controller);
    expect(h.wireGuard.reconnectCalls, 0);
    expect(h.controller.vpnStatus, VpnStatus.error);
    expect(h.controller.requiresExplicitDisconnect, isFalse);
    // A sign-in, and the button of a card, wait for that.
    expect(h.controller.activeProtocol, isNull);
    expect(h.controller.canRetryConnection, isTrue);
    h.guard.expectResting(tester);
    h.controller.dispose();
  });

  testWidgets('nor does a portable runtime that stopped answering before it', (
    tester,
  ) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    h.updates.portable = true;
    await h.start();
    h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = true;
    await h.controller.checkTunnelHealthNow();
    await h.controller.checkTunnelHealthNow();
    h.clock.advance(const Duration(hours: 2));
    await h.window.emit(WindowsConnectivityEvent.systemResumed);
    // The third check comes before the attempt, which then finds no runtime.
    await h.controller.checkTunnelHealthNow();
    expect(h.controller.requiresExplicitDisconnect, isTrue);
    h.wireGuard
      ..statusUnavailable = false
      ..connected = false
      ..runtimeAbsent = true;
    h.openVpn
      ..statusUnavailable = false
      ..runtimeAbsent = true;
    await _elapse(tester, h, const Duration(seconds: 10));
    expect(h.wireGuard.reconnectCalls, 0);
    expect(h.controller.requiresExplicitDisconnect, isFalse);
    expect(h.controller.activeProtocol, isNull);
    expect(h.controller.canRetryConnection, isTrue);
    h.guard.expectResting(tester);
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-106 après un arrêt sans réponse du service, la '
      'protection connue reste signalée', (tester) async {
    final h = _Harness(killSwitch: true);
    h.wireGuard
      ..protectionActive = true
      ..failReconnect = true;
    await h.start();
    expect(h.controller.vpnStatus, VpnStatus.blocked);

    h.wireGuard
      ..failDisconnect = true
      ..statusUnavailable = true;
    h.openVpn.statusUnavailable = true;
    final stopping = h.controller.disconnectVpn();
    await _settle(tester, h.controller);
    await stopping;
    // Nothing proves that the filters are gone, nor that they still hold.
    expect(h.controller.vpnStatus, VpnStatus.error);
    expect(h.controller.errorMessage, _unconfirmedMessage);
    expect(h.controller.retainsBlockingProtection, isTrue);
    expect(h.controller.canDisconnectVpn, isTrue);
    expect(h.controller.canRetryConnection, isFalse);

    h.wireGuard
      ..failDisconnect = false
      ..statusUnavailable = false;
    h.openVpn.statusUnavailable = false;
    await h.controller.disconnectVpn();
    h.expectReleased();
    h.controller.dispose();
  });

  for (final (code, message) in const [
    (
      'broker_response_timeout',
      'L’état de la protection réseau ne peut pas être confirmé. '
          'Déconnectez-vous avant de réessayer.',
    ),
    // What the user has to do is still said first.
    ('runtime_unavailable', installedFileMissingMessage),
  ]) {
    for (final killSwitch in [false, true]) {
      testWidgets('an automatic attempt that ends without knowing the '
          'protection does not ask to try again ($code, '
          '${_label(killSwitch)})', (tester) async {
        final h = _Harness(killSwitch: killSwitch)
          ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
        await h.start();
        await h.dropTunnel(VpnProtocol.wireGuard);
        h.wireGuard
          ..failReconnect = true
          ..reconnectFailure = code
          ..reconnectGate.arm();
        await tester.pump(const Duration(seconds: 3));
        await _held(tester, h.wireGuard.reconnectGate);
        h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = true;
        h.wireGuard.reconnectGate.open();
        await _settle(tester, h.controller);
        expect(h.controller.vpnStatus, VpnStatus.error);
        expect(h.controller.requiresExplicitDisconnect, isTrue);
        expect(h.controller.canRetryConnection, isFalse);
        expect(h.controller.errorMessage, message);

        // The next attempts still run, more slowly under a kill switch.
        await _elapse(tester, h, const Duration(minutes: 3));
        expect(h.wireGuard.reconnectCalls, greaterThan(4));
        expect(h.controller.errorMessage, message);
        if (code == 'broker_response_timeout') {
          // The answers of the service alone end that state, without a stop.
          h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = false;
          await _elapse(tester, h, Duration(seconds: killSwitch ? 100 : 15));
          expect(
            h.controller.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
          );
          expect(h.controller.canRetryConnection, isTrue);
          expect(h.wireGuard.protectionActive, killSwitch);
          expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
        }
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }
  }

  // The service is still starting when FuzeVPN opens: the first read of the
  // state goes unanswered, and only a later one finds the kill switch.
  for (final found in [
    'par la vérification automatique',
    'par la vérification demandée',
    'avant que le service ne démarre',
  ]) {
    testWidgets('AUDIT8516-129 un kill switch retrouvé $found est repris', (
      tester,
    ) async {
      final h = _Harness(killSwitch: true);
      h.wireGuard
        ..protectionActive = true
        ..statusUnavailable = true;
      h.openVpn.statusUnavailable = true;
      await h.start();
      expect(h.controller.runtimeVerificationPending, isTrue);

      final absent = found.startsWith('avant');
      h.wireGuard
        ..statusUnavailable = false
        ..runtimeAbsent = absent;
      h.openVpn
        ..statusUnavailable = false
        ..runtimeAbsent = absent;
      if (found.endsWith('demandée')) {
        await h.controller.retryRuntimeVerification();
      } else {
        await tester.pump(const Duration(milliseconds: 250));
      }
      await tester.pump();
      expect(h.controller.runtimeVerificationPending, isFalse);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, _interruptedMessage);
      // The read itself stays passive.
      expect(h.log, isEmpty);

      if (absent) {
        await _elapse(tester, h, const Duration(seconds: 20));
        expect(h.log, isEmpty);
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        h.wireGuard.runtimeAbsent = false;
        h.openVpn.runtimeAbsent = false;
      }
      await _elapse(tester, h, const Duration(seconds: 8));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  for (final reason in [
    'd’un autre compte',
    'sans session enregistrée',
    'suivi d’un arrêt demandé',
  ]) {
    testWidgets('AUDIT8516-129 un kill switch $reason, retrouvé à la deuxième '
        'lecture, n’est pas repris', (tester) async {
      final h = _Harness(killSwitch: true);
      if (reason.startsWith('sans')) h.store.savedToken = null;
      h.wireGuard
        ..protectionActive = true
        ..ownedByAnotherUser = reason.startsWith('d’un')
        ..statusUnavailable = true;
      h.openVpn.statusUnavailable = true;
      await h.start();
      h.wireGuard.statusUnavailable = false;
      h.openVpn.statusUnavailable = false;
      await tester.pump(const Duration(milliseconds: 250));
      await tester.pump();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      if (reason.startsWith('suivi')) {
        await h.controller.disconnectVpn();
        h.expectReleased();
      }
      await _elapse(tester, h, const Duration(minutes: 3));
      expect(h.wireGuard.reconnectCalls + h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.prepareCalls, 0);
      h.controller.dispose();
    });
  }

  // FuzeVPN opened during an API outage: the account is not verified yet, but
  // the tunnel already runs.
  for (final killSwitch in [false, true]) {
    for (final event in ['coupure', 'sortie de veille']) {
      testWidgets('AUDIT8516-132 session pas encore vérifiée : après une '
          '$event, le tunnel est repris (${_label(killSwitch)})', (
        tester,
      ) async {
        final h = _Harness(killSwitch: killSwitch)
          ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch)
          ..api.offline = true;
        await h.start();
        expect(h.controller.vpnStatus, VpnStatus.connected);
        await _elapse(tester, h, const Duration(seconds: 20));
        expect(h.controller.profile, isNull);
        expect(h.controller.savedSessionVerificationPending, isTrue);

        if (event == 'coupure') {
          await h.dropTunnel(VpnProtocol.wireGuard);
          expect(
            h.controller.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
          );
        } else {
          await h.window.emit(WindowsConnectivityEvent.systemResumed);
        }
        await _elapse(tester, h, const Duration(seconds: 5));
        expect(h.wireGuard.reconnectCalls, 1);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        expect(h.controller.errorMessage, isNull);
        expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }
  }

  for (final ipv4Only in [false, true]) {
    testWidgets('AUDIT8516-132 session pas encore vérifiée et service sans '
        'configuration de reprise : le compte est vérifié, puis le VPN '
        'reconnecté (IPv4 uniquement : $ipv4Only)', (tester) async {
      final h = _Harness(killSwitch: false)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false)
        ..store.ipv4OnlySetting = ipv4Only
        ..api.offline = true;
      h.wireGuard.cacheAvailable = false;
      final messages = <String?>{};
      h.controller.addListener(() => messages.add(h.controller.errorMessage));
      await h.start();
      await _elapse(tester, h, const Duration(seconds: 20));
      await h.dropTunnel(VpnProtocol.wireGuard);
      // The whole cycle runs during the outage and never asks to sign in.
      await _elapse(tester, h, const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, 5);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.controller.vpnStatus, isNot(VpnStatus.connected));
      expect(
        messages,
        isNot(
          contains('Connectez-vous à votre compte avant de vous connecter.'),
        ),
      );
      if (!ipv4Only) {
        expect(
          h.controller.errorMessage,
          'La reconnexion automatique n’a pas pu être terminée. Réessayez.',
        );
      }
      expect(h.controller.savedSessionVerificationPending, isTrue);

      h.api.offline = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(seconds: 5));
      expect(h.controller.profile, _profile);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.connectCalls, 1);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  testWidgets('AUDIT8516-132 le service de compte revenu sans signal réseau '
      'suffit à une tentative automatique', (tester) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false)
      ..api.offline = true;
    h.wireGuard.cacheAvailable = false;
    await h.start();
    await _elapse(tester, h, const Duration(seconds: 20));
    await h.dropTunnel(VpnProtocol.wireGuard);
    await _elapse(tester, h, const Duration(seconds: 10));
    expect(h.controller.vpnStatus, VpnStatus.error);
    h.api.offline = false;
    await _elapse(tester, h, const Duration(seconds: 15));
    expect(h.controller.vpnStatus, VpnStatus.connected);
    expect(h.wireGuard.connectCalls, 1);
    h.guard.expectResting(tester);
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-132 session pas encore vérifiée : une mise à jour '
      'abandonnée rend le tunnel qu’elle a arrêté', (tester) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false)
      ..api.offline = true;
    await h.start();
    await _elapse(tester, h, const Duration(seconds: 20));
    expect(h.controller.savedSessionVerificationPending, isTrue);
    expect(h.controller.vpnStatus, VpnStatus.connected);

    await h.controller.installPreparedUpdate();
    expect(h.controller.isInstallingUpdate, isFalse);
    expect(h.controller.vpnStatus, isNot(VpnStatus.connected));
    await _elapse(tester, h, const Duration(seconds: 5));
    expect(h.wireGuard.reconnectCalls, 1);
    // The stop erased what the service resumes: the account has to answer.
    expect(h.controller.vpnStatus, VpnStatus.error);
    h.api.offline = false;
    await _elapse(tester, h, const Duration(seconds: 15));
    expect(h.controller.vpnStatus, VpnStatus.connected);
    expect(h.wireGuard.connectCalls, 1);
    h.controller.dispose();
  });

  for (final (protocol, killSwitch) in [
    ('wireguard', true),
    ('wireguard', false),
    ('openvpn', true),
    ('openvpn', false),
  ]) {
    final openVpn = protocol == 'openvpn';
    final expected = openVpn ? VpnProtocol.openVpn : VpnProtocol.wireGuard;

    testWidgets('AUDIT8516-371 une mise à jour abandonnée rend le VPN qu’elle '
        'a arrêté ($protocol, ${_label(killSwitch)})', (tester) async {
      final h = _Harness(killSwitch: killSwitch, protocol: protocol)
        ..attachTunnel(expected, killSwitch: killSwitch);
      final _NativeState native = openVpn ? h.openVpn : h.wireGuard;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.profile, _profile);

      await h.controller.installPreparedUpdate();
      expect(h.controller.isInstallingUpdate, isFalse);
      expect(h.controller.vpnStatus, isNot(VpnStatus.connected));
      // Its cleanup erased the resume configuration of the service.
      expect(native.cacheAvailable, isFalse);
      final stops = native.disconnectCalls;

      await _elapse(tester, h, const Duration(seconds: 5));
      expect(
        h.controller.vpnStatus,
        VpnStatus.connected,
        reason: h.controller.errorMessage,
      );
      expect(h.controller.activeProtocol, expected);
      expect(h.controller.errorMessage, isNull);
      expect(h.wireGuard.connectCalls + h.openVpn.importCalls, 1);
      // The kill switch put back meanwhile is never lifted again.
      expect(native.disconnectCalls, stops);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  for (final protocol in ['wireguard', 'openvpn']) {
    final openVpn = protocol == 'openvpn';

    testWidgets('AUDIT8516-371 sans configuration de reprise, compte chargé : '
        'les essais continuent sous kill switch jusqu’à la reconnexion '
        '($protocol)', (tester) async {
      final expected = openVpn ? VpnProtocol.openVpn : VpnProtocol.wireGuard;
      final h = _Harness(killSwitch: true, protocol: protocol)
        ..attachTunnel(expected, killSwitch: true);
      final _NativeState native = openVpn ? h.openVpn : h.wireGuard;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      // The service restarted during a long outage.
      native.cacheAvailable = false;
      h.api.offline = true;
      await h.dropTunnel(expected);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      await _elapse(tester, h, const Duration(minutes: 4));
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      expect(native.protectionActive, isTrue);

      h.api.offline = false;
      await _elapse(tester, h, const Duration(seconds: 95));
      expect(
        h.controller.vpnStatus,
        VpnStatus.connected,
        reason: h.controller.errorMessage,
      );
      expect(h.controller.activeProtocol, expected);
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  for (final killSwitch in [false, true]) {
    testWidgets('AUDIT8516-133 une horloge Windows reculée ne fait pas ignorer '
        'les réveils (${_label(killSwitch)})', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      await h.controller.quickConnect();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      // Windows sets its clock right, five hours back.
      h.clock.advance(const Duration(hours: -5));
      await _elapse(tester, h, const Duration(minutes: 1));

      await h.window.emit(WindowsConnectivityEvent.systemResumed);
      await _elapse(tester, h, const Duration(seconds: 3));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.controller.dispose();
    });
  }

  testWidgets('AUDIT8516-133 après un échec, une horloge Windows reculée ne '
      'fait pas ignorer le retour du réseau', (tester) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    await h.start();
    h.wireGuard.failReconnect = true;
    await h.dropTunnel(VpnProtocol.wireGuard);
    await _elapse(tester, h, const Duration(seconds: 120));
    expect(h.wireGuard.reconnectCalls, 5);

    h.clock.advance(const Duration(hours: -5));
    h.wireGuard.failReconnect = false;
    await h.window.emit(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, h, const Duration(seconds: 4));
    expect(h.wireGuard.reconnectCalls, 6);
    expect(h.controller.vpnStatus, VpnStatus.connected);
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-127 le blocage laissé par un autre compte Windows '
      'n’est jamais repris par cette fenêtre', (tester) async {
    // Another account, or this one for the witness, left its kill switch on.
    // It then disconnects, and the network comes back.
    Future<_Harness> release({required bool foreign}) async {
      final h = _Harness(killSwitch: true, protocol: 'openvpn');
      h.wireGuard
        ..protectionActive = true
        ..ownedByAnotherUser = foreign
        ..failReconnect = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.runtimeOwnedByAnotherUser, foreign);
      if (foreign) expect(h.controller.errorMessage, otherSessionMessage);
      await _elapse(tester, h, const Duration(seconds: 8));
      if (foreign) {
        h.wireGuard
          ..protectionActive = false
          ..ownedByAnotherUser = false;
        await _elapse(tester, h, const Duration(seconds: 4));
        expect(h.controller.runtimeOwnedByAnotherUser, isFalse);
        expect(h.controller.vpnStatus, VpnStatus.disconnected);
      }
      h.wireGuard.failReconnect = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(minutes: 3));
      return h;
    }

    final witness = await release(foreign: false);
    expect(witness.controller.activeProtocol, VpnProtocol.wireGuard);
    witness.controller.dispose();

    final h = await release(foreign: true);
    // The saved session is verified again, and nothing else happens.
    expect(h.controller.profile, _profile);
    expect(h.wireGuard.reconnectCalls + h.wireGuard.connectCalls, 0);
    expect(h.openVpn.reconnectCalls + h.openVpn.importCalls, 0);
    expect(h.wireGuard.prepareCalls + h.openVpn.prepareCalls, 0);
    expect(h.controller.vpnStatus, VpnStatus.disconnected);
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-127 une reprise en attente est abandonnée quand le '
      'VPN passe à un autre compte Windows', (tester) async {
    // This account's own kill switch waits for the service to start.
    final h = _Harness(killSwitch: true);
    h.wireGuard
      ..protectionActive = true
      ..runtimeAbsent = true;
    h.openVpn.runtimeAbsent = true;
    await h.start();
    expect(h.controller.vpnStatus, VpnStatus.blocked);

    // Another account released it, then connected its own VPN.
    h.wireGuard
      ..runtimeAbsent = false
      ..connected = true
      ..ownedByAnotherUser = true;
    h.openVpn.runtimeAbsent = false;
    await _elapse(tester, h, const Duration(seconds: 8));
    expect(h.controller.runtimeOwnedByAnotherUser, isTrue);
    h.wireGuard
      ..connected = false
      ..protectionActive = false
      ..ownedByAnotherUser = false;
    await _elapse(tester, h, const Duration(seconds: 20));
    expect(h.controller.vpnStatus, VpnStatus.disconnected);

    await h.window.emit(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, h, const Duration(minutes: 3));
    expect(h.wireGuard.reconnectCalls + h.wireGuard.connectCalls, 0);
    expect(h.controller.vpnStatus, VpnStatus.disconnected);
    h.controller.dispose();
  });

  for (final tunnelUp in [false, true]) {
    final state = tunnelUp ? 'VPN connecté' : 'trafic bloqué';

    for (final onlyProtection in [false, true]) {
      final read = onlyProtection ? 'de la protection' : 'd’état';

      testWidgets('AUDIT8516-131 VPN d’un autre compte ($state) : une lecture '
          '$read sans réponse ne fige pas la fenêtre', (tester) async {
        final h = _Harness(killSwitch: true);
        h.wireGuard
          ..connected = tunnelUp
          ..protectionActive = true
          ..ownedByAnotherUser = true;
        await h.start();
        final shown = h.controller.vpnStatus;
        expect(shown, tunnelUp ? VpnStatus.connected : VpnStatus.blocked);

        void readable(bool value) {
          for (final native in <_NativeState>[h.wireGuard, h.openVpn]) {
            if (onlyProtection) {
              native.protectionUnreadable = !value;
            } else {
              native.statusUnavailable = !value;
            }
          }
        }

        // The service restarts: the reads of a few periods go unanswered.
        readable(false);
        for (var period = 0; period < 3; period++) {
          final reads = h.wireGuard.statusReads;
          await _elapse(tester, h, const Duration(seconds: 4));
          expect(h.wireGuard.statusReads, greaterThan(reads));
          expect(h.controller.runtimeOwnedByAnotherUser, isTrue);
          expect(h.controller.errorMessage, otherSessionMessage);
          expect(h.controller.canDisconnectVpn, isFalse);
        }
        if (!tunnelUp) expect(h.controller.vpnStatus, shown);

        readable(true);
        await _elapse(tester, h, const Duration(seconds: 4));
        expect(h.controller.runtimeOwnedByAnotherUser, isTrue);
        expect(h.controller.vpnStatus, shown);
        expect(h.controller.errorMessage, otherSessionMessage);

        // The window still follows the other account.
        h.wireGuard
          ..connected = false
          ..protectionActive = false
          ..ownedByAnotherUser = false;
        await _elapse(tester, h, const Duration(seconds: 4));
        expect(h.controller.runtimeOwnedByAnotherUser, isFalse);
        expect(h.controller.vpnStatus, VpnStatus.disconnected);
        expect(h.controller.requiresExplicitDisconnect, isFalse);
        expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
        h.controller.dispose();
      });
    }
  }

  for (final (code, needsUser) in [
    ('node_unavailable', false),
    ('device_limit', true),
  ]) {
    testWidgets('AUDIT151-87 sous kill switch, un refus $code '
        '${needsUser ? 'arrête' : 'n’arrête pas'} les réessais', (
      tester,
    ) async {
      final h = _Harness(killSwitch: true, protocol: 'auto')
        ..attachTunnel(VpnProtocol.openVpn, killSwitch: true);
      await h.start();
      h.api.registerResults = [
        ApiException(
          statusCode: needsUser ? 409 : 503,
          errorCode: code,
          observedHttpStatus: needsUser ? 409 : 503,
        ),
      ];
      await h.dropTunnel(VpnProtocol.openVpn);
      await _elapse(tester, h, const Duration(seconds: 120));
      expect(h.api.registerCalls, 5);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      await _elapse(tester, h, const Duration(minutes: 10));
      expect(h.api.registerCalls, needsUser ? 5 : greaterThan(8));
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.deviceEnrollmentIssue, isNotNull);
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  for (final protocol in ['wireguard', 'openvpn']) {
    final openVpn = protocol == 'openvpn';

    testWidgets('AUDIT8516-107 sans configuration de reprise ($protocol), la '
        'nouvelle tentative charge le compte et reconnecte sans lever le kill '
        'switch', (tester) async {
      final h = _Harness(killSwitch: true, protocol: protocol);
      final _NativeState native = openVpn ? h.openVpn : h.wireGuard;
      native
        ..protectionActive = true
        ..cacheAvailable = false;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, isNot(contains('Déconnectez-vous')));
      // The attempts of the cycle find nothing either; no slow one follows.
      await _elapse(tester, h, const Duration(minutes: 20));
      expect(native.reconnectCalls, 6);
      expect(h.apiCalls, isEmpty);
      expect(h.controller.profile, isNull);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.canRetryConnection, isTrue);

      // The API does not answer: still blocked, and a retry is still offered.
      h.api.offline = true;
      await h.controller.retryConnection();
      await _settle(tester, h.controller);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.canRetryConnection, isTrue);
      expect(native.protectionActive, isTrue);

      h.api.offline = false;
      final mark = h.log.length;
      await h.controller.retryConnection();
      await _settle(tester, h.controller);
      expect(h.since(mark).first, openVpn ? 'ovpn.prepare' : 'wg.prepare');
      expect(h.controller.profile, _profile);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(
        h.controller.activeProtocol,
        openVpn ? VpnProtocol.openVpn : VpnProtocol.wireGuard,
      );
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  // Windows restarted while the VPN was connected, then FuzeVPN opened: the
  // kill switch still blocks, and the service has nothing to resume.
  group('AUDIT8516-372 connexion au démarrage sous blocage', () {
    (_Harness, _NativeState) restarted(
      String protocol, {
      bool autoConnect = true,
      bool automaticReconnect = false,
      bool openVpn = false,
    }) {
      final h = _Harness(
        killSwitch: true,
        protocol: protocol,
        autoConnect: autoConnect,
        automaticReconnect: automaticReconnect,
      );
      final _NativeState native = openVpn || protocol == 'openvpn'
          ? h.openVpn
          : h.wireGuard;
      native
        ..protectionActive = true
        ..cacheAvailable = false;
      return (h, native);
    }

    int attempts(_Harness h) =>
        h.wireGuard.connectCalls + h.openVpn.importCalls;

    void expectNeverLifted(_Harness h, _NativeState native) {
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      expect(native.protectionActive, isTrue);
    }

    for (final protocol in ['wireguard', 'openvpn', 'auto']) {
      for (final automaticReconnect in [false, true]) {
        testWidgets(
          'elle part sans lever la protection ($protocol, reconnexion '
          'automatique $automaticReconnect)',
          (tester) async {
            final (h, native) = restarted(
              protocol,
              automaticReconnect: automaticReconnect,
            );
            await h.start();
            expect(
              h.controller.vpnStatus,
              VpnStatus.connected,
              reason: h.controller.errorMessage,
            );
            expect(h.controller.profile, _profile);
            expect(h.controller.errorMessage, isNull);
            expect(attempts(h), 1);
            expectNeverLifted(h, native);
            h.guard.expectResting(tester);

            // The launch is served once: a stop is not followed by anything.
            await h.controller.disconnectVpn();
            await h.window.emit(WindowsConnectivityEvent.networkAvailable);
            await _elapse(tester, h, const Duration(minutes: 3));
            expect(attempts(h), 1);
            expect(h.controller.vpnStatus, VpnStatus.disconnected);
            h.controller.dispose();
          },
        );
      }
    }

    for (final automaticReconnect in [false, true]) {
      testWidgets('AUDIT8516-384 elle part aussi quand Automatique était passé '
          'par OpenVPN (reconnexion automatique $automaticReconnect)', (
        tester,
      ) async {
        final (h, native) = restarted(
          'auto',
          automaticReconnect: automaticReconnect,
          openVpn: true,
        );
        await h.start();
        expect(
          h.controller.vpnStatus,
          VpnStatus.connected,
          reason: h.controller.errorMessage,
        );
        expect(h.controller.profile, _profile);
        expect(attempts(h), 1);
        expectNeverLifted(h, native);
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('le service encore en marche reprend son tunnel sans l’API', (
      tester,
    ) async {
      final (h, native) = restarted('openvpn');
      native.cacheAvailable = true;
      h.api.offline = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(native.reconnectCalls, 1);
      expect(attempts(h), 0);
      expectNeverLifted(h, native);
      h.controller.dispose();
    });

    for (final protocol in ['wireguard', 'openvpn']) {
      testWidgets('un seul essai, puis « Réessayer » ($protocol)', (
        tester,
      ) async {
        final (h, native) = restarted(protocol);
        h.api.offline = true;
        await h.start();
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(native.reconnectCalls, 1);
        expect(attempts(h), 0);
        expect(
          h.controller.errorMessage,
          'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.',
        );
        expectNeverLifted(h, native);

        h.api.offline = false;
        final mark = h.log.length;
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await h.window.emit(WindowsConnectivityEvent.systemResumed);
        await _elapse(tester, h, const Duration(minutes: 5));
        expect(h.since(mark), isEmpty);
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expectNeverLifted(h, native);

        expect(h.controller.offersRetryWhileBlocked, isTrue);
        await h.controller.retryConnection();
        await _settle(tester, h.controller);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        expectNeverLifted(h, native);
        h.controller.dispose();
      });

      testWidgets('elle attend le service que Windows n’a pas encore démarré '
          '($protocol)', (tester) async {
        final (h, native) = restarted(protocol);
        h.wireGuard.runtimeAbsent = true;
        h.openVpn.runtimeAbsent = true;
        await h.start();
        await _elapse(tester, h, const Duration(seconds: 20));
        // Any command would start the service.
        expect(h.log, isEmpty);
        expect(h.controller.vpnStatus, VpnStatus.blocked);

        h.wireGuard.runtimeAbsent = false;
        h.openVpn.runtimeAbsent = false;
        await _elapse(tester, h, const Duration(seconds: 6));
        expect(
          h.controller.vpnStatus,
          VpnStatus.connected,
          reason: h.controller.errorMessage,
        );
        expect(attempts(h), 1);
        expectNeverLifted(h, native);
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('avec la reconnexion automatique, un réseau en retard ne la '
        'fait pas abandonner', (tester) async {
      final (h, native) = restarted('openvpn', automaticReconnect: true);
      h.api.offline = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      await _elapse(tester, h, const Duration(minutes: 5));
      expect(attempts(h), 0);
      h.api.offline = false;
      await _elapse(tester, h, const Duration(seconds: 95));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(attempts(h), 1);
      expectNeverLifted(h, native);
      h.controller.dispose();
    });

    for (final protocol in ['wireguard', 'openvpn']) {
      testWidgets('AUDIT8516-390 un « Réessayer » avant le retour du réseau ne '
          'la fait pas abandonner ($protocol)', (tester) async {
        final (h, native) = restarted(protocol, automaticReconnect: true);
        h.api.offline = true;
        await h.start();
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        await h.controller.retryConnection();
        await _settle(tester, h.controller);
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        await _elapse(tester, h, const Duration(minutes: 5));
        expect(attempts(h), 0);
        h.api.offline = false;
        await _elapse(tester, h, const Duration(seconds: 95));
        expect(
          h.controller.vpnStatus,
          VpnStatus.connected,
          reason: h.controller.errorMessage,
        );
        expect(attempts(h), 1);
        expectNeverLifted(h, native);
        h.controller.dispose();
      });
    }

    for (final obstacle in [
      'option désactivée',
      'blocage d’un autre compte Windows',
      'aucune session enregistrée',
      '« Déconnecter » avant le démarrage du service',
    ]) {
      testWidgets('rien n’est envoyé : $obstacle', (tester) async {
        final (h, native) = restarted(
          'wireguard',
          autoConnect: !obstacle.startsWith('option'),
        );
        final stopped = obstacle.startsWith('«');
        if (obstacle.startsWith('aucune')) h.store.savedToken = null;
        native.ownedByAnotherUser = obstacle.startsWith('blocage');
        h.wireGuard.runtimeAbsent = stopped;
        h.openVpn.runtimeAbsent = stopped;
        await h.start();
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        if (stopped) {
          await h.controller.disconnectVpn();
          h.expectReleased();
          h.wireGuard.protectionActive = false;
        }
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await _elapse(tester, h, const Duration(minutes: 3));
        expect(attempts(h), 0);
        expect(h.wireGuard.reconnectCalls + h.openVpn.reconnectCalls, 0);
        expect(h.wireGuard.prepareCalls + h.openVpn.prepareCalls, 0);
        h.controller.dispose();
      });
    }
  });

  for (final (protocol, killSwitch) in [
    (VpnProtocol.wireGuard, false),
    (VpnProtocol.wireGuard, true),
    (VpnProtocol.openVpn, false),
    (VpnProtocol.openVpn, true),
  ]) {
    final action = killSwitch ? 'Réessayer' : 'Connexion rapide';
    final finding = protocol == VpnProtocol.wireGuard ? '113' : '396';

    testWidgets('AUDIT8516-$finding un clic sur $action pendant une coupure '
        'ne supprime pas la reconnexion automatique (${protocol.name}, '
        '${_label(killSwitch)})', (tester) async {
      // A one-minute outage; only the click tells the case from its witness.
      Future<(_Harness, int)> outage({required bool click}) async {
        final h = _Harness(
          killSwitch: killSwitch,
          protocol: protocol.name.toLowerCase(),
        )..attachTunnel(protocol, killSwitch: killSwitch);
        await h.start();
        expect(h.controller.vpnStatus, VpnStatus.connected);
        void network({required bool up}) {
          h.api.offline = !up;
          h.wireGuard
            ..failReconnect = !up
            ..failConnect = !up;
          h.openVpn
            ..failReconnect = !up
            ..importFailure = up ? null : 'openvpn_connect_failed';
        }

        int attempts() =>
            h.wireGuard.reconnectCalls +
            h.wireGuard.connectCalls +
            h.openVpn.reconnectCalls +
            h.openVpn.importCalls;

        network(up: false);
        await h.dropTunnel(protocol);
        // A first attempt fails, the next one is scheduled.
        await _elapse(tester, h, const Duration(seconds: 4));
        expect(h.wireGuard.reconnectCalls + h.openVpn.reconnectCalls, 1);
        expect(h.controller.isConnectionBusy, isFalse);
        if (click) {
          if (killSwitch) {
            expect(h.controller.vpnStatus, VpnStatus.blocked);
            expect(h.controller.canRetryConnection, isTrue);
            await h.controller.retryConnection();
          } else {
            await h.controller.quickConnect();
          }
          await _settle(tester, h.controller);
          expect(h.controller.vpnStatus, isNot(VpnStatus.connected));
        }
        await _elapse(tester, h, const Duration(seconds: 56));
        expect(h.controller.vpnStatus, isNot(VpnStatus.connected));

        // The network is back and Windows says so.
        final before = attempts();
        network(up: true);
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await _elapse(tester, h, const Duration(seconds: 120));
        return (h, attempts() - before);
      }

      // Witness: without the click, an attempt follows the network's return.
      final (witness, resumed) = await outage(click: false);
      expect(resumed, 1);
      expect(witness.controller.vpnStatus, VpnStatus.connected);
      witness.controller.dispose();

      final (h, attempts) = await outage(click: true);
      expect(h.controller.automaticReconnectEnabled, isTrue);
      if (killSwitch) {
        expect(
          h.wireGuard.protectionActive || h.openVpn.protectionActive,
          isTrue,
        );
      }
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      expect(
        attempts,
        greaterThan(0),
        reason:
            'aucune tentative en deux minutes après le retour du réseau : '
            'état ${h.controller.vpnStatus}, message '
            '« ${h.controller.errorMessage} »',
      );
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.activeProtocol, protocol);
      h.controller.dispose();
    });
  }

  for (final (protocol, killSwitch) in [
    (VpnProtocol.wireGuard, true),
    (VpnProtocol.wireGuard, false),
    // Without a kill switch, OpenVPN leaves no policy behind.
    (VpnProtocol.openVpn, true),
  ]) {
    /// Connected, then lost while the window was closed, which opens again.
    Future<_Harness> reopened(
      WidgetTester tester, {
      required bool automaticReconnect,
      bool network = true,
    }) async {
      final h = _Harness(
        killSwitch: killSwitch,
        protocol: protocol.name.toLowerCase(),
        automaticReconnect: automaticReconnect,
      )..attachTunnel(protocol, killSwitch: true);
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.loseTunnelUnseen(protocol);
      h.api.offline = !network;
      h.wireGuard.failReconnect = !network;
      h.openVpn.failReconnect = !network;
      await h.reopen(tester);
      return h;
    }

    int commands(_Harness h) =>
        h.wireGuard.reconnectCalls +
        h.wireGuard.connectCalls +
        h.wireGuard.prepareCalls +
        h.wireGuard.disconnectCalls +
        h.openVpn.reconnectCalls +
        h.openVpn.importCalls +
        h.openVpn.prepareCalls +
        h.openVpn.disconnectCalls;

    for (final unanswered in [false, true]) {
      testWidgets('AUDIT8516-397 une fenêtre rouverte après la perte du tunnel '
          'affiche celui que le moteur a rétabli (${protocol.name}, '
          '${_label(killSwitch)}, autre moteur sans réponse : $unanswered)', (
        tester,
      ) async {
        final other = protocol == VpnProtocol.wireGuard
            ? VpnProtocol.openVpn
            : VpnProtocol.wireGuard;
        final h = _Harness(
          killSwitch: killSwitch,
          protocol: protocol.name.toLowerCase(),
          automaticReconnect: false,
        )..loseTunnelUnseen(protocol);
        final _NativeState native = protocol == VpnProtocol.wireGuard
            ? h.wireGuard
            : h.openVpn;
        final _NativeState silent = other == VpnProtocol.wireGuard
            ? h.wireGuard
            : h.openVpn;
        silent.statusUnavailable = unanswered;
        await h.start();
        final lost = killSwitch ? VpnStatus.blocked : VpnStatus.error;
        expect(h.controller.vpnStatus, lost);
        silent.statusUnavailable = false;
        final message = h.controller.errorMessage;
        await _elapse(tester, h, const Duration(minutes: 2));
        expect(h.controller.vpnStatus, lost);
        expect(h.controller.errorMessage, message);

        native.connected = true;
        await _elapse(tester, h, const Duration(seconds: 15));
        expect(h.controller.vpnStatus, VpnStatus.connected);
        expect(h.controller.activeProtocol, protocol);
        expect(h.controller.errorMessage, isNull);
        // Only the display changed.
        expect(commands(h), 0);
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('AUDIT8516-405 the account is checked once the engine '
        'brought back a tunnel lost before the window opened '
        '(${protocol.name}, ${_label(killSwitch)})', (tester) async {
      final h = _Harness(
        killSwitch: killSwitch,
        protocol: protocol.name.toLowerCase(),
        automaticReconnect: false,
      )..loseTunnelUnseen(protocol);
      // The policy of the lost tunnel holds every request.
      h.api.offline = true;
      await h.start();
      expect(h.controller.savedSessionVerificationPending, isTrue);
      expect(h.controller.profile, isNull);
      final asked = h.apiCalls.length;
      await _elapse(tester, h, const Duration(minutes: 2));
      expect(h.apiCalls, hasLength(asked));

      final _NativeState native = protocol == VpnProtocol.wireGuard
          ? h.wireGuard
          : h.openVpn;
      native.connected = true;
      h.api.offline = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(seconds: 15));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.activeProtocol, protocol);
      expect(h.controller.profile, _profile);
      expect(h.controller.savedSessionVerificationPending, isFalse);
      expect(h.controller.locations, h.api.catalogue);
      expect(h.controller.devices, isNotEmpty);
      expect(commands(h), 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-405 the account is checked once a tunnel whose '
        'state was unknown is confirmed again (${protocol.name}, '
        '${_label(killSwitch)})', (tester) async {
      final h = _Harness(
        killSwitch: killSwitch,
        protocol: protocol.name.toLowerCase(),
        automaticReconnect: false,
      )..attachTunnel(protocol, killSwitch: killSwitch);
      h.api.offline = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.savedSessionVerificationPending, isTrue);
      h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = true;
      await _elapse(tester, h, const Duration(seconds: 20));
      expect(h.controller.vpnStatus, VpnStatus.error);
      h.api.offline = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(seconds: 5));
      expect(h.controller.profile, isNull);

      h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = false;
      await _elapse(tester, h, const Duration(seconds: 15));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.profile, _profile);
      expect(h.controller.locations, h.api.catalogue);
      expect(commands(h), 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-397 une fenêtre rouverte après la perte du tunnel '
        'le rétablit (${protocol.name}, ${_label(killSwitch)})', (
      tester,
    ) async {
      final h = await reopened(tester, automaticReconnect: true);
      await _elapse(tester, h, const Duration(seconds: 10));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.activeProtocol, protocol);
      expect(h.wireGuard.reconnectCalls + h.openVpn.reconnectCalls, 1);
      expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-397 une fenêtre rouverte pendant la coupure qui a '
        'fait perdre le tunnel le rétablit au retour du réseau '
        '(${protocol.name}, ${_label(killSwitch)})', (tester) async {
      final h = await reopened(
        tester,
        automaticReconnect: true,
        network: false,
      );
      await _elapse(tester, h, const Duration(minutes: 5));
      expect(
        h.controller.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.error,
      );
      h.api.offline = false;
      h.wireGuard.failReconnect = h.openVpn.failReconnect = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(seconds: 120));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.activeProtocol, protocol);
      if (killSwitch) {
        expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      }
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-397 une fenêtre rouverte après la perte du tunnel '
        'ne tente rien sans reconnexion automatique, ni après un arrêt '
        '(${protocol.name}, ${_label(killSwitch)})', (tester) async {
      final h = await reopened(tester, automaticReconnect: false);
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(minutes: 3));
      expect(commands(h), 0);
      expect(h.controller.canDisconnectVpn, isTrue);
      await h.controller.disconnectVpn();
      h.expectReleased();
      final after = commands(h);
      final reads = h.wireGuard.statusReads + h.openVpn.statusReads;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(minutes: 3));
      expect(commands(h), after);
      expect(h.wireGuard.statusReads + h.openVpn.statusReads, reads);
      h.expectReleased();
      h.controller.dispose();
    });
  }

  for (final killSwitch in [false, true]) {
    testWidgets('AUDIT8516-113 après un clic resté sans succès, les essais '
        'automatiques vont vers le serveur demandé (${_label(killSwitch)})', (
      tester,
    ) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      await h.controller.quickConnect();
      expect(h.controller.tunnelLocationId, _location.id);
      h.api.offline = true;
      h.wireGuard
        ..protectionActive = killSwitch
        ..failReconnect = true
        ..failConnect = true;
      await h.dropTunnel(VpnProtocol.wireGuard);
      await _elapse(tester, h, const Duration(seconds: 4));
      expect(h.wireGuard.reconnectCalls, 1);

      await h.controller.selectLocation(_otherLocation);
      if (killSwitch) {
        await h.controller.retryConnection();
      } else {
        await h.controller.quickConnect();
      }
      await _settle(tester, h.controller);
      expect(
        h.controller.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.error,
      );
      final mark = h.log.length;
      h.api.offline = false;
      h.wireGuard
        ..failReconnect = false
        ..failConnect = false;
      await _elapse(tester, h, const Duration(seconds: 10));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      // The service would have resumed the first server.
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.since(mark), contains('api.register'));
      expect(h.wireGuard.disconnectCalls, 0);
      h.controller.dispose();
    });
  }

  /// Chooses [location] while the recovery waits between two attempts. Under
  /// a block the list asks first whether to connect there at once: only the
  /// choice is made here.
  Future<void> chooseDuringRecovery(
    _Harness h,
    Location location, {
    required bool killSwitch,
  }) async {
    if (killSwitch) {
      await h.controller.selectLocation(location);
      return;
    }
    expect(
      await h.controller.prepareLocationChange(location),
      LocationChangePreparation.selectedLocally,
    );
  }

  for (final killSwitch in [true, false]) {
    testWidgets('AUDIT8516-136 un serveur choisi pendant la reprise est celui '
        'des essais suivants (${_label(killSwitch)})', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      await h.controller.quickConnect();
      expect(h.controller.tunnelLocationId, _location.id);
      h.wireGuard
        ..protectionActive = killSwitch
        ..failReconnect = true;
      await h.dropTunnel(VpnProtocol.wireGuard);
      await _elapse(tester, h, const Duration(seconds: 4));
      expect(h.wireGuard.reconnectCalls, 1);

      // Chosen in the list, without a click on Retry.
      await chooseDuringRecovery(h, _otherLocation, killSwitch: killSwitch);
      await _elapse(tester, h, const Duration(seconds: 10));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-136 revenir au serveur du tunnel perdu garde sa '
        'reprise par le service (${_label(killSwitch)})', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      await h.controller.quickConnect();
      h.wireGuard
        ..protectionActive = killSwitch
        ..failReconnect = true;
      await h.dropTunnel(VpnProtocol.wireGuard);
      await _elapse(tester, h, const Duration(seconds: 4));
      await chooseDuringRecovery(h, _otherLocation, killSwitch: killSwitch);
      await chooseDuringRecovery(h, _location, killSwitch: killSwitch);
      // The service needs no API for it.
      h.api.offline = true;
      h.wireGuard.failReconnect = false;
      await _elapse(tester, h, const Duration(seconds: 10));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      expect(h.wireGuard.reconnectCalls, 2);
      h.controller.dispose();
    });
  }

  /// An OpenVPN tunnel to Frankfurt is lost and [failures] attempts fail,
  /// then Paris is chosen in the list. Without a click on Connect or Retry
  /// ([clicked]), the next attempt starts the server change.
  Future<_Harness> moveDuringRecovery(
    WidgetTester tester, {
    required bool killSwitch,
    int failures = 1,
    bool clicked = false,
  }) async {
    final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
    await h.start();
    await h.controller.quickConnect();
    expect(h.controller.tunnelLocationId, _location.id);
    h.openVpn
      ..protectionActive = killSwitch
      ..failReconnect = true;
    await h.dropTunnel(VpnProtocol.openVpn);
    for (var i = 0; i < 60 && h.openVpn.reconnectCalls < failures; i++) {
      await _elapse(tester, h, const Duration(seconds: 1));
    }
    expect(h.openVpn.reconnectCalls, failures);
    h.openVpn.failReconnect = false;
    await chooseDuringRecovery(h, _otherLocation, killSwitch: killSwitch);
    if (clicked) {
      unawaited(
        killSwitch
            ? h.controller.retryConnection()
            : h.controller.quickConnect(),
      );
      await _settle(tester, h.controller);
      expect(h.api.moveCalls, 1);
    }
    for (var i = 0; i < 60 && h.api.moveCalls == 0; i++) {
      await _elapse(tester, h, const Duration(seconds: 1));
    }
    expect(h.api.moveCalls, 1);
    expect(h.controller.isLocationMigrationActive, isTrue);
    return h;
  }

  for (final killSwitch in [true, false]) {
    testWidgets('AUDIT8516-136 OpenVPN : le changement de serveur lancé par '
        'la reprise se termine sans autre essai (${_label(killSwitch)})', (
      tester,
    ) async {
      final h = await moveDuringRecovery(tester, killSwitch: killSwitch);
      final shown = killSwitch ? VpnStatus.blocked : VpnStatus.disconnected;

      // The server takes its time: the change keeps its own notice.
      h.statuses.clear();
      final started = h.log.length;
      for (var second = 0; second < 60; second++) {
        if (second == 10) h.api.moveStatuses = const ['activating'];
        if (second == 20 || second == 40) {
          await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        }
        if (second == 30) {
          await h.window.emit(WindowsConnectivityEvent.systemResumed);
        }
        expect(h.controller.vpnStatus, shown, reason: 'après $second s');
        expect(
          h.controller.errorMessage,
          killSwitch ? startsWith('Le changement de serveur continue.') : null,
          reason: 'après $second s',
        );
        await _elapse(tester, h, const Duration(seconds: 1));
      }
      expect(h.controller.locationMigrationMessage, contains('Paris 1'));
      expect(h.controller.locationMigrationError, isNull);
      expect(h.statuses.toSet(), {shown});
      expect(
        h.since(started).where((call) => call.startsWith('ovpn.')),
        isEmpty,
      );

      h.api.moveStatuses = const ['ready'];
      await _elapse(tester, h, const Duration(seconds: 4));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);

      // The recovery is over: nothing touches the new tunnel.
      h.statuses.clear();
      h.openVpn.failReconnect = true;
      final connected = h.log.length;
      await _elapse(tester, h, const Duration(minutes: 5));
      expect(h.since(connected), isEmpty);
      expect(h.statuses.toSet().difference({VpnStatus.connected}), isEmpty);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.errorMessage, isNull);
      expect(h.api.moveCalls, 1);
      expect(h.openVpn.reconnectCalls, 1);
      expect(h.openVpn.importCalls, 2);
      expect(h.openVpn.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-136 OpenVPN : la reprise repart quand le '
        'changement de serveur échoue (${_label(killSwitch)})', (tester) async {
      final h = await moveDuringRecovery(tester, killSwitch: killSwitch);
      await _elapse(tester, h, const Duration(seconds: 30));
      expect(h.openVpn.reconnectCalls, 1);
      // The server gives up: this PC stays on its first server.
      h.api.moveStatuses = const ['blocked'];
      await _elapse(tester, h, const Duration(seconds: 15));
      expect(h.controller.isLocationMigrationActive, isFalse);
      expect(h.controller.selectedLocation?.id, _location.id);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      expect(h.openVpn.reconnectCalls, 2);
      // The change that failed is not asked for again.
      expect(h.api.moveCalls, 1);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-136 OpenVPN : la reprise repart quand la connexion '
        'qui suit le changement échoue (${_label(killSwitch)})', (
      tester,
    ) async {
      // The last attempt of the cycle is the one that starts the change.
      final h = await moveDuringRecovery(
        tester,
        killSwitch: killSwitch,
        failures: 4,
      );
      await _elapse(tester, h, const Duration(seconds: 30));
      h.openVpn.importFailure = 'openvpn_connection_failed';
      h.api.moveStatuses = const ['ready'];
      await _elapse(tester, h, const Duration(seconds: 3));
      expect(h.controller.isLocationMigrationActive, isFalse);
      expect(
        h.controller.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.error,
      );
      h.openVpn.importFailure = null;
      await _elapse(tester, h, const Duration(seconds: 15));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.openVpn.reconnectCalls, 4);
      expect(h.api.moveCalls, 1);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  for (final killSwitch in [true, false]) {
    testWidgets('AUDIT8516-136 OpenVPN, after a click: the recovery goes on '
        'when the server gives up the change (${_label(killSwitch)})', (
      tester,
    ) async {
      final h = await moveDuringRecovery(
        tester,
        killSwitch: killSwitch,
        clicked: true,
      );
      final attempts = h.openVpn.reconnectCalls;
      await _elapse(tester, h, const Duration(seconds: 30));
      // Nothing else is attempted while the change goes on.
      expect(h.openVpn.reconnectCalls, attempts);
      expect(h.controller.isLocationMigrationActive, isTrue);
      h.api.moveStatuses = const ['blocked'];
      await _elapse(tester, h, const Duration(seconds: 60));
      expect(h.controller.isLocationMigrationActive, isFalse);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      expect(h.api.moveCalls, 1);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-136 OpenVPN, after a click: the recovery goes on '
        'when the connection after the change fails (${_label(killSwitch)})', (
      tester,
    ) async {
      final h = await moveDuringRecovery(
        tester,
        killSwitch: killSwitch,
        clicked: true,
      );
      await _elapse(tester, h, const Duration(seconds: 30));
      h.openVpn.importFailure = 'openvpn_connection_failed';
      h.api.moveStatuses = const ['ready'];
      await _elapse(tester, h, const Duration(seconds: 3));
      expect(h.controller.isLocationMigrationActive, isFalse);
      expect(
        h.controller.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.error,
      );
      h.openVpn.importFailure = null;
      await _elapse(tester, h, const Duration(seconds: 60));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.api.moveCalls, 1);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-136 OpenVPN, after a click: a stop during the '
        'change leaves nothing to reconnect (${_label(killSwitch)})', (
      tester,
    ) async {
      for (final outcome in ['ready', 'blocked']) {
        final h = await moveDuringRecovery(
          tester,
          killSwitch: killSwitch,
          clicked: true,
        );
        await _elapse(tester, h, const Duration(seconds: 10));
        expect(h.controller.canDisconnectVpn, isTrue);
        await h.controller.disconnectVpn();
        final stopped = h.log.length;
        h.api.moveStatuses = [outcome];
        await _elapse(tester, h, const Duration(seconds: 30));
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await _elapse(tester, h, const Duration(minutes: 3));
        expect(
          h.since(stopped).where((call) => call.startsWith('ovpn.')),
          isEmpty,
          reason: outcome,
        );
        expect(h.controller.vpnStatus, VpnStatus.disconnected);
        h.guard.expectResting(tester);
        h.controller.dispose();
      }
    });
  }

  testWidgets('AUDIT8516-136 OpenVPN : un refus que seul l’utilisateur peut '
      'lever, après le changement, arrête la reprise', (tester) async {
    final h = await moveDuringRecovery(tester, killSwitch: true);
    h.api.createResults = const [
      ApiException(
        statusCode: 409,
        errorCode: 'openvpn_profile_revoked',
        observedHttpStatus: 409,
      ),
    ];
    final created = h.api.createCalls;
    h.api.moveStatuses = const ['ready'];
    await _elapse(tester, h, const Duration(seconds: 4));
    h.statuses.clear();
    await _elapse(tester, h, const Duration(minutes: 5));
    expect(h.api.createCalls, created + 1);
    expect(h.statuses.toSet().difference({VpnStatus.blocked}), isEmpty);
    expect(
      h.controller.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.openVpnProfileRevoked,
    );
    expect(h.controller.vpnStatus, VpnStatus.blocked);
    h.guard.expectResting(tester);
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-136 sans compte vérifié sous kill switch, la reprise '
      'attend le serveur choisi sans revenir au précédent', (tester) async {
    final h = _Harness(killSwitch: true);
    h.api.offline = true;
    h.wireGuard
      ..protectionActive = true
      ..failReconnect = true;
    await h.start();
    expect(h.controller.profile, isNull);
    expect(h.controller.vpnStatus, VpnStatus.blocked);
    await h.controller.selectLocation(_otherLocation);
    final reconnects = h.wireGuard.reconnectCalls;
    h.wireGuard.failReconnect = false;
    await _elapse(tester, h, const Duration(seconds: 10));
    expect(h.controller.vpnStatus, VpnStatus.blocked);
    expect(h.wireGuard.reconnectCalls, reconnects);
    expect(h.wireGuard.connectCalls, 0);
    expect(h.wireGuard.protectionActive, isTrue);

    h.api.offline = false;
    await _elapse(tester, h, const Duration(minutes: 2));
    expect(h.controller.vpnStatus, VpnStatus.connected);
    expect(h.controller.tunnelLocationId, _otherLocation.id);
    expect(h.wireGuard.reconnectCalls, reconnects);
    expect(h.wireGuard.disconnectCalls, 0);
    h.controller.dispose();
  });

  // What the user has to do is said as soon as an automatic attempt fails.
  // Anything else keeps the general phrase (null).
  for (final (protocol, code, stage, cause) in [
    (
      VpnProtocol.wireGuard,
      'tunnel_handshake_timeout',
      'other_vpn_active',
      otherVpnActiveMessage,
    ),
    (
      VpnProtocol.wireGuard,
      'tunnel_failure',
      'adapter_pending',
      adapterPendingMessage,
    ),
    (
      VpnProtocol.wireGuard,
      'runtime_unavailable',
      null,
      installedFileMissingMessage,
    ),
    (
      VpnProtocol.wireGuard,
      'service_configuration_mismatch',
      null,
      localServiceUnavailableMessage,
    ),
    (
      VpnProtocol.wireGuard,
      portableFileUnavailableCode,
      null,
      portableFileUnavailableMessage,
    ),
    (
      VpnProtocol.wireGuard,
      installedCopyActiveCode,
      null,
      installedCopyActiveMessage,
    ),
    (VpnProtocol.wireGuard, 'tunnel_handshake_timeout', null, null),
    (VpnProtocol.wireGuard, 'tunnel_failure', 'other', null),
    (
      VpnProtocol.openVpn,
      'openvpn_no_server_response',
      'other_vpn_active',
      otherVpnActiveMessage,
    ),
    (
      VpnProtocol.openVpn,
      'runtime_unavailable',
      null,
      installedFileMissingMessage,
    ),
    (
      VpnProtocol.openVpn,
      portableFolderUnsupportedCode,
      null,
      portableFolderUnsupportedMessage,
    ),
    for (final code in const [
      'openvpn_adapter_failed',
      'openvpn_certificate_expired',
      'openvpn_client_certificate_rejected',
      'openvpn_driver_restart_required',
    ])
      (VpnProtocol.openVpn, code, null, openVpnPlatformErrorMessage(code)),
    (VpnProtocol.openVpn, 'openvpn_no_server_response', null, null),
    (VpnProtocol.openVpn, 'openvpn_connection_failed', null, null),
  ]) {
    for (final killSwitch in [true, false]) {
      testWidgets('AUDIT8516-234 AUDIT8516-279 an automatic attempt that fails '
          '(${protocol.name}, $code, $stage) ${cause == null ? 'keeps the '
                    'general phrase' : 'says what to do'} '
          '(${_label(killSwitch)})', (tester) async {
        final openVpn = protocol == VpnProtocol.openVpn;
        final h = _Harness(
          killSwitch: killSwitch,
          protocol: openVpn ? 'openvpn' : 'wireguard',
        )..attachTunnel(protocol, killSwitch: killSwitch);
        await h.start();
        await h.dropTunnel(protocol);
        final native = openVpn
            ? h.openVpn as _NativeState
            : h.wireGuard as _NativeState;
        native
          ..failReconnect = true
          ..reconnectFailure = code
          ..failureDetails = stage == null ? null : {'stage': stage};
        // A configuration asked for again would not get any further.
        h.wireGuard
          ..failConnect = true
          ..connectFailure = code;
        await tester.pump(const Duration(seconds: 3));
        await _settle(tester, h.controller);
        expect(native.reconnectCalls, 1);
        final shown = killSwitch ? VpnStatus.blocked : VpnStatus.error;
        final message =
            cause ??
            (killSwitch
                ? 'La reconnexion automatique a échoué. Le kill switch bloque '
                      'toujours le trafic réseau.'
                // The configuration was asked for again, and tried.
                : code == 'tunnel_handshake_timeout'
                ? wireGuardPlatformErrorMessage(code)
                : 'La reconnexion automatique n’a pas pu être terminée. '
                      'Réessayez.');
        expect(h.controller.vpnStatus, shown);
        expect(h.controller.errorMessage, message);
        expect(native.protectionActive, killSwitch);
        if (code.contains('certificate')) {
          // The next attempt renews that certificate instead.
          h.controller.dispose();
          return;
        }

        // The same rhythm as before, then the VPN comes back by itself.
        await tester.pump(const Duration(seconds: 5));
        expect(native.reconnectCalls, 1);
        await tester.pump(const Duration(seconds: 1));
        await _settle(tester, h.controller);
        expect(native.reconnectCalls, 2);
        expect(h.controller.vpnStatus, shown);
        expect(h.controller.errorMessage, message);
        native.failReconnect = false;
        h.wireGuard.failConnect = false;
        await tester.pump(const Duration(seconds: 12));
        await _settle(tester, h.controller);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        expect(h.controller.errorMessage, isNull);
        h.controller.dispose();
      });
    }
  }

  for (final (protocol, code, stage, cause) in [
    (
      VpnProtocol.wireGuard,
      'tunnel_handshake_timeout',
      'other_vpn_active',
      otherVpnActiveMessage,
    ),
    (
      VpnProtocol.wireGuard,
      'runtime_unavailable',
      null,
      installedFileMissingMessage,
    ),
    (
      VpnProtocol.openVpn,
      'openvpn_adapter_failed',
      null,
      openVpnPlatformErrorMessage('openvpn_adapter_failed'),
    ),
  ]) {
    for (final killSwitch in [true, false]) {
      testWidgets('AUDIT8516-234 AUDIT8516-279 an automatic attempt that makes '
          'a full connection says what to do (${protocol.name}, $code) '
          '(${_label(killSwitch)})', (tester) async {
        final openVpn = protocol == VpnProtocol.openVpn;
        final h = _Harness(
          killSwitch: killSwitch,
          protocol: openVpn ? 'openvpn' : 'wireguard',
        )..attachTunnel(protocol, killSwitch: killSwitch);
        await h.start();
        final native = openVpn
            ? h.openVpn as _NativeState
            : h.wireGuard as _NativeState;
        // The service has nothing to resume.
        native
          ..cacheAvailable = false
          ..failureDetails = stage == null ? null : {'stage': stage};
        h.wireGuard
          ..failConnect = true
          ..connectFailure = code;
        h.openVpn.importFailure = code;
        await h.dropTunnel(protocol);
        await _elapse(tester, h, const Duration(seconds: 4));
        expect(h.wireGuard.connectCalls + h.openVpn.importCalls, 1);
        expect(
          h.controller.vpnStatus,
          killSwitch ? VpnStatus.blocked : VpnStatus.error,
        );
        expect(h.controller.errorMessage, cause);
        h.controller.dispose();
      });
    }
  }

  testWidgets('AUDIT8516-138 la reprise automatique ne recrée pas seule '
      'l’identité d’un PC retiré du compte', (tester) async {
    const revoked = ApiException(
      statusCode: 409,
      errorCode: 'device_identity_revoked',
      observedHttpStatus: 409,
    );
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    await h.start();
    // The service has nothing to resume: the attempt needs an enrollment.
    h.wireGuard.cacheAvailable = false;
    h.api.registerResults = const [revoked, revoked, _configuration];
    await h.dropTunnel(VpnProtocol.wireGuard);
    await _elapse(tester, h, const Duration(minutes: 3));
    expect(h.api.registerCalls, 1);
    expect(h.wireGuard.identityRecreations, 0);
    expect(
      h.controller.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.deviceRemoved,
    );
    expect(h.controller.vpnStatus, VpnStatus.disconnected);
    h.guard.expectResting(tester);

    // Asked for, the same connection renews the identity as before.
    await h.controller.quickConnect();
    await _settle(tester, h.controller);
    expect(h.wireGuard.identityRecreations, 1);
    expect(h.api.registerCalls, 3);
    expect(h.controller.vpnStatus, VpnStatus.connected);
    h.controller.dispose();
  });

  for (final killSwitch in [true, false]) {
    testWidgets('AUDIT8516-134 un refus après un recul de l’horloge en dit la '
        'cause (${_label(killSwitch)})', (tester) async {
      // A failed native connect waits in fake time before it settles.
      Future<void> connect(_Harness h) async {
        unawaited(
          killSwitch
              ? h.controller.retryConnection()
              : h.controller.quickConnect(),
        );
        await _settle(tester, h.controller);
      }

      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      await h.controller.quickConnect();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      // The tunnel lives on: the server knows a later time than the connect.
      h.clock.advance(const Duration(minutes: 40));
      await h.controller.checkTunnelHealthNow();

      // Windows corrects its clock: the server refuses the next handshakes.
      h.clock.advance(const Duration(minutes: -30));
      h.wireGuard
        ..protectionActive = killSwitch
        ..failReconnect = true
        ..reconnectFailure = 'tunnel_handshake_timeout'
        ..failConnect = true
        ..connectFailure = 'tunnel_handshake_timeout';
      await h.dropTunnel(VpnProtocol.wireGuard);
      await _elapse(tester, h, const Duration(seconds: 4));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.errorMessage, _clockSetBackMessage);
      expect(h.controller.vpnStatus == VpnStatus.blocked, killSwitch);

      // A connection asked for gets the same explanation.
      final connects = h.wireGuard.connectCalls;
      await connect(h);
      expect(h.wireGuard.connectCalls, connects + 1);
      expect(h.controller.errorMessage, _clockSetBackMessage);

      // Another failure, or the same one at the right time, does not.
      h.wireGuard.connectFailure = 'wireguard_start_failed';
      await connect(h);
      expect(h.controller.errorMessage, isNot(_clockSetBackMessage));
      h.wireGuard.connectFailure = 'tunnel_handshake_timeout';
      h.clock.advance(const Duration(minutes: 31));
      await connect(h);
      expect(h.controller.errorMessage, isNot(_clockSetBackMessage));
      h.controller.dispose();
    });
  }

  testWidgets('AUDIT8516-134 un recul de l’horloge entre deux lancements est '
      'reconnu, jusqu’à la connexion suivante', (tester) async {
    final h = _Harness(killSwitch: false);
    h.store.tunnelClockValue = h.clock.value.add(const Duration(hours: 1));
    h.wireGuard
      ..failConnect = true
      ..connectFailure = 'tunnel_handshake_timeout';
    await h.start();
    unawaited(h.controller.quickConnect());
    await _settle(tester, h.controller);
    expect(h.controller.errorMessage, _clockSetBackMessage);

    // The server accepted this time after all: it is the new reference.
    h.wireGuard.failConnect = false;
    await h.controller.quickConnect();
    expect(h.controller.vpnStatus, VpnStatus.connected);
    expect(h.store.tunnelClockValue, h.clock.value);
    await h.controller.disconnectVpn();
    h.wireGuard.failConnect = true;
    unawaited(h.controller.quickConnect());
    await _settle(tester, h.controller);
    expect(h.controller.errorMessage, isNot(_clockSetBackMessage));
    h.controller.dispose();
  });

  for (final ending in ['refus du compte', 'annulation', 'arrêt demandé']) {
    testWidgets('AUDIT8516-113 un clic terminé par : $ending, ne relance pas '
        'la reconnexion automatique', (tester) async {
      final h = _Harness(killSwitch: false)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
      await h.start();
      h.wireGuard.failReconnect = true;
      await h.dropTunnel(VpnProtocol.wireGuard);
      await _elapse(tester, h, const Duration(seconds: 4));
      expect(h.wireGuard.reconnectCalls, 1);

      switch (ending) {
        case 'refus du compte':
          h.api.registerResults = const [
            ApiException(
              statusCode: 409,
              errorCode: 'device_limit',
              observedHttpStatus: 409,
            ),
          ];
          await h.controller.quickConnect();
          await _settle(tester, h.controller);
          expect(h.controller.deviceEnrollmentIssue, isNotNull);
        case 'annulation':
          h.wireGuard
            ..failConnect = true
            ..connectFailure = 'connection_cancelled';
          await h.controller.quickConnect();
          await _settle(tester, h.controller);
          expect(h.controller.vpnStatus, VpnStatus.disconnected);
        case _:
          h.wireGuard.connectGate.arm();
          final connecting = h.controller.quickConnect();
          await h.wireGuard.connectGate.reached;
          final stopping = h.controller.disconnectVpn();
          h.wireGuard.connectGate.open();
          await _settle(tester, h.controller);
          await connecting;
          await stopping;
          h.expectReleased();
      }
      final registered = h.api.registerCalls;
      h.wireGuard
        ..failReconnect = false
        ..failConnect = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, h, const Duration(minutes: 3));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.api.registerCalls, registered);
      expect(h.controller.activeProtocol, isNull);
      h.controller.dispose();
    });
  }

  group('NetworkProtectionStatus.runtimeAbsent', () {
    test('est absent par défaut et lu seulement comme booléen', () {
      final ordinary = NetworkProtectionStatus.fromMap(const {
        'active': true,
        'killSwitch': true,
        'phase': 'prepared',
      });
      expect(ordinary.runtimeAbsent, isFalse);
      final persisted = NetworkProtectionStatus.fromMap(const {
        'active': true,
        'killSwitch': true,
        'phase': 'prepared',
        'ownedByAnotherUser': false,
        'runtimeAbsent': true,
      });
      expect(persisted.runtimeAbsent, isTrue);
      expect(persisted.blocksTraffic, isTrue);
      expect(
        () => NetworkProtectionStatus.fromMap(const {
          'active': true,
          'killSwitch': true,
          'phase': 'prepared',
          'runtimeAbsent': 'true',
        }),
        throwsFormatException,
      );
    });
  });

  for (final killSwitch in [true, false]) {
    final mode = _label(killSwitch);

    testWidgets('T1 annuler pendant la vérification de l’abonnement arrête '
        'sans rien préparer ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      h.api.subscriptionGate.arm();
      final connecting = h.controller.quickConnect();
      await h.api.subscriptionGate.reached;
      expect(h.controller.vpnStatus, VpnStatus.preparing);
      expect(h.controller.canCancelConnection, isTrue);
      expect(h.controller.canDisconnectVpn, isTrue);
      // Nothing is armed yet: the window offers Cancel, not Disconnect.
      expect(h.controller.requiresExplicitDisconnect, isFalse);
      final mark = h.log.length;

      final stopping = h.controller.disconnectVpn();
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);
      expect(h.controller.canCancelConnection, isFalse);
      expect(h.controller.canDisconnectVpn, isFalse);
      expect(h.controller.isStoppingVpn, isTrue);
      // The subscription is only read: its answer is not waited for.
      await _settle(tester, h.controller);
      expect(h.api.subscriptionGate.holding, isTrue);
      expect(h.controller.vpnStatus, VpnStatus.disconnected);
      h.api.subscriptionGate.open();
      await stopping;
      await connecting;

      // Both protocols are asked to stop, and nothing else happened.
      expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      expect(h.wireGuard.prepareCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.openVpn.importCalls, 0);
      expect(h.controller.isStoppingVpn, isFalse);
      expect(h.controller.errorMessage, isNull);
      h.expectReleased();
      h.guard.expectResting(tester);
      expect(h.statuses, isNot(contains(VpnStatus.connected)));
      h.controller.dispose();
    });

    for (final step in ['la liste des appareils', 'la création du profil']) {
      testWidgets('T2 annuler OpenVPN pendant $step libère les protections '
          'sans autre requête ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
        await h.start();
        final gate = step == 'la liste des appareils'
            ? h.api.devicesGate
            : h.api.createGate;
        gate.arm();
        final connecting = h.controller.quickConnect();
        await gate.reached;
        // The kill switch is armed before any enrollment request.
        expect(h.openVpn.protectionActive, killSwitch);
        expect(h.controller.requiresExplicitDisconnect, killSwitch);
        expect(h.controller.canCancelConnection, isTrue);
        final mark = h.log.length;

        final stopping = h.controller.disconnectVpn();
        expect(h.controller.vpnStatus, VpnStatus.disconnecting);
        gate.open();
        await stopping;
        await connecting;

        expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
        expect(h.openVpn.importCalls, 0);
        h.expectReleased();
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    for (final (read, blocking) in [
      ('subscription', false),
      ('device list', killSwitch),
      ('session', false),
    ]) {
      for (final answer in ['comes', 'refuses the session', 'fails']) {
        testWidgets('AUDIT8516-141 the stop never waits for the $read, and an '
            'answer that $answer later changes nothing ($mode)', (
          tester,
        ) async {
          final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
          await h.start();
          final gate = switch (read) {
            'subscription' => h.api.subscriptionGate,
            'device list' => h.api.devicesGate,
            _ => h.store.tokenGate,
          }..arm();
          final connecting = h.controller.quickConnect();
          await _held(tester, gate);
          expect(h.controller.requiresExplicitDisconnect, blocking);
          final mark = h.log.length;

          final stopping = h.controller.disconnectVpn();
          await _settle(tester, h.controller);
          expect(gate.holding, isTrue);
          expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
          h.expectReleased();
          await stopping;
          await connecting;

          h.api
            ..unauthorized = answer == 'refuses the session'
            ..offline = answer == 'fails';
          final from = h.statuses.length;
          gate.open();
          await tester.pump(const Duration(seconds: 120));
          await tester.pump();
          expect(h.statuses.skip(from), everyElement(VpnStatus.disconnected));
          expect(h.since(mark).where((call) => !call.startsWith('api.')), [
            'wg.disconnect',
            'ovpn.disconnect',
          ]);
          expect(h.api.createCalls, 0);
          expect(h.api.moveCalls, 0);
          h.expectReleased();
          h.guard.expectResting(tester);
          h.controller.dispose();
        });
      }
    }

    testWidgets('AUDIT8516-141 the stop never waits for a server list that '
        'was still missing ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      h.store.savedLocation = null;
      h.api.catalogue = const [];
      await h.start();
      expect(h.controller.selectedLocation, isNull);
      h.api.locationsGate.arm();
      final connecting = h.controller.quickConnect();
      await _held(tester, h.api.locationsGate);
      final mark = h.log.length;

      final stopping = h.controller.disconnectVpn();
      await tester.pump(const Duration(seconds: 1));
      final early = (h.api.locationsGate.holding, h.controller.vpnStatus);
      h.api
        ..catalogue = const [_location, _otherLocation]
        ..locationsGate.open();
      await stopping;
      await connecting;
      expect(early, (true, VpnStatus.disconnected));
      // The list still fills when it comes.
      await tester.pump(const Duration(seconds: 1));
      expect(h.controller.locations, hasLength(2));
      expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    for (final read in ['session', 'progress', 'device list']) {
      testWidgets('AUDIT8516-141 the stop never waits for the $read of a '
          'server change found again ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
        await h.start();
        // A change to Paris that this window has not followed yet.
        await h.controller.selectLocation(_otherLocation);
        h.store.savedMove = StoredLocationMigration(
          migrationId: 'migration-cancel',
          deviceId: _device.deviceId,
          targetLocationId: _otherLocation.id,
          userId: _profile.userId,
        );
        h.api
          ..moveStatuses = const ['blocked']
          ..devicesGate.arm();
        final connecting = h.controller.quickConnect();
        await _held(tester, h.api.devicesGate);
        final gate = switch (read) {
          'session' => h.store.tokenGate,
          _ => h.api.moveReadGate,
        }..arm();
        h.api.devicesGate.open();
        await _held(tester, gate);
        if (read == 'device list') {
          h.api.devicesGate.arm();
          gate.open();
          await _held(tester, h.api.devicesGate);
        }
        final held = read == 'device list' ? h.api.devicesGate : gate;

        final stopping = h.controller.disconnectVpn();
        await tester.pump(const Duration(seconds: 1));
        final early = (held.holding, h.controller.vpnStatus);
        held.open();
        await stopping;
        await connecting;
        expect(early, (true, VpnStatus.disconnected));
        // The change is followed to its end, and nothing connects after it.
        await tester.pump(const Duration(seconds: 120));
        await tester.pump();
        expect(h.controller.isLocationMigrationActive, isFalse);
        expect(h.controller.selectedLocation?.id, _location.id);
        expect(h.store.savedMove, isNull);
        expect(h.api.moveCalls, 0);
        expect(h.openVpn.importCalls + h.openVpn.reconnectCalls, 0);
        h.expectReleased();
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('AUDIT8516-141 a session refused while the stop disconnects '
        'still ends disconnected ($mode)', (tester) async {
      const channel = MethodChannel('tray_manager');
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (_) async => null);
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
      await h.start();
      h.controller.windowsNotificationsEnabled = true;
      final tray = TrayController(h.controller, window: h.window);
      await tray.initialize();
      h.api.devicesGate.arm();
      final connecting = h.controller.quickConnect();
      await h.api.devicesGate.reached;
      h.openVpn.disconnectGate.arm();
      final stopping = h.controller.disconnectVpn();
      await _held(tester, h.openVpn.disconnectGate);
      h.api.unauthorized = true;
      h.api.devicesGate.open();
      await tester.pump(const Duration(seconds: 1));
      expect(h.controller.profile, isNull);
      expect(h.controller.isStoppingVpn, isTrue);
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);

      h.openVpn.disconnectGate.open();
      await _settle(tester, h.controller);
      await stopping;
      await connecting;
      await tester.pump(const Duration(seconds: 30));
      h.expectReleased();
      expect(h.controller.isSettlingExpiredConnection, isFalse);
      // AUDIT8516-391: a stop on purpose is no failed connection.
      expect(h.window.notifications, isEmpty);
      tray.dispose();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-141 a registration in flight is still waited for '
        '($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      h.api.registerGate.arm();
      final connecting = h.controller.quickConnect();
      await h.api.registerGate.reached;
      final mark = h.log.length;
      final stopping = h.controller.disconnectVpn();
      await tester.pump(const Duration(seconds: 15));
      expect(h.since(mark), isEmpty);
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);

      h.api.registerGate.open();
      await stopping;
      await connecting;
      expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    for (final late in ['réussit', 'échoue']) {
      testWidgets('T3/T4 annuler pendant un import OpenVPN qui $late ensuite '
          'finit déconnecté ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
        await h.start();
        if (late == 'échoue') {
          h.openVpn.importFailure = 'openvpn_connection_timeout';
        }
        h.openVpn.importGate.arm();
        final connecting = h.controller.quickConnect();
        await h.openVpn.importGate.reached;
        expect(h.controller.vpnStatus, VpnStatus.connecting);
        expect(h.controller.canCancelConnection, isTrue);
        final mark = h.log.length;

        final stopping = h.controller.disconnectVpn();
        // The native call cannot be aborted: the stop waits behind it.
        await tester.pump(const Duration(seconds: 20));
        expect(h.since(mark), isEmpty);
        expect(h.controller.vpnStatus, VpnStatus.disconnecting);
        h.openVpn.importGate.open();
        await stopping;
        await connecting;

        // The disconnect runs after the import, so that a tunnel that came
        // up late is stopped and its policy released.
        expect(h.since(mark), [
          if (late == 'réussit') 'ovpn.import:done',
          'wg.disconnect',
          'ovpn.disconnect',
        ]);
        expect(h.statuses, isNot(contains(VpnStatus.connected)));
        expect(h.statuses, isNot(contains(VpnStatus.blocked)));
        h.expectReleased();
        // Nothing was scheduled by the cancelled attempt.
        final settled = h.log.length;
        await tester.pump(const Duration(seconds: 120));
        expect(h.since(settled), isEmpty);
        h.expectReleased();
        h.guard.expectResting(tester);
        h.controller.dispose();
      });

      testWidgets('T5 annuler pendant une connexion WireGuard qui $late '
          'ensuite finit déconnecté ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch);
        await h.start();
        h.wireGuard.failConnect = late == 'échoue';
        h.wireGuard.connectGate.arm();
        final connecting = h.controller.quickConnect();
        await h.wireGuard.connectGate.reached;
        expect(h.controller.vpnStatus, VpnStatus.connecting);
        final mark = h.log.length;

        final stopping = h.controller.disconnectVpn();
        await tester.pump(const Duration(seconds: 20));
        expect(h.since(mark), isEmpty);
        h.wireGuard.connectGate.open();
        await stopping;
        await connecting;

        expect(h.since(mark), [
          if (late == 'réussit') 'wg.connect:done',
          'wg.disconnect',
          'ovpn.disconnect',
        ]);
        expect(h.statuses, isNot(contains(VpnStatus.connected)));
        expect(h.statuses, isNot(contains(VpnStatus.blocked)));
        h.expectReleased();
        final settled = h.log.length;
        await tester.pump(const Duration(seconds: 120));
        expect(h.since(settled), isEmpty);
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('T6 AUDIT8516-408 annuler pendant l’attente du profil en '
        'préparation met fin aussitôt à la commande, sans nouvelle création '
        '($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch, protocol: 'openvpn');
      await h.start();
      h.api.createResults = [_profilePending, _activation];
      final connecting = h.controller.quickConnect();
      await tester.pump();
      expect(h.api.createCalls, 1);
      expect(h.controller.isConnectionBusy, isTrue);
      // Under the kill switch, the wait says that the preparation continues.
      expect(h.controller.errorMessage, killSwitch ? _progressMessage : isNull);
      expect(h.controller.canCancelConnection, isTrue);
      final mark = h.log.length;

      final stopping = h.controller.disconnectVpn();
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);
      // No request is in flight, only the pause (Retry-After: 10 s).
      await tester.pump(const Duration(milliseconds: 200));
      expect(h.controller.isConnectionBusy, isFalse);
      await stopping;
      await connecting;
      h.expectReleased();
      await tester.pump(const Duration(seconds: 30));

      expect(h.api.createCalls, 1);
      expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      expect(h.controller.errorMessage, isNull);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T7 annuler une reconnexion automatique en cours l’arrête '
        'pour de bon, même si elle aboutit ensuite ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      await h.dropTunnel(VpnProtocol.wireGuard);
      expect(
        h.controller.vpnStatus,
        killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
      );
      h.wireGuard.reconnectGate.arm();
      await tester.pump(const Duration(seconds: 3));
      await h.wireGuard.reconnectGate.reached;
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connecting);
      expect(h.controller.canCancelConnection, isTrue);
      final mark = h.log.length;
      final from = h.statuses.length;

      final stopping = h.controller.disconnectVpn();
      // The native replay succeeds after the cancellation.
      h.wireGuard.reconnectGate.open();
      await stopping;

      expect(h.since(mark), [
        'wg.reconnect:done',
        'wg.disconnect',
        'ovpn.disconnect',
      ]);
      expect(h.statuses.skip(from), isNot(contains(VpnStatus.connected)));
      h.expectReleased();
      // No further attempt, whatever the network reports.
      h.clock.advance(const Duration(seconds: 60));
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 0);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T8 arrêter entre deux tentatives automatiques '
        'sous kill switch annule la suivante (préférence : $mode)', (
      tester,
    ) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      h.wireGuard.appliedKillSwitch = true;
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      // The next attempt is armed, six seconds away.
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.isConnectionBusy, isFalse);
      expect(h.controller.canCancelConnection, isFalse);
      expect(h.controller.canDisconnectVpn, isTrue);

      await h.controller.disconnectVpn();
      h.expectReleased();
      // The tunnel could be replayed again: nothing tries to.
      h.wireGuard.failReconnect = false;
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 0);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T8 arrêter entre deux tentatives automatiques annule la '
        'suivante ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.isConnectionBusy, isFalse);

      if (killSwitch) {
        // Between attempts the retained kill switch offers Disconnect.
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(h.controller.canCancelConnection, isFalse);
        expect(h.controller.canDisconnectVpn, isTrue);
        await h.controller.disconnectVpn();
        h.expectReleased();
      } else {
        // Nothing is retained between attempts: only the next one is left to
        // cancel, and the service has nothing to stop.
        expect(h.controller.requiresExplicitDisconnect, isFalse);
        expect(h.controller.canCancelConnection, isFalse);
        expect(h.controller.canDisconnectVpn, isTrue);
        await h.controller.disconnectVpn();
        expect(h.wireGuard.disconnectCalls, 0);
        expect(h.controller.canDisconnectVpn, isFalse);
      }
      final attempts = h.wireGuard.reconnectCalls;
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, attempts);
      expect(h.wireGuard.connectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T8 arrêter pendant la deuxième tentative automatique '
        'l’annule aussi ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      h.wireGuard.reconnectGate.arm();
      await tester.pump(const Duration(seconds: 6));
      await _held(tester, h.wireGuard.reconnectGate);
      expect(h.wireGuard.reconnectCalls, 2);
      expect(h.controller.canCancelConnection, isTrue);
      final stopping = h.controller.disconnectVpn();
      h.wireGuard.reconnectGate.open();
      await stopping;
      await _settle(tester, h.controller);
      h.expectReleased();
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, 2);
      expect(h.wireGuard.connectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T9 au démarrage sous un kill switch conservé, Déconnecter '
        'interrompt la reprise et rien ne se connecte ensuite '
        '(préférence : $mode)', (tester) async {
      // The applied policy blocks traffic whatever the saved preference.
      final h = _Harness(killSwitch: killSwitch, autoConnect: true);
      h.wireGuard
        ..protectionActive = true
        ..appliedKillSwitch = true;
      h.wireGuard.reconnectGate.arm();
      final starting = h.start();
      await h.wireGuard.reconnectGate.reached;

      // The first automatic attempt runs before the window is initialized.
      expect(h.controller.isInitialized, isFalse);
      expect(h.controller.isConnectionCommandRunning, isTrue);
      expect(h.controller.canCancelConnection, isTrue);
      expect(h.controller.canDisconnectVpn, isTrue);
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      expect(h.apiCalls, isEmpty);
      // The first answer, if any, must not validate the session yet.
      h.api.offline = true;

      final stopping = h.controller.disconnectVpn();
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);
      h.wireGuard.reconnectGate.open();
      await stopping;
      await starting;

      expect(h.controller.isInitialized, isTrue);
      h.expectReleased();
      // No request left this window before the protection was released.
      final released = h.log.indexOf('wg.disconnect');
      expect(released, isNot(-1));
      expect(
        h.log.take(released).where((call) => call.startsWith('api.')),
        isEmpty,
      );
      await tester.pump();
      expect(h.controller.profile, isNull);
      expect(h.controller.savedSessionVerificationPending, isTrue);

      // The network comes back: the saved session is validated, but the
      // launch connection the user interrupted is not started.
      h.api.offline = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await _settle(tester, h.controller);
      expect(h.controller.profile, isNotNull);
      expect(h.controller.autoConnectOnLaunch, isTrue);
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.reconnectCalls, 1);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T9 dans la fenêtre, la reprise au démarrage montre son '
        'état et un Déconnecter actif qui rétablit Internet '
        '(préférence : $mode)', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1080, 640);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final h = _Harness(killSwitch: killSwitch);
      h.wireGuard
        ..protectionActive = true
        ..appliedKillSwitch = true;
      h.wireGuard.reconnectGate.arm();
      // The application starts the controller itself.
      await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));
      final primary = find.byKey(const ValueKey('connection-primary-action'));

      // Not the disabled "checking protection" notice: the attempt itself.
      expect(h.controller.isInitialized, isFalse);
      expect(h.wireGuard.reconnectGate.holding, isTrue);
      expect(find.text('Vérification de la protection…'), findsNothing);
      expect(find.text('Connexion en cours'), findsOneWidget);
      expect(
        find.descendant(of: primary, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      expect(tester.widget<FilledButton>(primary).onPressed, isNotNull);

      await tester.tap(primary);
      await tester.pump();
      expect(find.text('Déconnexion en cours'), findsOneWidget);
      expect(tester.widget<FilledButton>(primary).onPressed, isNull);
      expect(h.wireGuard.protectionActive, isTrue);

      // The native call in flight returns; only then is the stop sent.
      h.wireGuard.reconnectGate.open();
      await tester.pump();
      await _settle(tester, h.controller);
      await tester.pump(const Duration(milliseconds: 500));

      expect(find.text('Non protégé'), findsOneWidget);
      expect(find.text('Trafic bloqué'), findsNothing);
      h.expectReleased();
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 0);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      h.controller.dispose();
    });

    testWidgets('T9 dans la fenêtre, un tunnel déjà actif se coupe alors que '
        'l’API n’a pas encore répondu au lancement ($mode)', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1080, 640);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      const channel = MethodChannel('tray_manager');
      final messenger = tester.binding.defaultBinaryMessenger;
      var tooltip = '';
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'setToolTip') {
          tooltip = (call.arguments as Map)['toolTip']! as String;
        }
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final h = _Harness(killSwitch: killSwitch, autoConnect: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      h.api.locationsGate.arm();
      h.api.meGate.arm();
      final tray = TrayController(h.controller, window: h.window);
      await tray.initialize();
      await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));
      final primary = find.byKey(const ValueKey('connection-primary-action'));

      // The tunnel has been read; only the account and the servers are awaited.
      expect(h.controller.isInitialized, isFalse);
      expect(h.api.meGate.holding, isTrue);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      // Nothing watches that tunnel yet: it is not announced as protected.
      expect(find.text('Vérification de la protection…'), findsOneWidget);
      expect(find.text('Protégé'), findsNothing);
      expect(tooltip, 'FuzeVPN — VPN : vérification en cours');
      expect(
        find.descendant(of: primary, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      expect(tester.widget<FilledButton>(primary).onPressed, isNotNull);

      await tester.tap(primary);
      await tester.pump();
      await _settle(tester, h.controller);
      expect(h.controller.isInitialized, isFalse);
      h.expectReleased();
      // Asked for and confirmed: nothing is being checked any more.
      await tester.pump(const Duration(milliseconds: 500));
      expect(find.text('Non protégé'), findsOneWidget);
      expect(find.text('Vérification de la protection…'), findsNothing);
      expect(tooltip, 'FuzeVPN — VPN : non protégé');

      // The answers come at last: the launch ends without connecting again.
      h.api.locationsGate.open();
      h.api.meGate.open();
      await tester.pump();
      await _settle(tester, h.controller);
      expect(h.controller.isInitialized, isTrue);
      expect(h.controller.profile, isNotNull);
      await tester.pump(const Duration(seconds: 120));
      h.expectReleased();
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(tester.takeException(), isNull);
      tray.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
      h.controller.dispose();
    });

    testWidgets('T12 un arrêt qui échoue garde le tunnel et sa protection, '
        'sans reconnexion, puis réussit au second essai ($mode)', (
      tester,
    ) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      h.wireGuard.failDisconnect = true;

      final failing = h.controller.disconnectVpn();
      await _settle(tester, h.controller);
      await failing;

      // No release is claimed: the native truth is shown.
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.errorMessage, _stillConnectedMessage);
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      expect(h.controller.canDisconnectVpn, isTrue);
      expect(h.wireGuard.connected, isTrue);
      expect(h.wireGuard.protectionActive, killSwitch);
      h.guard.expectResting(tester);

      // The user asked to stop: the tunnel that then drops is not
      // reconnected on its own, and its kill switch stays.
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.clock.advance(const Duration(seconds: 60));
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.protectionActive, killSwitch);
      if (killSwitch) {
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(h.controller.errorMessage, _interruptedMessage);

        // A second failure under the kill switch names it.
        final again = h.controller.disconnectVpn();
        await _settle(tester, h.controller);
        await again;
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(h.controller.errorMessage, _stillBlockedMessage);
        expect(h.wireGuard.protectionActive, isTrue);

        h.wireGuard.failDisconnect = false;
        await h.controller.disconnectVpn();
      }
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T13 après une annulation, un arrêt acquitté qui laisse la '
        'protection en place n’est jamais annoncé déconnecté ($mode)', (
      tester,
    ) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      h.wireGuard
        ..keepProtectionOnDisconnect = true
        ..appliedKillSwitch = true;
      h.wireGuard.connectGate.arm();
      final connecting = h.controller.quickConnect();
      await h.wireGuard.connectGate.reached;
      final from = h.statuses.length;

      final stopping = h.controller.disconnectVpn();
      // The tunnel comes up late, with its policy.
      h.wireGuard.connectGate.open();
      await stopping;
      await connecting;

      expect(h.wireGuard.disconnectCalls, greaterThanOrEqualTo(1));
      expect(h.wireGuard.protectionActive, isTrue);
      expect(h.statuses.skip(from), isNot(contains(VpnStatus.disconnected)));
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, _stillBlockedMessage);
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      h.guard.expectResting(tester);

      // Once the policy really goes, the same button releases it.
      h.wireGuard.keepProtectionOnDisconnect = false;
      await h.controller.disconnectVpn();
      h.expectReleased();
      h.controller.dispose();
    });

    for (final (protocol, fails) in [
      for (final protocol in ['wireguard', 'openvpn'])
        for (final fails in [false, true]) (protocol, fails),
    ]) {
      testWidgets('AUDIT8516-474 un résultat Flutter obsolète ne déclenche pas '
          'de déconnexion ($protocol, ${fails ? 'échec' : 'succès'}, $mode)', (
        tester,
      ) async {
        final h = _Harness(killSwitch: killSwitch, protocol: protocol);
        await h.start();
        final gate = protocol == 'openvpn'
            ? h.openVpn.importGate
            : h.wireGuard.connectGate;
        if (fails) {
          h.wireGuard.failConnect = true;
          h.openVpn.importFailure = 'openvpn_connection_failed';
        }
        gate.arm();
        final connecting = h.controller.quickConnect();
        await _held(tester, gate);
        // The window closes: the service alone decides what its tunnel becomes.
        h.controller.dispose();
        final mark = h.log.length;
        gate.open();
        await connecting;
        await tester.pump(const Duration(seconds: 30));

        expect(h.since(mark).where((call) => !call.endsWith(':done')), isEmpty);
        expect(h.wireGuard.disconnectCalls + h.openVpn.disconnectCalls, 0);
      });
    }

    testWidgets('T14 les demandes d’arrêt sont à vol unique et rien d’autre '
        'ne démarre pendant un arrêt ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      h.wireGuard.disconnectGate.arm();
      final first = h.controller.disconnectVpn();
      final second = h.controller.disconnectVpn();
      expect(identical(first, second), isTrue);
      await h.wireGuard.disconnectGate.reached;
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);
      expect(h.controller.isStoppingVpn, isTrue);
      expect(h.controller.canCancelConnection, isFalse);

      // Every other command joins the stop instead of starting.
      final others = [
        h.controller.quickConnect(),
        h.controller.retryConnection(),
        h.controller.renewOpenVpnProfile(),
      ];
      await tester.pump(const Duration(seconds: 5));
      expect(h.log.where((call) => call.endsWith('.disconnect')), [
        'wg.disconnect',
      ]);

      h.wireGuard.disconnectGate.open();
      await first;
      await Future.wait(others);
      await _settle(tester, h.controller);

      // One disconnect sequence, and no connection.
      expect(h.wireGuard.disconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.prepareCalls, 0);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T14 une commande demandée à l’instant où la commande '
        'annulée se termine rejoint l’arrêt ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      h.wireGuard.connectGate.arm();
      final connecting = h.controller.quickConnect();
      await h.wireGuard.connectGate.reached;
      // Registered before the stop, like the startup that awaits its own
      // attempt: it resumes first, when no command runs any more and the
      // disconnect of the stop has not begun.
      Future<void>? joined;
      var busyThen = false;
      var stoppingThen = false;
      unawaited(
        connecting.then((_) {
          busyThen = h.controller.isConnectionCommandRunning;
          stoppingThen = h.controller.isStoppingVpn;
          joined = h.controller.quickConnect();
        }),
      );
      final stopping = h.controller.disconnectVpn();
      h.wireGuard.connectGate.open();
      await stopping;
      await connecting;
      await joined;
      await _settle(tester, h.controller);

      expect(busyThen, isFalse);
      expect(stoppingThen, isTrue);
      // It joined the stop: it neither connected nor broke the state.
      expect(identical(joined, stopping), isTrue);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.api.registerCalls, 1);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T14 un arrêt demandé pendant une déconnexion ordinaire '
        'la rejoint ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      h.wireGuard.disconnectGate.arm();
      final disconnecting = h.controller.disconnectVpn();
      await h.wireGuard.disconnectGate.reached;
      // A command that only disconnects is not cancellable.
      expect(h.controller.isConnectionCommandRunning, isTrue);
      expect(h.controller.canCancelConnection, isFalse);
      expect(h.controller.canDisconnectVpn, isFalse);

      final stop = h.controller.disconnectVpn();
      expect(identical(stop, disconnecting), isTrue);

      h.wireGuard.disconnectGate.open();
      await disconnecting;
      expect(h.wireGuard.disconnectCalls, 1);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    for (final state in ['un tunnel actif', 'un tunnel perdu sous blocage']) {
      testWidgets('AUDIT8516-471 une demande de connexion face à $state ne '
          'coupe et ne lève rien ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch, automaticReconnect: false)
          ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
        h.wireGuard.appliedKillSwitch = true;
        await h.start();
        if (state != 'un tunnel actif') {
          await h.dropTunnel(VpnProtocol.wireGuard);
          await _settle(tester, h.controller);
        }
        expect(h.controller.requiresExplicitDisconnect, isTrue);
        final status = h.controller.vpnStatus;
        final message = h.controller.errorMessage;
        final mark = h.log.length;

        await h.controller.quickConnect();
        await _settle(tester, h.controller);
        await tester.pump(const Duration(seconds: 30));

        expect(h.since(mark), isEmpty);
        expect(h.controller.vpnStatus, status);
        expect(h.controller.errorMessage, message);
        expect(h.controller.requiresExplicitDisconnect, isTrue);
        expect(h.wireGuard.protectionActive, isTrue);

        await h.controller.disconnectVpn();
        h.expectReleased();
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    for (final recovers in [true, false]) {
      testWidgets('T15 dans un état inconnu, Déconnecter arrête les deux '
          'protocoles puis ${recovers ? 'confirme' : 'ne peut pas confirmer'} '
          'l’arrêt ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch);
        h.wireGuard.statusUnavailable = true;
        h.openVpn.statusUnavailable = true;
        await h.start();
        expect(h.controller.runtimeVerificationPending, isTrue);
        // Let the passive retries end: they never disconnect anything.
        await tester.pump(const Duration(seconds: 10));
        await _settle(tester, h.controller);
        expect(h.log.where((call) => call.endsWith('.disconnect')), isEmpty);
        expect(h.controller.runtimeVerificationPending, isTrue);
        expect(h.controller.canCancelConnection, isFalse);
        expect(h.controller.canDisconnectVpn, isTrue);

        // A passive retry stays passive.
        await h.controller.quickConnect();
        expect(h.log.where((call) => call.endsWith('.disconnect')), isEmpty);

        if (recovers) {
          h.wireGuard.statusUnavailable = false;
          h.openVpn.statusUnavailable = false;
        }
        final mark = h.log.length;
        final stopping = h.controller.disconnectVpn();
        await _settle(tester, h.controller);
        await stopping;

        // Both protocols are asked to stop before anything else happens.
        expect(h.since(mark).take(2), ['wg.disconnect', 'ovpn.disconnect']);
        expect(h.controller.runtimeVerificationPending, isFalse);
        if (recovers) {
          h.expectReleased();
          expect(h.controller.errorMessage, isNull);
          // The session left unverified under the unknown state is
          // validated once the release is confirmed, and only then.
          await _settle(tester, h.controller);
          expect(h.since(mark).skip(2), everyElement(startsWith('api.')));
          expect(h.controller.profile, isNotNull);
          expect(h.wireGuard.connectCalls, 0);
        } else {
          expect(h.since(mark), hasLength(2));
          expect(h.controller.vpnStatus, VpnStatus.error);
          expect(h.controller.errorMessage, _unconfirmedMessage);
          expect(h.controller.requiresExplicitDisconnect, isTrue);
          expect(h.controller.canDisconnectVpn, isTrue);
        }
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('T15 aucune vérification passive ne s’intercale dans un '
        'arrêt demandé depuis un état inconnu ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      h.wireGuard.statusUnavailable = true;
      h.openVpn.statusUnavailable = true;
      await h.start();
      expect(h.controller.runtimeVerificationPending, isTrue);
      h.wireGuard.disconnectGate.arm();
      final stopping = h.controller.disconnectVpn();
      await h.wireGuard.disconnectGate.reached;
      expect(h.controller.runtimeVerificationPending, isTrue);
      final reads = h.wireGuard.statusReads + h.openVpn.statusReads;

      // The automatic retries (250 ms, 1 s and 2 s) fall inside the stop,
      // and so does a retry asked for from a stale menu.
      await tester.pump(const Duration(seconds: 5));
      await h.controller.retryRuntimeVerification();
      final joined = h.controller.quickConnect();
      await tester.pump();
      expect(h.wireGuard.statusReads + h.openVpn.statusReads, reads);
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);

      h.wireGuard.statusUnavailable = false;
      h.openVpn.statusUnavailable = false;
      h.wireGuard.disconnectGate.open();
      await stopping;
      await joined;
      h.expectReleased();
      expect(h.controller.runtimeVerificationPending, isFalse);
      await _settle(tester, h.controller);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T16 les événements réseau relancent le cycle de reprise au '
        'plus cinq fois par épisode ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;

      // Each event restarts the cycle: one attempt three seconds later.
      for (var restart = 1; restart <= 5; restart++) {
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 3));
        await _settle(tester, h.controller);
        expect(h.wireGuard.reconnectCalls, restart);
      }
      // A sixth event restarts nothing: the cycle in progress runs its four
      // remaining attempts (6, 12, 24 and 48 s apart), then stops without
      // the kill switch and goes on every 90 s under it.
      for (var extra = 0; extra < 3; extra++) {
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 2));
        await _settle(tester, h.controller);
      }
      await tester.pump(const Duration(seconds: 100));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 9);
      for (var slow = 1; slow <= 3; slow++) {
        // The event does not bring the next attempt forward.
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 90));
        await _settle(tester, h.controller);
        expect(h.wireGuard.reconnectCalls, killSwitch ? 9 + slow : 9);
      }
      final attempts = h.wireGuard.reconnectCalls;
      expect(h.controller.isConnectionBusy, isFalse);
      // The retained state still offers its stop. So does, without the kill
      // switch, a recovery that the next event starts again.
      expect(h.controller.requiresExplicitDisconnect, killSwitch);
      expect(h.controller.canDisconnectVpn, isTrue);
      expect(h.wireGuard.protectionActive, killSwitch);
      h.guard.expectResting(tester);

      // A system resume opens a new episode.
      await h.window.emit(WindowsConnectivityEvent.systemResumed);
      await tester.pump(const Duration(seconds: 2));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, attempts + 1);
      for (var restart = 1; restart <= 5; restart++) {
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 3));
        await _settle(tester, h.controller);
        expect(h.wireGuard.reconnectCalls, attempts + 1 + restart);
      }
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, attempts + 6);

      // So does a successful connection. A tunnel the runtime reports up is
      // then left alone by every later event: a hint never rebuilds a
      // healthy tunnel.
      h.wireGuard.failReconnect = false;
      await tester.pump(const Duration(seconds: 200));
      await _settle(tester, h.controller);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      final connectedAfter = h.wireGuard.reconnectCalls;
      for (var event = 1; event <= 7; event++) {
        h.clock.advance(const Duration(seconds: 13));
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 3));
        await _settle(tester, h.controller);
        expect(h.wireGuard.reconnectCalls, connectedAfter);
        expect(h.controller.vpnStatus, VpnStatus.connected);
      }
      // A tunnel the runtime reports down is still reconnected by each
      // event, well beyond five of them: the success opened a new episode.
      for (var event = 1; event <= 7; event++) {
        h.clock.advance(const Duration(seconds: 13));
        h.wireGuard.connected = false;
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 3));
        await _settle(tester, h.controller);
        expect(h.wireGuard.reconnectCalls, connectedAfter + event);
        expect(h.controller.vpnStatus, VpnStatus.connected);
      }
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-135 une rafale de signaux réseau ne compte que '
        'pour une relance ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;

      // One return of the network, notified once per interface and address
      // family: the attempt keeps its time and is counted once.
      for (var signal = 0; signal < 8; signal++) {
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(milliseconds: 300));
      }
      expect(h.wireGuard.reconnectCalls, 0);
      await tester.pump(const Duration(milliseconds: 700));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);

      // Internet really works again only after the whole cycle.
      await tester.pump(const Duration(seconds: 91));
      await _settle(tester, h.controller);
      await tester.pump(const Duration(seconds: 10));
      final attempts = h.wireGuard.reconnectCalls;
      expect(attempts, 5);
      h.wireGuard.failReconnect = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, attempts + 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-140 après une perte d’OpenVPN, une connexion '
        'WireGuard arrête d’abord son moteur ($mode)', (tester) async {
      final h = _Harness(killSwitch: false, protocol: 'openvpn')
        ..attachTunnel(VpnProtocol.openVpn, killSwitch: false);
      await h.start();
      h.controller.automaticReconnectEnabled = false;
      await h.dropTunnel(VpnProtocol.openVpn);
      expect(h.controller.activeProtocol, isNull);
      expect(h.controller.requiresExplicitDisconnect, isFalse);
      // The engine keeps retrying in the service: only a stop ends it.
      await h.controller.setProtocolPreference(VpnProtocolPreference.wireGuard);
      h.controller.killSwitchEnabled = killSwitch;
      final mark = h.log.length;
      await h.controller.quickConnect();
      await _settle(tester, h.controller);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.activeProtocol, VpnProtocol.wireGuard);
      final calls = h.since(mark);
      // Under a prepared policy, the stop releases nothing.
      final stop = killSwitch ? 'ovpn.suspend' : 'ovpn.disconnect';
      expect(calls.where((call) => call.startsWith('ovpn.')), [stop]);
      expect(calls.indexOf(stop), lessThan(calls.indexOf('wg.connect')));
      if (killSwitch) {
        expect(calls.indexOf('wg.prepare'), lessThan(calls.indexOf(stop)));
      }

      // A stopped engine is not asked again.
      await h.controller.disconnectVpn();
      await _settle(tester, h.controller);
      final idle = h.log.length;
      await h.controller.quickConnect();
      await _settle(tester, h.controller);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.since(idle).where((call) => call.startsWith('ovpn.')), isEmpty);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T17 ce qui arrête déjà le VPN ne s’annule pas, un '
        'changement de serveur si ($mode)', (tester) async {
      // The update cleanup is itself a stop.
      final updating = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await updating.start();
      updating.wireGuard.disconnectGate.arm();
      final installing = updating.controller.installPreparedUpdate();
      await updating.wireGuard.disconnectGate.reached;
      expect(updating.controller.isInstallingUpdate, isTrue);
      expect(updating.controller.isConnectionCommandRunning, isTrue);
      expect(updating.controller.canCancelConnection, isFalse);
      expect(updating.controller.canDisconnectVpn, isFalse);
      await updating.controller.disconnectVpn();
      expect(updating.controller.isStoppingVpn, isFalse);
      expect(updating.wireGuard.disconnectCalls, 1);
      updating.wireGuard.disconnectGate.open();
      await installing;
      updating.expectReleased();
      updating.controller.dispose();

      // So is the removal of this device.
      final revoking = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await revoking.start();
      revoking.api.revokeGate.arm();
      final removal = revoking.controller.revokeDevice(_device);
      await revoking.api.revokeGate.reached;
      expect(revoking.controller.canCancelConnection, isFalse);
      expect(revoking.controller.canDisconnectVpn, isFalse);
      await revoking.controller.disconnectVpn();
      expect(revoking.controller.isStoppingVpn, isFalse);
      expect(revoking.wireGuard.disconnectCalls, 0);
      revoking.api.revokeGate.open();
      expect(await removal, DeviceRevocationResult.revoked);
      revoking.expectReleased();
      revoking.controller.dispose();

      // A runtime owned by another Windows session offers no stop.
      final foreign = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      foreign.wireGuard.ownedByAnotherUser = true;
      await foreign.start();
      expect(foreign.controller.runtimeOwnedByAnotherUser, isTrue);
      expect(foreign.controller.canCancelConnection, isFalse);
      expect(foreign.controller.canDisconnectVpn, isFalse);
      await foreign.controller.disconnectVpn();
      expect(foreign.wireGuard.disconnectCalls, 0);
      expect(foreign.wireGuard.connected, isTrue);
      foreign.controller.dispose();

      // A location change begins by disconnecting, and then reconnects: it
      // is cancellable although its first state is `disconnecting`.
      final moving = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await moving.start();
      expect(
        await moving.controller.prepareLocationChange(_otherLocation),
        LocationChangePreparation.confirmationRequired,
      );
      final gate = killSwitch
          ? moving.wireGuard.suspendGate
          : moving.wireGuard.disconnectGate;
      gate.arm();
      final change = moving.controller.confirmPreparedLocationChange();
      await gate.reached;
      expect(moving.controller.vpnStatus, VpnStatus.disconnecting);
      expect(moving.controller.canCancelConnection, isTrue);
      final mark = moving.log.length;
      final stopping = moving.controller.disconnectVpn();
      gate.open();
      await stopping;
      await change;
      // The destination is never registered nor connected.
      expect(moving.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      expect(moving.wireGuard.connectCalls, 0);
      moving.expectReleased();
      moving.guard.expectResting(tester);
      moving.controller.dispose();
    });

    testWidgets('T17 un arrêt demandé pendant l’enregistrement d’un réglage '
        'attend cette écriture au lieu d’être refusé ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      h.store.settingsGate.arm();
      final saving = h.controller.setAutomaticReconnect(false);
      await h.store.settingsGate.reached;
      // A preference being written refuses every command meanwhile.
      expect(h.controller.isConnectionBusy, isTrue);
      expect(h.controller.canCancelConnection, isFalse);

      final stopping = h.controller.disconnectVpn();
      expect(h.controller.isStoppingVpn, isTrue);
      await tester.pump(const Duration(seconds: 2));
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.wireGuard.connected, isTrue);

      h.store.settingsGate.open();
      await saving;
      await stopping;
      expect(h.wireGuard.disconnectCalls, 1);
      expect(h.controller.automaticReconnectEnabled, isFalse);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T17 un arrêt dont la déconnexion ne peut pas démarrer '
        'rend l’état natif, jamais un état transitoire ($mode)', (
      tester,
    ) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      h.wireGuard.connectGate.arm();
      final connecting = h.controller.quickConnect();
      await h.wireGuard.connectGate.reached;
      // A first preference is being written when the stop is requested.
      h.store.themeGate.arm();
      final theming = h.controller.setTheme(ThemeMode.dark);
      await h.store.themeGate.reached;

      final stopping = h.controller.disconnectVpn();
      expect(h.controller.vpnStatus, VpnStatus.disconnecting);
      // The tunnel comes up late; the stop now waits for that write.
      h.wireGuard.connectGate.open();
      await connecting;
      await tester.pump();
      expect(h.wireGuard.connected, isTrue);
      expect(h.controller.isStoppingVpn, isTrue);
      // A second preference starts being written meanwhile: when the first
      // one ends, every command is still refused.
      h.store.settingsGate.arm();
      final saving = h.controller.setAutomaticReconnect(false);
      await h.store.settingsGate.reached;
      h.store.themeGate.open();
      await theming;
      await stopping;

      // Nothing was released and nothing claims it: the tunnel that came
      // up is shown, with the stop offered again.
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.controller.isStoppingVpn, isFalse);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.errorMessage, _stillConnectedMessage);
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      h.store.settingsGate.open();
      await saving;
      h.guard.expectResting(tester);
      expect(h.controller.canDisconnectVpn, isTrue);

      await h.controller.disconnectVpn();
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T18 l’application reste occupée pendant tout l’arrêt '
        '($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      await h.start();
      expect(h.controller.canInstallUpdate, isTrue);
      final busy = <bool>[];
      var watching = false;
      h.controller.addListener(() {
        if (watching) busy.add(h.controller.isConnectionBusy);
      });
      h.wireGuard.connectGate.arm();
      h.wireGuard.disconnectGate.arm();
      final connecting = h.controller.quickConnect();
      await h.wireGuard.connectGate.reached;

      watching = true;
      final stopping = h.controller.disconnectVpn();
      expect(h.controller.isConnectionBusy, isTrue);
      expect(h.controller.canInstallUpdate, isFalse);
      // Between the cancelled command and the disconnect of the stop.
      h.wireGuard.connectGate.open();
      await h.wireGuard.disconnectGate.reached;
      expect(h.controller.isConnectionBusy, isTrue);
      expect(h.controller.canInstallUpdate, isFalse);
      await h.controller.installPreparedUpdate();
      expect(h.controller.isInstallingUpdate, isFalse);
      h.wireGuard.disconnectGate.open();
      await stopping;
      await connecting;
      watching = false;

      // Busy at every notification of the stop except the one that ends it.
      expect(busy, isNotEmpty);
      expect(busy.last, isFalse);
      expect(busy.take(busy.length - 1), everyElement(isTrue));
      expect(h.controller.canInstallUpdate, isTrue);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('T19 une déconnexion du compte pendant un arrêt se termine '
        'sans blocage ($mode)', (tester) async {
      for (final phase in ['commande annulée', 'déconnexion de l’arrêt']) {
        final h = _Harness(killSwitch: killSwitch);
        await h.start();
        h.wireGuard.connectGate.arm();
        h.wireGuard.disconnectGate.arm();
        final connecting = h.controller.quickConnect();
        await h.wireGuard.connectGate.reached;
        final stopping = h.controller.disconnectVpn();
        if (phase == 'déconnexion de l’arrêt') {
          h.wireGuard.connectGate.open();
          await h.wireGuard.disconnectGate.reached;
        }
        final signingOut = h.controller.signOut();
        h.wireGuard.connectGate.open();
        h.wireGuard.disconnectGate.open();
        await _settle(tester, h.controller);
        await stopping;
        await connecting;
        await signingOut;

        expect(h.controller.isStoppingVpn, isFalse, reason: phase);
        expect(h.controller.isConnectionBusy, isFalse, reason: phase);
        expect(h.controller.profile, isNull, reason: phase);
        expect(h.store.savedToken, isNull, reason: phase);
        h.expectReleased();
        expect(tester.takeException(), isNull, reason: phase);
        h.controller.dispose();
      }
    });

    for (final late in ['aboutit', 'échoue']) {
      testWidgets('T19 une session qui expire pendant un arrêt laisse l’état '
          'natif, même si la connexion annulée $late ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch);
        await h.start();
        // The node still holds this device's OpenVPN profile: the WireGuard
        // registration is refused once, the profile is released, and the
        // registration is sent again.
        h.api.registerResults = const [
          ApiException(
            statusCode: 409,
            errorCode: 'device_location_locked',
            observedHttpStatus: 409,
          ),
          _configuration,
        ];
        h.api.releaseGate.arm();
        final connecting = h.controller.quickConnect();
        await h.api.releaseGate.reached;
        expect(h.controller.canCancelConnection, isTrue);

        final stopping = h.controller.disconnectVpn();
        expect(h.controller.vpnStatus, VpnStatus.disconnecting);
        // The one request the cancelled command still waits for is refused:
        // the session expired. That expiry observes the native state once
        // the command it interrupted has returned.
        h.api.unauthorized = true;
        if (late == 'aboutit') {
          // Meanwhile a tunnel came up natively, as after a lost answer.
          h.wireGuard
            ..connected = true
            ..protectionActive = true;
        }
        // The next read of the OpenVPN tunnel state is slow: the stop is
        // held at its own confirmation.
        h.openVpn.connectedReadGate.arm(once: true);
        h.api.releaseGate.open();
        await connecting;
        await tester.pump();
        await tester.pump(const Duration(seconds: 1));
        // Until that confirmation arrives nothing may announce a release:
        // the observation the expiry asked for waits for the stop.
        expect(h.controller.isStoppingVpn, isTrue);
        expect(h.controller.vpnStatus, VpnStatus.disconnecting);
        h.openVpn.connectedReadGate.open();
        await stopping;
        await _settle(tester, h.controller);
        await tester.pump(const Duration(seconds: 5));

        // Signed out, and the stop the user asked for was carried out: the
        // observation never published a state from the middle of it.
        expect(h.controller.profile, isNull);
        expect(h.controller.isStoppingVpn, isFalse);
        expect(h.controller.isConnectionBusy, isFalse);
        expect(h.api.registerCalls, 1);
        expect(h.wireGuard.connectCalls, 0);
        expect(h.wireGuard.disconnectCalls, 1);
        h.expectReleased();
        expect(h.controller.errorMessage, isNull);
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    for (final removed in [false, true]) {
      testWidgets('T19 la suppression de cet appareil demandée pendant un '
          'arrêt, qui ${removed ? 'aboutit' : 'échoue'}, ne laisse pas '
          'l’arrêt en suspens ($mode)', (tester) async {
        final h = _Harness(killSwitch: killSwitch);
        await h.start();
        h.wireGuard.connectGate.arm();
        final connecting = h.controller.quickConnect();
        await h.wireGuard.connectGate.reached;
        final stopping = h.controller.disconnectVpn();
        // Meanwhile this device is being removed from the account.
        h.api.revokeGate.arm();
        final removal = h.controller.revokeDevice(_device);
        await h.api.revokeGate.reached;
        // The tunnel comes up late.
        h.wireGuard.connectGate.open();
        await connecting;
        await tester.pump();

        // A removal the server accepts stops the VPN itself: the stop waits
        // for its outcome instead of racing it or giving up.
        expect(h.controller.isStoppingVpn, isTrue);
        expect(h.wireGuard.connected, isTrue);
        expect(h.wireGuard.disconnectCalls, 0);

        h.api.offline = !removed;
        h.api.revokeGate.open();
        expect(
          await removal,
          removed
              ? DeviceRevocationResult.revoked
              : DeviceRevocationResult.failed,
        );
        await stopping;
        await _settle(tester, h.controller);

        // Either way the tunnel is stopped and nothing is left in between.
        expect(h.controller.isStoppingVpn, isFalse);
        expect(h.wireGuard.disconnectCalls, greaterThanOrEqualTo(1));
        expect(
          h.controller.currentDeviceId,
          removed ? isNull : _device.deviceId,
        );
        h.expectReleased();
        h.guard.expectResting(tester);
        h.controller.dispose();
      });
    }

    testWidgets('D5 après un arrêt explicite, une déconnexion qui '
        'échoue ensuite ne déclenche aucune reprise ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      h.wireGuard.failDisconnect = true;
      final failing = h.controller.disconnectVpn();
      await _settle(tester, h.controller);
      await failing;
      expect(h.controller.vpnStatus, VpnStatus.connected);

      // The tunnel the user asked to stop drops by itself afterwards.
      await h.dropTunnel(VpnProtocol.wireGuard);
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('D5 après un arrêt explicite, plus rien ne se connecte seul '
        'jusqu’à la prochaine connexion demandée ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch, autoConnect: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      await h.controller.disconnectVpn();
      h.expectReleased();

      // The network changes, the machine resumes: nothing reconnects.
      for (final event in WindowsConnectivityEvent.values) {
        h.clock.advance(const Duration(seconds: 60));
        await h.window.emit(event);
        await tester.pump(const Duration(seconds: 120));
      }
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.reconnectCalls, 0);
      h.expectReleased();

      // The user connects again: a tunnel that drops is resumed as before.
      await h.controller.quickConnect();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.connectCalls, 1);
      await h.dropTunnel(VpnProtocol.wireGuard);
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('sans moteur privilégié, la protection persistante est '
        'signalée, rien ne démarre le moteur et Déconnecter la retire '
        '(préférence : $mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch, autoConnect: true);
      // After a reboot before the service runs, or a portable relaunch.
      h.wireGuard
        ..protectionActive = true
        ..appliedKillSwitch = true
        ..runtimeAbsent = true;
      h.openVpn.runtimeAbsent = true;
      await h.start();

      expect(h.controller.isInitialized, isTrue);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, _interruptedMessage);
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      expect(h.controller.retainsBlockingProtection, isTrue);
      expect(h.controller.canDisconnectVpn, isTrue);
      expect(h.controller.isConnectionBusy, isFalse);
      // The startup resume did not even begin.
      expect(h.statuses, isNot(contains(VpnStatus.preparing)));
      // Nothing automatic runs, however long it lasts and whatever the
      // network reports: each of these calls would start a runtime.
      for (final event in WindowsConnectivityEvent.values) {
        h.clock.advance(const Duration(seconds: 60));
        await h.window.emit(event);
        await tester.pump(const Duration(seconds: 120));
      }
      expect(h.log, isEmpty);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.statuses, isNot(contains(VpnStatus.preparing)));
      expect(h.wireGuard.runtimeAbsent, isTrue);

      // The explicit stop is forwarded, which starts the runtime for it.
      await h.controller.disconnectVpn();
      expect(h.log.first, 'wg.disconnect');
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.prepareCalls, 0);
      h.expectReleased();
      // Released by the user: no launch connection follows.
      await _settle(tester, h.controller);
      await tester.pump(const Duration(seconds: 120));
      expect(h.wireGuard.connectCalls, 0);
      expect(h.controller.profile, isNotNull);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('sans moteur privilégié, la reprise attend que le service '
        'soit observé puis reconnecte (préférence : $mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch);
      h.wireGuard
        ..protectionActive = true
        ..appliedKillSwitch = true
        ..runtimeAbsent = true;
      h.openVpn.runtimeAbsent = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      await tester.pump(const Duration(seconds: 60));
      expect(h.log, isEmpty);

      // For a while Windows does not let the persisted policy be read.
      // That proves no runtime: still nothing automatic, and the stop stays.
      h.wireGuard.protectionUnreadable = true;
      h.openVpn.protectionUnreadable = true;
      await tester.pump(const Duration(seconds: 60));
      h.clock.advance(const Duration(seconds: 60));
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 60));
      expect(h.log, isEmpty);
      expect(h.controller.vpnStatus, isNot(VpnStatus.disconnected));
      expect(h.controller.requiresExplicitDisconnect, isTrue);
      expect(h.controller.canDisconnectVpn, isTrue);
      h.wireGuard.protectionUnreadable = false;
      h.openVpn.protectionUnreadable = false;
      await tester.pump(const Duration(seconds: 8));
      expect(h.log, isEmpty);
      expect(h.controller.vpnStatus, VpnStatus.blocked);

      // Windows starts the delayed service, which restores the policy.
      h.wireGuard.runtimeAbsent = false;
      h.openVpn.runtimeAbsent = false;
      // The tunnel monitor observes it within its four-second period, and
      // the first attempt follows three seconds later.
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);

      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.activeProtocol, VpnProtocol.wireGuard);
      expect(h.controller.profile, isNotNull);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('un service qui s’arrête entre deux tentatives n’est pas '
        'redémarré par la suivante (préférence : $mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      h.wireGuard.appliedKillSwitch = true;
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failReconnect = true;
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      final mark = h.log.length;

      // The second attempt is due in six seconds. The service stops first,
      // which this window has no way to know yet.
      h.wireGuard.runtimeAbsent = true;
      h.openVpn.runtimeAbsent = true;
      await tester.pump(const Duration(seconds: 6));
      await _settle(tester, h.controller);
      // The attempt read the state and gave up before preparing anything.
      expect(h.since(mark), isEmpty);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, _interruptedMessage);
      expect(h.controller.canDisconnectVpn, isTrue);
      // Network hints while no runtime exists use up nothing.
      for (var hint = 0; hint < 6; hint++) {
        h.clock.advance(const Duration(seconds: 20));
        await h.window.emit(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 20));
      }
      expect(h.since(mark), isEmpty);
      h.guard.expectResting(tester);

      // The service returns: the attempt that waited runs, and fails.
      h.wireGuard.runtimeAbsent = false;
      h.openVpn.runtimeAbsent = false;
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 12));
      await _settle(tester, h.controller);
      final attempts = h.wireGuard.reconnectCalls;
      expect(attempts, greaterThan(1));
      // A network hint still restarts the cycle: three seconds, not the
      // longer delay the cycle had reached.
      h.wireGuard.failReconnect = false;
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, attempts + 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('un service arrêté en cours de session bloque le trafic sans '
        'tentative jusqu’à son retour ($mode)', (tester) async {
      final h = _Harness(killSwitch: killSwitch)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      // The applied policy blocks traffic whatever the saved preference.
      h.wireGuard.appliedKillSwitch = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      final mark = h.log.length;

      // The service stops: its tunnel goes, its persisted policy stays.
      h.wireGuard
        ..connected = false
        ..runtimeAbsent = true;
      h.openVpn.runtimeAbsent = true;
      await tester.pump(const Duration(seconds: 8));
      await _settle(tester, h.controller);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, _interruptedMessage);
      h.clock.advance(const Duration(seconds: 60));
      await h.window.emit(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(seconds: 120));
      expect(h.since(mark), isEmpty);
      expect(h.controller.canDisconnectVpn, isTrue);

      h.wireGuard.runtimeAbsent = false;
      h.openVpn.runtimeAbsent = false;
      await tester.pump(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  group('renouvellement OpenVPN et arrêt', () {
    for (final killSwitch in [true, false]) {
      final mode = _label(killSwitch);

      test('T10 annuler un renouvellement à la connexion avant sa réponse '
          'garde le marqueur ; la connexion suivante rejoue le même CSR, '
          'sans renouvellement compté ($mode)', () async {
        final current = _activationUntil(_renewalNow.add(_tenDays));
        final renewed = _activationUntil(
          _renewalNow.add(const Duration(days: 365)),
        );
        final store = _MarkerStore();
        final api = _RenewalApi()
          ..openVpnResults = [current]
          ..renewResults = [renewed, renewed];
        final openVpn = _RenewalOpenVpn();
        final controller = _renewalController(
          api,
          openVpn,
          killSwitch: killSwitch,
          store: store,
        );
        addTearDown(controller.dispose);
        final guard = _RestingGuard(controller);

        // Within the renewal window: the request leaves before any import
        // and gets no answer yet.
        final answer = Completer<void>();
        api.renewGate = answer;
        final connecting = controller.quickConnect();
        await api.renewStarted.future;
        expect(api.renewCalls, 1);
        expect(store.renewalDevice, 'device-existing');
        expect(store.renewalCsrSha256, _sha256('pending-csr'));
        expect(controller.canCancelConnection, isTrue);

        final stopping = controller.disconnectVpn();
        expect(controller.vpnStatus, VpnStatus.disconnecting);
        // The answer arrives after the cancellation and is discarded.
        answer.complete();
        await stopping;
        await connecting;
        await _settleRenewal(controller);

        guard.expectResting();
        expect(controller.vpnStatus, VpnStatus.disconnected);
        expect(openVpn.connected, isFalse);
        expect(openVpn.protectionActive, isFalse);
        expect(openVpn.importedNotAfter, isEmpty);
        // The stop left the renewal exactly as it was: the marker and its
        // fingerprint are still stored, never cleared.
        expect(store.renewalWrites, ['device-existing']);
        expect(store.renewalDevice, 'device-existing');
        expect(store.renewalCsrSha256, _sha256('pending-csr'));
        expect(openVpn.deleteProfileCalls, 0);

        // The next connection replays the same pending CSR before anything
        // else: the server answers it for free with what it already issued.
        await controller.quickConnect();

        expect(controller.vpnStatus, VpnStatus.connected);
        expect(api.renewedCsrs, ['pending-csr', 'pending-csr']);
        expect(api.createOpenVpnCalls, 1);
        expect(openVpn.importedNotAfter, [renewed.notAfter]);
        // Connected with the renewed certificate: the marker is settled.
        expect(store.renewalDevice, isNull);
        guard.expectResting();
      });

      test('T11 annuler pendant l’import du certificat renouvelé, qui '
          'aboutit ensuite : la connexion suivante ne paie aucun '
          'renouvellement ($mode)', () async {
        final renewed = _activationUntil(
          _renewalNow.add(const Duration(days: 365)),
        );
        final store = _MarkerStore();
        final api = _RenewalApi()
          ..openVpnResults = [_activationUntil(_renewalNow.add(_tenDays))]
          ..renewResults = [renewed];
        final importing = Completer<void>();
        final openVpn = _RenewalOpenVpn()..importGate = importing;
        final controller = _renewalController(
          api,
          openVpn,
          killSwitch: killSwitch,
          store: store,
        );
        addTearDown(controller.dispose);
        final guard = _RestingGuard(controller);
        final statuses = <VpnStatus>[];
        controller.addListener(() => statuses.add(controller.vpnStatus));

        final connecting = controller.quickConnect();
        await openVpn.importStarted.future;
        expect(api.renewCalls, 1);
        expect(store.renewalDevice, 'device-existing');
        expect(controller.canCancelConnection, isTrue);

        final stopping = controller.disconnectVpn();
        // The renewed certificate connects natively after the cancellation,
        // which promotes the pending key.
        importing.complete();
        await stopping;
        await connecting;

        guard.expectResting();
        expect(statuses, isNot(contains(VpnStatus.connected)));
        expect(controller.vpnStatus, VpnStatus.disconnected);
        expect(openVpn.connected, isFalse);
        expect(openVpn.protectionActive, isFalse);
        expect(openVpn.importedNotAfter, [renewed.notAfter]);
        // The cancellation dropped nothing.
        expect(store.renewalWrites, ['device-existing']);
        expect(store.renewalCsrSha256, _sha256('pending-csr'));

        // The marked key is the active one now: nothing is left to replay,
        // and the renewed certificate is created again for free.
        await controller.quickConnect();

        expect(controller.vpnStatus, VpnStatus.connected);
        expect(api.renewCalls, 1);
        expect(api.renewedCsrs, ['pending-csr']);
        expect(api.receivedCsrs.last, 'pending-csr');
        expect(openVpn.importedNotAfter, [renewed.notAfter, renewed.notAfter]);
        expect(store.renewalDevice, isNull);
        expect(controller.deviceEnrollmentIssue, isNull);
        guard.expectResting();
      });

      test('après un renouvellement refusé, un arrêt garde le marqueur et le '
          'CSR en attente comme une simple nouvelle tentative '
          '($mode)', () async {
        // What reaches the server and the tunnel from the refusal to the
        // connection that follows, with or without an explicit stop between.
        Future<
          ({
            List<String> renewedCsrs,
            int creations,
            List<DateTime> imported,
            VpnStatus status,
          })
        >
        after(bool stop) async {
          // Expired: a certificate still valid would carry the tunnel itself
          // while its renewal is refused.
          final current = _activationUntil(
            _renewalNow.subtract(const Duration(days: 1)),
          );
          final renewed = _activationUntil(
            _renewalNow.add(const Duration(days: 365)),
          );
          const refused = ApiException(
            statusCode: 503,
            errorCode: 'openvpn_signer_unavailable',
            observedHttpStatus: 503,
          );
          final store = _MarkerStore();
          final api = _RenewalApi()
            ..openVpnResults = [current]
            ..renewResults = [refused, renewed];
          final openVpn = _RenewalOpenVpn();
          final controller = _renewalController(
            api,
            openVpn,
            killSwitch: killSwitch,
            store: store,
          );
          addTearDown(controller.dispose);
          final guard = _RestingGuard(controller);
          await controller.quickConnect();
          expect(api.renewCalls, 1);
          expect(controller.vpnStatus, isNot(VpnStatus.connected));
          expect(store.renewalCsrSha256, _sha256('pending-csr'));

          if (stop) {
            // Without the kill switch nothing is left to stop: the state
            // stays as the failure left it.
            await controller.disconnectVpn();
            expect(
              controller.vpnStatus,
              killSwitch ? VpnStatus.disconnected : VpnStatus.error,
            );
            expect(store.renewalCsrSha256, _sha256('pending-csr'));
            await controller.quickConnect();
          } else {
            await controller.retryConnection();
          }
          guard.expectResting();
          return (
            renewedCsrs: api.renewedCsrs,
            creations: api.createOpenVpnCalls,
            imported: openVpn.importedNotAfter,
            status: controller.vpnStatus,
          );
        }

        final retried = await after(false);
        expect(retried.renewedCsrs, ['pending-csr', 'pending-csr']);
        expect(retried.status, VpnStatus.connected);
        final stopped = await after(true);
        // No request more, none less.
        expect(stopped.renewedCsrs, retried.renewedCsrs);
        expect(stopped.creations, retried.creations);
        expect(stopped.imported, retried.imported);
        expect(stopped.status, retried.status);
      });

      // Once is enough: this reads the source.
      if (killSwitch) {
        test('le code de l’arrêt ne touche à aucun état de '
            'renouvellement', () {
          final source = controllerLibrarySource();
          String body(String signature, String next) {
            final from = source.indexOf(signature);
            final to = source.indexOf(next, from);
            expect(from, isNot(-1), reason: signature);
            expect(to, greaterThan(from), reason: next);
            return source.substring(from, to);
          }

          final stop =
              body(
                'Future<void> _explicitDisconnect(',
                'Future<void> disconnectVpn()',
              ) +
              body('Future<void> disconnectVpn()', 'Future<bool> _stopVpn(') +
              body('Future<bool> _stopVpn(', 'Future<void> quickConnect()');
          for (final forbidden in [
            '_forgetOpenVpnCertificate',
            '_forgetOpenVpnRenewalRequest',
            '_openVpnRenewalRequestedDeviceId',
            '_openVpnRenewalCsrSha256',
            '_openVpnCertificate',
            '_openVpnRequestsBlocked',
            'clearOpenVpnRenewalDeviceId',
            'deleteProfile',
          ]) {
            expect(stop, isNot(contains(forbidden)), reason: forbidden);
          }
        });
      }

      test('après un arrêt qui échoue, le tunnel resté actif n’est jamais '
          'renouvelé de lui-même : seule une connexion renouvelle '
          '($mode)', () async {
        final clock = _RenewalClock();
        final current = _activationUntil(
          _renewalNow.add(const Duration(days: 20)),
        );
        final api = _RenewalApi()..openVpnResults = [current];
        final openVpn = _RenewalOpenVpn();
        final controller = _renewalController(
          api,
          openVpn,
          killSwitch: killSwitch,
          clock: clock,
        );
        addTearDown(controller.dispose);
        await controller.quickConnect();
        expect(controller.vpnStatus, VpnStatus.connected);

        openVpn.failDisconnect = true;
        await controller.disconnectVpn();
        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.errorMessage, _stillConnectedMessage);

        // The last day of the certificate: the tunnel monitor sends nothing.
        clock.value = _renewalNow.add(const Duration(days: 19, hours: 12));
        await controller.checkTunnelHealthNow();
        await _settleRenewal(controller);
        expect(api.renewCalls, 0);
        expect(api.createOpenVpnCalls, 1);
        expect(openVpn.connected, isTrue);
        expect(controller.vpnStatus, VpnStatus.connected);
      });
    }
  });

  for (final protocol in ['WireGuard', 'OpenVPN']) {
    final wireGuardProtocol = protocol == 'WireGuard';

    test('AUDIT8516-103 la reprise $protocol transmet au moteur les '
        'protections modifiées depuis la connexion', () async {
      final service = _ChannelService(
        wireGuardProtocol
            ? 'com.fuzevpn/windows_wireguard'
            : 'com.fuzevpn/windows_openvpn',
        killSwitch: false,
      );
      final splitTunnel = SplitTunnelSettings(
        enabled: true,
        mode: SplitTunnelMode.exclude,
        excludedRanges: [SplitTunnelRange.tryParse('198.51.100.0/24')!],
        includedRanges: const [],
        allowLocalNetwork: false,
      );
      final requested = <String, Object>{
        'killSwitch': true,
        'dnsProtection': false,
        'webRtcProtection': false,
        'ipv4Only': true,
        ...splitTunnel.channelArguments,
      };
      final wireGuard = WireGuardBridge();
      final openVpn = OpenVpnBridge();
      void configure({required bool changed}) {
        for (final apply in [
          wireGuard.configureNetworkProtection,
          openVpn.configureNetworkProtection,
        ]) {
          apply(
            killSwitch: changed,
            dnsProtection: !changed,
            webRtcProtection: !changed,
            ipv4Only: changed,
          );
        }
        final split = changed ? splitTunnel : SplitTunnelSettings.disabled;
        wireGuard.configureSplitTunnel(split);
        openVpn.configureSplitTunnel(split);
      }

      // A full connection with the kill switch off.
      configure(changed: false);
      await (wireGuardProtocol
          ? wireGuard.connect(_configuration)
          : openVpn.importAndConnect(_activation));
      expect(service.calls.single.arguments, containsPair('killSwitch', false));

      // The tunnel drops, then the settings change before the reconnect.
      service.drop();
      configure(changed: true);
      await (wireGuardProtocol
          ? wireGuard.prepareNetworkProtection()
          : openVpn.prepareNetworkProtection());

      expect(service.named('prepareConnection').single.arguments, requested);

      expect(
        await (wireGuardProtocol ? wireGuard.reconnect() : openVpn.reconnect()),
        isTrue,
      );
      expect(
        service.named('reconnect').single.arguments,
        requested,
        reason: 'arguments envoyés sur ${service.channelName} avec reconnect',
      );
    });

    testWidgets('AUDIT8516-103 le kill switch activé entre deux reprises '
        '$protocol est appliqué quand l’écran l’affiche actif', (tester) async {
      final wireGuardService = _ChannelService(
        'com.fuzevpn/windows_wireguard',
        killSwitch: false,
      );
      final openVpnService = _ChannelService(
        'com.fuzevpn/windows_openvpn',
        killSwitch: false,
      );
      final service = wireGuardProtocol ? wireGuardService : openVpnService;
      service
        ..connected = true
        ..protectionActive = true;
      final log = <String>[];
      final controller = AppController(
        api: _CancelApi(log),
        store: _CancelStore(
          protocol: wireGuardProtocol ? 'wireguard' : 'openvpn',
          killSwitchSetting: false,
          autoConnect: false,
        ),
        wireguard: WireGuardBridge(),
        openVpn: OpenVpnBridge(),
        window: _CancelWindow(),
        updates: _Updates(),
        now: _Clock().call,
      );
      await controller.initialize();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.killSwitchEnabled, isFalse);

      // The tunnel drops, the app warns and a first reconnect fails.
      service.drop();
      service.serverReachable = false;
      await controller.checkTunnelHealthNow();
      await controller.checkTunnelHealthNow();
      expect(controller.errorMessage, contains('Sans kill switch'));
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, controller);
      expect(service.named('reconnect'), hasLength(1));
      expect(controller.vpnStatus, isNot(VpnStatus.connected));

      // The kill switch is turned on between two attempts.
      expect(controller.canChangeNetworkProtection, isTrue);
      await controller.setKillSwitch(true);
      expect(controller.killSwitchEnabled, isTrue);

      // The network returns and the next reconnect succeeds.
      service.serverReachable = true;
      await tester.pump(const Duration(seconds: 6));
      await _settle(tester, controller);

      expect(
        service.named('prepareConnection').last.arguments,
        containsPair('killSwitch', true),
      );
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.killSwitchEnabled, isTrue);
      expect(service.connected, isTrue);

      final last = service.calls.lastWhere(
        (call) => const {
          'reconnect',
          'connect',
          'importAndConnect',
        }.contains(call.method),
      );
      expect(
        service.appliedKillSwitch,
        isTrue,
        reason:
            'l’écran affiche le kill switch activé, mais la dernière '
            'connexion reçue par le moteur est ${last.method} '
            '${last.arguments}',
      );
      controller.dispose();
    });
  }
  for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
    final name = protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn';

    /// No kill switch: the tunnel is lost and the traffic flows.
    Future<_Harness> lost(WidgetTester tester) async {
      final h = _Harness(killSwitch: false, protocol: name)
        ..attachTunnel(protocol, killSwitch: false);
      await h.start();
      expect(h.controller.canCancelAutomaticConnection, isFalse);
      await h.dropTunnel(protocol);
      expect(h.controller.vpnStatus, VpnStatus.disconnected);
      expect(h.controller.requiresExplicitDisconnect, isFalse);
      expect(h.controller.canCancelAutomaticConnection, isTrue);
      return h;
    }

    /// Nothing starts by itself any more, whatever Windows reports.
    Future<void> expectNoRecovery(WidgetTester tester, _Harness h) async {
      final mark = h.log.length;
      for (final event in [
        WindowsConnectivityEvent.networkAvailable,
        WindowsConnectivityEvent.systemResumed,
      ]) {
        await h.window.emit(event);
        await _elapse(tester, h, const Duration(seconds: 100));
      }
      expect(h.since(mark).where((call) => !call.startsWith('api.')), isEmpty);
      expect(h.controller.canCancelAutomaticConnection, isFalse);
      expect(h.controller.canDisconnectVpn, isFalse);
      h.guard.expectResting(tester);
    }

    testWidgets('AUDIT8516-370 without the kill switch, cancelling right after '
        'the loss also stops the engine that could come back ($name)', (
      tester,
    ) async {
      final h = await lost(tester);
      final mark = h.log.length;
      await h.controller.disconnectVpn();
      // The engine tries again by itself until it is stopped.
      expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      h.expectReleased();
      await expectNoRecovery(tester, h);
      h.expectReleased();
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-370 without the kill switch, a recovery is '
        'cancelled between two attempts, and the next connection is followed '
        'again ($name)', (tester) async {
      final h = await lost(tester);
      final native = protocol == VpnProtocol.wireGuard
          ? h.wireGuard as _NativeState
          : h.openVpn as _NativeState;
      native.failReconnect = true;
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(native.reconnectCalls, 1);
      expect(h.controller.canCancelConnection, isFalse);
      // It does not take the place of Connect.
      expect(h.controller.canCancelPlannedConnection, isFalse);
      expect(h.controller.canCancelAutomaticConnection, isTrue);

      await h.controller.disconnectVpn();
      expect(h.controller.canCancelAutomaticConnection, isFalse);
      native.failReconnect = false;
      await expectNoRecovery(tester, h);
      expect(native.reconnectCalls, 1);
      expect(h.controller.vpnStatus, isNot(VpnStatus.connected));

      final connecting = h.controller.quickConnect();
      await _settle(tester, h.controller);
      await connecting;
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.canCancelAutomaticConnection, isFalse);
      native.protectionActive = false;
      await h.dropTunnel(protocol);
      expect(h.controller.canCancelAutomaticConnection, isTrue);
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-370 a recovery whose attempts are over is cancelled '
        'before the network brings it back ($name)', (tester) async {
      final h = await lost(tester);
      final native = protocol == VpnProtocol.wireGuard
          ? h.wireGuard as _NativeState
          : h.openVpn as _NativeState;
      native.failReconnect = true;
      await _elapse(tester, h, const Duration(seconds: 200));
      final attempts = native.reconnectCalls;
      expect(attempts, greaterThan(1));
      expect(h.controller.canCancelAutomaticConnection, isTrue);
      await h.controller.disconnectVpn();
      native.failReconnect = false;
      await expectNoRecovery(tester, h);
      expect(native.reconnectCalls, attempts);
      h.controller.dispose();
    });

    /// The attempts end before the service is asked for anything: the server
    /// chosen meanwhile needs an API that does not answer.
    Future<_Harness> lostWithoutNativeAttempt(WidgetTester tester) async {
      final h = _Harness(killSwitch: false, protocol: name);
      await h.start();
      await h.controller.quickConnect();
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.wireGuard.protectionActive = h.openVpn.protectionActive = false;
      await h.dropTunnel(protocol);
      await chooseDuringRecovery(h, _otherLocation, killSwitch: false);
      h.api.offline = true;
      final mark = h.log.length;
      await _elapse(tester, h, const Duration(seconds: 4));
      expect(h.since(mark), isNotEmpty);
      expect(h.since(mark).where((call) => !call.startsWith('api.')), isEmpty);
      expect(h.controller.isConnectionBusy, isFalse);
      expect(h.controller.requiresExplicitDisconnect, isFalse);
      return h;
    }

    testWidgets('AUDIT8516-370 cancelling after an attempt that never reached '
        'the service still stops the engine that could come back ($name)', (
      tester,
    ) async {
      final h = await lostWithoutNativeAttempt(tester);
      expect(h.controller.canCancelAutomaticConnection, isTrue);
      final mark = h.log.length;
      await h.controller.disconnectVpn();
      expect(h.since(mark), ['wg.disconnect', 'ovpn.disconnect']);
      h.expectReleased();
      await expectNoRecovery(tester, h);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-370 a tunnel that comes back by itself after such '
        'attempts is shown, and can be disconnected ($name)', (tester) async {
      final h = await lostWithoutNativeAttempt(tester);
      await _elapse(tester, h, const Duration(seconds: 200));
      final native = protocol == VpnProtocol.wireGuard
          ? h.wireGuard as _NativeState
          : h.openVpn as _NativeState;
      native.connected = true;
      await _elapse(tester, h, const Duration(seconds: 20));
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      await h.controller.disconnectVpn();
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  testWidgets('AUDIT8516-370 a failed connection with the other engine leaves '
      'the lost tunnel watched', (tester) async {
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    await h.start();
    await h.dropTunnel(VpnProtocol.wireGuard);
    await h.controller.setProtocolPreference(VpnProtocolPreference.openVpn);
    h.openVpn.importFailure = 'openvpn_connection_failed';
    unawaited(h.controller.quickConnect());
    await _settle(tester, h.controller);
    expect(h.openVpn.importCalls, 1);
    expect(h.controller.vpnStatus, VpnStatus.error);
    expect(h.controller.canCancelAutomaticConnection, isFalse);

    // OpenVPN stopped nothing of WireGuard: its server answers again.
    h.wireGuard.connected = true;
    await _elapse(tester, h, const Duration(seconds: 20));
    expect(h.controller.vpnStatus, VpnStatus.connected);
    expect(h.controller.activeProtocol, VpnProtocol.wireGuard);
    await h.controller.disconnectVpn();
    h.expectReleased();
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-370 cancelling a recovery is offered only without a '
      'retained protection and while a recovery is planned', (tester) async {
    // Under the kill switch, Disconnect ends the recovery with the block.
    final blocked = _Harness(killSwitch: true)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
    await blocked.start();
    await blocked.dropTunnel(VpnProtocol.wireGuard);
    expect(blocked.controller.vpnStatus, VpnStatus.blocked);
    expect(blocked.controller.canCancelAutomaticConnection, isFalse);
    expect(blocked.controller.canDisconnectVpn, isTrue);
    blocked.controller.dispose();

    // The setting is off: nothing connects by itself.
    final off = _Harness(killSwitch: false, automaticReconnect: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    await off.start();
    await off.dropTunnel(VpnProtocol.wireGuard);
    expect(off.controller.canCancelAutomaticConnection, isFalse);
    expect(off.controller.canDisconnectVpn, isFalse);
    off.controller.dispose();
  });

  testWidgets('AUDIT8516-370 a launch connection that waits for the network is '
      'cancelled before the network arrives', (tester) async {
    Future<_Harness> launched() async {
      final h = _Harness(killSwitch: false, autoConnect: true);
      h.api.offline = true;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.disconnected);
      expect(h.controller.canCancelAutomaticConnection, isTrue);
      return h;
    }

    // Witness: left alone, it connects once the network is there.
    final witness = await launched();
    witness.api.offline = false;
    await witness.window.emit(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, witness, const Duration(seconds: 10));
    expect(witness.wireGuard.connectCalls, 1);
    witness.controller.dispose();

    final h = await launched();
    await h.controller.disconnectVpn();
    expect(h.controller.canCancelAutomaticConnection, isFalse);
    h.api.offline = false;
    await h.window.emit(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, h, const Duration(seconds: 100));
    // The account is verified all the same.
    expect(h.controller.profile, isNotNull);
    expect(h.wireGuard.connectCalls + h.wireGuard.reconnectCalls, 0);
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-370 the window and the keyboard cancel a recovery '
      'without the kill switch', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 1200);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final h = _Harness(killSwitch: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
    await h.start();
    await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
    await tester.pump(const Duration(milliseconds: 500));
    final cancel = find.byKey(const ValueKey('connection-cancel-automatic'));
    expect(cancel, findsNothing);
    h.wireGuard.failReconnect = true;
    await h.dropTunnel(VpnProtocol.wireGuard);
    await tester.pump(const Duration(seconds: 3));
    await _settle(tester, h.controller);
    await tester.pump(const Duration(milliseconds: 500));

    // Beside Connect, which stays.
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('connection-primary-action')),
        matching: find.text('Connexion rapide'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(of: cancel, matching: find.text('Annuler')),
      findsOneWidget,
    );
    final semantics = tester.ensureSemantics();
    expect(
      tester.getSemantics(cancel),
      isSemantics(label: 'Annuler', isButton: true, hasTapAction: true),
    );
    semantics.dispose();
    final node = Focus.of(
      tester.element(
        find.descendant(of: cancel, matching: find.text('Annuler')),
      ),
    );
    for (var press = 0; press < 40 && !node.hasPrimaryFocus; press++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
    }
    expect(node.hasPrimaryFocus, isTrue);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pump();
    expect(cancel, findsNothing);
    expect(
      Focus.of(tester.element(find.text('Connexion rapide'))).hasPrimaryFocus,
      isTrue,
    );
    // The second press of a double press does not connect.
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pump(const Duration(milliseconds: 100));
    expect(h.controller.section, AppSection.connection);
    expect(h.controller.isConnectionBusy, isFalse);
    h.wireGuard.failReconnect = false;
    await h.window.emit(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, h, const Duration(seconds: 60));
    expect(h.wireGuard.reconnectCalls, 1);
    expect(h.wireGuard.connectCalls, 0);

    // Connect is available again after that.
    await tester.tap(find.byKey(const ValueKey('connection-primary-action')));
    await _settle(tester, h.controller);
    await tester.pump(const Duration(seconds: 1));
    expect(h.wireGuard.connectCalls, 1);
    await tester.pumpWidget(const SizedBox());
    h.controller.dispose();
  });

  for (final action in ['Annuler', 'Déconnecter']) {
    testWidgets('AUDIT8516-399 the keyboard focus stays on the main button '
        'while « $action » stops the VPN', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1200);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final cancels = action == 'Annuler';
      final h = _Harness(killSwitch: !cancels)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: !cancels);
      await h.start();
      await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
      await tester.pump(const Duration(milliseconds: 500));
      // Right after the loss: the engine of that tunnel is still to be stopped.
      if (cancels) await h.dropTunnel(VpnProtocol.wireGuard);
      await tester.pump(const Duration(milliseconds: 500));
      final primary = find.byKey(const ValueKey('connection-primary-action'));
      final pressed = cancels
          ? find.byKey(const ValueKey('connection-cancel-automatic'))
          : primary;
      FocusNode focusOf(Finder button) => Focus.of(
        tester.element(
          find.descendant(of: button, matching: find.byType(Text)),
        ),
      );
      expect(
        find.descendant(of: pressed, matching: find.text(action)),
        findsOneWidget,
      );
      for (
        var press = 0;
        press < 40 && !focusOf(pressed).hasPrimaryFocus;
        press++
      ) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
      }
      expect(focusOf(pressed).hasPrimaryFocus, isTrue);

      h.wireGuard.disconnectGate.arm();
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await _held(tester, h.wireGuard.disconnectGate);
      await tester.pump(const Duration(milliseconds: 500));
      expect(h.controller.isConnectionBusy, isTrue);
      expect(focusOf(primary).hasPrimaryFocus, isTrue);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump(const Duration(milliseconds: 500));
      expect(find.text('Se déconnecter du compte'), findsNothing);
      expect(h.controller.section, AppSection.connection);

      h.wireGuard.disconnectGate.open();
      await _settle(tester, h.controller);
      await tester.pump(const Duration(milliseconds: 500));
      h.expectReleased();
      expect(focusOf(primary).hasPrimaryFocus, isTrue);
      expect(h.wireGuard.connectCalls + h.wireGuard.reconnectCalls, 0);
      expect(find.text('Se déconnecter du compte'), findsNothing);

      // That button then connects again.
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await _settle(tester, h.controller);
      await tester.pump(const Duration(seconds: 1));
      expect(h.wireGuard.connectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      await tester.pumpWidget(const SizedBox());
      h.controller.dispose();
    });
  }

  testWidgets('AUDIT8516-403 a double press on Cancel does not connect again', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 1200);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final h = _Harness(killSwitch: false);
    await h.start();
    await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
    await tester.pump(const Duration(milliseconds: 500));
    final primary = find.byKey(const ValueKey('connection-primary-action'));
    Finder label(String text) =>
        find.descendant(of: primary, matching: find.text(text));
    // The account is still being checked: nothing runs in the service.
    h.api.subscriptionGate.arm();
    await tester.tap(primary);
    await _held(tester, h.api.subscriptionGate);
    await tester.pump(const Duration(seconds: 1));
    expect(label('Annuler'), findsOneWidget);

    await tester.tap(primary);
    await tester.pump(const Duration(milliseconds: 150));
    expect(label('Connexion rapide'), findsOneWidget);
    await tester.tap(primary);
    await tester.pump(const Duration(milliseconds: 150));
    h.api.subscriptionGate.open();
    await _settle(tester, h.controller);
    await tester.pump(const Duration(seconds: 1));
    h.expectReleased();
    expect(h.wireGuard.connectCalls, 0);

    // The same button connects after that.
    await tester.tap(primary);
    await _settle(tester, h.controller);
    await tester.pump(const Duration(seconds: 1));
    expect(h.wireGuard.connectCalls, 1);
    expect(h.controller.vpnStatus, VpnStatus.connected);
    await tester.pumpWidget(const SizedBox());
    h.controller.dispose();
  });

  testWidgets('AUDIT8516-403 a double press on Disconnect does not connect '
      'again', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 1200);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final h = _Harness(killSwitch: true, automaticReconnect: false)
      ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
    await h.start();
    await h.dropTunnel(VpnProtocol.wireGuard);
    expect(h.controller.vpnStatus, VpnStatus.blocked);
    await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
    await tester.pump(const Duration(milliseconds: 500));
    final primary = find.byKey(const ValueKey('connection-primary-action'));
    await tester.tap(primary);
    await tester.pump(const Duration(milliseconds: 150));
    h.expectReleased();

    await tester.tap(primary);
    await _settle(tester, h.controller);
    await tester.pump(const Duration(seconds: 1));
    h.expectReleased();
    expect(h.wireGuard.connectCalls, 0);

    await tester.tap(primary);
    await _settle(tester, h.controller);
    await tester.pump(const Duration(seconds: 1));
    expect(h.wireGuard.connectCalls, 1);
    expect(h.controller.vpnStatus, VpnStatus.connected);
    await tester.pumpWidget(const SizedBox());
    h.controller.dispose();
  });

  for (final killSwitch in [false, true]) {
    testWidgets('AUDIT8516-406 the keyboard focus goes to the main button '
        'while « Déconnecter » stops an unknown VPN state '
        '(${_label(killSwitch)})', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1200);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final h = _Harness(killSwitch: killSwitch);
      h.wireGuard
        ..protectionActive = true
        ..statusUnavailable = true;
      h.openVpn.statusUnavailable = true;
      await h.start();
      expect(h.controller.runtimeVerificationPending, isTrue);
      await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
      await tester.pump(const Duration(milliseconds: 500));
      final primary = find.byKey(const ValueKey('connection-primary-action'));
      final stop = find.byKey(const ValueKey('connection-force-disconnect'));
      FocusNode focusOf(Finder button) => Focus.of(
        tester.element(
          find.descendant(of: button, matching: find.byType(Text)),
        ),
      );
      expect(stop, findsOneWidget);
      for (
        var press = 0;
        press < 40 && !focusOf(stop).hasPrimaryFocus;
        press++
      ) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
      }
      expect(focusOf(stop).hasPrimaryFocus, isTrue);

      h.wireGuard.disconnectGate.arm();
      h.openVpn.disconnectGate.arm();
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await _held(tester, h.wireGuard.disconnectGate);
      await tester.pump(const Duration(milliseconds: 100));
      expect(h.controller.isConnectionBusy, isTrue);
      expect(stop, findsNothing);
      expect(focusOf(primary).hasPrimaryFocus, isTrue);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump(const Duration(milliseconds: 100));
      expect(find.text('Se déconnecter du compte'), findsNothing);
      expect(h.controller.section, AppSection.connection);

      h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = false;
      h.wireGuard.disconnectGate.open();
      h.openVpn.disconnectGate.open();
      await tester.pump(const Duration(milliseconds: 100));
      expect(h.controller.isConnectionBusy, isFalse);
      h.expectReleased();
      expect(focusOf(primary).hasPrimaryFocus, isTrue);
      // The second press of a double press does not connect.
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump(const Duration(milliseconds: 100));
      await _settle(tester, h.controller);
      expect(h.wireGuard.connectCalls, 0);
      expect(find.text('Se déconnecter du compte'), findsNothing);

      // The same button connects after that.
      await tester.pump(const Duration(seconds: 1));
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await _settle(tester, h.controller);
      await tester.pump(const Duration(seconds: 1));
      expect(h.wireGuard.connectCalls, 1);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      await tester.pumpWidget(const SizedBox());
      h.controller.dispose();
    });
  }

  final primary = find.byKey(const ValueKey('connection-primary-action'));
  final retry = find.byKey(const ValueKey('connection-retry'));

  Future<void> show(
    WidgetTester tester,
    _Harness h, {
    Size size = const Size(1280, 1200),
  }) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = size;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
    await tester.pump(const Duration(milliseconds: 500));
  }

  Future<void> focus(WidgetTester tester, Finder button) async {
    bool focused() => Focus.of(
      tester.element(find.descendant(of: button, matching: find.byType(Text))),
    ).hasPrimaryFocus;
    for (var press = 0; press < 40 && !focused(); press++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
    }
    expect(focused(), isTrue);
  }

  Future<void> close(WidgetTester tester, _Harness h) async {
    h.guard.expectResting(tester);
    await tester.pumpWidget(const SizedBox());
    h.controller.dispose();
  }

  /// The user goes to another window, or comes back from it.
  void switchWindow(WidgetTester tester, {required bool away}) {
    tester.binding.handleAppLifecycleStateChanged(
      away ? AppLifecycleState.inactive : AppLifecycleState.resumed,
    );
    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: away ? ui.ViewFocusState.unfocused : ui.ViewFocusState.focused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
  }

  for (final (attempt, away) in [
    ('fails', false),
    ('finds the VPN stopped', false),
    ('fails while another window is used', true),
  ]) {
    testWidgets('AUDIT8516-414 an automatic attempt that takes Cancel away '
        'does not give its focus to Connect (it $attempt)', (tester) async {
      final h = _Harness(killSwitch: false)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
      await h.start();
      await show(tester, h);
      h.wireGuard.failReconnect = true;
      await h.dropTunnel(VpnProtocol.wireGuard);
      await tester.pump(const Duration(seconds: 3));
      await _settle(tester, h.controller);
      final cancel = find.byKey(const ValueKey('connection-cancel-automatic'));
      expect(cancel, findsOneWidget);
      await focus(tester, cancel);
      if (away) switchWindow(tester, away: true);
      h.wireGuard.reconnectGate.arm();
      for (var i = 0; i < 60 && !h.wireGuard.reconnectGate.holding; i++) {
        h.clock.advance(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
      }
      expect(h.wireGuard.reconnectGate.holding, isTrue);
      expect(cancel, findsNothing);
      await tester.pump(const Duration(seconds: 12));
      if (attempt == 'finds the VPN stopped') {
        h.wireGuard.cacheAvailable = false;
      }
      h.wireGuard.failConnect = true;
      h.wireGuard.reconnectGate.open();
      await _settle(tester, h.controller);
      expect(cancel, findsOneWidget);
      if (away) switchWindow(tester, away: false);
      await tester.pump();
      final connects = h.wireGuard.connectCalls;
      for (final wait in [100, 1000]) {
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pump(Duration(milliseconds: wait));
        expect(h.controller.isConnectionBusy, isFalse);
        expect(h.wireGuard.connectCalls, connects);
        expect(h.controller.section, AppSection.connection);
      }
      // Tab goes on from there, and the same key then gives it up.
      await focus(tester, cancel);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump();
      expect(cancel, findsNothing);
      final attempts = h.wireGuard.reconnectCalls;
      await _elapse(tester, h, const Duration(seconds: 60));
      expect(h.controller.canCancelAutomaticConnection, isFalse);
      expect(h.controller.requiresExplicitDisconnect, isFalse);
      expect(h.wireGuard.reconnectCalls, attempts);
      expect(h.wireGuard.connectCalls, connects);
      await close(tester, h);
    }, variant: TargetPlatformVariant.only(TargetPlatform.windows));
  }

  for (final size in const [Size(1280, 800), Size(700, 640)]) {
    for (final killSwitch in [true, false]) {
      for (final wait in [100, 5000]) {
        testWidgets('AUDIT8516-416 closing the update notice does not give its '
            'focus to Disconnect (${size.width.round()} px, $wait ms, '
            '${_label(killSwitch)})', (tester) async {
          final h = _Harness(killSwitch: killSwitch)
            ..attachTunnel(VpnProtocol.wireGuard, killSwitch: killSwitch);
          await h.start();
          await show(tester, h, size: size);
          final updates = find.widgetWithText(TextButton, 'Mises à jour');
          final later = find.byTooltip('Plus tard');
          void expectUntouched() {
            expect(h.controller.vpnStatus, VpnStatus.connected);
            expect(h.wireGuard.disconnectCalls, 0);
            expect(h.wireGuard.protectionActive, killSwitch);
            expect(h.controller.section, AppSection.connection);
          }

          Future<void> goBackTo(Finder button, Type label) async {
            bool focused() => Focus.of(
              tester.element(
                find.descendant(of: button, matching: find.byType(label)),
              ),
            ).hasPrimaryFocus;
            await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
            for (var press = 0; press < 40 && !focused(); press++) {
              await tester.sendKeyEvent(LogicalKeyboardKey.tab);
              await tester.pump();
            }
            await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
            expect(focused(), isTrue);
          }

          // The notice goes away by itself.
          await focus(tester, primary);
          h.updates.offer(true);
          await tester.pump();
          await goBackTo(updates, Text);
          h.updates.offer(false);
          await tester.pump();
          expect(updates, findsNothing);
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pump(const Duration(milliseconds: 100));
          expectUntouched();

          // It goes away under the dialog it opened.
          await focus(tester, primary);
          h.updates.offer(true);
          await tester.pump();
          await goBackTo(updates, Text);
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pump(const Duration(seconds: 1));
          expect(find.byType(AlertDialog), findsOneWidget);
          h.updates.offer(false);
          await tester.pump();
          await focus(tester, find.widgetWithText(TextButton, 'Fermer'));
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pump(Duration(milliseconds: wait));
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pump(const Duration(seconds: 1));
          expect(find.byType(AlertDialog), findsNothing);
          expectUntouched();

          // The user closes it.
          await focus(tester, primary);
          h.updates.offer(true);
          await tester.pump();
          await goBackTo(later, Icon);
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pump(Duration(milliseconds: wait));
          expect(later, findsNothing);
          for (var press = 0; press < 2; press++) {
            await tester.sendKeyEvent(LogicalKeyboardKey.enter);
            await tester.pump(const Duration(milliseconds: 100));
            await _settle(tester, h.controller);
            expectUntouched();
          }

          // Tab goes on from there.
          await focus(tester, primary);
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await _settle(tester, h.controller);
          await tester.pump(const Duration(seconds: 1));
          h.expectReleased();
          await close(tester, h);
        });
      }
    }
  }

  group('the second press of a double press,', () {
    /// Ends with the stop, still there for a press of its own.
    Future<void> stopThenClose(WidgetTester tester, _Harness h) async {
      await tester.pump(const Duration(seconds: 1));
      await tester.tap(primary);
      await _settle(tester, h.controller);
      await tester.pump(const Duration(seconds: 1));
      h.expectReleased();
      await close(tester, h);
    }

    for (final delay in [150, 250, 400]) {
      testWidgets('AUDIT8516-407 on Connect does not lift the block of a '
          'connection refused in between ($delay ms)', (tester) async {
        final h = _Harness(killSwitch: true, automaticReconnect: false);
        await h.start();
        h.api.registerResults = const [_serverFull];
        await show(tester, h);
        await tester.tap(primary);
        await tester.pump(Duration(milliseconds: delay));
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        await tester.tap(primary);
        await tester.pump(const Duration(milliseconds: 100));
        await _settle(tester, h.controller);
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(h.wireGuard.protectionActive, isTrue);
        expect(h.wireGuard.disconnectCalls, 0);
        expect(
          h.controller.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.serverFull,
        );
        await stopThenClose(tester, h);
      });

      for (final cause in ['server full', 'API unreachable']) {
        testWidgets(
          'AUDIT8516-407 AUDIT8516-412 with Enter on the Retry beside '
          'Disconnect, or a later one, does not lift the block '
          '($cause, $delay ms)',
          (tester) async {
            final h = _Harness(killSwitch: true, automaticReconnect: false)
              ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
            await h.start();
            await h.dropTunnel(VpnProtocol.wireGuard);
            expect(h.controller.vpnStatus, VpnStatus.blocked);
            if (cause == 'server full') {
              h.api.registerResults = const [_serverFull];
            } else {
              h.api.offline = true;
            }
            await show(tester, h);
            await focus(tester, retry);
            h.api.subscriptionGate.arm();
            await tester.sendKeyEvent(LogicalKeyboardKey.enter);
            await _held(tester, h.api.subscriptionGate);
            await tester.pump(const Duration(milliseconds: 100));
            expect(retry, findsNothing);
            h.api.subscriptionGate.open();
            await tester.pump(Duration(milliseconds: delay - 100));
            expect(h.controller.vpnStatus, VpnStatus.blocked);
            expect(retry, findsOneWidget);
            for (final wait in [100, 1000, 10000]) {
              await tester.sendKeyEvent(LogicalKeyboardKey.enter);
              await tester.pump(Duration(milliseconds: wait));
              await _settle(tester, h.controller);
              expect(h.controller.vpnStatus, VpnStatus.blocked);
              expect(h.wireGuard.protectionActive, isTrue);
              expect(h.wireGuard.disconnectCalls, 0);
              expect(h.controller.section, AppSection.connection);
            }
            // Tab goes on from there, to the stop first.
            await tester.sendKeyEvent(LogicalKeyboardKey.tab);
            await tester.pump();
            await focus(tester, primary);
            await tester.sendKeyEvent(LogicalKeyboardKey.enter);
            await _settle(tester, h.controller);
            await tester.pump(const Duration(seconds: 1));
            h.expectReleased();
            await close(tester, h);
          },
        );
      }
    }

    for (final killSwitch in [true, false]) {
      for (final connected in [true, if (killSwitch) false]) {
        for (final keyboard in [true, false]) {
          testWidgets('AUDIT8516-412 on the Retry of an unknown state does not '
              'stop the VPN found meanwhile '
              '(${connected ? 'connected' : 'blocked'}, '
              '${keyboard ? 'keyboard' : 'mouse'}, ${_label(killSwitch)})', (
            tester,
          ) async {
            final h = _Harness(
              killSwitch: killSwitch,
              automaticReconnect: false,
            );
            h.wireGuard
              ..connected = connected
              ..protectionActive = killSwitch
              ..statusUnavailable = true;
            h.openVpn.statusUnavailable = true;
            await h.start();
            expect(h.controller.runtimeVerificationPending, isTrue);
            await show(tester, h);
            if (keyboard) await focus(tester, primary);
            Future<void> press() => keyboard
                ? tester.sendKeyEvent(LogicalKeyboardKey.enter)
                : tester.tap(primary);
            h.wireGuard.statusUnavailable = h.openVpn.statusUnavailable = false;
            await press();
            await tester.pump(const Duration(milliseconds: 150));
            final found = connected ? VpnStatus.connected : VpnStatus.blocked;
            expect(h.controller.vpnStatus, found);
            await press();
            await tester.pump(const Duration(milliseconds: 150));
            await _settle(tester, h.controller);
            expect(h.controller.vpnStatus, found);
            expect(h.wireGuard.disconnectCalls, 0);
            expect(h.wireGuard.protectionActive, killSwitch);
            await stopThenClose(tester, h);
          });
        }
      }
    }
  });

  for (final read in ['account', 'catalogue', 'device list']) {
    testWidgets('AUDIT8516-141 under a block found at launch, the stop never '
        'waits for the $read', (tester) async {
      final h = _Harness(killSwitch: true, automaticReconnect: false);
      h.wireGuard
        ..protectionActive = true
        ..cacheAvailable = false;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.profile, isNull);
      final gate = switch (read) {
        'account' => h.api.meGate,
        'catalogue' => h.api.locationsGate,
        _ => h.api.devicesGate,
      }..arm();
      final connecting = h.controller.retryConnection();
      await _held(tester, gate);
      final mark = h.log.length;

      final stopping = h.controller.disconnectVpn();
      await _settle(tester, h.controller);
      expect(gate.holding, isTrue);
      expect(h.since(mark).take(2), ['wg.disconnect', 'ovpn.disconnect']);
      h.expectReleased();
      await stopping;
      await connecting;

      // The account is known as after any stop, whichever answer is last.
      gate.open();
      await tester.pump(const Duration(seconds: 120));
      await tester.pump();
      expect(h.controller.profile, _profile);
      expect(h.controller.savedSessionVerificationPending, isFalse);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.reconnectCalls, 0);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  for (final late in ['fails', 'is unavailable', 'comes']) {
    testWidgets('AUDIT8516-395 an account check older than the refusal of the '
        'saved session changes nothing when its answer $late', (tester) async {
      final h = _Harness(killSwitch: true, automaticReconnect: false);
      h.wireGuard
        ..protectionActive = true
        ..cacheAvailable = false;
      await h.start();
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      final checks = h.api.meCalls;
      h.api.meGate.arm(once: true);
      final connecting = h.controller.retryConnection();
      for (var tick = 0; tick < 100 && h.api.meCalls == checks; tick++) {
        await tester.pump(const Duration(milliseconds: 20));
      }
      await h.api.meGate.reached;

      // The stop leaves that check behind; the next one is refused for good.
      h.api.unauthorized = true;
      final stopping = h.controller.disconnectVpn();
      await _settle(tester, h.controller);
      await stopping;
      await connecting;
      for (var tick = 0; tick < 50; tick++) {
        await tester.pump(const Duration(milliseconds: 200));
      }
      expect(h.api.meCalls, checks + 2);
      expect(h.controller.savedSessionVerificationPending, isFalse);
      expect(h.controller.profile, isNull);

      h.api
        ..unauthorized = false
        ..unavailable = late == 'is unavailable'
        ..offline = late == 'fails';
      h.api.meGate.open();
      await tester.pump(const Duration(seconds: 120));
      await tester.pump();
      expect(h.controller.savedSessionVerificationPending, isFalse);
      expect(h.controller.savedSessionVerificationErrorMessage, isNull);
      expect(h.controller.profile, isNull);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });
  }

  group('location changes without a tunnel of this window', () {
    void large(WidgetTester tester) {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1200);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
    }

    /// Opens the country of [_otherLocation] on the locations page.
    Future<void> openLocations(WidgetTester tester, _Harness h) async {
      large(tester);
      await tester.pumpWidget(FuzeVpnApp(controller: h.controller));
      for (var tick = 0; tick < 10; tick++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      h.controller.selectSection(AppSection.locations);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
    }

    Future<void> chooseOther(WidgetTester tester) async {
      await tester.tap(
        find.byKey(const ValueKey('location-select-country-FR')),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
    }

    testWidgets('AUDIT8516-219 choosing another server under the kill switch '
        'connects to it without releasing the block', (tester) async {
      final h = _Harness(killSwitch: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      final protections = <bool>[];
      h.controller.addListener(
        () => protections.add(h.wireGuard.protectionActive),
      );

      expect(
        await h.controller.prepareLocationChange(_otherLocation),
        LocationChangePreparation.confirmationRequired,
      );
      // Nothing is saved before the confirmation.
      expect(h.controller.selectedLocation, _location);
      final change = h.controller.confirmPreparedLocationChange();
      await _settle(tester, h.controller);
      await change;

      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.selectedLocation, _otherLocation);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.controller.pendingTargetLocation, isNull);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.openVpn.disconnectCalls, 0);
      expect(protections, everyElement(isTrue));
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a failed change stays blocked, then the '
        'automatic reconnection goes to the chosen server', (tester) async {
      final h = _Harness(killSwitch: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.wireGuard.failConnect = true;
      expect(
        await h.controller.prepareLocationChange(_otherLocation),
        LocationChangePreparation.confirmationRequired,
      );
      final change = h.controller.confirmPreparedLocationChange();
      await _settle(tester, h.controller);
      await change;
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.errorMessage, isNotNull);
      expect(h.wireGuard.protectionActive, isTrue);

      h.wireGuard.failConnect = false;
      await tester.pump(const Duration(seconds: 10));
      await _settle(tester, h.controller);

      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      // The native cache would have gone back to the previous server.
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a server confirmed while an automatic attempt '
        'runs is connected after it', (tester) async {
      final h = _Harness(killSwitch: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      expect(
        await h.controller.prepareLocationChange(_otherLocation),
        LocationChangePreparation.confirmationRequired,
      );
      // The attempt begins while the confirmation is open.
      h.wireGuard.reconnectGate.arm();
      await tester.pump(const Duration(seconds: 3));
      await h.wireGuard.reconnectGate.reached;
      final change = h.controller.confirmPreparedLocationChange();
      h.wireGuard.reconnectGate.open();
      await _settle(tester, h.controller);
      await change;

      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.selectedLocation, _otherLocation);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.wireGuard.protectionActive, isTrue);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a stop requested meanwhile wins over the '
        'confirmed server', (tester) async {
      final h = _Harness(killSwitch: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      await h.controller.prepareLocationChange(_otherLocation);
      h.wireGuard.reconnectGate.arm();
      await tester.pump(const Duration(seconds: 3));
      await h.wireGuard.reconnectGate.reached;
      final change = h.controller.confirmPreparedLocationChange();
      final stopping = h.controller.disconnectVpn();
      h.wireGuard.reconnectGate.open();
      await stopping;
      await change;
      await tester.pump(const Duration(seconds: 30));

      expect(h.wireGuard.connectCalls, 0);
      h.expectReleased();
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 without the kill switch, the automatic '
        'reconnection goes to the server chosen meanwhile', (tester) async {
      final h = _Harness(killSwitch: false)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: false);
      await h.start();
      await h.dropTunnel(VpnProtocol.wireGuard);
      expect(h.controller.vpnStatus, isNot(VpnStatus.blocked));
      expect(
        await h.controller.prepareLocationChange(_otherLocation),
        LocationChangePreparation.selectedLocally,
      );
      await tester.pump(const Duration(seconds: 10));
      await _settle(tester, h.controller);

      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.wireGuard.reconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    /// Connected to [_location] by this window, then lost: Internet is
    /// blocked, and the native cache holds that server.
    Future<_Harness> lost({String protocol = 'wireguard'}) async {
      final h = _Harness(killSwitch: true, protocol: protocol);
      await h.start();
      await h.controller.quickConnect();
      expect(h.controller.tunnelLocationId, _location.id);
      h.wireGuard.connectCalls = 0;
      await h.dropTunnel(VpnProtocol.wireGuard);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      return h;
    }

    Future<void> confirm(
      WidgetTester tester,
      _Harness h,
      Location target,
    ) async {
      expect(
        await h.controller.prepareLocationChange(target),
        LocationChangePreparation.confirmationRequired,
      );
      final change = h.controller.confirmPreparedLocationChange();
      await _settle(tester, h.controller);
      await change;
    }

    /// Longer than every automatic attempt of a cycle.
    Future<void> waitForRecovery(WidgetTester tester, _Harness h) async {
      for (var second = 0; second < 300; second++) {
        await tester.pump(const Duration(seconds: 1));
        if (h.controller.vpnStatus == VpnStatus.connected) break;
      }
      await _settle(tester, h.controller);
    }

    void expectStillBlocked(WidgetTester tester, _Harness h) {
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.wireGuard.protectionActive, isTrue);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.disconnectCalls, 0);
      h.guard.expectResting(tester);
    }

    testWidgets('AUDIT8516-219 a chosen server that becomes full during the '
        'recovery never brings the previous one back', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      expectStillBlocked(tester, h);

      h.api
        ..offline = false
        ..registerResults = const [_serverFull]
        ..registerCalls = 0
        ..catalogue = const [_location];
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      expect(
        h.controller.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.serverFull,
      );
      expect(h.controller.selectedLocation, isNull);
      // Every request would get the same answer: only a choice goes on.
      expect(h.api.registerCalls, 1);
      await h.window.emit(WindowsConnectivityEvent.systemResumed);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      expect(h.api.registerCalls, 1);
      expect(
        h.controller.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.serverFull,
      );

      h.api.registerResults = const [_configuration];
      await confirm(tester, h, _location);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a chosen server that left the catalogue stops '
        'the recovery and says so', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      h.api
        ..offline = false
        ..catalogue = const [_location];
      await h.controller.refreshLocations();
      expect(h.controller.selectedLocation, isNull);

      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      expect(h.controller.errorMessage, _removedMessage);
      expect(h.controller.locationChoiceError, _removedMessage);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 back to the previous server, the recovery '
        'needs no API again', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      expectStillBlocked(tester, h);
      await confirm(tester, h, _location);
      expectStillBlocked(tester, h);

      await waitForRecovery(tester, h);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 an attempt that reached the engine leaves its '
        'cache in doubt, even back to the previous server', (tester) async {
      final h = await lost();
      h.wireGuard.failConnect = true;
      await confirm(tester, h, _otherLocation);
      h.api.offline = true;
      await confirm(tester, h, _location);
      await waitForRecovery(tester, h);
      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.wireGuard.reconnectCalls, 0);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a window opened again keeps to the chosen '
        'server', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      h.api.offline = false;
      await h.reopen(tester);

      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.controller.selectedLocation, _otherLocation);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.controller.profile, _profile);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a window opened again without any network '
        'stays blocked, then goes to the chosen server', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      await h.reopen(tester);
      expectStillBlocked(tester, h);

      h.api.offline = false;
      await waitForRecovery(tester, h);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.disconnectCalls, 0);
      h.guard.expectResting(tester);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a window opened again finds the chosen server '
        'gone and offers the others', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      h.api
        ..offline = false
        ..catalogue = const [_location];
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      expect(h.controller.errorMessage, _removedMessage);

      // The list and the account it loaded serve the next choice.
      expect(h.controller.locations, [_location]);
      expect(h.controller.apiReachable, isTrue);
      await confirm(tester, h, _location);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a window opened again over the same server '
        'resumes it without the API', (tester) async {
      final h = await lost();
      h.api.offline = true;
      await h.reopen(tester);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 0);
      h.controller.dispose();
    });

    /// An attempt to the other server reached the engine and failed.
    Future<_Harness> doubtful(WidgetTester tester) async {
      final h = await lost();
      h.wireGuard.failConnect = true;
      await confirm(tester, h, _otherLocation);
      expect(h.wireGuard.connectCalls, 1);
      h.wireGuard
        ..failConnect = false
        ..connectCalls = 0;
      return h;
    }

    testWidgets('AUDIT8516-219 the doubt about the engine outlives the '
        'window, until the next confirmed connection', (tester) async {
      final h = await doubtful(tester);
      h.api.offline = true;
      await confirm(tester, h, _location);
      expect(h.wireGuard.connectCalls, 0);
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      // What the service would resume may lead to the other server.
      expectStillBlocked(tester, h);
      expect(h.controller.recentLocationIds, [_location.id]);

      h.api.offline = false;
      await waitForRecovery(tester, h);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.controller.tunnelLocationId, _location.id);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);

      // It is known again, for the next window too.
      h.api.offline = true;
      await h.dropTunnel(VpnProtocol.wireGuard);
      await h.reopen(tester);
      expect(h.controller.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 1);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a doubt the store refused is saved before the '
        'next choice', (tester) async {
      final h = await lost();
      h.store.failRecents = true;
      h.wireGuard.failConnect = true;
      await confirm(tester, h, _otherLocation);
      h.wireGuard
        ..failConnect = false
        ..connectCalls = 0;
      h.api.offline = true;
      h.store.failRecents = false;
      await confirm(tester, h, _location);
      expect(h.controller.selectedLocation, _location);
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 while the doubt cannot be saved, no choice '
        'hides it', (tester) async {
      final h = await lost();
      h.store.failRecents = true;
      h.wireGuard.failConnect = true;
      await confirm(tester, h, _otherLocation);
      h.wireGuard
        ..failConnect = false
        ..connectCalls = 0;
      h.api.offline = true;
      await h.controller.selectLocation(_location);
      expect(h.controller.selectedLocation, _otherLocation);
      expect(
        h.controller.experienceSettingsError,
        'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.',
      );
      h.store.failRecents = false;
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a connection whose server cannot be saved hides '
        'it from no choice', (tester) async {
      final h = await lost();
      h.store.failRecents = true;
      await confirm(tester, h, _otherLocation);
      expect(h.controller.tunnelLocationId, _otherLocation.id);
      h.wireGuard.connectCalls = 0;
      h.api.offline = true;
      await h.dropTunnel(VpnProtocol.wireGuard);

      // The saved list still names the former server as the one to resume.
      await h.controller.selectLocation(_location);
      expect(h.controller.selectedLocation, _otherLocation);
      expect(
        h.controller.experienceSettingsError,
        'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.',
      );
      h.store.failRecents = false;
      await h.controller.selectLocation(_location);
      expect(h.controller.selectedLocation, _location);
      final resumed = h.wireGuard.reconnectCalls;
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      expect(h.wireGuard.reconnectCalls, resumed);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 recent servers that cannot be read leave the '
        'engine in doubt', (tester) async {
      final h = await lost();
      h.api.offline = true;
      h.store.failRecents = true;
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);

      // Nor does the list found then hide a doubt that begins now.
      h.store.failRecents = false;
      h.api.offline = false;
      h.wireGuard.failConnect = true;
      await waitForRecovery(tester, h);
      expect(h.wireGuard.connectCalls, greaterThan(0));
      h.api.offline = true;
      await confirm(tester, h, _otherLocation);
      await confirm(tester, h, _location);
      h.wireGuard
        ..failConnect = false
        ..connectCalls = 0;
      await h.reopen(tester);
      await waitForRecovery(tester, h);
      expectStillBlocked(tester, h);
      h.controller.dispose();
    });

    testWidgets('AUDIT8516-219 a refused connection asked for on the locations '
        'page is shown', (tester) async {
      final h = _Harness(killSwitch: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      await openLocations(tester, h);
      await h.dropTunnel(VpnProtocol.wireGuard);
      h.api.registerResults = const [_serverFull];
      await tester.pump();
      await chooseOther(tester);
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('Connecter'),
        ),
      );
      await tester.pump();
      await _settle(tester, h.controller);
      await tester.pump(const Duration(milliseconds: 500));

      expect(h.controller.vpnStatus, VpnStatus.blocked);
      expect(h.controller.section, AppSection.connection);
      expect(find.text('Serveur complet'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
      h.controller.dispose();
    });

    for (final inclusion in [false, true]) {
      testWidgets('AUDIT8516-219 the locations page says what choosing a '
          'server does while Internet is blocked'
          '${inclusion ? ', or only the listed addresses' : ''}', (
        tester,
      ) async {
        final h = _Harness(killSwitch: true)
          ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
        await openLocations(tester, h);
        expect(find.text(_moveSubtitle), findsOneWidget);
        await h.dropTunnel(VpnProtocol.wireGuard);
        if (inclusion) {
          h.controller.splitTunnel = SplitTunnelSettings(
            enabled: true,
            allowLocalNetwork: false,
            mode: SplitTunnelMode.include,
            excludedRanges: const [],
            includedRanges: [SplitTunnelRange.tryParse('198.51.100.0/24')!],
          );
        }
        await tester.pump();
        expect(h.controller.vpnStatus, VpnStatus.blocked);
        expect(find.text(_moveSubtitle), findsNothing);
        expect(find.text(_nextSubtitle), findsOneWidget);

        await chooseOther(tester);
        final dialog = find.byType(AlertDialog);
        for (final text
            in inclusion
                ? [
                    'Changer de serveur ?',
                    'Le kill switch reste actif. Déconnecter lève le blocage.',
                  ]
                : [
                    'Trafic bloqué par le kill switch',
                    'FuzeVPN va se connecter à ce serveur. Internet reste bloqué jusqu’à la connexion.',
                  ]) {
          expect(
            find.descendant(of: dialog, matching: find.text(text)),
            findsOneWidget,
          );
        }
        await tester.tap(
          find.descendant(of: dialog, matching: find.text('Connecter')),
        );
        await tester.pump();
        await _settle(tester, h.controller);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        expect(h.controller.tunnelLocationId, _otherLocation.id);
        await tester.pumpWidget(const SizedBox());
        h.controller.dispose();
      });
    }

    testWidgets('AUDIT8516-220 under the VPN of another Windows account, a '
        'choice is saved for later and changes nothing now', (tester) async {
      for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
        final h = _Harness(
          killSwitch: true,
          protocol: protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn',
        )..attachTunnel(protocol, killSwitch: true);
        h.wireGuard.ownedByAnotherUser = protocol == VpnProtocol.wireGuard;
        h.openVpn.ownedByAnotherUser = protocol == VpnProtocol.openVpn;
        await h.start();
        expect(h.controller.runtimeOwnedByAnotherUser, isTrue);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        final mark = h.log.length;

        expect(
          await h.controller.prepareLocationChange(_otherLocation),
          LocationChangePreparation.selectedLocally,
          reason: protocol.name,
        );
        expect(h.controller.selectedLocation, _otherLocation);
        expect(h.since(mark), isEmpty);
        expect(h.controller.vpnStatus, VpnStatus.connected);
        h.controller.dispose();
      }
    });

    testWidgets('AUDIT8516-220 the locations page does not offer to move the '
        'VPN of another Windows account', (tester) async {
      final h = _Harness(killSwitch: true)
        ..attachTunnel(VpnProtocol.wireGuard, killSwitch: true);
      h.wireGuard.ownedByAnotherUser = true;
      await openLocations(tester, h);
      expect(find.text(_moveSubtitle), findsNothing);
      expect(find.text(_nextSubtitle), findsOneWidget);

      await chooseOther(tester);
      expect(find.byType(AlertDialog), findsNothing);
      expect(h.controller.selectedLocation, _otherLocation);
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.wireGuard.suspendCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      await tester.pumpWidget(const SizedBox());
      h.controller.dispose();
    });
  });
}

const _moveSubtitle =
    'Changer d’emplacement interrompra le VPN pendant la reconnexion.';
const _nextSubtitle =
    'Choisissez un emplacement pour votre prochaine connexion.';

// The renewal fixtures follow test/openvpn_certificate_renewal_test.dart,
// with gates on the renewal request and on the native import.

final _renewalNow = DateTime.utc(2026, 11, 10, 12);
const _tenDays = Duration(days: 10);

String _sha256(String csrPem) => sha256.convert(utf8.encode(csrPem)).toString();

OpenVpnActivation _activationUntil(DateTime notAfter) => OpenVpnActivation(
  deviceId: 'device-existing',
  protocol: 'openvpn',
  certificatePem: 'certificate-not-displayed',
  caCertificatePem: 'ca-not-displayed',
  tlsCryptV2ClientKey: 'tls-key-not-displayed',
  endpoint: '198.51.100.10',
  dns: const ['1.1.1.1'],
  address: '10.20.0.2/24',
  serverName: 'frankfurt-01.openvpn.internal',
  remoteCertTlsServer: true,
  ciphers: const ['AES-256-GCM'],
  notAfter: notAfter,
);

class _RenewalClock {
  DateTime value = _renewalNow;
  DateTime call() => value;
}

class _RenewalApi extends enrollment.FakeApiClient {
  List<Object> renewResults = const [];
  int renewCalls = 0;
  final renewedCsrs = <String>[];
  // Holds the next renewal answer until the test releases it.
  Completer<void>? renewGate;
  final renewStarted = Completer<void>();

  @override
  Future<UserProfile> me(String token) async => const UserProfile(
    userId: 'user-client',
    email: 'client@example.com',
    firstName: 'Client',
    emailVerified: true,
  );

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    // Once a renewal was issued for the pending key, creating the profile
    // with that key replays its certificate for free.
    final issued = renewResults.take(renewCalls).whereType<OpenVpnActivation>();
    if (csrPem == 'pending-csr' && issued.isNotEmpty) {
      createOpenVpnCalls++;
      receivedCsrs.add(csrPem);
      return issued.first;
    }
    return super.createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    renewCalls++;
    renewedCsrs.add(csrPem);
    final result = renewResults[renewCalls - 1];
    final gate = renewGate;
    renewGate = null;
    if (gate != null) {
      if (!renewStarted.isCompleted) renewStarted.complete();
      await gate.future;
    }
    if (result is OpenVpnActivation) return result;
    throw result;
  }
}

class _RenewalOpenVpn extends enrollment.FakeOpenVpnBridge {
  // The native identity: renewCsr returns the pending key's CSR until a
  // tunnel connects with its certificate, which promotes it.
  String? activeCsr;
  String pendingCsr = 'pending-csr';
  bool _pendingSent = false;
  final importedNotAfter = <DateTime>[];
  bool failDisconnect = false;
  // Holds the next native import until the test releases it.
  Completer<void>? importGate;
  final importStarted = Completer<void>();

  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async {
    csrCalls++;
    return activeCsr ??= 'csr-1';
  }

  @override
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async {
    _pendingSent = true;
    return pendingCsr;
  }

  @override
  Future<void> suspendForMigration() async => connected = false;

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importedNotAfter.add(activation.notAfter);
    final gate = importGate;
    importGate = null;
    if (gate != null) {
      if (!importStarted.isCompleted) importStarted.complete();
      await gate.future;
    }
    await super.importAndConnect(activation);
    // Only a renewed certificate (beyond the window) belongs to that key.
    if (_pendingSent &&
        activation.notAfter.isAfter(_renewalNow.add(_tenDays))) {
      activeCsr = pendingCsr;
      pendingCsr = '$pendingCsr-next';
      _pendingSent = false;
    }
  }

  @override
  Future<void> disconnect() async {
    if (failDisconnect) {
      disconnectCalls++;
      throw PlatformException(code: 'broker_response_timeout');
    }
    await super.disconnect();
  }
}

/// Persists the renewal marker like the protected store does.
class _MarkerStore extends enrollment.FakeSecureStore {
  String? renewalDevice;
  String? renewalCsrSha256;
  // Every write of the marker, a clear being recorded as null.
  final renewalWrites = <String?>[];

  @override
  Future<String?> openVpnRenewalDeviceId() async => renewalDevice;

  @override
  Future<String?> openVpnRenewalCsrSha256() async =>
      renewalDevice == null ? null : renewalCsrSha256;

  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {
    renewalDevice = deviceId;
    renewalCsrSha256 = csrSha256;
    renewalWrites.add(deviceId);
  }

  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {
    renewalDevice = null;
    renewalCsrSha256 = null;
    renewalWrites.add(null);
  }

  @override
  Future<StoredLocationMigration?> locationMigration() async => null;
}

AppController _renewalController(
  _RenewalApi api,
  _RenewalOpenVpn openVpn, {
  required bool killSwitch,
  enrollment.FakeSecureStore? store,
  _RenewalClock? clock,
}) {
  api.deviceList = const DeviceList(
    limit: 2,
    devices: [
      VpnDevice(
        deviceId: 'device-existing',
        name: 'Cet ordinateur',
        location: _location,
        createdAt: null,
      ),
    ],
  );
  return AppController(
      api: api,
      store: store ?? enrollment.FakeSecureStore(),
      wireguard: enrollment.FakeWireGuardBridge(),
      openVpn: openVpn,
      now: clock?.call ?? () => _renewalNow,
    )
    ..profile = const UserProfile(
      userId: 'user-client',
      email: 'client@example.com',
      firstName: 'Client',
      emailVerified: true,
    )
    ..locations = const [_location]
    ..selectedLocation = _location
    ..isLoadingLocations = false
    ..currentDeviceId = 'device-existing'
    ..protocolPreference = VpnProtocolPreference.openVpn
    ..vpnProtocol = VpnProtocol.openVpn
    ..openVpnRuntimeAvailable = true
    ..killSwitchEnabled = killSwitch;
}

Future<void> _settleRenewal(AppController controller) async {
  for (var turn = 0; turn < 200 && controller.isConnectionBusy; turn++) {
    await Future<void>.delayed(Duration.zero);
  }
  expect(controller.isConnectionBusy, isFalse);
}

/// The service behind the real bridges. As in the native engines, a reconnect
/// starts from the last full configuration, changed only by the arguments
/// received with it.
class _ChannelService {
  _ChannelService(this.channelName, {required bool killSwitch})
    : cache = {
        'killSwitch': killSwitch,
        'dnsProtection': true,
        'webRtcProtection': true,
        'ipv4Only': false,
      } {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final channel = MethodChannel(channelName);
    messenger.setMockMethodCallHandler(channel, _answer);
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  }

  final String channelName;
  final Map<Object?, Object?> cache;
  final calls = <MethodCall>[];
  bool connected = false;
  bool serverReachable = true;
  bool protectionActive = false;
  // The kill switch of the policy really in place.
  bool appliedKillSwitch = false;

  Iterable<MethodCall> named(String method) =>
      calls.where((call) => call.method == method);

  /// The tunnel is gone: without the kill switch, the service releases all.
  void drop() {
    connected = false;
    if (!appliedKillSwitch) protectionActive = false;
  }

  void _connect(Map<Object?, Object?> configuration) {
    if (!serverReachable) {
      drop();
      throw PlatformException(code: 'broker_response_timeout');
    }
    cache
      ..clear()
      ..addAll(configuration);
    connected = true;
    protectionActive = true;
    appliedKillSwitch = configuration['killSwitch'] == true;
  }

  Future<Object?> _answer(MethodCall call) async {
    calls.add(call);
    final arguments = switch (call.arguments) {
      final Map<Object?, Object?> map => map,
      _ => const <Object?, Object?>{},
    };
    switch (call.method) {
      case 'isAvailable':
        return true;
      case 'isAmneziaWgAvailable':
        return false;
      case 'isConnected':
        return connected;
      case 'activeProtocol':
        return connected ? 'wireguard' : null;
      case 'isNetworkProtectionActive':
        return protectionActive;
      case 'networkProtectionStatus':
        return {
          'active': protectionActive,
          'killSwitch': protectionActive && appliedKillSwitch,
          'phase': !protectionActive
              ? 'inactive'
              : connected
              ? 'tunnel'
              : 'prepared',
          'ownedByAnotherUser': false,
        };
      case 'getOrCreatePublicKey':
        return 'public-key-not-logged';
      case 'getOrCreateCsr':
        return 'csr-not-logged';
      case 'prepareConnection':
        // Without the kill switch or IPv4-only there is nothing to prepare.
        if (arguments['killSwitch'] == true || arguments['ipv4Only'] == true) {
          protectionActive = true;
          appliedKillSwitch = arguments['killSwitch'] == true;
        }
        return null;
      case 'reconnect':
        _connect({...cache, ...arguments});
        return true;
      case 'connect' || 'importAndConnect':
        _connect({...arguments});
        return null;
      case 'disconnect':
        connected = false;
        protectionActive = false;
        appliedKillSwitch = false;
        return null;
    }
    return null;
  }
}
