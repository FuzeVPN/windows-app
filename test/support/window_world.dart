// SPDX-License-Identifier: MPL-2.0
// The account server, the VPN service and the protected store of a whole
// window, simulated for tests that use the real interface and controller.
// No network, no Windows change: every channel is answered here.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/amneziawg_models.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/browser_auth.dart';
import 'package:fuzevpn_windows/core/diagnostics_bridge.dart';
import 'package:fuzevpn_windows/core/diagnostics_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/diagnostics_store.dart';
import 'package:fuzevpn_windows/core/dns_filter.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/stealth_models.dart';
import 'package:fuzevpn_windows/core/traffic_statistics.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

import '../amneziawg_api_test.dart' show amneziaWgProfileJson;
import '../complete_diagnostic_test.dart' show nativeEvidence;
import '../diagnostics_api_test.dart' show syntheticReceipt;

/// How soon, and how, the server and the service answer.
enum Answers {
  fast,
  slow,
  failing,
  failingLate;

  bool get _late => this == slow || this == failingLate;
  bool get _fails => this == failing || this == failingLate;
}

const _all = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const worldLocations = [
  Location(
    id: 'frankfurt-01',
    city: 'Frankfurt',
    countryCode: 'DE',
    displayName: 'Frankfurt 1',
    supportedProtocols: {..._all, VpnProtocol.amneziaWg},
    p2pAllowed: true,
  ),
  Location(
    id: 'frankfurt-02',
    city: 'Frankfurt',
    countryCode: 'DE',
    displayName: 'Frankfurt 2',
    supportedProtocols: _all,
  ),
  Location(
    id: 'berlin-01',
    city: 'Berlin',
    countryCode: 'DE',
    displayName: 'Berlin 1',
    supportedProtocols: _all,
  ),
  Location(
    id: 'paris-01',
    city: 'Paris',
    countryCode: 'FR',
    displayName: 'Paris 1',
    supportedProtocols: {..._all, VpnProtocol.amneziaWg},
  ),
  Location(
    id: 'london-01',
    city: 'London',
    countryCode: 'GB',
    displayName: 'London 1',
    supportedProtocols: {VpnProtocol.openVpn},
  ),
];
const worldAccount = UserProfile(
  userId: 'user-world',
  email: 'world@example.invalid',
  firstName: 'Test',
  emailVerified: true,
);

ApiException refusal(int status, String code, {int? retryAfter}) =>
    ApiException(
      statusCode: status,
      errorCode: code,
      observedHttpStatus: status,
      retryAfterSeconds: retryAfter,
    );

/// The double click of Windows unless the person changed it, and the slowest
/// one of its settings.
const usualDoubleClick = Duration(milliseconds: 500);
const slowestDoubleClick = Duration(milliseconds: 900);

class World {
  World({
    this.protocol = 'wireguard',
    this.killSwitch = true,
    this.automaticReconnect = true,
    this.language = 'fr',
    this.signedIn = true,
    this.enrolled = true,
    this.splitTunnel = true,
  });

  final String protocol;
  final bool killSwitch;
  final bool automaticReconnect;
  final String language;
  final bool signedIn;

  /// This PC already has a device on the account.
  final bool enrolled;
  final bool splitTunnel;

  Answers answers = Answers.fast;

  /// Every request to the server and every command to the service.
  final log = <String>[];

  // ----- the server
  /// The error of a request, by its name in [log].
  final refusals = <String, Object>{};
  String moveStatus = 'draining';
  bool reachable = true;
  bool adBlocking = false;
  bool browserAnswers = false;
  WindowsUpdateRelease? release;
  List<Location> locations = worldLocations;
  late List<VpnDevice> devices = [
    VpnDevice(
      deviceId: 'device-world',
      name: 'FuzeVPN — Windows',
      location: worldLocations.first,
      createdAt: DateTime.utc(2026, 9, 2),
    ),
    VpnDevice(
      deviceId: 'device-phone',
      name: 'Phone',
      location: worldLocations[3],
      createdAt: DateTime.utc(2026, 9),
    ),
  ];

  // ----- the service
  bool connected = false;
  bool protection = false;
  VpnProtocol running = VpnProtocol.wireGuard;
  bool resumable = false;
  bool ownedByAnotherUser = false;
  bool readable = true;
  bool amneziaWg = false;
  bool installed = true;

  /// The code of a connection the service refuses.
  String? connectFailure;
  String? disconnectFailure;

  Map<String, Object?> diagnosticRuntime = {'presence': 'absent'};

  /// How slow a double click may be, as set in Windows.
  Duration doubleClickTime = usualDoubleClick;

  /// What Windows shows over the window, a file picker or the request for an
  /// administrator, stays open until the test answers it.
  Completer<Object?>? windowsDialog;

  /// The list of the startup apps in Windows, and whether it stops FuzeVPN.
  bool launchesAtStartup = false;
  bool launchBlocked = false;

  /// What can be chosen now in the menu of the notification area.
  List<String> trayItems = const [];

  static const _slow = Duration(milliseconds: 2500);

  Future<void> server(String call) async {
    log.add('api.$call');
    if (answers._late) await Future<void>.delayed(_slow);
    if (refusals[call] case final error?) throw error;
    if (answers._fails || !reachable) {
      throw const SocketException('Simulated offline');
    }
  }

  Future<void> service(String call) async {
    log.add('service.$call');
    if (answers._late) await Future<void>.delayed(_slow);
    if (answers._fails) {
      throw PlatformException(code: 'wireguard_start_failed');
    }
  }

  void _read() {
    if (!readable) throw PlatformException(code: 'runtime_status_unavailable');
  }

  Future<void> connect(String call, VpnProtocol protocol) async {
    protection = protection || killSwitch;
    await service(call);
    if (connectFailure case final code?) throw PlatformException(code: code);
    running = protocol;
    connected = protection = resumable = true;
  }

  Future<bool> reconnect() async {
    if (!resumable) return false;
    await connect('reconnect', running);
    return true;
  }

  Future<void> disconnect() async {
    await service('disconnect');
    if (disconnectFailure case final code?) throw PlatformException(code: code);
    connected = protection = resumable = false;
  }

  /// Whatever failed works again.
  void repair() {
    answers = Answers.fast;
    refusals.clear();
    reachable = readable = sessionReadable = storeWritable = true;
    connectFailure = disconnectFailure = null;
  }

  /// The tunnel goes down by itself; the kill switch keeps blocking.
  void breakTunnel() {
    connected = false;
    protection = killSwitch;
  }

  // ----- the channels
  final _stored = <String, String>{};

  /// The saved session cannot be read.
  bool sessionReadable = true;

  /// Whether the protected store still takes what is written to it.
  bool storeWritable = true;
  Future<ByteData?>? _answer(
    String channel,
    Future<ByteData?>? Function(ByteData?)? handler,
    ByteData? message,
  ) {
    const codec = StandardMethodCodec();
    if (channel == 'com.fuzevpn/windows_secure_store') {
      final call = codec.decodeMethodCall(message);
      final arguments = call.arguments as Map;
      final key = arguments['key'] as String;
      String? value;
      switch (call.method) {
        case 'read' when key == 'access_token' && !sessionReadable:
          return Future.value(
            codec.encodeErrorEnvelope(code: 'storage_io_error'),
          );
        case 'read':
          value = _stored[key];
        case 'write' when !storeWritable:
          log.add('store.write');
          return Future.value(
            codec.encodeErrorEnvelope(code: 'storage_io_error'),
          );
        case 'write':
          _stored[key] = arguments['value'] as String;
        case 'delete':
          _stored.remove(key);
      }
      return Future.value(codec.encodeSuccessEnvelope(value));
    }
    if (channel.contains('fuzevpn/')) {
      final call = codec.decodeMethodCall(message);
      log.add('window.${call.method}');
      if (call.method == 'releaseRuntimeAsAdministrator') {
        return Future.sync(
          () async => codec.encodeSuccessEnvelope(await windowsDialog?.future),
        );
      }
      return Future.value(codec.encodeSuccessEnvelope(null));
    }
    if (channel == 'tray_manager') {
      final call = codec.decodeMethodCall(message);
      if (call.method == 'setContextMenu') {
        final menu = (call.arguments as Map)['menu'] as Map;
        trayItems = [
          for (final item in (menu['items'] as List).cast<Map>())
            if (item['disabled'] != true) ?item['key'] as String?,
        ];
      }
      return Future.value(codec.encodeSuccessEnvelope(null));
    }
    if (channel == 'plugins.flutter.io/url_launcher') {
      log.add('window.openLink');
      return Future.value(codec.encodeSuccessEnvelope(true));
    }
    return handler == null ? Future.value() : handler(message);
  }

  /// Answers the channels, and fills the protected store.
  Future<void> open() async {
    TestDefaultBinaryMessengerBinding
            .instance
            .defaultBinaryMessenger
            .allMessagesHandler =
        _answer;
    final store = SecureStore();
    if (signedIn) await store.saveToken('synthetic-token');
    await store.saveAppLanguage(language);
    await store.saveThemeMode('light');
    await store.saveVpnProtocol(protocol);
    await store.saveSelectedLocation(worldLocations.first.id);
    if (enrolled) {
      await store.saveCurrentDeviceId('device-world');
      await store.saveDeviceAccount('device-world', worldAccount.userId);
    }
    await store.saveWindowsNotifications(false);
    await store.saveFavoriteLocationIds([worldLocations[1].id]);
    await store.saveSplitTunnelSettings(
      SplitTunnelSettings(
        enabled: splitTunnel,
        mode: SplitTunnelMode.exclude,
        excludedRanges: [
          SplitTunnelRange.tryParse('192.0.2.0/24')!,
          SplitTunnelRange.tryParse('198.51.100.0/24')!,
        ],
        includedRanges: const [],
        allowLocalNetwork: false,
        excludedDomains: [
          SplitTunnelDomain.tryParse('one.example.com')!,
          SplitTunnelDomain.tryParse('two.example.com')!,
        ],
        excludedApps: [
          SplitTunnelApp.tryParse(r'C:\Apps\one.exe')!,
          SplitTunnelApp.tryParse(r'C:\Apps\two.exe')!,
        ],
      ),
    );
    await store.saveSecuritySettings(
      SecuritySettings(
        killSwitch: killSwitch,
        dnsProtection: true,
        webRtcProtection: true,
        automaticReconnect: automaticReconnect,
      ),
    );
    log.clear();
  }

  /// No file is read or written by [body]: the local journal included, whose
  /// writes would never end in a widget test.
  static Future<void> withoutFiles(Future<void> Function() body) =>
      IOOverrides.runZoned(
        () => runZoned(body, zoneSpecification: _quiet),
        // The icon of the notification area is named after the executable.
        createFile: (path) =>
            path.contains('unit_test_assets') ||
                path == Platform.resolvedExecutable
            ? Zone.root.run(() => File(path))
            : throw FileSystemException('No file', path),
        fseGetType: (_, _) async => FileSystemEntityType.notFound,
      );

  /// The zone of a test records a stack trace for each callback, which takes
  /// longer than most of them.
  static final _quiet = ZoneSpecification(
    registerCallback: <R>(_, _, _, callback) => callback,
    registerUnaryCallback: <R, T>(_, _, _, callback) => callback,
    registerBinaryCallback: <R, T1, T2>(_, _, _, callback) => callback,
    errorCallback: (_, _, _, _, _) => null,
  );

  static void close() =>
      TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .allMessagesHandler =
          null;

  late final api = _Api(this);
  late final window = _Window(this);

  AppController controller({required DateTime Function() now}) {
    final opened = now();
    final diagnosticsBridge = _DiagnosticsBridge(this);
    return AppController(
      api: api,
      store: SecureStore(),
      wireguard: _WireGuard(this),
      openVpn: _OpenVpn(this),
      window: window,
      updates: WindowsUpdateController(api: api, bridge: _UpdateBridge(this)),
      diagnostics: DiagnosticsController(
        api: api,
        store: _DiagnosticsStore(this),
        collectSnapshot: diagnosticsBridge.collectSnapshot,
        now: now,
        monotonic: () => now().difference(opened),
        // Otherwise a report leaves at another moment in each run.
        random: () => 0.5,
      ),
      diagnosticsBridge: diagnosticsBridge,
      browserAuth: _BrowserAuth(this),
      browserLauncher: (_) async {
        await server('browser');
        return true;
      },
      now: now,
    );
  }
}

class _Api extends ApiClient {
  _Api(this.world) : super(baseUri: Uri.parse('http://localhost/'));
  final World world;

  @override
  Future<List<Location>> locations() async {
    await world.server('locations');
    return world.locations;
  }

  @override
  Future<UserProfile> me(String token) async {
    await world.server('me');
    return worldAccount;
  }

  @override
  Future<Subscription> subscription(String token) async {
    await world.server('subscription');
    return const Subscription(
      status: SubscriptionStatus.active,
      hasAccess: true,
      renewsAutomatically: false,
      cancelAtPeriodEnd: false,
    );
  }

  @override
  Future<DeviceList> devices(String token) async {
    await world.server('devices');
    return DeviceList(limit: 2, devices: world.devices);
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    await world.server('revokeDevice');
    world.devices = [
      for (final device in world.devices)
        if (device.deviceId != deviceId) device,
    ];
  }

  @override
  Future<StealthAvailability> getStealth(String token) async {
    await world.server('stealth');
    return const StealthAvailability.unavailable();
  }

  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    await world.server('stealthGrant');
    throw refusal(403, 'stealth_unavailable');
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) async {
    await world.server('dnsFilter');
    return DnsFilterSettings(adBlocking: world.adBlocking, available: true);
  }

  @override
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) async {
    await world.server('setAdBlocking');
    world.adBlocking = enabled;
    return DnsFilterSettings(adBlocking: enabled, available: true);
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    await world.server('login');
    return const AuthSession(accessToken: 'synthetic-token');
  }

  @override
  Future<AuthSession> exchangeWindowsBrowserCode({
    required String code,
    required Uri redirectUri,
    required String codeVerifier,
  }) async {
    await world.server('exchange');
    return const AuthSession(accessToken: 'synthetic-token');
  }

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) => throw refusal(404, 'not_found');

  @override
  Future<void> logout(String refreshToken) => world.server('logout');

  @override
  Future<void> resendVerificationEmail(String token) =>
      world.server('resendEmail');

  LocationMigration _move(String locationId) => LocationMigration.fromJson({
    'migration_id': 'migration-world',
    'device_id': 'device-world',
    'source_location_id': world.devices.first.location!.id,
    'target_location_id': locationId,
    'status': world.moveStatus,
    'retry_after_seconds': 2,
  }, expectedDeviceId: 'device-world');

  String _target = worldLocations.last.id;

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    await world.server('move');
    return _move(_target = locationId);
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    await world.server('moveStatus');
    return _move(_target);
  }

  static const _configuration = DeviceConfiguration(
    deviceId: 'device-world',
    address: '10.0.0.2/32',
    dns: ['10.0.0.1'],
    serverPublicKey: 'synthetic-server-key',
    endpoint: '192.0.2.1:51820',
    allowedIps: ['0.0.0.0/0'],
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    await world.server('register');
    return _configuration;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    await world.server('attach');
    return _configuration;
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    await world.server('openVpnProfile');
    return OpenVpnActivation(
      deviceId: 'device-world',
      protocol: 'openvpn',
      certificatePem: 'synthetic-certificate',
      caCertificatePem: 'synthetic-ca',
      tlsCryptV2ClientKey: 'synthetic-key',
      endpoint: '198.51.100.10',
      dns: const ['10.20.0.1'],
      address: '10.20.0.2/24',
      serverName: 'frankfurt-01.openvpn.internal',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
    );
  }

  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => createOpenVpnProfile(
    token: token,
    deviceId: deviceId,
    csrPem: csrPem,
    ipFamilies: ipFamilies,
  );

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) => world.server('revokeOpenVpn');

  Future<AmneziaWgProfile> _amneziaWg(String call, String locationId) async {
    await world.server(call);
    return AmneziaWgProfile.fromJson({
      ...amneziaWgProfileJson(),
      'device_id': 'device-world',
      'location_id': locationId,
    }, retryAfterSeconds: 1);
  }

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) => _amneziaWg('amneziaWgDevice', locationId);

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) => _amneziaWg('amneziaWgProfile', locationId);

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    await world.server('readAmneziaWg');
    throw refusal(404, 'not_found');
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) => world.server('revokeAmneziaWg');

  int _receipts = 0;

  @override
  Future<DiagnosticReceipt> submitDiagnostic({
    required String token,
    required FrozenDiagnosticReport report,
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final answer = world.server('submitDiagnostic');
    // Nothing is awaited any more once it is cancelled.
    await (cancellation?.wait(answer) ?? answer);
    return DiagnosticReceipt.fromJson(
      {
        ...syntheticReceipt(report.reportId),
        'report_id':
            'a1000000-0000-4000-8000-${'${++_receipts}'.padLeft(12, '0')}',
      },
      expectedClientId: report.reportId,
      httpStatus: 201,
    );
  }

  @override
  Future<WindowsUpdateRelease?> latestWindowsUpdate({
    String arch = 'x64',
    String channel = 'stable',
    WindowsUpdatePackage package = WindowsUpdatePackage.installer,
    bool revalidate = false,
  }) async {
    await world.server('latestUpdate');
    return world.release;
  }
}

/// A newer version than the one of [World].
final newerRelease = WindowsUpdateRelease(
  version: WindowsUpdateVersion.parse('99.0.0'),
  downloadUrl: Uri.https('downloads.example.invalid', '/FuzeVPN-Setup.exe'),
  sha256: 'a' * 64,
  releaseNotes: 'Correction de stabilité.',
);

class _UpdateBridge extends WindowsUpdateBridge {
  const _UpdateBridge(this.world);
  final World world;

  @override
  Future<WindowsUpdateEnvironment> getEnvironment() async =>
      WindowsUpdateEnvironment(
        version: WindowsUpdateVersion.parse('1.0.0'),
        windowsBuild: 22631,
        arch: 'x64',
        installationMode: world.installed
            ? WindowsInstallationMode.installed
            : WindowsInstallationMode.portable,
      );

  @override
  Future<String> prepareUpdate(WindowsUpdateRelease release) async {
    await world.server('prepareUpdate');
    return 'opaque-token';
  }

  @override
  Future<void> discardUpdate(String token) async {}

  @override
  Future<void> installUpdate(String token) async {
    await world.server('installUpdate');
    await world.windowsDialog?.future;
  }

  @override
  Future<void> waitForPortableExit({required bool cancel}) =>
      Completer<void>().future;
}

mixin _Service {
  World get world;
  bool get holds;

  Future<bool> isConnected() async {
    world._read();
    return holds && world.connected;
  }

  Future<bool> isNetworkProtectionActive() async {
    world._read();
    return holds && world.protection;
  }

  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    world._read();
    return NetworkProtectionStatus.fromMap({
      'active': holds && world.protection,
      'killSwitch': world.killSwitch,
      'phase': !holds || !world.protection
          ? 'inactive'
          : world.connected
          ? 'tunnel'
          : 'prepared',
      'ownedByAnotherUser': holds && world.ownedByAnotherUser,
    });
  }

  Future<TrafficStatistics?> trafficStatistics() async => null;
  Future<bool> cancelConnect() async => false;
  Future<bool> reconnect() async => holds && await world.reconnect();
  Future<void> prepareNetworkProtection() async =>
      world.protection = world.killSwitch;
  Future<void> suspendForMigration() async {
    await world.service('suspend');
    world.breakTunnel();
  }
}

class _WireGuard extends WireGuardBridge with _Service {
  _WireGuard(this.world);
  @override
  final World world;
  @override
  bool get holds => world.running != VpnProtocol.openVpn;

  @override
  Future<bool> isAmneziaWgAvailable() async => world.amneziaWg;
  @override
  Future<String?> stealthEngineVersion() async => null;
  @override
  Future<VpnProtocol?> activeProtocol() async =>
      holds && world.connected ? world.running : null;
  @override
  Future<List<String>> resolveApiAddresses() async => const [];
  @override
  Future<void> prepareStealthConnection() => prepareNetworkProtection();
  @override
  Future<void> prepareAmneziaWgConnection() => prepareNetworkProtection();
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
  @override
  Future<void> recreateIdentityForAccount(String accountId) =>
      world.service('newIdentity');
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'synthetic-public-key';
  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async =>
      'BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSY=';
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {}
  @override
  Future<void> connect(DeviceConfiguration configuration) =>
      world.connect('connect', VpnProtocol.wireGuard);
  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) => world.connect('connectStealth', VpnProtocol.stealth);
  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) => world.connect('connectAmneziaWg', VpnProtocol.amneziaWg);
  @override
  Future<void> disconnect() => world.disconnect();
  @override
  Future<void> resetIdentity() async {
    world
      ..connected = false
      ..protection = false;
  }
}

class _OpenVpn extends OpenVpnBridge with _Service {
  _OpenVpn(this.world);
  @override
  final World world;
  @override
  bool get holds => world.running == VpnProtocol.openVpn;

  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async => 'synthetic-csr';
  @override
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async => 'synthetic-csr';
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) =>
      world.connect('connectOpenVpn', VpnProtocol.openVpn);
  @override
  Future<void> disconnect() => world.disconnect();
  @override
  Future<void> deleteProfile() async {}
}

class _Window extends WindowBridge {
  _Window(this.world);
  final World world;
  Future<void> Function(WindowsConnectivityEvent event)? listener;

  @override
  Duration get doubleClickTime => world.doubleClickTime;
  @override
  Future<String?> physicalNetworkId() async => null;
  @override
  Future<SplitTunnelAppsAvailability> splitTunnelAppsAvailability() async =>
      const SplitTunnelAppsAvailability(SplitTunnelAppsStatus.available);
  @override
  Future<String?> pickSplitTunnelApplication({required String title}) async {
    world.log.add('window.pickApplication');
    return await world.windowsDialog?.future as String?;
  }

  @override
  Future<String> deviceName() async => 'Synthetic Windows';
  @override
  Future<void> show() async {}
  @override
  Future<void> quit() async => world.log.add('window.quit');
  @override
  Future<bool> isLaunchAtStartupEnabled() async => world.launchesAtStartup;
  @override
  Future<bool> isLaunchAtStartupBlocked() async =>
      world.launchesAtStartup && world.launchBlocked;
  @override
  Future<bool> isOtherCopyLaunchedAtStartup() async => false;
  @override
  Future<void> setLaunchAtStartup(bool enabled) async {
    world.log.add('window.startup');
    world.launchesAtStartup = enabled;
  }

  @override
  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) => listener = handler;
  @override
  void stopConnectivityListener() => listener = null;
}

class _BrowserAuth implements BrowserAuth {
  _BrowserAuth(this.world);
  final World world;

  @override
  BrowserAuthPageTexts pageTexts = BrowserAuthPageTexts.french;

  @override
  Future<BrowserAuthAttempt> start() async => _BrowserAttempt(world);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _BrowserAttempt implements BrowserAuthAttempt {
  _BrowserAttempt(World world) {
    unawaited(_code.future.then<void>((_) {}, onError: (Object _) {}));
    if (world.browserAnswers) _code.complete('a' * 43);
  }

  final _code = Completer<String>();

  @override
  Future<String> get callback => _code.future;
  @override
  Uri get redirectUri => Uri.parse('http://127.0.0.1/callback');
  @override
  Uri authorizationUri(Uri endpoint, String clientId) =>
      Uri.https('example.invalid', '/authorize');
  @override
  Future<void> cancel() async {
    if (!_code.isCompleted) _code.completeError(BrowserAuthException.canceled);
  }

  @override
  Future<void> dispose() => cancel();
  @override
  dynamic noSuchMethod(Invocation invocation) => invocation.isGetter
      ? 'synthetic-verifier'
      : super.noSuchMethod(invocation);
}

class _DiagnosticsBridge extends DiagnosticsBridge {
  _DiagnosticsBridge(this.world);
  final World world;

  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': world.diagnosticRuntime,
    'checks': [
      {'id': 'service_availability', 'result': 'unknown'},
      {'id': 'dns', 'result': 'passed'},
      {'id': 'kill_switch', 'result': 'skipped'},
    ],
  };

  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async {
    await world.server('collect');
    return nativeEvidence();
  }
}

/// The queue the runner keeps on disk.
class _DiagnosticsStore implements DiagnosticsStore {
  _DiagnosticsStore(this.world);

  final World world;
  void _write() {
    if (world.storeWritable) return;
    world.log.add('store.write');
    throw PlatformException(code: 'diagnostics_storage_failed');
  }

  var _reports = <QueuedDiagnosticReport>[];
  var _consent = false;

  void _change(
    String reportId, {
    int attempts = 0,
    DateTime? next,
    bool pausedForAuth = false,
    String? code,
  }) => _reports = [
    for (final queued in _reports)
      queued.reportId != reportId
          ? queued
          : QueuedDiagnosticReport(
              report: queued.report,
              expiresAt: queued.expiresAt,
              attempts: queued.attempts + attempts,
              nextAttemptAt: next,
              pausedForAuth: pausedForAuth,
              terminalCode: code,
            ),
  ];

  @override
  Future<void> markAttempt({
    required int generation,
    required String reportId,
    required DateTime at,
    required bool automatic,
  }) async => _change(reportId, attempts: 1);
  @override
  Future<void> updateReport({
    required int generation,
    required String reportId,
    DateTime? nextAttemptAt,
    DateTime? accountRetryAfter,
    bool pausedForAuth = false,
    String? terminalCode,
  }) async => _change(
    reportId,
    next: nextAttemptAt,
    pausedForAuth: pausedForAuth,
    code: terminalCode,
  );
  @override
  Future<void> bindSession({
    required String? accountId,
    required int generation,
    bool purgePrevious = false,
  }) async {}
  @override
  Future<DiagnosticsStoreState> readState(int generation) async =>
      DiagnosticsStoreState(automaticConsent: _consent, reports: [..._reports]);
  @override
  Future<void> setConsent({
    required int generation,
    required bool enabled,
  }) async {
    _write();
    _consent = enabled;
  }

  @override
  Future<void> enqueue({
    required int generation,
    required FrozenDiagnosticReport report,
  }) async => _reports = [
    ..._reports,
    QueuedDiagnosticReport(
      report: report,
      expiresAt: report.createdAt.add(const Duration(hours: 24)),
    ),
  ];
  @override
  Future<void> remove({
    required int generation,
    required String reportId,
  }) async {
    _write();
    _reports = [
      for (final report in _reports)
        if (report.reportId != reportId) report,
    ];
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => Future<void>.value();
}
