// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/l10n/generated_catalogs.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixture;

const _unknownProtectionMessage =
    'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.';
const _interruptedMessage =
    'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
const _failedDisconnectMessage =
    'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
const _invalidCredentialsMessage =
    'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
const _noCompatibleLocationMessage =
    'Aucun emplacement compatible n’est disponible pour ce protocole.';
const _locationsUnavailableMessage =
    'La liste des emplacements ne peut pas être chargée pour le moment.';

class _StartupWireGuard extends fixture.ProbeWireGuard {
  bool statusUnavailable = false;
  bool snapshotUnavailable = false;
  bool protectionUnavailable = false;
  bool failFirstStatus = false;
  bool failAfterFirstStatus = false;
  Completer<bool>? statusGate;
  int statusCalls = 0;
  String statusErrorCode = 'runtime_status_unavailable';
  Map<String, Object>? statusErrorDetails;

  @override
  Future<bool> isConnected() async {
    statusCalls++;
    if (statusGate != null) return statusGate!.future;
    if (statusUnavailable ||
        (failFirstStatus && statusCalls == 1) ||
        (failAfterFirstStatus && statusCalls > 1)) {
      throw PlatformException(
        code: statusErrorCode,
        details: statusErrorDetails,
      );
    }
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (snapshotUnavailable || protectionUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.networkProtectionStatus();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (protectionUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isNetworkProtectionActive();
  }
}

class _AmneziaWgEngine extends _StartupWireGuard {
  @override
  Future<bool> isAmneziaWgAvailable() async => true;
}

class _StartupOpenVpn extends fixture.ProbeOpenVpn {
  bool available = false;
  bool statusUnavailable = false;
  bool snapshotUnavailable = false;
  bool protectionUnavailable = false;

  @override
  Future<bool> isAvailable() async => available && !statusUnavailable;

  @override
  Future<bool> isConnected() async {
    if (statusUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (snapshotUnavailable || protectionUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.networkProtectionStatus();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (protectionUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isNetworkProtectionActive();
  }
}

class _SilentOpenVpn extends _StartupOpenVpn {
  @override
  Future<bool> isAvailable() => Completer<bool>().future;
}

class _StartupApi extends fixture.ProbeApi {
  int locationsCalls = 0;
  int loginCalls = 0;
  bool failLocations = false;
  Completer<void>? locationsGate;
  List<Location>? availableLocations;
  String? registeredLocation;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    registeredLocation = locationId;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<List<Location>> locations() async {
    locationsCalls++;
    await locationsGate?.future;
    if (failLocations) {
      throw const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
    }
    if (offline) return super.locations();
    if (availableLocations case final available?) return available;
    return const [
      Location(
        id: 'target',
        city: 'Target',
        countryCode: 'DE',
        displayName: 'Target',
        supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
      ),
      Location(
        id: 'source',
        city: 'Source',
        countryCode: 'DE',
        displayName: 'Source',
        supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
      ),
    ];
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    loginCalls++;
    throw const ApiException(statusCode: 401, errorCode: 'invalid_credentials');
  }
}

class _StartupStore extends fixture.ProbeStore {
  String protocol = 'wireguard';
  String savedLocation = fixture.source.id;

  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<String?> selectedLocation() async => savedLocation;
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) async => autoConnect = value;
  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: false,
  );
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async =>
      killSwitchSetting = value.killSwitch;
  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) async {}
  @override
  Future<void> saveVpnProtocol(String value) async => protocol = value;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async =>
      SplitTunnelSettings.disabled;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _DarkGermanStore extends _StartupStore {
  @override
  Future<String?> themeMode() async => 'dark';
  @override
  Future<String?> appLanguage() async => AppLanguage.german.storageValue;
}

/// Windows cannot read the saved session yet.
class _UnreadableSessionStore extends _StartupStore {
  bool unreadable = true;

  @override
  Future<String?> token() async => unreadable
      ? throw PlatformException(code: 'secure_store_error')
      : super.token();
}

class _NoSessionStore extends _StartupStore {
  @override
  Future<String?> token() async => null;
}

/// A new installation: no session, no device and, unless [chosen], no server.
class _FirstRunStore extends _StartupStore {
  String? savedToken;
  String? deviceId;
  String? chosen;

  @override
  Future<String?> token() async => savedToken;
  @override
  Future<void> saveToken(String value) async => savedToken = value;
  @override
  Future<void> clearToken() async => savedToken = null;
  @override
  Future<String?> selectedLocation() async => chosen;
  @override
  Future<String?> currentDeviceId() async => deviceId;
  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;
}

class _FirstRunApi extends _StartupApi {
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    loginCalls++;
    return const AuthSession(accessToken: 'audit-synthetic-token');
  }

  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 2,
    devices: [if (registeredLocation != null) fixture.device],
  );
}

/// An account whose device list takes a moment to answer.
class _DeviceListApi extends _FirstRunApi {
  final requests = <String>[];
  List<VpnDevice> listed = const [fixture.device];

  @override
  Future<DeviceList> devices(String token) async {
    requests.add('list');
    await Future<void>.delayed(const Duration(milliseconds: 20));
    requests.add('listed');
    return DeviceList(limit: 2, devices: listed);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    requests.add('enroll');
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

/// Profiles are prepared in advance only next to the stealth engine.
class _PreparingWireGuard extends _FirstRunWireGuard {
  @override
  Future<String?> stealthEngineVersion() async => '1.0.0';
}

class _FirstRunWireGuard extends _StartupWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

AppController _makeController({
  required _StartupApi api,
  _StartupStore? store,
  _StartupWireGuard? wireguard,
  _StartupOpenVpn? openVpn,
  fixture.ProbeWindow? window,
}) => AppController(
  api: api,
  store: store ?? _StartupStore(),
  wireguard: wireguard ?? _StartupWireGuard(),
  openVpn: openVpn ?? _StartupOpenVpn(),
  window: window ?? fixture.ProbeWindow(),
  updates: _NoUpdates(),
);

class _SignInController extends AppController {
  _SignInController(_StartupApi api)
    : super(
        api: api,
        store: _StartupStore(),
        wireguard: _StartupWireGuard(),
        openVpn: _StartupOpenVpn(),
        window: fixture.ProbeWindow(),
        updates: _NoUpdates(),
      ) {
    language = AppLanguage.french;
    isLoadingLocations = false;
    errorMessage = _failedDisconnectMessage;
  }

  @override
  Future<void> initialize() async {}
}

Future<void> _pumpApp(WidgetTester tester, AppController controller) async {
  tester.view.physicalSize = const Size(1280, 900);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}

Future<void> _openSignIn(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Mon compte'));
  await tester.pumpAndSettle();
  expect(find.byType(AlertDialog), findsOneWidget);
}

Future<void> _closeApp(WidgetTester tester, AppController controller) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pumpAndSettle();
  expect(tester.takeException(), isNull);
  controller.dispose();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('the saved theme and language do not wait for the native '
      'services', (tester) async {
    final wg = _StartupWireGuard()..statusGate = Completer<bool>();
    final app = _makeController(
      api: _StartupApi(),
      store: _DarkGermanStore(),
      wireguard: wg,
      openVpn: _SilentOpenVpn(),
    );
    await _pumpApp(tester, app);
    expect(wg.statusCalls, 1);
    final shown = tester.widget<MaterialApp>(find.byType(MaterialApp));
    expect(shown.themeMode, ThemeMode.dark);
    expect(shown.locale, AppLanguage.german.locale);
    expect(app.isInitialized, isFalse);
    await _closeApp(tester, app);
  });

  testWidgets('AUDIT8516-239 the AmneziaWG notice does not blame locations '
      'that are not loaded', (tester) async {
    final gate = Completer<void>();
    final api = _StartupApi()
      ..failLocations = true
      ..locationsGate = gate;
    final app = _makeController(
      api: api,
      store: _StartupStore()..protocol = 'amneziawg',
      wireguard: _AmneziaWgEngine(),
    )..language = AppLanguage.french;
    await tester.runAsync(() async {
      unawaited(app.initialize());
      while (api.locationsCalls == 0) {
        await Future<void>.delayed(const Duration(milliseconds: 1));
      }
    });
    app
      ..section = AppSection.settings
      ..isInitialized = true;
    await _pumpApp(tester, app);
    await tester.tap(
      find.byKey(const ValueKey('settings-category-connection')),
    );
    await tester.pumpAndSettle();
    final notice = find.byKey(const ValueKey('protocol-notice'));
    // Still loading: nothing is known yet.
    expect(notice, findsNothing);
    await tester.runAsync(() async {
      gate.complete();
      while (app.apiReachable) {
        await Future<void>.delayed(const Duration(milliseconds: 1));
      }
    });
    await tester.pumpAndSettle();
    expect(tester.widget<Text>(notice).data, _locationsUnavailableMessage);
    api.failLocations = false;
    await tester.runAsync(app.refreshLocations);
    await tester.pumpAndSettle();
    expect(app.locations, isNotEmpty);
    expect(tester.widget<Text>(notice).data, _noCompatibleLocationMessage);
    await _closeApp(tester, app);
  });

  test('AUDIT-R2 keep saved location after catalogue failure', () async {
    final api = _StartupApi()..failLocations = true;
    final store = _StartupStore()..autoConnect = false;
    final app = _makeController(
      api: api,
      store: store,
      wireguard: _StartupWireGuard(),
      openVpn: _StartupOpenVpn(),
    );
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.locations, isEmpty);
    api.failLocations = false;
    await app.refreshLocations();
    expect(app.locations.any((item) => item.id == fixture.source.id), isTrue);
    expect(app.selectedLocation?.id, fixture.source.id);
  });

  testWidgets('AUDIT-R2 automatic launch retries the saved location', (
    tester,
  ) async {
    final api = _StartupApi()..failLocations = true;
    final wg = _StartupWireGuard();
    final app = _makeController(
      api: api,
      store: _StartupStore()..autoConnect = true,
      wireguard: wg,
    );
    try {
      await app.initialize();
      expect(wg.connectCalls, 0);
      api.failLocations = false;
      await tester.pump(const Duration(milliseconds: 250));
      await tester.pump();
      expect(api.registeredLocation, fixture.source.id);
      expect(wg.connectCalls, 1);
      expect(app.vpnStatus, VpnStatus.connected);
    } finally {
      app.dispose();
    }
  });

  for (final absent in [false, true]) {
    test(
      'AUDIT-R2 keep saved server through catalogue changes, absent=$absent',
      () async {
        final api = _StartupApi()..failLocations = true;
        final app = _makeController(api: api, store: _StartupStore());
        addTearDown(app.dispose);
        await app.initialize();
        api.failLocations = false;
        api.availableLocations = [
          fixture.target,
          if (!absent)
            const Location(
              id: 'source',
              city: 'Source',
              countryCode: 'DE',
              displayName: 'Source',
              supportedProtocols: {VpnProtocol.openVpn},
            ),
        ];
        await app.refreshLocations();
        expect(app.selectedLocation?.id, absent ? null : fixture.source.id);
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.error);
        expect(api.registeredLocation, isNull);
        api.availableLocations = null;
        await app.refreshLocations();
        expect(app.selectedLocation?.id, fixture.source.id);
        await app.quickConnect();
        expect(api.registeredLocation, fixture.source.id);
      },
    );
  }

  test('AUDIT-C07 retry preserves the saved server on enrollment', () async {
    final api = _StartupApi()..failLocations = true;
    final store = _StartupStore()..savedLocation = fixture.source.id;
    final app = _makeController(api: api, store: store);
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.profile, isNotNull);
    expect(app.apiReachable, isFalse);
    expect(app.selectedLocation, isNull);
    api.failLocations = false;
    await app.refreshLocations();
    expect(app.apiReachable, isTrue);
    expect(app.locations.first.id, fixture.target.id);
    expect(app.locations.last.id, fixture.source.id);
    await app.quickConnect();
    expect(
      (app.selectedLocation?.id, api.registeredLocation),
      (fixture.source.id, fixture.source.id),
      reason: 'Retrying the catalogue must keep the saved server.',
    );
  });

  group('after a launch that could not load the locations', () {
    const event = WindowsConnectivityEvent.networkAvailable;
    late _FirstRunApi api;
    late _FirstRunStore store;
    late _FirstRunWireGuard wg;
    late fixture.ProbeWindow window;

    setUp(() {
      api = _FirstRunApi()..offline = true;
      store = _FirstRunStore();
      wg = _FirstRunWireGuard();
      window = fixture.ProbeWindow();
    });

    // A widget test disposes it itself, before its timers are checked.
    Future<AppController> launch({bool disposeLater = true}) async {
      final app = _makeController(
        api: api,
        store: store,
        wireguard: wg,
        window: window,
      );
      if (disposeLater) addTearDown(app.dispose);
      await app.initialize();
      expect(app.isInitialized, isTrue);
      expect(app.locations, isEmpty);
      return app;
    }

    // The account and the service answer again; only the list is missing.
    Future<AppController> launchSignedIn({bool disposeLater = true}) {
      store
        ..savedToken = 'audit-synthetic-token'
        ..chosen = fixture.source.id;
      api
        ..offline = false
        ..failLocations = true;
      return launch(disposeLater: disposeLater);
    }

    Future<bool> signIn(AppController app) =>
        app.signIn(email: 'test@example.invalid', password: 'synthetic');

    for (final chosen in [null, fixture.source.id]) {
      test('a sign-in loads them, chosen server: $chosen', () async {
        store.chosen = chosen;
        final app = await launch();
        api.offline = false;
        expect(await signIn(app), isTrue);
        expect(api.locationsCalls, 2);
        expect(app.locations, hasLength(2));
        expect(app.selectedLocation?.id, chosen ?? fixture.target.id);
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.errorMessage, isNull);
        expect(api.registeredLocation, chosen ?? fixture.target.id);
        expect(api.locationsCalls, 2);
      });
    }

    test('a sign-in succeeds even if they still cannot be loaded', () async {
      final app = await launch();
      api
        ..offline = false
        ..failLocations = true;
      expect(await signIn(app), isTrue);
      expect(app.profile, isNotNull);
      expect(app.errorMessage, isNull);
      expect(api.locationsCalls, 2);
      expect(app.locations, isEmpty);
    });

    for (final (name, devices, requests) in [
      ('a full account', 2, ['list', 'listed']),
      ('an account with a free slot', 1, ['list', 'listed', 'enroll']),
    ]) {
      test('a second sign-in to $name reads its devices before it enrolls '
          'this PC', () async {
        final catalogue = _DeviceListApi()..failLocations = true;
        store.savedToken = 'audit-synthetic-token';
        final app = _makeController(
          api: catalogue,
          store: store,
          wireguard: _PreparingWireGuard(),
          window: window,
        );
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.profile, isNotNull);
        expect(app.locations, isEmpty);
        await app.signOut();
        catalogue
          ..failLocations = false
          ..requests.clear()
          ..listed = [
            for (var index = 0; index < devices; index++)
              VpnDevice(
                deviceId: 'other-$index',
                name: 'Other $index',
                location: fixture.source,
                createdAt: null,
              ),
          ];
        expect(await signIn(app), isTrue);
        expect(app.devices, hasLength(devices));
        await pumpEventQueue();
        expect(app.locations, hasLength(2));
        expect(catalogue.requests, requests);
      });
    }

    test('a sign-in abandons them when the session changes', () async {
      final app = await launch();
      api
        ..offline = false
        ..locationsGate = Completer<void>();
      final signedIn = signIn(app);
      await pumpEventQueue();
      expect(api.locationsCalls, 2);
      await app.signOut();
      api.locationsGate!.complete();
      expect(await signedIn, isFalse);
      expect(app.profile, isNull);
      expect(app.locations, isEmpty);
    });

    test('the network return loads them once without a session', () async {
      final app = await launch();
      api
        ..offline = false
        ..locationsGate = Completer<void>();
      await window.listener!(event);
      await window.listener!(event);
      await pumpEventQueue();
      await window.listener!(event);
      await pumpEventQueue();
      expect(api.locationsCalls, 2);
      api.locationsGate!.complete();
      await pumpEventQueue();
      expect(app.locations, hasLength(2));
      expect(app.apiReachable, isTrue);
      // Loaded: later events have nothing to request.
      await window.listener!(event);
      await pumpEventQueue();
      expect(api.locationsCalls, 2);
    });

    test('a session recovered on the network return loads them once', () async {
      store.savedToken = 'audit-synthetic-token';
      final app = await launch();
      expect(app.savedSessionVerificationPending, isTrue);
      api
        ..offline = false
        ..failLocations = true;
      await window.listener!(event);
      await pumpEventQueue();
      expect(app.profile, isNotNull);
      expect(api.locationsCalls, 2);
    });

    test('quick connect loads them and keeps the chosen server', () async {
      final app = await launchSignedIn();
      api.failLocations = false;
      await app.quickConnect();
      expect(api.locationsCalls, 2);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.errorMessage, isNull);
      expect(api.registeredLocation, fixture.source.id);
    });

    test('quick connect says that they cannot be loaded', () async {
      final app = await launchSignedIn();
      await app.quickConnect();
      expect(api.locationsCalls, 2);
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _locationsUnavailableMessage);
      expect(wg.prepareCalls, 0);
    });

    test('a quick connect cancelled while they load stays stopped', () async {
      final app = await launchSignedIn();
      api
        ..failLocations = false
        ..locationsGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(api.locationsCalls, 2);
      final stopping = app.disconnectVpn();
      api.locationsGate!.complete();
      await connecting;
      await stopping;
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.errorMessage, isNull);
      expect(wg.connectCalls, 0);
      expect(api.registeredLocation, isNull);
    });

    test('the network return requests none while a connection runs', () async {
      // With no kill switch, the running command alone holds the request.
      final app = await launchSignedIn()
        ..killSwitchEnabled = false;
      api.failLocations = false;
      await app.refreshLocations();
      api.failLocations = true;
      await app.refreshLocations();
      expect(app.apiReachable, isFalse);
      expect(api.locationsCalls, 3);
      wg.connectGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(wg.connectCalls, 1);
      await window.listener!(event);
      await pumpEventQueue();
      expect(api.locationsCalls, 3);
      wg.connectGate!.complete();
      await connecting;
    });

    testWidgets('quick connect does not wait for them without end', (
      tester,
    ) async {
      final app = await launchSignedIn(disposeLater: false);
      api.locationsGate = Completer<void>();
      unawaited(app.quickConnect());
      await tester.pump(const Duration(seconds: 9));
      expect(app.vpnStatus, VpnStatus.preparing);
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _locationsUnavailableMessage);
      app.dispose();
    });
  });

  for (final state in [
    'a retained kill switch',
    'an unverified native state',
    'an unconfirmed disconnect',
  ]) {
    test('the network return requests no location behind $state', () async {
      final api = _StartupApi();
      final window = fixture.ProbeWindow();
      final unverified = state == 'an unverified native state';
      final wg = _StartupWireGuard()
        ..protectionActive = !unverified
        ..statusUnavailable = unverified;
      final app = _makeController(
        api: api,
        store: _NoSessionStore(),
        wireguard: wg,
        window: window,
      );
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.apiReachable, isFalse);
      expect(app.runtimeVerificationPending, unverified);
      if (state == 'an unconfirmed disconnect') {
        wg
          ..failDisconnect = true
          ..protectionActive = false
          ..protectionUnavailable = true;
        await app.disconnectVpn();
        expect(app.vpnStatus, VpnStatus.error);
      } else if (!unverified) {
        expect(app.vpnStatus, VpnStatus.blocked);
      }
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      await pumpEventQueue();
      expect(api.locationsCalls, 0);
    });
  }

  test('quick connect keeps its message when no loaded location is '
      'compatible', () async {
    final api = _FirstRunApi()
      ..availableLocations = const [
        Location(
          id: 'target',
          city: 'Target',
          countryCode: 'DE',
          displayName: 'Target',
          supportedProtocols: {VpnProtocol.openVpn},
        ),
      ];
    final app = _makeController(
      api: api,
      store: _FirstRunStore()..savedToken = 'audit-synthetic-token',
    );
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.locations, hasLength(1));
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.error);
    expect(app.errorMessage, _noCompatibleLocationMessage);
    expect(api.locationsCalls, 1);
  });

  for (final protocol in ['wireguard', 'openvpn']) {
    testWidgets(
      'delayed service resumes launch $protocol once without restarting the UI',
      (tester) async {
        final api = _StartupApi();
        final wg = _StartupWireGuard()
          ..statusUnavailable = true
          ..statusErrorCode = 'broker_unavailable';
        final ov = _StartupOpenVpn()
          ..statusUnavailable = true
          ..available = true;
        final app = _makeController(
          api: api,
          store: _StartupStore()
            ..autoConnect = true
            ..protocol = protocol
            ..savedLocation = fixture.source.id,
          wireguard: wg,
          openVpn: ov,
        );
        await app.initialize();
        // Reach the delayed SCM start window, well beyond the old 3.25s budget.
        for (final delay in [
          250,
          1000,
          2000,
          5000,
          10000,
          15000,
          30000,
          30000,
          30000,
        ]) {
          await tester.pump(Duration(milliseconds: delay));
          await tester.pump();
        }
        expect(app.runtimeVerificationPending, isTrue);
        expect(api.meCalls + api.locationsCalls, 0);
        expect(wg.prepareCalls + wg.connectCalls + ov.importCalls, 0);
        wg.statusUnavailable = false;
        ov.statusUnavailable = false;
        await tester.pump(const Duration(seconds: 30));
        await tester.pump();
        expect(app.runtimeVerificationPending, isFalse);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(
          app.activeProtocol,
          protocol == 'wireguard' ? VpnProtocol.wireGuard : VpnProtocol.openVpn,
        );
        expect(wg.connectCalls + ov.importCalls, 1);
        expect(app.selectedLocation?.id, fixture.source.id);
        expect(app.locations.first.id, fixture.target.id);
        if (protocol == 'wireguard') {
          expect(api.registeredLocation, fixture.source.id);
        }
        await tester.pump(const Duration(minutes: 5));
        expect(wg.connectCalls + ov.importCalls, 1);
        expect(wg.disconnectCalls + ov.disconnectCalls, 0);
        app.dispose();
      },
    );
  }

  for (final cancellation in ['disabled', 'explicit retry', 'sign out']) {
    testWidgets('delayed launch is cancelled by $cancellation', (tester) async {
      final wg = _StartupWireGuard()
        ..statusUnavailable = true
        ..statusErrorCode = 'broker_unavailable';
      final api = _StartupApi();
      final app = _makeController(
        api: api,
        store: _StartupStore()..autoConnect = true,
        wireguard: wg,
      );
      await app.initialize();
      switch (cancellation) {
        case 'disabled':
          await app.setAutoConnectOnLaunch(false);
        case 'explicit retry':
          await app.retryRuntimeVerification();
        case 'sign out':
          await app.signOut();
      }
      wg.statusUnavailable = false;
      await tester.pump(const Duration(seconds: 30));
      await tester.pump();
      expect(wg.prepareCalls + wg.connectCalls + wg.reconnectCalls, 0);
      expect(wg.disconnectCalls, 0);
      if (cancellation == 'sign out') {
        expect(api.meCalls + api.locationsCalls, 0);
      }
      app.dispose();
    });
  }

  testWidgets('delayed service recovery keeps autoconnect OFF passive', (
    tester,
  ) async {
    final wg = _StartupWireGuard()
      ..statusUnavailable = true
      ..statusErrorCode = 'broker_unavailable';
    final app = _makeController(api: _StartupApi(), wireguard: wg);
    await app.initialize();
    wg.statusUnavailable = false;
    await tester.pump(const Duration(seconds: 1));
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(wg.prepareCalls + wg.connectCalls + wg.reconnectCalls, 0);
    app.dispose();
  });

  // The automatic reconnection is off in this file. Under a retained block,
  // the launch connection is then a single attempt, that never lifts it.
  for (final (retained, launch) in [
    (false, true),
    (true, true),
    (true, false),
  ]) {
    testWidgets(
      'delayed startup preserves existing tunnel/filter state $retained '
      '(launch connection $launch)',
      (tester) async {
        final wg = _StartupWireGuard()
          ..statusUnavailable = true
          ..statusErrorCode = 'broker_unavailable'
          ..resumeCache = false
          ..failConnect = true;
        final window = fixture.ProbeWindow();
        final app = _makeController(
          api: _StartupApi(),
          store: _StartupStore()..autoConnect = launch,
          wireguard: wg,
          window: window,
        );
        await app.initialize();
        wg.statusUnavailable = false;
        wg.connected = !retained;
        wg.protectionActive = true;
        await tester.pump(const Duration(seconds: 1));
        for (var tick = 0; tick < 50 && app.isConnectionBusy; tick++) {
          await tester.pump(const Duration(milliseconds: 200));
        }
        await tester.pump();
        void expectPreserved() {
          expect(
            app.vpnStatus,
            retained ? VpnStatus.blocked : VpnStatus.connected,
          );
          expect(wg.reconnectCalls, retained && launch ? 1 : 0);
          expect(wg.connectCalls, retained && launch ? 1 : 0);
          if (!retained || !launch) expect(wg.prepareCalls, 0);
          expect(wg.disconnectCalls, 0);
          expect(wg.protectionActive, isTrue);
        }

        expectPreserved();
        wg.failConnect = false;
        await window.listener!(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(minutes: 5));
        await tester.pump();
        expectPreserved();
        app.dispose();
      },
    );
  }

  testWidgets('AUDIT8516-372 un service démarré en retard sous un blocage '
      'conservé sert la connexion au démarrage', (tester) async {
    final wg = _StartupWireGuard()
      ..statusUnavailable = true
      ..statusErrorCode = 'broker_unavailable'
      ..resumeCache = false;
    final app = _makeController(
      api: _StartupApi(),
      store: _StartupStore()..autoConnect = true,
      wireguard: wg,
    );
    await app.initialize();
    wg
      ..statusUnavailable = false
      ..protectionActive = true;
    await tester.pump(const Duration(seconds: 1));
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
    expect(app.profile, isNotNull);
    expect(wg.connectCalls, 1);
    expect(wg.disconnectCalls, 0);
    app.dispose();
  });

  testWidgets(
    'service recovery defers launch until saved account is verified',
    (tester) async {
      final api = _StartupApi()..offline = true;
      final wg = _StartupWireGuard()
        ..statusUnavailable = true
        ..statusErrorCode = 'broker_unavailable';
      final app = _makeController(
        api: api,
        store: _StartupStore()..autoConnect = true,
        wireguard: wg,
      );
      await app.initialize();
      wg.statusUnavailable = false;
      await tester.pump(const Duration(milliseconds: 250));
      await tester.pump();
      expect(app.savedSessionVerificationPending, isTrue);
      expect(wg.connectCalls + wg.prepareCalls, 0);
      api.offline = false;
      await tester.pump(const Duration(milliseconds: 250));
      await tester.pump();
      expect(app.savedSessionVerificationPending, isFalse);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(wg.connectCalls, 1);
      app.dispose();
    },
  );

  // The first check of the account fails at launch, then a later one succeeds.
  for (final obstacle in [
    'réseau pas encore prêt',
    'réseau revenu pendant une vérification',
    'réseau absent plus d’une minute',
    'session illisible',
  ]) {
    testWidgets('AUDIT8516-128 connexion au lancement après une première '
        'vérification manquée : $obstacle', (tester) async {
      final unreadable = obstacle.startsWith('session');
      final api = _StartupApi()..offline = !unreadable;
      final store = _UnreadableSessionStore()
        ..autoConnect = true
        ..unreadable = unreadable;
      final wg = _StartupWireGuard();
      final window = fixture.ProbeWindow();
      final app = _makeController(
        api: api,
        store: store,
        wireguard: wg,
        window: window,
      );
      await app.initialize();
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.vpnStatus, VpnStatus.disconnected);
      if (obstacle.endsWith('minute')) {
        for (var second = 0; second < 70; second++) {
          await tester.pump(const Duration(seconds: 1));
        }
        expect(app.savedSessionVerificationPending, isTrue);
      }
      expect(wg.prepareCalls + wg.connectCalls, 0);

      store.unreadable = false;
      api.offline = false;
      if (obstacle.endsWith('vérification')) {
        final gate = api.locationsGate = Completer<void>();
        await tester.pump(const Duration(milliseconds: 500));
        expect(app.isVerifyingSavedSession, isTrue);
        await window.listener!(WindowsConnectivityEvent.networkAvailable);
        gate.complete();
      }
      for (var step = 0; step < 40; step++) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.profile, fixture.account);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(wg.connectCalls, 1);
      expect(api.registeredLocation, fixture.source.id);

      // The request is served once: a stop is not undone.
      await app.disconnectVpn();
      await window.listener!(WindowsConnectivityEvent.networkAvailable);
      await tester.pump(const Duration(minutes: 6));
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(wg.connectCalls, 1);
      app.dispose();
    });
  }

  for (final choice in [
    'arrêt demandé',
    'réglage désactivé',
    'vérification demandée',
  ]) {
    testWidgets('AUDIT8516-128 la connexion au lancement en attente est '
        'abandonnée : $choice', (tester) async {
      final api = _StartupApi()..offline = true;
      final wg = _StartupWireGuard();
      final app = _makeController(
        api: api,
        store: _StartupStore()..autoConnect = true,
        wireguard: wg,
      );
      await app.initialize();
      expect(app.savedSessionVerificationPending, isTrue);
      switch (choice) {
        case 'arrêt demandé':
          await app.disconnectVpn();
        case 'réglage désactivé':
          await app.setAutoConnectOnLaunch(false);
        case _:
          await app.retrySavedSessionVerification();
      }
      api.offline = false;
      for (var second = 0; second < 30; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.profile, fixture.account);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(wg.prepareCalls + wg.connectCalls, 0);
      app.dispose();
    });
  }

  testWidgets('delayed launch retries the unavailable location catalogue', (
    tester,
  ) async {
    final api = _StartupApi()..failLocations = true;
    final wg = _StartupWireGuard()
      ..statusUnavailable = true
      ..statusErrorCode = 'broker_unavailable';
    final app = _makeController(
      api: api,
      store: _StartupStore()..autoConnect = true,
      wireguard: wg,
    );
    await app.initialize();
    wg.statusUnavailable = false;
    await tester.pump(const Duration(milliseconds: 250));
    await tester.pump();
    expect(app.savedSessionVerificationPending, isFalse);
    expect(app.apiReachable, isFalse);
    expect(wg.prepareCalls + wg.connectCalls, 0);
    api.failLocations = false;
    await tester.pump(const Duration(milliseconds: 250));
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(wg.connectCalls, 1);
    expect(api.meCalls, 1);
    app.dispose();
  });

  testWidgets(
    'unavailable service observations stop after the boot retry budget',
    (tester) async {
      final wg = _StartupWireGuard()
        ..statusUnavailable = true
        ..statusErrorCode = 'broker_unavailable';
      final app = _makeController(
        api: _StartupApi(),
        store: _StartupStore()..autoConnect = true,
        wireguard: wg,
      );
      await app.initialize();
      for (final delay in [
        250,
        1000,
        2000,
        5000,
        10000,
        15000,
        30000,
        30000,
        30000,
        30000,
        30000,
        30000,
        30000,
        30000,
        30000,
      ]) {
        await tester.pump(Duration(milliseconds: delay));
        await tester.pump();
      }
      final calls = wg.statusCalls;
      await tester.pump(const Duration(minutes: 5));
      expect(wg.statusCalls, calls);
      expect(app.runtimeVerificationPending, isTrue);
      expect(wg.prepareCalls + wg.connectCalls + wg.disconnectCalls, 0);
      app.dispose();
    },
  );

  for (final protocol in const [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
    for (final unavailableTunnel in [false, true]) {
      test('startup ${protocol.name} unknown filters waits for verification '
          '(tunnel unavailable $unavailableTunnel)', () async {
        final api = _StartupApi();
        final wg = _StartupWireGuard()
          ..statusUnavailable =
              protocol == VpnProtocol.wireGuard && unavailableTunnel
          ..protectionUnavailable = protocol == VpnProtocol.wireGuard;
        final ov = _StartupOpenVpn()
          ..statusUnavailable =
              protocol == VpnProtocol.openVpn && unavailableTunnel
          ..protectionUnavailable = protocol == VpnProtocol.openVpn;
        final controller = _makeController(
          api: api,
          wireguard: wg,
          openVpn: ov,
        );
        addTearDown(controller.dispose);
        await controller.initialize();
        expect(controller.vpnStatus, VpnStatus.error);
        expect(controller.requiresExplicitDisconnect, isFalse);
        expect(controller.runtimeVerificationPending, isTrue);
        expect(controller.errorMessage, _unknownProtectionMessage);
        expect(controller.profile, isNull);
        expect(api.meCalls, 0);
        expect(api.locationsCalls, 0);
        expect(wg.disconnectCalls, 0);
        expect(ov.disconnectCalls, 0);
        expect(wg.reconnectCalls, 0);
      });
    }

    test(
      'startup ${protocol.name} legacy false confirms filter absence',
      () async {
        final api = _StartupApi();
        final controller = _makeController(
          api: api,
          wireguard: _StartupWireGuard()
            ..snapshotUnavailable = protocol == VpnProtocol.wireGuard,
          openVpn: _StartupOpenVpn()
            ..snapshotUnavailable = protocol == VpnProtocol.openVpn,
        );
        addTearDown(controller.dispose);
        await controller.initialize();
        expect(controller.vpnStatus, VpnStatus.disconnected);
        expect(controller.requiresExplicitDisconnect, isFalse);
        expect(controller.errorMessage, isNull);
        expect(api.meCalls, 1);
        expect(api.locationsCalls, 1);
      },
    );

    test(
      'startup ${protocol.name} retained lock has no failed-operation claim',
      () async {
        final api = _StartupApi();
        final wg = _StartupWireGuard()
          ..protectionActive = protocol == VpnProtocol.wireGuard;
        final ov = _StartupOpenVpn()
          ..protectionActive = protocol == VpnProtocol.openVpn;
        final controller = _makeController(
          api: api,
          wireguard: wg,
          openVpn: ov,
        );
        addTearDown(controller.dispose);
        await controller.initialize();
        expect(controller.vpnStatus, VpnStatus.blocked);
        expect(controller.runtimeVerificationPending, isFalse);
        expect(controller.requiresExplicitDisconnect, isTrue);
        expect(controller.errorMessage, _interruptedMessage);
        expect(api.meCalls, 0);
        expect(api.locationsCalls, 0);
        expect(wg.disconnectCalls, 0);
        expect(ov.disconnectCalls, 0);
      },
    );
  }

  test(
    'startup recovered live tunnel has no failed-disconnect warning',
    () async {
      final api = _StartupApi();
      final wg = _StartupWireGuard()
        ..failFirstStatus = true
        ..connected = true;
      final controller = _makeController(api: api, wireguard: wg);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(controller.activeProtocol, VpnProtocol.wireGuard);
      expect(controller.errorMessage, isNull);
      expect(wg.disconnectCalls, 0);
    },
  );

  test('an actual failed disconnect retains its retry warning', () async {
    final api = _StartupApi();
    final wg = _StartupWireGuard()
      ..protectionActive = true
      ..failDisconnect = true;
    final controller = _makeController(api: api, wireguard: wg);
    addTearDown(controller.dispose);
    await controller.initialize();
    expect(controller.vpnStatus, VpnStatus.blocked);
    wg.protectionActive = false;
    wg.protectionUnavailable = true;
    await controller.disconnectVpn();
    expect(controller.vpnStatus, VpnStatus.error);
    expect(controller.requiresExplicitDisconnect, isTrue);
    expect(controller.runtimeVerificationPending, isFalse);
    expect(controller.errorMessage, _failedDisconnectMessage);
    expect(wg.disconnectCalls, greaterThan(0));
    expect(api.meCalls, 0);
    expect(api.locationsCalls, 0);
  });

  test('startup messages already exist in all 70 translation catalogs', () {
    for (final message in [
      _unknownProtectionMessage,
      _interruptedMessage,
      'État VPN inconnu',
      'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
    ]) {
      expect(sourceCatalog, contains(message));
      for (final catalog in translationCatalogs.values) {
        expect(catalog[message]?.trim(), isNotEmpty);
      }
    }
    expect(translationCatalogs, hasLength(70));
  });

  testWidgets('sign-in excludes startup warning until an account attempt', (
    tester,
  ) async {
    final api = _StartupApi();
    final controller = _makeController(
      api: api,
      store: _NoSessionStore(),
      wireguard: _StartupWireGuard()..protectionUnavailable = true,
    );
    await _pumpApp(tester, controller);
    expect(controller.errorMessage, _unknownProtectionMessage);
    expect(controller.savedSessionVerificationPending, isFalse);
    await _openSignIn(tester);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text(_unknownProtectionMessage),
      ),
      findsNothing,
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text(_unknownProtectionMessage),
      ),
      findsOneWidget,
    );
    expect(api.loginCalls, 0);
    await _closeApp(tester, controller);
  });

  test(
    'explicit retry recovers passive state without any VPN mutation',
    () async {
      final api = _StartupApi();
      final wg = _StartupWireGuard()..statusUnavailable = true;
      final app = _makeController(api: api, wireguard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.runtimeVerificationPending, isTrue);
      await app.quickConnect();
      expect(app.runtimeVerificationPending, isTrue);
      expect(wg.prepareCalls + wg.disconnectCalls + wg.reconnectCalls, 0);
      expect(api.meCalls + api.locationsCalls, 0);
      wg.statusUnavailable = false;
      app.autoConnectOnLaunch = true;
      await app.retryRuntimeVerification();
      expect(app.runtimeVerificationPending, isFalse);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.errorMessage, isNull);
      expect(api.meCalls, 1);
      expect(api.locationsCalls, 1);
      expect(wg.prepareCalls + wg.disconnectCalls + wg.reconnectCalls, 0);
    },
  );

  test(
    'enrollment retry stays unavailable and inert during runtime verification',
    () async {
      final api = _StartupApi();
      final wg = _StartupWireGuard()..statusUnavailable = true;
      final app = _makeController(api: api, wireguard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.runtimeVerificationPending, isTrue);
      // Every other guard would allow it: signed in, idle, no tunnel and no
      // retained protection to release.
      app
        ..profile = fixture.account
        ..selectedLocation = fixture.source;
      expect(app.isConnectionBusy, isFalse);
      expect(app.activeProtocol, isNull);
      expect(app.requiresExplicitDisconnect, isFalse);
      expect(app.runtimeOwnedByAnotherUser, isFalse);
      expect(app.canRetryConnection, isFalse);
      final statusCalls = wg.statusCalls;

      await app.retryConnection();

      expect(wg.statusCalls, statusCalls);
      expect(
        wg.prepareCalls +
            wg.connectCalls +
            wg.disconnectCalls +
            wg.reconnectCalls,
        0,
      );
      expect(api.meCalls + api.locationsCalls, 0);
      expect(api.registeredLocation, isNull);
      expect(app.runtimeVerificationPending, isTrue);
    },
  );

  test('passive retry never stops either of two confirmed tunnels', () async {
    final api = _StartupApi();
    final wg = _StartupWireGuard()..statusUnavailable = true;
    final ov = _StartupOpenVpn();
    final app = _makeController(api: api, wireguard: wg, openVpn: ov);
    addTearDown(app.dispose);
    await app.initialize();
    wg.statusUnavailable = false;
    wg.connected = true;
    ov.connected = true;
    await app.retryRuntimeVerification();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.runtimeVerificationPending, isFalse);
    expect(app.requiresExplicitDisconnect, isTrue);
    expect(wg.disconnectCalls + ov.disconnectCalls, 0);
    expect(wg.prepareCalls + wg.reconnectCalls, 0);
    await app.disconnectVpn();
    expect(wg.disconnectCalls, 1);
    expect(ov.disconnectCalls, 1);
    expect(app.vpnStatus, VpnStatus.disconnected);
  });

  test(
    'a confirmed WireGuard tunnel survives a later status query failure',
    () async {
      final wg = _StartupWireGuard()
        ..connected = true
        ..failAfterFirstStatus = true
        ..protectionUnavailable = true;
      final ov = _StartupOpenVpn()..statusUnavailable = true;
      final app = _makeController(
        api: _StartupApi(),
        wireguard: wg,
        openVpn: ov,
      );
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.runtimeVerificationPending, isFalse);
      expect(app.requiresExplicitDisconnect, isTrue);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.vpnStatus, VpnStatus.error);
      expect(wg.disconnectCalls + ov.disconnectCalls, 0);
    },
  );

  test(
    'an in-flight passive result is discarded after account sign-out',
    () async {
      final api = _StartupApi();
      final wg = _StartupWireGuard()..statusUnavailable = true;
      final app = _makeController(api: api, wireguard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      wg.statusGate = Completer<bool>();
      final retry = app.retryRuntimeVerification();
      await app.signOut();
      wg.statusGate!.complete(true);
      await retry;
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.activeProtocol, isNull);
      expect(app.runtimeVerificationPending, isTrue);
      expect(app.profile, isNull);
      expect(wg.prepareCalls + wg.disconnectCalls + wg.reconnectCalls, 0);
      expect(api.meCalls + api.locationsCalls, 0);
    },
  );

  for (final code in [
    'broker_write_failed',
    'broker_response_timeout',
    'broker_protocol_error',
  ]) {
    test('AUDIT8516-236 $code at startup blames the local service, not a '
        'VPN protocol', () async {
      final wg = _StartupWireGuard()
        ..statusUnavailable = true
        ..statusErrorCode = code;
      final app = _makeController(api: _StartupApi(), wireguard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.runtimeVerificationPending, isTrue);
      expect(app.runtimeVerificationErrorCode, code);
      expect(
        app.errorMessage,
        'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN. Si le problème persiste, réinstallez FuzeVPN.',
      );
    });
  }

  test(
    'native detection cause is safe and does not become a disconnect request',
    () async {
      final api = _StartupApi();
      final wg = _StartupWireGuard()
        ..statusUnavailable = true
        ..statusErrorCode = 'runtime_detection_failed'
        ..statusErrorDetails = {
          'win32_error': 5,
          'private': 'ignored-private-value',
        };
      final app = _makeController(api: api, wireguard: wg);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.runtimeVerificationPending, isTrue);
      expect(app.requiresExplicitDisconnect, isFalse);
      expect(app.runtimeVerificationErrorCode, 'runtime_detection_failed');
      expect(app.runtimeVerificationWindowsError, 5);
      expect(
        app.errorMessage,
        'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
      );
      expect(
        await app.signIn(email: 'test@example.invalid', password: 'synthetic'),
        isFalse,
      );
      expect(api.loginCalls, 0);
      expect(app.errorMessage, isNot(contains('déconnexion')));
      expect(app.errorMessage, isNot(contains('private')));
    },
  );

  testWidgets('startup retries are bounded to three passive observations', (
    tester,
  ) async {
    final api = _StartupApi();
    final wg = _StartupWireGuard()..statusUnavailable = true;
    final ov = _StartupOpenVpn();
    final app = _makeController(api: api, wireguard: wg, openVpn: ov);
    await app.initialize();
    final initial = wg.statusCalls;
    for (final delay in [250, 1000, 2000]) {
      await tester.pump(Duration(milliseconds: delay));
      await tester.pump();
    }
    expect(wg.statusCalls, initial + 6);
    final afterRetries = wg.statusCalls;
    await tester.pump(const Duration(seconds: 10));
    expect(wg.statusCalls, afterRetries);
    expect(app.vpnStatus, VpnStatus.error);
    expect(app.runtimeVerificationPending, isTrue);
    expect(app.requiresExplicitDisconnect, isFalse);
    expect(
      wg.prepareCalls +
          wg.disconnectCalls +
          wg.reconnectCalls +
          ov.disconnectCalls,
      0,
    );
    expect(api.meCalls + api.locationsCalls, 0);
    app.dispose();
  });

  testWidgets('dispose cancels passive startup retries', (tester) async {
    final wg = _StartupWireGuard()..statusUnavailable = true;
    final app = _makeController(api: _StartupApi(), wireguard: wg);
    await app.initialize();
    final before = wg.statusCalls;
    app.dispose();
    await tester.pump(const Duration(seconds: 10));
    expect(wg.statusCalls, before);
  });

  testWidgets(
    'account sign-out invalidates pending retry without claiming disconnected',
    (tester) async {
      final wg = _StartupWireGuard()..statusUnavailable = true;
      final app = _makeController(api: _StartupApi(), wireguard: wg);
      await app.initialize();
      await app.signOut();
      final before = wg.statusCalls;
      await tester.pump(const Duration(seconds: 10));
      expect(wg.statusCalls, before);
      expect(wg.disconnectCalls, 0);
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.runtimeVerificationPending, isTrue);
      app.dispose();
    },
  );

  testWidgets('sign-in shows actual credential failure and keeps it scoped', (
    tester,
  ) async {
    final api = _StartupApi();
    final controller = _SignInController(api);
    await _pumpApp(tester, controller);
    await _openSignIn(tester);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text(_failedDisconnectMessage),
      ),
      findsNothing,
    );
    await tester.enterText(
      find.byType(TextField).first,
      'audit@example.invalid',
    );
    await tester.enterText(find.byType(TextField).last, 'synthetic-password');
    await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
    await tester.pumpAndSettle();
    expect(api.loginCalls, 1);
    final credentialError = find.descendant(
      of: find.byType(AlertDialog),
      matching: find.text(_invalidCredentialsMessage),
    );
    expect(credentialError, findsOneWidget);
    controller.errorMessage = _unknownProtectionMessage;
    controller.notifyListeners();
    await tester.pumpAndSettle();
    expect(credentialError, findsOneWidget);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text(_unknownProtectionMessage),
      ),
      findsNothing,
    );
    await _closeApp(tester, controller);
  });

  group('AUDIT8516-368 réglages et protections du tunnel trouvé', () {
    const mismatch =
        'Cette connexion n’utilise pas votre réglage du kill switch. Déconnectez puis reconnectez le VPN pour l’appliquer.';
    const verifying = 'Vérification de la protection…';
    const unprotected =
        'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.';

    Future<void> changeEverything(AppController app) => Future.wait([
      app.setKillSwitch(!app.killSwitchEnabled),
      app.setDnsProtection(!app.dnsProtectionEnabled),
      app.setSplitTunnel(app.splitTunnel.copyWith(enabled: true)),
      app.setProtocolPreference(VpnProtocolPreference.openVpn),
    ]);

    void expectUnchanged(AppController app, {required bool killSwitch}) {
      expect(app.killSwitchEnabled, killSwitch);
      expect(app.dnsProtectionEnabled, isTrue);
      expect(app.splitTunnel.enabled, isFalse);
      expect(app.protocolPreference, VpnProtocolPreference.wireGuard);
    }

    test(
      'la première lecture d’état en attente refuse tout changement',
      () async {
        final gate = Completer<bool>();
        final store = _StartupStore()..killSwitchSetting = false;
        final wg = _StartupWireGuard()
          ..statusGate = gate
          ..connected = true
          ..protectionActive = true
          ..appliedKillSwitch = false;
        final app = _makeController(
          api: _StartupApi(),
          store: store,
          wireguard: wg,
        );
        addTearDown(app.dispose);
        final startup = app.initialize();
        expect(app.canChangeNetworkProtection, isFalse);
        while (wg.statusCalls == 0) {
          await Future<void>.delayed(const Duration(milliseconds: 1));
        }
        expect(app.canChangeNetworkProtection, isFalse);
        await changeEverything(app);
        expectUnchanged(app, killSwitch: false);
        expect(store.killSwitchSetting, isFalse);
        wg.statusGate = null;
        gate.complete(true);
        await startup;
        expect(app.vpnStatus, VpnStatus.connected);
        expectUnchanged(app, killSwitch: false);
        expect(app.killSwitchNotice, isNull);
        expect(app.errorMessage, isNull);
      },
    );

    test('une première lecture sans tunnel rend les réglages', () async {
      final gate = Completer<bool>();
      final wg = _StartupWireGuard()..statusGate = gate;
      final api = _StartupApi()..locationsGate = Completer<void>();
      final app = _makeController(api: api, wireguard: wg);
      addTearDown(app.dispose);
      final startup = app.initialize();
      while (wg.statusCalls == 0) {
        await Future<void>.delayed(const Duration(milliseconds: 1));
      }
      wg.statusGate = null;
      gate.complete(false);
      while (api.locationsCalls == 0) {
        await Future<void>.delayed(const Duration(milliseconds: 1));
      }
      // The catalogue is still loading: only the state of the VPN counts.
      expect(app.isInitialized, isFalse);
      expect(app.canChangeNetworkProtection, isTrue);
      await app.setKillSwitch(false);
      expect(app.killSwitchEnabled, isFalse);
      api.locationsGate!.complete();
      await startup;
      expect(app.killSwitchEnabled, isFalse);
    });

    test(
      'un état que le service ne donne pas refuse tout changement',
      () async {
        final store = _StartupStore()..killSwitchSetting = false;
        final wg = _StartupWireGuard()
          ..statusUnavailable = true
          ..protectionUnavailable = true;
        final app = _makeController(
          api: _StartupApi(),
          store: store,
          wireguard: wg,
        );
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.runtimeVerificationPending, isTrue);
        expect(app.canChangeNetworkProtection, isFalse);
        await changeEverything(app);
        expectUnchanged(app, killSwitch: false);
        wg
          ..statusUnavailable = false
          ..protectionUnavailable = false;
        await app.retryRuntimeVerification();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.canChangeNetworkProtection, isTrue);
        await changeEverything(app);
        expect(app.killSwitchEnabled, isTrue);
        expect(app.splitTunnel.enabled, isTrue);
        expect(app.protocolPreference, VpnProtocolPreference.openVpn);
      },
    );

    for (final applied in [false, true]) {
      test(
        'un tunnel trouvé avec un kill switch ${applied ? 'actif' : 'absent'} '
        'que le réglage ne dit pas est signalé',
        () async {
          final wg = _StartupWireGuard()
            ..connected = true
            ..protectionActive = true
            ..appliedKillSwitch = applied;
          final app = _makeController(
            api: _StartupApi(),
            store: _StartupStore()..killSwitchSetting = !applied,
            wireguard: wg,
          );
          addTearDown(app.dispose);
          await app.initialize();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.killSwitchNotice, mismatch);
          expect(app.errorMessage, isNull);
          expect(wg.disconnectCalls, 0);
          // The user follows the notice.
          await app.disconnectVpn();
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.killSwitchNotice, isNull);
          wg.appliedKillSwitch = !applied;
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected);
          await app.checkTunnelHealthNow();
          expect(app.killSwitchNotice, isNull);
        },
      );
    }

    test(
      'rien à signaler : même réglage, autre compte ou service muet',
      () async {
        Future<AppController> found(_StartupWireGuard wg) async {
          final app = _makeController(
            api: _StartupApi(),
            store: _StartupStore()..killSwitchSetting = true,
            wireguard: wg
              ..connected = true
              ..protectionActive = true,
          );
          addTearDown(app.dispose);
          await app.initialize();
          await app.checkTunnelHealthNow();
          return app;
        }

        expect((await found(_StartupWireGuard())).killSwitchNotice, isNull);
        final other = await found(
          _StartupWireGuard()
            ..appliedKillSwitch = false
            ..ownedByAnotherUser = true,
        );
        expect(other.runtimeOwnedByAnotherUser, isTrue);
        expect(other.killSwitchNotice, isNull);
        // An older service gives no detail: nothing is claimed.
        final wg = _StartupWireGuard()
          ..appliedKillSwitch = false
          ..snapshotUnavailable = true;
        final silent = await found(wg);
        expect(silent.vpnStatus, VpnStatus.connected);
        expect(silent.killSwitchNotice, isNull);
        // The answer that comes later is still used.
        wg.snapshotUnavailable = false;
        await silent.checkTunnelHealthNow();
        expect(silent.killSwitchNotice, mismatch);
      },
    );

    for (final setting in [true, false]) {
      test('la coupure d’un tunnel trouvé sans kill switch prévient que le '
          'trafic n’est plus protégé, réglage affiché=$setting', () async {
        final wg = _StartupWireGuard()
          ..connected = true
          ..protectionActive = true
          ..appliedKillSwitch = false;
        final app = _makeController(
          api: _StartupApi(),
          store: _StartupStore()..killSwitchSetting = setting,
          wireguard: wg,
        );
        addTearDown(app.dispose);
        await app.initialize();
        wg
          ..connected = false
          ..protectionActive = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.errorMessage, unprotected);
        expect(app.killSwitchNotice, isNull);
      });
    }

    test(
      'un tunnel revenu seul après un changement du réglage est signalé',
      () async {
        final wg = _StartupWireGuard();
        final app = _makeController(
          api: _StartupApi(),
          store: _StartupStore()..killSwitchSetting = false,
          wireguard: wg..appliedKillSwitch = false,
        );
        addTearDown(app.dispose);
        await app.initialize();
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        wg
          ..connected = false
          ..protectionActive = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.disconnected);
        await app.setKillSwitch(true);
        expect(app.killSwitchEnabled, isTrue);
        wg
          ..connected = true
          ..protectionActive = true;
        for (var period = 0; period < 4; period++) {
          await app.checkTunnelHealthNow();
        }
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.killSwitchNotice, mismatch);
      },
    );

    testWidgets('l’avis est sur la page Connexion et dans les réglages', (
      tester,
    ) async {
      final app = _makeController(
        api: _StartupApi(),
        store: _StartupStore()..killSwitchSetting = true,
        wireguard: _StartupWireGuard()
          ..connected = true
          ..protectionActive = true
          ..appliedKillSwitch = false,
      );
      await app.initialize();
      await _pumpApp(tester, app);
      expect(find.text(mismatch), findsOneWidget);
      app
        ..section = AppSection.settings
        ..notifyListeners();
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
      await tester.pumpAndSettle();
      expect(find.text(mismatch), findsOneWidget);
      await _closeApp(tester, app);
    });

    testWidgets('les réglages disent que la vérification est en cours', (
      tester,
    ) async {
      final wg = _StartupWireGuard()..statusGate = Completer<bool>();
      final app = _makeController(api: _StartupApi(), wireguard: wg)
        ..language = AppLanguage.french
        ..section = AppSection.settings;
      late Future<void> startup;
      await tester.runAsync(() async {
        startup = app.initialize();
        while (wg.statusCalls == 0) {
          await Future<void>.delayed(const Duration(milliseconds: 1));
        }
      });
      await _pumpApp(tester, app);
      Future<void> open(String category) async {
        await tester.tap(find.byKey(ValueKey('settings-category-$category')));
        await tester.pumpAndSettle();
      }

      void expectTexts(Matcher checking, Matcher unknown, Matcher disconnect) {
        expect(find.text(verifying), checking);
        expect(find.text(_unknownProtectionMessage), unknown);
        expect(find.textContaining('Déconnectez'), disconnect);
      }

      await open('privacy');
      expectTexts(findsNWidgets(2), findsNothing, findsNothing);
      await open('connection');
      expectTexts(findsOneWidget, findsNothing, findsNothing);

      wg
        ..statusUnavailable = true
        ..protectionUnavailable = true;
      await tester.runAsync(() async {
        wg.statusGate!.completeError(
          PlatformException(code: 'runtime_status_unavailable'),
        );
        wg.statusGate = null;
        await startup;
      });
      await tester.pumpAndSettle();
      expect(app.runtimeVerificationPending, isTrue);
      expectTexts(findsNothing, findsOneWidget, findsNothing);
      await open('privacy');
      expectTexts(findsNothing, findsNWidgets(2), findsNothing);
      await _closeApp(tester, app);
    });
  });
}
