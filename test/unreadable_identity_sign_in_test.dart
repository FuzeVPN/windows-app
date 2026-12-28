// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _Api extends fixtures.ProbeApi {
  int loginCalls = 0;
  final revocations = <({String token, String deviceId})>[];

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    loginCalls++;
    return const AuthSession(accessToken: 'synthetic-new-session');
  }

  @override
  Future<DeviceList> devices(String token) async =>
      DeviceList(limit: 2, devices: [if (revocations.isEmpty) fixtures.device]);

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async => revocations.add((token: token, deviceId: deviceId));
}

class _Store extends fixtures.ProbeStore {
  String? savedToken;
  bool unreadable = false;
  String? deviceId = fixtures.device.deviceId;

  @override
  Future<String?> token() async {
    if (unreadable) throw PlatformException(code: 'storage_decryption_failed');
    return savedToken;
  }

  @override
  Future<void> saveToken(String value) async {
    unreadable = false;
    savedToken = value;
  }

  @override
  Future<void> clearToken() async => savedToken = null;
  @override
  Future<String?> currentDeviceId() async {
    if (unreadable) throw PlatformException(code: 'storage_decryption_failed');
    return deviceId;
  }

  @override
  Future<void> clearCurrentDeviceId() async => deviceId = null;
}

/// Answers like the native store: an identity that cannot be read is kept
/// until an explicit reset, which a live session refuses.
class _WireGuard extends fixtures.ProbeWireGuard {
  String? failure = 'key_unavailable';
  PlatformException? resetFailure;
  bool stateUnknown = false;
  final identityCalls = <String>[];

  @override
  Future<bool> isConnected() async {
    if (stateUnknown) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    identityCalls.add('prepare');
    if (failure case final code?) throw PlatformException(code: code);
  }

  @override
  Future<void> resetIdentity() async {
    identityCalls.add('reset');
    if (resetFailure case final error?) throw error;
    failure = null;
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Controller extends AppController {
  _Controller(_Api api, _Store store, _WireGuard wireguard)
    : super(
        api: api,
        store: store,
        wireguard: wireguard,
        openVpn: fixtures.ProbeOpenVpn(),
        window: fixtures.ProbeWindow(),
        updates: _NoUpdates(),
      ) {
    language = AppLanguage.french;
  }

  Future<void> bootstrap() => super.initialize();
  @override
  Future<void> initialize() async {}
}

const _lostIdentity =
    'L’identité VPN enregistrée sur ce PC est illisible. Créez-en une nouvelle pour cet appareil uniquement.';

Finder _inDialog(String text) =>
    find.descendant(of: find.byType(AlertDialog), matching: find.text(text));

final _newIdentity = _inDialog('Créer une nouvelle identité');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<(_Controller, _Api, _Store, _WireGuard)> open(
    WidgetTester tester, {
    String failure = 'key_unavailable',
    bool unreadableStore = false,
  }) async {
    tester.view.physicalSize = const Size(1280, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final api = _Api();
    final store = _Store()..unreadable = unreadableStore;
    final wireguard = _WireGuard()..failure = failure;
    final controller = _Controller(api, store, wireguard);
    await controller.bootstrap();
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();
    if (unreadableStore) {
      await tester.pump(const Duration(seconds: 30));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Se connecter de nouveau'));
      await tester.pumpAndSettle();
    }
    await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
    await tester.pumpAndSettle();
    expect(controller.profile, isNull);
    expect(wireguard.identityCalls, ['prepare']);
    return (controller, api, store, wireguard);
  }

  Future<void> close(WidgetTester tester, _Controller controller) async {
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  }

  testWidgets('AUDIT151-77 a lost identity is replaced from the sign-in', (
    tester,
  ) async {
    final (controller, api, store, wireguard) = await open(tester);
    expect(_inDialog(_lostIdentity), findsOneWidget);
    expect(_newIdentity, findsOneWidget);
    expect(store.savedToken, isNull);
    expect(api.revocations, isEmpty);

    await tester.tap(_newIdentity);
    await tester.pumpAndSettle();

    expect(controller.profile, fixtures.account);
    expect(store.savedToken, 'synthetic-new-session');
    // The accepted sign-in goes on: neither the password nor the browser is
    // asked for again.
    expect(api.loginCalls, 1);
    expect(wireguard.identityCalls, ['prepare', 'reset', 'prepare']);
    // The device of the lost key is retired, so that it neither counts
    // against the limit nor receives a profile for the new key.
    expect(api.revocations, [
      (token: 'synthetic-new-session', deviceId: fixtures.device.deviceId),
    ]);
    expect(store.deviceId, isNull);
    expect(store.removedDeviceAccountValue, isNull);
    expect(find.byType(AlertDialog), findsNothing);
    await close(tester, controller);
  });

  // A Windows password reset by an administrator loses every protected value
  // at once: the saved session, the identity and this PC's device.
  testWidgets('AUDIT151-44 AUDIT151-77 a whole lost store is left behind', (
    tester,
  ) async {
    final (controller, api, store, wireguard) = await open(
      tester,
      unreadableStore: true,
    );
    expect(store.unreadable, isTrue);
    await tester.tap(_newIdentity);
    await tester.pumpAndSettle();
    expect(controller.profile, fixtures.account);
    expect(controller.savedSessionVerificationPending, isFalse);
    expect(store.savedToken, 'synthetic-new-session');
    expect(wireguard.identityCalls, ['prepare', 'reset', 'prepare']);
    // The former device is unknown here: it stays in the account's list.
    expect(api.revocations, isEmpty);
    expect(find.byType(AlertDialog), findsNothing);
    await close(tester, controller);
  });

  testWidgets('AUDIT8516-164 the answer awaited by an accepted sign-in stays '
      'open once the saved session is confirmed', (tester) async {
    final (controller, api, store, wireguard) = await open(
      tester,
      unreadableStore: true,
    );
    store
      ..unreadable = false
      ..savedToken = 'synthetic-saved-session';
    await controller.retrySavedSessionVerification();
    await tester.pumpAndSettle();
    expect(controller.profile, fixtures.account);
    expect(_newIdentity, findsOneWidget);

    await tester.tap(_newIdentity);
    await tester.pumpAndSettle();
    expect(api.loginCalls, 1);
    expect(store.savedToken, 'synthetic-new-session');
    expect(wireguard.identityCalls, ['prepare', 'reset', 'prepare']);
    expect(find.byType(AlertDialog), findsNothing);
    await close(tester, controller);
  });

  testWidgets('AUDIT151-77 a passing storage failure only offers a retry', (
    tester,
  ) async {
    final (controller, api, _, wireguard) = await open(
      tester,
      failure: 'storage_failure',
    );
    expect(
      _inDialog(
        'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
      ),
      findsOneWidget,
    );
    expect(_newIdentity, findsNothing);

    wireguard.failure = null;
    await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
    await tester.pumpAndSettle();
    expect(controller.profile, fixtures.account);
    expect(wireguard.identityCalls, ['prepare', 'prepare']);
    expect(api.revocations, isEmpty);
    await close(tester, controller);
  });

  for (final (code, message) in const [
    (
      'broker_unavailable',
      'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN. Si le problème persiste, réinstallez FuzeVPN.',
    ),
    (
      'broker_response_timeout',
      'Le service WireGuard local n’a pas confirmé l’opération dans le délai prévu.',
    ),
    (
      'installation_required',
      'Installez FuzeVPN dans un dossier protégé pour activer le VPN.',
    ),
    (
      'runtime_detection_failed',
      'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
    ),
    // The elevation prompt was dismissed: no connection was cancelled.
    (
      'connection_cancelled',
      'Windows n’a pas autorisé l’opération WireGuard demandée.',
    ),
    // Neither explains why the identity is not ready.
    (
      'tunnel_failure',
      'Impossible de préparer l’identité VPN sécurisée de cet appareil.',
    ),
    (
      'unlisted_code',
      'Impossible de préparer l’identité VPN sécurisée de cet appareil.',
    ),
  ]) {
    testWidgets('AUDIT8516-170 $code says what stopped the sign-in', (
      tester,
    ) async {
      final (controller, api, store, wireguard) = await open(
        tester,
        failure: code,
      );
      expect(_inDialog(message), findsOneWidget);
      expect(_newIdentity, findsNothing);
      expect(store.savedToken, isNull);

      wireguard.failure = null;
      await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(api.revocations, isEmpty);
      await close(tester, controller);
    });
  }

  for (final (name, arrange, message) in [
    (
      'a tunnel',
      (_WireGuard wireguard) => wireguard.connected = true,
      'Déconnectez le VPN avant de vous connecter à votre compte.',
    ),
    (
      'a retained protection',
      (_WireGuard wireguard) => wireguard.protectionActive = true,
      'Déconnectez le VPN avant de vous connecter à votre compte.',
    ),
  ]) {
    testWidgets('AUDIT151-77 $name found meanwhile keeps the lost identity', (
      tester,
    ) async {
      final (controller, api, store, wireguard) = await open(tester);
      arrange(wireguard);
      await tester.tap(_newIdentity);
      await tester.pumpAndSettle();
      expect(controller.profile, isNull);
      expect(wireguard.identityCalls, ['prepare']);
      expect(wireguard.disconnectCalls, 0);
      expect(api.revocations, isEmpty);
      expect(store.savedToken, isNull);
      expect(store.deviceId, fixtures.device.deviceId);
      expect(_inDialog(message), findsOneWidget);
      expect(controller.requiresExplicitDisconnect, isTrue);
      await close(tester, controller);
    });
  }

  testWidgets('AUDIT151-77 an unknown VPN state keeps the lost identity', (
    tester,
  ) async {
    final (controller, api, store, wireguard) = await open(tester);
    wireguard.stateUnknown = true;
    await tester.tap(_newIdentity);
    await tester.pumpAndSettle();
    expect(controller.profile, isNull);
    expect(wireguard.identityCalls, ['prepare']);
    expect(api.revocations, isEmpty);
    expect(store.savedToken, isNull);
    expect(store.deviceId, fixtures.device.deviceId);
    expect(
      _inDialog(
        'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.',
      ),
      findsOneWidget,
    );
    await close(tester, controller);
  });

  testWidgets('AUDIT151-77 a refused reset keeps this device', (tester) async {
    final (controller, api, store, wireguard) = await open(tester);
    wireguard.resetFailure = PlatformException(code: 'tunnel_active');
    await tester.tap(_newIdentity);
    await tester.pumpAndSettle();
    expect(controller.profile, isNull);
    expect(wireguard.identityCalls, ['prepare', 'reset']);
    expect(api.revocations, isEmpty);
    expect(store.savedToken, isNull);
    expect(store.deviceId, fixtures.device.deviceId);
    expect(controller.requiresExplicitDisconnect, isTrue);
    await close(tester, controller);
  });
}
