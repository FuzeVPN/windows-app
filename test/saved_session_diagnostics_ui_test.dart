// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostics_bridge.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _SessionStore extends fixtures.ProbeStore {
  String? savedToken = 'synthetic-saved-session';
  bool unreadable = false;
  String unreadableCode = 'storage_access_denied';
  int clearCalls = 0;
  bool failClear = false;
  @override
  Future<String?> token() async {
    if (unreadable) throw PlatformException(code: unreadableCode);
    return savedToken;
  }

  @override
  Future<void> saveToken(String value) async {
    unreadable = false;
    savedToken = value;
  }

  @override
  Future<void> clearToken() async {
    clearCalls++;
    if (failClear) throw PlatformException(code: 'storage_error');
    savedToken = null;
  }
}

class _SessionApi extends fixtures.ProbeApi {
  Object? profileFailure;
  Object? locationsFailure;
  Completer<void>? profileGate;
  AuthSession? newSession;
  Completer<void>? loginGate;
  int loginCalls = 0;
  @override
  Future<UserProfile> me(String token) async {
    meCalls++;
    await profileGate?.future;
    if (profileFailure case final failure?) throw failure;
    return fixtures.account;
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    loginCalls++;
    await loginGate?.future;
    if (newSession case final session?) return session;
    throw StateError('A saved-session retry must never log in');
  }

  @override
  Future<List<Location>> locations() async {
    if (locationsFailure case final failure?) throw failure;
    return [fixtures.source];
  }
}

class _SignInWireGuard extends fixtures.ProbeWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

class _IdleSnapshot extends DiagnosticsBridge {
  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {'presence': 'absent'},
    'checks': <Object?>[],
  };
}

class _UiController extends AppController {
  _UiController(
    _SessionApi api,
    _SessionStore store,
    fixtures.ProbeWireGuard wireguard,
    fixtures.ProbeOpenVpn openVpn,
  ) : super(
        api: api,
        store: store,
        wireguard: wireguard,
        openVpn: openVpn,
        window: fixtures.ProbeWindow(),
        diagnosticsBridge: _IdleSnapshot(),
      ) {
    language = AppLanguage.french;
  }
  Future<void> bootstrap() => super.initialize();
  @override
  Future<void> initialize() async {}
}

Future<void> _pump(WidgetTester tester, _UiController controller) async {
  tester.view.physicalSize = const Size(1280, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}

Future<void> _close(WidgetTester tester, _UiController controller) async {
  await tester.pumpWidget(const SizedBox.shrink());
  controller.dispose();
  await tester.pumpAndSettle();
  expect(tester.takeException(), isNull);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('fuzevpn/update'),
          (_) async => {
            'version': '1.0.3',
            'windows_build': 22631,
            'arch': 'x64',
            'installation_mode': 'installed',
          },
        );
  });
  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('fuzevpn/update'), null);
  });

  testWidgets(
    'saved session survives local DNS failure without a forced login',
    (tester) async {
      final api = _SessionApi()
        ..profileFailure = const ApiException(
          statusCode: 503,
          errorCode: 'api_resolution_unavailable',
          localErrorCode: 'api_bootstrap_unavailable',
        );
      final store = _SessionStore();
      final wg = fixtures.ProbeWireGuard();
      final ov = fixtures.ProbeOpenVpn();
      final controller = _UiController(api, store, wg, ov);
      await controller.bootstrap();
      await _pump(tester, controller);
      expect(find.byType(AlertDialog), findsNothing);
      expect(controller.savedSessionVerificationPending, isTrue);
      expect(
        find.byKey(const ValueKey('saved-session-verification-notice')),
        findsOneWidget,
      );
      expect(
        find.textContaining('Votre session est conservée.'),
        findsOneWidget,
      );
      expect(
        find.textContaining('FuzeVPN ne peut pas résoudre l’adresse'),
        findsOneWidget,
      );
      expect(store.savedToken, 'synthetic-saved-session');
      expect(store.clearCalls, 0);
      expect(api.loginCalls, 0);

      api.profileFailure = null;
      final retry = find.descendant(
        of: find.byKey(const ValueKey('saved-session-verification-notice')),
        matching: find.widgetWithText(OutlinedButton, 'Réessayer'),
      );
      await tester.tap(retry);
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(controller.savedSessionVerificationPending, isFalse);
      expect(find.byType(AlertDialog), findsNothing);
      expect(api.loginCalls, 0);
      expect(wg.connectCalls, 0);
      expect(wg.prepareCalls, 0);
      expect(wg.disconnectCalls, 0);
      expect(ov.importCalls, 0);
      expect(ov.disconnectCalls, 0);
      await _close(tester, controller);
    },
  );

  testWidgets(
    'unreadable saved session offers verification rather than credentials',
    (tester) async {
      final api = _SessionApi();
      final store = _SessionStore()..unreadable = true;
      final controller = _UiController(
        api,
        store,
        fixtures.ProbeWireGuard(),
        fixtures.ProbeOpenVpn(),
      );
      await controller.bootstrap();
      await _pump(tester, controller);
      expect(find.byType(AlertDialog), findsNothing);
      expect(
        find.textContaining('Votre session enregistrée ne peut pas être lue.'),
        findsOneWidget,
      );
      expect(store.clearCalls, 0);
      expect(api.meCalls, 0);
      await _close(tester, controller);
    },
  );

  testWidgets(
    'account and connection actions retry saved verification without login',
    (tester) async {
      final api = _SessionApi()
        ..profileFailure = const ApiException(
          statusCode: 503,
          errorCode: 'server_error',
          observedHttpStatus: 503,
        );
      final controller = _UiController(
        api,
        _SessionStore(),
        fixtures.ProbeWireGuard(),
        fixtures.ProbeOpenVpn(),
      );
      await controller.bootstrap();
      await _pump(tester, controller);
      final account = tester.widget<InkWell>(
        find.descendant(
          of: find.byTooltip('Mon compte'),
          matching: find.byType(InkWell),
        ),
      );
      account.onTap!();
      await tester.pumpAndSettle();
      var before = api.meCalls;
      await tester.tap(find.byKey(const ValueKey('pending-account-retry')));
      await tester.pumpAndSettle();
      expect(api.meCalls, before + 1);
      before = api.meCalls;
      final connect = tester.widget<FilledButton>(
        find.byKey(const ValueKey('connection-primary-action')),
      );
      connect.onPressed!();
      await tester.pumpAndSettle();
      expect(api.meCalls, before + 1);
      expect(find.byType(AlertDialog), findsNothing);
      expect(api.loginCalls, 0);
      await _close(tester, controller);
    },
  );

  group('AUDIT8516-176 a session the service cannot confirm', () {
    const unreachable = ApiException(
      statusCode: 503,
      errorCode: 'server_error',
      observedHttpStatus: 503,
    );
    final signOut = find.byKey(const ValueKey('pending-account-sign-out'));

    late _SessionApi api;
    late _SessionStore store;
    late fixtures.ProbeWireGuard wireGuard;

    Future<_UiController> open(
      WidgetTester tester, {
      bool tunnelUp = false,
    }) async {
      api = _SessionApi()..profileFailure = unreachable;
      store = _SessionStore();
      wireGuard = fixtures.ProbeWireGuard()
        ..connected = tunnelUp
        ..protectionActive = tunnelUp;
      final controller = _UiController(
        api,
        store,
        wireGuard,
        fixtures.ProbeOpenVpn(),
      );
      await controller.bootstrap();
      await _pump(tester, controller);
      expect(controller.savedSessionVerificationPending, isTrue);
      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pumpAndSettle();
      expect(signOut, findsOneWidget);
      return controller;
    }

    testWidgets('can be closed from « Mon compte »', (tester) async {
      final controller = await open(tester);
      expect(store.savedToken, isNotNull);
      await tester.tap(signOut);
      await tester.pumpAndSettle();
      expect(store.savedToken, isNull);
      expect(controller.savedSessionVerificationPending, isFalse);
      expect(controller.currentDeviceId, isNull);
      // The sign-in form takes over, as after any sign-out.
      expect(signOut, findsNothing);
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(api.loginCalls, 0);
      await _close(tester, controller);
    });

    testWidgets('asks first when that stops the VPN', (tester) async {
      final controller = await open(tester, tunnelUp: true);
      expect(controller.vpnStatus, VpnStatus.connected);
      await tester.tap(signOut);
      await tester.pumpAndSettle();
      expect(find.text('Se déconnecter du compte ?'), findsOneWidget);
      await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
      await tester.pumpAndSettle();
      expect(store.savedToken, isNotNull);
      expect(wireGuard.connected, isTrue);

      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pumpAndSettle();
      await tester.tap(signOut);
      await tester.pumpAndSettle();
      await tester.tap(
        find.widgetWithText(FilledButton, 'Se déconnecter du compte'),
      );
      await tester.pumpAndSettle();
      expect(wireGuard.connected, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(store.savedToken, isNull);
      await _close(tester, controller);
    });

    testWidgets('can be closed again when its erasure failed', (tester) async {
      final controller = await open(tester);
      store.failClear = true;
      await tester.tap(signOut);
      await tester.pumpAndSettle();
      expect(store.savedToken, isNotNull);
      expect(controller.savedSessionVerificationPending, isTrue);
      expect(
        find.descendant(
          of: find.byType(SnackBar),
          matching: find.text(
            'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.',
          ),
        ),
        findsOneWidget,
      );
      store.failClear = false;
      // The message leaves something to do: it covers the account button
      // until it is closed.
      await tester.pump(const Duration(seconds: 30));
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(
          of: find.byType(SnackBar),
          matching: find.text('Fermer'),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(SnackBar), findsNothing);
      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pumpAndSettle();
      await tester.tap(signOut);
      await tester.pumpAndSettle();
      expect(store.savedToken, isNull);
      await _close(tester, controller);
    });

    testWidgets('closes the dialog once it is confirmed', (tester) async {
      final controller = await open(tester);
      api.profileFailure = null;
      await controller.retrySavedSessionVerification();
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(find.byType(AlertDialog), findsNothing);
      await _close(tester, controller);
    });
  });

  group('AUDIT8516-164 a session the service refuses without ending it', () {
    final notice = find.byKey(
      const ValueKey('saved-session-verification-notice'),
    );
    final signInAgain = find.descendant(
      of: notice,
      matching: find.widgetWithText(OutlinedButton, 'Se connecter de nouveau'),
    );
    final signInForm = find.descendant(
      of: find.byType(AlertDialog),
      matching: find.widgetWithText(FilledButton, 'Se connecter'),
    );

    late _SessionApi api;
    late _SessionStore store;

    Future<_UiController> open(
      WidgetTester tester,
      int status,
      String code,
    ) async {
      api = _SessionApi()
        ..profileFailure = ApiException(
          statusCode: status,
          errorCode: code,
          observedHttpStatus: status,
        );
      store = _SessionStore();
      final controller = _UiController(
        api,
        store,
        _SignInWireGuard(),
        fixtures.ProbeOpenVpn(),
      );
      await controller.bootstrap();
      await _pump(tester, controller);
      expect(controller.savedSessionVerificationPending, isTrue);
      // A single refusal may come from the network: only a retry for now.
      expect(signInAgain, findsNothing);
      await tester.pump(const Duration(seconds: 30));
      await tester.pumpAndSettle();
      expect(controller.savedSessionVerificationPending, isTrue);
      expect(store.savedToken, 'synthetic-saved-session');
      return controller;
    }

    for (final (status, code) in const [
      (400, 'invalid_request'),
      (401, 'session_revoked'),
      (403, 'account_suspended'),
      (404, 'api_error'),
      (422, 'invalid_session'),
    ]) {
      testWidgets('leaves a way to sign in ($status $code)', (tester) async {
        final controller = await open(tester, status, code);
        expect(
          find.descendant(
            of: notice,
            matching: find.textContaining('momentanément indisponible'),
          ),
          findsNothing,
        );

        Future<void> leadsToSignIn(Finder entry) async {
          await tester.tap(entry);
          await tester.pumpAndSettle();
          expect(signInForm, findsOneWidget);
          // The session may still be confirmed later: the form can be left.
          await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
          await tester.pumpAndSettle();
          expect(signInForm, findsNothing);
        }

        await leadsToSignIn(signInAgain);
        await leadsToSignIn(
          find.byKey(const ValueKey('connection-primary-action')),
        );
        // The account window keeps its retry and its sign-out.
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const ValueKey('pending-account-retry')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('pending-account-sign-out')),
          findsOneWidget,
        );
        await leadsToSignIn(
          find.byKey(const ValueKey('pending-account-sign-in')),
        );
        controller.selectSection(AppSection.devices);
        await tester.pumpAndSettle();
        await leadsToSignIn(
          find.widgetWithText(OutlinedButton, 'Se connecter'),
        );

        // The saved session stays until the new sign-in has succeeded.
        await tester.tap(signInAgain);
        await tester.pumpAndSettle();
        await tester.tap(signInForm);
        await tester.pumpAndSettle();
        expect(api.loginCalls, 1);
        expect(store.savedToken, 'synthetic-saved-session');
        expect(store.clearCalls, 0);
        api
          ..profileFailure = null
          ..newSession = const AuthSession(accessToken: 'synthetic-new');
        await tester.tap(signInForm);
        await tester.pumpAndSettle();
        expect(controller.profile, fixtures.account);
        expect(store.savedToken, 'synthetic-new');
        expect(notice, findsNothing);
        await _close(tester, controller);
      });
    }

    for (final (status, code) in const [
      (408, 'request_timeout'),
      (429, 'rate_limited'),
      (503, 'server_error'),
    ]) {
      testWidgets('is not one the service cannot answer for ($status)', (
        tester,
      ) async {
        final controller = await open(tester, status, code);
        expect(signInAgain, findsNothing);
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const ValueKey('pending-account-retry')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('pending-account-sign-in')),
          findsNothing,
        );
        await _close(tester, controller);
      });
    }

    testWidgets('closes the sign-in form once it is confirmed', (tester) async {
      final controller = await open(tester, 403, 'account_suspended');
      final entries = [
        signInAgain,
        find.byKey(const ValueKey('connection-primary-action')),
      ];
      for (final entry in entries) {
        api.profileFailure = const ApiException(
          statusCode: 403,
          errorCode: 'account_suspended',
          observedHttpStatus: 403,
        );
        await tester.tap(entry);
        await tester.pumpAndSettle();
        expect(signInForm, findsOneWidget);
        // Still refused: the form stays.
        await controller.retrySavedSessionVerification();
        await tester.pumpAndSettle();
        expect(signInForm, findsOneWidget);
        if (entry == entries.first) {
          await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
          await tester.pumpAndSettle();
        }
      }
      api.profileFailure = null;
      await controller.retrySavedSessionVerification();
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('Vous êtes connecté à FuzeVPN.'), findsNothing);
      expect(api.loginCalls, 0);
      expect(store.savedToken, 'synthetic-saved-session');
      // The form came from the main button, but nobody signed in with it.
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.isConnectionBusy, isFalse);
      await _close(tester, controller);
    });

    testWidgets('closes the form under another dialog only', (tester) async {
      final controller = await open(tester, 403, 'account_suspended');
      await tester.tap(signInAgain);
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, 'Diagnostic local'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNWidgets(2));
      api.profileFailure = null;
      await controller.retrySavedSessionVerification();
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(signInForm, findsNothing);
      expect(find.byType(AlertDialog), findsOneWidget);
      await _close(tester, controller);
    });

    testWidgets('leaves the form to a sign-in under way', (tester) async {
      final controller = await open(tester, 403, 'account_suspended');
      await tester.tap(signInAgain);
      await tester.pumpAndSettle();
      api
        ..loginGate = Completer<void>()
        ..profileFailure = null
        ..newSession = const AuthSession(accessToken: 'synthetic-new');
      await tester.tap(signInForm);
      await tester.pump();
      await controller.retrySavedSessionVerification();
      await tester.pump();
      expect(controller.profile, isNull);
      expect(find.byType(AlertDialog), findsOneWidget);
      api.loginGate!.complete();
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(store.savedToken, 'synthetic-new');
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('Vous êtes connecté à FuzeVPN.'), findsOneWidget);
      await _close(tester, controller);
    });

    testWidgets('opens as before once it is confirmed', (tester) async {
      final controller = await open(tester, 403, 'account_suspended');
      api.profileFailure = null;
      await tester.tap(
        find.descendant(of: notice, matching: find.text('Réessayer')),
      );
      await tester.pumpAndSettle();
      expect(controller.profile, fixtures.account);
      expect(store.savedToken, 'synthetic-saved-session');
      expect(api.loginCalls, 0);
      expect(notice, findsNothing);
      await _close(tester, controller);
    });
  });

  for (final section in [
    AppSection.connection,
    AppSection.settings,
    AppSection.devices,
    AppSection.locations,
  ]) {
    for (final outcome in ['pending', 'confirmed', 'failed']) {
      testWidgets('AUDIT8516-413 a double press on the Retry of the account '
          'notice only retries (${section.name}, check $outcome)', (
        tester,
      ) async {
        final api = _SessionApi()
          ..profileFailure = const ApiException(
            statusCode: 503,
            errorCode: 'api_resolution_unavailable',
            localErrorCode: 'api_bootstrap_unavailable',
          );
        final wireGuard = fixtures.ProbeWireGuard();
        final controller = _UiController(
          api,
          _SessionStore(),
          wireGuard,
          fixtures.ProbeOpenVpn(),
        );
        await controller.bootstrap();
        await _pump(tester, controller);
        // The control used before is the one Flutter would focus again.
        final account = find.byTooltip('Mon compte');
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        controller.selectSection(section);
        await tester.pumpAndSettle();
        expect(account, findsOneWidget);
        final notice = find.byKey(
          const ValueKey('saved-session-verification-notice'),
        );
        final retry = find.descendant(
          of: notice,
          matching: find.text('Réessayer'),
        );
        bool focused() => Focus.of(tester.element(retry)).hasPrimaryFocus;
        for (var press = 0; press < 60 && !focused(); press++) {
          await tester.sendKeyEvent(LogicalKeyboardKey.tab);
          await tester.pump();
        }
        expect(focused(), isTrue);

        final gate = Completer<void>();
        if (outcome == 'pending') api.profileGate = gate;
        if (outcome != 'failed') api.profileFailure = null;
        final reads = api.meCalls;
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pump(const Duration(milliseconds: 120));
        expect(api.meCalls, reads + 1);
        for (final wait in [120, 500, 2000]) {
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pump(Duration(milliseconds: wait));
          expect(find.byType(AlertDialog), findsNothing);
          expect(controller.section, section);
          expect(wireGuard.connectCalls, 0);
        }
        gate.complete();
        await tester.pumpAndSettle();
        expect(notice, outcome == 'failed' ? findsOneWidget : findsNothing);
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
        expect(controller.section, section);
        expect(wireGuard.connectCalls, 0);
        // The title of the next page takes over.
        for (final next in [AppSection.help, section]) {
          controller.selectSection(next);
          await tester.pumpAndSettle();
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.pumpAndSettle();
          expect(controller.section, next);
          expect(find.byType(AlertDialog), findsNothing);
        }
        await _close(tester, controller);
      });
    }
  }

  testWidgets('a confirmed unauthorized response still requires sign in', (
    tester,
  ) async {
    final api = _SessionApi()
      ..profileFailure = const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
    final store = _SessionStore();
    final controller = _UiController(
      api,
      store,
      fixtures.ProbeWireGuard(),
      fixtures.ProbeOpenVpn(),
    );
    await controller.bootstrap();
    await _pump(tester, controller);
    expect(store.clearCalls, 1);
    expect(controller.savedSessionVerificationPending, isFalse);
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(
      find.byKey(const ValueKey('saved-session-verification-notice')),
      findsNothing,
    );
    await _close(tester, controller);
  });

  final localCases = <({String code, String message})>[
    (
      code: 'api_bootstrap_unavailable',
      message:
          'FuzeVPN ne peut pas résoudre l’adresse du service de connexion.',
    ),
    (
      code: 'broker_unavailable',
      message: 'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN. Si le problème persiste, réinstallez FuzeVPN.',
    ),
    (
      code: 'runtime_unavailable',
      message: 'Un fichier de FuzeVPN manque sur cet ordinateur. Vérifiez la quarantaine de votre antivirus, puis réinstallez FuzeVPN depuis son site.',
    ),
    (
      code: 'runtime_status_unavailable',
      message: 'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.',
    ),
  ];
  for (final item in localCases) {
    testWidgets(
      'diagnostic retains local ${item.code} without claiming server failure',
      (tester) async {
        final api = _SessionApi()
          ..locationsFailure = ApiException(
            statusCode: 503,
            errorCode: 'api_resolution_unavailable',
            localErrorCode: item.code,
            windowsError: 5,
          );
        final wg = fixtures.ProbeWireGuard();
        final ov = fixtures.ProbeOpenVpn();
        final controller = _UiController(api, _SessionStore(), wg, ov)
          ..section = AppSection.help;
        await tester.runAsync(controller.runUserDiagnostic);
        final check = controller.diagnosticChecks.firstWhere(
          (c) => c.id == 'api_reachability',
        );
        expect(check.result, 'unknown');
        expect(check.code, item.code);
        expect(
          check.label,
          item.code == 'api_bootstrap_unavailable'
              ? 'Résolution réseau'
              : 'Moteur VPN',
        );
        expect(check.windowsError, 5);
        // A local failure leaves Internet access unmeasured.
        expect(
          controller.diagnosticChecks
              .firstWhere((c) => c.id == 'connectivity')
              .result,
          'skipped',
        );
        expect(
          controller.preparedDiagnosticReport!.json.toString(),
          isNot(contains('win32_error')),
        );
        await _pump(tester, controller);
        expect(find.text('Accès à l’API'), findsNothing);
        expect(find.text(item.message), findsOneWidget);
        expect(find.text('Code Windows : 5'), findsOneWidget);
        expect(find.text('Code d’erreur : ${item.code}'), findsOneWidget);
        expect(find.text('Accès aux services FuzeVPN'), findsNothing);
        expect(find.textContaining('Diagnostic effectué le '), findsOneWidget);
        expect(wg.connectCalls, 0);
        expect(wg.disconnectCalls, 0);
        expect(ov.disconnectCalls, 0);
        await _close(tester, controller);
      },
    );
  }

  testWidgets(
    'diagnostic presents actual HTTP failure separately from local DNS',
    (tester) async {
      final api = _SessionApi()
        ..locationsFailure = const ApiException(
          statusCode: 503,
          errorCode: 'server_error',
          observedHttpStatus: 503,
        );
      final controller = _UiController(
        api,
        _SessionStore(),
        fixtures.ProbeWireGuard(),
        fixtures.ProbeOpenVpn(),
      )..section = AppSection.help;
      await tester.runAsync(controller.runUserDiagnostic);
      final check = controller.diagnosticChecks.firstWhere(
        (c) => c.id == 'api_reachability',
      );
      expect(check.result, 'failed');
      // Any HTTP reply proves Internet access.
      expect(
        controller.diagnosticChecks
            .firstWhere((c) => c.id == 'connectivity')
            .result,
        'passed',
      );
      await _pump(tester, controller);
      expect(
        find.text(
          'Le service a renvoyé une réponse HTTP en erreur. Consultez le code d’erreur.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('ne peut pas résoudre'), findsNothing);
      expect(find.text('HTTP : 503'), findsOneWidget);
      expect(find.text('Code d’erreur : server_error'), findsOneWidget);
      await _close(tester, controller);
    },
  );

  final signInForm = find.descendant(
    of: find.byType(AlertDialog),
    matching: find.widgetWithText(FilledButton, 'Se connecter'),
  );

  // Follows every entry the window offers while no profile is loaded, and
  // returns the ones that lead to the sign-in form.
  Future<List<String>> signInExits(
    WidgetTester tester,
    _UiController controller,
  ) async {
    final exits = <String>[];
    Future<void> follow(String name, Finder entry) async {
      await tester.tap(entry);
      await tester.pumpAndSettle();
      if (signInForm.evaluate().isEmpty) return;
      exits.add(name);
      // The unread session may still come back: the form can be left.
      await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
      await tester.pumpAndSettle();
      expect(signInForm, findsNothing);
    }

    final buttons = find.descendant(
      of: find.byKey(const ValueKey('saved-session-verification-notice')),
      matching: find.bySubtype<ButtonStyleButton>(),
    );
    for (var i = 0; i < buttons.evaluate().length; i++) {
      await follow('avis', buttons.at(i));
    }
    await follow('Mon compte', find.byTooltip('Mon compte'));
    await follow(
      'bouton principal',
      find.byKey(const ValueKey('connection-primary-action')),
    );
    controller.selectSection(AppSection.devices);
    await tester.pumpAndSettle();
    await follow(
      'Appareils',
      find.widgetWithText(OutlinedButton, 'Se connecter'),
    );
    controller.selectSection(AppSection.connection);
    await tester.pumpAndSettle();
    return exits;
  }

  for (final code in [
    'storage_decryption_failed',
    'storage_corrupt',
    'storage_access_denied',
  ]) {
    testWidgets(
      'AUDIT151-44 a session that stays unreadable ($code) leaves a way to sign in',
      (tester) async {
        final api = _SessionApi();
        final store = _SessionStore()
          ..unreadable = true
          ..unreadableCode = code;
        final controller = _UiController(
          api,
          store,
          _SignInWireGuard(),
          fixtures.ProbeOpenVpn(),
        );
        await controller.bootstrap();
        await _pump(tester, controller);
        // The first failed read may be a passing one: only a retry for now.
        expect(find.text('Se connecter de nouveau'), findsNothing);
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        expect(signInForm, findsNothing);

        await tester.pump(const Duration(seconds: 30));
        await tester.pumpAndSettle();
        expect(signInForm, findsNothing);
        expect(await signInExits(tester, controller), [
          'avis',
          'Mon compte',
          'bouton principal',
          'Appareils',
        ]);
        expect(controller.savedSessionVerificationPending, isTrue);

        // Nothing is erased before the new sign-in has succeeded.
        await tester.tap(find.text('Se connecter de nouveau'));
        await tester.pumpAndSettle();
        await tester.tap(signInForm);
        await tester.pumpAndSettle();
        expect(api.loginCalls, 1);
        expect(controller.profile, isNull);
        expect(store.savedToken, 'synthetic-saved-session');
        expect(store.unreadable, isTrue);
        expect(store.clearCalls, 0);

        api.newSession = const AuthSession(accessToken: 'synthetic-new');
        await tester.tap(signInForm);
        await tester.pumpAndSettle();
        expect(controller.profile, fixtures.account);
        expect(store.savedToken, 'synthetic-new');
        expect(controller.savedSessionVerificationPending, isFalse);
        expect(signInForm, findsNothing);
        expect(
          find.byKey(const ValueKey('saved-session-verification-notice')),
          findsNothing,
        );
        await _close(tester, controller);
      },
    );
  }

  testWidgets('AUDIT151-44 a session readable again needs no sign-in', (
    tester,
  ) async {
    final api = _SessionApi();
    final store = _SessionStore()..unreadable = true;
    final controller = _UiController(
      api,
      store,
      fixtures.ProbeWireGuard(),
      fixtures.ProbeOpenVpn(),
    );
    await controller.bootstrap();
    await _pump(tester, controller);
    await tester.pump(const Duration(seconds: 30));
    await tester.pumpAndSettle();
    expect(find.text('Se connecter de nouveau'), findsOneWidget);

    store.unreadable = false;
    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('saved-session-verification-notice')),
        matching: find.text('Réessayer'),
      ),
    );
    await tester.pumpAndSettle();
    expect(controller.profile, fixtures.account);
    expect(store.savedToken, 'synthetic-saved-session');
    expect(api.loginCalls, 0);
    expect(controller.savedSessionVerificationPending, isFalse);
    await _close(tester, controller);
  });
}
