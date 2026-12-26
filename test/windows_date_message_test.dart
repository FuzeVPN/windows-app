// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_bridge.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/windows_update_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';
import 'package:fuzevpn_windows/windows_update_panel.dart';

import 'support/audit_fixtures.dart' as fixtures;

const _dateMessage =
    'La connexion sécurisée au service n’a pas pu être vérifiée. Vérifiez la date et l’heure de Windows, puis réessayez.';
const _tlsMessage =
    'La connexion sécurisée au service n’a pas pu être vérifiée.';
const _networkMessage =
    'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';

HandshakeException _failure(String detail) => HandshakeException(
  'Handshake error in client',
  OSError('CERTIFICATE_VERIFY_FAILED: $detail', -1),
);

final _dated = {
  'that has expired': _failure('certificate has expired'),
  'not yet valid': _failure('certificate is not yet valid'),
};
final _undated = _failure('unable to get local issuer certificate');

class _Api extends fixtures.ProbeApi {
  _Api(this.failure, {this.acceptCredentials = false});
  final Object failure;
  final bool acceptCredentials;

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => acceptCredentials
      ? const AuthSession(accessToken: 'synthetic-session')
      : throw failure;
  @override
  Future<UserProfile> me(String token) async => throw failure;
  @override
  Future<List<Location>> locations() async => throw failure;
  @override
  Future<WindowsUpdateRelease?> latestWindowsUpdate({
    String arch = 'x64',
    String channel = 'stable',
    WindowsUpdatePackage package = WindowsUpdatePackage.installer,
    bool revalidate = false,
  }) async => throw failure;
}

class _Store extends fixtures.ProbeStore {
  _Store(this.savedToken);
  final String? savedToken;
  @override
  Future<String?> token() async => savedToken;
}

class _Snapshot extends DiagnosticsBridge {
  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {'presence': 'absent'},
    'checks': [
      {'id': 'service_availability', 'result': 'passed'},
    ],
  };
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _UpdateBridge extends WindowsUpdateBridge {
  const _UpdateBridge();
  @override
  Future<WindowsUpdateEnvironment> getEnvironment() async =>
      WindowsUpdateEnvironment(
        version: WindowsUpdateVersion.parse('1.0.6'),
        windowsBuild: 26200,
        arch: 'x64',
        installationMode: WindowsInstallationMode.installed,
      );
}

AppController _controller(
  Object failure, {
  String? token,
  bool accept = false,
}) {
  final app = AppController(
    api: _Api(failure, acceptCredentials: accept),
    store: _Store(token),
    window: fixtures.ProbeWindow(),
    wireguard: fixtures.ProbeWireGuard(),
    openVpn: fixtures.ProbeOpenVpn(),
    diagnosticsBridge: _Snapshot(),
    updates: _NoUpdates(),
  );
  addTearDown(app.dispose);
  return app;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final MapEntry(key: name, value: failure) in _dated.entries) {
    test('AUDIT151-83 a saved session check over a certificate $name '
        'mentions the Windows date', () async {
      final app = _controller(failure, token: 'synthetic-session');
      await app.initialize();
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.savedSessionVerificationErrorMessage, _dateMessage);
    });

    for (final accept in [false, true]) {
      test('AUDIT151-83 a sign-in over a certificate $name mentions the '
          'Windows date (credentials accepted: $accept)', () async {
        final app = _controller(failure, accept: accept);
        expect(
          await app.signIn(email: 'user@example.invalid', password: 'secret'),
          isFalse,
        );
        expect(app.errorMessage, _dateMessage);
      });
    }

    testWidgets('AUDIT151-83 an update check over a certificate $name '
        'mentions the Windows date', (tester) async {
      await _pumpUpdates(tester, failure);
      expect(find.text(_dateMessage), findsOneWidget);
      expect(find.text(_tlsMessage), findsNothing);
    });

    testWidgets('AUDIT151-83 the diagnostic of a certificate $name mentions '
        'the Windows date', (tester) async {
      await _pumpDiagnostic(tester, failure);
      expect(find.text(_dateMessage), findsOneWidget);
      expect(find.text(_tlsMessage), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  test('AUDIT151-83 other certificate failures keep their message', () async {
    final saved = _controller(_undated, token: 'synthetic-session');
    await saved.initialize();
    expect(saved.savedSessionVerificationErrorMessage, _networkMessage);
    final app = _controller(_undated);
    await app.signIn(email: 'user@example.invalid', password: 'secret');
    expect(app.errorMessage, _networkMessage);
  });

  testWidgets('AUDIT151-83 other certificate failures keep their text in the '
      'panels', (tester) async {
    await _pumpUpdates(tester, _undated);
    expect(find.text(_tlsMessage), findsOneWidget);
    await _pumpDiagnostic(tester, _undated);
    expect(find.text(_tlsMessage), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}

Future<void> _pumpUpdates(WidgetTester tester, Object failure) async {
  final updates = WindowsUpdateController(
    api: _Api(failure),
    bridge: const _UpdateBridge(),
  );
  addTearDown(updates.dispose);
  await updates.checkForUpdates();
  await tester.pumpWidget(
    MaterialApp(
      locale: const Locale('fr'),
      supportedLocales: const [Locale('fr')],
      localizationsDelegates: const [
        AppLocalizations.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: Scaffold(
        body: SingleChildScrollView(
          child: WindowsUpdatePanel(
            controller: updates,
            onInstall: () async {},
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _pumpDiagnostic(WidgetTester tester, Object failure) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1280, 1200);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  final app = _Ui(failure);
  addTearDown(app.dispose);
  await tester.runAsync(app.runUserDiagnostic);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
}

class _Ui extends AppController {
  _Ui(Object failure)
    : super(
        api: _Api(failure),
        store: _Store(null),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        diagnosticsBridge: _Snapshot(),
        updates: _NoUpdates(),
      ) {
    language = AppLanguage.french;
    profile = fixtures.account;
    section = AppSection.help;
  }

  @override
  Future<void> initialize() async {}
}
