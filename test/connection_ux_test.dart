// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/block_messages.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

const preparationMessage =
    'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
const protectionInformation =
    'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.';

class ConnectionUxController extends AppController {
  bool ownedByAnotherUser = false;

  @override
  bool get runtimeOwnedByAnotherUser => ownedByAnotherUser;

  String? removedDevice;
  @override
  String? get removedDeviceNotice => removedDevice;

  ConnectionUxController() {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    profile = const UserProfile(
      userId: 'synthetic-ux',
      email: 'ux@example.invalid',
      firstName: 'Test',
      emailVerified: true,
    );
    locations = const [
      Location(
        id: 'de-1',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt 1',
      ),
      Location(
        id: 'de-2',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt 2',
      ),
    ];
    selectedLocation = locations.last;
    activeProtocol = VpnProtocol.openVpn;
    vpnProtocol = VpnProtocol.openVpn;
  }

  @override
  Future<void> initialize() async {}

  void simulateMigration() {
    vpnStatus = VpnStatus.blocked;
    locationMigration = const LocationMigration(
      migrationId: 'synthetic-migration',
      deviceId: 'synthetic-device',
      sourceLocationId: 'de-1',
      targetLocationId: 'de-2',
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 2,
    );
    locationMigrationMessage = 'Retrait de l’accès à Frankfurt 1…';
    errorMessage = preparationMessage;
  }
}

void main() {
  testWidgets('AUDIT-U02 - migration warning is visible on Connection', (
    tester,
  ) async {
    const warning =
        'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
    final app = ConnectionUxController()
      ..simulateMigration()
      ..locationMigrationError = warning
      ..errorMessage = warning;
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.locationMigrationMessage, isNotNull);
      expect(
        find.textContaining('Laissez l’application ouverte'),
        findsOneWidget,
      );
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('AUDIT-U03 - migration warning is visible on Locations', (
    tester,
  ) async {
    const warning =
        'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
    final app = ConnectionUxController()
      ..simulateMigration()
      ..locationMigrationError = warning
      ..errorMessage = warning
      ..section = AppSection.locations;
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.locationMigrationMessage, isNotNull);
      expect(
        find.textContaining('Laissez l’application ouverte'),
        findsOneWidget,
      );
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('AUDIT8516-158 the removal of this PC is said once', (
    tester,
  ) async {
    const removal = 'Ce PC a été retiré de votre compte : son accès au VPN prend fin. Relancez la connexion VPN pour l’ajouter de nouveau.';
    for (final (refused, section) in const [
      (false, AppSection.connection),
      (true, AppSection.connection),
      (true, AppSection.locations),
    ]) {
      final app = ConnectionUxController()
        ..vpnStatus = VpnStatus.connected
        ..removedDevice = removal
        ..locationMigrationError = refused ? removal : null
        ..section = section;
      try {
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        expect(find.text(removal), findsOneWidget);
        if (section == AppSection.connection) {
          expect(find.text('Changement de serveur'), findsNothing);
        }
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    }
  });

  testWidgets('AUDIT8516-159 the locations page says that a refused change '
      'left the traffic without the VPN', (tester) async {
    const refusal = 'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.';
    const unprotected = 'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.';
    for (final connected in const [false, true]) {
      final app = ConnectionUxController()
        ..vpnStatus = connected ? VpnStatus.connected : VpnStatus.disconnected
        ..locationMigrationError = refusal
        ..errorMessage = unprotected
        ..section = AppSection.locations;
      if (!connected) app.activeProtocol = null;
      try {
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        expect(find.text(refusal), findsOneWidget);
        expect(
          find.text(unprotected),
          connected ? findsNothing : findsOneWidget,
        );
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    }
  });

  testWidgets('both progress notices fit the normal window without scrolling', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    for (final size in [
      const Size(1080, 640),
      const Size(1280, 720),
      const Size(1064, 640),
    ]) {
      tester.view.physicalSize = size;
      final app = ConnectionUxController()..simulateMigration();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      for (final text in [
        'Retrait de l’accès à Frankfurt 1…',
        protectionInformation,
      ]) {
        final notice = find.text(text);
        expect(notice, findsOneWidget);
        final rect = tester.getRect(notice);
        expect(rect.top, greaterThanOrEqualTo(0), reason: '$size / $text');
        expect(
          rect.bottom,
          lessThanOrEqualTo(size.height),
          reason: '$size / $text',
        );
      }
      expect(find.text('Frankfurt 2'), findsOneWidget);
      expect(find.text('Action requise'), findsNothing);
      expect(find.text('Réessayer'), findsNothing);
      expect(find.text('Information'), findsOneWidget);
      expect(find.text('Trafic bloqué'), findsOneWidget);
      expect(
        find.widgetWithText(FilledButton, 'Déconnecter').hitTestable(),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('a real failure retaining protection still offers diagnostics', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 640);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final app = ConnectionUxController()
      ..vpnStatus = VpnStatus.blocked
      ..errorMessage =
          'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text('À vérifier'), findsOneWidget);
    expect(find.text('Information'), findsNothing);
    expect(
      find.widgetWithText(OutlinedButton, 'Diagnostic').hitTestable(),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(OutlinedButton, 'Diagnostic'));
    await tester.pumpAndSettle();
    expect(app.section, AppSection.help);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });

  testWidgets('the same migration message is shown only once', (tester) async {
    final app = ConnectionUxController()..simulateMigration();
    app.errorMessage = app.locationMigrationMessage;
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text(app.locationMigrationMessage!), findsOneWidget);
    expect(find.text('Action requise'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });

  const partial = (
    'Protection partielle',
    'Seules les adresses de votre liste passent par le VPN.',
  );
  const full = ('Protégé', 'Votre connexion est protégée par FuzeVPN.');
  const blocked = (
    'Trafic bloqué',
    'Internet est bloqué par les protections du VPN.',
  );
  // The rest of the traffic may go on without the VPN: Internet is not blocked.
  const partlyBlocked = (
    'Trafic bloqué',
    'Le kill switch reste actif. Déconnecter lève le blocage.',
  );
  const foreign = ('VPN connecté', otherSessionMessage);
  final range = SplitTunnelRange.tryParse('198.51.100.0/24')!;
  final inclusion = SplitTunnelSettings.disabled.copyWith(
    enabled: true,
    mode: SplitTunnelMode.include,
    includedRanges: [range],
  );
  for (final (name, settings, status, expected) in [
    ('inclusion', inclusion, VpnStatus.connected, partial),
    ("another account's tunnel", inclusion, VpnStatus.connected, foreign),
    (
      "another account's tunnel, without split tunneling",
      SplitTunnelSettings.disabled,
      VpnStatus.connected,
      foreign,
    ),
    ('blocked inclusion', inclusion, VpnStatus.blocked, partlyBlocked),
    (
      'a blocked exclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedRanges: [range],
      ),
      VpnStatus.blocked,
      blocked,
    ),
    (
      'a blocked full tunnel',
      SplitTunnelSettings.disabled,
      VpnStatus.blocked,
      blocked,
    ),
    (
      'an empty inclusion list',
      inclusion.copyWith(includedRanges: []),
      VpnStatus.connected,
      full,
    ),
    (
      'a disabled inclusion',
      inclusion.copyWith(enabled: false),
      VpnStatus.connected,
      full,
    ),
    (
      'exclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedRanges: [range],
      ),
      VpnStatus.connected,
      full,
    ),
    ('a full tunnel', SplitTunnelSettings.disabled, VpnStatus.connected, full),
  ]) {
    testWidgets('the connection page shows the actual coverage of $name', (
      tester,
    ) async {
      final app = ConnectionUxController()
        ..vpnStatus = status
        ..ownedByAnotherUser = expected == foreign
        ..splitTunnel = settings;
      final semantics = tester.ensureSemantics();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      final (label, description) = expected;
      for (final (title, text) in [
        partial,
        full,
        blocked,
        partlyBlocked,
        foreign,
      ]) {
        expect(
          find.text(title),
          title == label ? findsOneWidget : findsNothing,
        );
        expect(
          find.text(text),
          text == description ? findsOneWidget : findsNothing,
        );
      }
      expect(
        find.bySemanticsLabel('État VPN : $label\n$description'),
        findsOneWidget,
      );
      semantics.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });
  }

  testWidgets('AUDIT8516-470 nothing says that Internet is blocked in '
      'inclusion mode', (tester) async {
    final claim = RegExp('Internet (est|reste) bloqué|bloque Internet');
    final app = ConnectionUxController()
      ..vpnStatus = VpnStatus.blocked
      ..errorMessage = preparationMessage;
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text(protectionInformation), findsOneWidget);
    expect(find.textContaining(claim), findsNWidgets(2));
    expect(app.updateNetworkBlocker, matches(claim));

    app
      ..splitTunnel = inclusion
      ..selectSection(AppSection.connection);
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Nous préparons votre connexion sécurisée.\n${partlyBlocked.$2}',
      ),
      findsOneWidget,
    );
    expect(find.textContaining(claim), findsNothing);
    expect(app.updateNetworkBlocker, partlyBlocked.$2);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });

  testWidgets('AUDIT8516-507 -511 no message says in inclusion mode that '
      'everything is blocked', (tester) async {
    final claim = RegExp(
      'kill switch bloque|Internet (est|reste) bloqué|bloque Internet|'
      'trafic (réseau )?reste bloqué|Trafic bloqué par',
    );
    // Read from the sources: a new message is covered by itself. The settings
    // describe the switch, not a block.
    final messages = {
      for (final file in Directory('lib').listSync(recursive: true))
        if (file is File &&
            file.path.endsWith('.dart') &&
            !file.path.contains('l10n') &&
            !file.path.endsWith('settings_page.dart'))
          for (final literal in RegExp(
            "'([^'\n]*)'",
          ).allMatches(file.readAsStringSync()))
            if (claim.hasMatch(literal[1]!)) literal[1]!,
    };
    expect(messages.length, greaterThan(10));

    final app = ConnectionUxController();
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    for (final message in messages) {
      for (final status in const [
        VpnStatus.blocked,
        VpnStatus.preparing,
        VpnStatus.error,
      ]) {
        for (final section in const [
          AppSection.connection,
          AppSection.locations,
        ]) {
          for (final settings in [SplitTunnelSettings.disabled, inclusion]) {
            app
              ..vpnStatus = status
              ..splitTunnel = settings
              ..errorMessage = message
              ..locationMigrationError =
                  'Le changement de serveur n’a pas pu être effectué.'
              ..selectSection(AppSection.settings)
              ..selectSection(section);
            await tester.pump();
            await tester.pump(const Duration(seconds: 1));
            final partial = settings == inclusion;
            expect(
              find.textContaining(claim),
              partial ? findsNothing : findsWidgets,
              reason: '$message ($status, $section)',
            );
            if (partial) {
              expect(
                find.textContaining(
                  RegExp('${partlyBlocked.$2}|$partialProtectionMessage'),
                ),
                findsWidgets,
                reason: '$message ($status, $section)',
              );
            }
          }
        }
      }
    }
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });
}
