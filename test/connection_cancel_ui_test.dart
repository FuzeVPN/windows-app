// SPDX-License-Identifier: MPL-2.0
// The connection page always offers the stop of what is running or
// blocking: Cancel before anything is armed, Disconnect afterwards.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

const _unknownMessage =
    'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.';
const _progressNotice =
    'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.';

/// Only what the page reads, set directly by each test, and a count of the
/// commands its buttons send.
class _HeroController extends ConnectionUxController {
  bool busy = false;
  bool cancellable = false;
  bool stopping = false;
  bool unknown = false;
  bool retained = false;
  bool commandRunning = false;
  bool otherSession = false;
  bool stateRead = true;
  bool planned = false;
  bool recovering = false;
  bool blockedAmneziaWg = false;
  int stopRequests = 0;
  int connectRequests = 0;
  int retryRequests = 0;
  int connectionRetries = 0;
  VoidCallback? onConnect;
  VoidCallback? onRetryConnection;

  @override
  bool get isConnectionBusy => busy || stopping;
  @override
  bool get canCancelConnection => cancellable && !stopping && !otherSession;
  @override
  bool get canCancelPlannedConnection => planned && !isConnectionBusy;
  @override
  bool get canCancelAutomaticConnection => recovering && !isConnectionBusy;
  @override
  bool get canSwitchFromBlockedAmneziaWg =>
      blockedAmneziaWg && !isConnectionBusy;
  @override
  bool get isStoppingVpn => stopping;
  @override
  bool get isConnectionCommandRunning => commandRunning;
  @override
  bool get canDisconnectDuringLaunch =>
      stateRead && super.canDisconnectDuringLaunch;
  @override
  bool get runtimeVerificationPending => unknown;
  @override
  bool get runtimeOwnedByAnotherUser => otherSession;
  @override
  bool get requiresExplicitDisconnect =>
      retained ||
      vpnStatus == VpnStatus.connected ||
      vpnStatus == VpnStatus.blocked;
  @override
  bool get canDisconnectVpn =>
      canCancelConnection ||
      (!isConnectionBusy &&
          !otherSession &&
          (requiresExplicitDisconnect || unknown));

  @override
  Future<void> disconnectVpn() async {
    stopRequests++;
  }

  @override
  Future<void> quickConnect() async {
    connectRequests++;
    onConnect?.call();
  }

  @override
  Future<void> retryRuntimeVerification({bool automatic = false}) async {
    retryRequests++;
  }

  @override
  Future<void> retryConnection() async {
    connectionRetries++;
    onRetryConnection?.call();
  }

  @override
  Future<void> chooseAmneziaWgAlternative(VpnProtocolPreference value) async {
    protocolPreference = value;
    await retryConnection();
  }

  @override
  Future<void> retryAfterIdentityReset({bool replaceCurrentDevice = false}) =>
      retryConnection();

  @override
  Future<LocationChangePreparation> prepareLocationChange(
    Location target,
  ) async => LocationChangePreparation.confirmationRequired;
  @override
  Future<void> confirmPreparedLocationChange() => retryConnection();

  /// A failed connection, or a recovery between two attempts, whose kill
  /// switch still blocks traffic.
  void failUnderKillSwitch({DeviceEnrollmentIssueKind? issue}) {
    activeProtocol = null;
    vpnStatus = VpnStatus.blocked;
    errorMessage = _blockedFailure;
    if (issue != null) {
      deviceEnrollmentIssue = DeviceEnrollmentIssue(
        kind: issue,
        title: 'Synthetic title',
        message: _blockedFailure,
      );
    }
  }

  /// A connection, reconnection or renewal in progress.
  void runOperation(VpnStatus status, {required bool protectionArmed}) {
    busy = true;
    cancellable = true;
    commandRunning = true;
    retained = protectionArmed;
    vpnStatus = status;
  }

  void showUnknownState({required bool withNotice}) {
    unknown = true;
    vpnStatus = VpnStatus.error;
    errorMessage = withNotice ? _unknownMessage : null;
  }
}

const _blockedFailure =
    'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.';

final _primary = find.byKey(const ValueKey('connection-primary-action'));
final _retry = find.byKey(const ValueKey('connection-retry'));
final _forced = find.byKey(const ValueKey('connection-force-disconnect'));

Future<void> _pump(WidgetTester tester, _HeroController app) async {
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
}

Future<void> _dispose(WidgetTester tester, _HeroController app) async {
  expect(tester.takeException(), isNull);
  await tester.pumpWidget(const SizedBox.shrink());
  app.dispose();
}

String _primaryLabel(WidgetTester tester) => tester
    .widget<Text>(find.descendant(of: _primary, matching: find.byType(Text)))
    .data!;

IconData? _primaryIcon(WidgetTester tester) => tester
    .widget<Icon>(find.descendant(of: _primary, matching: find.byType(Icon)))
    .icon;

bool _primaryEnabled(WidgetTester tester) =>
    tester.widget<FilledButton>(_primary).onPressed != null;

void main() {
  void window(WidgetTester tester, Size size) {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = size;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
  }

  testWidgets('AUDIT8516-137 une connexion prévue après un changement de '
      'serveur propose Annuler', (tester) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..planned = true
      ..vpnStatus = VpnStatus.disconnected;
    await _pump(tester, app);

    expect(_primaryLabel(tester), 'Annuler');
    expect(_primaryIcon(tester), Icons.close);
    expect(_primaryEnabled(tester), isTrue);
    expect(_forced, findsNothing);
    await tester.tap(_primary);
    await tester.pumpAndSettle();
    expect(app.stopRequests, 1);
    expect(app.connectRequests, 0);
    await _dispose(tester, app);
  });

  for (final size in const [Size(1080, 640), Size(480, 720)]) {
    testWidgets('AUDIT8516-139 sous « Trafic bloqué », Réessayer relance la '
        'connexion sans lever le blocage (${size.width.round()} px)', (
      tester,
    ) async {
      window(tester, size);
      final app = _HeroController()..failUnderKillSwitch();
      expect(app.canRetryConnection, isTrue);
      await _pump(tester, app);

      expect(_primaryLabel(tester), 'Déconnecter');
      expect(_retry, findsOneWidget);
      expect(
        find.descendant(of: _retry, matching: find.text('Réessayer')),
        findsOneWidget,
      );
      await tester.ensureVisible(_retry);
      await tester.tap(_retry);
      await tester.pumpAndSettle();
      expect(app.connectionRetries, 1);
      expect(app.stopRequests, 0);
      expect(app.connectRequests, 0);

      // Not the second press of a double click.
      await tester.pump(const Duration(milliseconds: 600));
      await tester.ensureVisible(_primary);
      await tester.tap(_primary);
      await tester.pumpAndSettle();
      expect(app.stopRequests, 1);
      expect(app.connectionRetries, 1);
      await _dispose(tester, app);
    });
  }

  testWidgets('AUDIT8516-139 Réessayer disparaît quand la nouvelle tentative '
      'n’est pas possible', (tester) async {
    for (final arrange in <void Function(_HeroController app)>[
      // The attempt itself runs: Disconnect stops it.
      (app) => app.runOperation(VpnStatus.preparing, protectionArmed: true),
      (app) => app.otherSession = true,
      (app) => app.stopping = true,
      (app) => app.simulateMigration(),
      // Not blocked: a partial or unknown protection, or a tunnel.
      (app) => app
        ..vpnStatus = VpnStatus.error
        ..retained = true,
      (app) => app.vpnStatus = VpnStatus.connected,
    ]) {
      window(tester, const Size(1080, 640));
      final app = _HeroController()..failUnderKillSwitch();
      arrange(app);
      await _pump(tester, app);
      expect(_retry, findsNothing);
      await _dispose(tester, app);
    }
  });

  for (final (kind, offered, label) in const [
    // These cards already offer the same retry.
    (DeviceEnrollmentIssueKind.unknown, false, 'Réessayer'),
    (DeviceEnrollmentIssueKind.rateLimited, false, 'Réessayer'),
    (DeviceEnrollmentIssueKind.openVpnOperationPending, false, 'Réessayer'),
    // It adds this PC to the account again, which only the card says.
    (DeviceEnrollmentIssueKind.deviceRemoved, false, 'Ajouter ce PC'),
    // Only a new identity can solve this one.
    (
      DeviceEnrollmentIssueKind.deviceIdentityRevoked,
      false,
      'Créer une nouvelle identité',
    ),
    // Only the renewal prepares another key beside the lost one.
    (
      DeviceEnrollmentIssueKind.openVpnIdentityUnreadable,
      false,
      'Renouveler le profil',
    ),
    // Once a device is removed, or another server chosen, the connection is
    // tried again.
    (DeviceEnrollmentIssueKind.deviceLimit, true, 'Gérer mes appareils'),
    (DeviceEnrollmentIssueKind.serverFull, true, 'Choisir un emplacement'),
  ]) {
    testWidgets('AUDIT8516-139 Réessayer n’est proposé que s’il est utile, '
        'et une seule fois (${kind.name})', (tester) async {
      window(tester, const Size(1080, 640));
      // The renewal is offered for a known device only.
      final app = _HeroController()
        ..currentDeviceId = 'synthetic-device'
        ..failUnderKillSwitch(issue: kind);
      await _pump(tester, app);
      expect(find.text(label), findsWidgets);
      expect(_retry, offered ? findsOneWidget : findsNothing);
      await _dispose(tester, app);
    });
  }

  for (final status in [VpnStatus.preparing, VpnStatus.connecting]) {
    testWidgets('an operation running under the kill switch offers an '
        'enabled Disconnect (${status.name})', (tester) async {
      window(tester, const Size(1080, 640));
      final app = _HeroController()
        ..runOperation(status, protectionArmed: true);
      await _pump(tester, app);

      expect(
        find.text(
          status == VpnStatus.preparing
              ? 'Préparation de la connexion'
              : 'Connexion en cours',
        ),
        findsOneWidget,
      );
      expect(_primaryLabel(tester), 'Déconnecter');
      expect(_primaryIcon(tester), Icons.lock_open_outlined);
      expect(_primaryEnabled(tester), isTrue);
      expect(_forced, findsNothing);

      await tester.tap(_primary);
      await tester.pump();
      expect(app.stopRequests, 1);
      expect(app.connectRequests, 0);
      await _dispose(tester, app);
    });
  }

  testWidgets('before anything is armed the same button says Cancel', (
    tester,
  ) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..activeProtocol = null
      ..runOperation(VpnStatus.preparing, protectionArmed: false);
    await _pump(tester, app);

    expect(find.text('Préparation de la connexion'), findsOneWidget);
    expect(_primaryLabel(tester), 'Annuler');
    expect(_primaryIcon(tester), Icons.close);
    expect(_primaryEnabled(tester), isTrue);

    await tester.tap(_primary);
    await tester.pump();
    expect(app.stopRequests, 1);
    expect(app.connectRequests, 0);
    await _dispose(tester, app);
  });

  /// The connection starts at once, as with the real controller.
  _HeroController startsAtOnce(
    WidgetTester tester, {
    required bool protectionArmed,
  }) {
    window(tester, const Size(1080, 640));
    final app = _HeroController()..activeProtocol = null;
    app.onConnect = () {
      app
        ..errorMessage = null
        ..runOperation(VpnStatus.preparing, protectionArmed: protectionArmed)
        ..selectSection(AppSection.connection);
    };
    return app;
  }

  for (final (name, protectionArmed, failedBefore) in [
    ('', false, false),
    (' under the kill switch', true, false),
    // The notice of the last failure goes away and the button moves.
    (' after a failure', false, true),
  ]) {
    testWidgets('AUDIT8516-210 a double click starts the connection and does '
        'not cancel it$name', (tester) async {
      final app = startsAtOnce(tester, protectionArmed: protectionArmed);
      if (failedBefore) app.errorMessage = 'La connexion VPN a échoué.';
      await _pump(tester, app);
      await tester.tap(_primary);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 150));
      expect(app.connectRequests, 1);
      expect(
        _primaryLabel(tester),
        protectionArmed ? 'Déconnecter' : 'Annuler',
      );
      expect(_primaryEnabled(tester), isTrue);
      await tester.tap(_primary);
      await tester.pump(const Duration(milliseconds: 150));
      expect(app.stopRequests, 0);

      // A moment later the same button stops it.
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(_primary);
      await tester.pump();
      expect(app.stopRequests, 1);
      expect(app.connectRequests, 1);
      await _dispose(tester, app);
    });
  }

  for (final key in [
    LogicalKeyboardKey.enter,
    LogicalKeyboardKey.numpadEnter,
    LogicalKeyboardKey.space,
  ]) {
    testWidgets('AUDIT8516-210 holding ${key.debugName} starts the connection '
        'and does not cancel it', (tester) async {
      final app = startsAtOnce(tester, protectionArmed: false);
      await _pump(tester, app);
      Focus.of(
        tester.element(
          find.descendant(of: _primary, matching: find.byType(Text)),
        ),
      ).requestFocus();
      await tester.pump();
      await tester.sendKeyDownEvent(key);
      for (var i = 0; i < 40; i++) {
        await tester.pump(const Duration(milliseconds: 33));
        await tester.sendKeyRepeatEvent(key);
      }
      await tester.sendKeyUpEvent(key);
      await tester.pump();
      expect(app.connectRequests, 1);
      expect(app.stopRequests, 0);

      await tester.sendKeyEvent(key);
      await tester.pump();
      expect(app.stopRequests, 1);
      await _dispose(tester, app);
    });
  }

  for (final (name, size) in const [
    ('side by side', Size(1080, 640)),
    ('stacked', Size(480, 720)),
  ]) {
    testWidgets('AUDIT8516-139 210 a double click on Retry does not lift the '
        'block ($name)', (tester) async {
      window(tester, size);
      final app = _HeroController()..failUnderKillSwitch();
      app.onRetryConnection = () {
        app
          ..errorMessage = null
          ..runOperation(VpnStatus.preparing, protectionArmed: true)
          ..selectSection(AppSection.connection);
      };
      await _pump(tester, app);
      await tester.ensureVisible(_retry);
      await tester.pumpAndSettle();
      await tester.tap(_retry);
      await tester.pump();
      expect(app.connectionRetries, 1);
      expect(_retry, findsNothing);
      expect(_primaryLabel(tester), 'Déconnecter');
      // Wherever the second press falls, Disconnect included.
      await tester.pump(const Duration(milliseconds: 150));
      await tester.ensureVisible(_primary);
      await tester.tap(_primary);
      await tester.pump(const Duration(milliseconds: 150));
      expect(app.stopRequests, 0);

      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(_primary);
      await tester.pump();
      expect(app.stopRequests, 1);
      expect(app.connectionRetries, 1);
      await _dispose(tester, app);
    });
  }

  Future<void> focusOn(WidgetTester tester, Finder label) async {
    bool focused() => Focus.of(tester.element(label)).hasPrimaryFocus;
    for (var press = 0; press < 40 && !focused(); press++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
    }
    expect(focused(), isTrue);
  }

  for (final narrow in [false, true]) {
    testWidgets('AUDIT8516-412 an automatic attempt that takes Retry away does '
        'not give its focus to Disconnect (${narrow ? 480 : 1080} px)', (
      tester,
    ) async {
      window(tester, narrow ? const Size(480, 720) : const Size(1080, 640));
      final app = _HeroController()..failUnderKillSwitch();
      await _pump(tester, app);
      await focusOn(
        tester,
        find.descendant(of: _retry, matching: find.byType(Text)),
      );
      app
        ..errorMessage = null
        ..runOperation(VpnStatus.preparing, protectionArmed: true)
        ..selectSection(AppSection.connection);
      await tester.pump();
      expect(_retry, findsNothing);
      expect(_primaryLabel(tester), 'Déconnecter');
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump(const Duration(seconds: 1));
      app
        ..busy = app.cancellable = app.commandRunning = app.retained = false
        ..failUnderKillSwitch()
        ..selectSection(AppSection.connection);
      await tester.pump();
      expect(_retry, findsOneWidget);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pump(const Duration(seconds: 1));
      expect(app.stopRequests, 0);
      expect(app.section, AppSection.connection);
      // Tab goes on from there.
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
      expect(
        Focus.of(
          tester.element(
            find.descendant(of: _primary, matching: find.byType(Text)),
          ),
        ).hasPrimaryFocus,
        isTrue,
      );
      await _dispose(tester, app);
    });
  }

  // What shows each button that can be beside the main one.
  final beside = <String, (Finder, void Function(_HeroController app))>{
    'Cancel': (
      find.byKey(const ValueKey('connection-cancel-automatic')),
      (app) => app
        ..recovering = true
        ..vpnStatus = VpnStatus.error,
    ),
    'Disconnect': (_forced, (app) => app.showUnknownState(withNotice: false)),
    'Retry': (_retry, (app) => app.failUnderKillSwitch()),
  };
  for (final narrow in [false, true]) {
    for (final MapEntry(key: name, value: (button, arrange))
        in beside.entries) {
      for (final next in ['nothing', ...beside.keys]) {
        if (next == name) continue;
        testWidgets('AUDIT8516-414 $name that goes away for $next gives its '
            'focus to no other button (${narrow ? 480 : 1080} px)', (
          tester,
        ) async {
          window(tester, narrow ? const Size(480, 720) : const Size(1080, 640));
          final app = _HeroController()..activeProtocol = null;
          arrange(app);
          await _pump(tester, app);
          await focusOn(
            tester,
            find.descendant(of: button, matching: find.byType(Text)),
          );
          app
            ..recovering = app.unknown = false
            ..errorMessage = null
            ..vpnStatus = VpnStatus.disconnected;
          beside[next]?.$2(app);
          app.selectSection(AppSection.connection);
          await tester.pump();
          expect(button, findsNothing);
          for (final wait in [100, 1000]) {
            await tester.sendKeyEvent(LogicalKeyboardKey.enter);
            await tester.pump(Duration(milliseconds: wait));
          }
          expect(app.stopRequests, 0);
          expect(app.connectRequests, 0);
          expect(app.connectionRetries, 0);
          expect(app.retryRequests, 0);
          expect(app.section, AppSection.connection);
          // Tab goes on from there.
          await tester.sendKeyEvent(LogicalKeyboardKey.tab);
          await tester.pump();
          expect(
            Focus.of(
              tester.element(
                find.descendant(of: _primary, matching: find.byType(Text)),
              ),
            ).hasPrimaryFocus,
            isTrue,
          );
          await _dispose(tester, app);
        });
      }
    }
  }

  final chooseLocation = find.byKey(
    const ValueKey('connection-location-action'),
  );
  for (final (dialog, opener, choice, arrange)
      in <(String, String, String, void Function(_HeroController app))>[
        (
          'another protocol',
          'Protocole VPN',
          'OpenVPN',
          (app) => app
            ..blockedAmneziaWg = true
            ..openVpnRuntimeAvailable = true
            ..failUnderKillSwitch(),
        ),
        (
          'an unavailable server',
          'Voir les options',
          'Réessayer',
          (app) => app.failUnderKillSwitch(
            issue: DeviceEnrollmentIssueKind.nodeUnavailable,
          ),
        ),
        (
          'a new identity',
          'Créer une nouvelle identité',
          'Continuer',
          (app) => app.failUnderKillSwitch(
            issue: DeviceEnrollmentIssueKind.deviceIdentityRevoked,
          ),
        ),
        (
          'another server',
          'Allemagne',
          'Connecter',
          (app) => app
            ..failUnderKillSwitch()
            ..section = AppSection.locations,
        ),
      ]) {
    for (final size in const [
      Size(1280, 800),
      Size(1080, 640),
      Size(480, 720),
    ]) {
      for (final under in ['Disconnect', 'the choice of a server']) {
        testWidgets('AUDIT8516-415 a double click on the choice of $dialog '
            'starts the connection and does nothing to $under '
            '(${size.width.round()} px)', (tester) async {
          window(tester, size);
          final app = _HeroController()
            ..activeProtocol = null
            ..locations = const [
              Location(
                id: 'de-1',
                city: 'Frankfurt',
                countryCode: 'DE',
                displayName: 'Frankfurt 1',
                supportedProtocols: {
                  VpnProtocol.wireGuard,
                  VpnProtocol.openVpn,
                },
              ),
            ];
          app.selectedLocation = app.locations.first;
          arrange(app);
          app.onRetryConnection = () {
            app
              ..errorMessage = null
              ..deviceEnrollmentIssue = null
              ..runOperation(VpnStatus.preparing, protectionArmed: true)
              ..selectSection(AppSection.connection);
          };
          await _pump(tester, app);
          final open = find.text(opener).last;
          await tester.ensureVisible(open);
          await tester.pumpAndSettle();
          await tester.tap(open);
          await tester.pumpAndSettle();
          final start = find.text(choice).last;
          await tester.ensureVisible(start);
          await tester.pump(const Duration(seconds: 1));
          await tester.tap(start);
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 200));
          expect(app.connectionRetries, 1);
          expect(app.section, AppSection.connection);
          expect(_primaryLabel(tester), 'Déconnecter');
          // Wherever the second press falls.
          final second = under == 'Disconnect' ? _primary : chooseLocation;
          await tester.ensureVisible(second);
          await tester.tap(second);
          await tester.pump(const Duration(milliseconds: 150));
          expect(app.stopRequests, 0);
          expect(app.connectRequests, 0);
          expect(app.connectionRetries, 1);
          expect(app.section, AppSection.connection);

          // A moment later the page answers again.
          await tester.pump(const Duration(milliseconds: 400));
          await tester.tap(second);
          await tester.pumpAndSettle();
          if (under == 'Disconnect') {
            expect(app.stopRequests, 1);
          } else {
            expect(app.section, AppSection.locations);
          }
          await _dispose(tester, app);
        });
      }
    }
  }

  for (final size in const [Size(1280, 800), Size(1080, 640), Size(480, 720)]) {
    for (final killSwitch in [true, false]) {
      for (final keyboard in [true, false]) {
        for (final outcome in ['running', 'refused', 'failed']) {
          testWidgets('AUDIT8516-413 a double press on the Retry of a refusal '
              'only retries (${size.width.round()} px, '
              '${keyboard ? 'keyboard' : 'mouse'}, attempt $outcome, kill '
              'switch ${killSwitch ? 'on' : 'off'})', (tester) async {
            window(tester, size);
            final app = _HeroController()
              ..failUnderKillSwitch(
                issue: DeviceEnrollmentIssueKind.rateLimited,
              );
            if (!killSwitch) app.vpnStatus = VpnStatus.error;
            app.onRetryConnection = () {
              app
                ..errorMessage = null
                ..deviceEnrollmentIssue = null;
              switch (outcome) {
                case 'running':
                  app.runOperation(
                    VpnStatus.preparing,
                    protectionArmed: killSwitch,
                  );
                case 'refused':
                  app.failUnderKillSwitch(
                    issue: DeviceEnrollmentIssueKind.serverFull,
                  );
                case 'failed':
                  app.errorMessage = 'La connexion VPN a échoué.';
              }
              app.selectSection(AppSection.connection);
            };
            await _pump(tester, app);
            final label = find.text('Réessayer');
            expect(label, findsOneWidget);
            await tester.ensureVisible(label);
            await tester.pumpAndSettle();
            final place = tester.getCenter(label);
            if (keyboard) await focusOn(tester, label);
            Future<void> press() => keyboard
                ? tester.sendKeyEvent(LogicalKeyboardKey.enter)
                : tester.tapAt(place);
            await press();
            await tester.pump(const Duration(milliseconds: 150));
            expect(app.connectionRetries, 1);
            await press();
            await tester.pump(const Duration(milliseconds: 150));
            expect(app.section, AppSection.connection);
            expect(app.connectionRetries, 1);
            expect(app.connectRequests, 0);
            expect(app.stopRequests, 0);

            // A moment later the page answers again.
            await tester.pump(const Duration(milliseconds: 400));
            final choose = find.byKey(
              const ValueKey('connection-location-action'),
            );
            await tester.ensureVisible(choose);
            await tester.pumpAndSettle();
            await tester.tap(choose);
            await tester.pumpAndSettle();
            expect(app.section, AppSection.locations);
            await _dispose(tester, app);
          });
        }
      }
    }
  }

  testWidgets('AUDIT8516-210 a Disconnect is never held back', (tester) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()..vpnStatus = VpnStatus.blocked;
    await _pump(tester, app);
    await tester.tap(_primary);
    await tester.pump();
    expect(app.stopRequests, 1);
    // The stop failed, and an automatic attempt started meanwhile.
    app
      ..runOperation(VpnStatus.preparing, protectionArmed: true)
      ..selectSection(AppSection.connection);
    await tester.pump(const Duration(milliseconds: 100));
    await tester.tap(_primary);
    await tester.pump();
    expect(app.stopRequests, 2);
    await _dispose(tester, app);
  });

  testWidgets('a location change that begins by disconnecting offers '
      'Disconnect, never Cancel nor a connection', (tester) async {
    window(tester, const Size(1080, 640));
    // Nothing is retained (kill switch off) while the old tunnel stops.
    final app = _HeroController()
      ..activeProtocol = null
      ..runOperation(VpnStatus.disconnecting, protectionArmed: false);
    await _pump(tester, app);

    expect(find.text('Déconnexion en cours'), findsOneWidget);
    expect(_primaryLabel(tester), 'Déconnecter');
    expect(_primaryIcon(tester), Icons.lock_open_outlined);
    expect(_primaryEnabled(tester), isTrue);
    await tester.tap(_primary);
    await tester.pump();
    expect(app.stopRequests, 1);
    expect(app.connectRequests, 0);
    await _dispose(tester, app);
  });

  testWidgets('the progress notice keeps its text and the stop stays '
      'available beside it', (tester) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..runOperation(VpnStatus.blocked, protectionArmed: true)
      ..errorMessage =
          'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
    await _pump(tester, app);

    expect(find.text(_progressNotice), findsOneWidget);
    expect(find.text('Trafic bloqué'), findsOneWidget);
    expect(_primaryLabel(tester), 'Déconnecter');
    expect(_primaryEnabled(tester), isTrue);
    await tester.tap(_primary);
    await tester.pump();
    expect(app.stopRequests, 1);
    await _dispose(tester, app);
  });

  testWidgets('while the stop runs the page says Disconnecting and the '
      'button is off', (tester) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..stopping = true
      ..retained = true
      ..vpnStatus = VpnStatus.disconnecting;
    await _pump(tester, app);

    expect(find.text('Déconnexion en cours'), findsOneWidget);
    expect(
      find.text('Nous arrêtons le tunnel VPN en toute sécurité.'),
      findsOneWidget,
    );
    expect(_primaryLabel(tester), 'Déconnecter');
    expect(_primaryEnabled(tester), isFalse);
    await tester.tap(_primary, warnIfMissed: false);
    await tester.pump();
    expect(app.stopRequests, 0);
    expect(app.connectRequests, 0);
    await _dispose(tester, app);
  });

  testWidgets('a command that only disconnects keeps the button off', (
    tester,
  ) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..busy = true
      ..commandRunning = true
      ..retained = true
      ..vpnStatus = VpnStatus.disconnecting;
    await _pump(tester, app);
    expect(_primaryLabel(tester), 'Déconnecter');
    expect(_primaryEnabled(tester), isFalse);
    await _dispose(tester, app);
  });

  for (final withNotice in [true, false]) {
    testWidgets('the unknown state shows Retry and a separate Disconnect '
        '(${withNotice ? 'with' : 'without'} its notice)', (tester) async {
      window(tester, const Size(1080, 640));
      final app = _HeroController()..showUnknownState(withNotice: withNotice);
      await _pump(tester, app);

      expect(find.text('État VPN inconnu'), findsOneWidget);
      expect(_primaryLabel(tester), 'Réessayer');
      expect(_primaryEnabled(tester), isTrue);
      expect(
        find.descendant(of: _forced, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      // Both fit the panel, the stop under or beside the retry.
      final panel = tester.getRect(
        find.byKey(const ValueKey('connection-control-panel')),
      );
      for (final button in [_primary, _forced]) {
        expect(button.hitTestable(), findsOneWidget);
        final rect = tester.getRect(button);
        expect(rect.left, greaterThanOrEqualTo(panel.left));
        expect(rect.right, lessThanOrEqualTo(panel.right));
        expect(rect.height, greaterThanOrEqualTo(48));
      }
      expect(
        tester.getRect(_primary).overlaps(tester.getRect(_forced)),
        isFalse,
      );

      // Retrying stays passive; only the second button stops.
      await tester.tap(_primary);
      await tester.pump();
      expect(app.retryRequests, 1);
      expect(app.stopRequests, 0);
      await tester.tap(_forced);
      await tester.pump();
      expect(app.stopRequests, 1);
      expect(app.connectRequests, 0);

      // While the passive verification runs, neither is offered.
      app
        ..busy = true
        ..selectSection(AppSection.connection);
      await tester.pump();
      expect(_forced, findsNothing);
      expect(_primaryEnabled(tester), isFalse);
      await _dispose(tester, app);
    });
  }

  testWidgets('the extra Disconnect appears in no known state', (tester) async {
    window(tester, const Size(1080, 640));
    for (final status in VpnStatus.values) {
      final app = _HeroController()..vpnStatus = status;
      await _pump(tester, app);
      expect(_forced, findsNothing, reason: status.name);
      await _dispose(tester, app);
    }
  });

  testWidgets('the startup attempt shows its live state and an enabled '
      'Disconnect before the controller is initialized', (tester) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..isInitialized = false
      ..stateRead = false
      ..vpnStatus = VpnStatus.blocked;
    await _pump(tester, app);
    // Nothing runs yet: the state is still being read, nothing to act on.
    expect(find.text('Vérification de la protection…'), findsOneWidget);
    expect(_primaryEnabled(tester), isFalse);

    app
      ..runOperation(VpnStatus.preparing, protectionArmed: true)
      ..selectSection(AppSection.connection);
    await tester.pump();
    expect(find.text('Vérification de la protection…'), findsNothing);
    expect(find.text('Préparation de la connexion'), findsOneWidget);
    expect(_primaryLabel(tester), 'Déconnecter');
    expect(_primaryEnabled(tester), isTrue);
    await tester.tap(_primary);
    await tester.pump();
    expect(app.stopRequests, 1);

    // The stop that follows keeps the live state on screen too.
    app
      ..busy = false
      ..cancellable = false
      ..commandRunning = false
      ..stopping = true
      ..vpnStatus = VpnStatus.disconnecting
      ..selectSection(AppSection.connection);
    await tester.pump();
    expect(find.text('Déconnexion en cours'), findsOneWidget);
    expect(_primaryEnabled(tester), isFalse);
    await _dispose(tester, app);
  });

  testWidgets('a VPN owned by another Windows session offers no stop', (
    tester,
  ) async {
    window(tester, const Size(1080, 640));
    final app = _HeroController()
      ..runOperation(VpnStatus.preparing, protectionArmed: true)
      ..otherSession = true;
    await _pump(tester, app);
    expect(_primaryEnabled(tester), isFalse);
    await tester.tap(_primary, warnIfMissed: false);
    await tester.pump();
    expect(app.stopRequests, 0);

    // Nor does the unknown state under another session.
    app
      ..busy = false
      ..cancellable = false
      ..unknown = true
      ..selectSection(AppSection.connection);
    await tester.pump();
    expect(_forced, findsNothing);
    await _dispose(tester, app);
  });

  testWidgets('the stop controls fit narrow and wide windows at large text '
      'sizes', (tester) async {
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    final arrangements = <String, void Function(_HeroController)>{
      'cancel': (app) => app
        ..activeProtocol = null
        ..runOperation(VpnStatus.preparing, protectionArmed: false),
      'disconnect beside a notice': (app) => app
        ..runOperation(VpnStatus.blocked, protectionArmed: true)
        ..errorMessage = 'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.',
      'unknown with its notice': (app) =>
          app.showUnknownState(withNotice: true),
      'unknown without notice': (app) =>
          app.showUnknownState(withNotice: false),
    };
    for (final size in [
      const Size(640, 360),
      const Size(900, 700),
      const Size(1280, 720),
    ]) {
      tester.view.physicalSize = size;
      for (final scale in [1.0, 2.0]) {
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        for (final language in [
          AppLanguage.french,
          AppLanguage.english,
          AppLanguage.german,
          AppLanguage.russian,
          AppLanguage.arabic,
          AppLanguage.japanese,
          AppLanguage.tamil,
          AppLanguage.finnish,
        ]) {
          for (final entry in arrangements.entries) {
            final reason = '$size / $scale / $language / ${entry.key}';
            final app = _HeroController()..language = language;
            entry.value(app);
            await tester.pumpWidget(FuzeVpnApp(controller: app));
            await tester.pump();
            expect(tester.takeException(), isNull, reason: reason);
            final buttons = [
              _primary,
              if (entry.key.startsWith('unknown')) _forced,
            ];
            for (final button in buttons) {
              expect(button, findsOneWidget, reason: reason);
              await tester.ensureVisible(button);
              await tester.pump();
              final rect = tester.getRect(button);
              expect(rect.left, greaterThanOrEqualTo(0), reason: reason);
              expect(rect.right, lessThanOrEqualTo(size.width), reason: reason);
              expect(rect.height, greaterThanOrEqualTo(48), reason: reason);
            }
            if (buttons.length == 2) {
              expect(
                tester.getRect(_primary).overlaps(tester.getRect(_forced)),
                isFalse,
                reason: reason,
              );
            }
            expect(tester.takeException(), isNull, reason: reason);
            await tester.pumpWidget(const SizedBox.shrink());
            app.dispose();
          }
        }
      }
    }
  });
}
