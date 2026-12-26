// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/windows_update_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/l10n/generated_catalogs.dart';
import 'package:fuzevpn_windows/main.dart';
import 'package:fuzevpn_windows/windows_update_panel.dart';

import 'support/audit_fixtures.dart';

final release = WindowsUpdateRelease(
  version: WindowsUpdateVersion.parse('0.2.0'),
  downloadUrl: Uri.https('downloads.example.invalid', '/FuzeVPN-Setup.exe'),
  sha256: List.filled(64, 'a').join(),
  releaseNotes: 'Correction de stabilité.',
);
final portableRelease = WindowsUpdateRelease(
  version: release.version,
  downloadUrl: Uri.https('downloads.example.invalid', '/FuzeVPN-portable.zip'),
  sha256: release.sha256,
  releaseNotes: release.releaseNotes,
  package: WindowsUpdatePackage.portable,
);

Widget localizedHost(Widget child) => MaterialApp(
  locale: const Locale('fr'),
  supportedLocales: AppStrings.supportedLocales,
  localizationsDelegates: const [
    AppLocalizations.delegate,
    GlobalMaterialLocalizations.delegate,
    GlobalWidgetsLocalizations.delegate,
    GlobalCupertinoLocalizations.delegate,
  ],
  home: Scaffold(body: child),
);

class UpdateApi extends ApiClient {
  WindowsUpdateRelease? candidate = release;
  int checks = 0;
  bool offline = false;
  Object? failure;
  @override
  Future<WindowsUpdateRelease?> latestWindowsUpdate({
    String arch = 'x64',
    String channel = 'stable',
    WindowsUpdatePackage package = WindowsUpdatePackage.installer,
    bool revalidate = false,
  }) async {
    checks++;
    if (offline) throw const SocketException('Simulated offline');
    if (failure case final failure?) throw failure;
    return candidate;
  }
}

class TestBuildUpdates extends WindowsUpdateController {
  @override
  WindowsUpdateStatus get status => WindowsUpdateStatus.disabledForTesting;
}

class UpdateBridge extends WindowsUpdateBridge {
  int installs = 0;
  int preparations = 0;
  WindowsInstallationMode installationMode = WindowsInstallationMode.installed;
  Completer<void>? installGate;
  bool cancelInstallation = false;
  final helperExit = Completer<void>();
  final helperWaits = <bool>[];
  Object? prepareFailure;
  Object? installFailure;
  @override
  Future<WindowsUpdateEnvironment> getEnvironment() async =>
      WindowsUpdateEnvironment(
        version: WindowsUpdateVersion.parse('0.1.0'),
        windowsBuild: 22631,
        arch: 'x64',
        installationMode: installationMode,
      );
  @override
  Future<String> prepareUpdate(WindowsUpdateRelease release) async {
    preparations++;
    final failure = prepareFailure;
    if (failure != null) throw failure;
    return 'opaque-token';
  }

  @override
  Future<void> discardUpdate(String token) async {}
  @override
  Future<void> installUpdate(String token) async {
    installs++;
    await installGate?.future;
    if (cancelInstallation) throw PlatformException(code: 'update_cancelled');
    if (installFailure case final failure?) throw failure;
  }

  @override
  Future<void> waitForPortableExit({required bool cancel}) {
    helperWaits.add(cancel);
    return helperExit.future;
  }
}

class UpdateStore extends ProbeStore {
  bool reconnects = true;
  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: reconnects,
  );
}

/// The reply of the native channel when the service file is missing, or not.
class _MissingServiceBridge extends UpdateBridge {
  _MissingServiceBridge(this.serviceFileMissing);
  final bool? serviceFileMissing;
  @override
  Future<WindowsUpdateEnvironment> getEnvironment() async =>
      WindowsUpdateEnvironment.fromMap({
        'version': '0.1.0',
        'windows_build': 22631,
        'arch': 'x64',
        'installation_mode': 'unavailable',
        'service_file_missing': ?serviceFileMissing,
      });
}

class UpdateWindow extends ProbeWindow {
  int quits = 0;
  bool refuseQuit = false;
  @override
  Future<void> quit() async {
    quits++;
    if (refuseQuit) throw PlatformException(code: 'quit_failed');
  }
}

class UpdateWireGuard extends ProbeWireGuard {
  Completer<void>? disconnectGate;
  bool cleanupFails = false;
  // Windows refuses to read the tunnel and protection states.
  bool stateUnreadable = false;
  Completer<void>? stateGate;
  @override
  Future<void> disconnect() async {
    await disconnectGate?.future;
    if (cleanupFails) throw StateError('Simulated cleanup failure');
    await super.disconnect();
  }

  @override
  Future<bool> isConnected() async {
    await stateGate?.future;
    if (stateUnreadable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (stateUnreadable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isNetworkProtectionActive();
  }
}

class Fixture {
  Fixture() {
    updates = WindowsUpdateController(api: api, bridge: bridge);
    app =
        AppController(
            api: ProbeApi(),
            store: store,
            window: window,
            wireguard: wg,
            openVpn: ProbeOpenVpn(),
            updates: updates,
          )
          ..isInitialized = true
          ..profile = account
          ..vpnStatus = VpnStatus.connected
          ..activeProtocol = VpnProtocol.wireGuard;
    wg.connected = true;
    wg.protectionActive = true;
  }
  final api = UpdateApi();
  final store = UpdateStore();
  final bridge = UpdateBridge();
  final wg = UpdateWireGuard();
  final window = UpdateWindow();
  late final WindowsUpdateController updates;
  late final AppController app;
  Future<void> prepare() async {
    await updates.checkForUpdates();
    await updates.prepareUpdate();
    expect(updates.status, WindowsUpdateStatus.ready);
  }

  void dispose() {
    app.dispose();
    api.close();
  }
}

const _busyText = 'Terminez l’opération VPN en cours avant de mettre à jour.';
const _unknownStateText =
    'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.';
const _otherSessionText =
    'Le VPN est utilisé par une autre session Windows. Fermez-le depuis cette session pour continuer.';
const _blockedText =
    'Le kill switch bloque Internet. Reconnectez ou déconnectez le VPN, puis réessayez.';

/// Opens the real settings page on its updates panel. [FuzeVpnApp] runs the
/// startup of the controller, which reads the native state.
Future<void> openUpdates(
  WidgetTester tester,
  Fixture f, {
  bool download = true,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1280, 900);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(FuzeVpnApp(controller: f.app));
  await tester.pumpAndSettle();
  await (download ? f.prepare() : f.updates.checkForUpdates());
  f.app.selectSection(AppSection.settings);
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const ValueKey('settings-category-updates')));
  await tester.pumpAndSettle();
  expect(find.byType(WindowsUpdatePanel), findsOneWidget);
}

Future<void> closeUpdates(WidgetTester tester, Fixture f) async {
  await tester.pumpWidget(const SizedBox.shrink());
  f.dispose();
}

Finder _installButton() =>
    find.widgetWithText(FilledButton, 'Installer maintenant');

Finder _downloadButton() =>
    find.widgetWithText(FilledButton, 'Télécharger la mise à jour');

void main() {
  // The service lets the application reach only the known API addresses under
  // the kill switch (AddUiPermits): the check passes, a download never does.
  testWidgets('AUDIT8516-245 an update names the kill switch that blocks its '
      'download', (tester) async {
    final f = Fixture();
    // The tunnel is gone, the kill switch stays and nothing reconnects.
    f.store.reconnects = false;
    f.app
      ..vpnStatus = VpnStatus.disconnected
      ..activeProtocol = null;
    f.wg.connected = false;
    await openUpdates(tester, f, download: false);
    expect(f.app.vpnStatus, VpnStatus.blocked);
    expect(f.updates.status, WindowsUpdateStatus.available);
    expect(tester.widget<FilledButton>(_downloadButton()).onPressed, isNull);
    expect(find.text(_blockedText), findsOneWidget);

    // A download or a check already running when the block started.
    for (final (code, text) in [
      (
        'update_download_network_error',
        'Le téléchargement a été interrompu par une erreur réseau.',
      ),
      (
        'update_download_timeout',
        'Le délai de téléchargement a été dépassé. Réessayez.',
      ),
    ]) {
      f.bridge.prepareFailure = PlatformException(
        code: code,
        details: {'stage': 'download_send'},
      );
      await f.updates.prepareUpdate();
      await tester.pumpAndSettle();
      expect(f.updates.error?.code, code);
      expect(find.text(text), findsNothing);
      expect(find.text(_blockedText), findsOneWidget, reason: code);
      expect(find.textContaining(code), findsOneWidget);
    }
    f.api.failure = const SocketException('synthetic');
    await f.updates.checkForUpdates();
    await tester.pumpAndSettle();
    expect(f.updates.error?.code, 'update_network_failed');
    expect(find.textContaining('Vérifiez votre connexion'), findsNothing);
    expect(find.text(_blockedText), findsOneWidget);

    // A failure that the block does not explain keeps its own text.
    f.api.failure = null;
    f.bridge.prepareFailure = PlatformException(
      code: 'update_hash_mismatch',
      details: {'stage': 'package_hash'},
    );
    await f.updates.prepareUpdate();
    await tester.pumpAndSettle();
    expect(
      find.text('Le SHA-256 du fichier reçu diffère de celui annoncé.'),
      findsOneWidget,
    );
    expect(tester.widget<FilledButton>(_downloadButton()).onPressed, isNull);

    // Disconnecting releases the block: the update downloads.
    f.bridge.prepareFailure = null;
    await f.app.disconnectVpn();
    await tester.pumpAndSettle();
    expect(f.app.vpnStatus, VpnStatus.disconnected);
    expect(find.text(_blockedText), findsNothing);
    await tester.ensureVisible(_downloadButton());
    await tester.tap(_downloadButton());
    await tester.pumpAndSettle();
    expect(f.updates.status, WindowsUpdateStatus.ready);
    await closeUpdates(tester, f);
  });

  testWidgets('AUDIT8516-245 a network failure without a block keeps its own '
      'text', (tester) async {
    final f = Fixture();
    await openUpdates(tester, f, download: false);
    expect(f.app.vpnStatus, VpnStatus.connected);
    expect(find.text(_blockedText), findsNothing);
    f.bridge.prepareFailure = PlatformException(
      code: 'update_download_network_error',
      details: {'stage': 'download_send'},
    );
    await tester.tap(_downloadButton());
    await tester.pumpAndSettle();
    expect(
      find.text('Le téléchargement a été interrompu par une erreur réseau.'),
      findsOneWidget,
    );
    expect(find.text(_blockedText), findsNothing);
    await closeUpdates(tester, f);
  });

  // CopyHelperForAttempt (portable_update.cpp): the previous helper is still
  // running, or its file is still held.
  testWidgets('AUDIT8516-246 a portable helper still in use is not a VPN '
      'operation', (tester) async {
    const running =
        'Une installation est déjà en cours. Réessayez une fois terminée.';
    final f = Fixture();
    f.bridge.installationMode = WindowsInstallationMode.portable;
    f.api.candidate = portableRelease;
    await openUpdates(tester, f);
    for (final (details, shown, hidden) in [
      ({'stage': 'portable_helper_copy'}, running, _busyText),
      (null, _busyText, running),
    ]) {
      f.bridge.installFailure = PlatformException(
        code: 'update_busy',
        details: details,
      );
      await f.app.installPreparedUpdate();
      await tester.pumpAndSettle();
      expect(f.updates.error?.code, 'update_busy');
      expect(find.text(shown), findsOneWidget);
      expect(find.text(hidden), findsNothing);
      await f.prepare();
    }
    await closeUpdates(tester, f);
  });

  testWidgets('AUDIT151-82 an update that waits for another Windows session '
      'names that session', (tester) async {
    final f = Fixture();
    f.wg.ownedByAnotherUser = true;
    await openUpdates(tester, f);

    expect(f.app.runtimeOwnedByAnotherUser, isTrue);
    expect(tester.widget<FilledButton>(_installButton()).onPressed, isNull);
    expect(find.text(_otherSessionText), findsOneWidget);
    expect(find.text(_busyText), findsNothing);

    // The session was taken while the confirmation was open.
    await f.app.installPreparedUpdate();
    await tester.pumpAndSettle();
    expect(f.bridge.installs, 0);
    expect(find.text(_otherSessionText), findsOneWidget);
    expect(find.text(_busyText), findsNothing);
    await closeUpdates(tester, f);
  });

  testWidgets('AUDIT8516-232 an update refused because the VPN state is '
      'unknown says so', (tester) async {
    final f = Fixture();
    f.wg
      ..connected = false
      ..protectionActive = false
      ..stateUnreadable = true;
    await openUpdates(tester, f);
    // Past the automatic verifications: nothing is running any more.
    await tester.pump(const Duration(seconds: 1));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(f.app.runtimeVerificationPending, isTrue);
    expect(f.app.isConnectionBusy, isFalse);

    await tester.tap(_installButton());
    await tester.pumpAndSettle();
    await tester.tap(_installButton().last);
    await tester.pumpAndSettle();

    expect(f.bridge.installs, 0);
    expect(f.window.quits, 0);
    expect(f.updates.error?.code, 'runtime_status_unavailable');
    expect(find.text(_unknownStateText), findsOneWidget);
    expect(find.text(_busyText), findsNothing);

    // The state is readable again: the same update installs.
    f.wg.stateUnreadable = false;
    await f.app.retryRuntimeVerification();
    await f.prepare();
    await f.app.installPreparedUpdate();
    await tester.pumpAndSettle();
    expect(f.bridge.installs, 1);
    await closeUpdates(tester, f);
  });

  testWidgets('AUDIT8516-233 a refused update stops being mentioned once the '
      'VPN operation is over', (tester) async {
    final f = Fixture();
    await openUpdates(tester, f);
    f.wg.disconnectGate = Completer<void>();
    // The operation starts while the confirmation is open.
    await tester.tap(_installButton());
    await tester.pumpAndSettle();
    final stopping = f.app.disconnectVpn();
    await tester.tap(_installButton().last);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(f.bridge.installs, 0);
    expect(find.text(_busyText), findsOneWidget);

    f.wg.disconnectGate!.complete();
    await stopping;
    await tester.pumpAndSettle();
    expect(find.text(_busyText), findsNothing);

    // A later failure shows its own reason and code.
    f.api.failure = const ApiException(
      statusCode: 503,
      errorCode: 'internal_error',
      observedHttpStatus: 503,
    );
    await f.updates.checkForUpdates();
    await tester.pumpAndSettle();
    expect(find.text('La recherche de mise à jour a échoué.'), findsOneWidget);
    expect(find.textContaining('update_request_failed'), findsOneWidget);
    await closeUpdates(tester, f);
  });

  test('AUDIT8516-233 an update confirmed during the periodic tunnel check '
      'waits for that check', () async {
    final f = Fixture();
    addTearDown(f.dispose);
    await f.prepare();
    f.wg.stateGate = Completer<void>();
    final checking = f.app.checkTunnelHealthNow();
    final installing = f.app.installPreparedUpdate();
    await Future<void>.delayed(Duration.zero);
    expect(f.bridge.installs, 0);
    f.wg.stateGate!.complete();
    await checking;
    await installing;
    expect(f.app.updateInstallationError, isNull);
    expect(f.updates.error, isNull);
    expect(f.bridge.installs, 1);
    expect(f.wg.connected, isFalse);
    expect(f.updates.status, WindowsUpdateStatus.launched);
  });

  for (final mode in [
    WindowsInstallationMode.installed,
    WindowsInstallationMode.portable,
  ]) {
    for (final retainedTunnel in [false, true]) {
      test(
        '${mode.name} update verifies native cleanup while UI is disconnected '
        '(retained tunnel: $retainedTunnel)',
        () async {
          final f = Fixture();
          addTearDown(f.dispose);
          f.bridge.installationMode = mode;
          if (mode == WindowsInstallationMode.portable) {
            f.api.candidate = portableRelease;
          }
          f.app
            ..vpnStatus = VpnStatus.disconnected
            ..activeProtocol = null;
          f.wg
            ..connected = retainedTunnel
            ..protectionActive = retainedTunnel;
          await f.prepare();

          await f.app.installPreparedUpdate();

          expect(f.updates.error, isNull);
          expect(f.bridge.installs, 1);
          expect(f.wg.connected, isFalse);
          expect(f.wg.protectionActive, isFalse);
          expect(f.app.vpnStatus, VpnStatus.disconnected);
          expect(f.window.quits, 1);
          expect(f.updates.status, WindowsUpdateStatus.launched);
          expect(
            f.bridge.helperWaits,
            mode == WindowsInstallationMode.portable ? [false] : isEmpty,
          );
        },
      );
    }

    test(
      '${mode.name} update cannot bypass failed cleanup from disconnected UI',
      () async {
        final f = Fixture();
        addTearDown(f.dispose);
        f.bridge.installationMode = mode;
        if (mode == WindowsInstallationMode.portable) {
          f.api.candidate = portableRelease;
        }
        f.app
          ..vpnStatus = VpnStatus.disconnected
          ..activeProtocol = null;
        f.wg.cleanupFails = true;
        await f.prepare();

        await f.app.installPreparedUpdate();

        expect(f.bridge.installs, 0);
        expect(f.window.quits, 0);
        expect(f.wg.connected, isTrue);
        expect(f.wg.protectionActive, isTrue);
        expect(f.updates.error?.code, 'update_vpn_cleanup_failed');
        expect(f.app.isInstallingUpdate, isFalse);
      },
    );
  }

  group('AUDIT151-89 la recherche de mise à jour', () {
    late UpdateApi api;
    late UpdateWireGuard wg;
    late AppController app;
    late DateTime clock;

    Future<void> start({bool offline = false}) async {
      clock = DateTime.utc(2026, 12, 23, 8);
      api = UpdateApi()
        ..candidate = null
        ..offline = offline;
      wg = UpdateWireGuard();
      app = AppController(
        api: ProbeApi(),
        store: ProbeStore(),
        window: UpdateWindow(),
        wireguard: wg,
        openVpn: ProbeOpenVpn(),
        updates: WindowsUpdateController(api: api, bridge: UpdateBridge()),
        now: () => clock,
      );
      await app.initialize();
    }

    Future<void> elapse(WidgetTester tester, Duration duration) async {
      for (var minutes = 0; minutes < duration.inMinutes; minutes += 10) {
        clock = clock.add(const Duration(minutes: 10));
        await tester.pump(const Duration(minutes: 10));
      }
      await tester.pump();
    }

    void stop() {
      app.dispose();
      api.close();
    }

    testWidgets('recommence toutes les 24 heures, jusqu’à une proposition', (
      tester,
    ) async {
      await start();
      await tester.pump();
      expect(api.checks, 1);
      expect(app.updates.status, WindowsUpdateStatus.noUpdate);
      await elapse(tester, const Duration(hours: 23));
      expect(api.checks, 1);
      api.candidate = release;
      await elapse(tester, const Duration(hours: 2));
      expect(api.checks, 2);
      expect(app.updates.status, WindowsUpdateStatus.available);

      // The offer shown stays: nothing replaces it, an error least of all.
      api.offline = true;
      await elapse(tester, const Duration(hours: 49));
      expect(api.checks, 2);
      expect(app.updates.status, WindowsUpdateStatus.available);
      stop();
    });

    testWidgets('recommence après un échec, signalé une seule fois', (
      tester,
    ) async {
      await start(offline: true);
      await tester.pump();
      expect(app.updates.status, WindowsUpdateStatus.error);
      final failures = <String>[];
      final stopObserving = DiagnosticLog.observe((area, event, code) {
        if (area == 'update' && event == 'failed') failures.add(code ?? '');
      });
      await elapse(tester, const Duration(minutes: 60));
      expect(api.checks, greaterThan(1));
      expect(failures, isEmpty);
      api.offline = false;
      await elapse(tester, const Duration(minutes: 40));
      expect(app.updates.status, WindowsUpdateStatus.noUpdate);
      final checks = api.checks;
      await elapse(tester, const Duration(hours: 5));
      expect(api.checks, checks);
      stopObserving();
      stop();
    });

    testWidgets('attend la fin d’un blocage par le kill switch', (
      tester,
    ) async {
      await start(offline: true);
      await tester.pump();
      app.vpnStatus = VpnStatus.blocked;
      await elapse(tester, const Duration(hours: 3));
      expect(api.checks, 1);
      app.vpnStatus = VpnStatus.disconnected;
      await elapse(tester, const Duration(minutes: 40));
      expect(api.checks, greaterThan(1));
      stop();
    });
  });

  testWidgets('disabled test updates show a neutral notice without actions', (
    tester,
  ) async {
    final updates = TestBuildUpdates();
    addTearDown(updates.dispose);
    var installed = false;
    await tester.pumpWidget(
      localizedHost(
        WindowsUpdatePanel(
          controller: updates,
          onInstall: () async => installed = true,
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.text('Mises à jour désactivées dans cette version de test.'),
      findsOneWidget,
    );
    expect(find.textContaining('compatible avec cet ordinateur'), findsNothing);
    expect(find.byIcon(Icons.error_outline), findsNothing);
    expect(find.byType(OutlinedButton), findsNothing);
    expect(find.byType(FilledButton), findsNothing);
    expect(installed, isFalse);
  });

  testWidgets('newer MSI offers the official website without automatic install', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(640, 360);
    tester.view.devicePixelRatio = 1;
    tester.platformDispatcher.textScaleFactorTestValue = 2;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    const launcher = MethodChannel('plugins.flutter.io/url_launcher');
    final urls = <String>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(launcher, (call) async {
          if (call.method == 'launch') {
            urls.add((call.arguments as Map)['url'] as String);
          }
          return true;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(launcher, null),
    );
    final api = UpdateApi()
      ..candidate = WindowsUpdateRelease.fromJson({
        'version': '0.2.0',
        'download_url': 'https://downloads.example.invalid/FuzeVPN.msi',
        'sha256': 'a' * 64,
        'release_notes': 'Correction de stabilité.',
      });
    final bridge = UpdateBridge();
    final updates = WindowsUpdateController(api: api, bridge: bridge);
    addTearDown(() {
      updates.dispose();
      api.close();
    });
    await updates.checkForUpdates();
    var installCalls = 0;
    await tester.pumpWidget(
      localizedHost(
        SingleChildScrollView(
          child: WindowsUpdatePanel(
            controller: updates,
            onInstall: () async => installCalls++,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Cette mise à jour nécessite une installation manuelle depuis le site FuzeVPN.',
      ),
      findsOneWidget,
    );
    expect(
      find.text('Cette mise à jour n’est pas compatible avec cet ordinateur.'),
      findsNothing,
    );
    expect(find.text('Télécharger la mise à jour'), findsNothing);
    expect(find.text('Installer maintenant'), findsNothing);
    expect(urls, isEmpty);
    final website = find.widgetWithText(
      OutlinedButton,
      'Ouvrir le site FuzeVPN',
    );
    await tester.ensureVisible(website);
    await tester.tap(website);
    await tester.pumpAndSettle();
    expect(urls, ['https://fuzevpn.com/fr/']);
    expect(bridge.preparations, 0);
    expect(bridge.installs, 0);
    expect(installCalls, 0);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'unsigned installed application explains manual migration with trust code',
    (tester) async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.updates.checkForUpdates();
      f.bridge.prepareFailure = PlatformException(
        code: 'update_unsigned_application',
        message: 'secret application path',
        details: {
          'stage': 'application_signature',
          'trust_status': -2146762496,
          'path': r'C:\Users\private\FuzeVPN.exe',
        },
      );
      await f.updates.prepareUpdate();
      await tester.pumpWidget(
        localizedHost(
          SingleChildScrollView(
            child: WindowsUpdatePanel(
              controller: f.updates,
              onInstall: f.app.installPreparedUpdate,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Version actuelle : 0.1.0'), findsOneWidget);
      expect(find.text('Échec de la mise à jour'), findsOneWidget);
      expect(
        find.text(
          'Cette version de FuzeVPN n’est pas signée. Installez manuellement la version officielle signée pour activer les mises à jour.',
        ),
        findsOneWidget,
      );
      expect(
        find.textContaining('update_unsigned_application'),
        findsOneWidget,
      );
      expect(find.textContaining('application_signature'), findsOneWidget);
      expect(find.textContaining('0x800B0100'), findsOneWidget);
      expect(
        find.text(
          'La signature de cette mise à jour n’a pas pu être vérifiée.',
        ),
        findsNothing,
      );
      expect(find.textContaining('secret'), findsNothing);
      expect(find.textContaining('private'), findsNothing);
      expect(f.bridge.installs, 0);
      expect(f.wg.connected, isTrue);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'download HTTP failure and integrity mismatch remain distinct and selectable',
    (tester) async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.updates.checkForUpdates();
      f.bridge.prepareFailure = PlatformException(
        code: 'update_download_http_error',
        details: {'stage': 'download_http', 'http_status': 403},
      );
      await f.updates.prepareUpdate();
      await tester.pumpWidget(
        localizedHost(
          SingleChildScrollView(
            child: WindowsUpdatePanel(
              controller: f.updates,
              onInstall: f.app.installPreparedUpdate,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.text('Le serveur de téléchargement a refusé la demande.'),
        findsOneWidget,
      );
      expect(find.textContaining('HTTP : 403'), findsOneWidget);
      expect(find.textContaining('download_http'), findsOneWidget);
      expect(
        find.byWidgetPredicate(
          (widget) =>
              widget is SelectableText &&
              (widget.data?.contains('HTTP : 403') ?? false),
        ),
        findsOneWidget,
      );
      f.bridge.prepareFailure = PlatformException(
        code: 'update_hash_mismatch',
        details: {'stage': 'package_hash'},
      );
      await f.updates.prepareUpdate();
      await tester.pumpAndSettle();
      expect(
        find.text('Le SHA-256 du fichier reçu diffère de celui annoncé.'),
        findsOneWidget,
      );
      expect(find.textContaining('update_hash_mismatch'), findsOneWidget);
      expect(find.textContaining('HTTP : 403'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  test(
    'disconnect is confirmed before install and reconnect stays reserved',
    () async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.prepare();
      f.bridge.installGate = Completer<void>();
      final installing = f.app.installPreparedUpdate();
      for (var i = 0; i < 100 && f.bridge.installs == 0; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(f.bridge.installs, 1);
      expect(f.wg.connected, isFalse);
      expect(f.wg.protectionActive, isFalse);
      expect(f.app.isConnectionBusy, isTrue);
      await f.app.quickConnect();
      await f.app.signOut();
      expect(f.wg.prepareCalls, 0);
      expect(f.app.profile, account);
      f.bridge.installGate!.complete();
      await installing;
      expect(f.window.quits, 1);
      expect(f.updates.status, WindowsUpdateStatus.launched);
      expect(f.app.isInstallingUpdate, isTrue);
    },
  );

  test('withdrawal never stops VPN and never launches installer', () async {
    final f = Fixture();
    addTearDown(f.dispose);
    await f.prepare();
    f.api.candidate = null;
    await f.app.installPreparedUpdate();
    expect(f.wg.connected, isTrue);
    expect(f.bridge.installs, 0);
    expect(f.window.quits, 0);
    expect(f.app.isInstallingUpdate, isFalse);
  });

  test(
    'a prepared installation that becomes portable leaves the VPN connected',
    () async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.prepare();
      f.bridge.installationMode = WindowsInstallationMode.portable;
      await f.app.installPreparedUpdate();
      expect(f.wg.connected, isTrue);
      expect(f.bridge.installs, 0);
      expect(f.window.quits, 0);
      expect(f.app.isInstallingUpdate, isFalse);
      expect(f.updates.error?.code, 'update_changed');
    },
  );

  testWidgets('portable update panel offers verified ZIP download', (
    tester,
  ) async {
    final f = Fixture();
    addTearDown(f.dispose);
    f.bridge.installationMode = WindowsInstallationMode.portable;
    f.api.candidate = portableRelease;
    await f.updates.checkForUpdates();
    await tester.pumpWidget(
      localizedHost(
        WindowsUpdatePanel(
          controller: f.updates,
          onInstall: f.app.installPreparedUpdate,
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Version actuelle : 0.1.0'), findsOneWidget);
    expect(find.text('Version disponible : 0.2.0'), findsOneWidget);
    expect(find.text('Rechercher une mise à jour'), findsOneWidget);
    expect(find.text('Télécharger la mise à jour'), findsOneWidget);
    expect(find.text('Installer maintenant'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  for (final (code, message, manual) in [
    (
      'update_portable_manual',
      'Ce disque ne prend pas en charge la mise à jour automatique. Fermez FuzeVPN et extrayez la nouvelle archive portable dans un autre dossier.',
      true,
    ),
    (
      'update_portable_target_invalid',
      'Le dossier portable ne peut pas être mis à jour. Déplacez FuzeVPN dans un dossier accessible en écriture et réessayez.',
      false,
    ),
  ]) {
    testWidgets('portable update recovery instructions for $code', (
      tester,
    ) async {
      final f = Fixture();
      addTearDown(f.dispose);
      f.bridge.installationMode = WindowsInstallationMode.portable;
      f.api.candidate = portableRelease;
      f.bridge.prepareFailure = PlatformException(
        code: code,
        details: {'stage': 'portable_target'},
      );
      await f.updates.checkForUpdates();
      await f.updates.prepareUpdate();
      await tester.pumpWidget(
        localizedHost(
          SingleChildScrollView(
            child: WindowsUpdatePanel(
              controller: f.updates,
              onInstall: f.app.installPreparedUpdate,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text(message), findsOneWidget);
      expect(
        find.text('Ouvrir le site FuzeVPN'),
        manual ? findsOneWidget : findsNothing,
      );
      expect(
        find.text('Télécharger la mise à jour'),
        manual ? findsNothing : findsOneWidget,
      );
    });
  }

  for (final refused in [true, false]) {
    test('portable helper exit releases the update and VPN after '
        '${refused ? "refused close" : "timeout"}', () async {
      final f = Fixture();
      addTearDown(f.dispose);
      f.bridge.installationMode = WindowsInstallationMode.portable;
      f.api.candidate = portableRelease;
      f.window.refuseQuit = refused;
      await f.prepare();
      await f.app.installPreparedUpdate();
      expect(f.bridge.helperWaits, [refused]);
      expect(f.app.isInstallingUpdate, isTrue);
      expect(f.updates.status, WindowsUpdateStatus.launched);
      expect(f.updates.hasPreparedUpdate, isFalse);
      final error = refused ? 1223 : 1460;
      f.bridge.helperExit.completeError(
        PlatformException(
          code: 'update_install_failed',
          details: {'stage': 'portable_wait', 'windows_error': error},
        ),
      );
      await Future<void>.delayed(Duration.zero);
      expect(f.app.isInstallingUpdate, isFalse);
      expect(f.app.updateInstallationError, isNull);
      expect(f.updates.status, WindowsUpdateStatus.error);
      expect(f.updates.error?.code, 'update_install_failed');
      expect(f.updates.error?.stage, 'portable_wait');
      expect(f.updates.error?.windowsError, error);
      await f.prepare();
      expect(f.bridge.preparations, 2);
      expect(f.updates.error, isNull);
    });
  }

  test('a late portable helper exit after disposal is ignored', () async {
    final f = Fixture();
    f.bridge.installationMode = WindowsInstallationMode.portable;
    f.api.candidate = portableRelease;
    await f.prepare();
    await f.app.installPreparedUpdate();
    f.dispose();
    f.bridge.helperExit.completeError(
      PlatformException(code: 'update_install_failed'),
    );
    await Future<void>.delayed(Duration.zero);
    expect(f.updates.status, WindowsUpdateStatus.launched);
  });

  test(
    'portable replacement stops VPN and closes window after helper is ready',
    () async {
      final f = Fixture();
      addTearDown(f.dispose);
      f.bridge.installationMode = WindowsInstallationMode.portable;
      f.api.candidate = portableRelease;
      await f.prepare();
      f.bridge.installGate = Completer<void>();
      final updating = f.app.installPreparedUpdate();
      for (var attempt = 0; attempt < 40 && f.bridge.installs == 0; attempt++) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(f.bridge.installs, 1);
      expect(f.wg.connected, isFalse);
      expect(f.wg.protectionActive, isFalse);
      expect(f.window.quits, 0);
      f.bridge.installGate!.complete();
      await updating;
      expect(f.window.quits, 1);
      expect(f.updates.status, WindowsUpdateStatus.launched);
    },
  );

  test(
    'unconfirmed VPN cleanup blocks installation and preserves runtime',
    () async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.prepare();
      f.wg.cleanupFails = true;
      await f.app.installPreparedUpdate();
      expect(f.bridge.installs, 0);
      expect(f.window.quits, 0);
      expect(f.wg.connected, isTrue);
      expect(f.app.requiresExplicitDisconnect, isTrue);
      expect(f.updates.error?.code, 'update_vpn_cleanup_failed');
      expect(f.app.isInstallingUpdate, isFalse);
    },
  );

  test(
    'portable update cannot close app while VPN cleanup remains unconfirmed',
    () async {
      final f = Fixture();
      addTearDown(f.dispose);
      f.bridge.installationMode = WindowsInstallationMode.portable;
      f.api.candidate = portableRelease;
      await f.prepare();
      f.wg.cleanupFails = true;
      await f.app.installPreparedUpdate();
      expect(f.bridge.installs, 0);
      expect(f.window.quits, 0);
      expect(f.wg.connected, isTrue);
      expect(f.updates.error?.code, 'update_vpn_cleanup_failed');
      expect(f.app.isInstallingUpdate, isFalse);
    },
  );

  test(
    'UAC cancellation keeps the interface open and releases reservation',
    () async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.prepare();
      f.bridge.cancelInstallation = true;
      await f.app.installPreparedUpdate();
      expect(f.window.quits, 0);
      expect(f.app.isInstallingUpdate, isFalse);
      expect(f.app.vpnStatus, VpnStatus.disconnected);
      expect(f.updates.error?.code, 'update_cancelled');
    },
  );

  testWidgets(
    'no publication is a normal visible state with no install action',
    (tester) async {
      final f = Fixture();
      addTearDown(f.dispose);
      f.api.candidate = null;
      await f.updates.checkForUpdates();
      await tester.pumpWidget(
        localizedHost(
          WindowsUpdatePanel(
            controller: f.updates,
            onInstall: f.app.installPreparedUpdate,
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Aucune mise à jour disponible.'), findsOneWidget);
      expect(find.text('Installer maintenant'), findsNothing);
      expect(find.text('Télécharger la mise à jour'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'installation requires confirmation and Later leaves VPN untouched',
    (tester) async {
      final f = Fixture();
      addTearDown(f.dispose);
      await f.prepare();
      await tester.pumpWidget(
        localizedHost(
          WindowsUpdatePanel(
            controller: f.updates,
            onInstall: f.app.installPreparedUpdate,
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Installer maintenant'));
      await tester.pumpAndSettle();
      expect(find.text('Installer la mise à jour ?'), findsOneWidget);
      // The installation releases the kill switch: said before accepting.
      expect(
        find.byKey(const ValueKey('update-kill-switch-notice')),
        findsOneWidget,
      );
      expect(
        find.text(
          'Le kill switch sera aussi levé avant l’installation : jusqu’à votre prochaine connexion VPN, votre trafic passera sans protection VPN.',
        ),
        findsOneWidget,
      );
      await tester.tap(find.text('Plus tard'));
      await tester.pumpAndSettle();
      expect(f.bridge.installs, 0);
      expect(f.wg.connected, isTrue);
    },
  );

  for (final (trustStatus, revocation) in [
    // CERT_E_REVOCATION_FAILURE, as the signed HRESULT native code sends.
    (-2146762482, true),
    (0x800B010E, true),
    // TRUST_E_BAD_DIGEST: a real signature failure keeps its message.
    (-2146869232, false),
  ]) {
    testWidgets('an unverifiable revocation status has its own message '
        '(trust status $trustStatus)', (tester) async {
      final f = Fixture();
      addTearDown(f.dispose);
      f.bridge.prepareFailure = PlatformException(
        code: 'update_signature_invalid',
        details: {'stage': 'package_signature', 'trust_status': trustStatus},
      );
      await f.updates.checkForUpdates();
      await f.updates.prepareUpdate();
      await tester.pumpWidget(
        localizedHost(
          SingleChildScrollView(
            child: WindowsUpdatePanel(
              controller: f.updates,
              onInstall: f.app.installPreparedUpdate,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      const revocationMessage =
          'L’état de révocation du certificat de la mise à jour n’a pas pu être vérifié (hors ligne ?). Réessayez une fois connecté.';
      expect(
        find.text(revocationMessage),
        revocation ? findsOneWidget : findsNothing,
      );
      expect(
        find.text(
          'La signature de cette mise à jour n’a pas pu être vérifiée.',
        ),
        revocation ? findsNothing : findsOneWidget,
      );
    });
  }

  testWidgets('update controls remain reachable without signing in', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(800, 600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final api = UpdateApi()..candidate = null;
    final updates = WindowsUpdateController(api: api, bridge: UpdateBridge());
    final controller = SignedOutController(updates: updates)
      ..language = AppLanguage.french
      ..isInitialized = true;
    addTearDown(() {
      controller.dispose();
      api.close();
    });
    await updates.checkForUpdates();
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();
    expect(find.text('Créer un compte sur le Web'), findsOneWidget);
    expect(find.text('Mises à jour').hitTestable(), findsOneWidget);
    await tester.tap(find.text('Mises à jour'));
    await tester.pumpAndSettle();
    expect(find.text('Aucune mise à jour disponible.'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'AUDIT8516-303 a missing service file asks to install FuzeVPN again',
    (tester) async {
      const missing =
          'Un fichier de FuzeVPN manque sur cet ordinateur. Vérifiez la quarantaine de votre antivirus, puis réinstallez FuzeVPN depuis son site.';
      const unknown =
          'Le type d’installation ne peut pas être vérifié. Le téléchargement et l’installation des mises à jour sont désactivés.';
      for (final serviceFileMissing in [true, false, null]) {
        final bridge = _MissingServiceBridge(serviceFileMissing);
        final api = UpdateApi();
        final updates = WindowsUpdateController(api: api, bridge: bridge);
        await updates.checkForUpdates();
        await updates.prepareUpdate();
        // Refused as before: only the explanation and the way out change.
        expect(updates.canUpdate, isFalse);
        expect(updates.error?.code, 'update_environment_unavailable');
        expect(bridge.preparations, 0);
        await tester.pumpWidget(
          localizedHost(
            SingleChildScrollView(
              child: WindowsUpdatePanel(
                key: UniqueKey(),
                controller: updates,
                onInstall: () async {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final incomplete = serviceFileMissing ?? false;
        expect(find.text(missing), incomplete ? findsNWidgets(2) : findsNothing);
        expect(find.text(unknown), incomplete ? findsNothing : findsNWidgets(2));
        expect(
          find.text('Ouvrir le site FuzeVPN'),
          incomplete ? findsOneWidget : findsNothing,
        );
        await tester.pumpWidget(const SizedBox.shrink());
        updates.dispose();
        api.close();
      }
    },
  );

  test('update texts cover all supported languages and preserve placeholders', () {
    const messages = [
      'Version actuelle : {version}',
      'Version disponible : {version}',
      'Installer la mise à jour ?',
      'Le VPN sera déconnecté et FuzeVPN se fermera pendant l’installation. Vos préférences seront conservées.',
      'Le kill switch sera aussi levé avant l’installation : jusqu’à votre prochaine connexion VPN, votre trafic passera sans protection VPN.',
      'Version portable : pour mettre à jour, fermez FuzeVPN et remplacez son dossier par celui de la nouvelle archive portable.',
      'Ce disque ne prend pas en charge la mise à jour automatique. Fermez FuzeVPN et extrayez la nouvelle archive portable dans un autre dossier.',
      'Le type d’installation ne peut pas être vérifié. Le téléchargement et l’installation des mises à jour sont désactivés.',
      'L’arrêt du VPN n’a pas pu être confirmé. La mise à jour est interrompue.',
      'La signature de cette mise à jour n’a pas pu être vérifiée.',
      'Le fichier reçu ne correspond pas à la mise à jour annoncée.',
      'Cette version de FuzeVPN n’est pas signée. Installez manuellement la version officielle signée pour activer les mises à jour.',
      'Le serveur de téléchargement a refusé la demande.',
      'Le SHA-256 du fichier reçu diffère de celui annoncé.',
      'Code d’erreur',
      'Code Windows : {code}',
      'Code de confiance : {code}',
      'Fermez FuzeVPN pour terminer la mise à jour.',
      'Le dossier portable ne peut pas être mis à jour. Déplacez FuzeVPN dans un dossier accessible en écriture et réessayez.',
      'Cette mise à jour nécessite une installation manuelle depuis le site FuzeVPN.',
      'Ouvrir le site FuzeVPN',
    ];
    expect(translationCatalogs, hasLength(70));
    for (final key in messages) {
      expect(sourceCatalog, contains(key), reason: key);
      for (final language in AppLanguage.values.where(
        (value) => value != AppLanguage.system,
      )) {
        final translated = translationCatalogs[language.storageValue]![key];
        expect(
          translated?.trim(),
          isNotEmpty,
          reason: '${language.name}: $key',
        );
        expect(AppStrings.forLanguage(language).text(key), translated);
        if (sourceCatalog[key]!.contains('{version}')) {
          expect(translated, contains('{version}'), reason: language.name);
        }
      }
    }
  });
}

class SignedOutController extends AppController {
  SignedOutController({required super.updates});
  @override
  Future<void> initialize() async {}
}
