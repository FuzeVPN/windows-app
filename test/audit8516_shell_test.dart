// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/app_exit.dart';
import 'package:fuzevpn_windows/app_shell.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';
import 'package:fuzevpn_windows/windows_update_panel.dart';

import 'support/audit_fixtures.dart' as fixture;

class _ShellController extends AppController {
  _ShellController({bool signedIn = true, super.updates}) {
    language = AppLanguage.french;
    isInitialized = true;
    if (signedIn) {
      profile = const UserProfile(
        userId: 'user-client',
        email: 'client@example.invalid',
        firstName: 'Client',
        emailVerified: true,
      );
    }
    isLoadingLocations = false;
    locations = const [
      Location(
        id: 'frankfurt-01',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt 1',
      ),
    ];
    selectedLocation = locations.first;
  }

  @override
  Future<void> initialize() async {}
}

/// Opens FuzeVPN. Below 1040 pixels the sidebar becomes a drawer.
Future<T> _open<T extends AppController>(
  WidgetTester tester,
  T controller, {
  Size size = const Size(800, 600),
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = size;
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pump();
  return controller;
}

final _settingsEntry = find.descendant(
  of: find.byType(Drawer),
  matching: find.byIcon(Icons.tune_outlined),
);

Future<void> _openMenu(WidgetTester tester) async {
  await tester.tap(find.byIcon(Icons.menu));
  await tester.pump();
  await tester.pump(const Duration(seconds: 1));
  expect(_settingsEntry, findsOneWidget);
}

/// Lets the drawer, or a page being removed, finish its animation.
Future<void> _finishAnimations(WidgetTester tester) async {
  for (var frame = 0; frame < 20; frame++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

Future<void> _close(WidgetTester tester, AppController controller) async {
  await tester.pumpWidget(const SizedBox.shrink());
  controller.dispose();
}

/// The real controller, signed in, over a simulated store, API and engines.
class _SignedInController extends AppController {
  _SignedInController({fixture.ProbeStore? store, fixture.ProbeApi? api})
    : super(
        api: api ?? fixture.ProbeApi(),
        store: store ?? fixture.ProbeStore(),
        window: fixture.ProbeWindow(),
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
      ) {
    language = AppLanguage.french;
    profile = fixture.account;
    isInitialized = true;
    isLoadingLocations = false;
    locations = const [fixture.source, fixture.target];
    selectedLocation = fixture.source;
  }

  @override
  Future<void> initialize() async {}
}

class _Catalogue extends fixture.ProbeApi {
  @override
  Future<List<Location>> locations() async => const [fixture.target];
}

/// Holds each security write until the test completes [gate], like a slow
/// disk.
class _SlowStore extends fixture.ProbeStore {
  var gate = Completer<void>();
  final splitTunnelWrites = <SplitTunnelSettings>[];
  bool fail = false;

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async {
    if (fail) throw PlatformException(code: 'storage_io_error');
    await gate.future;
  }

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) {
    splitTunnelWrites.add(value);
    return gate.future;
  }
}

/// Holds the sign-in until the test completes [refusal], then refuses it.
class _RefusedSignInController extends _ShellController {
  _RefusedSignInController() : super(signedIn: false);

  static const failure =
      'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
  final refusal = Completer<void>();

  @override
  Future<bool> signIn({required String email, required String password}) async {
    await refusal.future;
    errorMessage = failure;
    notifyListeners();
    return false;
  }
}

/// Forgets this device: the session closes first, then the outcome comes.
class _ForgetController extends _ShellController {
  _ForgetController(
    this.result, {
    this.answerDelay = Duration.zero,
    this.statusAfter = VpnStatus.disconnected,
  });

  final DeviceForgetResult result;
  final Duration answerDelay;
  final VpnStatus statusAfter;
  String? errorAfter;

  @override
  Future<DeviceForgetResult> signOutAndForgetDevice() async {
    if (result == DeviceForgetResult.failed) return result;
    profile = null;
    vpnStatus = statusAfter;
    errorMessage = errorAfter;
    notifyListeners();
    if (answerDelay > Duration.zero) await Future<void>.delayed(answerDelay);
    return result;
  }
}

class _InstalledCopy extends WindowsUpdateController {
  @override
  bool get canUseInstaller => true;
  @override
  WindowsUpdateStatus get status => WindowsUpdateStatus.disabledForTesting;
}

/// Another Windows account holds the VPN, and Windows refuses to release it.
class _OtherAccountController extends AppController {
  _OtherAccountController() : super(updates: _InstalledCopy()) {
    language = AppLanguage.french;
    profile = fixture.account;
    isInitialized = true;
    isLoadingLocations = false;
    locations = const [fixture.source];
    selectedLocation = fixture.source;
  }

  @override
  Future<void> initialize() async {}
  @override
  bool get runtimeOwnedByAnotherUser => true;
  @override
  Future<RuntimeReleaseStatus> releaseRuntimeAsAdministrator({
    RuntimeReleaseBridge bridge = const RuntimeReleaseBridge(),
  }) async => RuntimeReleaseStatus.refused;
}

/// A release that this PC can only install from the website.
class _ManualUpdate extends WindowsUpdateController {
  @override
  WindowsUpdateStatus get status => WindowsUpdateStatus.unsupported;
  @override
  bool get automaticUpdateRefused => true;
  @override
  bool get requiresManualInstallation => true;
}

/// A downloaded update, ready to be installed.
class _ReadyUpdate extends WindowsUpdateController {
  @override
  WindowsUpdateStatus get status => WindowsUpdateStatus.ready;
  @override
  bool get canUpdate => true;
  @override
  bool get canAutomaticallyUpdate => true;
}

const _everyProtocol = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {
    VpnProtocol.wireGuard,
    VpnProtocol.openVpn,
    VpnProtocol.amneziaWg,
  },
);

/// Records what a confirmation starts.
class _ConfirmedController extends _ShellController {
  _ConfirmedController() : super(updates: _ReadyUpdate()) {
    devices = const [
      VpnDevice(
        deviceId: 'device-other',
        name: 'Portable',
        location: null,
        createdAt: null,
      ),
    ];
  }

  final started = <String>[];

  @override
  Future<void> refreshDevices() async {}
  @override
  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) async {
    started.add('revoke ${device.deviceId}');
    return DeviceRevocationResult.revoked;
  }

  @override
  bool get canInstallUpdate => true;
  @override
  Future<void> installPreparedUpdate() async => started.add('install');
  @override
  Future<LocationChangePreparation> prepareLocationChange(
    Location target,
  ) async => LocationChangePreparation.confirmationRequired;
  @override
  Future<void> confirmPreparedLocationChange() async => started.add('move');
  @override
  Future<void> retryAfterIdentityReset({
    bool replaceCurrentDevice = false,
  }) async => started.add('identity');
  @override
  bool get canRetryConnection => true;
  @override
  Future<void> retryConnection() async => started.add('retry');
  @override
  Future<void> chooseAmneziaWgAlternative(VpnProtocolPreference value) async =>
      started.add('protocol ${value.name}');
}

/// No browser can be opened, and the window refuses to close.
void _refuseWindowsActions() {
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  for (final name in ['plugins.flutter.io/url_launcher', 'fuzevpn/window']) {
    final channel = MethodChannel(name);
    messenger.setMockMethodCallHandler(
      channel,
      (call) async => throw PlatformException(code: 'refused'),
    );
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  }
}

/// The failure can be read, above the dialog that was already open, and
/// closing it returns to that dialog.
Future<void> _expectFailureOnTop(WidgetTester tester, String message) async {
  expect(find.byType(AlertDialog), findsNWidgets(2));
  expect(find.text(message).hitTestable(), findsOneWidget);
  expect(_spoken(tester), contains(message));
  await tester.tap(find.text('Fermer').last);
  await tester.pumpAndSettle();
  expect(find.text(message), findsNothing);
  expect(find.byType(AlertDialog), findsOneWidget);
  expect(tester.takeException(), isNull);
}

List<String> _spoken(WidgetTester tester) => [
  for (final announcement in tester.takeAnnouncements()) announcement.message,
];

Future<void> _openSettings(WidgetTester tester, String category) async {
  await tester.tap(find.byTooltip('Réglages'));
  await tester.pumpAndSettle();
  await tester.tap(_key('settings-category-$category'));
  await tester.pumpAndSettle();
}

Finder _key(String key) => find.byKey(ValueKey(key));

/// Elsewhere than on desktop platforms, a press on the drawer also starts a
/// drag, which restores its history entry and hides the defect.
final _windows = TargetPlatformVariant.only(TargetPlatform.windows);

void main() {
  for (final delay in [50, 100]) {
    testWidgets('AUDIT8516-114 a double click on a drawer entry keeps the '
        'main page (second click after $delay ms)', (tester) async {
      final controller = await _open(tester, _ShellController());
      await _openMenu(tester);
      // A real double click: the mouse does not move between the presses.
      final position = tester.getCenter(_settingsEntry);
      await tester.tapAt(position, kind: PointerDeviceKind.mouse);
      await tester.pump();
      await tester.pump(Duration(milliseconds: delay));
      expect(find.byType(AppShell), findsOneWidget);
      await tester.tapAt(position, kind: PointerDeviceKind.mouse);
      await _finishAnimations(tester);

      expect(controller.section, AppSection.settings);
      expect(tester.takeException(), isNull);
      expect(find.byType(Drawer), findsNothing);
      expect(find.byType(AppShell), findsOneWidget);
      await _close(tester, controller);
    }, variant: _windows);
  }

  testWidgets('AUDIT8516-114 two quick presses of Enter in the drawer keep '
      'the main page', (tester) async {
    final controller = await _open(tester, _ShellController());
    await _openMenu(tester);
    Focus.of(tester.element(_settingsEntry)).requestFocus();
    await tester.pump();
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 80));
    expect(find.byType(AppShell), findsOneWidget);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await _finishAnimations(tester);

    expect(controller.section, AppSection.settings);
    expect(tester.takeException(), isNull);
    expect(find.byType(Drawer), findsNothing);
    expect(find.byType(AppShell), findsOneWidget);
    await _close(tester, controller);
  }, variant: _windows);

  testWidgets('AUDIT8516-221 a quick connect refused for an incompatible '
      'server says why on the locations page', (tester) async {
    const both = Location(
      id: 'both',
      city: 'Paris',
      countryCode: 'FR',
      displayName: 'Paris 1',
      supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
    );
    const reason =
        'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';
    final controller = _SignedInController()
      ..locations = const [fixture.source, both]
      ..openVpnRuntimeAvailable = true
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnProtocol = VpnProtocol.openVpn;
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.tap(_key('connection-primary-action'));
    await tester.pumpAndSettle();
    expect(controller.section, AppSection.locations);
    expect(find.text(reason).hitTestable(), findsOneWidget);

    // Choosing a server that can be used answers the notice.
    // Not the second press of a double click.
    await tester.pump(const Duration(milliseconds: 600));
    await tester.tap(_key('location-select-country-FR'));
    await tester.pumpAndSettle();
    expect(controller.selectedLocation, both);
    expect(find.text(reason), findsNothing);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-221 a quick connect refused for a server that left '
      'the catalogue says why on the locations page', (tester) async {
    const reason =
        'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';
    final controller = _SignedInController(api: _Catalogue())
      ..selectedLocation = null;
    await controller.refreshLocations('source');
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.tap(_key('connection-primary-action'));
    await tester.pumpAndSettle();
    expect(controller.section, AppSection.locations);
    expect(find.text(reason).hitTestable(), findsOneWidget);

    // Not the second press of a double click.
    await tester.pump(const Duration(milliseconds: 600));
    await tester.tap(_key('location-select-country-DE'));
    await tester.pumpAndSettle();
    expect(controller.selectedLocation, fixture.target);
    expect(find.text(reason), findsNothing);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-228 the settings opened because OpenVPN is '
      'unavailable show the protocol', (tester) async {
    final controller = _ShellController()
      ..deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
        title: 'OpenVPN indisponible',
        message: 'OpenVPN est indisponible.',
      );
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Voir les réglages'));
    await tester.pumpAndSettle();
    expect(controller.section, AppSection.settings);
    expect(
      tester.widget<ChoiceChip>(_key('settings-category-connection')).selected,
      isTrue,
    );
    expect(
      find.byType(SegmentedButton<VpnProtocolPreference>).hitTestable(),
      findsOneWidget,
    );
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-227 saving a protection neither locks the page nor '
      'moves the keyboard focus', (tester) async {
    final store = _SlowStore();
    final controller = _SignedInController(store: store);
    await _open(tester, controller, size: const Size(1280, 900));
    await _openSettings(tester, 'privacy');
    final killSwitch = Focus.of(tester.element(find.text('Kill switch')))
      ..requestFocus();
    await tester.pump();
    expect(killSwitch.hasPrimaryFocus, isTrue);

    await tester.sendKeyEvent(LogicalKeyboardKey.space);
    await tester.pump();
    // The write is not durable yet: no connection may start meanwhile.
    expect(controller.isConnectionBusy, isTrue);
    expect(
      find.text('Déconnectez le VPN pour modifier ces protections.'),
      findsNothing,
    );
    expect(
      find.text('Déconnectez le VPN pour modifier le tunnel fractionné.'),
      findsNothing,
    );
    expect(killSwitch.hasPrimaryFocus, isTrue);
    // A second press asks for the same change, never for its opposite.
    await tester.sendKeyEvent(LogicalKeyboardKey.space);
    await tester.pump();

    store.gate.complete();
    await tester.pumpAndSettle();
    expect(controller.isConnectionBusy, isFalse);
    expect(controller.killSwitchEnabled, isFalse);
    expect(killSwitch.hasPrimaryFocus, isTrue);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-227 saving a split tunnel entry keeps the field, its '
      'focus and what is typed next', (tester) async {
    final store = _SlowStore();
    final controller = _SignedInController(store: store)
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
    await _open(tester, controller, size: const Size(1280, 900));
    await _openSettings(tester, 'privacy');
    final field = _key('split-tunnel-range-field');
    await tester.ensureVisible(field);
    await tester.pumpAndSettle();
    await tester.enterText(field, 'example.com');
    final focus = FocusManager.instance.primaryFocus!;
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pump();
    expect(store.splitTunnelWrites, hasLength(1));
    expect(field, findsOneWidget);
    expect(focus.hasPrimaryFocus, isTrue);

    // Based on the settings before the pending write, another change would
    // undo it: it waits, and its text stays in the field.
    await tester.enterText(field, 'example.org');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pump();
    expect(store.splitTunnelWrites, hasLength(1));
    expect(tester.widget<TextField>(field).controller!.text, 'example.org');

    store.gate.complete();
    await tester.pumpAndSettle();
    expect(focus.hasPrimaryFocus, isTrue);
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(controller.splitTunnel.enabled, isTrue);
    expect(controller.splitTunnel.domains.map((domain) => domain.name), [
      'example.com',
      'example.org',
    ]);

    store.gate = Completer<void>();
    await tester.ensureVisible(_key('split-tunnel-lan'));
    await tester.pumpAndSettle();
    await tester.tap(_key('split-tunnel-lan'));
    await tester.pump();
    await tester.ensureVisible(_key('split-tunnel-enabled'));
    await tester.pump();
    await tester.tap(_key('split-tunnel-enabled'));
    await tester.pump();
    expect(store.splitTunnelWrites, hasLength(3));
    store.gate.complete();
    await tester.pumpAndSettle();
    expect(controller.splitTunnel.allowLocalNetwork, isTrue);
    expect(controller.splitTunnel.enabled, isTrue);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-227 saving the automatic reconnection keeps the '
      'protocol choice available', (tester) async {
    final store = _SlowStore();
    final controller = _SignedInController(store: store);
    await _open(tester, controller, size: const Size(1280, 900));
    await _openSettings(tester, 'connection');
    await tester.tap(find.text('Reconnexion automatique'));
    await tester.pump();
    expect(controller.isConnectionBusy, isTrue);
    expect(
      tester
          .widget<SegmentedButton<VpnProtocolPreference>>(
            find.byType(SegmentedButton<VpnProtocolPreference>),
          )
          .onSelectionChanged,
      isNotNull,
    );
    store.gate.complete();
    await tester.pumpAndSettle();
    expect(controller.automaticReconnectEnabled, isFalse);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-207 the menu entries and the account are buttons '
      'for a screen reader', (tester) async {
    final semantics = tester.ensureSemantics();
    try {
      final controller = await _open(
        tester,
        _ShellController(),
        size: const Size(1280, 900),
      );
      await tester.pumpAndSettle();
      SemanticsNode entry(String tooltip, String text) => tester.getSemantics(
        find.descendant(of: find.byTooltip(tooltip), matching: find.text(text)),
      );
      expect(
        entry('Connexion', 'Connexion'),
        isSemantics(isButton: true, isSelected: true, hasTapAction: true),
      );
      for (final page in ['Emplacements', 'Appareils', 'Réglages']) {
        expect(
          entry(page, page),
          isSemantics(isButton: true, isSelected: false, hasTapAction: true),
          reason: page,
        );
      }
      final account = entry('Mon compte', 'Mon compte');
      expect(account, isSemantics(isButton: true, hasTapAction: true));
      expect(account.label, contains('Client'));
      await _close(tester, controller);
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('AUDIT8516-208 a server is read once, with the reason why it '
      'cannot be chosen', (tester) async {
    const incompatible = Location(
      id: 'paris-01',
      city: 'Paris',
      countryCode: 'FR',
      displayName: 'Paris 1',
      supportedProtocols: {VpnProtocol.openVpn},
    );
    final semantics = tester.ensureSemantics();
    try {
      final controller = _ShellController();
      controller
        ..locations = [...controller.locations, incompatible]
        ..favoriteLocationIds = {'frankfurt-01', 'paris-01'}
        ..recentLocationIds = ['frankfurt-01']
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard
        ..section = AppSection.locations;
      await _open(tester, controller, size: const Size(1280, 900));
      await tester.pumpAndSettle();
      await tester.tap(_key('location-filter-favorites'));
      await tester.pumpAndSettle();
      expect(find.text('Récent'), findsOneWidget);

      final row = tester.getSemantics(_key('location-server-frankfurt-01'));
      expect(
        row.label,
        'Frankfurt 1, Frankfurt, Allemagne, Favori, Récent, Sélectionné',
      );
      expect(
        row,
        isSemantics(isButton: true, isSelected: true, hasTapAction: true),
      );
      expect(
        tester.getSemantics(_key('location-server-paris-01')).label,
        'Paris 1, Paris, France, Favori, Aucun serveur compatible avec le protocole choisi.',
      );
      final favorite = tester.getSemantics(
        find.bySemanticsLabel('Retirer des favoris, Frankfurt 1'),
      );
      expect(favorite.id, isNot(row.id));
      expect(favorite, isSemantics(isButton: true, hasTapAction: true));
      await _close(tester, controller);
    } finally {
      semantics.dispose();
    }
  });

  Future<TextField> refuse(
    WidgetTester tester,
    _RefusedSignInController controller, {
    Future<void> Function()? meanwhile,
  }) async {
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    await tester.enterText(fields.first, 'client@example.invalid');
    await tester.enterText(fields.last, 'refused-password');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pump();
    await meanwhile?.call();
    controller.refusal.complete();
    await tester.pumpAndSettle();
    return tester.widget<TextField>(fields.last);
  }

  testWidgets('AUDIT8516-215 a refused password can be typed again at once', (
    tester,
  ) async {
    final controller = _RefusedSignInController();
    final password = await refuse(tester, controller);
    expect(
      find.text(_RefusedSignInController.failure).hitTestable(),
      findsOneWidget,
    );
    expect(
      tester
          .state<EditableTextState>(find.byType(EditableText).last)
          .widget
          .focusNode
          .hasPrimaryFocus,
      isTrue,
    );
    // Selected: the next key replaces the refused password.
    expect(
      password.controller!.selection,
      const TextSelection(baseOffset: 0, extentOffset: 16),
    );
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-215 a refused password does not take the focus from '
      'a dialog opened meanwhile', (tester) async {
    final controller = _RefusedSignInController();
    await refuse(
      tester,
      controller,
      meanwhile: () async {
        unawaited(
          requestAppExit(tester.element(find.byType(Navigator)), controller),
        );
        await tester.pump();
        await tester.pump(const Duration(seconds: 1));
        expect(_key('exit-quit'), findsOneWidget);
      },
    );
    final focused = FocusManager.instance.primaryFocus!.context!;
    expect(
      ModalRoute.of(focused),
      same(ModalRoute.of(tester.element(_key('exit-quit')))),
    );
    await _close(tester, controller);
  });

  const noBrowser = 'Le navigateur n’a pas pu être ouvert.';

  testWidgets('AUDIT8516-205 a browser that cannot be opened is reported '
      'above the account dialog', (tester) async {
    _refuseWindowsActions();
    final controller = await _open(
      tester,
      _ShellController(),
      size: const Size(1280, 900),
    );
    await tester.tap(find.byTooltip('Mon compte'));
    await tester.pumpAndSettle();
    final manage = find.text('Gérer mon abonnement sur le Web');
    await tester.ensureVisible(manage);
    await tester.tap(manage);
    await tester.pumpAndSettle();
    await _expectFailureOnTop(tester, noBrowser);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-205 a refused browser or exit is reported above the '
      'sign-in dialog', (tester) async {
    _refuseWindowsActions();
    final controller = await _open(
      tester,
      _ShellController(signedIn: false),
      size: const Size(1280, 900),
    );
    await tester.pumpAndSettle();
    final register = find.text('Créer un compte sur le Web');
    await tester.ensureVisible(register);
    await tester.tap(register);
    await tester.pumpAndSettle();
    await _expectFailureOnTop(tester, noBrowser);

    // From the dialog itself, then from the notification-area menu.
    for (final context in [
      tester.element(find.byType(TextField).first),
      tester.element(find.byType(Navigator)),
    ]) {
      unawaited(requestAppExit(context, controller));
      await tester.pumpAndSettle();
      await tester.tap(_key('exit-quit'));
      await tester.pumpAndSettle();
      await _expectFailureOnTop(
        tester,
        'Impossible de quitter FuzeVPN. Réessayez.',
      );
    }
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-205 a browser that cannot be opened is reported '
      'above the updates dialog', (tester) async {
    _refuseWindowsActions();
    final controller = await _open(
      tester,
      _ShellController(),
      size: const Size(1280, 900),
    );
    final updates = _ManualUpdate();
    addTearDown(updates.dispose);
    unawaited(
      showDialog<void>(
        context: tester.element(find.byType(AppShell)),
        builder: (_) => AlertDialog(
          content: WindowsUpdatePanel(
            controller: updates,
            onInstall: () async {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Ouvrir le site FuzeVPN'));
    await tester.pumpAndSettle();
    await _expectFailureOnTop(tester, noBrowser);
    await _close(tester, controller);
  });

  Future<void> forgetThisDevice(WidgetTester tester) async {
    await tester.tap(find.byTooltip('Mon compte'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(_key('account-forget-device'));
    await tester.tap(_key('account-forget-device'));
    await tester.pumpAndSettle();
    await tester.tap(_key('account-forget-device-confirm'));
    await tester.pumpAndSettle();
    // Longer than a message that closes by itself.
    await tester.pump(const Duration(seconds: 20));
    await tester.pumpAndSettle();
  }

  const removeElsewhere =
      'L’identité VPN locale est effacée et votre session est fermée. Si ce PC figure encore dans la liste de vos appareils, retirez-le depuis un autre appareil.';
  final signIn = find.widgetWithText(AlertDialog, 'Adresse e-mail');

  for (final late in [false, true]) {
    testWidgets('AUDIT151-101 AUDIT8516-217 the sign-in dialog keeps the '
        'outcome of a forgotten device'
        '${late ? ' that comes after it opened' : ''}', (tester) async {
      final controller = _ForgetController(
        DeviceForgetResult.forgottenLocallyOnly,
        answerDelay: late ? const Duration(seconds: 1) : Duration.zero,
      );
      await _open(tester, controller, size: const Size(1280, 900));
      _spoken(tester);
      await forgetThisDevice(tester);
      expect(
        find
            .descendant(of: signIn, matching: find.text(removeElsewhere))
            .hitTestable(),
        findsOneWidget,
      );
      expect(find.byType(SnackBar), findsNothing);
      expect(
        _spoken(tester).where((text) => text.contains(removeElsewhere)),
        hasLength(1),
      );

      // Said once: the next sign-in has nothing left to report.
      controller
        ..profile = fixture.account
        ..notifyListeners();
      await tester.pumpAndSettle();
      // The form closes by itself once the account is back.
      expect(signIn, findsNothing);
      controller
        ..profile = null
        ..notifyListeners();
      await tester.pumpAndSettle();
      expect(signIn, findsOneWidget);
      expect(find.text(removeElsewhere), findsNothing);
      await _close(tester, controller);
    });
  }

  testWidgets('AUDIT151-101 AUDIT8516-217 the outcome of a forgotten device '
      'stays readable while a protection prevents the sign-in', (tester) async {
    const partial =
        'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.';
    final controller = _ForgetController(
      DeviceForgetResult.forgottenWithLocalCleanupWarning,
      statusAfter: VpnStatus.blocked,
    )..errorAfter = partial;
    await _open(tester, controller, size: const Size(1280, 900));
    await forgetThisDevice(tester);
    expect(signIn, findsNothing);
    expect(
      find
          .descendant(of: find.byType(SnackBar), matching: find.text(partial))
          .hitTestable(),
      findsOneWidget,
    );

    controller
      ..errorMessage = null
      ..vpnStatus = VpnStatus.disconnected
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: signIn, matching: find.text(partial)).hitTestable(),
      findsOneWidget,
    );
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-217 a refused removal stays until it is closed, or '
      'until the next message', (tester) async {
    const refused =
        'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.';
    final controller = _ForgetController(DeviceForgetResult.failed)
      ..deviceErrorMessage = refused;
    await _open(tester, controller, size: const Size(1280, 900));
    await forgetThisDevice(tester);
    expect(find.text(refused).hitTestable(), findsOneWidget);
    await tester.tap(find.text('Fermer'));
    await tester.pumpAndSettle();
    expect(find.text(refused), findsNothing);

    await forgetThisDevice(tester);
    expect(find.text(refused).hitTestable(), findsOneWidget);
    _refuseWindowsActions();
    unawaited(
      requestAppExit(tester.element(find.byType(AppShell)), controller),
    );
    await tester.pumpAndSettle();
    await tester.tap(_key('exit-quit'));
    await tester.pumpAndSettle();
    expect(find.text(refused), findsNothing);
    expect(
      find.text('Impossible de quitter FuzeVPN. Réessayez.').hitTestable(),
      findsOneWidget,
    );
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-217 a refused administrator release stays until it '
      'is closed', (tester) async {
    const refused =
        'Ces identifiants ne sont pas ceux d’un administrateur de ce PC. Rien n’a été modifié.';
    final controller = _OtherAccountController();
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.tap(find.text('Libérer en tant qu’administrateur'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 20));
    await tester.pumpAndSettle();
    expect(find.text(refused).hitTestable(), findsOneWidget);
    await tester.tap(find.text('Fermer'));
    await tester.pumpAndSettle();
    expect(find.text(refused), findsNothing);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-206 a protection that could not be saved is read '
      'aloud', (tester) async {
    final controller = _SignedInController(store: _SlowStore()..fail = true);
    await _open(tester, controller, size: const Size(1280, 900));
    await _openSettings(tester, 'privacy');
    _spoken(tester);
    await tester.tap(find.text('Kill switch'));
    await tester.pumpAndSettle();
    expect(controller.killSwitchEnabled, isTrue);
    expect(_spoken(tester), [
      'Les réglages de sécurité n’ont pas pu être enregistrés.',
    ]);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-206 the VPN state and its reason are read together, '
      'and only once no dialog hides them', (tester) async {
    const status =
        'État VPN : Connexion impossible\nLa connexion nécessite votre attention. Consultez le diagnostic.';
    const reason = 'La connexion VPN a échoué. Réessayez.';
    final controller = await _open(
      tester,
      _ShellController(),
      size: const Size(1280, 900),
    );
    await tester.pumpAndSettle();
    // A page that opens is read by its own navigation.
    expect(_spoken(tester), isEmpty);
    controller
      ..vpnStatus = VpnStatus.error
      ..errorMessage = reason
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(_spoken(tester), ['$status\nÀ vérifier\n$reason']);
    controller.notifyListeners();
    await tester.pumpAndSettle();
    expect(_spoken(tester), isEmpty);

    unawaited(
      showDialog<void>(
        context: tester.element(find.byType(AppShell)),
        builder: (_) => const AlertDialog(content: Text('Dialogue')),
      ),
    );
    await tester.pumpAndSettle();
    controller
      ..vpnStatus = VpnStatus.disconnected
      ..errorMessage = null
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(_spoken(tester), isEmpty);
    Navigator.of(tester.element(find.text('Dialogue'))).pop();
    await tester.pumpAndSettle();
    expect(_spoken(tester), [
      'État VPN : Non protégé\nVotre trafic utilise actuellement votre connexion Internet normale.',
    ]);
    await _close(tester, controller);
  });

  // A click on the notification-area icon shows the connection page, an entry
  // of its menu another one, even while a confirmation is open.
  DeviceEnrollmentIssue issue(DeviceEnrollmentIssueKind kind) =>
      DeviceEnrollmentIssue(kind: kind, title: 'Titre', message: 'Message');
  for (final (name, section, prepare, open, confirm, started) in [
    (
      'the removal of a device',
      AppSection.devices,
      null,
      _key('device-remove-device-other'),
      'Retirer',
      'revoke device-other',
    ),
    (
      'the installation of an update',
      AppSection.settings,
      null,
      find.text('Installer maintenant'),
      'Installer maintenant',
      'install',
    ),
    (
      'a server change',
      AppSection.locations,
      null,
      _key('location-select-country-DE'),
      'Changer de serveur',
      'move',
    ),
    (
      'a new identity',
      AppSection.connection,
      issue(DeviceEnrollmentIssueKind.deviceIdentityRevoked),
      find.text('Créer une nouvelle identité'),
      'Continuer',
      'identity',
    ),
    (
      'another attempt',
      AppSection.connection,
      issue(DeviceEnrollmentIssueKind.nodeUnavailable),
      find.text('Voir les options'),
      'Réessayer',
      'retry',
    ),
  ]) {
    testWidgets('AUDIT151-99 $name confirmed after the notification area '
        'changed the page still runs', (tester) async {
      final controller = _ConfirmedController()
        ..section = section
        ..deviceEnrollmentIssue = prepare;
      await _open(tester, controller, size: const Size(1280, 900));
      await tester.pumpAndSettle();
      if (section == AppSection.settings) {
        await tester.tap(_key('settings-category-updates'));
        await tester.pumpAndSettle();
      }
      await tester.ensureVisible(open.first);
      await tester.tap(open.first);
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(controller.started, isEmpty);

      controller.selectSection(
        section == AppSection.connection
            ? AppSection.help
            : AppSection.connection,
      );
      await tester.pumpAndSettle();
      // The page that asked is gone.
      if (section != AppSection.settings) expect(open, findsNothing);
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text(confirm),
        ),
      );
      await tester.pumpAndSettle();
      expect(controller.started, [started]);
      if (section == AppSection.devices) {
        expect(
          find.text(
            'Appareil retiré. La révocation est en cours de propagation.',
          ),
          findsOneWidget,
        );
      }
      expect(tester.takeException(), isNull);
      await _close(tester, controller);
    });
  }

  testWidgets('AUDIT151-99 another protocol chosen after the notification '
      'area changed the page is still used', (tester) async {
    final controller = _ConfirmedController()
      ..locations = const [_everyProtocol]
      ..selectedLocation = _everyProtocol
      ..openVpnRuntimeAvailable = true
      ..protocolPreference = VpnProtocolPreference.amneziaWg
      ..vpnProtocol = VpnProtocol.amneziaWg
      ..errorMessage = 'La connexion VPN a échoué.';
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.pumpAndSettle();
    final open = find.widgetWithText(OutlinedButton, 'Protocole VPN');
    await tester.ensureVisible(open);
    await tester.tap(open);
    await tester.pumpAndSettle();
    expect(find.byType(SimpleDialog), findsOneWidget);
    controller.selectSection(AppSection.help);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(SimpleDialogOption, 'WireGuard'));
    await tester.pumpAndSettle();
    expect(controller.started, ['protocol wireGuard']);
    await _close(tester, controller);
  });

  testWidgets('AUDIT151-99 a cleanup confirmed after the notification area '
      'changed the page still runs', (tester) async {
    final controller = _ConfirmedController()
      ..section = AppSection.help
      ..diagnosticResults = {
        'checks': const [
          {'id': 'service_availability', 'result': 'failed'},
        ],
        'runtime': const {
          'presence': 'present',
          'cleanup_eligible': true,
          'owned_by_another_user': false,
        },
      };
    var repairs = 0;
    controller.addListener(() {
      if (controller.diagnosticRepairRunning) repairs++;
    });
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.pumpAndSettle();
    final open = find.text('Terminer la déconnexion');
    await tester.ensureVisible(open);
    await tester.tap(open);
    await tester.pumpAndSettle();
    controller.selectSection(AppSection.connection);
    await tester.pumpAndSettle();
    expect(repairs, 0);
    await tester.tap(open);
    await tester.pump();
    expect(repairs, greaterThan(0));
    await tester.pump(const Duration(seconds: 30));
    expect(tester.takeException(), isNull);
    await _close(tester, controller);
  });

  testWidgets('AUDIT151-99 a removal confirmed once the account is gone does '
      'nothing', (tester) async {
    final controller = _ConfirmedController()..section = AppSection.devices;
    await _open(tester, controller, size: const Size(1280, 900));
    await tester.pumpAndSettle();
    await tester.tap(_key('device-remove-device-other'));
    await tester.pumpAndSettle();
    controller
      ..profile = fixture.account
      ..selectSection(AppSection.connection);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Retirer'));
    await tester.pumpAndSettle();
    expect(controller.started, isEmpty);
    await _close(tester, controller);
  });
}
