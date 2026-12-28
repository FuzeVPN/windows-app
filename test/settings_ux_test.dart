// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';
import 'package:fuzevpn_windows/windows_update_panel.dart';

import 'support/audit_fixtures.dart' as fixtures;

/// The Run value and, apart from it, the choice made in Windows itself.
class _StartupWindow extends fixtures.ProbeWindow {
  _StartupWindow({
    this.enabled = true,
    this.blocked = true,
    this.otherCopy = false,
  });
  bool enabled;
  bool blocked;
  bool otherCopy;
  bool refuseChanges = false;
  @override
  Future<bool> isLaunchAtStartupEnabled() async => enabled;
  @override
  Future<bool> isLaunchAtStartupBlocked() async => enabled && blocked;
  @override
  Future<bool> isOtherCopyLaunchedAtStartup() async => otherCopy;
  @override
  Future<void> setLaunchAtStartup(bool value) async {
    if (refuseChanges) throw PlatformException(code: 'startup_update_failed');
    enabled = value;
    // The Run value is shared: this copy replaces the other one.
    if (value) otherCopy = false;
  }
}

class _SettingsController extends AppController {
  _SettingsController({fixtures.ProbeWindow? window, super.browserLauncher})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: window ?? fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    profile = fixtures.account;
    language = AppLanguage.french;
    section = AppSection.settings;
    isInitialized = true;
  }

  @override
  Future<void> initialize() async {}

  void rebuild() => notifyListeners();
}

/// Another Windows account holds the VPN: this one cannot disconnect it.
class _OtherSessionController extends _SettingsController {
  @override
  bool get runtimeOwnedByAnotherUser => true;
}

Finder _category(String name) =>
    find.byKey(ValueKey('settings-category-$name'));

Future<void> _select(WidgetTester tester, String name) async {
  await tester.tap(_category(name));
  await tester.pumpAndSettle();
  expect(tester.widget<ChoiceChip>(_category(name)).selected, isTrue);
}

void main() {
  testWidgets('AUDIT-U06 - resizing preserves the settings category', (
    tester,
  ) async {
    final app = _SettingsController();
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 420);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    await _select(tester, 'connection');
    final panel = find.byKey(const ValueKey('settings-content-connection'));
    expect(panel, findsOneWidget);
    final scroller = find
        .descendant(of: panel, matching: find.byType(Scrollable))
        .first;
    final scroll = tester.state<ScrollableState>(scroller);
    scroll.position.jumpTo(48);
    await tester.pumpAndSettle();
    expect(scroll.position.pixels, 48);
    tester.view.physicalSize = const Size(1024, 420);
    await tester.pumpAndSettle();
    expect(app.section, AppSection.settings);
    expect(panel, findsOneWidget);
    expect(tester.widget<ChoiceChip>(_category('connection')).selected, isTrue);
    expect(tester.state<ScrollableState>(scroller).position.pixels, 48);
    tester.view.physicalSize = const Size(1280, 420);
    await tester.pumpAndSettle();
    expect(tester.state<ScrollableState>(scroller).position.pixels, 48);
  });

  Future<void> mount(WidgetTester tester, _SettingsController app) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 720);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
  }

  testWidgets('settings categories give direct access to every existing option', (
    tester,
  ) async {
    final app = _SettingsController();
    await mount(tester, app);
    expect(find.byType(ChoiceChip), findsNWidgets(4));
    expect(find.byType(SegmentedButton<ThemeMode>), findsOneWidget);
    expect(find.byType(DropdownButtonFormField<AppLanguage>), findsOneWidget);
    expect(
      find.widgetWithText(SwitchListTile, 'Lancer avec Windows'),
      findsOneWidget,
    );
    expect(
      find.widgetWithText(SwitchListTile, 'Notifications Windows'),
      findsOneWidget,
    );
    expect(find.widgetWithText(SwitchListTile, 'Kill switch'), findsNothing);

    await _select(tester, 'connection');
    expect(
      find.widgetWithText(SwitchListTile, 'Connexion au démarrage'),
      findsOneWidget,
    );
    expect(
      find.widgetWithText(SwitchListTile, 'Reconnexion automatique'),
      findsOneWidget,
    );
    expect(find.byType(SegmentedButton<VpnProtocolPreference>), findsOneWidget);
    expect(find.byType(SegmentedButton<ThemeMode>), findsNothing);

    await _select(tester, 'privacy');
    for (final label in [
      'Kill switch',
      'Protection DNS',
      'Protection WebRTC',
    ]) {
      expect(find.widgetWithText(SwitchListTile, label), findsOneWidget);
    }
    // The diagnostic consent lives in the Diagnostics tab, not in Settings.
    expect(
      find.widgetWithText(
        SwitchListTile,
        'Envoyer automatiquement les rapports d’erreurs importants',
      ),
      findsNothing,
    );
    expect(
      find.text(
        'Codes d’erreur et contexte technique liés à votre compte. Conservation sur le serveur : 30 jours. Aucun journal brut ni historique de navigation.',
      ),
      findsNothing,
    );
    expect(find.text('Rapports techniques facultatifs.'), findsNothing);
    await _select(tester, 'updates');
    expect(find.byType(WindowsUpdatePanel), findsOneWidget);
    final content = find.byKey(const ValueKey('settings-content-updates'));
    expect(
      find.descendant(of: content, matching: find.text('Gérer mon compte')),
      findsNothing,
    );
    expect(
      find.descendant(of: content, matching: find.text('Se déconnecter')),
      findsNothing,
    );
    expect(app.vpnStatus, VpnStatus.disconnected);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'AUDIT151-51 a launch that Windows blocks is not shown as working',
    (tester) async {
      final window = _StartupWindow();
      final opened = <Uri>[];
      final app = _SettingsController(
        window: window,
        browserLauncher: (url) async {
          opened.add(url);
          return true;
        },
      )..launchWithWindows = true;
      await mount(tester, app);
      final tile = find.widgetWithText(SwitchListTile, 'Lancer avec Windows');
      final notice = find.text(
        'Windows bloque ce lancement. Pour l’autoriser, activez FuzeVPN dans les paramètres de Windows : Applications, puis Démarrage.',
      );
      final open = find.byKey(const ValueKey('open-windows-startup-apps'));
      expect(tester.widget<SwitchListTile>(tile).value, isTrue);
      expect(notice, findsOneWidget);

      await tester.ensureVisible(open);
      await tester.tap(open);
      await tester.pumpAndSettle();
      expect(opened, [Uri.parse('ms-settings:startupapps')]);

      // Back from the Windows settings, where the launch was allowed.
      window.blocked = false;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(notice, findsNothing);
      expect(open, findsNothing);
      expect(tester.widget<SwitchListTile>(tile).value, isTrue);

      // Windows keeps its refusal while FuzeVPN's own switch is off.
      await tester.tap(tile);
      await tester.pumpAndSettle();
      window.blocked = true;
      expect(notice, findsNothing);
      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(window.enabled, isTrue);
      expect(notice, findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'AUDIT8516-326 another copy that starts with Windows is shown',
    (tester) async {
      final window = _StartupWindow(
        enabled: false,
        blocked: false,
        otherCopy: true,
      );
      final app = _SettingsController(window: window);
      await mount(tester, app);
      final tile = find.widgetWithText(SwitchListTile, 'Lancer avec Windows');
      final notice = find.text(
        'Une autre copie de FuzeVPN se lance avec Windows. Activez cette option pour lancer celle-ci à la place.',
      );
      expect(tester.widget<SwitchListTile>(tile).value, isFalse);
      expect(notice, findsOneWidget);

      window.refuseChanges = true;
      await tester.ensureVisible(tile);
      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(tester.widget<SwitchListTile>(tile).value, isFalse);
      expect(notice, findsOneWidget);

      window.refuseChanges = false;
      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(window.enabled, isTrue);
      expect(tester.widget<SwitchListTile>(tile).value, isTrue);
      expect(notice, findsNothing);

      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(notice, findsNothing);

      // Meanwhile the option was turned on in the other copy.
      window.otherCopy = true;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(notice, findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'category access remains visible after scrolling a compact window',
    (tester) async {
      final app = _SettingsController();
      await mount(tester, app);
      tester.view.physicalSize = const Size(640, 360);
      await tester.pumpAndSettle();
      final before = tester.getTopLeft(_category('privacy'));
      await tester.drag(
        find.byKey(const ValueKey('settings-content-general')),
        const Offset(0, -600),
      );
      await tester.pumpAndSettle();
      expect(tester.getTopLeft(_category('privacy')), before);
      await _select(tester, 'privacy');
      expect(
        find.widgetWithText(SwitchListTile, 'Kill switch'),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('category navigation preserves connection protection guards', (
    tester,
  ) async {
    final app = _SettingsController()
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = VpnProtocol.wireGuard;
    await mount(tester, app);
    await _select(tester, 'privacy');
    for (final label in [
      'Kill switch',
      'Protection DNS',
      'Protection WebRTC',
    ]) {
      expect(
        tester
            .widget<SwitchListTile>(find.widgetWithText(SwitchListTile, label))
            .onChanged,
        isNull,
      );
    }
    expect(
      find.text('Déconnectez le VPN pour modifier ces protections.'),
      findsOneWidget,
    );
    await _select(tester, 'connection');
    expect(
      tester
          .widget<SegmentedButton<VpnProtocolPreference>>(
            find.byType(SegmentedButton<VpnProtocolPreference>),
          )
          .onSelectionChanged,
      isNull,
    );
    expect(
      tester
          .widget<SwitchListTile>(
            find.widgetWithText(SwitchListTile, 'Reconnexion automatique'),
          )
          .onChanged,
      isNotNull,
    );
    expect(app.vpnStatus, VpnStatus.connected);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'compact selector opens privacy and updates at 200 percent text in pt-BR',
    (tester) async {
      final app = _SettingsController()
        ..language = AppLanguage.brazilianPortuguese;
      final strings = AppStrings.forLanguage(AppLanguage.brazilianPortuguese);
      await mount(tester, app);
      tester.view.physicalSize = const Size(640, 360);
      tester.platformDispatcher.textScaleFactorTestValue = 2;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await tester.pumpAndSettle();

      final selector = find.byKey(const ValueKey('settings-category-selector'));
      expect(selector, findsOneWidget);
      expect(find.byType(ChoiceChip), findsNothing);
      expect(tester.takeException(), isNull);

      Future<void> selectCategory(String label) async {
        await tester.tap(selector);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        final option = find.text(strings.text(label)).last;
        await tester.ensureVisible(option);
        await tester.tap(option);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      }

      await selectCategory('Sécurité');
      final privacy = find.byKey(const ValueKey('settings-content-privacy'));
      expect(privacy, findsOneWidget);
      for (final label in [
        'Kill switch',
        'Protection DNS',
        'Protection WebRTC',
      ]) {
        expect(
          find.descendant(
            of: privacy,
            matching: find.widgetWithText(SwitchListTile, strings.text(label)),
          ),
          findsOneWidget,
        );
      }

      await selectCategory('Mises à jour');
      final updates = find.byKey(const ValueKey('settings-content-updates'));
      expect(updates, findsOneWidget);
      expect(find.byType(WindowsUpdatePanel), findsOneWidget);
      expect(
        find.descendant(
          of: updates,
          matching: find.text(strings.text('Rechercher une mise à jour')),
        ),
        findsOneWidget,
      );
      expect(privacy, findsNothing);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'all settings categories fit narrow and desktop windows in ten languages',
    (tester) async {
      final app = _SettingsController();
      await mount(tester, app);
      for (final size in [const Size(640, 360), const Size(1440, 900)]) {
        tester.view.physicalSize = size;
        for (final language in AppLanguage.values.where(
          (value) => value != AppLanguage.system,
        )) {
          app.language = language;
          app.rebuild();
          await tester.pumpAndSettle();
          for (final category in [
            'general',
            'connection',
            'privacy',
            'updates',
          ]) {
            await _select(tester, category);
            expect(
              tester.takeException(),
              isNull,
              reason: '$size / $language / $category',
            );
          }
        }
      }
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('AUDIT8516-239 the AmneziaWG notice tells a missing engine from '
      'a missing location', (tester) async {
    final notice = find.byKey(const ValueKey('protocol-notice'));
    String? shown() => tester.widget<Text>(notice).data;
    final app = _SettingsController()
      ..protocolPreference = VpnProtocolPreference.amneziaWg
      ..isLoadingLocations = false;
    await mount(tester, app);
    await _select(tester, 'connection');
    expect(shown(), 'AmneziaWG est indisponible sur cet ordinateur.');
    await tester.pumpWidget(const SizedBox.shrink());
  });

  // The service confines the traffic of an AmneziaWG attempt whatever the
  // setting (options.amneziawg in network_protection_lifecycle.h).
  testWidgets('AUDIT8516-247 the kill switch text names the AmneziaWG '
      'exception', (tester) async {
    await mount(tester, _SettingsController()..killSwitchEnabled = false);
    await _select(tester, 'privacy');
    expect(
      find.textContaining('rien n’est bloqué hors connexion'),
      findsNothing,
    );
    expect(
      find.textContaining(
        'Sans lui, Internet reste accessible hors connexion, sauf le temps qu’une connexion AmneziaWG s’établisse.',
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  // Windows' own DHCP and DNS services stay reachable from the virtual
  // networks that exist when the protection is installed
  // (network_protection_host_services.h).
  testWidgets('AUDIT8516-248 the local network note does not deny an address '
      'to every new virtual machine', (tester) async {
    await mount(tester, _SettingsController());
    await _select(tester, 'privacy');
    final note = find.descendant(
      of: find.byKey(const ValueKey('settings-local-network-note')),
      matching: find.byType(Text),
    );
    final text = tester.widget<Text>(note).data!;
    expect(text, isNot(contains('nouvelles machines virtuelles')));
    expect(text, contains('est injoignable'));
    expect(text, contains('« Accès au réseau local »'));
    expect(
      text,
      endsWith(
        'Si une machine virtuelle ou un partage de connexion démarré pendant le VPN n’obtient pas d’adresse, reconnectez le VPN ou utilisez ce même réglage.',
      ),
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  // The service blocks DNS outside the tunnel whatever the setting, and
  // nothing is ever asked from an OpenVPN server.
  testWidgets('AUDIT8516-249 the DNS protection text promises no request to '
      'the servers', (tester) async {
    await mount(tester, _SettingsController());
    await _select(tester, 'privacy');
    expect(find.textContaining('serveurs OpenVPN'), findsNothing);
    expect(
      find.descendant(
        of: find.widgetWithText(SwitchListTile, 'Protection DNS'),
        matching: find.text(
          'Connecté, le DNS hors du tunnel est toujours bloqué, que ce réglage soit activé ou non.',
        ),
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  // AddSplitTunnelDomainFilters (network_protection.cpp) installs nothing for
  // an included domain without the kill switch, even with the tunnel up.
  testWidgets('AUDIT8516-250 an included domain without the kill switch is '
      'said to be reachable outside the VPN', (tester) async {
    final note = find.byKey(const ValueKey('split-tunnel-open-domain-note'));
    final settings = SplitTunnelSettings.disabled.copyWith(enabled: true);
    SplitTunnelSettings listed(SplitTunnelMode mode, String entry) =>
        settings.copyWith(mode: mode).withAddedEntry(entry, error: fail)!;
    final app = _SettingsController()
      ..killSwitchEnabled = false
      ..splitTunnel = listed(SplitTunnelMode.include, 'example.com');
    await mount(tester, app);
    await _select(tester, 'privacy');
    expect(note, findsOneWidget);
    expect(
      find.descendant(
        of: note,
        matching: find.text(
          'Sans kill switch, certains programmes peuvent joindre les domaines de la liste hors du VPN, même quand il est connecté. Activez le kill switch pour l’empêcher.',
        ),
      ),
      findsOneWidget,
    );

    // The kill switch blocks these addresses outside the tunnel, a listed
    // range is always blocked there, and an excluded domain is meant to leave.
    for (final (killSwitch, split) in [
      (true, listed(SplitTunnelMode.include, 'example.com')),
      (false, listed(SplitTunnelMode.include, '198.51.100.0/24')),
      (false, listed(SplitTunnelMode.exclude, 'example.com')),
    ]) {
      app
        ..killSwitchEnabled = killSwitch
        ..splitTunnel = split
        ..rebuild();
      await tester.pumpAndSettle();
      expect(note, findsNothing, reason: '$killSwitch ${split.mode.name}');
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final status in [VpnStatus.connected, VpnStatus.blocked]) {
    testWidgets('AUDIT8516-251 settings locked by another account name it '
        '(${status.name})', (tester) async {
      final app = _OtherSessionController()..vpnStatus = status;
      await mount(tester, app);
      await _select(tester, 'privacy');
      expect(
        tester
            .widget<SwitchListTile>(
              find.widgetWithText(SwitchListTile, 'Kill switch'),
            )
            .onChanged,
        isNull,
      );
      expect(find.textContaining('Déconnectez le VPN pour'), findsNothing);
      // Under the protections and split tunneling; the ad blocker, which
      // cannot be read either, already said it.
      expect(find.text(otherSessionMessage), findsNWidgets(3));
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('AUDIT8516-375 so does the protocol locked by another account '
        '(${status.name})', (tester) async {
      final app = _OtherSessionController()..vpnStatus = status;
      await mount(tester, app);
      await _select(tester, 'connection');
      expect(find.text(otherSessionMessage), findsOneWidget);
      // This window cannot disconnect the tunnel of another account.
      expect(
        find.text('Déconnectez-vous avant de modifier le protocole VPN.'),
        findsNothing,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  // Without the kill switch, the service releases every filter when the
  // tunnel is lost: the inclusion text must not promise otherwise.
  for (final (mode, expected) in [
    (
      SplitTunnelMode.include,
      'Seules les adresses de la liste passent par le VPN. Le reste utilise votre connexion habituelle. Sans kill switch, les adresses de la liste peuvent sortir hors du VPN pendant une coupure ou une reconnexion. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.',
    ),
    (
      SplitTunnelMode.exclude,
      'Tout passe par le VPN, sauf les adresses de la liste.',
    ),
  ]) {
    testWidgets('the ${mode.name} mode text says what can leave the VPN', (
      tester,
    ) async {
      final app = _SettingsController()
        ..killSwitchEnabled = false
        ..splitTunnel = SplitTunnelSettings.disabled.copyWith(
          enabled: true,
          mode: mode,
        );
      await mount(tester, app);
      await _select(tester, 'privacy');
      expect(find.text(expected), findsOneWidget);
      expect(find.textContaining('même sans kill switch'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }
}
