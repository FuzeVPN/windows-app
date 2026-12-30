// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/dns_filter.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixture;

/// Saves the protections in memory.
class _Store extends fixture.ProbeStore {
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async {}
  @override
  Future<void> saveIpv4Only(bool value) async {}
  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) async {}
}

/// Holds each exchange about the ad blocker until the test answers it.
class _Api extends fixture.ProbeApi {
  final reads = <Completer<DnsFilterSettings>>[];
  final writes = <bool>[];
  Completer<DnsFilterSettings> write = Completer();

  @override
  Future<DnsFilterSettings> dnsFilter(String token) {
    reads.add(Completer());
    return reads.last.future;
  }

  @override
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) {
    writes.add(enabled);
    return (write = Completer()).future;
  }
}

/// Holds the file picker of Windows open until the test answers it.
class _Window extends fixture.ProbeWindow {
  Completer<String?> picker = Completer();

  @override
  Future<String?> pickSplitTunnelApplication({required String title}) =>
      (picker = Completer()).future;
}

class _Settings extends AppController {
  _Settings({_Api? api, _Window? window})
    : super(
        api: api ?? _Api(),
        store: _Store(),
        window: window ?? fixture.ProbeWindow(),
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
      ) {
    profile = fixture.account;
    language = AppLanguage.french;
    section = AppSection.settings;
    isInitialized = true;
    locations = const [fixture.source];
    selectedLocation = fixture.source;
    isLoadingLocations = false;
  }

  @override
  Future<void> initialize() async {}

  bool sessionPending = false;
  @override
  bool get savedSessionVerificationPending => sessionPending;

  void rebuild() => notifyListeners();
}

const _on = DnsFilterSettings(adBlocking: true, available: true);
const _off = DnsFilterSettings(adBlocking: false, available: true);

Finder _key(String key) => find.byKey(ValueKey(key));

Future<void> _open(
  WidgetTester tester,
  _Settings controller,
  String category,
) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1000, 900);
  addTearDown(tester.view.reset);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
  await tester.tap(_key('settings-category-$category'));
  await tester.pumpAndSettle();
}

Future<void> _close(WidgetTester tester, AppController controller) async {
  await tester.pumpWidget(const SizedBox.shrink());
  controller.dispose();
}

Future<void> _press(WidgetTester tester, LogicalKeyboardKey key) async {
  await tester.sendKeyEvent(key);
  await tester.pumpAndSettle();
}

FocusNode get _focused => FocusManager.instance.primaryFocus!;

/// The keyboard focus is on, or in, [control].
Matcher get _hasFocus => predicate<Finder>(
  (control) =>
      control.evaluate().length == 1 &&
      (_focused.context == control.evaluate().single ||
          find
              .descendant(
                of: control,
                matching: find.byElementPredicate(
                  (element) => element == _focused.context,
                ),
              )
              .evaluate()
              .isNotEmpty),
  'has the keyboard focus',
);

void main() {
  for (final status in [VpnStatus.connected, VpnStatus.blocked]) {
    testWidgets('AUDIT8516-223 the protocol locked while ${status.name} says '
        'how to change it', (tester) async {
      const reason = 'Déconnectez-vous avant de modifier le protocole VPN.';
      final controller = _Settings()..vpnStatus = status;
      await _open(tester, controller, 'connection');
      bool locked() =>
          tester
              .widget<SegmentedButton<VpnProtocolPreference>>(
                find.byType(SegmentedButton<VpnProtocolPreference>),
              )
              .onSelectionChanged ==
          null;

      expect(locked(), isTrue);
      expect(find.text(reason), findsOneWidget);
      controller
        ..vpnStatus = VpnStatus.disconnected
        ..rebuild();
      await tester.pumpAndSettle();
      expect(locked(), isFalse);
      expect(find.text(reason), findsNothing);
      await _close(tester, controller);
    });
  }

  for (final (state, pending, reason) in [
    (
      'the saved session is verified',
      true,
      'Votre compte est en cours de vérification.',
    ),
    (
      'the account signs in',
      false,
      'Connectez-vous à votre compte pour régler ce bloqueur.',
    ),
  ]) {
    testWidgets('AUDIT8516-222 the ad blocker is read once $state', (
      tester,
    ) async {
      final api = _Api();
      final controller = _Settings(api: api)
        ..profile = null
        ..sessionPending = pending
        // Connected, the page is not covered by the sign-in dialog.
        ..vpnStatus = VpnStatus.connected;
      await _open(tester, controller, 'privacy');
      final toggle = _key('ad-blocker-enabled');
      expect(find.text(reason), findsOneWidget);
      expect(tester.widget<SwitchListTile>(toggle).onChanged, isNull);
      expect(api.reads, isEmpty);

      controller
        ..sessionPending = false
        ..profile = fixture.account
        ..rebuild();
      await tester.pumpAndSettle();
      expect(find.text(reason), findsNothing);
      expect(api.reads, hasLength(1));
      controller.rebuild();
      await tester.pumpAndSettle();
      expect(api.reads, hasLength(1));
      api.reads.last.complete(_on);
      await tester.pumpAndSettle();
      expect(tester.widget<SwitchListTile>(toggle).value, isTrue);
      expect(tester.widget<SwitchListTile>(toggle).onChanged, isNotNull);
      controller.rebuild();
      await tester.pumpAndSettle();
      expect(api.reads, hasLength(1));
      await _close(tester, controller);
    });
  }

  testWidgets('AUDIT8516-222 a failed reading waits for « Réessayer »', (
    tester,
  ) async {
    final api = _Api();
    final controller = _Settings(api: api);
    await _open(tester, controller, 'privacy');
    api.reads.single.completeError(const FormatException('invalid'));
    await tester.pumpAndSettle();
    controller.rebuild();
    await tester.pumpAndSettle();
    expect(api.reads, hasLength(1));
    expect(_key('ad-blocker-retry'), findsOneWidget);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-214 each removal button names its entry', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    try {
      var settings = SplitTunnelSettings.disabled.copyWith(enabled: true);
      for (final path in [r'C:\Games\play.exe', r'D:\Tools\play.exe']) {
        settings = settings.withAddedApp(path, error: fail)!;
      }
      for (final entry in ['192.0.2.0/24', '198.51.100.0/24', 'example.com']) {
        settings = settings.withAddedEntry(entry, error: fail)!;
      }
      final controller = _Settings()..splitTunnel = settings;
      await _open(tester, controller, 'privacy');
      final buttons = find.byIcon(Icons.close);
      final labels = <String>[];
      for (var index = 0; index < buttons.evaluate().length; index++) {
        await tester.ensureVisible(buttons.at(index));
        await tester.pump();
        final node = tester.getSemantics(buttons.at(index));
        expect(node, isSemantics(isButton: true, hasTapAction: true));
        // The tooltip, for the mouse, would only repeat the label.
        expect(node.tooltip, isEmpty);
        labels.add(node.label);
      }
      expect(labels, [
        r'Retirer, play.exe, C:\Games\play.exe',
        r'Retirer, play.exe, D:\Tools\play.exe',
        'Retirer, 192.0.2.0/24',
        'Retirer, 198.51.100.0/24',
        'Retirer, example.com',
      ]);
      expect(find.byTooltip('Retirer'), findsNWidgets(labels.length));
      await _close(tester, controller);
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('AUDIT8516-214 each favorite button names its server', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    try {
      final controller = _Settings()
        ..locations = const [fixture.source, fixture.target]
        ..favoriteLocationIds = {'source'}
        ..recentLocationIds = ['source', 'target']
        ..section = AppSection.locations;
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1000, 900);
      addTearDown(tester.view.reset);
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.enterText(_key('location-search'), 'Germany');
      await tester.pumpAndSettle();
      String label(IconData icon) =>
          tester.getSemantics(find.byIcon(icon).last).label;
      expect(label(Icons.star), 'Retirer des favoris, Source');
      expect(label(Icons.star_border), 'Ajouter aux favoris, Target');
      await _close(tester, controller);
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('AUDIT8516-209 a second press on the ad blocker being saved '
      'changes nothing else', (tester) async {
    final api = _Api();
    final controller = _Settings(api: api);
    await _open(tester, controller, 'privacy');
    api.reads.single.complete(_off);
    await tester.pumpAndSettle();
    final toggle = _key('ad-blocker-enabled');
    Focus.of(tester.element(find.text('IPv4 uniquement'))).requestFocus();
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.tab);
    expect(toggle, _hasFocus);

    await _press(tester, LogicalKeyboardKey.space);
    expect(api.writes, [true]);
    expect(toggle, _hasFocus);
    await _press(tester, LogicalKeyboardKey.space);
    expect(controller.ipv4OnlyEnabled, isFalse);
    expect(api.writes, [true]);

    api.write.complete(_on);
    await tester.pumpAndSettle();
    expect(toggle, _hasFocus);
    await _press(tester, LogicalKeyboardKey.space);
    expect(api.writes, [true, false]);
    api.write.complete(_off);
    await tester.pumpAndSettle();
    expect(controller.adBlockingShown, isFalse);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-209 the focus leaves a control that stays disabled '
      'only when it is moved', (tester) async {
    final api = _Api();
    final controller = _Settings(api: api);
    await _open(tester, controller, 'privacy');
    api.reads.single.complete(_off);
    await tester.pumpAndSettle();
    final toggle = _key('ad-blocker-enabled');
    Focus.of(tester.element(find.text('Bloquer la pub et le pistage')))
        .requestFocus();
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.space);
    expect(toggle, _hasFocus);
    await _press(tester, LogicalKeyboardKey.tab);
    expect(_key('split-tunnel-enabled'), _hasFocus);
    // Disabled, it is skipped again like any other.
    await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
    await _press(tester, LogicalKeyboardKey.tab);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
    expect(find.widgetWithText(SwitchListTile, 'IPv4 uniquement'), _hasFocus);
    api.write.complete(_on);
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.tab);
    expect(toggle, _hasFocus);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-209 reading the ad blocker again keeps the focus on '
      'the button, then gives it to the switch', (tester) async {
    final api = _Api();
    final controller = _Settings(api: api);
    await _open(tester, controller, 'privacy');
    api.reads.last.completeError(const FormatException('invalid'));
    await tester.pumpAndSettle();
    const failure =
        'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.';
    expect(find.text(failure), findsOneWidget);
    final retry = _key('ad-blocker-retry');
    Focus.of(tester.element(find.text('IPv4 uniquement'))).requestFocus();
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.tab);
    expect(retry, _hasFocus);

    await _press(tester, LogicalKeyboardKey.enter);
    expect(api.reads, hasLength(2));
    expect(find.text(failure), findsNothing);
    expect(retry, _hasFocus);
    await _press(tester, LogicalKeyboardKey.enter);
    expect(controller.ipv4OnlyEnabled, isFalse);
    expect(api.reads, hasLength(2));

    // A new failure is read aloud again.
    tester.takeAnnouncements();
    api.reads.last.completeError(const FormatException('invalid'));
    await tester.pumpAndSettle();
    expect(tester.takeAnnouncements().single.message, failure);
    expect(retry, _hasFocus);

    await _press(tester, LogicalKeyboardKey.enter);
    expect(api.reads, hasLength(3));
    api.reads.last.complete(_off);
    await tester.pumpAndSettle();
    expect(retry, findsNothing);
    expect(_key('ad-blocker-enabled'), _hasFocus);
    expect(controller.ipv4OnlyEnabled, isFalse);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-209 a second press after removing an address removes '
      'nothing else', (tester) async {
    var settings = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      mode: SplitTunnelMode.include,
    );
    for (final entry in ['192.0.2.0/24', '198.51.100.0/24', 'example.com']) {
      settings = settings.withAddedEntry(entry, error: fail)!;
    }
    final controller = _Settings()..splitTunnel = settings;
    await _open(tester, controller, 'privacy');
    List<String> entries() => [
      for (final range in controller.splitTunnel.ranges) range.cidr,
      for (final domain in controller.splitTunnel.domains) domain.name,
    ];
    final first = _key('split-tunnel-range-192.0.2.0/24');
    final last = _key('split-tunnel-domain-example.com');
    await tester.ensureVisible(last);
    Focus.of(
      tester.element(
        find.descendant(of: first, matching: find.byIcon(Icons.close)),
      ),
    ).requestFocus();
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.tab);

    await _press(tester, LogicalKeyboardKey.enter);
    expect(entries(), ['192.0.2.0/24', 'example.com']);
    expect(last, _hasFocus);
    await _press(tester, LogicalKeyboardKey.enter);
    await _press(tester, LogicalKeyboardKey.space);
    expect(entries(), ['192.0.2.0/24', 'example.com']);

    // Tab goes on from there, to the button of that entry.
    await _press(tester, LogicalKeyboardKey.tab);
    expect(last, _hasFocus);
    await _press(tester, LogicalKeyboardKey.enter);
    expect(entries(), ['192.0.2.0/24']);
    expect(first, _hasFocus);
    await _press(tester, LogicalKeyboardKey.enter);
    expect(entries(), ['192.0.2.0/24']);

    await _press(tester, LogicalKeyboardKey.tab);
    await _press(tester, LogicalKeyboardKey.enter);
    expect(entries(), isEmpty);
    final empty = find.text(
      'Ajoutez au moins une adresse : sinon, tout le trafic passe par le VPN.',
    );
    expect(
      find.ancestor(of: empty, matching: find.byType(Focus)).first,
      _hasFocus,
    );
    await _press(tester, LogicalKeyboardKey.enter);
    expect(controller.splitTunnel.enabled, isTrue);
    expect(controller.splitTunnel.mode, SplitTunnelMode.include);
    await _press(tester, LogicalKeyboardKey.tab);
    expect(_key('split-tunnel-range-field'), _hasFocus);
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-209 a second press after removing the last '
      'application does not open the local network', (tester) async {
    final controller = _Settings()
      ..splitTunnel = SplitTunnelSettings.disabled
          .copyWith(enabled: true)
          .withAddedApp(r'C:\Games\steam.exe', error: fail)!;
    await _open(tester, controller, 'privacy');
    final app = _key(r'split-tunnel-app-c:\games\steam.exe');
    await tester.ensureVisible(app);
    Focus.of(tester.element(find.text('Accès au réseau local'))).requestFocus();
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.tab);
    expect(app, _hasFocus);
    await _press(tester, LogicalKeyboardKey.space);
    expect(controller.splitTunnel.excludedApps, isEmpty);
    await _press(tester, LogicalKeyboardKey.space);
    expect(controller.splitTunnel.allowLocalNetwork, isFalse);
    expect(
      find
          .ancestor(
            of: find.text('Applications exclues'),
            matching: find.byType(Focus),
          )
          .first,
      _hasFocus,
    );
    await _press(tester, LogicalKeyboardKey.tab);
    expect(_key('split-tunnel-add-app'), _hasFocus);
    await _close(tester, controller);
  });

  testWidgets('an application chosen once a connection has begun is said not '
      'to be kept', (tester) async {
    const notKept = 'Le tunnel fractionné n’a pas pu être enregistré.';
    final window = _Window();
    final controller = _Settings(window: window)
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
    await _open(tester, controller, 'privacy');
    Future<void> openPicker() async {
      await tester.ensureVisible(_key('split-tunnel-add-app'));
      await tester.tap(_key('split-tunnel-add-app'));
      await tester.pumpAndSettle();
    }

    Iterable<String> kept() =>
        controller.splitTunnel.excludedApps.map((app) => app.fileName);

    await openPicker();
    window.picker.complete(r'C:\Games\one.exe');
    await tester.pumpAndSettle();
    expect(kept(), ['one.exe']);
    expect(find.text(notKept), findsNothing);

    // The second press of a double one, once the picker is closed, is held.
    await tester.pump(const Duration(seconds: 1));
    await openPicker();
    controller
      ..vpnStatus = VpnStatus.connected
      ..rebuild();
    await tester.pumpAndSettle();
    tester.takeAnnouncements();
    window.picker.complete(r'C:\Games\two.exe');
    await tester.pumpAndSettle();
    expect(kept(), ['one.exe']);
    expect(find.text(notKept), findsOneWidget);
    expect(tester.takeAnnouncements().single.message, notKept);
    await _close(tester, controller);
  });

  testWidgets('an application not kept is said above an open dialog', (
    tester,
  ) async {
    final window = _Window();
    final controller = _Settings(window: window)
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
    await _open(tester, controller, 'privacy');
    await tester.ensureVisible(_key('split-tunnel-add-app'));
    await tester.tap(_key('split-tunnel-add-app'));
    controller
      ..vpnStatus = VpnStatus.connected
      ..rebuild();
    await tester.pumpAndSettle();
    // The notification area asks before it quits, behind the file picker.
    unawaited(
      showDialog<void>(
        context: tester.element(find.byType(Scaffold).first),
        builder: (_) => const AlertDialog(content: Text('open')),
      ),
    );
    await tester.pumpAndSettle();
    window.picker.complete(r'C:\Games\one.exe');
    await tester.pumpAndSettle();
    expect(
      find
          .text('Le tunnel fractionné n’a pas pu être enregistré.')
          .hitTestable(),
      findsOneWidget,
    );
    await _close(tester, controller);
  });

  testWidgets('AUDIT8516-229 no settings category is cut in a wide window', (
    tester,
  ) async {
    // The font of the application, then those Windows uses for the letters it
    // does not have.
    var everyLanguage = true;
    await tester.runAsync(() async {
      for (final MapEntry(key: family, value: files) in {
        'Archivo': ['assets/fonts/Archivo-Variable.ttf'],
        for (final (family, files) in [
          ('Segoe UI', ['segoeui.ttf', 'seguisb.ttf']),
          ('Yu Gothic UI', ['YuGothB.ttc']),
          ('Malgun Gothic', ['malgunbd.ttf']),
          ('Microsoft JhengHei UI', ['msjhbd.ttc']),
          ('Microsoft YaHei UI', ['msyhbd.ttc']),
          ('Nirmala UI', ['Nirmala.ttf', 'NirmalaB.ttf']),
          ('Leelawadee UI', ['LeelawUI.ttf', 'LeelaUIb.ttf']),
          ('Myanmar Text', ['mmrtext.ttf', 'mmrtextb.ttf']),
          ('Ebrima', ['ebrima.ttf', 'ebrimabd.ttf']),
          ('Sylfaen', ['sylfaen.ttf']),
          ('Tahoma', ['tahoma.ttf', 'tahomabd.ttf']),
        ])
          family: [for (final file in files) 'C:/Windows/Fonts/$file'],
      }.entries) {
        final loader = FontLoader(family);
        for (final path in files) {
          final file = File(path);
          if (await file.exists()) {
            loader.addFont(
              Future.value(ByteData.sublistView(await file.readAsBytes())),
            );
          } else {
            everyLanguage = false;
          }
        }
        await loader.load();
      }
    });
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    final controller = _Settings();
    await _open(tester, controller, 'general');
    tester.view.physicalSize = const Size(1440, 900);
    final latin = RegExp(r'^[\u0000-\u024f\u0300-\u036f\u1e00-\u1eff]*$');
    final cut = <String>[];
    var checked = 0;
    for (final scale in [1.0, 1.25]) {
      tester.platformDispatcher.textScaleFactorTestValue = scale;
      for (final language in AppLanguage.values) {
        controller
          ..language = language
          ..rebuild();
        await tester.pumpAndSettle();
        for (final name in ['general', 'connection', 'privacy', 'updates']) {
          final label = find.descendant(
            of: _key('settings-category-$name'),
            matching: find.byType(Text),
          );
          final paragraph = tester.renderObject<RenderParagraph>(
            find.descendant(of: label, matching: find.byType(RichText)),
          );
          final text = paragraph.text.toPlainText();
          if (!everyLanguage && !latin.hasMatch(text)) continue;
          checked++;
          final chip = tester.getRect(_key('settings-category-$name'));
          final needed = paragraph.getMaxIntrinsicWidth(double.infinity);
          if (needed > paragraph.size.width ||
              !chip.deflate(12).contains(tester.getRect(label).centerLeft) ||
              !chip.deflate(12).contains(tester.getRect(label).centerRight)) {
            cut.add('$text ($scale)');
          }
        }
      }
    }
    expect(checked, greaterThan(200));
    expect(cut, isEmpty);
    await _close(tester, controller);
  });
}
