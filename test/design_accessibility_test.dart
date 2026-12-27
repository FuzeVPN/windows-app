// SPDX-License-Identifier: MPL-2.0
// Exercises the actual app controls with synthetic state. No initialization,
// account submission, API call or VPN operation is permitted in this fixture.
import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/app_exit.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _DesignController extends AppController {
  _DesignController()
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    isInitialized = true;
    isLoadingLocations = false;
    profile = fixtures.account;
    language = AppLanguage.french;
    section = AppSection.settings;
    locations = const [fixtures.source, fixtures.target];
    selectedLocation = fixtures.source;
  }

  bool unknownRuntime = false;
  @override
  bool get runtimeVerificationPending => unknownRuntime;
  @override
  bool get canDisconnectVpn => unknownRuntime;

  @override
  Future<void> initialize() async {}

  @override
  Future<void> quickConnect() =>
      throw StateError('An accessibility test cannot operate a VPN.');

  @override
  Future<void> disconnectVpn() =>
      throw StateError('An accessibility test cannot operate a VPN.');

  @override
  Future<void> refreshLocations([String? savedLocation]) =>
      throw StateError('An accessibility test cannot contact the API.');

  @override
  Future<void> refreshDevices() =>
      throw StateError('An accessibility test cannot contact the API.');

  @override
  Future<bool> signIn({required String email, required String password}) =>
      throw StateError('An accessibility test cannot submit credentials.');

  @override
  Future<void> signOut() =>
      throw StateError('An accessibility test cannot change an account.');
}

double _contrast(Color foreground, Color background) {
  final opaque = Color.alphaBlend(foreground, background);
  final a = opaque.computeLuminance();
  final b = background.computeLuminance();
  return (math.max(a, b) + 0.05) / (math.min(a, b) + 0.05);
}

Color _materialBackground(Element element) {
  Color? result;
  element.visitAncestorElements((ancestor) {
    final widget = ancestor.widget;
    if (widget is Material && widget.color?.a == 1) {
      result = widget.color;
      return false;
    }
    return true;
  });
  return result ?? Theme.of(element).colorScheme.surface;
}

bool _hasKeyboardFocus(Element target) {
  final focusedContext = FocusManager.instance.primaryFocus?.context;
  if (focusedContext == null) return false;
  if (focusedContext == target) return true;
  var found = false;
  (focusedContext as Element).visitAncestorElements((ancestor) {
    found = ancestor == target;
    return !found;
  });
  return found;
}

BorderSide _visibleOutline(WidgetTester tester, Finder control) {
  final containers = tester.widgetList<Container>(
    find.descendant(of: control, matching: find.byType(Container)),
  );
  final outlines = containers
      .map((container) => container.decoration)
      .whereType<BoxDecoration>()
      .map((decoration) => decoration.border)
      .whereType<Border>();
  expect(outlines, hasLength(1));
  return outlines.single.top;
}

Future<void> _tabTo(WidgetTester tester, Finder control) async {
  for (var step = 0; step < 18; step++) {
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.pumpAndSettle();
    if (_hasKeyboardFocus(tester.element(control))) return;
  }
  fail('The requested control was not reachable by pressing Tab.');
}

Future<ByteData> _pixels(WidgetTester tester) async {
  final view = tester.binding.renderViews.single;
  final layer = view.debugLayer! as OffsetLayer;
  final data = await tester.runAsync(() async {
    final image = await layer.toImage(Offset.zero & view.size);
    final data = await image.toByteData();
    image.dispose();
    return data;
  });
  return data!;
}

/// The control around [content] shows the keyboard focus with an outline of
/// about 2 pixels, whose pixels change by at least 3:1.
Future<void> _expectFocusOutline(WidgetTester tester, Finder content) async {
  final node = Focus.of(tester.element(content));
  // Shows the whole control, as pressing Tab does.
  for (final policy in [
    ScrollPositionAlignmentPolicy.keepVisibleAtEnd,
    ScrollPositionAlignmentPolicy.keepVisibleAtStart,
  ]) {
    unawaited(Scrollable.ensureVisible(node.context!, alignmentPolicy: policy));
    await tester.pumpAndSettle();
  }
  if (node.hasPrimaryFocus) node.unfocus();
  await tester.pumpAndSettle();
  final idle = await _pixels(tester);
  node.requestFocus();
  await tester.pumpAndSettle();
  expect(node.hasPrimaryFocus, isTrue, reason: '$content');
  final focused = await _pixels(tester);

  final width = tester.view.physicalSize.width.toInt();
  Color at(ByteData pixels, int x, int y) {
    final offset = 4 * (y * width + x);
    return Color.fromARGB(
      255,
      pixels.getUint8(offset),
      pixels.getUint8(offset + 1),
      pixels.getUint8(offset + 2),
    );
  }

  final rect = node.rect;
  var changed = 0;
  for (var y = rect.top.ceil(); y < rect.bottom.floor(); y++) {
    for (var x = rect.left.ceil(); x < rect.right.floor(); x++) {
      final before = at(idle, x, y);
      final after = at(focused, x, y);
      if (before != after && _contrast(after, before) >= 3) changed++;
    }
  }
  // Rounded corners and an outline drawn inside the control are shorter than
  // its edges.
  expect(
    changed,
    greaterThan(0.7 * 2 * 2 * (rect.width + rect.height)),
    reason: '$content in $rect',
  );
}

void main() {
  Future<void> mount(WidgetTester tester, _DesignController app) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 720);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
  }

  for (final theme in [ThemeMode.light, ThemeMode.dark]) {
    testWidgets('sign-in field boundaries have sufficient contrast in $theme', (
      tester,
    ) async {
      final app = _DesignController()
        ..themeMode = theme
        ..profile = null;
      await mount(tester, app);
      final fields = find.byType(TextField);
      expect(fields, findsNWidgets(2));
      FocusManager.instance.primaryFocus?.unfocus();
      await tester.pumpAndSettle();

      for (final field in fields.evaluate()) {
        final decoratorFinder = find.descendant(
          of: find.byWidget(field.widget),
          matching: find.byType(InputDecorator),
        );
        final decorator = tester.widget<InputDecorator>(decoratorFinder);
        final decoration = decorator.decoration;
        final outside = _materialBackground(tester.element(decoratorFinder));
        final inside = Color.alphaBlend(decoration.fillColor!, outside);
        expect(decorator.isFocused, isFalse);
        expect(decoration.enabled, isTrue);
        for (final border in [
          decoration.enabledBorder!,
          decoration.focusedBorder!,
        ]) {
          expect(border.borderSide.style, BorderStyle.solid);
          expect(border.borderSide.width, greaterThan(0));
          expect(
            _contrast(border.borderSide.color, outside),
            greaterThanOrEqualTo(3),
            reason: '${decoration.labelText}: border against outer surface',
          );
          expect(
            _contrast(border.borderSide.color, inside),
            greaterThanOrEqualTo(3),
            reason: '${decoration.labelText}: border against field fill',
          );
        }
      }
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('Tab and Enter expose navigation and account focus in $theme', (
      tester,
    ) async {
      final app = _DesignController()..themeMode = theme;
      await mount(tester, app);
      final navigation = find.widgetWithText(InkWell, 'Emplacements');
      expect(navigation, findsOneWidget);
      final background = _materialBackground(tester.element(navigation));
      final before = _visibleOutline(tester, navigation);
      expect(_contrast(before.color, background), lessThan(3));

      await _tabTo(tester, navigation);
      final focused = _visibleOutline(tester, navigation);
      expect(focused.width, greaterThan(0));
      expect(_contrast(focused.color, background), greaterThanOrEqualTo(3));
      expect(app.section, AppSection.settings);

      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(app.section, AppSection.locations);

      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pumpAndSettle();
      expect(_hasKeyboardFocus(tester.element(navigation)), isFalse);
      expect(
        _contrast(_visibleOutline(tester, navigation).color, background),
        lessThan(_contrast(focused.color, background)),
      );

      final account = find.widgetWithText(InkWell, fixtures.account.firstName);
      expect(account, findsOneWidget);
      await _tabTo(tester, account);
      final accountOutline = _visibleOutline(tester, account);
      expect(accountOutline.width, greaterThan(0));
      expect(
        _contrast(
          accountOutline.color,
          _materialBackground(tester.element(account)),
        ),
        greaterThanOrEqualTo(3),
      );
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('Mon compte'),
        ),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('AUDIT8516-218 the dialogs opened above the page follow the '
        'high contrast of Windows in $theme', (tester) async {
      tester.platformDispatcher.accessibilityFeaturesTestValue =
          const FakeAccessibilityFeatures(highContrast: true);
      addTearDown(
        tester.platformDispatcher.clearAccessibilityFeaturesTestValue,
      );
      final app = _DesignController()
        ..themeMode = theme
        ..profile = null;
      await mount(tester, app);
      // The sign-in dialog opens by itself, the exit dialog from the
      // notification area.
      final navigator = tester.element(find.byType(Navigator));
      unawaited(requestAppExit(navigator, app));
      await tester.pumpAndSettle();
      final page = Theme.of(tester.element(find.byType(Scaffold)));
      final surfaces = {
        'page': (find.byType(Scaffold), page.scaffoldBackgroundColor),
        'sign-in': (find.byType(TextField).first, page.colorScheme.surface),
        'exit': (find.text('Quitter FuzeVPN ?'), page.colorScheme.surface),
      };
      for (final MapEntry(key: name, value: (finder, surface))
          in surfaces.entries) {
        final data = Theme.of(tester.element(finder));
        final outlined = data.outlinedButtonTheme.style!.side!;
        for (final (part, color) in [
          ('text', data.colorScheme.onSurface),
          ('secondary text', data.colorScheme.onSurfaceVariant),
          ('separator', data.dividerColor),
          ('button', outlined.resolve({})!.color),
          ('focus', outlined.resolve({WidgetState.focused})!.color),
          (
            'dialog',
            (data.dialogTheme.shape! as RoundedRectangleBorder).side.color,
          ),
          (
            'card',
            (data.cardTheme.shape! as RoundedRectangleBorder).side.color,
          ),
        ]) {
          expect(
            _contrast(color, surface),
            greaterThanOrEqualTo(15),
            reason: '$part in $name',
          );
        }
      }
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('the outline of stacked choices follows every one of them in '
        '$theme', (tester) async {
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      final app = _DesignController()
        ..themeMode = theme
        ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
      await mount(tester, app);
      var selectors = 0;
      for (final category in ['general', 'connection', 'privacy', null]) {
        tester.platformDispatcher.textScaleFactorTestValue = 1;
        tester.view.physicalSize = const Size(1280, 720);
        await tester.pumpAndSettle();
        if (category == null) {
          app.selectSection(AppSection.locations);
        } else {
          await tester.tap(find.byKey(ValueKey('settings-category-$category')));
        }
        await tester.pumpAndSettle();
        tester.platformDispatcher.textScaleFactorTestValue = 2;
        tester.view.physicalSize = const Size(640, 720);
        await tester.pumpAndSettle();
        final found = find.byWidgetPredicate(
          (widget) =>
              widget is SegmentedButton<Object?> &&
              widget.direction == Axis.vertical,
        );
        // The page may build a selector again while it scrolls.
        for (var index = 0; index < found.evaluate().length; index++) {
          selectors++;
          final selector = found.at(index);
          final choices = find.descendant(
            of: selector,
            matching: find.byType(TextButton),
          );
          final count = choices.evaluate().length;
          expect(count, greaterThan(1));
          for (var choice = 0; choice < count; choice++) {
            final button = choices.at(choice);
            await tester.ensureVisible(button);
            await tester.pumpAndSettle();
            final pixels = await _pixels(tester);
            final row = tester.getCenter(button).dy.floor();
            final rect = tester.getRect(selector);
            Color at(double x) {
              final offset = 4 * (row * 640 + x.floor());
              return Color.fromARGB(
                255,
                pixels.getUint8(offset),
                pixels.getUint8(offset + 1),
                pixels.getUint8(offset + 2),
              );
            }

            for (final (edge, outside) in [
              (rect.left, rect.left - 4),
              (rect.right - 1, rect.right + 4),
            ]) {
              expect(
                _contrast(at(edge), at(outside)),
                greaterThanOrEqualTo(3),
                reason: '${category ?? 'locations'}: choice $choice at $edge',
              );
            }
          }
        }
      }
      expect(selectors, 4);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    for (final highContrast in [false, true]) {
      final mode = highContrast ? '$theme with high contrast' : '$theme';

      Future<_DesignController> open(
        WidgetTester tester,
        AppSection section, {
        void Function(_DesignController)? prepare,
      }) async {
        tester.platformDispatcher.accessibilityFeaturesTestValue =
            FakeAccessibilityFeatures(highContrast: highContrast);
        addTearDown(
          tester.platformDispatcher.clearAccessibilityFeaturesTestValue,
        );
        final app = _DesignController()
          ..themeMode = theme
          ..section = section;
        prepare?.call(app);
        await mount(tester, app);
        return app;
      }

      testWidgets('AUDIT8516-213 the buttons of the dialogs outline the '
          'keyboard focus in $mode', (tester) async {
        final app = await open(tester, AppSection.settings);
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        for (final label in [
          'Gérer mon abonnement sur le Web',
          'Se déconnecter du compte',
          'Se déconnecter et oublier cet appareil',
          'Quitter FuzeVPN',
          'Fermer',
        ]) {
          await _expectFocusOutline(tester, find.text(label));
        }
        await tester.tap(find.text('Quitter FuzeVPN'));
        await tester.pumpAndSettle();
        await _expectFocusOutline(tester, find.text('Annuler'));
        await _expectFocusOutline(tester, find.text('Quitter FuzeVPN').last);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
        expect(app.profile, fixtures.account);
      });

      testWidgets('AUDIT8516-213 the settings outline the keyboard focus in '
          '$mode', (tester) async {
        await open(tester, AppSection.settings);
        Finder category(String name, String label) => find.descendant(
          of: find.byKey(ValueKey('settings-category-$name')),
          matching: find.text(label),
        );
        for (final label in [
          'Lancer avec Windows',
          'Notifications Windows',
          'Clair',
          'Sombre',
          'Système',
        ]) {
          await _expectFocusOutline(tester, find.text(label));
        }
        await _expectFocusOutline(tester, category('general', 'Général'));
        await _expectFocusOutline(tester, category('privacy', 'Sécurité'));
        await tester.tap(find.text('Français').last);
        await tester.pumpAndSettle();
        final entry = find.text('Français').last;
        await _expectFocusOutline(tester, entry);
        await tester.tap(entry);
        await tester.pumpAndSettle();

        tester.view.physicalSize = const Size(1000, 720);
        await tester.pumpAndSettle();
        await _expectFocusOutline(tester, category('general', 'Général'));
        await _expectFocusOutline(tester, category('privacy', 'Sécurité'));
        await tester.tap(find.text('Sécurité'));
        await tester.pumpAndSettle();
        await _expectFocusOutline(tester, find.text('Kill switch'));
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
      });

      testWidgets('AUDIT8516-213 the other pages outline the keyboard focus '
          'in $mode', (tester) async {
        final app = await open(
          tester,
          AppSection.locations,
          prepare: (app) => app.diagnosticMessage = 'Diagnostic',
        );
        await _expectFocusOutline(tester, find.byIcon(Icons.check_circle));
        await _expectFocusOutline(
          tester,
          find.byKey(const ValueKey('location-filter-p2p')),
        );
        await tester.enterText(
          find.byKey(const ValueKey('location-search')),
          fixtures.target.displayName,
        );
        await tester.pumpAndSettle();
        await _expectFocusOutline(
          tester,
          find.text(fixtures.target.displayName).last,
        );
        await _expectFocusOutline(tester, find.byIcon(Icons.star_border));

        app.selectSection(AppSection.connection);
        await tester.pumpAndSettle();
        await _expectFocusOutline(tester, find.text('Connexion rapide'));
        app
          ..unknownRuntime = true
          ..notifyListeners();
        await tester.pumpAndSettle();
        await _expectFocusOutline(tester, find.text('Déconnecter'));
        app.unknownRuntime = false;

        app.selectSection(AppSection.help);
        await tester.pumpAndSettle();
        await _expectFocusOutline(tester, find.text('Diagnostic complet'));
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
      });
    }
  }
}
