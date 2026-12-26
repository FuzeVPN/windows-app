// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixture;

class _Window extends WindowBridge {
  @override
  Future<void> setTrayAvailable(bool available) async {}
}

/// The notification area as Windows holds it: the menus it received, and one
/// that stays open until [closeMenu].
class _NotificationArea {
  _NotificationArea(this._messenger) {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      calls.add(call.method);
      if (call.method == 'setToolTip' && holdTooltips) {
        await (_tooltip = Completer<void>()).future;
      }
      if (call.method == 'setContextMenu') {
        final arguments = call.arguments as Map<Object?, Object?>;
        final menu = arguments['menu']! as Map<Object?, Object?>;
        menus.add([
          for (final item in menu['items']! as List<Object?>)
            item! as Map<Object?, Object?>,
        ]);
      }
      // The call only returns once the menu is closed.
      if (call.method == 'popUpContextMenu') {
        await (_open = Completer<void>()).future;
      }
      return null;
    });
    addTearDown(() => _messenger.setMockMethodCallHandler(_channel, null));
  }

  static const _channel = MethodChannel('tray_manager');
  final TestDefaultBinaryMessenger _messenger;
  final calls = <String>[];
  final menus = <List<Map<Object?, Object?>>>[];
  Completer<void>? _open;
  Completer<void>? _tooltip;
  bool holdTooltips = false;

  Object? id(String key) =>
      menus.last.singleWhere((item) => item['key'] == key)['id'];
  String label(String key) =>
      menus.last.singleWhere((item) => item['key'] == key)['label']! as String;

  void closeMenu() => _open!.complete();
  void answerTooltip() => _tooltip!.complete();

  /// Windows posts the click before the menu closes, by its identifier.
  Future<void> click(Object? id) => _messenger.handlePlatformMessage(
    _channel.name,
    _channel.codec.encodeMethodCall(
      MethodCall('onTrayMenuItemClick', {'id': id}),
    ),
    (_) {},
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('newer tray language cannot be replaced by a slower refresh', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final tooltipStarted = Completer<void>();
    final tooltipGate = Completer<void>();
    final menus = <String>[];
    var delayNextTooltip = false;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        if (call.method == 'setToolTip' && delayNextTooltip) {
          delayNextTooltip = false;
          tooltipStarted.complete();
          await tooltipGate.future;
        }
        if (call.method == 'setContextMenu') {
          menus.add(call.arguments.toString());
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    delayNextTooltip = true;
    app.language = AppLanguage.arabic;
    app.notifyListeners();
    await tester.pump();
    expect(tooltipStarted.isCompleted, isTrue);
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    tooltipGate.complete();
    await tester.pump();
    expect(
      menus.last,
      contains(AppStrings.forLanguage(AppLanguage.english).text('Réglages')),
    );
  });

  testWidgets('disposing tray cancels a menu update waiting for its tooltip', (
    tester,
  ) async {
    if (!Platform.isWindows) return;
    final tooltipStarted = Completer<void>();
    final tooltipGate = Completer<void>();
    var menuCalls = 0;
    var delayNextTooltip = false;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        if (call.method == 'setToolTip' && delayNextTooltip) {
          delayNextTooltip = false;
          tooltipStarted.complete();
          await tooltipGate.future;
        }
        if (call.method == 'setContextMenu') menuCalls++;
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    final previousMenuCalls = menuCalls;
    delayNextTooltip = true;
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    expect(tooltipStarted.isCompleted, isTrue);
    controller.dispose();
    tooltipGate.complete();
    await tester.pump();
    expect(menuCalls, previousMenuCalls);
  });

  testWidgets('AUDIT8516-230 a change that leaves the menu as it is does not '
      'rebuild it', (tester) async {
    if (!Platform.isWindows) return;
    final area = _NotificationArea(tester.binding.defaultBinaryMessenger);
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    expect(area.menus, hasLength(1));
    for (var i = 0; i < 3; i++) {
      app.notifyListeners();
      await tester.pump();
    }
    expect(area.menus, hasLength(1));

    app.vpnStatus = VpnStatus.connected;
    app.notifyListeners();
    await tester.pump();
    expect(area.menus, hasLength(2));
    expect(area.label('connection'), 'Déconnecter');

    // An icon that comes back gets everything again.
    controller
      ..onTrayIconUnavailable()
      ..onTrayIconAvailable();
    await tester.pump();
    expect(area.menus, hasLength(3));
  });

  testWidgets('AUDIT8516-230 an open menu stays as it is until it closes, and '
      'the click made in it is kept', (tester) async {
    if (!Platform.isWindows) return;
    final area = _NotificationArea(tester.binding.defaultBinaryMessenger);
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    controller.onTrayIconRightMouseDown();
    await tester.pump();

    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    app.vpnStatus = VpnStatus.connected;
    app.notifyListeners();
    await tester.pump();
    // Only the menu waits: the tooltip and the badge follow the state.
    expect(area.menus, hasLength(1));
    expect(area.calls.last, 'setIconBadge');

    final settings = area.id('settings');
    area.closeMenu();
    // The click comes right after the menu closed.
    await area.click(settings);
    await tester.pump();
    expect(app.section, AppSection.settings);
    expect(area.menus, hasLength(2));
    expect(
      area.label('connection'),
      AppStrings.forLanguage(AppLanguage.english).text('Déconnecter'),
    );

    // Closed without a change meanwhile: nothing is sent.
    controller.onTrayIconRightMouseDown();
    await tester.pump();
    area.closeMenu();
    await tester.pump();
    expect(area.menus, hasLength(2));
  });

  testWidgets('AUDIT8516-230 a change under way when the menu closes waits for '
      'its click', (tester) async {
    if (!Platform.isWindows) return;
    final area = _NotificationArea(tester.binding.defaultBinaryMessenger);
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    area.holdTooltips = true;
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    controller.onTrayIconRightMouseDown();
    await tester.pump();
    area.closeMenu();
    await tester.pump();
    area.answerTooltip();
    await tester.pump();
    expect(area.menus, hasLength(1));
    await area.click(area.id('settings'));
    expect(app.section, AppSection.settings);

    area
      ..holdTooltips = false
      ..answerTooltip();
    await tester.pump();
    expect(area.menus, hasLength(2));
  });
}
