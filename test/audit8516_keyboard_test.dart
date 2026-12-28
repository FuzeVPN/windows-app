// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/app_exit.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixture;

/// Holds each list until the test completes [answer].
class _Api extends fixture.ProbeApi {
  int requests = 0;
  var answer = Completer<void>();

  Future<T> _held<T>(T value) async {
    requests++;
    await answer.future;
    return value;
  }

  void complete() {
    answer.complete();
    answer = Completer<void>();
  }

  @override
  Future<List<Location>> locations() =>
      _held(const [fixture.source, fixture.target]);
  @override
  Future<DeviceList> devices(String token) =>
      _held(const DeviceList(limit: 2, devices: [fixture.device]));
}

/// Looks for an update until the test completes [answer].
class _Updates extends WindowsUpdateController {
  int requests = 0;
  var answer = Completer<void>();
  bool _checking = false;

  @override
  WindowsUpdateStatus get status =>
      _checking ? WindowsUpdateStatus.checking : WindowsUpdateStatus.noUpdate;
  @override
  bool get isBusy => _checking;
  @override
  Future<void> checkForUpdates() async {
    requests++;
    _checking = true;
    notifyListeners();
    await answer.future;
    answer = Completer<void>();
    _checking = false;
    notifyListeners();
  }
}

class _Controller extends AppController {
  _Controller({required AppSection opened, super.api, super.updates})
    : super(
        store: fixture.ProbeStore(),
        window: fixture.ProbeWindow(),
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
      ) {
    language = AppLanguage.french;
    profile = fixture.account;
    section = opened;
    isInitialized = true;
    apiReachable = true;
    devicesReachable = true;
    isLoadingLocations = false;
    locations = const [fixture.source, fixture.target];
    selectedLocation = fixture.source;
    devices = const [fixture.device];
  }

  @override
  Future<void> initialize() async {}
}

/// Refuses the password once the test completes [refusal].
class _RefusedSignIn extends AppController {
  _RefusedSignIn() {
    language = AppLanguage.french;
    isInitialized = true;
    isLoadingLocations = false;
    locations = const [fixture.source];
    selectedLocation = fixture.source;
  }

  var refusal = Completer<void>();

  @override
  Future<void> initialize() async {}
  @override
  Future<bool> signIn({required String email, required String password}) async {
    await refusal.future;
    refusal = Completer<void>();
    errorMessage = 'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
    notifyListeners();
    return false;
  }
}

Future<void> _open(WidgetTester tester, AppController controller) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1280, 900);
  addTearDown(tester.view.reset);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}

Future<void> _close(WidgetTester tester, AppController controller) async {
  await tester.pumpWidget(const SizedBox.shrink());
  controller.dispose();
}

/// A key press, then a few frames: a progress indicator never settles.
Future<void> _press(WidgetTester tester, LogicalKeyboardKey key) async {
  await tester.sendKeyEvent(key);
  await _frames(tester);
}

Future<void> _frames(WidgetTester tester) async {
  for (var frame = 0; frame < 5; frame++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

Finder _key(String key) => find.byKey(ValueKey(key));

/// The keyboard focus is on, or in, [control].
bool _hasFocus(Finder control) {
  final focused = FocusManager.instance.primaryFocus?.context;
  return find
      .descendant(
        of: control,
        matching: find.byElementPredicate((element) => element == focused),
        matchRoot: true,
      )
      .evaluate()
      .isNotEmpty;
}

Future<void> _tabTo(WidgetTester tester, Finder control) async {
  for (var press = 0; press < 60; press++) {
    if (_hasFocus(control)) return;
    await _press(tester, LogicalKeyboardKey.tab);
  }
  fail('$control never got the focus');
}

void main() {
  group(
    'AUDIT8516-209 a second press while it works acts on nothing else:',
    () {
      Future<void> pressTwice(
        WidgetTester tester,
        AppController controller,
        Finder button, {
        required int Function() requests,
        required void Function() complete,
      }) async {
        final opened = controller.section;
        // From the entry of the sidebar, as after opening the page there.
        Focus.of(
          tester.element(
            find.descendant(
              of: find.byTooltip('Diagnostic'),
              matching: find.text('Diagnostic'),
            ),
          ),
        ).requestFocus();
        await _frames(tester);
        await _tabTo(tester, button);

        await _press(tester, LogicalKeyboardKey.enter);
        expect(requests(), 1);
        expect(_hasFocus(button), isTrue);
        await _press(tester, LogicalKeyboardKey.enter);
        expect(controller.section, opened);
        expect(requests(), 1);
        expect(_hasFocus(button), isTrue);

        complete();
        await _frames(tester);
        expect(_hasFocus(button), isTrue);
        await _press(tester, LogicalKeyboardKey.enter);
        expect(requests(), 2);
        complete();
        await _frames(tester);
        expect(tester.takeException(), isNull);
        await _close(tester, controller);
      }

      for (final (section, tooltip) in [
        (AppSection.devices, 'Actualiser les appareils'),
        (AppSection.locations, 'Actualiser les emplacements'),
      ]) {
        testWidgets(tooltip, (tester) async {
          final api = _Api();
          final controller = _Controller(opened: section, api: api);
          await _open(tester, controller);
          await pressTwice(
            tester,
            controller,
            find.ancestor(
              of: find.byTooltip(tooltip),
              matching: find.byType(IconButton),
            ),
            requests: () => api.requests,
            complete: api.complete,
          );
        });
      }

      testWidgets('Rechercher une mise à jour', (tester) async {
        final updates = _Updates();
        final controller = _Controller(
          opened: AppSection.settings,
          api: _Api(),
          updates: updates,
        );
        await _open(tester, controller);
        await tester.tap(_key('settings-category-updates'));
        await tester.pumpAndSettle();
        await pressTwice(
          tester,
          controller,
          find.widgetWithText(OutlinedButton, 'Rechercher une mise à jour'),
          requests: () => updates.requests,
          complete: () => updates.answer.complete(),
        );
      });
    },
  );

  for (final section in AppSection.values) {
    testWidgets('AUDIT8516-209 Tab goes through the sidebar, then through the '
        'page (${section.name})', (tester) async {
      final controller = _Controller(opened: section, api: _Api());
      await _open(tester, controller);
      final sidebar = find.ancestor(
        of: find.byTooltip('Diagnostic'),
        matching: find.byType(ListView),
      );
      final account = find.byTooltip('Mon compte');
      String place() =>
          _hasFocus(sidebar) || _hasFocus(account) ? 'sidebar' : 'page';

      for (final back in [false, true]) {
        Focus.of(
          tester.element(
            find.descendant(
              of: find.byTooltip('Connexion'),
              matching: find.byType(Icon),
            ),
          ),
        ).requestFocus();
        await _frames(tester);
        final start = FocusManager.instance.primaryFocus;
        final places = <String>[];
        var presses = 0;
        if (back) await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
        do {
          if (places.lastOrNull != place()) places.add(place());
          await tester.sendKeyEvent(LogicalKeyboardKey.tab);
          await tester.pump();
          expect(++presses, lessThan(200));
        } while (FocusManager.instance.primaryFocus != start);
        if (back) await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
        // Once around: the sidebar in one piece, then the page.
        expect(places.take(2), ['sidebar', 'page']);
        expect(places.length, back ? lessThanOrEqualTo(3) : 2);
      }
      await _close(tester, controller);
    });
  }

  testWidgets('AUDIT8516-215 a password refused under the Quit dialog can be '
      'typed again once that dialog is cancelled', (tester) async {
    final controller = _RefusedSignIn();
    await _open(tester, controller);
    final fields = find.byType(TextField);
    await tester.enterText(fields.first, 'client@example.invalid');
    await tester.enterText(fields.last, 'refused-password');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pump();
    // As from the notification-area icon, before the answer.
    unawaited(
      requestAppExit(tester.element(find.byType(Navigator)), controller),
    );
    await _frames(tester);
    controller.refusal.complete();
    await _frames(tester);
    expect(_key('exit-quit'), findsOneWidget);
    final dialog = ModalRoute.of(tester.element(_key('exit-quit')));
    expect(
      ModalRoute.of(FocusManager.instance.primaryFocus!.context!),
      same(dialog),
    );
    expect(tester.testTextInput.hasAnyClients, isFalse);

    await _press(tester, LogicalKeyboardKey.escape);
    expect(_key('exit-quit'), findsNothing);
    final password = tester.widget<TextField>(fields.last);
    expect(password.focusNode!.hasPrimaryFocus, isTrue);
    // Selected: the next key replaces the refused password.
    expect(
      password.controller!.selection,
      const TextSelection(baseOffset: 0, extentOffset: 16),
    );
    expect(tester.testTextInput.hasAnyClients, isTrue);
    tester.testTextInput.enterText('another');
    await tester.pump();
    expect(password.controller!.text, 'another');

    // Asked once: another dialog closed later leaves the chosen field alone.
    await tester.tap(fields.first);
    await tester.pump();
    unawaited(
      requestAppExit(tester.element(find.byType(Navigator)), controller),
    );
    await _frames(tester);
    await _press(tester, LogicalKeyboardKey.escape);
    expect(_key('exit-quit'), findsNothing);
    expect(password.focusNode!.hasFocus, isFalse);
    expect(password.controller!.text, 'another');
    await _close(tester, controller);
  });
}
