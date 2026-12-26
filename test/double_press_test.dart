// SPDX-License-Identifier: MPL-2.0
// A double press acts on the control it was aimed at, and on nothing that the
// first press put in its place. Every control of every state is tried, found
// in the tree: a new button or a new dialog is covered without a word here.
//
// Set DOUBLE_PRESS_DEPTH to try each control in every state and at every speed
// instead of once per page and state of the VPN, that many presses deep.
import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/app_exit.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/focus_outline.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:tray_manager/tray_manager.dart' show MenuItem;

import 'support/press_bench.dart';
import 'support/press_scenes.dart';
import 'support/window_world.dart';

/// Opens [scene] and presses the controls at [path] once each.
Future<Bench?> _reach(
  WidgetTester tester,
  Scene scene,
  Size size,
  List<int> path,
  Input input,
  Duration doubleClick,
) async {
  final bench = Bench(tester, scene, size, doubleClick);
  await bench.open();
  for (final index in path) {
    if (!await _open(bench, index, input)) {
      await bench.close();
      return null;
    }
  }
  return bench;
}

/// Presses once the control at [index], if it can be, and remembers the page.
Future<bool> _open(Bench bench, int index, Input input) async {
  final control = await _at(bench, index);
  if (control == null || (!input.isPointer && control.node == null)) {
    return false;
  }
  bench.page = (bench.signature(), bench.routes);
  if (control.node case final node?) bench.opened.add(node);
  await bench.press(control, input);
  await bench.settle();
  return true;
}

Future<Control?> _at(Bench bench, int index) async {
  final controls = bench.controls();
  return index < controls.length ? bench.show(controls[index]) : null;
}

/// The controls saying [label], those behind a dialog excepted.
Iterable<Control> _saying(Bench bench, String label) =>
    bench.controls().where((control) => control.says(label));

int _removals(Bench bench) => bench
    .controls()
    .where((control) => control.label.contains('Retirer, '))
    .length;

/// How slow a double click may be in the states of the tests of one defect.
Duration _doubleClick = usualDoubleClick;

/// The state called [name], once each control of [opened] was pressed.
Future<Bench> _state(
  WidgetTester tester,
  String name, {
  List<String> opened = const [],
  Input input = Input.mouse,
  Size size = wideWindow,
  bool killSwitch = true,
}) async {
  final scene = scenes(killSwitch: killSwitch)
      .firstWhere((scene) => scene.name == name);
  final bench = Bench(tester, scene, size, _doubleClick);
  addTearDown(tester.view.reset);
  await bench.open();
  for (final label in opened) {
    final control = (await bench.show(_saying(bench, label).first))!;
    if (control.node case final node?) bench.opened.add(node);
    await bench.press(control, input);
    await bench.settle();
  }
  return bench;
}

/// Presses [first] twice, or [times], [gap] ms apart, whatever is there then.
Future<void> _twice(
  Bench bench,
  Control first,
  Input input,
  int gap, {
  int times = 2,
}) async {
  final shown = (await bench.show(first))!;
  final (from, place) = bench.aim(shown, input)!;
  await bench.press(shown, input, at: from);
  for (var press = 1; press < times; press++) {
    await bench.run(gap, frame: 150);
    await bench.again(place, input);
  }
  await bench.settle();
}

void main() {
  final windows = TargetPlatformVariant.only(TargetPlatform.windows);
  final depth = int.tryParse(Platform.environment['DOUBLE_PRESS_DEPTH'] ?? '');
  final states = <String>{};
  final tried = <String>{};
  final watch = Stopwatch()..start();
  var plays = 0;
  final pairs = <String>{};

  /// Double presses each control of [scene], then of what they opened.
  Future<List<String>> explore(
    WidgetTester tester,
    Scene scene,
    Size size,
    Duration doubleClick,
  ) async {
    final speed = doubleClick.inMilliseconds;
    final failures = <String>[];
    final waiting = [<int>[]];
    while (waiting.isNotEmpty) {
      final path = waiting.removeAt(0);
      Bench? bench = await _reach(
        tester,
        scene,
        size,
        path,
        Input.mouse,
        doubleClick,
      );
      if (bench == null) continue;
      final signature = bench.signature();
      final routes = bench.routes;
      final given = bench.world.answers;
      final section = bench.controller.section;
      final language = bench.controller.language;
      final page = [
        section.name,
        if (section == AppSection.connection || section == AppSection.locations)
          bench.controller.vpnStatus.name,
        bench.routes,
      ].join('|');
      final names = [
        for (final control in bench.controls())
          control.isBarrier ? 'beside, over ${control.covers}' : control.label,
      ];
      final fresh = states.add('$speed|$signature');
      for (final device in [
        if (fresh) ...[
          Input.mouse,
          // Where the controls are the closest to each other.
          if (size == narrowWindow || depth != null) Input.touch,
          Input.enter,
        ],
      ]) {
        for (final (index, name) in names.indexed) {
          final ways = [
            for (final answers in Answers.values)
              if (device.isPointer)
                (device, answers, false)
              else ...[
                (Input.enter, answers, false),
                (Input.space, answers, false),
              ],
          ];
          for (final (input, answers, leaves) in [
            ...ways.take(depth == null ? 1 : 6),
            if (!device.isPointer) (device, Answers.slow, true),
          ]) {
            // Turns with the presses when each control is tried only once.
            final turn = plays;
            if (depth == null &&
                !tried.add(
                  '$speed|$page|$name|$leaves|'
                  '${device.isPointer ? '${device.name} ${size.width}' : ''}',
                )) {
              continue;
            }
            // Opened again only once a press has changed something.
            bench ??= await _reach(
              tester,
              scene,
              size,
              path,
              input,
              doubleClick,
            );
            if (bench == null) continue;
            final control = await _at(bench, index);
            if (control == null ||
                (!device.isPointer && control.node == null)) {
              continue;
            }
            bench.world.answers = depth == null
                ? Answers.values[turn % Answers.values.length]
                : answers;
            plays++;
            final way = depth == null && !device.isPointer
                ? Input.values[1 + turn % 2]
                : input;
            final result = leaves
                ? PressResult(await bench.pressAndLeave(control, way), const {})
                : await bench.doublePress(control, way, turn: turn);
            pairs.addAll([
              for (final second in result.seconds) '$page|$name|$second',
            ]);
            for (final violation in result.violations) {
              failures.add(
                '$violation (${way.name}, ${bench.world.answers.name}, '
                '$path)',
              );
            }
            final after = bench.signature();
            if (after == signature) continue;
            if (path.length < (depth ?? 2) &&
                device == Input.mouse &&
                bench.controller.language == language &&
                !states.contains('$speed|$after')) {
              waiting.add([...path, index]);
            }
            // Most presses only moved, or opened or closed something: the
            // window is opened again when going back is not enough.
            bench.world.answers = given;
            final before = bench.page;
            await bench.back(
              section,
              language,
              min(routes, before?.$2 ?? routes),
            );
            if (before != null && bench.signature() == before.$1) {
              await _open(bench, path.last, input);
            }
            if (bench.signature() == signature) continue;
            await bench.close();
            bench = null;
          }
        }
        await bench?.close();
        bench = null;
      }
      await bench?.close();
    }
    return failures;
  }

  for (final size in [wideWindow, narrowWindow]) {
    for (final (killSwitch, speed) in [
      (true, usualDoubleClick),
      // Only what a failure is called differs from the three others.
      if (size == wideWindow || depth != null) (false, usualDoubleClick),
      // The same controls as in the other window.
      if (size == wideWindow || depth != null) (true, slowestDoubleClick),
    ]) {
      for (final scene in scenes(killSwitch: killSwitch)) {
        testWidgets(
          '${speed == usualDoubleClick ? '' : 'AUDIT8516-521 '}'
          'a double press acts on what it was aimed at '
          '(${scene.name}, kill switch ${killSwitch ? 'on' : 'off'}, '
          '${size.width.round()} px, ${speed.inMilliseconds} ms)',
          (tester) => World.withoutFiles(() async {
            addTearDown(tester.view.reset);
            expect(await explore(tester, scene, size, speed), isEmpty);
            await tester.pump(const Duration(minutes: 5));
          }),
          timeout: const Timeout(Duration(hours: 2)),
          // Its tree is not read here, and takes as long as the screen.
          semanticsEnabled: false,
          variant: windows,
        );
      }
    }
  }

  void defect(
    int number,
    String name,
    Future<void> Function(WidgetTester tester, Input input, int gap) body, {
    List<Input> inputs = Input.values,
  }) {
    for (final input in inputs) {
      for (final (gap, speed) in const [
        (50, usualDoubleClick),
        (450, usualDoubleClick),
        (850, slowestDoubleClick),
      ]) {
        testWidgets(
          'AUDIT8516-$number $name (${input.name}, $gap ms)',
          (tester) => World.withoutFiles(() async {
            _doubleClick = speed;
            addTearDown(() => _doubleClick = usualDoubleClick);
            await body(tester, input, gap);
            await tester.pump(const Duration(minutes: 5));
          }),
          variant: windows,
        );
      }
    }
  }

  const mouse = [Input.mouse];
  const keyboard = [Input.enter, Input.space];

  for (final (state, button) in const [
    ('disconnected', 'Mon compte'),
    ('devices', 'Retirer l’appareil'),
    ('failed, key_unavailable, wireguard', 'Créer une nouvelle identité'),
  ]) {
    defect(420, 'a double click on « $button » leaves its dialog open', (
      tester,
      input,
      gap,
    ) async {
      final b = await _state(tester, state);
      final routes = b.routes;
      await _twice(b, _saying(b, button).first, input, gap);
      expect(b.routes, routes + 1);
      await b.close();
    }, inputs: mouse);
  }

  for (final (state, button) in const [
    ('connected', 'Déconnecter'),
    ('failed, wireguard_start_failed, wireguard', 'Déconnecter'),
    ('failed, wireguard_start_failed, wireguard', 'Réessayer'),
    ('disconnected', 'Choisir un emplacement'),
    ('disconnected', 'Réglages'),
  ]) {
    defect(
      421,
      'a double click beside a dialog closes it and leaves « $button '
      '» below alone ($state)',
      (tester, input, gap) async {
        final b = await _state(tester, state);
        final below = _saying(b, button).first.place;
        final (section, status) = (
          b.controller.section,
          b.controller.vpnStatus,
        );
        final routes = b.routes;
        await b.press(_saying(b, 'Mon compte').first, input);
        await b.settle();
        expect(b.routes, routes + 1);
        final beside = b.controls().firstWhere(
          (control) => control.isBarrier && control.place == below,
        );
        final sent = b.world.log.length;
        await _twice(b, beside, input, gap);
        expect(b.routes, routes);
        expect(b.controller.section, section);
        expect(b.controller.vpnStatus, status);
        expect(b.world.log.skip(sent), isEmpty);
        await b.close();
      },
      inputs: mouse,
    );
  }

  defect(422, 'a double press on « Fermer » does not open the dialog again', (
    tester,
    input,
    gap,
  ) async {
    final b = await _state(
      tester,
      'disconnected',
      opened: ['Mon compte'],
      input: input,
    );
    final routes = b.routes;
    await _twice(b, _saying(b, 'Fermer').first, input, gap);
    expect(b.routes, routes - 1);
    await b.close();
  }, inputs: keyboard);

  defect(
    423,
    'a double click on the account sign-out changes no setting '
    'below',
    (tester, input, gap) async {
      final b = await _state(tester, 'settings', opened: ['Mon compte']);
      await _twice(b, _saying(b, 'Se déconnecter du compte').first, input, gap);
      expect(b.controller.profile, isNull);
      expect(b.world.log, isNot(contains('window.startup')));
      await b.close();
    },
    inputs: mouse,
  );

  defect(
    424,
    'a double click on « Déconnecter » before quitting does not '
    'quit',
    (tester, input, gap) async {
      final b = await _state(
        tester,
        'connecting',
        opened: ['Mon compte', 'Quitter FuzeVPN'],
      );
      await _twice(b, _saying(b, 'Déconnecter').first, input, gap);
      expect(b.world.log, isNot(contains('window.quit')));
      await b.close();
    },
  );

  defect(
    425,
    'a double press on the language list opens it, and one on a '
    'language only chooses it',
    (tester, input, gap) async {
      final b = await _state(tester, 'settings');
      final language = b.controller.language;
      final theme = b.controller.themeMode;
      await _twice(b, _saying(b, 'Azərbaycanca').first, input, gap);
      expect(b.controller.language, language);
      final routes = b.routes;
      await _twice(b, _saying(b, 'Dansk').first, input, gap);
      expect(b.controller.language, AppLanguage.danish);
      expect(b.controller.themeMode, theme);
      expect(b.routes, routes - 1);
      await b.close();
    },
  );

  defect(426, 'a double click on a list of locations adds no favourite', (
    tester,
    input,
    gap,
  ) async {
    for (var list = 0, lists = 1; list < lists; list++) {
      final b = await _state(tester, 'locations', opened: ['Villes']);
      final favorites = {...b.controller.favoriteLocationIds};
      final servers = _saying(b, 'Serveurs').toList();
      lists = servers.length;
      expect(servers, isNotEmpty);
      await _twice(b, servers[list], input, gap);
      expect(b.controller.favoriteLocationIds, favorites);
      await b.close();
    }
  }, inputs: mouse);

  defect(
    427,
    'a double click that removes an application or an address '
    'removes one',
    (tester, input, gap) async {
      final b = await _state(tester, 'settings', opened: ['Sécurité']);
      for (final entry in const [r'C:\Apps\one.exe', '192.0.2.0/24']) {
        final before = _removals(b);
        final first = b.controls().firstWhere(
          (control) =>
              control.label.contains('Retirer, ') &&
              control.label.contains(entry),
        );
        await _twice(b, first, input, gap);
        expect(_removals(b), before - 1);
      }
      await b.close();
    },
  );

  for (final (state, opened, button) in const [
    ('devices', <String>[], 'Retirer l’appareil'),
    (
      'refused, subscription_required',
      ['Mon compte'],
      'Se déconnecter et oublier cet appareil',
    ),
    ('refused, unauthorized', ['Se connecter'], 'Quitter FuzeVPN'),
  ]) {
    defect(429, 'a double click on « $button » confirms nothing by itself', (
      tester,
      input,
      gap,
    ) async {
      // What a single click opens.
      final once = await _state(
        tester,
        state,
        opened: [...opened, button],
        size: narrowWindow,
      );
      final routes = once.routes;
      await once.close();
      final b = await _state(tester, state, opened: opened, size: narrowWindow);
      final sent = b.world.log.length;
      await _twice(b, _saying(b, button).first, input, gap);
      expect(b.world.log.skip(sent), isNot(contains('api.revokeDevice')));
      expect(b.world.log.skip(sent), isNot(contains('window.quit')));
      expect(b.routes, routes);
      await b.close();
    }, inputs: mouse);
  }

  for (final (state, size, killSwitch, button) in const [
    (
      'refused, openvpn_signer_unavailable',
      wideWindow,
      false,
      'Voir les réglages',
    ),
    (
      'refused, openvpn_signer_unavailable',
      narrowWindow,
      true,
      'Voir les réglages',
    ),
    ('stop refused', narrowWindow, true, 'Diagnostic'),
  ]) {
    defect(
      430,
      'a double click on « $button » changes nothing on the page it opens '
      '(${size.width.round()} px)',
      (tester, input, gap) async {
        final b = await _state(
          tester,
          state,
          size: size,
          killSwitch: killSwitch,
        );
        Object settings() => (
          b.controller.protocolPreference,
          b.controller.automaticReconnectEnabled,
          b.controller.diagnostics.automaticConsent,
        );
        final (section, before) = (b.controller.section, settings());
        await _twice(b, _saying(b, button).first, input, gap);
        expect(b.controller.section, isNot(section));
        expect(settings(), before);
        await b.close();
      },
      inputs: mouse,
    );
  }

  // Each press comes soon after the one before, the last ones long after the
  // first.
  for (final (state, opened, size, button) in const [
    ('connected', <String>[], wideWindow, 'Déconnecter'),
    ('disconnected', <String>[], wideWindow, 'Connexion rapide'),
    ('devices', <String>[], narrowWindow, 'Retirer l’appareil'),
    ('settings', ['Sécurité'], wideWindow, 'Retirer, '),
    ('several diagnostics not sent', <String>[], wideWindow, 'Annuler l’envoi'),
  ]) {
    for (final input in Input.values) {
      for (final answers in const [Answers.fast, Answers.slow]) {
        for (final (times, gap) in const [(1, 0), (3, 320), (5, 180)]) {
          testWidgets(
            'AUDIT8516-503 « $button » pressed several times in a row acts '
            'once (${input.name}, ${answers.name}, $times x $gap ms)',
            (tester) => World.withoutFiles(() async {
              final b = await _state(tester, state, opened: opened, size: size);
              Iterable<Control> buttons() =>
                  b.controls().where((c) => c.label.contains(button));
              final first = (await b.show(buttons().first))!;
              final (rows, routes) = (buttons().length, b.routes);
              final sent = b.world.log.length;
              b.world.answers = answers;
              await _twice(b, first, input, gap, times: times);
              b.world.answers = Answers.fast;
              await b.run(10000, frame: 1000);
              final calls = b.world.log.skip(sent);
              switch (button) {
                case 'Déconnecter':
                  expect(b.controller.vpnStatus, VpnStatus.disconnected);
                  expect(calls, isNot(contains('service.connect')));
                case 'Connexion rapide':
                  expect(b.controller.vpnStatus, VpnStatus.connected);
                  expect(calls, isNot(contains('service.disconnect')));
                case 'Retirer l’appareil':
                  expect(calls, isNot(contains('api.revokeDevice')));
                  // On the button itself, a press closes its own dialog.
                  expect(b.routes, routes + 1);
                default:
                  expect(buttons().length, rows - 1);
              }
              await b.close();
              await tester.pump(const Duration(minutes: 5));
            }),
            variant: windows,
          );
        }
      }
    }
  }

  for (final (state, opened, button) in const [
    ('signed out', <String>[], 'Se connecter'),
    ('signed out', <String>[], 'Continuer dans le navigateur'),
    ('connecting', ['Mon compte', 'Quitter FuzeVPN'], 'Déconnecter'),
    ('diagnostic done', <String>[], 'Envoyer'),
  ]) {
    defect(
      428,
      'with « $button » gone or disabled, the title has the keyboard '
      'focus, no other button',
      (tester, input, gap) async {
        final b = await _state(tester, state, opened: opened, input: input);
        final sent = b.world.log.length;
        await _twice(b, _saying(b, button).first, input, gap);
        expect(FocusManager.instance.primaryFocus, isA<TitleFocusNode>());
        expect(b.world.log.skip(sent + 1), isNot(contains('api.collect')));
        await b.close();
      },
      inputs: keyboard,
    );
  }

  // Such as Alt+Tab while the diagnostic runs.
  defect(513, 'another window leaves the focus on the control that works', (
    tester,
    input,
    gap,
  ) async {
    final b = await _state(tester, 'help', input: input);
    final run = _saying(b, 'Diagnostic').last;
    final consent = b.controller.diagnostics.automaticConsent;
    b.world.answers = Answers.slow;
    await b.press(run, input);
    await b.run(gap, frame: 150);
    expect(b.controller.diagnosticRunning, isTrue);
    await b.switchWindow(away: true);
    await b.run(500, frame: 100);
    await b.switchWindow(away: false);
    expect(FocusManager.instance.primaryFocus, run.node);
    b.world.answers = Answers.fast;
    await b.run(5000, frame: 500);
    expect(FocusManager.instance.primaryFocus, run.node);
    b.world.answers = Answers.slow;
    await b.strike(input);
    await tester.pump();
    expect(b.controller.diagnosticRunning, isTrue);
    expect(b.controller.diagnostics.automaticConsent, consent);
    await b.close();
  }, inputs: keyboard);

  /// [scene] with its icon in the notification area.
  Future<(Bench, TrayController)> withIcon(
    WidgetTester tester,
    Scene scene, [
    Duration doubleClick = usualDoubleClick,
  ]) async {
    final b = Bench(tester, scene, wideWindow, doubleClick);
    await b.open();
    final icon = TrayController(
      b.controller,
      window: b.world.window,
      onQuitRequested: () => requestAppExit(
        // Asked for while a frame is drawn, which `tester.element` refuses.
        find.byType(Navigator).evaluate().first,
        b.controller,
      ),
    );
    await icon.initialize();
    await tester.pump();
    return (b, icon);
  }

  for (final (index, scene) in scenes(killSwitch: true).indexed) {
    testWidgets(
      'AUDIT8516-514 a double press in the notification area does not act in '
      'the window (${scene.name})',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        final failures = <String>[];
        final chosen = <String>{};
        // Opened again once a line of the menu did more than show a page.
        for (var goesOn = true; goesOn;) {
          goesOn = false;
          final (b, icon) = await withIcon(tester, scene);
          (Object, bool, int) state() =>
              (b.controller.vpnStatus, b.controller.isConnectionBusy, b.routes);
          b.world.answers = Answers.slow;
          for (final item in ['the icon', ...b.world.trayItems]) {
            if (!chosen.add(item)) continue;
            goesOn = true;
            final before = state();
            final acted = await b.pressOutside(
              () => item == 'the icon'
                  ? icon.onTrayIconMouseDown()
                  : icon.onTrayMenuItemClick(MenuItem(key: item)),
              // Each scene presses other controls of the page it shows.
              turn: index + chosen.length,
              step: 5,
            );
            failures.addAll(acted.map((control) => '$item, then $control'));
            if (acted.isNotEmpty || state() != before) break;
            await b.settle();
          }
          icon.dispose();
          await b.close();
        }
        expect(chosen.length, greaterThan(5));
        expect(failures, isEmpty);
        await tester.pump(const Duration(minutes: 5));
      }),
      semanticsEnabled: false,
      variant: windows,
    );
  }

  // The dialogs that Windows itself shows over the window for an action of it,
  // a connection of the portable copy excepted.
  for (final (dialog, state, opened, buttons, after, answers) in [
    (
      'the choice of an application',
      'settings',
      ['Sécurité'],
      ['Ajouter une application'],
      'Ajouter une application',
      <Object?>[r'C:\Apps\three.exe', null, 'invalid'],
    ),
    (
      'the administrator who releases the VPN',
      'other Windows account',
      <String>[],
      ['Libérer en tant qu’administrateur'],
      'Libérer en tant qu’administrateur',
      <Object?>[
        {'status': 'cancelled'},
      ],
    ),
    (
      'the administrator who installs an update',
      'settings',
      ['Mises à jour'],
      [
        'Rechercher une mise à jour',
        'Télécharger la mise à jour',
        'Installer maintenant',
        'Installer maintenant',
      ],
      'Rechercher une mise à jour',
      <Object?>['update_cancelled'],
    ),
  ]) {
    for (final (index, answer) in answers.indexed) {
      // Narrower, the pages of the settings are behind a list.
      for (final size in [wideWindow, const Size(800, 720)]) {
        testWidgets(
          'AUDIT8516-517 a double press in $dialog does not act in the window '
          '($answer, ${size.width.round()} px)',
          (tester) => World.withoutFiles(() async {
            for (final turn in [0, 1]) {
              final b = await _state(tester, state, opened: opened, size: size);
              b.world
                ..release = newerRelease
                ..windowsDialog = Completer();
              Future<void> press(String button) async => b.press(
                (await b.show(_saying(b, button).last))!,
                Input.mouse,
              );
              for (final button in buttons) {
                await press(button);
                await b.settle();
              }
              final open = b.world.windowsDialog!;
              final acted = await b.pressOutside(
                () => answer is String && !answer.contains('.')
                    ? open.completeError(PlatformException(code: answer))
                    : open.complete(answer),
                turn: index + turn,
                step: 1,
              );
              expect(acted, isEmpty);
              // Everything acts again after that time.
              await b.run(400, frame: 100);
              b.world.windowsDialog = Completer();
              final was = b.seen();
              await press(after);
              await tester.pump();
              expect(b.seen(), isNot(was));
              b.world.windowsDialog!.complete();
              await b.settle();
              await b.close();
            }
            await tester.pump(const Duration(minutes: 5));
          }),
          semanticsEnabled: false,
          variant: windows,
        );
      }
    }
  }

  // For each setting of Windows, when a press that follows another one acts. A
  // program can set up to 5 s: no press on purpose waits that long.
  const acting = [(200, 600), (500, 600), (900, 1000), (5000, 1000)];

  for (final (input, (setting, wait)) in [
    for (final input in Input.values)
      for (final time in acting) (input, time),
  ]) {
    testWidgets(
      'a stop asked for after the notification area acts $wait ms later '
      '(${input.name}, double click of $setting ms)',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        final (b, icon) = await withIcon(
          tester,
          scenes(killSwitch: true).firstWhere((s) => s.name == 'connected'),
          Duration(milliseconds: setting),
        );
        icon.onTrayMenuItemClick(MenuItem(key: 'open'));
        final stop = _saying(b, 'Déconnecter').first;
        // However fast it is pressed again and again.
        for (var time = 0; time < wait; time += 200) {
          await b.press(stop, input);
          expect(b.controller.isStoppingVpn, isFalse);
          await b.run(200, frame: 100);
        }
        await b.press(stop, input);
        expect(b.controller.isStoppingVpn, isTrue);
        await b.settle();
        expect(b.controller.vpnStatus, VpnStatus.disconnected);
        icon.dispose();
        await b.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      variant: windows,
    );
  }

  for (final section in AppSection.values) {
    testWidgets(
      'AUDIT8516-515 Alt+Tab outlines nothing for the mouse (${section.name})',
      (tester) => World.withoutFiles(() async {
        final b = await _state(tester, 'connected');
        await b.click(b.controls().first.place);
        await b.settle();
        b.controller.selectSection(section);
        await b.settle();
        await b.altTab();
        final outlines = find.descendant(
          of: find.byType(FocusTitle),
          matching: find.byType(FocusOutline),
        );
        expect(outlines, findsWidgets);
        for (final outline in outlines.evaluate()) {
          expect(
            outline.renderObject,
            isNot(paints..rrect(style: PaintingStyle.stroke)),
          );
        }
        await b.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      variant: windows,
    );
  }

  for (final (input, (setting, wait)) in [
    for (final input in Input.values)
      for (final time in acting) (input, time),
  ]) {
    testWidgets(
      'a press made on purpose acts $wait ms later '
      '(${input.name}, double click of $setting ms)',
      (tester) => World.withoutFiles(() async {
        _doubleClick = Duration(milliseconds: setting);
        addTearDown(() => _doubleClick = usualDoubleClick);
        final b = await _state(tester, 'disconnected');
        b.world.answers = Answers.slow;
        final connect = _saying(b, 'Connexion rapide').first;
        await b.press(connect, input);
        await b.run(wait + 50, frame: 50);
        expect(b.controller.isUserConnectRunning, isTrue);
        final stop = [
          ..._saying(b, 'Annuler'),
          ..._saying(b, 'Déconnecter'),
        ].single;
        expect(stop.node, connect.node);
        await b.again(stop.place, input);
        expect(b.controller.isStoppingVpn, isTrue);
        b.world.answers = Answers.fast;
        await b.run(10000, frame: 1000);
        expect(b.controller.vpnStatus, VpnStatus.disconnected);
        expect(b.world.protection, isFalse);
        await b.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      variant: windows,
    );
  }

  for (final state in const [
    'connected',
    'state unknown',
    'failed, wireguard_start_failed, wireguard',
    'reconnection planned',
    'PC removed, connected',
  ]) {
    testWidgets(
      '« Déconnecter » acts right after any other press ($state)',
      (tester) => World.withoutFiles(() async {
        var stops = 0;
        for (var index = 0; ; index++) {
          final b = await _state(tester, state);
          final controls = b.controls();
          final done = index == controls.length;
          final stop = _saying(b, 'Déconnecter').first;
          if (!done && controls[index].target != stop.target) {
            final (status, busy) = (
              b.controller.vpnStatus,
              b.controller.isConnectionBusy,
            );
            final first = await b.show(controls[index]);
            if (first != null) await b.click(first.place);
            await b.run(100, frame: 50);
            final still = b.under(stop.place);
            if (b.controller.vpnStatus == status &&
                b.controller.isConnectionBusy == busy &&
                (still?.says('Déconnecter') ?? false)) {
              await b.click(stop.place);
              await tester.pump();
              expect(
                b.controller.isStoppingVpn ||
                    b.world.log.contains('service.disconnect'),
                isTrue,
                reason: 'after « ${shortLabel(controls[index].label)} »',
              );
              stops++;
            }
            await b.settle();
          }
          await b.close();
          if (done) break;
        }
        expect(stops, greaterThan(0));
        await tester.pump(const Duration(minutes: 5));
      }),
      variant: windows,
    );
  }

  // Whatever was pressed before, elsewhere: only the first 600 ms are those of
  // a usual double press, however fast the stop is pressed again.
  for (final size in const [wideWindow, narrowWindow]) {
    for (final (state, opened) in const [
      ('state unknown', <String>[]),
      ('failed, wireguard_start_failed, wireguard', <String>[]),
      ('failed, key_unavailable, wireguard', ['Créer une nouvelle identité']),
      ('reconnection planned', <String>[]),
      ('locations, failed', ['Allemagne']),
    ]) {
      testWidgets(
        'AUDIT8516-510 a stop pressed again and again after another press '
        'acts ($state, ${size.width.round()} px)',
        (tester) => World.withoutFiles(() async {
          final stops = <String>[];
          final missed = <String>[];
          for (var index = 0; ; index++) {
            final b = await _state(tester, state, opened: opened, size: size);
            final controls = b.controls();
            final done = index == controls.length;
            final first = done ? null : await b.show(controls[index]);
            if (first != null && !first.says('Déconnecter')) {
              b.world.answers = Answers.slow;
              await b.click(first.place);
              await b.run(500, frame: 50);
              Control? stop() => b.routes > 1
                  ? null
                  : [..._saying(b, 'Déconnecter'), ..._saying(b, 'Annuler')]
                        .where((c) => b.under(c.place)?.target == c.target)
                        .where((c) => (c.place - first.place).distance > 24)
                        .firstOrNull;
              var presses = 0;
              for (; presses < 2; presses++) {
                final control = stop();
                if (control == null) break;
                await b.click(control.place);
                await tester.pump();
                if (b.controller.isStoppingVpn ||
                    b.world.log.contains('service.disconnect')) {
                  break;
                }
                await b.run(250, frame: 50);
              }
              if (presses == 2) missed.add(shortLabel(first.label));
              if (b.controller.isStoppingVpn) {
                stops.add(shortLabel(first.label));
              }
            }
            await b.close();
            if (done) break;
          }
          expect(missed, isEmpty);
          expect(stops, isNotEmpty);
          await tester.pump(const Duration(minutes: 5));
        }),
        variant: windows,
      );
    }
  }

  tearDownAll(() {
    // ignore: avoid_print
    print(
      '${states.length} states, $plays double presses, ${pairs.length} pairs '
      'of controls, ${watch.elapsed.inSeconds} s',
    );
  });
}
