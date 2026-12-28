// SPDX-License-Identifier: MPL-2.0
// With a large text or a small window, a page is longer than the window: what
// a press brings must not stay out of sight. Every control of every state is
// pressed, found in the tree: a new button is covered without a word here.
import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/announced.dart';
import 'package:fuzevpn_windows/core/models.dart';

import 'support/app_fonts.dart';
import 'support/press_bench.dart';
import 'support/press_scenes.dart';
import 'support/window_world.dart';

const _windows = [
  // The window at its first start, with the text at 125 and 150 %.
  (Size(1064, 641), 1.25),
  (Size(1064, 641), 1.5),
  // The smallest window.
  (Size(640, 480), 1.0),
];

/// The messages of the page in front that tell an outcome, not a state on the
/// way to it.
Map<Element, String> _outcomes(WidgetTester tester) => {
  for (final element in find.byType(Announced).evaluate())
    if (element.widget
        case Announced(onAppear: true, movesPage: true, :final message)
        when ModalRoute.of(element)?.isCurrent != false)
      element: message,
};

/// Each of them, and the press that it answers.
Map<String, int?> _answers(WidgetTester tester) => {
  for (final at in _outcomes(tester).keys)
    if (at.widget case Announced(:final message, :final answer))
      message: answer,
};

Set<ScrollableState> _pages(WidgetTester tester) =>
    tester.stateList<ScrollableState>(find.byType(Scrollable)).toSet();

Rect _place(BuildContext context) {
  final box = context.findRenderObject()! as RenderBox;
  return box.localToGlobal(Offset.zero) & box.size;
}

/// The part of [page] that is on the screen: another one may scroll around it,
/// and take its end below the window.
Rect _visible(ScrollableState page, Size window) {
  var view = Offset.zero & window;
  for (
    ScrollableState? around = page;
    around != null;
    around = Scrollable.maybeOf(around.context)
  ) {
    view = view.intersect(_place(around.context));
  }
  return view;
}

/// Those of [messages] that are out of [visible]: none may be, unless they are
/// too far from each other to be shown together. A message longer than that
/// shows its start.
List<Element> _hidden(List<Element> messages, Rect visible) {
  final view = visible.inflate(1);
  final hidden = [
    for (final message in messages)
      if (_place(message) case final text
          when text.top < view.top ||
              text.bottom > view.bottom &&
                  (text.height <= view.height || text.top > view.top + 2))
        message,
  ];
  if (hidden.isEmpty) return hidden;
  final all = messages.map(_place).reduce((a, b) => a.expandToInclude(b));
  final together = all.height <= view.height;
  return together || hidden.length == messages.length ? hidden : const [];
}

/// [scene] under the notice of a new version, at the top of the window.
Scene _underNotice(Scene scene) => Scene(
  scene.name,
  scene.world,
  section: scene.section,
  before: (world) {
    scene.before?.call(world);
    world.release = newerRelease;
  },
  reach: (bench) async {
    unawaited(bench.controller.updates.checkForUpdates());
    await bench.pass(200);
    await scene.reach?.call(bench);
  },
);

void main() {
  setUpAll(loadAppFonts);
  final tried = <String>{};
  var outcomes = 0;
  var opened = 0;

  for (final (size, zoom) in _windows) {
    for (final answers in [Answers.fast, Answers.failing]) {
      for (final (notice, scene) in [
        // Larger or smaller, the other two cover it without a notice.
        if (zoom != 1.25)
          for (final scene in scenes(killSwitch: true)) (false, scene),
        for (final scene in scenes(killSwitch: true))
          (true, _underNotice(scene)),
      ]) {
        testWidgets(
          '${notice ? 'AUDIT8516-612' : 'AUDIT8516-603'} the outcome of a '
          'press is in view (${scene.name}, ${size.width.round()} px, '
          'text x $zoom, ${answers.name}${notice ? ', under a notice' : ''})',
          (tester) => World.withoutFiles(() async {
            addTearDown(tester.view.reset);
            tester.platformDispatcher.textScaleFactorTestValue = zoom;
            addTearDown(
              tester.platformDispatcher.clearTextScaleFactorTestValue,
            );
            final hidden = <String>[];
            final repeated = <String>[];
            final moved = <String>{};
            Bench? bench;
            for (var index = 0; ; index++) {
              if (bench == null) {
                bench = Bench(tester, scene, size, usualDoubleClick);
                await bench.open();
              }
              final controls = bench.controls();
              if (index >= controls.length) break;
              final name = shortLabel(controls[index].label);
              if (!tried.add(
                [
                  size,
                  zoom,
                  notice,
                  answers.name,
                  bench.controller.section.name,
                  bench.controller.vpnStatus.name,
                  bench.controller.errorMessage,
                  bench.world.storeWritable,
                  name,
                ].join('|'),
              )) {
                continue;
              }
              final control = await bench.show(controls[index]);
              if (control == null || control.isBarrier) continue;
              final signature = bench.signature();
              final pages = _pages(tester);
              final before = _outcomes(tester);
              bench.world.answers = answers;
              // Those that stay all along are no news, but once each when they
              // answer this press.
              final kept = _answers(tester);
              final told = <String>{};
              tester.takeAnnouncements();
              await bench.press(control, Input.mouse);
              for (final wait in const [1500, 6000]) {
                for (var left = wait; left > 0; left -= 500) {
                  await tester.pump(const Duration(milliseconds: 500));
                  final shown = _outcomes(tester).values.toSet();
                  kept.removeWhere((text, _) => !shown.contains(text));
                }
                final answered = _answers(tester);
                // Those of one frame are said as one.
                for (final said in tester.takeAnnouncements()) {
                  repeated.addAll([
                    for (final MapEntry(key: text, value: answer)
                        in kept.entries)
                      if ('\n${said.message}\n'.contains('\n$text\n'))
                        if (answered[text] == answer || !told.add(text))
                          '« $name »: « $text »',
                  ]);
                }
                final now = _outcomes(tester);
                // A page that has just opened shows its top.
                for (final page in _pages(tester).difference(pages)) {
                  if (!now.keys.any((at) => Scrollable.maybeOf(at) == page)) {
                    continue;
                  }
                  opened++;
                  if (page.position.pixels > page.position.minScrollExtent) {
                    moved.add('« $name »: ${page.position.pixels}');
                  }
                }
                for (final page in pages) {
                  final messages = [
                    for (final MapEntry(key: message, value: text)
                        in now.entries)
                      if (before[message] != text &&
                          Scrollable.maybeOf(message) == page)
                        message,
                  ];
                  if (messages.isEmpty) continue;
                  outcomes += messages.length;
                  for (final message in {
                    ..._hidden(messages, _place(page.context)),
                    ..._hidden(messages, _visible(page, size)),
                  }) {
                    hidden.add(
                      '« $name », ${wait / 1000} s: '
                      '« ${now[message]!.replaceAll('\n', ' ')} » at '
                      '${_place(message)} in ${_visible(page, size)}',
                    );
                  }
                }
              }
              if (bench.signature() == signature) continue;
              await bench.close();
              bench = null;
            }
            await bench.close();
            expect(hidden, isEmpty, reason: hidden.join('\n'));
            expect(moved, isEmpty, reason: 'a page that opens stays at its top');
            expect(repeated, isEmpty, reason: 'AUDIT8516-700 said again');
            await tester.pump(const Duration(minutes: 5));
          }),
          semanticsEnabled: false,
          variant: TargetPlatformVariant.only(TargetPlatform.windows),
        );
      }
    }
  }

  test('AUDIT8516-603 the presses above have brought messages', () {
    expect(outcomes, greaterThan(40));
    expect(opened, greaterThan(10));
  });

  // The button already shows that the report leaves: its card, at the end of
  // the page, does not take it out of sight.
  for (final (size, zoom) in [
    (const Size(1064, 641), 1.0),
    ..._windows,
    (wideWindow, 1.0),
  ]) {
    for (final answers in [Answers.slow, Answers.failingLate]) {
      testWidgets(
        'AUDIT8516-720 a report that leaves does not move the page '
        '(${size.width.round()} px, text x $zoom, ${answers.name})',
        (tester) => World.withoutFiles(() async {
          addTearDown(tester.view.reset);
          tester.platformDispatcher.textScaleFactorTestValue = zoom;
          addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
          final bench = Bench(
            tester,
            scenes(killSwitch: true)
                .firstWhere((scene) => scene.name == 'diagnostic done'),
            size,
            usualDoubleClick,
          );
          await bench.open();
          bench.world.answers = answers;
          final send = bench.controls().firstWhere(
            (control) => control.says('Envoyer'),
          );
          final control = (await bench.show(send))!;
          final page = Scrollable.of(control.element);
          final from = page.position.pixels;
          tester.takeAnnouncements();
          await bench.press(control, Input.mouse);
          await tester.pump();
          expect(bench.controller.diagnosticSendRunning, isTrue);
          while (bench.controller.diagnosticSendRunning) {
            expect(page.position.pixels, from);
            await tester.pump(const Duration(milliseconds: 100));
          }
          await tester.pump();
          final said = [
            for (final said in tester.takeAnnouncements()) said.message,
          ].join('\n');
          expect(said, contains('Envoi en cours…'));
          final answer = answers == Answers.slow
              ? 'Diagnostic complet transmis à l’assistance.'
              : 'Diagnostic complet conservé, en attente d’envoi.';
          expect(said, contains(answer));
          final shown = _outcomes(tester).entries
              .firstWhere((entry) => entry.value == answer)
              .key;
          expect(_hidden([shown], _visible(page, size)), isEmpty);
          await bench.close();
          await tester.pump(const Duration(minutes: 5));
        }),
        semanticsEnabled: false,
        variant: TargetPlatformVariant.only(TargetPlatform.windows),
      );
    }
  }

  group('AUDIT8516-603 a page only moves for the press it answers:', () {
    Future<(Bench, ScrollPosition)> lost(WidgetTester tester) async {
      addTearDown(tester.view.reset);
      tester.platformDispatcher.textScaleFactorTestValue = 1.5;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      final bench = Bench(
        tester,
        scenes(killSwitch: true).firstWhere((s) => s.name == 'disconnected'),
        const Size(1064, 641),
        usualDoubleClick,
      );
      await bench.open();
      bench.world.answers = Answers.failing;
      final button = bench.controls().firstWhere(
        (control) => control.says('Connexion rapide'),
      );
      await bench.press((await bench.show(button))!, Input.mouse);
      return (bench, Scrollable.of(button.element).position);
    }

    for (final scrolls in [false, true]) {
      testWidgets(
        scrolls ? 'not once the person scrolled' : 'it does then',
        (tester) => World.withoutFiles(() async {
          final (bench, position) = await lost(tester);
          final from = position.pixels;
          var expected = from;
          if (scrolls) {
            await tester.sendEventToBinding(
              const PointerScrollEvent(
                position: Offset(600, 400),
                scrollDelta: Offset(0, 10),
              ),
            );
            await tester.pump();
            expected = position.pixels;
            expect(expected, isNot(from));
          }
          await bench.run(5000, frame: 300);
          expect(bench.controller.errorMessage, isNotNull);
          expect(bench.controller.vpnStatus, VpnStatus.blocked);
          expect(position.pixels, scrolls ? expected : greaterThan(expected));
          await bench.close();
          await tester.pump(const Duration(minutes: 5));
        }),
        variant: TargetPlatformVariant.only(TargetPlatform.windows),
      );
    }
  });
}
