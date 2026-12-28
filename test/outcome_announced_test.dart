// SPDX-License-Identifier: MPL-2.0
// What a press brings has to be heard as well as seen: a screen reader reads
// a page that opens, never a text that appears in it. Every control of every
// state is pressed, found in the tree: a new text is covered without a word
// here.
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/announced.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/failure_notice.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'support/press_bench.dart';
import 'support/press_scenes.dart';
import 'support/window_world.dart';

/// The texts of the page in front, except its titles and its controls.
Set<String> _texts(WidgetTester tester) {
  final texts = <String>{};
  void read(RenderObject object) {
    if (object is RenderEditable ||
        object is RenderSemanticsGestureHandler && object.onTap != null) {
      return;
    }
    if (object is RenderSemanticsAnnotations) {
      final said = object.properties;
      if (said.onTap != null ||
          said.button == true ||
          said.header == true ||
          said.headingLevel != null) {
        return;
      }
    }
    if (object is RenderParagraph) {
      final at = (object.debugCreator as DebugCreator?)?.element;
      if (at == null || ModalRoute.of(at)?.isCurrent != false) {
        texts.add(object.text.toPlainText(includePlaceholders: false).trim());
      }
    }
    object.visitChildrenForSemantics(read);
  }

  read(tester.binding.rootElement!.renderObject!);
  return texts;
}

/// What a page shows beside the outcome that it says.
const _details = {
  // The account of the window: the page behind the dialog is another one.
  'WINDOWS',
  'Connexion VPN',
  'Emplacement sélectionné',
  'Frankfurt 1',
  'Protocole VPN : WireGuard',
  'Choisissez un emplacement et activez le VPN.',
  'Aucun emplacement disponible',
  // The dialog comes back from the browser to its first page.
  'Se connecter',
  'Utilisez votre compte FuzeVPN. La création de compte se fait sur le Web.',
  'ou par e-mail',
  // The report itself, once collected or sent.
  'Résultats du diagnostic',
  'Moteur VPN',
  'Indéterminé',
  'Cette mesure est indisponible. Relancez le diagnostic. Si elle reste indéterminée, contactez l’assistance.',
  'Un paramètre DNS correct ne prouve pas que la résolution fonctionne. L’accès à l’API ne prouve pas l’accès à tous les sites Internet.',
  'Envoi des rapports',
};

/// No failure: what a list that was read again still holds.
const _stillTrue = 'Aucun emplacement disponible';

/// Whether [control] tells by itself how it is set.
bool _isSwitch(Control control) {
  var switches = false;
  void look(RenderObject object) {
    switches |=
        object is RenderSemanticsAnnotations &&
        object.properties.toggled != null;
    object.visitChildren(look);
  }

  look(control.target);
  return switches;
}

/// Not words: an icon, or what counts the seconds.
bool _isNoText(String text) =>
    !text.runes.any((rune) => rune > 32 && rune < 0xe000) ||
    RegExp(r'\d\d:\d\d|\d+ secondes?').hasMatch(text);

/// Whether [control] chooses what the page shows: a category, a filter or a
/// part to unfold. What it shows is then read as a page that opens.
bool _choosesView(Control control) {
  var chooses = control.says('Villes');
  var switches = false;
  void look(RenderObject object) {
    if (object is RenderSemanticsAnnotations) {
      final said = object.properties;
      chooses |= said.selected != null || said.expanded != null;
      switches |= said.toggled != null;
    }
    object.visitChildren(look);
  }

  look(control.target);
  for (
    RenderObject? around = control.target;
    around != null && !chooses;
    around = around.parent
  ) {
    if (around is RenderSemanticsAnnotations) {
      final said = around.properties;
      chooses |= said.selected != null || said.expanded != null;
    }
  }
  return chooses && !switches;
}

/// The entries of the window's menu: that of the page in front does nothing.
const _pages = {
  'Connexion',
  'Emplacements',
  'Appareils',
  'Réglages',
  'Diagnostic',
};

/// The messages of the page in front.
Set<String> _messages(WidgetTester tester) => {
  for (final at in find.byType(Announced).evaluate())
    if (ModalRoute.of(at)?.isCurrent != false)
      if (at.widget case Announced(:final message)) message,
};

/// What the page in front shows: its texts, and how its switches are set.
List<String> _shown(WidgetTester tester) {
  final switches = <String>[];
  void read(RenderObject object) {
    if (object is RenderSemanticsAnnotations) {
      final said = object.properties;
      switches.add('${said.checked}${said.toggled}${said.selected}');
    }
    object.visitChildrenForSemantics(read);
  }

  read(tester.binding.rootElement!.renderObject!);
  return [..._texts(tester).where((text) => !_isNoText(text)), ...switches];
}

/// Presses [control] again once its outcome is there. What the window shows
/// then is as before: only a word tells that the press was heard.
Future<String?> _pressedAgain(
  WidgetTester tester,
  Bench bench,
  Control control, {
  required bool choosesView,
}) async {
  final again = bench
      .controls()
      .where((c) => c.target == control.target && c.label == control.label)
      .firstOrNull;
  if (again == null) return null;
  final shown = await bench.show(again);
  if (shown == null) return null;
  final messages = _messages(tester);
  final before = _shown(tester).join('|');
  final from = bench.world.log.length;
  final changes = bench.changes;
  tester.takeAnnouncements();
  await bench.press(shown, Input.mouse);
  await bench.run(7500, frame: 250);
  final said = _spoken(tester);
  final did = bench.world.log.skip(from);
  // The browser, or a dialog of Windows closed without a choice, came in front.
  final elsewhere = [
    'window.openLink',
    if (bench.world.windowsDialog == null) 'window.pickApplication',
  ];
  if (said.isNotEmpty ||
      messages.isEmpty ||
      _shown(tester).join('|') != before ||
      did.isEmpty && (choosesView || bench.changes == changes) ||
      did.isNotEmpty && did.every(elsewhere.contains)) {
    return null;
  }
  return messages.map((message) => message.replaceAll('\n', ' / ')).join(' + ');
}

List<String> _spoken(WidgetTester tester) => [
  for (final announcement in tester.takeAnnouncements()) announcement.message,
];

void main() {
  final tried = <String>{};
  var outcomes = 0;
  for (final answers in [Answers.fast, Answers.failing, Answers.failingLate]) {
    for (final scene in scenes(killSwitch: true)) {
      testWidgets(
        'AUDIT8516-614 the outcome of a press is said (${scene.name}, '
        '${answers.name})',
        (tester) => World.withoutFiles(() async {
          addTearDown(tester.view.reset);
          final silent = <String>[];
          Bench? bench;
          for (var index = 0; ; index++) {
            if (bench == null) {
              bench = Bench(tester, scene, wideWindow, usualDoubleClick);
              await bench.open();
            }
            final controls = bench.controls();
            if (index >= controls.length) break;
            final control = await bench.show(controls[index]);
            if (control == null || control.isBarrier) continue;
            final name = shortLabel(control.label);
            final view = _choosesView(control);
            final signature = bench.signature();
            final message = bench.controller.errorMessage;
            final refuses = !bench.world.storeWritable;
            final dialog = bench.world.windowsDialog != null;
            if (!tried.add(
              '$answers|$refuses|$dialog|$signature|$message|$name',
            )) {
              continue;
            }
            final seen = _texts(tester);
            var section = bench.controller.section;
            var routes = bench.routes;
            var opens = view;
            var elsewhere = false;
            final brought = <String>{};
            final said = StringBuffer();
            bench.world.answers = answers;
            tester.takeAnnouncements();
            await bench.press(control, Input.mouse);
            for (var left = 7500; left > 0; left -= 250) {
              await tester.pump(const Duration(milliseconds: 250));
              for (final announcement in tester.takeAnnouncements()) {
                said.writeln(announcement.message);
              }
              elsewhere |=
                  section != bench.controller.section || bench.routes > routes;
              opens |= elsewhere;
              section = bench.controller.section;
              routes = bench.routes;
              final now = _texts(tester);
              if (!opens) brought.addAll(now.difference(seen));
              seen.addAll(now);
            }
            for (final text in brought.difference(_details)) {
              // A control that waits is read as a text.
              if (_isNoText(text) || control.says(text)) continue;
              // Another report also leaves by itself meanwhile.
              if (text == 'Envoi en cours…' &&
                  !control.says('Réessayer') &&
                  !control.says('Envoyer')) {
                continue;
              }
              outcomes++;
              if (!'$said'.contains(text)) silent.add('« $name »: « $text »');
            }
            if (!elsewhere && !(view && _pages.any(control.says))) {
              if (await _pressedAgain(tester, bench, control, choosesView: view)
                  case final message?) {
                silent.add('« $name » again: « $message »');
              }
            }
            if (bench.signature() == signature) continue;
            await bench.close();
            bench = null;
          }
          await bench.close();
          expect(silent, isEmpty, reason: silent.join('\n'));
          await tester.pump(const Duration(minutes: 5));
        }),
        semanticsEnabled: false,
        variant: TargetPlatformVariant.only(TargetPlatform.windows),
      );
    }
  }

  test('AUDIT8516-614 the presses above have brought texts', () {
    expect(outcomes, greaterThan(60));
  });

  // What failed before is still shown when a press succeeds: saying it again
  // would tell that this press failed too. What it only takes away is not seen
  // to go: a word has to tell it.
  for (final size in [wideWindow, narrowWindow]) {
    for (final scene in scenes(killSwitch: true)) {
      testWidgets(
        'AUDIT8516-623 and 712 a press that succeeds says so, and not what '
        'failed before it (${scene.name}, ${size.width.round()} px)',
        (tester) => World.withoutFiles(() async {
          addTearDown(tester.view.reset);
          final wrong = <String>[];
          Bench? bench;
          for (var index = 0; ; index++) {
            if (bench == null) {
              bench = Bench(tester, scene, size, usualDoubleClick);
              await bench.open();
              bench.world.repair();
            }
            final controls = bench.controls();
            if (index >= controls.length) break;
            final control = await bench.show(controls[index]);
            if (control == null || control.isBarrier) continue;
            final shown = _messages(tester);
            final texts = _texts(tester);
            final view = _choosesView(control);
            final section = bench.controller.section;
            final routes = bench.routes;
            final signature = bench.signature();
            final name = shortLabel(control.label);
            tester.takeAnnouncements();
            await bench.press(control, Input.mouse);
            await bench.run(7500, frame: 250);
            final said = _spoken(tester).join('\n');
            // A page that opens tells its own state.
            if (section == bench.controller.section && bench.routes <= routes) {
              final now = _messages(tester);
              for (final message in shown) {
                if (message.startsWith(_stillTrue)) continue;
                if (said.contains(message) &&
                    !now.any((m) => m != message && m.contains(message))) {
                  wrong.add('« $name » says again « $message »');
                }
              }
              final left = _texts(tester);
              final gone = texts
                  .difference(left)
                  .where((text) => !_isNoText(text) && !control.says(text));
              if (said.isEmpty &&
                  gone.isNotEmpty &&
                  texts.containsAll(left.where((text) => !_isNoText(text))) &&
                  !gone.contains('Une nouvelle version est disponible.') &&
                  !_isSwitch(control) &&
                  !view) {
                wrong.add('« $name » takes away in silence $gone');
              }
            }
            if (bench.signature() == signature) continue;
            await bench.close();
            bench = null;
          }
          await bench.close();
          expect(wrong, isEmpty, reason: wrong.join('\n'));
          await tester.pump(const Duration(minutes: 5));
        }),
        semanticsEnabled: false,
        variant: TargetPlatformVariant.only(TargetPlatform.windows),
      );
    }
  }

  for (final (language, wrong) in const [
    (AppLanguage.german, 'Gekündigt'),
    (AppLanguage.danish, 'Opsagt'),
    (AppLanguage.dutch, 'Opgezegd'),
    (AppLanguage.norwegian, 'Avsluttet'),
    (AppLanguage.swedish, 'Avslutad'),
    (AppLanguage.japanese, '解約済み'),
  ]) {
    testWidgets(
      'AUDIT8516-721 a report no longer sent is not said to be a contract that '
      'ended (${language.name})',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        final bench = Bench(
          tester,
          scenes(killSwitch: true)
              .firstWhere((scene) => scene.name == 'diagnostic not sent'),
          wideWindow,
          usualDoubleClick,
        );
        await bench.open();
        await bench.controller.setLanguage(language);
        await bench.settle();
        final texts = AppStrings.forLanguage(language);
        expect(texts.text('Annulé'), wrong);
        final cancel = bench.controls().firstWhere(
          (control) => control.says(texts.text('Annuler l’envoi')),
        );
        _spoken(tester);
        await bench.press((await bench.show(cancel))!, Input.mouse);
        await bench.run(1000, frame: 100);
        expect(bench.controller.diagnosticDeliveries, isEmpty);
        expect(find.text(wrong), findsNothing);
        final said = _spoken(tester).join('\n');
        expect(said, isNot(contains(wrong)));
        expect(said, contains(texts.text('Envoi annulé.')));
        await bench.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      semanticsEnabled: false,
      variant: TargetPlatformVariant.only(TargetPlatform.windows),
    );
  }

  for (final writable in [true, false]) {
    testWidgets(
      'AUDIT8516-722 a report cancelled while it leaves is not said to have '
      'failed (store ${writable ? 'written' : 'that refuses it'})',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        final bench = Bench(
          tester,
          scenes(killSwitch: true)
              .firstWhere((scene) => scene.name == 'diagnostic done'),
          wideWindow,
          usualDoubleClick,
        );
        await bench.open();
        Future<void> press(String label) async {
          final control = bench.controls().firstWhere((c) => c.says(label));
          await bench.press((await bench.show(control))!, Input.mouse);
        }

        bench.world.answers = Answers.slow;
        await press('Envoyer');
        await bench.run(1000, frame: 100);
        expect(bench.controller.diagnosticSendRunning, isTrue);
        bench.world.storeWritable = writable;
        _spoken(tester);
        await press('Annuler l’envoi');
        await bench.run(7500, frame: 100);
        expect(bench.controller.diagnosticSendRunning, isFalse);
        expect(bench.controller.diagnosticMessage, isNull);
        expect(_spoken(tester), [
          if (writable)
            'Envoi annulé.'
          else
            contains('Ce choix n’a pas pu être enregistré.'),
        ]);
        await bench.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      semanticsEnabled: false,
      variant: TargetPlatformVariant.only(TargetPlatform.windows),
    );
  }

  group('the same answer to another press is said again:', () {
    for (final lasting in [false, true]) {
      for (final seconds in [1, 6]) {
        testWidgets(
          'AUDIT8516-613 a ${lasting ? 'lasting' : 'short'} notice, '
          '$seconds s later',
          (tester) => World.withoutFiles(() async {
            addTearDown(tester.view.reset);
            final bench = Bench(
              tester,
              scenes(killSwitch: true).first,
              wideWindow,
              usualDoubleClick,
            );
            await bench.open();
            final page = tester.element(find.byType(Scaffold).last);
            _spoken(tester);
            for (var press = 0; press < 3; press++) {
              showNotice(page, 'Diagnostic local copié.', lasting: lasting);
              await bench.run(seconds * 1000, frame: 100);
              expect(_spoken(tester), [
                'Diagnostic local copié.',
              ], reason: 'press $press');
            }
            await bench.close();
            await tester.pump(const Duration(minutes: 5));
          }),
          semanticsEnabled: false,
          variant: TargetPlatformVariant.only(TargetPlatform.windows),
        );
      }
    }

    for (final (number, name, label) in const [
      (614, 'settings, entry that is no address', 'Ajouter'),
      (703, 'diagnostic done', 'Copier'),
    ]) {
      testWidgets(
        'AUDIT8516-$number « $label »',
        (tester) => World.withoutFiles(() async {
          addTearDown(tester.view.reset);
          final bench = Bench(
            tester,
            scenes(killSwitch: true).firstWhere((scene) => scene.name == name),
            wideWindow,
            usualDoubleClick,
          );
          await bench.open();
          final answers = <String>{};
          for (var press = 0; press < 3; press++) {
            final button = bench.controls().firstWhere((c) => c.says(label));
            _spoken(tester);
            await bench.press((await bench.show(button))!, Input.mouse);
            await bench.run(3000, frame: 100);
            final said = _spoken(tester);
            expect(said, hasLength(1), reason: 'press $press: $said');
            answers.add(said.single);
          }
          expect(answers, hasLength(1));
          await bench.close();
          await tester.pump(const Duration(minutes: 5));
        }),
        semanticsEnabled: false,
        variant: TargetPlatformVariant.only(TargetPlatform.windows),
      );
    }

    for (final (name, begun) in const [
      ('an attempt', false),
      ('the attempt already under way', true),
    ]) {
      testWidgets(
        'AUDIT8516-618 « Actualiser le suivi » waits for $name with the '
        'focus, then says what it comes to',
        (tester) => World.withoutFiles(() async {
          addTearDown(tester.view.reset);
          final bench = Bench(
            tester,
            scenes(killSwitch: true).firstWhere(
              (scene) => scene.name == 'server change no longer followed',
            ),
            wideWindow,
            usualDoubleClick,
          );
          await bench.open();
          bench.world.answers = Answers.failingLate;
          int polls() =>
              bench.world.log.where((call) => call == 'api.moveStatus').length;
          final before = polls();
          while (begun && polls() == before) {
            await bench.run(100, frame: 100);
          }
          final button = find.widgetWithText(
            OutlinedButton,
            'Actualiser le suivi',
          );
          bool waits() =>
              tester.widget<OutlinedButton>(button).onPressed == null;
          bool focused() =>
              Focus.of(tester.element(find.text('Actualiser le suivi')))
                  .hasFocus;
          expect(waits(), isFalse);
          _spoken(tester);
          final control = bench.controls().firstWhere(
            (control) => control.says('Actualiser le suivi'),
          );
          await bench.press((await bench.show(control))!, Input.enter);
          await bench.run(300, frame: 100);
          expect(waits(), isTrue);
          expect(focused(), isTrue);
          expect(_spoken(tester), isEmpty);
          await bench.again(control.place, Input.enter);
          for (var i = 0; waits() && i < 100; i++) {
            expect(_spoken(tester), isEmpty);
            await bench.run(100, frame: 100);
          }
          expect(polls(), before + 1);
          expect(waits(), isFalse);
          expect(focused(), isTrue);
          expect(
            _spoken(tester).single,
            contains(
              'La progression du changement de serveur est momentanément '
              'indisponible.',
            ),
          );
          await bench.close();
          await tester.pump(const Duration(minutes: 5));
        }),
        semanticsEnabled: false,
        variant: TargetPlatformVariant.only(TargetPlatform.windows),
      );
    }

    testWidgets(
      'AUDIT8516-618 « Réessayer » on a report says how it goes, the attempts '
      'that begin by themselves do not',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        final bench = Bench(
          tester,
          scenes(killSwitch: true)
              .firstWhere((scene) => scene.name == 'diagnostic not sent'),
          wideWindow,
          usualDoubleClick,
        );
        await bench.open();
        const waits = 'Rapport en attente d’envoi.';
        const leaves = 'Envoi en cours…';
        for (final answers in [Answers.failing, Answers.failingLate]) {
          bench.world.answers = answers;
          await bench.run(60000, frame: 500);
          final requests = bench.world.log.length;
          final button = bench.controls().firstWhere(
            (control) => control.says('Réessayer'),
          );
          _spoken(tester);
          await bench.press((await bench.show(button))!, Input.mouse);
          await bench.run(7000, frame: 100);
          expect(
            [
              for (final said in _spoken(tester))
                for (final text in said.split('\n'))
                  if (text == waits || text == leaves) text,
            ],
            [if (answers == Answers.failingLate) leaves, waits],
          );
          final asked = bench.world.log.length;
          expect(asked, greaterThan(requests));
          await bench.run(600000, frame: 1000);
          expect(bench.world.log.length, greaterThan(asked));
          expect('${_spoken(tester)}', isNot(contains(leaves)));
        }
        await bench.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      semanticsEnabled: false,
      variant: TargetPlatformVariant.only(TargetPlatform.windows),
    );

    testWidgets(
      'AUDIT8516-704 « Réessayer » on a report that the server then receives',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        final bench = Bench(
          tester,
          scenes(
            killSwitch: true,
          ).firstWhere((scene) => scene.name == 'several diagnostics not sent'),
          wideWindow,
          usualDoubleClick,
        );
        await bench.open();
        bench.world.refusals.clear();
        // The last one is the diagnostic shown above, which says it already.
        final button = bench.controls().firstWhere((c) => c.says('Réessayer'));
        _spoken(tester);
        await bench.press((await bench.show(button))!, Input.mouse);
        await bench.run(3000, frame: 100);
        expect(
          _spoken(tester).join('\n'),
          contains('Rapport reçu par le serveur.'),
        );
        await bench.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      semanticsEnabled: false,
      variant: TargetPlatformVariant.only(TargetPlatform.windows),
    );
  });
}
