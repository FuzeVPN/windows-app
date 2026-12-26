// SPDX-License-Identifier: MPL-2.0
// The choices of a selector follow one another as in the source: in the
// direction of the language or, stacked for lack of width, from the top. Every
// selector of a page is read from the tree: a new one is covered by itself.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'support/press_bench.dart';
import 'support/press_scenes.dart';
import 'support/window_world.dart';

void main() {
  final stacked = <String, Set<int>>{};
  final languages = [
    AppLanguage.french,
    for (final language in AppLanguage.values)
      if (language.isRightToLeft) language,
  ];

  for (final (name, category) in const [
    ('settings', 'general'),
    ('settings', 'connection'),
    ('settings', 'privacy'),
    ('settings', 'updates'),
    ('locations', null),
  ]) {
    testWidgets(
      'AUDIT8516-604 the choices of $name${category == null ? '' : ', '}'
      '${category ?? ''} keep their order in every direction',
      (tester) => World.withoutFiles(() async {
        addTearDown(tester.view.reset);
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        final scene = scenes(
          killSwitch: true,
        ).firstWhere((scene) => scene.name == name);
        final bench = Bench(
          tester,
          scene,
          const Size(900, 700),
          usualDoubleClick,
        );
        await bench.open();
        if (category != null) {
          await tester.tap(find.byKey(ValueKey('settings-category-$category')));
          await bench.settle();
        }
        for (final language in languages) {
          final fromTheRight = language.isRightToLeft;
          await bench.controller.setLanguage(language);
          for (final (size, zoom) in const [
            (wideWindow, 1.0),
            (narrowWindow, 1.0),
            (narrowWindow, 2.0),
          ]) {
            tester.view.physicalSize = size;
            tester.platformDispatcher.textScaleFactorTestValue = zoom;
            await bench.settle();
            final selectors = tester.widgetList<SegmentedButton<Object?>>(
              find.byWidgetPredicate(
                (widget) => widget is SegmentedButton<Object?>,
              ),
            );
            for (final selector in selectors) {
              final vertical = selector.direction == Axis.vertical;
              final reason =
                  '${language.name}, ${size.width} px, text x $zoom: '
                  '${[for (final choice in selector.segments) choice.value]}';
              if (vertical && fromTheRight) {
                (stacked[name] ??= {}).add(selector.segments.length);
              }
              Offset? before;
              for (final choice in selector.segments) {
                final label = find.byWidget(choice.label!);
                final place = tester.getCenter(label);
                if (before != null) {
                  final moves = place - before;
                  expect(
                    vertical
                        ? moves.dy > 0
                        : fromTheRight
                        ? moves.dx < 0
                        : moves.dx > 0,
                    isTrue,
                    reason: reason,
                  );
                }
                before = place;
                final text = find.descendant(
                  of: label,
                  matching: find.byType(RichText),
                );
                expect(
                  Directionality.of(tester.element(text.first)),
                  fromTheRight ? TextDirection.rtl : TextDirection.ltr,
                  reason: reason,
                );
                final icons = find.descendant(
                  of: find.ancestor(
                    of: label,
                    matching: find.byType(TextButton),
                  ),
                  matching: find.byType(Icon),
                );
                for (final icon in icons.evaluate()) {
                  final gap =
                      tester.getCenter(find.byWidget(icon.widget)).dx -
                      tester.getCenter(text.first).dx;
                  expect(
                    fromTheRight ? gap > 0 : gap < 0,
                    isTrue,
                    reason: '$reason, icon',
                  );
                }
              }
            }
          }
        }
        await bench.close();
        await tester.pump(const Duration(minutes: 5));
      }),
      variant: TargetPlatformVariant.only(TargetPlatform.windows),
    );
  }

  test('AUDIT8516-604 every selector was seen stacked', () {
    // The theme, the protocol and the split tunnel, then the filter.
    expect(stacked['settings'], {2, 3, 4});
    expect(stacked['locations'], hasLength(1));
  });
}
