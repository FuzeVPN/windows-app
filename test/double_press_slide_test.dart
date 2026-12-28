// SPDX-License-Identifier: MPL-2.0
// What a press answers often moves the page by a few pixels. The second press
// of a finger, which lands a little further than the first one, then reaches
// the control beside it: every slide of the page is tried here with every
// place where the second press can come.
import 'dart:math';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/press_guard.dart';

import 'support/window_world.dart';

const _options = 5;
const _height = 48.0;
const _top = 200.0;

/// Options one under the other, which slide when one is pressed.
class _Page extends StatefulWidget {
  const _Page({required this.slide, required this.pressed});

  final double Function() slide;
  final void Function(int option) pressed;

  @override
  State<_Page> createState() => _PageState();
}

class _PageState extends State<_Page> {
  double _shift = 0;

  @override
  Widget build(BuildContext context) => Padding(
    padding: EdgeInsets.only(top: _top + _shift),
    child: Column(
      children: [
        for (var option = 0; option < _options; option++)
          SizedBox(
            height: _height,
            width: 300,
            child: TextButton(
              onPressed: () {
                widget.pressed(option);
                setState(() => _shift = widget.slide());
              },
              child: Text('Option $option'),
            ),
          ),
      ],
    ),
  );
}

void main() {
  /// Presses the option in the middle at [from], then at [to], [gap] apart,
  /// while the page slides by [slide]. Returns what acted.
  Future<List<int>> twice(
    WidgetTester tester,
    World world, {
    required Offset from,
    required Offset to,
    required double slide,
    required PointerDeviceKind kind,
    int gap = 50,
  }) async {
    final acted = <int>[];
    final controller = world.controller(now: tester.binding.clock.now);
    await tester.pumpWidget(
      MaterialApp(
        home: PressGuard(
          controller: controller,
          child: Material(
            child: Align(
              alignment: Alignment.topLeft,
              child: _Page(slide: () => slide, pressed: acted.add),
            ),
          ),
        ),
      ),
    );
    for (final place in [from, to]) {
      final gesture = await tester.startGesture(place, kind: kind);
      await gesture.up();
      await gesture.removePointer();
      await tester.pump(Duration(milliseconds: gap));
    }
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
    await tester.pump(const Duration(seconds: 3));
    return acted;
  }

  const middle = _options ~/ 2;
  int optionAt(Offset place) => (place.dy - _top) ~/ _height;

  testWidgets(
    'AUDIT8516-709 a second press never reaches what slid under it',
    (tester) => World.withoutFiles(() async {
      final world = World();
      await world.open();
      addTearDown(World.close);
      final failures = <String>[];
      var held = 0, onPurpose = 0;
      for (var slide = -48.0; slide <= 48; slide += 8) {
        for (final high in const [4.0, 14.0, 24.0, 34.0, 44.0]) {
          final from = Offset(150, _top + middle * _height + high);
          for (final (kind, reach) in const [
            (PointerDeviceKind.mouse, 8.0),
            (PointerDeviceKind.mouse, 20.0),
            (PointerDeviceKind.touch, 30.0),
            (PointerDeviceKind.touch, 39.0),
          ]) {
            for (var turn = 0; turn < 8; turn++) {
              final angle = turn * pi / 4;
              final to = from + Offset(cos(angle), sin(angle)) * reach;
              final acted = await twice(
                tester,
                world,
                from: from,
                to: to,
                slide: slide,
                kind: kind,
              );
              final what =
                  '${kind.name}, $high px from the top, then $reach px at '
                  '${turn * 45} degrees, page moved by $slide px: $acted';
              if (acted.firstOrNull != middle) failures.add('first: $what');
              final other = acted.skip(1).any((option) => option != middle);
              if (optionAt(to) == middle) {
                held++;
                if (other) failures.add(what);
              } else if (slide == 0 && kind == PointerDeviceKind.touch) {
                // Nothing moved: the finger went to the option beside it.
                onPurpose++;
                if (!other) failures.add('held back: $what');
              }
            }
          }
        }
      }
      expect(failures, isEmpty);
      expect(held, greaterThan(1000));
      expect(onPurpose, greaterThan(20));
    }),
    variant: TargetPlatformVariant.only(TargetPlatform.windows),
  );
}
