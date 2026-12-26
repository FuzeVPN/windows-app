// SPDX-License-Identifier: MPL-2.0
// Presses every control of a window in every state it can show. The controls
// are read from the tree, never listed: a new button is covered by itself.
import 'dart:ui' show ViewFocusDirection, ViewFocusEvent, ViewFocusState;

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/focus_outline.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'window_world.dart';

enum Input {
  mouse,
  enter,
  space,
  touch;

  bool get isPointer => this == mouse || this == touch;
}

const wideWindow = Size(1280, 800);
const narrowWindow = Size(480, 720);

/// A state of the window, and how it is reached.
class Scene {
  const Scene(
    this.name,
    this.world, {
    this.section = AppSection.connection,
    this.before,
    this.reach,
  });

  final String name;
  final World Function() world;
  final AppSection section;

  /// What the server and the service say from the start.
  final void Function(World world)? before;
  final Future<void> Function(Bench bench)? reach;
}

/// Something that takes a press.
class Control {
  Control(this.target, this.element, this.label, this.place);

  /// The part of the tree that takes it.
  final RenderObject target;
  final Element element;

  /// All it shows and says.
  final String label;
  final Offset place;

  late final FocusNode? node = switch (Focus.maybeOf(
    element,
    createDependency: false,
  )) {
    final node? when node.canRequestFocus && !node.skipTraversal => node,
    _ => null,
  };

  /// For what closes a dialog around it, what the control below says.
  String? covers;
  bool get isBarrier => covers != null;

  bool says(String text) => label.split('\n').contains(text);
}

/// Closes the dialog or the menu in front of it. Windows gives it no
/// semantics.
bool _isBarrier(RenderObject? object) =>
    object is RenderBlockSemantics &&
    ((object.debugCreator as DebugCreator?)?.element
            .findAncestorWidgetOfExactType<ModalBarrier>()
            ?.dismissible ??
        false);

bool _takesPresses(RenderObject? object) => switch (object) {
  RenderBlockSemantics() => _isBarrier(object),
  RenderSemanticsGestureHandler(:final onTap) => onTap != null,
  RenderSemanticsAnnotations(:final properties) => properties.onTap != null,
  _ => false,
};

/// What [object] shows and says, icons included.
String labelOf(RenderObject object) {
  final parts = <String>{};
  void read(RenderObject object) {
    if (object is RenderParagraph) {
      parts.add(object.text.toPlainText(includePlaceholders: false));
    } else if (object is RenderSemanticsAnnotations) {
      parts.addAll([?object.properties.label, ?object.properties.tooltip]);
    }
    object.visitChildren(read);
  }

  read(object);
  return parts.where((part) => part.trim().isNotEmpty).join('\n');
}

String shortLabel(String label) {
  final words = label
      .split('\n')
      .where((part) => part.runes.any((r) => r > 32 && r < 0xe000))
      .toSet();
  return words.isEmpty ? '(icon)' : words.take(2).join(' / ');
}

class Violation {
  Violation(this.kind, this.first, this.second, this.detail);
  final String kind;
  final String first;
  final String second;
  final String detail;
  @override
  String toString() => '$kind | « $first » then « $second » | $detail';
}

class Bench {
  Bench(this.tester, this.scene, this.size, this.doubleClick);

  final WidgetTester tester;
  final Scene scene;
  final Size size;

  /// How slow a double click may be, as set in Windows.
  final Duration doubleClick;
  late final World world;
  late final AppController controller;
  int changes = 0;

  /// The signature and the routes of the page the last press of a path left.
  (String, int)? page;

  Future<void> open() async {
    tester.view
      ..devicePixelRatio = 1
      ..physicalSize = size;
    world = scene.world()..doubleClickTime = doubleClick;
    scene.before?.call(world);
    await world.open();
    final clock = tester.binding.clock;
    controller = world.controller(now: clock.now)..addListener(() => changes++);
    await tester.pumpWidget(
      FuzeVpnApp(key: UniqueKey(), controller: controller),
    );
    await pass(600);
    controller.selectSection(scene.section);
    await scene.reach?.call(this);
    await settle();
  }

  Future<void> close() async {
    await tester.pumpWidget(const SizedBox.shrink());
    // What still waits for an answer gets it while the controller is there.
    world.answers = Answers.fast;
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    controller.dispose();
    World.close();
  }

  /// Long enough for every animation, and for a double press to be over.
  Future<void> settle() async {
    for (final step in const [300, 1200]) {
      await tester.pump(Duration(milliseconds: step));
    }
  }

  /// Leaves what was opened over the page of [section].
  Future<void> back(
    AppSection section,
    AppLanguage language,
    int routes,
  ) async {
    final navigator = tester.state<NavigatorState>(
      find.byType(Navigator).first,
    );
    for (var left = this.routes - routes; left > 0; left--) {
      navigator.pop();
    }
    if (controller.language != language) {
      await controller.setLanguage(language);
    }
    if (controller.section != section) controller.selectSection(section);
    if (tester.binding.hasScheduledFrame) await settle();
  }

  /// Time passes, and nothing is drawn.
  Future<void> pass(int milliseconds) =>
      tester.binding.delayed(Duration(milliseconds: milliseconds));

  /// Time passes, a frame at a time.
  Future<void> run(int milliseconds, {required int frame}) async {
    for (var left = milliseconds; left > 0; left -= frame) {
      await tester.pump(Duration(milliseconds: left < frame ? left : frame));
    }
  }

  void _walk(void Function(Element element) visit) {
    void walk(Element element) {
      visit(element);
      element.debugVisitOnstageChildren(walk);
    }

    walk(tester.binding.rootElement!);
  }

  RenderObject? _under(Offset place) {
    final path = HitTestResult();
    tester.binding.hitTestInView(path, place, tester.view.viewId);
    return path.path
        .map((entry) => entry.target)
        .whereType<RenderObject>()
        .where(_takesPresses)
        .firstOrNull;
  }

  Control? under(Offset place) {
    final target = _under(place);
    if (target == null) return null;
    final owner = (target.debugCreator as DebugCreator?)?.element;
    return owner == null
        ? null
        : Control(target, owner, labelOf(target), place);
  }

  /// A place where [target] itself takes the press, null when hidden.
  Offset? _placeOf(RenderObject target) {
    if (target is! RenderBox || !target.hasSize || target.size.isEmpty) {
      return null;
    }
    final window = Offset.zero & size;
    for (final (x, y) in const [(0.5, 0.5), (0.15, 0.5), (0.02, 0.02)]) {
      final place = target.localToGlobal(
        Offset(target.size.width * x, target.size.height * y),
      );
      if (window.contains(place) && _under(place) == target) return place;
    }
    return null;
  }

  /// Everything that takes a press now, whether scrolled into view or not.
  /// What closes a dialog around it is pressed over each control it covers.
  List<Control> controls() {
    final found = <Control>[];
    final covered = <RenderObject>[];
    (Element, RenderBox)? around;
    _walk((element) {
      if (element is! RenderObjectElement) return;
      final target = element.renderObject;
      if (!_takesPresses(target) || target is! RenderBox || !target.hasSize) {
        return;
      }
      final here = ModalRoute.of(element)?.isCurrent != false;
      if (target.size == size) {
        if (here) around = (element, target);
        return;
      }
      if (_isText(target)) return;
      final label = labelOf(target);
      final place = here ? _placeOf(target) : null;
      if (place == null) covered.add(target);
      if (!here || (place == null && Scrollable.maybeOf(element) == null)) {
        return;
      }
      found.add(Control(target, element, label, place ?? Offset.zero));
    });
    if (around case (final element, final target)) {
      for (final other in covered.cast<RenderBox>()) {
        final place = other.localToGlobal(other.size.center(Offset.zero));
        if (_under(place) == target) {
          found.add(
            Control(target, element, '', place)..covers = labelOf(other),
          );
        }
      }
    }
    return found;
  }

  static bool _isText(RenderObject object) {
    var text = object is RenderEditable;
    object.visitChildren((child) => text = text || _isText(child));
    return text;
  }

  /// Brings [control] into view.
  Future<Control?> show(Control control) async {
    if (control.isBarrier) return control;
    if (_placeOf(control.target) == null) {
      await Scrollable.ensureVisible(control.element, alignment: 0.5);
      await tester.pump();
    }
    final place = _placeOf(control.target);
    return place == null
        ? null
        : Control(control.target, control.element, control.label, place);
  }

  int get routes => find.byType(ModalBarrier).evaluate().length;

  /// The screen, its chosen switches and what was asked of the two services.
  String seen() {
    final parts = <String>[
      controller.section.name,
      controller.vpnStatus.name,
      '${controller.selectedLocation?.id}',
      controller.protocolPreference.name,
      '${controller.profile?.userId}',
      '$routes',
      '$changes',
    ];
    void read(RenderObject object) {
      if (object is RenderParagraph) {
        parts.add(object.text.toPlainText(includePlaceholders: false));
      } else if (object is RenderSemanticsAnnotations) {
        final p = object.properties;
        parts.add('${p.checked}${p.toggled}${p.selected}${p.expanded}');
      }
      object.visitChildrenForSemantics(read);
    }

    read(tester.binding.rootElement!.renderObject!);
    return [...parts, ...world.log].join('|');
  }

  /// What tells this screen from another one.
  String signature() => [
    size.width.round(),
    controller.section.name,
    controller.vpnStatus.name,
    routes,
    for (final control in controls())
      if (!control.isBarrier) shortLabel(control.label),
  ].join('|');

  Future<void> press(Control control, Input input, {Offset? at}) async {
    if (!input.isPointer) await _tabTo(control.node!);
    await again(at ?? control.place, input);
  }

  /// Gives the focus to [node] from the control before it, as Tab does: the
  /// page would give it back to that one.
  Future<void> _tabTo(FocusNode node) async {
    node.requestFocus();
    await tester.pump();
    if (!node.previousFocus()) return;
    await tester.pump();
    node.requestFocus();
    await tester.pump();
  }

  /// Presses [place] or, at the keyboard, what has the focus.
  Future<void> again(Offset place, Input input) =>
      input.isPointer ? click(place, input) : strike(input);

  /// Where [input] presses [control] twice: a finger lands a little further
  /// the second time. Null when all of the control is under the finger.
  (Offset, Offset)? aim(Control control, Input input, {int turn = 0}) {
    final place = control.place;
    if (input != Input.touch) return (place, place);
    final places = [
      for (final shift in const [
        Offset(30, 0),
        Offset(0, 30),
        Offset(-30, 0),
        Offset(0, -30),
      ])
        for (final from in [place, place - shift / 2])
          if (_under(from) == control.target &&
              _under(from + shift) == control.target)
            (from, from + shift),
    ];
    return places.isEmpty ? null : places[turn % places.length];
  }

  Future<void> click(Offset place, [Input input = Input.mouse]) async {
    final gesture = await tester.startGesture(
      place,
      kind: input == Input.touch
          ? PointerDeviceKind.touch
          : PointerDeviceKind.mouse,
    );
    await gesture.up();
    await gesture.removePointer();
  }

  Future<void> strike(Input input) => tester.sendKeyEvent(
    input == Input.enter ? LogicalKeyboardKey.enter : LogicalKeyboardKey.space,
  );

  /// Goes to another window, or comes back: Windows tells it to the view
  /// first, then to the application.
  Future<void> switchWindow({required bool away}) async {
    tester.binding.handleViewFocusChanged(
      ViewFocusEvent(
        viewId: tester.view.viewId,
        state: away ? ViewFocusState.unfocused : ViewFocusState.focused,
        direction: ViewFocusDirection.undefined,
      ),
    );
    tester.binding.handleAppLifecycleStateChanged(
      away ? AppLifecycleState.inactive : AppLifecycleState.resumed,
    );
    await tester.pump();
    await tester.pump();
  }

  /// Alt+Tab, there and back.
  Future<void> altTab() async {
    await tester.sendKeyDownEvent(LogicalKeyboardKey.altLeft);
    await switchWindow(away: true);
    await switchWindow(away: false);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.altLeft);
    await tester.pump();
  }

  /// Presses [control] at the keyboard, goes to another window while its
  /// answer is awaited and comes back, once before it and once after.
  Future<List<Violation>> pressAndLeave(Control control, Input input) async {
    final violations = <Violation>[];
    world.answers = Answers.slow;
    await press(control, input);
    await run(150, frame: 50);
    for (final time in const [100, 3000]) {
      final before = _focus!;
      final scopes = _scopes();
      await switchWindow(away: true);
      await run(time, frame: 1000);
      await switchWindow(away: false);
      if (_focusProblem(before, scopes) case final problem?) {
        violations.add(
          Violation(
            'focus after another window',
            shortLabel(control.label),
            problem,
            '$time ms',
          ),
        );
        break;
      }
    }
    await settle();
    return violations;
  }

  /// Makes [press] outside the window, such as in the menu of the notification
  /// area, then presses one control in [step], from [turn], while the second
  /// press of a double one can still come. Returns the one that acted.
  Future<List<String>> pressOutside(
    void Function() press, {
    required int turn,
    required int step,
  }) async {
    press();
    await run(200, frame: 100);
    for (final (index, found) in controls().indexed) {
      if (index % step != turn % step) continue;
      final control = await show(found);
      if (control == null) continue;
      for (final input in [Input.mouse, Input.values[1 + turn % 2]]) {
        if (!input.isPointer) {
          if (control.node == null) continue;
          control.node!.requestFocus();
          await tester.pump();
        }
        final was = seen();
        await again(control.place, input);
        await tester.pump();
        if (seen() != was) {
          return ['${shortLabel(control.label)} (${input.name})'];
        }
      }
    }
    return const [];
  }

  static FocusNode? get _focus => FocusManager.instance.primaryFocus;

  static Set<FocusScopeNode> _scopes() => FocusManager
      .instance
      .rootScope
      .descendants
      .whereType<FocusScopeNode>()
      .toSet();

  static bool isLanding(FocusNode? node) =>
      node?.context?.findAncestorWidgetOfExactType<FocusLanding>() != null;

  Control? _focused() {
    final node = _focus;
    final context = node?.context;
    if (node is FocusScopeNode || context == null || isLanding(node)) {
      return null;
    }
    final target = context.findRenderObject();
    return target == null
        ? null
        : Control(target, context as Element, labelOf(target), Offset.zero);
  }

  /// The controls of a list that say [label], one a row.
  int _rows(String label) =>
      controls().where((control) => control.label == label).length;

  /// When a second press comes, in ms: the last time but one is just under the
  /// double click set in Windows, and the last one goes on with a burst.
  List<int> get _gaps => doubleClick == slowestDoubleClick
      ? const [50, 450, 850, 1100]
      : const [50, 200, 450, 750];

  /// Presses [first], then whatever a second press at the same place, or
  /// with the same key, reaches at each of [_gaps]: at the second one, only
  /// what was not there yet. That one may only act when it is [first] itself,
  /// and the one a burst of presses reaches at the last one neither.
  Future<PressResult> doublePress(
    Control first,
    Input input, {
    int turn = 0,
  }) async {
    final violations = <Violation>[];
    final firstLabel = shortLabel(first.label);
    final node = first.node;
    final label = node == null || first.isBarrier
        ? first.label
        : labelOf(node.context!.findRenderObject()!);
    final places = aim(first, input, turn: turn);
    if (places == null) return PressResult(const [], const {});
    final (firstPlace, secondPlace) = places;
    final rows = first.isBarrier ? 0 : _rows(first.label);
    final scopes = _scopes();
    if (input.isPointer) FocusManager.instance.primaryFocus?.unfocus();
    await tester.pump();
    await press(first, input, at: firstPlace);
    var elapsed = 0;
    var pressed = true;
    final seconds = <String>{};
    final gaps = _gaps;
    for (final gap in gaps) {
      // Alone, a press this late is made on purpose.
      if (gap == gaps[3] && !pressed) break;
      pressed = false;
      await run(gap - elapsed, frame: 250);
      elapsed = gap;
      final second = input.isPointer ? under(secondPlace) : _focused();
      final same = input.isPointer
          ? second?.target == first.target && second?.label == first.label
          : _focus == node && second?.label == label;
      // The next row of a list may have come under it, and say the same.
      if (same && (rows < 2 || _rows(first.label) == rows)) continue;
      if (second == null && input.isPointer) {
        // Such as a button that waits: what replaces it is not pressed yet.
        if (gap == gaps[2]) await click(secondPlace, input);
        pressed = true;
        continue;
      }
      final reached = second == null ? '(no control)' : second.label;
      if (!seconds.add(reached) && gap == gaps[1]) continue;
      pressed = true;
      // What the first press still brings by itself is not this one's.
      await tester.pump();
      await tester.pump();
      final sizeOfLog = world.log.length;
      final was = seen();
      await again(secondPlace, input);
      await tester.pump();
      if (seen() != was) {
        violations.add(
          Violation(
            'second press',
            firstLabel,
            second == null ? '(no control)' : shortLabel(second.label),
            '$gap ms ${world.log.skip(sizeOfLog).join(',')}',
          ),
        );
        break;
      }
    }
    await settle();
    if (violations.isEmpty && !input.isPointer) {
      if (_focusProblem(node!, scopes) case final problem?) {
        violations.add(Violation('focus', firstLabel, problem, ''));
      }
    }
    if (violations.isEmpty && input.isPointer) {
      await altTab();
      if (isLanding(_focus)) {
        violations.add(
          Violation('outline after Alt+Tab', firstLabel, 'the title', ''),
        );
      }
    }
    final error = tester.takeException();
    if (error != null) {
      violations.add(Violation('exception', firstLabel, '', '$error'));
    }
    return PressResult(violations, seconds);
  }

  /// Where a press at the keyboard may not leave the focus.
  String? _focusProblem(FocusNode pressed, Set<FocusScopeNode> scopes) {
    final node = _focus;
    if (node == pressed || isLanding(node)) return null;
    if (node == null || node == FocusManager.instance.rootScope) {
      return '(nowhere)';
    }
    // What the press opened has it, as a whole or in its first field.
    final scope = node is FocusScopeNode ? node : node.enclosingScope;
    if (!scopes.contains(scope)) return null;
    if (node is FocusScopeNode) return '(nowhere)';
    // The control that opened the dialog, or the one the page chose to go on.
    if (opened.contains(node) || SteadyFocusNode.isChosen(node)) return null;
    final context = node.context!;
    if (context.findAncestorWidgetOfExactType<EditableText>() != null) {
      return null;
    }
    final target = context.findRenderObject()!;
    return shortLabel(labelOf(target));
  }

  /// The controls that opened the dialogs shown.
  final opened = <FocusNode>[];
}

class PressResult {
  PressResult(this.violations, this.seconds);
  final List<Violation> violations;

  /// What a second press reached instead of the first control.
  final Set<String> seconds;
}
