// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';

import 'announced.dart';
import 'app_controller.dart';
import 'core/models.dart';
import 'focus_outline.dart';

/// Placed around everything the window shows, dialogs and menus included.
///
/// For the time of a double press, longer when Windows is set to a slower
/// double click, the second one only acts on the control the first one pressed,
/// as it was: never on what took its place. When the first one connected or
/// stopped the VPN, or opened another page, everything moved with it: no other
/// control acts at all for that time. One more press at the same place, held
/// back or that met nothing, makes that time last: several presses in a row are
/// one.
///
/// A press in the notification area also acts here, and one that closes a
/// dialog of Windows uncovers this window. Nothing tells which control then
/// comes under the pointer: none acts for that time.
///
/// It also keeps the keyboard focus from passing to another control when the
/// one that had it goes away: the title of the page or of the dialog takes it.
///
/// Each press that acts begins an [AwaitedOutcome].
class PressGuard extends StatefulWidget {
  const PressGuard({super.key, required this.controller, required this.child});

  final AppController controller;
  final Widget child;

  @override
  State<PressGuard> createState() => _PressGuardState();
}

/// A press: where, on what, and what that control and the window said then.
/// At the keyboard, the control is its focus node and there is no place.
typedef _Press = ({
  Object? control,
  String label,
  Offset? place,
  Offset? corner,
  AppSection section,
  VpnStatus status,
  bool busy,
});

class _PressGuardState extends State<PressGuard> {
  // The slowest double click in the settings of Windows. A program can set up
  // to 5 s: a stop must not wait that long.
  static const _slowest = Duration(milliseconds: 900);
  static const _shortest = Duration(milliseconds: 600);
  static const _margin = Duration(milliseconds: 100);
  // Between two presses of a row of them.
  static const _pause = Duration(milliseconds: 350);
  // The hand moves a little between the two clicks.
  static const _reach = 24.0;
  // A finger moves more. Two controls side by side are further apart.
  static const _fingerReach = 40.0;
  static final _keys = {
    LogicalKeyboardKey.enter,
    LogicalKeyboardKey.numpadEnter,
    LogicalKeyboardKey.space,
  };

  final _focus = FocusManager.instance;
  // The last press that acted, until its double press is over.
  _Press? _last;
  Timer? _timer;
  Timer? _row;
  // Runs for the time of a double press begun outside the window.
  Timer? _outside;
  ({int pointer, _Press press})? _down;
  bool _keyboard = false;
  // What last had the focus in each page or dialog.
  final _focused = Expando<FocusNode>();

  @override
  void initState() {
    super.initState();
    _focus
      ..addEarlyKeyEventHandler(_onKey)
      ..addListener(_onFocus);
    widget.controller.pressesOutside.addListener(_onPressOutside);
  }

  @override
  void dispose() {
    widget.controller.pressesOutside.removeListener(_onPressOutside);
    _focus
      ..removeEarlyKeyEventHandler(_onKey)
      ..removeListener(_onFocus);
    _timer?.cancel();
    _row?.cancel();
    _outside?.cancel();
    AwaitedOutcome.end();
    super.dispose();
  }

  /// The time of a double press.
  Duration get _time {
    final setting = widget.controller.doubleClickTime;
    final time = (setting > _slowest ? _slowest : setting) + _margin;
    return time < _shortest ? _shortest : time;
  }

  _Press _press(Object? control, String label, Offset? place) => (
    control: control,
    label: label,
    place: place,
    corner: _cornerOf(control),
    section: widget.controller.section,
    status: widget.controller.vpnStatus,
    busy: widget.controller.isConnectionBusy,
  );

  void _onPressOutside() {
    _outside?.cancel();
    _outside = Timer(_time, () {});
  }

  bool get _followsPressOutside => _outside?.isActive ?? false;

  void _acted(_Press press) {
    _timer?.cancel();
    _row?.cancel();
    _last = press;
    _timer = Timer(_time, _release);
    AwaitedOutcome.begin(context);
  }

  void _goesOn() {
    _row?.cancel();
    _row = Timer(_pause, _release);
  }

  void _release() {
    if (!_timer!.isActive && !(_row?.isActive ?? false)) _last = null;
  }

  /// Whether [press] is the second one of a double press and would act on
  /// something else than the first. A [finger] lands further from the first
  /// place than a mouse: that only counts when the first control is gone, or
  /// has slid from under it with the page.
  bool _misses(_Press press, {bool finger = false}) {
    if (_followsPressOutside) return true;
    final last = _last;
    if (last == null || press.control == null) return false;
    if (press.control == last.control && press.label == last.label) {
      return false;
    }
    final (from, to) = (last.place, press.place);
    if (from == null || to == null) return from == to;
    final distance = (to - from).distance;
    return distance <= _reach ||
        finger &&
            distance <= _fingerReach &&
            (_isReplaced(last) || _cornerOf(last.control) != last.corner) ||
        _moved(last, press);
  }

  /// Whether the page changed with [last]. Pressing what stays in place, such
  /// as the menu, never holds back another press, nor does opening the
  /// connection page: a Disconnect there acts at once.
  bool _moved(_Press last, _Press now) {
    if (last.status == now.status &&
        last.busy == now.busy &&
        (last.section == now.section || now.section == AppSection.connection)) {
      return false;
    }
    return _isReplaced(last);
  }

  /// Where [control] is in the window, null when it is not there.
  static Offset? _cornerOf(Object? control) =>
      control is RenderBox && control.attached && control.hasSize
      ? control.localToGlobal(Offset.zero)
      : null;

  bool _isReplaced(_Press last) {
    final there = _pressedAt(last.place!);
    return there != last.control || _labelOf(there!) != last.label;
  }

  void _onPointerDown(PointerDownEvent event) {
    _keyboard = false;
    if (event.buttons != kPrimaryButton) return;
    final target = _pressedAt(event.position);
    final press = _press(
      target,
      target == null ? '' : _labelOf(target),
      event.position,
    );
    final finger = event.kind != PointerDeviceKind.mouse;
    final missed = _misses(press, finger: finger);
    // Elsewhere, such as on Disconnect, it is not one more of the same row:
    // the next one there acts once the double press is over.
    if (_last?.place case final place?
        when (target == null || missed) &&
            (event.position - place).distance <=
                (finger ? _fingerReach : _reach)) {
      _goesOn();
    }
    if (target == null) return;
    if (missed) {
      GestureBinding.instance.cancelPointer(event.pointer);
    } else {
      _down = (pointer: event.pointer, press: press);
    }
  }

  // Comes before the control hears of it, and acts.
  void _onPointerUp(PointerUpEvent event) {
    final down = _down;
    if (down == null || down.pointer != event.pointer) return;
    _down = null;
    final press = down.press;
    // Further away, it scrolled the page.
    if ((event.position - press.place!).distance <= _reach) _acted(press);
  }

  /// The innermost part of the window that takes a press at [place].
  RenderObject? _pressedAt(Offset place) {
    final window = context.size;
    final path = HitTestResult();
    WidgetsBinding.instance.hitTestInView(path, place, View.of(context).viewId);
    for (final entry in path.path) {
      switch (entry.target) {
        case RenderSemanticsGestureHandler(onTap: != null) && final target:
          return target;
        case RenderSemanticsAnnotations(:final properties) && final target
            when properties.onTap != null:
          return target;
        // What closes the dialog or the menu in front of it. Windows says
        // nothing of it to a screen reader.
        case RenderPointerListener(
                  behavior: HitTestBehavior.opaque,
                  :final size,
                ) &&
                final target
            when size == window:
          return target;
      }
    }
    return null;
  }

  /// All that [control] shows and says, icons included.
  static String _labelOf(RenderObject control) {
    final label = StringBuffer();
    void read(RenderObject object) {
      if (object is RenderParagraph) {
        label.writeln(object.text.toPlainText(includePlaceholders: false));
      } else if (object is RenderSemanticsAnnotations) {
        label.writeln(object.properties.label ?? '');
      }
      object.visitChildren(read);
    }

    read(control);
    return label.toString();
  }

  KeyEventResult _onKey(KeyEvent event) {
    // Alone, Alt, Ctrl, Shift and the Windows key do not use this window: a
    // person who only has the mouse leaves with Alt+Tab.
    if (event.logicalKey.synonyms.isEmpty) _keyboard = true;
    final node = _focus.primaryFocus;
    final text = _isText(node);
    if (!_keys.contains(event.logicalKey) ||
        text && event.logicalKey == LogicalKeyboardKey.space) {
      // The focus was moved, or a text typed, on purpose.
      if (event is KeyDownEvent) {
        _last = null;
        _outside?.cancel();
        AwaitedOutcome.end();
      }
      return KeyEventResult.ignored;
    }
    // A key held down is one press.
    if (event is KeyRepeatEvent) return KeyEventResult.handled;
    if (event is KeyDownEvent) {
      final control = text || node is FocusScopeNode
          ? null
          : _contextOf(node)?.findRenderObject();
      final press = _press(
        node,
        control == null ? '' : _labelOf(control),
        null,
      );
      if (_misses(press)) {
        // However fast a stop is pressed again, it acts once the double press
        // begun outside is over.
        if (!_followsPressOutside) _goesOn();
        return KeyEventResult.handled;
      }
      _acted(press);
    }
    return KeyEventResult.ignored;
  }

  /// Where [node] is, null once that part of the window is gone: the menu that
  /// opens from the side has the focus before it is there.
  static BuildContext? _contextOf(FocusNode? node) {
    final context = node?.context;
    return context != null && context.mounted ? context : null;
  }

  static bool _isText(FocusNode? node) =>
      _contextOf(node)?.findAncestorWidgetOfExactType<EditableText>() != null;

  /// Whether [node] lost the focus because its control was removed or
  /// disabled. A [SteadyFocusNode] keeps it when disabled.
  static bool _isGone(FocusNode node) =>
      node.parent == null || !node.canRequestFocus && node is! SteadyFocusNode;

  void _onFocus() {
    final node = _focus.primaryFocus;
    // Another window has it.
    if (node == null || node == _focus.rootScope) return;
    final scope = node is FocusScopeNode ? node : node.enclosingScope;
    if (scope == null) return;
    final before = _focused[scope];
    _focused[scope] = node;
    // Just opened, or already on a title.
    if (before == null || node.skipTraversal) return;
    // Flutter gives it to the control used before instead, or to none.
    final astray = before != node && _isGone(before)
        ? !SteadyFocusNode.isChosen(node) && !_isText(node)
        : node is FocusScopeNode && _keyboard;
    if (!astray) return;
    final title = scope.descendants
        .whereType<TitleFocusNode>()
        .where((title) => title.enclosingScope == scope)
        .lastOrNull;
    if (_keyboard && title != null) {
      title.requestFocus();
    } else if (node is! FocusScopeNode) {
      // Its outline would only be in the way of the mouse.
      node.unfocus();
    }
  }

  @override
  Widget build(BuildContext context) => Listener(
    behavior: HitTestBehavior.translucent,
    onPointerDown: _onPointerDown,
    onPointerUp: _onPointerUp,
    child: NotificationListener<UserScrollNotification>(
      onNotification: (notification) {
        if (notification.direction != ScrollDirection.idle) {
          AwaitedOutcome.end();
        }
        return false;
      },
      child: widget.child,
    ),
  );
}
