// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';

/// Placed inside a row, a segment or a menu entry, outlines that whole
/// control while it has the keyboard focus.
///
/// Material only tints these, too lightly to be seen. Buttons and chips get
/// their outline from the theme.
class FocusOutline extends StatelessWidget {
  const FocusOutline({
    super.key,
    this.inset = 0,
    this.radius = 6,
    required this.child,
  });

  /// Space kept between the edge of the control and the outline.
  final double inset;
  final double radius;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final focus = Focus.maybeOf(context);
    return _ControlOutline(
      // A menu also shows its chosen entry in its field, which has its own
      // outline.
      control:
          (focus?.hasPrimaryFocus ?? false) &&
              context.findAncestorWidgetOfExactType<InputDecorator>() == null
          ? focus
          : null,
      color: Theme.of(context).colorScheme.onSurface,
      inset: inset,
      radius: radius,
      child: child,
    );
  }
}

/// Keeps the keyboard focus on a control that is disabled while it works.
///
/// Flutter gives it to the control used before instead: pressing the same key
/// again would then change that one.
class SteadyFocusNode extends FocusNode {
  SteadyFocusNode() {
    addListener(_settle);
  }

  bool _enabled = true;
  static SteadyFocusNode? _chosen;

  /// Whether [node] was given the focus on purpose, by the app or with Tab,
  /// and not by Flutter for want of the control that had it.
  static bool isChosen(FocusNode node) => node == _chosen;

  @override
  void requestFocus([FocusNode? node]) {
    if (node == null) _chosen = this;
    super.requestFocus(node);
  }

  @override
  set canRequestFocus(bool value) {
    _enabled = value;
    super.canRequestFocus = value || _keepsFocus;
  }

  /// Whether it has the focus, or gets it back once a dialog or another window
  /// no longer has it.
  bool get _keepsFocus => hasFocus || enclosingScope?.focusedChild == this;

  void _settle() {
    if (_keepsFocus) return;
    if (_chosen == this) _chosen = null;
    super.canRequestFocus = _enabled;
  }
}

/// Gives the button it builds a [SteadyFocusNode] that lives as long as it.
class SteadyFocus extends StatefulWidget {
  const SteadyFocus({super.key, required this.builder});

  final Widget Function(SteadyFocusNode node) builder;

  @override
  State<SteadyFocus> createState() => _SteadyFocusState();
}

class _SteadyFocusState extends State<SteadyFocus> {
  final _node = SteadyFocusNode();

  @override
  void dispose() {
    _node.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.builder(_node);
}

/// Takes the keyboard focus when the row that had it is removed. Pressing the
/// same key again does nothing here, and Tab goes on from this place.
class FocusLanding extends StatelessWidget {
  const FocusLanding({super.key, required this.node, required this.child});

  final FocusNode node;
  final Widget child;

  @override
  Widget build(BuildContext context) => Focus(
    focusNode: node,
    skipTraversal: true,
    child: FocusOutline(child: child),
  );
}

/// The title of a page or of a dialog. The [PressGuard] gives it the keyboard
/// focus of a control below it that goes away.
class TitleFocusNode extends FocusNode {}

class FocusTitle extends StatefulWidget {
  const FocusTitle({super.key, required this.child});

  final Widget child;

  @override
  State<FocusTitle> createState() => _FocusTitleState();
}

class _FocusTitleState extends State<FocusTitle> {
  final _node = TitleFocusNode();

  @override
  void dispose() {
    _node.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      FocusLanding(node: _node, child: widget.child);
}

class _ControlOutline extends SingleChildRenderObjectWidget {
  const _ControlOutline({
    required this.control,
    required this.color,
    required this.inset,
    required this.radius,
    required super.child,
  });

  final FocusNode? control;
  final Color color;
  final double inset;
  final double radius;

  @override
  _RenderControlOutline createRenderObject(BuildContext context) =>
      _RenderControlOutline(this);

  @override
  void updateRenderObject(
    BuildContext context,
    _RenderControlOutline renderObject,
  ) => renderObject.outline = this;
}

class _RenderControlOutline extends RenderProxyBox {
  _RenderControlOutline(this._outline);

  static const _width = 2.0;

  _ControlOutline _outline;
  set outline(_ControlOutline value) {
    final unchanged =
        value.control == _outline.control &&
        value.color == _outline.color &&
        value.inset == _outline.inset &&
        value.radius == _outline.radius;
    _outline = value;
    if (!unchanged) markNeedsPaint();
  }

  @override
  void paint(PaintingContext context, Offset offset) {
    super.paint(context, offset);
    final control = _outline.control?.context?.findRenderObject();
    if (control is! RenderBox) return;
    final area =
        (offset - localToGlobal(Offset.zero, ancestor: control)) & control.size;
    context.canvas.drawRRect(
      RRect.fromRectAndRadius(
        area.deflate(_outline.inset + _width / 2),
        Radius.circular(_outline.radius),
      ),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = _width
        ..color = _outline.color,
    );
  }
}
