// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' show FlutterView;

import 'package:flutter/rendering.dart';
import 'package:flutter/widgets.dart';

import 'core/answers.dart';

/// The outcome of the last press, that the person is still waiting for: it
/// neither moved the page nor the focus since.
abstract final class AwaitedOutcome {
  // Longer than the slowest connection. Later, a message is another event.
  static const _longest = Duration(minutes: 2);
  static final _since = Stopwatch()..start();
  // The pages that were there then. One that opens is itself the answer to the
  // press: what it says next of its own state does not move it.
  static final _pages = Set<ScrollableState>.identity();
  // The messages that it brought.
  static final _messages = <_AnnouncedState>[];

  /// [window] holds all that can be pressed.
  static void begin(BuildContext window) {
    end();
    _since.reset();
    void look(Element element) {
      if (element is StatefulElement && element.state is ScrollableState) {
        _pages.add(element.state as ScrollableState);
      }
      element.visitChildren(look);
    }

    window.visitChildElements(look);
  }

  static void end() {
    _messages.clear();
    _pages.clear();
  }

  static bool isAwaitedIn(ScrollableState page) =>
      _pages.contains(page) && _since.elapsed < _longest;
}

/// Has a screen reader say [message] when it appears and each time it changes.
/// One that only moved, as what is above it came or went, is not said again.
/// When it follows a press, it is also brought into view: with a large text or
/// a small window, it can be further down the page.
///
/// Flutter's Windows engine ignores [SemanticsProperties.liveRegion]: only an
/// announcement is spoken there.
class Announced extends StatefulWidget {
  const Announced({
    super.key,
    required this.message,
    this.onAppear = true,
    this.answer,
    this.movesPage = true,
    required this.child,
  });

  /// Already translated.
  final String message;

  /// False for a permanent text: only its changes are news.
  final bool onAppear;

  /// The moment of the press that [message] answers, see [nextMoment]: it is
  /// said again when it has not been since, even when it is the same.
  final int? answer;

  /// False for a state on the way to the outcome: it is only said.
  final bool movesPage;
  final Widget child;

  @override
  State<Announced> createState() => _AnnouncedState();
}

class _AnnouncedState extends State<Announced> {
  late String? _said = widget.onAppear ? null : widget.message;
  // What was answered before is no news either.
  late int _saidAt = widget.answer ?? 0;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _say();
  }

  @override
  void didUpdateWidget(covariant Announced oldWidget) {
    super.didUpdateWidget(oldWidget);
    _say();
  }

  void _say() {
    // Under a dialog the page is hidden from the screen reader: what changed
    // there is said once the dialog closes.
    final hidden = ModalRoute.isCurrentOf(context) == false;
    if (hidden ||
        widget.message == _said && !_answers(widget.answer, _saidAt)) {
      return;
    }
    _said = widget.message;
    _saidAt = nextMoment();
    _announce(View.of(context), widget, Directionality.of(context));
    if (widget.onAppear && widget.movesPage) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _bringIntoView());
    }
  }

  /// Moves the page no more than needed, then the window around it when a
  /// notice at its top takes the end of the page below its edge.
  void _bringIntoView() {
    if (!mounted || _onlyMoved(widget.message, widget.answer)) return;
    var page = Scrollable.maybeOf(context);
    if (page == null || !AwaitedOutcome.isAwaitedIn(page)) return;
    AwaitedOutcome._messages
      ..removeWhere((message) => !message.mounted)
      ..remove(this)
      ..add(this);
    for (; page != null; page = Scrollable.maybeOf(page.context)) {
      _bringIntoViewOf(page);
    }
  }

  /// Never away from a message that the same press has brought before. The
  /// start of a text that is longer than the page comes first.
  static void _bringIntoViewOf(ScrollableState page) {
    final places = [
      for (final message in AwaitedOutcome._messages) ?message._placeIn(page),
    ];
    // Where the page has to be for the end of the last message to be in view,
    // and for the start of the first one.
    var (from, to) = (double.negativeInfinity, double.infinity);
    for (final (object, rect) in places) {
      final view = RenderAbstractViewport.of(object);
      from = math.max(
        from,
        view.getOffsetToReveal(object, 1, rect: rect).offset,
      );
      to = math.min(to, view.getOffsetToReveal(object, 0, rect: rect).offset);
    }
    if (places.isEmpty || from > to && places.length > 1) return;
    final position = page.position;
    final place = math
        .min(math.max(position.pixels, from), to)
        .clamp(position.minScrollExtent, position.maxScrollExtent);
    if (place != position.pixels) position.jumpTo(place);
  }

  /// What moves with [page] and shows this message, and where in it: a page
  /// inside that one may only show a part of the message, or nothing.
  (RenderObject, Rect)? _placeIn(ScrollableState page) {
    var object = context.findRenderObject();
    if (object == null || !object.attached) return null;
    var rect = object.paintBounds;
    var inner = Scrollable.maybeOf(context);
    while (inner != page) {
      final shown = inner?.context.findRenderObject();
      if (inner == null || shown == null) return null;
      rect = MatrixUtils.transformRect(
        object!.getTransformTo(shown),
        rect,
      ).intersect(shown.paintBounds);
      if (rect.isEmpty) return null;
      object = shown;
      inner = Scrollable.maybeOf(inner.context);
    }
    return (object!, rect);
  }

  @override
  void dispose() {
    if (_said case final said?) {
      if (_frameGone.isEmpty) {
        WidgetsBinding.instance.addPostFrameCallback((_) => _frameGone.clear());
      }
      _frameGone[said] = _saidAt;
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

/// A [Text] that is also read aloud, for the outcome of an action.
class AnnouncedText extends StatelessWidget {
  const AnnouncedText(this.text, {super.key, this.style, this.answer});

  /// Already translated.
  final String text;
  final TextStyle? style;

  /// See [Announced.answer].
  final int? answer;

  @override
  Widget build(BuildContext context) => Announced(
    message: text,
    answer: answer,
    child: Text(text, style: style),
  );
}

/// Whether [answer] is to a press made after what was said at [saidAt].
bool _answers(int? answer, int saidAt) => answer != null && answer > saidAt;

/// The messages of this frame, and their [Announced.answer].
final _frameMessages = <String, int?>{};

/// What an [Announced] that this frame removed had said, and when.
final _frameGone = <String, int>{};

bool _onlyMoved(String message, int? answer) => switch (_frameGone[message]) {
  final saidAt? => !_answers(answer, saidAt),
  null => false,
};

/// Windows keeps only the last announcement: those of one frame, such as a
/// state and its reason, are sent as one.
void _announce(FlutterView view, Announced said, TextDirection direction) {
  if (_frameMessages.isEmpty) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final text = [
        for (final MapEntry(key: message, value: answer)
            in _frameMessages.entries)
          if (!_onlyMoved(message, answer)) message,
      ].join('\n');
      _frameMessages.clear();
      if (text.isEmpty) return;
      unawaited(SemanticsService.sendAnnouncement(view, text, direction));
    });
  }
  _frameMessages[said.message] = said.answer ?? _frameMessages[said.message];
}
