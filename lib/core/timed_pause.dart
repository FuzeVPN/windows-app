// SPDX-License-Identifier: MPL-2.0

/// The time since some start, which only goes forward. A wait is measured on
/// it, never on the Windows clock: once that one is set back or forward, by
/// the user or by a time server, the wait would be cut short, last longer or
/// start again.
typedef ElapsedTime = Duration Function();

/// That of the performance counter of Windows, standby included.
ElapsedTime elapsedTime() {
  final clock = Stopwatch()..start();
  return () => clock.elapsed;
}

/// For a test that moves a clock of its own, [now]: the time it goes forward.
ElapsedTime elapsedTimeOf(DateTime Function() now) {
  var last = now();
  var elapsed = Duration.zero;
  return () {
    final read = now();
    if (read.isAfter(last)) elapsed += read.difference(last);
    last = read;
    return elapsed;
  };
}

/// A pause that begins now.
class TimedPause {
  TimedPause(this.duration, this._elapsed) : _start = _elapsed();

  final Duration duration;
  final ElapsedTime _elapsed;
  final Duration _start;

  Duration get remaining {
    final left = duration - (_elapsed() - _start);
    return left.isNegative ? Duration.zero : left;
  }

  bool get isActive => remaining > Duration.zero;

  /// Rounded up: a pause still active never shows zero.
  int get remainingSeconds => (remaining.inMilliseconds / 1000).ceil();
}
