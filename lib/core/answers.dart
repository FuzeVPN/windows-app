// SPDX-License-Identifier: MPL-2.0

int _moments = 0;

/// Orders what the person asks for and what the window says.
int nextMoment() => ++_moments;

/// What the person asks for, by the message that tells the outcome.
enum Asked {
  connection,
  account,
  serverChange,
  locations,
  devices,
  subscription,
  adBlocker,
  settings,
  locationSettings,
  security,
  splitTunnel,
  reports,
}

/// The presses that were answered. The window often shows the same message as
/// before: only its answer tells them apart.
class Answers {
  final _begun = <Asked, int>{};
  final _answered = <Asked, int>{};

  /// The last press of [kind] to have been answered: what was said before it
  /// has not told its outcome.
  int? operator [](Asked kind) => _answered[kind];

  bool isAwaited(Asked kind) => _begun.containsKey(kind);

  int begin(Asked kind) => _begun[kind] = nextMoment();

  void end(Asked kind, int press) {
    if (_begun[kind] == press) _begun.remove(kind);
    _answered[kind] = press;
  }

  /// A press that is answered at once.
  void add(Asked kind) => _answered[kind] = nextMoment();
}
