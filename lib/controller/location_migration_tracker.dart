// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import '../core/models.dart';
import '../core/timed_pause.dart';

/// The server-side location migration this device follows: its state, the
/// destination it targets, the notices shown about it and the polling that
/// follows it until it ends. [AppController] runs the migration's steps
/// (requests, tunnel suspension, reconnection); this class owns what
/// persists between them and when the next poll happens.
class LocationMigrationTracker {
  LocationMigrationTracker({required this._elapsed});

  final ElapsedTime _elapsed;

  /// Public destination selected for the pending migration, never active
  /// early.
  Location? pendingTargetLocation;
  LocationMigration? migration;
  String? message;
  String? error;
  bool isPolling = false;

  /// Ends with the poll under way, whoever began it.
  Future<void>? poll;
  bool resumeMarkerMissing = false;
  Set<VpnProtocol> restoredProtocols = const {};

  /// A change the server may be carrying out under an identifier that never
  /// arrived. Its destination is looked for in the device list as long as the
  /// device and the choice made then stay the same.
  ({
    Location target,
    String deviceId,
    String? selectedId,
    VpnProtocolPreference preference,
  })?
  unidentified;

  /// The protocol to reconnect once the migration is ready, if any.
  VpnProtocol? reconnectProtocol;

  /// When the current migration began to be followed.
  Duration? pollingStartedAt;

  /// Bumped whenever polling stops: a timer or poll of an earlier epoch
  /// does nothing.
  int epoch = 0;
  Timer? _timer;

  static const fastPollingWindow = Duration(seconds: 120);
  static const slowPollSeconds = 30;
  static const longestPollSeconds = 120;

  /// The longest wait a refusing server can impose. Beyond it, the migration
  /// that refuses every connection would be left alone for hours.
  static const longestServerDelaySeconds = 600;

  /// Even a terminal response needs to be reconciled with the device and
  /// its durable marker before a different move may start.
  bool get isActive => migration != null;

  /// Polls the server's migration until it ends. Every path that keeps a
  /// migration (and therefore refuses connections) keeps following it: past
  /// the first two minutes, at a slower pace instead of never again.
  /// [onDue] runs when the poll is due, unless polling stopped meanwhile.
  void schedulePoll(
    int seconds,
    void Function() onDue, {
    int longest = longestPollSeconds,
  }) {
    _timer?.cancel();
    // Any path that follows a migration starts the fast window's clock.
    final now = _elapsed();
    final slowPolling = now - (pollingStartedAt ??= now) >= fastPollingWindow;
    final delay = slowPolling
        ? seconds.clamp(slowPollSeconds, longest)
        : seconds.clamp(1, longest);
    final scheduled = epoch;
    _timer = Timer(Duration(seconds: delay), () {
      if (scheduled == epoch) {
        _timer = null;
        onDue();
      }
    });
  }

  bool get hasScheduledPoll => _timer != null;

  /// Drops the scheduled poll only; the epoch and a poll in flight stay.
  void cancelScheduledPoll() {
    _timer?.cancel();
    _timer = null;
  }

  void cancelPolling() {
    epoch++;
    _timer?.cancel();
    _timer = null;
    isPolling = false;
    poll = null;
    unidentified = null;
  }

  /// Forgets the migration entirely, its notices included.
  void clear() {
    cancelPolling();
    migration = null;
    pendingTargetLocation = null;
    message = null;
    error = null;
    resumeMarkerMissing = false;
    restoredProtocols = const {};
    reconnectProtocol = null;
    pollingStartedAt = null;
  }
}
