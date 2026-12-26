// SPDX-License-Identifier: MPL-2.0
// The service answers nothing for a minute, as it does under a heavy load or
// while it starts again, and something is pressed or happens around that
// moment. Once it answers, the window must follow what really runs, and a stop
// that was asked for is no loss.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/models.dart';

import 'support/connection_sequences.dart';

const _unreadable = 'state unreadable for a minute';

/// What the service also does then.
const _faults = [
  null,
  'service answers slowly',
  'prepare fails: broker_unavailable',
  'connect fails: broker_response_timeout',
  'suspend fails: broker_response_timeout',
  'disconnect fails: broker_response_timeout',
  'disconnect answer fails: broker_response_timeout',
];

/// Chosen once the window no longer says connected, a server is the one of the
/// next connection: the tunnel found again goes on with its own.
const _choice = 'choose the other server';

const _presses = [
  'press main button',
  'press Stop',
  _choice,
  'reopen the window',
  'refresh account',
  'sign out',
  'remove this PC',
  'network cut',
  'network back',
  'service stopped',
];

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'AUDIT8516-714 an IPv6 block that could not be lifted is read again',
    () {
      final failures = <String>[];
      var played = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final fault in _faults.nonNulls) {
          for (final automaticReconnect in [true, false]) {
            for (final after in [5, 20, 60, 90, 120, 200]) {
              final failure = failureOf(
                Settings(
                  protocol,
                  killSwitch: false,
                  automaticReconnect: automaticReconnect,
                  seed: ++played,
                ),
                [
                  (after: 600, move: 'network cut'),
                  (after: 600, move: 'toggle IPv4 only'),
                  (after: 60, move: 'press main button'),
                  (after: after, move: fault),
                ],
              );
              if (failure != null) failures.add(failure);
            }
          }
        }
      }
      expect(
        {for (final failure in failures) failure.split('\n').first},
        isEmpty,
        reason: '${failures.firstOrNull}\n${failures.length} of $played',
      );
    },
  );

  for (final protocol in VpnProtocolPreference.values) {
    test('AUDIT8516-714 to 716 the window follows a service that answered '
        'nothing for a minute, ${protocol.name}', () {
      final failures = <String>[];
      var played = 0;
      for (final (start, stopped) in [
        for (final start in Start.values) (start, false),
        (Start.connected, true),
      ]) {
        for (final fault in _faults) {
          for (final press in _presses) {
            // Tenths of a second after the last answer; before it, the press
            // is still running then.
            for (final after in [-20, 1, 40, 130, 200, 580]) {
              // The way to a lost, blocked or new PC is the same afterwards.
              if (++played % 3 > 0 && start != Start.connected) continue;
              if (press == _choice && after > 40) continue;
              final failure = failureOf(
                Settings(
                  protocol,
                  start: start,
                  killSwitch: played % 2 == 0,
                  automaticReconnect: played % 5 > 1,
                  seed: played,
                ),
                [
                  if (stopped) ...[
                    (after: 10, move: 'press Stop'),
                    (after: 600, move: 'refresh account'),
                  ],
                  if (fault != null) (after: 10, move: fault),
                  if (after < 0) (after: 10, move: press),
                  (after: after < 0 ? -after : 10, move: _unreadable),
                  if (after > 0) (after: after, move: press),
                ],
              );
              if (failure != null) failures.add(failure);
            }
          }
        }
      }
      expect(
        {for (final failure in failures) failure.split('\n').first},
        isEmpty,
        reason: '${failures.firstOrNull}\n${failures.length} of $played',
      );
    }, timeout: const Timeout(Duration(minutes: 5)));
  }
}
