// SPDX-License-Identifier: MPL-2.0
// Two Windows accounts share the VPN of the PC, and the service tells both
// that a tunnel is up. This window must never take the one of the other
// account for its own, neither on screen nor in a notification, nor connect by
// itself once that account is done. Every way for it to come is played with
// everything that the person does then, and every way for it to end.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/models.dart';

import 'support/connection_sequences.dart';

typedef _Moves = List<Step>;

/// How the VPN goes to the other account.
const _comes = <String, _Moves>{
  'while this window is idle': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
  ],
  'without a kill switch': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user, no kill switch'),
  ],
  'at once after a release': [
    (after: 10, move: 'other Windows user after a release'),
  ],
  'later after a release': [
    (after: 10, move: 'released by an administrator'),
    (after: 60, move: 'other Windows user'),
  ],
  'once a release was seen': [
    (after: 10, move: 'released by an administrator'),
    (after: 600, move: 'other Windows user'),
  ],
  'during a server change': [
    (after: 10, move: 'choose the other server'),
    (after: 30, move: 'other Windows user after a release'),
  ],
  'during a server change without a kill switch': [
    (after: 10, move: 'choose the other server'),
    (after: 30, move: 'other Windows user'),
  ],
  'while its connection to another server fails': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'connect fails: broker_response_timeout'),
    (after: 1, move: 'connectOpenVpn fails: broker_response_timeout'),
    (after: 1, move: 'other Windows user once the VPN is free'),
    (after: 1, move: 'choose the other server'),
    (after: 1, move: 'press main button'),
  ],
  'while its own connection fails': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'connect fails: broker_response_timeout'),
    (after: 1, move: 'connectOpenVpn fails: broker_response_timeout'),
    (after: 1, move: 'other Windows user once the VPN is free'),
    (after: 5, move: 'press main button'),
  ],
  'while a reconnection fails': [
    (after: 10, move: 'network cut'),
    (after: 10, move: 'tunnel interface removed'),
    (after: 1, move: 'other Windows user once the VPN is free'),
    (after: 300, move: 'network back'),
  ],
  'and only blocks while a reconnection fails': [
    (after: 10, move: 'network cut'),
    (after: 10, move: 'tunnel interface removed'),
    (after: 1, move: 'other Windows user blocks once the VPN is free'),
    (after: 300, move: 'network back'),
  ],
  'and only blocks as its own stop loses its answer': [
    (after: 10, move: 'network cut'),
    (after: 10, move: 'tunnel interface removed'),
    (after: 60, move: 'disconnect answer fails: broker_response_timeout'),
    (after: 1, move: 'other Windows user blocks once the VPN is free'),
    (after: 1, move: 'press Stop'),
    (after: 1, move: 'network back'),
  ],
  'as its own stop loses its answer': [
    (after: 10, move: 'disconnect answer fails: broker_response_timeout'),
    (after: 1, move: 'other Windows user once the VPN is free'),
    (after: 1, move: 'press Stop'),
  ],
  'after a lost tunnel': [
    (after: 10, move: 'network cut'),
    (after: 10, move: 'tunnel interface removed'),
    (after: 60, move: 'other Windows user'),
    (after: 1, move: 'network back'),
  ],
  'after a service that stopped': [
    (after: 10, move: 'service stopped'),
    (after: 45, move: 'other Windows user'),
  ],
  'and gives back as this window begins to connect': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user, no kill switch'),
    (after: 60, move: 'other Windows user loses its tunnel'),
    (after: 60, move: 'press main button'),
    (after: 1, move: 'other Windows user gone'),
  ],
  'and gives back while this window asks for its profile': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user, no kill switch'),
    (after: 60, move: 'other Windows user loses its tunnel'),
    (after: 60, move: 'press main button'),
    (after: 4, move: 'other Windows user gone'),
  ],
  'and leaves as this window reads it': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 1, move: 'other Windows user gone between two reads'),
  ],
  'and leaves as a reconnection is refused': [
    (after: 10, move: 'network cut'),
    (after: 10, move: 'tunnel interface removed'),
    (after: 1, move: 'other Windows user gone between two reads'),
    (after: 1200, move: 'other Windows user, no kill switch'),
  ],
  'and leaves as a failed reconnection reads it': [
    (after: 10, move: 'network cut'),
    (after: 60, move: 'other Windows user gone between two reads'),
    (after: 10, move: 'other Windows user once the VPN is free'),
  ],
  'and leaves as this window finds its own lost': [
    (after: 10, move: 'other Windows user after a release'),
    (after: 3, move: 'other Windows user gone between two reads'),
  ],
  'before this window opens': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 10, move: 'reopen the window'),
  ],
  'and loses it before this window opens': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user, no kill switch'),
    (after: 60, move: 'other Windows user loses its tunnel'),
    (after: 10, move: 'reopen the window'),
  ],
  'before this window opens without the API': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 10, move: 'API silent'),
    (after: 10, move: 'reopen the window'),
  ],
};

/// What the person does then.
const _presses = [
  null,
  'press main button',
  'press Stop',
  'choose the other server',
  'network changed',
  'sign out',
];

/// What the VPN of the other account does then. Without an end here, it stays
/// until the network, the API and the service work again.
const _ends = <_Moves>[
  [],
  [(after: 300, move: 'other Windows user gone')],
  [
    (after: 10, move: 'other Windows user gone'),
    (after: 5, move: 'network changed'),
    (after: 60, move: 'API back'),
  ],
  [
    (after: 20, move: 'other Windows user loses its tunnel'),
    (after: 20, move: 'other Windows user gone'),
    (after: 5, move: 'network changed'),
  ],
  [(after: 300, move: 'other Windows user released')],
  [(after: 300, move: 'other Windows user gone between two reads')],
  [(after: 300, move: 'other Windows user loses its tunnel')],
  [
    (after: 300, move: 'other Windows user loses its tunnel'),
    (after: 300, move: 'other Windows user gone'),
  ],
  [
    (after: 300, move: 'service stopped'),
    (after: 300, move: 'other Windows user gone'),
  ],
  [(after: 300, move: 'service stopped for long')],
];

/// What this window does while that account has the VPN.
const _reads = <String, _Moves>{
  'begins to connect': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 50, move: 'two states unanswered'),
    (after: 0, move: 'press main button'),
  ],
  'begins to connect without a block': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user, no kill switch'),
    (after: 50, move: 'two states unanswered'),
    (after: 0, move: 'press main button'),
  ],
  'begins to connect under its block': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 50, move: 'other Windows user loses its tunnel'),
    (after: 50, move: 'two states unanswered'),
    (after: 0, move: 'press main button'),
  ],
  'changes server': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 50, move: 'two states unanswered'),
    (after: 0, move: 'choose the other server'),
  ],
  'opens': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 50, move: 'two states unanswered'),
    (after: 0, move: 'reopen the window'),
  ],
  'shows it': [
    (after: 10, move: 'press Stop'),
    (after: 600, move: 'other Windows user'),
    (after: 50, move: 'press main button'),
    (after: 600, move: 'two states unanswered'),
  ],
  'stops its own block': [
    (after: 10, move: 'network cut'),
    (after: 100, move: 'tunnel interface removed'),
    (after: 100, move: 'other Windows user once the VPN is free'),
    (after: 100, move: 'two states unanswered'),
    (after: 0, move: 'press Stop'),
  ],
  'tries again by itself': [
    (after: 10, move: 'network cut'),
    (after: 100, move: 'tunnel interface removed'),
    (after: 100, move: 'other Windows user once the VPN is free'),
    (after: 100, move: 'two states unanswered'),
    (after: 0, move: 'network back'),
  ],
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // Whichever read stays without an answer, it does not say whose VPN it is.
  for (final MapEntry(key: moment, value: steps) in _reads.entries) {
    test('AUDIT8516-710 the VPN of another account stays its own when the '
        'service does not answer as this window $moment', () {
      final failures = <String>[];
      var seed = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final other in VpnProtocol.values) {
          for (var read = 0; read < 8; read++) {
            final failure = failureOf(
              Settings(
                protocol,
                killSwitch: (seed ~/ 8).isEven,
                renewable: true,
                other: other,
                seed: ++seed,
              ),
              steps,
            );
            if (failure != null) failures.add(failure);
          }
        }
      }
      expect(
        {for (final failure in failures) failure.split('\n').first},
        isEmpty,
        reason: '${failures.firstOrNull}\n${failures.length} of $seed',
      );
    }, timeout: const Timeout(Duration(minutes: 5)));
  }

  for (final MapEntry(key: coming, value: comes) in _comes.entries) {
    test('AUDIT8516-617, 619 to 622, 624 and 711: the VPN that another '
        'account takes $coming stays its own', () {
      final failures = <String>[];
      var way = 0;
      var played = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final killSwitch in [true, false]) {
          for (final press in _presses) {
            for (final end in _ends) {
              // Three in seven: each press and each end meets every protocol,
              // of this account and of the other one.
              if (++way % 7 > 2) continue;
              played++;
              final settings = Settings(
                protocol,
                killSwitch: killSwitch,
                automaticReconnect: way % 4 > 0,
                launchConnect: way % 5 == 0,
                renewable: way.isEven,
                other: VpnProtocol.values[way ~/ 7 % 4],
                seed: way,
              );
              final failure = failureOf(settings, [
                ...comes,
                if (press != null) (after: 5 + way * 7 % 120, move: press),
                ...end,
              ]);
              if (failure != null) failures.add(failure);
            }
          }
        }
      }
      // The course of the first one, then what breaks which rule.
      expect(
        {for (final failure in failures) failure.split('\n').first},
        isEmpty,
        reason: '${failures.firstOrNull}\n${failures.length} of $played',
      );
    }, timeout: const Timeout(Duration(minutes: 5)));
  }
}
