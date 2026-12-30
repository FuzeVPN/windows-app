// SPDX-License-Identifier: MPL-2.0
// While the window is hidden, only the Windows notifications tell that the VPN
// went. Every way to lose it is played after everything that can come between
// the notification that said it was connected and that loss.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/models.dart';

import 'support/connection_sequences.dart';
import 'support/connection_world.dart';

typedef _Moves = List<Step>;

/// What comes first, then what takes the VPN away.
const _before = <String, _Moves>{
  'nothing': [],
  'a session refused, seen by a page': [
    (after: 10, move: 'session refused'),
    (after: 10, move: 'refresh devices'),
  ],
  'a session refused, seen by the window itself': [
    (after: 10, move: 'session refused'),
    (after: 12000, move: 'refresh servers'),
  ],
  'a sign-out that leaves the tunnel': [
    (after: 10, move: 'disconnect fails: broker_response_timeout'),
    (after: 10, move: 'sign out'),
  ],
  'a stop that leaves the tunnel': [
    (after: 10, move: 'disconnect fails: broker_response_timeout'),
    (after: 10, move: 'press Stop'),
  ],
  'a removal that leaves the tunnel': [
    (after: 10, move: 'disconnect fails: broker_response_timeout'),
    (after: 10, move: 'remove this PC'),
  ],
  'a removal that the API has not answered yet': [
    (after: 10, move: 'API slow'),
    (after: 10, move: 'remove this PC'),
  ],
  'a removal that the API never answers': [
    (after: 10, move: 'API silent'),
    (after: 10, move: 'remove this PC'),
  ],
  'a server change that is refused': [
    (after: 10, move: 'startMove refused: 503 service_unavailable'),
    (after: 10, move: 'choose the other server'),
  ],
  'a PC removed from the account': [
    (after: 10, move: 'PC removed from the account'),
  ],
  'a service that answers slowly': [
    (after: 10, move: 'service answers slowly'),
  ],
  'a state that nobody can read': [
    (after: 10, move: 'state unreadable for a minute'),
  ],
  'a silent API': [(after: 10, move: 'API silent')],
  'a tunnel that Windows resumed': [(after: 10, move: 'reopen the window')],
};

const _losses = [
  'network cut',
  'tunnel forgotten',
  'tunnel interface removed',
  'all servers silent',
  'service stopped for long',
  'PC asleep for two hours',
  'subscription ended',
  'released by an administrator',
  'server keys renewed',
];

/// The course of the first one, then what breaks which rule.
void _expectNone(List<String> failures, {required int of}) => expect(
  failures.map((failure) => failure.split('\n').take(3).join()),
  isEmpty,
  reason: '${failures.firstOrNull}\n${failures.length} of $of',
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final MapEntry(key: before, value: steps) in _before.entries) {
    test('AUDIT8516-615 the loss of the VPN is notified after $before', () {
      final failures = <String>[];
      var way = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final killSwitch in [true, false]) {
          for (final loss in _losses) {
            for (final after in [1, 600]) {
              final settings = Settings(
                protocol,
                killSwitch: killSwitch,
                automaticReconnect: way % 3 > 0,
                renewable: way.isEven,
                seed: ++way,
              );
              final failure = failureOf(settings, [
                ...steps,
                (after: after, move: loss),
              ]);
              if (failure != null) failures.add(failure);
            }
          }
        }
      }
      _expectNone(failures, of: way);
    }, timeout: const Timeout(Duration(minutes: 5)));
  }

  // Its end is nothing that this account has lost.
  test('AUDIT8516-706 the VPN of another account is never told as its own', () {
    final failures = <String>[];
    var way = 0;
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final other in [
          'other Windows user',
          'other Windows user, no kill switch',
        ]) {
          for (final press in [null, 'press main button', 'press Stop']) {
            final failure = failureOf(
              Settings(protocol, killSwitch: killSwitch, seed: ++way),
              [
                (after: 10, move: 'press Stop'),
                (after: 600, move: other),
                (after: 100, move: 'press main button'),
                if (press != null) (after: 100, move: press),
                (after: 600, move: 'other Windows user gone'),
              ],
            );
            if (failure != null) failures.add(failure);
          }
        }
      }
    }
    _expectNone(failures, of: way);
  });

  // The service prepares the block of the former tunnel, then that of the new
  // connection: what fails is armed at each moment of the change.
  for (final killSwitch in [true, false]) {
    test('AUDIT8516-615 a server change that fails is notified, '
        '${killSwitch ? 'with' : 'without'} the kill switch', () {
      final failures = <String>[];
      var way = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final (operation, code) in serviceFaults) {
          for (final after in [1, 6, 12, 20, 40]) {
            final failure = failureOf(
              Settings(protocol, killSwitch: killSwitch, seed: ++way),
              [
                (after: 10, move: 'choose the other server'),
                (after: after, move: '$operation fails: $code'),
              ],
            );
            if (failure != null) failures.add(failure);
          }
        }
      }
      _expectNone(failures, of: way);
    }, timeout: const Timeout(Duration(minutes: 5)));
  }

  // The change has stopped the tunnel: the person waits for the next one.
  test(
    'a VPN released while its server change is asked for is notified once',
    () {
      for (var seed = 1; seed <= 12; seed++) {
        final run = SequenceRun(
          Settings(VpnProtocolPreference.openVpn, seed: seed),
          const [],
          course: (run) {
            run
              ..settle(30)
              ..chooseServer(targetServer);
            for (var tenth = 0; tenth < 200; tenth++) {
              if (run.world.pendingCalls.containsKey('startMove')) break;
              run.advance(1);
            }
            final from = run.world.log.length;
            run.world.releaseForAnotherAccount();
            run
              ..settle(90)
              ..advance(100);
            final told = run.world.log.skip(from).toList();
            expect(told, contains(endsWith('released by an administrator')));
            expect(run.app.vpnStatus, VpnStatus.disconnected);
            expect(told.where((line) => line.contains('notified: ')), [
              contains('VPN déconnecté'),
            ]);
          },
        );
        expect(run.play(), isEmpty, reason: 'seed $seed');
      }
    },
  );
}
