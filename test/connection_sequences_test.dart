// SPDX-License-Identifier: MPL-2.0
// Plays sequences of presses and events on the real controller, in a simulated
// world (see support/connection_sequences.dart). A failure gives the shortest
// sequence that still breaks the rule, and its course.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/models.dart';

import 'support/connection_sequences.dart';

const _automatic = VpnProtocolPreference.automatic;
const _wireGuard = VpnProtocolPreference.wireGuard;
const _amneziaWg = VpnProtocolPreference.amneziaWg;
const _openVpn = VpnProtocolPreference.openVpn;
const _stealth = VpnProtocolPreference.stealth;

/// Tenths of a second after which any request renews the session: an access
/// lasts fifteen minutes, and is renewed five minutes before.
const _accessEnds = 6100;
const _renewal = 'refresh devices';

String _time(String line) => line.trimLeft().split(' ').first;

/// Plays [run], whose last [press] must connect. False when it was not offered
/// then, or when the button still stopped the VPN.
bool _lastPressConnects(SequenceRun run, String press) {
  final violations = run.play();
  final log = run.world.log;
  expect(violations, isEmpty, reason: log.join('\n'));
  final asked = log.lastIndexWhere((line) => line.endsWith('> $press'));
  final next = log[asked + 1];
  // Later, it is an automatic attempt that begins: nothing was offered here.
  if (!next.contains('preparing') || _time(next) != _time(log[asked])) {
    return false;
  }
  expect(
    log
        .skip(asked)
        .takeWhile((line) => !line.contains('==='))
        .any((line) => line.contains('service: tunnel ')),
    isTrue,
    reason: log.join('\n'),
  );
  return true;
}

/// Sequences that once broke a rule. Those with a seed depend on the length of
/// each answer, which it draws.
const _regressions = <(String, Settings, List<Step>)>[
  (
    'AUDIT8516-442 Stealth offers a new identity when its key is lost',
    Settings(
      _stealth,
      start: Start.lost,
      killSwitch: false,
      automaticReconnect: false,
    ),
    [(after: 10, move: 'local key lost')],
  ),
  (
    'AUDIT8516-445 an attempt that ends early leaves the API reachable',
    Settings(_stealth),
    [(after: 10, move: 'local key lost')],
  ),
  (
    'AUDIT8516-446 one refused request does not refuse Stealth for ever',
    Settings(_stealth, start: Start.lost),
    [(after: 10, move: 'requestStealth refused: 404 not_found')],
  ),
  (
    'AUDIT8516-447 a new identity over the block verifies the account first',
    Settings(_wireGuard, start: Start.restarted, automaticReconnect: false),
    [
      (after: 10, move: 'local key lost'),
      (after: 1200, move: 'press Retry'),
    ],
  ),
  (
    'AUDIT8516-447 also when the protocol is automatic',
    Settings(_automatic, start: Start.restarted, automaticReconnect: false),
    [
      (after: 10, move: 'local key lost'),
      (after: 10, move: 'direct protocols blocked'),
    ],
  ),
  (
    'AUDIT8516-449 the first press connects once Stealth is offered again',
    Settings(_stealth, start: Start.fresh, automaticReconnect: false),
    [
      (after: 10, move: 'Stealth closed'),
      (after: 1200, move: 'Stealth entries renewed'),
    ],
  ),
  (
    'AUDIT8516-450 a network back during the last attempt starts another one',
    Settings(_openVpn, killSwitch: false, cancelSupported: false, seed: 30781),
    [
      (after: 600, move: 'network cut'),
      (after: 600, move: 'OpenVPN profile removed'),
    ],
  ),
  (
    'AUDIT8516-450 also while the IPv4-only protection is lifted',
    Settings(_amneziaWg, start: Start.offline, killSwitch: false, seed: 89586),
    [
      (after: 600, move: 'toggle IPv4 only'),
      (after: 106, move: 'press main button'),
    ],
  ),
  (
    'AUDIT8516-451 no attempt hides that a server has to be chosen',
    Settings(_openVpn, start: Start.restarted),
    [(after: 10, move: 'server full')],
  ),
  (
    'AUDIT8516-452 entries replaced before their date are asked for again',
    Settings(
      _stealth,
      start: Start.lost,
      killSwitch: false,
      launchConnect: true,
      seed: 87132,
    ),
    [
      (after: 600, move: 'Stealth entries renewed'),
      (after: 600, move: 'servers answer'),
    ],
  ),
  (
    'AUDIT8516-453 a new identity in Stealth mode reads its availability',
    Settings(
      _stealth,
      killSwitch: false,
      automaticReconnect: false,
      seed: 39054,
    ),
    [
      (after: 600, move: 'API unstable'),
      (after: 600, move: 'press Stop'),
      (after: 600, move: 'reopen the window'),
      (after: 600, move: 'local key lost'),
      (after: 35, move: 'server silent'),
    ],
  ),
  (
    'AUDIT8516-454 a reopened window keeps the server chosen without a tunnel',
    Settings(_amneziaWg, start: Start.fresh, seed: 18771),
    [
      (after: 140, move: 'subscription ended'),
      (after: 104, move: 'press main button'),
      (after: 118, move: 'API back'),
      (after: 100, move: 'choose the other server'),
      (after: 114, move: 'reopen the window'),
      (after: 30, move: 'subscription back'),
    ],
  ),
  (
    'AUDIT8516-455 a reopened window stops the tunnel it finds lost',
    Settings(
      _stealth,
      start: Start.lost,
      automaticReconnect: false,
      launchConnect: true,
      seed: 305423,
    ),
    [
      (after: 600, move: 'local key lost'),
      (after: 13, move: 'reopen the window'),
      (after: 139, move: 'reopen the window'),
    ],
  ),
  (
    'AUDIT8516-456 a catalogue that failed once is read again to connect',
    Settings(_openVpn, start: Start.fresh, launchConnect: true, seed: 436297),
    [
      (after: 600, move: 'tunnel forgotten'),
      (after: 79, move: 'reopen the window'),
      (after: 5, move: 'locations refused: 503 service_unavailable'),
      (after: 21, move: 'OpenVPN profile removed'),
    ],
  ),
  (
    'AUDIT8516-457 a tunnel lost while the server changes is still watched',
    Settings(_openVpn, launchConnect: true, seed: 235144),
    [
      (after: 41, move: 'network cut'),
      (after: 4, move: 'prepare fails: network_protection_failed'),
      (after: 146, move: 'choose the other server'),
    ],
  ),
  (
    'AUDIT8516-458 entries that failed because Stealth is closed say so',
    Settings(_stealth, seed: 606639, killSwitch: false),
    [
      (after: 600, move: 'press Stop'),
      (after: 600, move: 'Stealth closed'),
      (after: 600, move: 'Stealth entries renewed'),
    ],
  ),
  (
    'AUDIT8516-459 a removal that fails keeps the reason of the failure',
    Settings(
      _amneziaWg,
      start: Start.lost,
      killSwitch: false,
      launchConnect: true,
      seed: 823438,
    ),
    [
      (after: 74, move: 'subscription ended'),
      (after: 600, move: 'press main button'),
      (after: 600, move: 'network cut'),
      (after: 3, move: 'remove this PC'),
    ],
  ),
  (
    'AUDIT8516-460 no attempt adds a removed PC again',
    Settings(
      _stealth,
      start: Start.lost,
      killSwitch: false,
      launchConnect: true,
      seed: 803980,
    ),
    [
      (after: 18, move: 'tunnel forgotten'),
      (after: 600, move: 'OpenVPN profile removed'),
      (after: 600, move: 'choose the other server'),
      (after: 23, move: 'press card button'),
      (after: 21, move: 'registerDevice refused: 503 service_unavailable'),
      (after: 97, move: 'PC removed from the account'),
    ],
  ),
  (
    'AUDIT8516-461 automatic attempts keep saying that no server is left',
    Settings(_openVpn, start: Start.restarted),
    [
      (after: 10, move: 'server full'),
      (after: 10, move: 'other server full'),
    ],
  ),
  (
    'AUDIT8516-461 also that Stealth is closed',
    Settings(_stealth),
    [
      (after: 10, move: 'local key lost'),
      (after: 10, move: 'Stealth closed'),
    ],
  ),
  (
    'AUDIT8516-462 signing in again does not undo a running server change',
    Settings(_openVpn),
    [
      (after: 10, move: 'OpenVPN profile removed'),
      (after: 10, move: 'choose the other server'),
      (after: 60, move: 'session refused'),
    ],
  ),
  (
    'AUDIT8516-463 a silent former server does not hide that another is needed',
    Settings(_openVpn, start: Start.lost, seed: 2105046),
    [
      (after: 23, move: 'network cut'),
      (after: 600, move: 'subscription ended'),
      (after: 17, move: 'servers answer'),
      (after: 21, move: 'server full'),
      (after: 600, move: 'reopen the window'),
      (after: 600, move: 'tunnel forgotten'),
      (after: 600, move: 'choose the other server'),
    ],
  ),
  (
    'AUDIT8516-464 a session refused after a silent API asks to sign in',
    Settings(_wireGuard, seed: 3090571),
    [
      (after: 9, move: 'choose the other server'),
      (after: 23, move: 'storage read fails'),
      (after: 3, move: 'prepare fails: network_protection_failed'),
      (after: 600, move: 'reopen the window'),
      (after: 21, move: 'refresh servers'),
      (after: 16, move: 'API silent'),
      (after: 3, move: 'session refused'),
    ],
  ),
  (
    'AUDIT8516-465 a profile found by the connection does not make it fail',
    Settings(_amneziaWg, start: Start.lost, killSwitch: false, seed: 3050078),
    [
      (after: 136, move: 'AmneziaWG profile removed'),
      (after: 109, move: 'reopen the window'),
      (after: 14, move: 'devices refused: 503 service_unavailable'),
      (after: 96, move: 'choose a server, not confirmed'),
    ],
  ),
  (
    'AUDIT8516-501 a clock ahead does not end the session of the account',
    Settings(_stealth, renewable: true, seed: 4),
    [
      (after: 10, move: 'clock ten minutes ahead'),
      (after: 10, move: 'reopen the window'),
    ],
  ),
  (
    'AUDIT8516-537 a new identity over the block does not need two presses',
    Settings(
      _stealth,
      start: Start.lost,
      automaticReconnect: false,
      renewable: true,
      seed: 118187,
    ),
    [
      (after: 600, move: 'local key unreadable'),
      (after: 2400, move: 'tunnel forgotten'),
    ],
  ),
  (
    // Without a kill switch, nothing on the PC tells that there was a tunnel.
    'AUDIT8516-528 a window that first reads after the loss waits for a press',
    Settings(_openVpn, killSwitch: false, renewable: true, seed: 241727),
    [
      (after: 5, move: 'service answers slowly'),
      (after: 11, move: 'network cut'),
      (after: 22, move: 'reopen the window'),
    ],
  ),
  (
    'AUDIT8516-538 a clock set back does not hurry the wait for a server',
    Settings(
      VpnProtocolPreference.openVpn,
      automaticReconnect: false,
      renewable: true,
      seed: 78633,
    ),
    [
      (after: 0, move: 'clock ten minutes ahead'),
      (after: 86, move: 'choose the other server'),
      (after: 91, move: 'network cut'),
      (after: 24, move: 'clock set right'),
    ],
  ),
  (
    'AUDIT8516-526 Stealth reconnects once it may ask for entries again',
    Settings(
      _stealth,
      start: Start.fresh,
      killSwitch: false,
      launchConnect: true,
      seed: 225846,
    ),
    [
      (after: 20, move: 'requestStealth refused: 404 not_found'),
      (after: 76, move: 'WireGuard profile removed'),
      (after: 600, move: 'network cut'),
    ],
  ),
  (
    'AUDIT8516-527 a wait that ended does not start again with the clock',
    Settings(_openVpn, start: Start.fresh, automaticReconnect: false),
    [
      (after: 0, move: 'clock ten minutes ahead'),
      (after: 1, move: 'createOpenVpn refused: 429 rate_limited'),
      (after: 10, move: 'press main button'),
      (after: 100, move: 'clock set right'),
      (after: 2700, move: 'API back'),
    ],
  ),
  (
    'AUDIT8516-539 a reopened window keeps the protocol chosen over the block',
    Settings(_amneziaWg, launchConnect: true, renewable: true, seed: 86045),
    [
      (after: 83, move: 'network cut'),
      (after: 19, move: 'connect fails: tunnel_failure'),
      (after: 123, move: 'local key lost'),
      (after: 19, move: 'choose another protocol while blocked'),
      (after: 10, move: 'reopen the window later'),
    ],
  ),
  (
    'AUDIT8516-508 a stop without an answer and slow reads keep the protocol',
    Settings(_amneziaWg, killSwitch: false, seed: 41),
    [
      (after: 10, move: 'press Stop'),
      (after: 200, move: 'answer fails: broker_response_timeout'),
      (after: 1, move: 'service answers slowly'),
      (after: 10, move: 'press main button'),
    ],
  ),
  (
    'AUDIT8516-508 a slow read after a lost answer is not a failed connection',
    Settings(
      _amneziaWg,
      killSwitch: false,
      automaticReconnect: false,
      cancelSupported: false,
      seed: 233130,
    ),
    [
      (after: 5, move: 'service answers slowly'),
      (after: 137, move: 'choose the other server'),
      (after: 21, move: 'answer fails: broker_response_timeout'),
    ],
  ),
  (
    'AUDIT8516-525 an attempt that a refused session ended says nothing more',
    Settings(
      _stealth,
      start: Start.offline,
      killSwitch: false,
      cancelSupported: false,
      renewable: true,
      seed: 227681,
    ),
    [
      (after: 0, move: 'clock ten minutes ahead'),
      (after: 600, move: 'API failing'),
      (after: 600, move: 'API back'),
      (after: 600, move: 'tunnel forgotten'),
      (after: 600, move: 'device list late'),
      (after: 600, move: 'session refused'),
      (after: 9, move: 'network back'),
      (after: 16, move: 'servers answer'),
      (after: 24, move: 'refresh account'),
    ],
  ),
  (
    'AUDIT8516-529 Stealth says that the subscription ended when it did',
    Settings(
      _stealth,
      start: Start.lost,
      killSwitch: false,
      renewable: true,
      seed: 216057,
    ),
    [
      (after: 5, move: 'API slow'),
      (after: 0, move: 'clock ten minutes ahead'),
      (after: 9, move: 'WireGuard profile removed'),
      (after: 600, move: 'subscription ended'),
    ],
  ),
  (
    'AUDIT8516-530 a server offered again needs no other choice',
    Settings(_stealth, start: Start.lost, killSwitch: false, seed: 331986),
    [
      (after: 600, move: 'press Retry'),
      (
        after: 600,
        move: 'connectOpenVpn fails: openvpn_client_certificate_rejected',
      ),
      (after: 7, move: 'server retired'),
      (after: 10, move: 'sign out'),
      (after: 7, move: 'reopen the window'),
      (after: 600, move: 'servers offered again'),
    ],
  ),
  (
    'AUDIT8516-531 a retry behind the block reads the servers again',
    Settings(
      _openVpn,
      start: Start.fresh,
      automaticReconnect: false,
      cancelSupported: false,
      seed: 3025638,
    ),
    [
      (after: 117, move: 'choose the other server'),
      (after: 600, move: 'server retired'),
      (after: 600, move: 'press main button'),
      (after: 80, move: 'other server full'),
      (after: 138, move: 'reopen the window'),
      (after: 600, move: 'tunnel forgotten'),
    ],
  ),
  (
    'AUDIT8516-550 a release just before a stop is not one of the next tunnel',
    Settings(
      _amneziaWg,
      start: Start.restarted,
      launchConnect: true,
      renewable: true,
      seed: 40033451,
    ),
    [
      (after: 14, move: 'released by an administrator'),
      (after: 15, move: 'press Stop'),
      (after: 17, move: 'press main button'),
      (after: 600, move: 'tunnel forgotten'),
    ],
  ),
  (
    'AUDIT8516-550 a release while nothing was connected does not stop Connect',
    Settings(_openVpn, start: Start.offline, killSwitch: false, seed: 40007234),
    [
      (after: 13, move: 'reopen the window'),
      (after: 600, move: 'released by an administrator'),
    ],
  ),
  (
    // By design, nothing reconnects after a server change that failed.
    'AUDIT8516-551 the loss of a tunnel that the block already held',
    Settings(
      _wireGuard,
      start: Start.fresh,
      launchConnect: true,
      cancelSupported: false,
      renewable: true,
      seed: 40031613,
    ),
    [
      (after: 5, move: 'WireGuard blocked'),
      (after: 116, move: 'suspend fails: broker_response_timeout'),
      (after: 13, move: 'choose the other server'),
    ],
  ),
  (
    'AUDIT8516-552 a device list that cannot be read tells of no removal',
    Settings(
      _automatic,
      start: Start.restarted,
      launchConnect: true,
      renewable: true,
      seed: 40004059,
    ),
    [
      (after: 600, move: 'press Stop'),
      (after: 97, move: 'local key lost'),
      (after: 14, move: 'press main button'),
      (after: 12, move: 'device list fails twice'),
      (after: 9, move: 'PC removed from the account'),
      (after: 15, move: 'reopen the window'),
    ],
  ),
  (
    'AUDIT8516-553 a release found by the first read of a launch has no date',
    Settings(
      _amneziaWg,
      start: Start.lost,
      launchConnect: true,
      seed: 40013100,
    ),
    [
      (after: 68, move: 'reopen the window'),
      (after: 13, move: 'released by an administrator'),
    ],
  ),
  (
    'AUDIT8516-530 nor does Stealth, whose offer is read with the servers',
    Settings(_automatic, start: Start.fresh, killSwitch: false, seed: 40039522),
    [
      (after: 28, move: 'Stealth closed'),
      (after: 600, move: 'other server full'),
      (after: 7, move: 'choose a server, not confirmed'),
      (after: 1, move: 'choose stealth'),
    ],
  ),
  (
    'AUDIT8516-554 a resumed tunnel released while the service is stopped',
    Settings(
      _amneziaWg,
      start: Start.restarted,
      renewable: true,
      seed: 40065871,
    ),
    [
      (after: 10, move: 'service stopped'),
      (after: 21, move: 'released by an administrator'),
    ],
  ),
  (
    'AUDIT8516-554 nor a tunnel released while a window opens over it',
    Settings(
      _amneziaWg,
      start: Start.connected,
      renewable: true,
      seed: 40246513,
    ),
    [
      (after: 600, move: 'service answers slowly'),
      (after: 600, move: 'reopen the window'),
      (after: 6, move: 'released by an administrator'),
    ],
  ),
  (
    'AUDIT8516-555 the chosen server fills up during the change',
    Settings(_amneziaWg, start: Start.lost, renewable: true, seed: 40059997),
    [
      (after: 128, move: 'choose the other server'),
      (after: 10, move: 'other server full'),
    ],
  ),
  (
    // The window was told that its connection failed: it offers to retry.
    'AUDIT8516-556 a tunnel lost before the window knew that it was up',
    Settings(
      _openVpn,
      start: Start.fresh,
      cancelSupported: false,
      seed: 40097000,
    ),
    [
      (after: 600, move: 'service answers slowly'),
      (after: 109, move: 'answer fails: broker_response_timeout'),
      (after: 33, move: 'press main button'),
      (after: 83, move: 'other Windows user gone'),
      (after: 2, move: 'tunnel forgotten'),
    ],
  ),
  (
    'AUDIT8516-557 a clock set right twice has gone back all the same',
    Settings(
      _stealth,
      start: Start.fresh,
      launchConnect: true,
      cancelSupported: false,
      renewable: true,
      seed: 40102517,
    ),
    [
      (after: 0, move: 'clock ten minutes ahead'),
      (after: 51, move: 'clock set right'),
      (after: 19, move: 'server retired'),
      (after: 600, move: 'clock set right'),
    ],
  ),
  (
    'AUDIT8516-558 nobody can end a session whose window closed before it',
    Settings(
      _automatic,
      start: Start.restarted,
      launchConnect: true,
      renewable: true,
      seed: 40109907,
    ),
    [
      (after: 37, move: 'sign out'),
      (after: 600, move: 'press main button'),
      (after: 0, move: 'reopen the window'),
    ],
  ),
  (
    'AUDIT8516-558 nor one whose window closed before Windows kept it',
    Settings(
      _amneziaWg,
      start: Start.connected,
      cancelSupported: false,
      renewable: true,
      seed: 40200421,
    ),
    [
      (after: 600, move: 'sign out'),
      (after: 25, move: 'press main button'),
      (after: 8, move: 'reopen the window'),
    ],
  ),
  (
    'AUDIT8516-559 Stealth adds back a PC whose WireGuard profile was missing',
    Settings(
      _stealth,
      start: Start.restarted,
      cancelSupported: false,
      renewable: true,
      seed: 40322533,
    ),
    [
      (after: 17, move: 'press main button'),
      (after: 35, move: 'press main button'),
      (after: 600, move: 'WireGuard profile removed'),
      (after: 52, move: 'device list fails twice'),
      (after: 600, move: 'PC removed from the account'),
    ],
  ),
  (
    'AUDIT8516-560 a sign-in right after a sign-out, whose request is kept',
    Settings(_openVpn, start: Start.offline, renewable: true, seed: 40296981),
    [
      (after: 68, move: 'press Stop'),
      (after: 600, move: 'sign out'),
      (after: 9, move: 'press main button'),
    ],
  ),
  (
    'AUDIT8516-561 the PC wakes up after its VPN was released',
    Settings(
      _stealth,
      start: Start.fresh,
      cancelSupported: false,
      seed: 40430320,
    ),
    [
      (after: 59, move: 'press main button'),
      (after: 600, move: 'released by an administrator'),
      (after: 17, move: 'service stopped'),
      (after: 12, move: 'PC resumed'),
    ],
  ),
  (
    'AUDIT8516-562 a release that comes with a press has no order',
    Settings(
      _wireGuard,
      start: Start.connected,
      cancelSupported: false,
      seed: 40506542,
    ),
    [
      (after: 55, move: 'service answers slowly'),
      (after: 15, move: 'press Stop'),
      (after: 600, move: 'servers answer'),
      (after: 17, move: 'press main button'),
      (after: 74, move: 'network changed'),
      (after: 7, move: 'other server full'),
      (after: 16, move: 'released by an administrator'),
      (after: 5, move: 'choose the other server'),
    ],
  ),
  (
    'AUDIT8516-563 a sign-out ends, however slowly the service answers',
    Settings(_stealth, start: Start.connected, seed: 40833972),
    [
      (after: 10, move: 'service answers slowly'),
      (after: 71, move: 'disconnect fails: broker_response_timeout'),
      (after: 90, move: 'choose the other server'),
      (after: 88, move: 'connect fails: key_unavailable'),
      (after: 600, move: 'getAmneziaWg refused: 503 service_unavailable'),
      (after: 600, move: 'API back'),
      (after: 84, move: 'sign out'),
    ],
  ),
  (
    'AUDIT8516-705 a block that could not be read at once is notified after all',
    Settings(
      _wireGuard,
      start: Start.offline,
      automaticReconnect: false,
      renewable: true,
      seed: 1,
    ),
    [(after: 10, move: 'state unreadable for a minute')],
  ),
];

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const timeout = Timeout(Duration(minutes: 5));

  for (final (name, settings, steps) in _regressions) {
    test(name, () => expect(failureOf(settings, steps), isNull));
  }

  test('AUDIT8516-508 a slow or lost answer never changes the protocol', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final read in [
          'protocol read slow',
          'protocol read fails',
          'service answers slowly',
          'engines found slowly',
        ]) {
          for (final move in [
            'service stopped',
            'tunnel forgotten',
            'press Stop',
          ]) {
            for (final after in [10, 100]) {
              final settings = Settings(protocol, killSwitch: killSwitch);
              expect(
                failureOf(settings, [
                  (after: 10, move: read),
                  (after: 1, move: 'reopen the window'),
                  (after: after, move: move),
                ]),
                isNull,
              );
            }
          }
        }
      }
    }
  });

  test('AUDIT8516-512 a window never keeps a protection that is gone', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [false, true]) {
        for (final start in [Start.lost, Start.offline]) {
          for (final move in [
            'service stopped',
            'tunnel interface removed',
            'released by an administrator',
          ]) {
            final settings = Settings(
              protocol,
              start: start,
              killSwitch: killSwitch,
              automaticReconnect: false,
            );
            expect(failureOf(settings, [(after: 100, move: move)]), isNull);
          }
        }
        // Blocking IPv6 stays, and the rest goes out again.
        expect(
          failureOf(
            Settings(
              protocol,
              killSwitch: killSwitch,
              automaticReconnect: false,
            ),
            const [
              (after: 10, move: 'press Stop'),
              (after: 100, move: 'toggle IPv4 only'),
              (after: 100, move: 'press main button'),
              (after: 600, move: 'server silent'),
              (after: 600, move: 'tunnel interface removed'),
            ],
          ),
          isNull,
        );
      }
    }
  });

  test('AUDIT8516-518 nor one released while the service is stopped', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final start in [Start.connected, Start.lost, Start.restarted]) {
        for (final automaticReconnect in [false, true]) {
          for (final after in [20, 250]) {
            final settings = Settings(
              protocol,
              start: start,
              automaticReconnect: automaticReconnect,
            );
            expect(
              failureOf(settings, [
                (after: 50, move: 'service stopped for long'),
                (after: after, move: 'released by an administrator'),
              ]),
              isNull,
            );
          }
        }
      }
    }
  });

  // Another account of this PC asked for it: see the same page of the docs.
  test('AUDIT8516-519 only a press takes back a VPN that an administrator '
      'released', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final (start, before) in [
          (Start.connected, null),
          (Start.lost, null),
          (Start.offline, null),
          (Start.restarted, null),
          // An attempt then goes on, and connects.
          (Start.lost, 'servers answer'),
          (Start.offline, 'network back'),
          (Start.connected, 'service stopped'),
        ]) {
          for (final after in before == null ? [20, 200] : [2, 9, 20, 33, 70]) {
            for (final then in [null, 'network changed', 'PC resumed']) {
              expect(
                failureOf(
                  Settings(protocol, start: start, killSwitch: killSwitch),
                  [
                    if (before != null) (after: 1, move: before),
                    (after: after, move: 'released by an administrator'),
                    if (then != null) (after: 30, move: then),
                  ],
                ),
                isNull,
              );
            }
          }
        }
      }
    }
  });

  // Without a kill switch, nobody owns the VPN between two attempts.
  test(
    'AUDIT8516-616 nor one released between two attempts, or during one',
    () {
      var betweenAttempts = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final (start, before) in const [
          (Start.lost, null),
          (Start.offline, null),
          (Start.connected, 'connect fails: tunnel_failure'),
          (Start.connected, 'prepare fails: broker_unavailable'),
          (Start.connected, 'other server full'),
        ]) {
          for (var after = 5; after <= 600; after += after < 100 ? 15 : 85) {
            for (final then in [null, 'servers answer', 'network back']) {
              final steps = [
                if (before != null) (after: 1, move: before),
                if (before != null)
                  (after: 1, move: 'tunnel interface removed'),
                (after: after, move: 'released by an administrator'),
                if (then != null) (after: 5, move: then),
              ];
              final settings = Settings(
                protocol,
                start: start,
                killSwitch: false,
              );
              final run = SequenceRun(settings, steps);
              expect(run.play(), isEmpty, reason: failureOf(settings, steps));
              if (run.world.releasedBetweenAttempts) betweenAttempts++;
            }
          }
        }
      }
      expect(betweenAttempts, greaterThan(200));
    },
  );

  test('AUDIT8516-519 and that press connects, however soon it comes', () {
    var presses = 0;
    for (final protocol in VpnProtocolPreference.values) {
      for (final (killSwitch, automaticReconnect) in [
        (true, true),
        (true, false),
        (false, true),
        (false, false),
      ]) {
        for (final (start, after) in [
          (Start.connected, 200),
          (Start.lost, 90),
          (Start.lost, 200),
          (Start.lost, 330),
        ]) {
          for (final wait in [1, 6, 25, 60, 200]) {
            for (final press in ['press Retry', 'press main button']) {
              final run = SequenceRun(
                Settings(
                  protocol,
                  start: start,
                  killSwitch: killSwitch,
                  automaticReconnect: automaticReconnect,
                ),
                [
                  (after: after, move: 'released by an administrator'),
                  (after: 0, move: 'servers answer'),
                  (after: wait, move: press),
                ],
              );
              if (_lastPressConnects(run, press)) presses++;
            }
          }
        }
      }
    }
    expect(presses, greaterThan(100));
  });

  // The answer to a stop does not tell of the release.
  test('AUDIT8516-601 a stop between the release and that press changes '
      'nothing', () {
    var presses = 0;
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final opened in [null, 'reopen the window']) {
          for (final stop in [1, 8, 40]) {
            for (final wait in [1, 10, 60, 600]) {
              final run = SequenceRun(
                Settings(protocol, killSwitch: killSwitch),
                [
                  if (opened != null) (after: 10, move: opened),
                  (after: 100, move: 'released by an administrator'),
                  (after: stop, move: 'press Stop'),
                  (after: wait, move: 'press main button'),
                ],
              );
              if (_lastPressConnects(run, 'press main button')) presses++;
            }
          }
        }
      }
    }
    expect(presses, greaterThan(100));
  });

  // With the window hidden, nothing else tells that nothing protects the PC
  // or blocks its traffic any more.
  test('AUDIT8516-602 one notification tells of a release, whatever the window '
      'showed', () {
    final seen = <String>{};
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final (start, before) in [
          (Start.connected, null),
          (Start.lost, null),
          (Start.lost, 'servers answer'),
          (Start.offline, 'network back'),
          (Start.restarted, null),
          (Start.fresh, 'press main button'),
        ]) {
          for (final after in [2, 9, 20, 33, 70, 200]) {
            final run = SequenceRun(
              Settings(protocol, start: start, killSwitch: killSwitch),
              [
                if (before != null) (after: 1, move: before),
                (after: after, move: 'released by an administrator'),
              ],
            );
            final violations = run.play();
            final log = run.world.log;
            expect(violations, isEmpty, reason: log.join('\n'));
            // Nothing may have been left to release.
            final released = log.indexWhere(
              (line) => line.endsWith('s released by an administrator'),
            );
            if (released < 0) continue;
            final shown = log
                .take(released)
                .lastWhere((line) => line.contains(' shown: '))
                .split(' ')[2];
            // It opened a moment ago, and has read nothing yet.
            if (shown == 'disconnected') continue;
            seen.add(shown);
            expect(
              log
                  .skip(released)
                  .takeWhile((line) => !line.contains('==='))
                  .where((line) => line.contains(' notified: '))
                  // It had just connected.
                  .where((line) => !line.contains('VPN connecté')),
              [endsWith('interrompue de manière inattendue.')],
              reason: log.join('\n'),
            );
          }
        }
      }
    }
    expect(
      seen,
      containsAll(['connected', 'blocked', 'preparing', 'connecting']),
    );
  });

  test('AUDIT8516-509 closed right after a sign-out, it does not open that '
      'account again', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final (renewable, before) in [
        (true, 'API silent'),
        (false, 'API silent'),
        (true, 'API slow'),
        (true, 'network cut'),
        (true, 'service answers slowly'),
        // Its access is over: the session is being renewed.
        (true, _renewal),
      ]) {
        for (final after in [0, 2, 27]) {
          expect(
            failureOf(Settings(protocol, renewable: renewable), [
              if (before == _renewal) ...[
                (after: _accessEnds, move: 'API silent'),
                (after: 0, move: before),
              ] else
                (after: 1, move: before),
              (after: 10, move: 'sign out'),
              (after: after, move: 'reopen the window'),
              (after: 600, move: 'API back'),
            ]),
            isNull,
          );
        }
      }
    }
  });

  test('AUDIT8516-516 a session left behind a filter ends on the server', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final (before, after) in [
        (null, 'API back'),
        (null, 'reopen the window'),
        // Its access is over: the session is renewed.
        (_renewal, 'API back'),
        ('API silent', 'API back'),
      ]) {
        // Each one draws another answer of the filter.
        for (var seed = 1; seed <= 6; seed++) {
          expect(
            failureOf(Settings(protocol, renewable: true, seed: seed), [
              if (before != null)
                (after: before == _renewal ? _accessEnds : 1, move: before),
              if (before == 'API silent') (after: 0, move: _renewal),
              (after: 10, move: 'API behind a filter'),
              (after: 10, move: 'sign out'),
              (after: 200, move: after),
            ]),
            isNull,
          );
        }
      }
    }
  });

  // The line of the notification area stays off during a sign-in, and is drawn
  // again only when the window is told that it is over.
  test('AUDIT8516-707 a sign-in tells that it is over, however it ends', () {
    final failures = <String>[];
    for (final killSwitch in [true, false]) {
      for (final steps in [
        for (final (request, status, code, _) in apiRefusals) ...[
          for (final again in [1, 600])
            [
              (after: again, move: '$request refused: $status $code'),
              (after: 1, move: 'press main button'),
            ],
        ],
        for (final move in [
          'session refused',
          'sign out',
          'API silent',
          'API failing',
          'network cut',
          'service stopped',
          'storage write fails',
          'local key unreadable',
          'other Windows user',
        ])
          for (var after = 0; after <= 24; after += 2)
            [
              (after: 600, move: 'press main button'),
              (after: after, move: move),
            ],
      ]) {
        final failure = failureOf(
          Settings(_automatic, killSwitch: killSwitch, renewable: true),
          [(after: 10, move: 'sign out'), ...steps],
        );
        if (failure != null) failures.add(failure);
      }
    }
    expect(
      failures.map((failure) => failure.split('\n').take(3).join()),
      isEmpty,
      reason: failures.firstOrNull,
    );
  });

  // An attempt stops waiting for that answer, which then comes alone.
  test('AUDIT8516-708 an account that cannot be verified says why at once', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final api in ['API silent', 'API failing', 'API slow']) {
          for (final after in [1, 100, 300]) {
            expect(
              failureOf(
                Settings(
                  protocol,
                  killSwitch: killSwitch,
                  automaticReconnect: false,
                  launchConnect: true,
                  renewable: true,
                  seed: after,
                ),
                [
                  (after: 10, move: 'all servers silent'),
                  (after: after, move: api),
                  (after: 300, move: 'reopen the window'),
                ],
              ),
              isNull,
            );
          }
        }
      }
    }
  });

  test('AUDIT8516-520 so does one that a new sign-in replaces', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final start in [Start.fresh, Start.connected]) {
        for (final (before, after) in [
          ('press Stop', 'API back'),
          // Its access is over: the session is renewed.
          (_renewal, 'API back'),
          ('press Stop', 'reopen the window'),
        ]) {
          // Each one draws other answers of the filter.
          for (var seed = 1; seed <= 6; seed++) {
            expect(
              failureOf(
                Settings(protocol, start: start, renewable: true, seed: seed),
                [
                  (after: before == _renewal ? _accessEnds : 10, move: before),
                  (after: 100, move: 'API behind a filter'),
                  (after: 10, move: 'reopen the window'),
                  (after: 600, move: after),
                ],
              ),
              isNull,
            );
          }
        }
      }
    }
  });

  test('AUDIT8516-522 a filter never confirms that this PC is removed', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final before in ['API behind a filter', 'API silent']) {
        for (var seed = 1; seed <= 8; seed++) {
          expect(
            failureOf(Settings(protocol, renewable: seed.isEven, seed: seed), [
              (after: 100, move: before),
              (after: 10, move: 'remove this PC'),
              (after: 200, move: 'API back'),
            ]),
            isNull,
          );
        }
      }
    }
  });

  test('AUDIT8516-502 an unreadable key can be replaced to change server', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final move in ['choose the other server', 'tunnel forgotten']) {
          final settings = Settings(protocol, killSwitch: killSwitch);
          expect(
            failureOf(settings, [
              (after: 10, move: 'local key unreadable'),
              (after: 10, move: move),
            ]),
            isNull,
          );
        }
      }
    }
  });

  test('AUDIT8516-525 whenever the refusal comes during the attempt', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final (start, back) in [
          (Start.offline, 'network back'),
          (Start.lost, 'servers answer'),
        ]) {
          for (var after = 0; after <= 90; after += 3) {
            expect(
              failureOf(
                Settings(
                  protocol,
                  start: start,
                  killSwitch: killSwitch,
                  cancelSupported: after.isEven,
                ),
                [
                  (after: 600, move: 'session refused'),
                  (after: 10, move: back),
                  (after: after, move: 'refresh account'),
                ],
              ),
              isNull,
            );
          }
        }
      }
    }
  });

  test(
    'AUDIT8516-529 a profile the API refuses gives the reason of the API',
    () {
      for (final protocol in VpnProtocolPreference.values) {
        for (final killSwitch in [true, false]) {
          for (final start in [Start.connected, Start.lost]) {
            for (final profile in ['WireGuard', 'AmneziaWG', 'OpenVPN']) {
              for (final refused in ['subscription ended', 'server retired']) {
                expect(
                  failureOf(
                    Settings(protocol, start: start, killSwitch: killSwitch),
                    [
                      // The list alone does not tell that a profile is missing.
                      (
                        after: 5,
                        move: 'devices refused: 503 service_unavailable',
                      ),
                      // Stealth has to ask for them, which needs WireGuard.
                      (after: 0, move: 'Stealth entries renewed'),
                      (after: 9, move: '$profile profile removed'),
                      (after: 600, move: refused),
                    ],
                  ),
                  isNull,
                );
              }
            }
          }
        }
      }
    },
  );

  test('AUDIT8516-526 whenever the refusal stops the automatic attempts', () {
    for (final protocol in [_stealth, _automatic]) {
      for (final start in [Start.fresh, Start.connected]) {
        for (final lost in ['network cut', 'tunnel forgotten']) {
          for (var after = 0; after <= 900; after += 30) {
            expect(
              failureOf(
                Settings(
                  protocol,
                  start: start,
                  killSwitch: false,
                  launchConnect: start == Start.fresh,
                ),
                [
                  (after: 20, move: 'requestStealth refused: 404 not_found'),
                  (after: 0, move: 'WireGuard profile removed'),
                  (after: after, move: lost),
                ],
              ),
              isNull,
            );
          }
        }
      }
    }
  });

  test(
    'AUDIT8516-550 whatever comes between a release and the next Connect',
    () {
      for (final protocol in VpnProtocolPreference.values) {
        for (final killSwitch in [true, false]) {
          for (final start in [Start.connected, Start.lost]) {
            for (final before in [
              <String>[],
              ['press Stop'],
              ['reopen the window'],
              ['press Stop', 'reopen the window'],
            ]) {
              for (final lost in ['tunnel forgotten', 'server silent']) {
                for (final after in [2, 12]) {
                  expect(
                    failureOf(
                      Settings(
                        protocol,
                        start: start,
                        killSwitch: killSwitch,
                        seed: after,
                      ),
                      [
                        (after: 30, move: 'released by an administrator'),
                        for (final move in before) (after: after, move: move),
                        (after: 20, move: 'press main button'),
                        (after: 300, move: lost),
                      ],
                    ),
                    isNull,
                  );
                }
              }
            }
          }
        }
      }
    },
  );

  test('AUDIT8516-559 whatever protocol and whenever the PC is removed', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final start in Start.values) {
          for (final fails in [true, false]) {
            for (final (missing, after) in [
              ('WireGuard profile removed', 600),
              ('WireGuard profile removed', 20),
              ('AmneziaWG profile removed', 600),
              ('OpenVPN profile removed', 600),
            ]) {
              expect(
                failureOf(
                  Settings(protocol, start: start, killSwitch: killSwitch),
                  [
                    (after: 60, move: missing),
                    if (fails) (after: 50, move: 'device list fails twice'),
                    (after: after, move: 'PC removed from the account'),
                  ],
                ),
                isNull,
              );
            }
          }
        }
      }
    }
  });

  test('AUDIT8516-561 however soon after the release', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final stopped in [true, false]) {
        for (final wait in [1, 6, 12, 20, 45]) {
          for (var seed = 1; seed <= 4; seed++) {
            expect(
              failureOf(
                Settings(protocol, start: Start.connected, seed: seed),
                [
                  (after: 60, move: 'released by an administrator'),
                  if (stopped) (after: wait, move: 'service stopped'),
                  (after: wait, move: 'PC resumed'),
                ],
              ),
              isNull,
            );
          }
        }
      }
    }
  });

  test('AUDIT8516-554 nor at any moment of that opening', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final slow in [true, false]) {
          for (var seed = 1; seed <= 3; seed++) {
            for (final after in slow ? [6, 20, 40, 70, 120] : [0, 1, 2, 5]) {
              expect(
                failureOf(
                  Settings(
                    protocol,
                    start: Start.connected,
                    killSwitch: killSwitch,
                    seed: seed,
                  ),
                  [
                    if (slow) (after: 100, move: 'service answers slowly'),
                    (after: 100, move: 'reopen the window'),
                    (after: after, move: 'released by an administrator'),
                  ],
                ),
                isNull,
              );
            }
          }
        }
      }
    }
  });

  test('AUDIT8516-554 however soon after it was resumed', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final after in [30, 45, 60, 75, 90]) {
        for (final then in [5, 21]) {
          expect(
            failureOf(Settings(protocol, start: Start.restarted, seed: after), [
              (after: 10, move: 'service stopped'),
              (after: after, move: 'service stopped'),
              (after: then, move: 'released by an administrator'),
            ]),
            isNull,
          );
        }
      }
    }
  });

  test('AUDIT8516-528 whenever the window is reopened around the loss', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final slow in [true, false]) {
          for (var after = 0; after <= 300; after += 20) {
            expect(
              failureOf(
                Settings(protocol, killSwitch: killSwitch, seed: after + 1),
                [
                  if (slow) (after: 5, move: 'service answers slowly'),
                  (after: 11, move: 'network cut'),
                  (after: after, move: 'reopen the window'),
                ],
              ),
              isNull,
            );
          }
        }
      }
    }
  });

  test('AUDIT8516-530 wherever and whenever the window learnt it was gone', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final start in Start.values) {
          for (final gone in [
            ['server retired'],
            ['server full'],
            ['server retired', 'other server full'],
          ]) {
            for (final seen in [
              'refresh servers',
              'reopen the window',
              'tunnel forgotten',
              'press main button',
            ]) {
              expect(
                failureOf(
                  Settings(
                    protocol,
                    start: start,
                    killSwitch: killSwitch,
                    automaticReconnect: false,
                  ),
                  [
                    for (final move in gone) (after: 30, move: move),
                    (after: 10, move: seen),
                    (after: 100, move: 'tunnel forgotten'),
                    (after: 100, move: 'servers offered again'),
                  ],
                ),
                isNull,
              );
            }
          }
        }
      }
    }
  });

  // The service then says that it is not connected: see
  // PreparedOverRunningTunnel in network_filter_test.cpp.
  test('AUDIT8516-524 a tunnel that a prepared block holds is not shown as '
      'connected', () {
    final held = <VpnProtocolPreference>{};
    for (final protocol in VpnProtocolPreference.values) {
      for (final automaticReconnect in [true, false]) {
        for (final move in [
          'local key unreadable',
          'suspend fails: broker_response_timeout',
          'prepare answer fails: broker_response_timeout',
          'prepareOpenVpn answer fails: broker_response_timeout',
          'startMove refused: 503 service_unavailable',
        ]) {
          for (final then in ['choose the other server', 'refresh account']) {
            final run = SequenceRun(
              Settings(protocol, automaticReconnect: automaticReconnect),
              [(after: 10, move: move), (after: 10, move: then)],
            );
            expect(run.play(), isEmpty, reason: run.world.log.join('\n'));
            if (run.restedOnHeldTunnel) held.add(protocol);
          }
        }
      }
    }
    expect(held, containsAll([_wireGuard, _openVpn]));
  });

  // An access lasts fifteen minutes: it is over when the PC wakes up.
  test('AUDIT8516-600 a press connects as soon as the network is back', () {
    final failed = <String>[];
    var plays = 0;
    for (final protocol in VpnProtocolPreference.values) {
      for (final killSwitch in [true, false]) {
        for (final before in [
          ['press Stop'],
          ['press Stop', 'choose a server, not confirmed'],
          <String>[],
        ]) {
          for (final back in [5, 20, 45, 60, 100, 200]) {
            for (final press in [0, 3, 20, 60]) {
              plays++;
              final run = SequenceRun(
                Settings(
                  protocol,
                  killSwitch: killSwitch,
                  automaticReconnect: false,
                  renewable: true,
                  seed: plays,
                ),
                const [],
                course: (run) {
                  for (final move in before) {
                    moves[move]!(run);
                    run.settle(60);
                  }
                  run
                    ..sleep(const Duration(hours: 2), networkBackIn: back)
                    ..advance(back + press);
                  if (before.isEmpty) {
                    run
                      ..pressStop()
                      ..settle(60);
                  }
                  run
                    ..pressMain()
                    ..settle(120);
                  if (run.world.up) return;
                  failed.add(
                    '${protocol.name}, kill switch $killSwitch, $before, back '
                    'after ${back / 10} s, press ${press / 10} s later: '
                    '« ${run.app.errorMessage} »',
                  );
                },
              );
              expect(run.play(), isEmpty, reason: run.world.log.join('\n'));
            }
          }
        }
      }
    }
    expect(failed, isEmpty, reason: '${failed.length} of $plays');
  }, timeout: timeout);

  // Every move, from every start, with every protocol. The protections take
  // turns.
  for (final start in Start.values) {
    test('any single move, from ${start.name}', () {
      var turn = start.index;
      for (final protocol in VpnProtocolPreference.values) {
        for (final move in moves.keys) {
          final settings = Settings(
            protocol,
            start: start,
            killSwitch: turn.isEven,
            automaticReconnect: turn % 4 < 2,
            renewable: turn % 8 < 4,
          );
          turn++;
          expect(failureOf(settings, [(after: 10, move: move)]), isNull);
        }
      }
    }, timeout: timeout);
  }

  test('sequences drawn from a seed', () {
    for (var seed = 1; seed <= 300; seed++) {
      final (settings, steps) = drawSequence(seed);
      expect(failureOf(settings, steps), isNull, reason: 'seed $seed');
    }
  }, timeout: timeout);
}
