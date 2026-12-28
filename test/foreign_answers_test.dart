// SPDX-License-Identifier: MPL-2.0
// A filter, a captive portal or a proxy answers in place of the API. Every
// request of the client meets every such answer over a real loopback
// connection, then the real controllers meet what the client makes of them.
//
// One rule judges them all: such an answer is worth no more than an API that
// cannot be reached. It confirms nothing, erases nothing, and tells nothing
// about the session, the account, this PC, a server or a protocol.
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'browser_sign_in_controller_test.dart' show browserSignInAfter;
import 'diagnostics_controller_test.dart' show reportAfter;
import 'support/connection_sequences.dart';
import 'support/connection_world.dart';
import 'support/foreign_answers.dart';
import 'windows_update_controller_test.dart' show updateCheckAfter;

/// What the person does, and the first request that meets the filter. The
/// requests before it still reach the API.
typedef _Situation = ({
  VpnProtocolPreference protocol,
  Start start,
  bool renewable,
  List<String> before,
  List<String> then,
  String from,
});

const _automatic = VpnProtocolPreference.automatic;
const _wireGuard = VpnProtocolPreference.wireGuard;
const _amneziaWg = VpnProtocolPreference.amneziaWg;
const _openVpn = VpnProtocolPreference.openVpn;
const _stealth = VpnProtocolPreference.stealth;

final _moves = <String, void Function(SequenceRun run)>{
  ...moves,
  'read the ad blocker': (run) =>
      run.whenSignedIn((app) => app.refreshDnsFilter()),
  'change the ad blocker': (run) =>
      run.whenSignedIn((app) => app.setAdBlocking(true)),
  'ask for the confirmation e-mail': (run) =>
      run.whenSignedIn((app) => app.resendVerificationEmail()),
  // An access lasts fifteen minutes, and is renewed five minutes before.
  'eleven minutes later': (run) => run.advance(6600),
  'a minute later': (run) => run.advance(600),
  'two minutes later': (run) => run.advance(1200),
};

List<_Situation> _situations(
  List<String> then,
  Map<VpnProtocolPreference, List<String>> from, {
  Start start = Start.connected,
  bool renewable = false,
  List<String> before = const [],
}) => [
  for (final MapEntry(key: protocol, value: requests) in from.entries)
    for (final request in requests)
      (
        protocol: protocol,
        start: start,
        renewable: renewable,
        before: before,
        then: then,
        from: request,
      ),
];

const _connect = ['press main button'];
const _sessionToRenew = ['eleven minutes later'];
final _everySituation = [
  ..._situations(['refresh devices'], {
    _wireGuard: ['devices', 'getStealth', 'getAmneziaWg'],
    _stealth: ['getStealth'],
  }),
  ..._situations(['refresh servers'], {
    _wireGuard: ['locations'],
  }),
  ..._situations(['refresh account'], {
    _wireGuard: ['subscription'],
  }),
  ..._situations(['read the ad blocker'], {
    _wireGuard: ['dnsFilter'],
  }),
  ..._situations(before: ['read the ad blocker'], ['change the ad blocker'], {
    _wireGuard: ['setAdBlocking'],
  }),
  ..._situations(['ask for the confirmation e-mail'], {
    _wireGuard: ['resendVerificationEmail'],
  }),
  // A connection of this PC.
  ..._situations(before: ['press Stop'], _connect, {
    _openVpn: ['getStealth', 'getAmneziaWg', 'createOpenVpn'],
  }),
  ..._situations(before: ['press Stop', 'choose openVpn'], _connect, {
    _wireGuard: ['createOpenVpn'],
  }),
  ..._situations(before: ['press Stop', 'OpenVPN profile removed'], _connect, {
    _openVpn: ['createOpenVpn'],
  }),
  ..._situations(['server keys renewed'], {
    _automatic: ['devices', 'attachWireGuard', 'requestStealth'],
    _wireGuard: ['attachWireGuard'],
    _stealth: ['requestStealth', 'attachWireGuard'],
  }),
  ..._situations(before: ['press Stop', 'server keys renewed'], _connect, {
    _automatic: ['attachWireGuard', 'requestStealth'],
    _amneziaWg: ['getAmneziaWg'],
    _stealth: ['attachWireGuard'],
  }),
  ..._situations(before: ['press Stop', 'Stealth entries renewed'], _connect, {
    _stealth: ['requestStealth'],
  }),
  ..._situations(
    before: [
      'press Stop',
      'Stealth entries renewed',
      'direct protocols blocked',
    ],
    _connect,
    {
      _automatic: ['requestStealth', 'attachWireGuard'],
    },
  ),
  ..._situations(
    before: ['press Stop', 'WireGuard profile removed', 'server keys renewed'],
    _connect,
    {
      _wireGuard: ['attachWireGuard'],
      _stealth: ['attachWireGuard'],
      _amneziaWg: ['attachAmneziaWg'],
    },
  ),
  ..._situations(before: ['press Stop', 'AmneziaWG profile removed'], _connect, {
    _amneziaWg: ['getAmneziaWg', 'attachAmneziaWg'],
  }),
  // A PC the account does not have.
  ..._situations(before: ['remove this PC'], _connect, {
    _automatic: ['registerDevice', 'attachAmneziaWg', 'requestStealth'],
    _amneziaWg: ['createAmneziaWg', 'attachWireGuard'],
    _openVpn: ['registerDevice', 'createOpenVpn'],
    _stealth: ['registerDevice', 'requestStealth'],
  }),
  // Another server.
  ..._situations(['choose the other server'], {
    _wireGuard: ['subscription', 'revokeAmneziaWg', 'registerDevice', 'devices'],
    _amneziaWg: ['revokeAmneziaWg', 'attachAmneziaWg'],
    _openVpn: ['revokeAmneziaWg', 'startMove', 'getMove'],
    _stealth: ['registerDevice', 'requestStealth'],
  }),
  ..._situations(
    before: ['press Stop', 'choose wireGuard'],
    ['choose the other server', ..._connect],
    {
      _openVpn: ['revokeOpenVpn', 'registerDevice'],
    },
  ),
  // The account.
  ..._situations(['sign out'], renewable: true, {
    _wireGuard: ['logout'],
  }),
  ..._situations(before: _sessionToRenew, ['sign out'], renewable: true, {
    _wireGuard: ['logout'],
  }),
  ..._situations(before: ['sign out'], _connect, {
    _wireGuard: ['login', 'me'],
  }),
  ..._situations(before: ['sign out'], _connect, renewable: true, {
    _wireGuard: ['me', 'renewSession'],
  }),
  ..._situations(['remove this PC'], {
    _wireGuard: ['revokeDevice'],
    _openVpn: ['revokeDevice'],
  }),
  ..._situations(before: _sessionToRenew, ['refresh devices'], renewable: true, {
    _wireGuard: ['renewSession'],
  }),
  ..._situations(before: _sessionToRenew, ['reopen the window'], renewable: true, {
    _wireGuard: ['renewSession'],
  }),
  // The next window.
  ..._situations(['reopen the window'], {
    _automatic: ['me', 'locations', 'devices', 'getStealth', 'getAmneziaWg'],
  }),
  ..._situations(before: ['press Stop'], ['reopen the window'], {
    _stealth: ['me', 'getStealth'],
  }),
  ..._situations(start: Start.restarted, ['press Retry'], {
    _openVpn: ['me', 'createOpenVpn'],
  }),
];

/// The requests that change nothing.
const _reads = {
  'devices',
  'dnsFilter',
  'getAmneziaWg',
  'getMove',
  'getStealth',
  'locations',
  'me',
  'subscription',
};

/// A filter can also let the request pass and replace only its answer. These
/// are enough: every other one is met without it.
const _hiding = {
  '200 with a page',
  '200 with a JSON object',
  '302 with a page',
  '403 with a page',
  '404 with a page',
  '409 with a page',
  '503 with a page',
};

/// What the interface shows of the account and of this PC. Behind a filter it
/// may also offer to sign in again, by design (see docs/architecture.md).
Map<String, String> _shown(SequenceRun run) {
  final app = run.app;
  return {
    'account': '${app.profile?.userId}, '
        'to verify: ${app.savedSessionVerificationPending}',
    'subscription': '${app.subscription?.status.name}',
    'this PC': '${app.currentDeviceId}',
    'devices': '${[for (final device in app.devices) device.deviceId]}',
    'servers': '${[for (final server in app.locations) server.id]}',
    'chosen server': '${app.selectedLocation?.id}',
    'chosen protocol': app.protocolPreference.name,
    'AmneziaWG': '${app.currentDeviceHasAmneziaWgProfile}',
    'Stealth': '${app.stealthAvailable}, update: ${app.stealthUpdateRequired}',
    'ad blocker': '${app.dnsFilter?.adBlocking}',
  };
}

/// What this PC keeps: its keys and the records Windows protects, but not the
/// times and the random values they hold, nor what a connection that worked
/// leaves: the protocol to try first on this network and the tunnel's clock.
Map<String, String> _kept(SequenceRun run) => {
  'keys': '${run.world.wireGuardKey} ${run.world.amneziaWgKey}',
  for (final MapEntry(:key, :value) in run.stored.entries)
    if (key != 'automatic_network_memory')
      key: _lasting(value).replaceAll(RegExp(r'"\w*tunnel_clock",?'), ''),
};

String _lasting(String record) => record.replaceAllMapped(
  RegExp(
    r'"(\w+)":"(?:\d{4}-\d\d-\d\dT[^"]*|(?!audit)[A-Za-z0-9_-]{43})"',
  ),
  (match) => '"${match[1]}"',
);

/// The only sentences that an API out of reach does not show: they say that
/// something did not work this time, and nothing about the account, this PC, a
/// server or a protocol.
const _saysNothingMore = {
  'unknown: Une connexion VPN n’a pas pu être établie. Réessayez plus tard.',
  'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.',
  'Le service de connexion est momentanément indisponible. Réessayez plus tard.',
  'Le changement de serveur est momentanément indisponible. Réessayez plus tard.',
  'Le profil AmneziaWG reçu est invalide.',
};

/// Every sentence that tells why something did not work.
Set<String> _said(SequenceRun run) {
  final app = run.app;
  final issue = app.deviceEnrollmentIssue;
  return {
    ?app.shownErrorMessage,
    if (issue != null) '${issue.kind.name}: ${issue.message}',
    ?app.subscriptionErrorMessage,
    ?app.dnsFilterErrorMessage,
    ?app.verificationEmailNotice,
    ?app.deviceErrorMessage,
    ?app.removedDeviceNotice,
    ?app.savedSessionVerificationErrorMessage,
    ?app.locationMigrationError,
    ?app.locationMigrationMessage,
    ?app.locationChoiceError,
  };
}

typedef _Course = ({
  Map<String, String> behind,
  Map<String, String> after,
  bool connected,
  Set<String> said,
  Map<String, int> asked,
  List<(String, String)> violations,
});

/// Plays [situation] with [foreign] in place of the API, or of its answers when
/// it only [hides] them, for less than a minute. Then without it, until all is
/// as [expected] or for a minute and a half.
_Course _play(
  _Situation situation,
  Object? Function(String request) foreign, {
  bool hides = false,
  Map<String, String>? expected,
}) {
  var behind = <String, String>{}, after = <String, String>{};
  var connected = false;
  final said = <String>{};
  final asked = <String, int>{};
  final run = SequenceRun(
    Settings(
      situation.protocol,
      start: situation.start,
      renewable: situation.renewable,
    ),
    const [],
    course: (run) {
      final world = run.world;
      for (final move in situation.before) {
        _moves[move]!(run);
        run.settle(60);
      }
      world
        ..foreignFrom = situation.from
        ..foreignHides = hides
        ..foreign = (request) {
          asked.update(request, (count) => count + 1, ifAbsent: () => 1);
          return foreign(request);
        };
      for (final move in situation.then) {
        _moves[move]!(run);
        run.settle(5);
      }
      // Less than the longest wait that a filter obtains.
      for (var turn = 0; turn < 10; turn++) {
        run.advance(50);
        said.addAll(_said(run));
      }
      void press() {
        if (world.up || run.app.profile == null) return;
        run.app.offersRetryWhileBlocked ? run.pressRetry() : run.pressMain();
        run.settle(60);
      }

      var pressed = false;
      connected = world.up;
      behind = {..._shown(run), ..._kept(run)};
      Map<String, String> state() => {
        'connected': '${world.up}',
        'this PC': '${world.deviceExists} ${world.deviceId}',
        'account': '${run.app.profile?.userId}',
        'issue': '${run.app.deviceEnrollmentIssue?.kind.name}',
        'session to end': _lasting(
          '${run.stored['pending_session_revocations']}',
        ),
        'connected by the next press': '$pressed',
      };
      world.api = ApiMode.ok;
      // Nothing the filter asked makes this PC wait. The automatic mode may
      // still have another protocol to try.
      if (situation.then.last == _connect.last &&
          situation.protocol != _automatic) {
        press();
      }
      pressed = world.up;
      for (var turn = 0; turn < 18; turn++) {
        run.advance(50);
        if (mapEquals(after = state(), expected)) return;
      }
      press();
      after = state();
    },
  );
  final violations = run.play();
  return (
    behind: behind,
    after: after,
    connected: connected,
    said: said,
    asked: asked,
    violations: violations,
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final names = {
    for (final MapEntry(:key, :value) in apiRequests.entries)
      if (value.$1 case final name?) name: key,
  };
  late Map<String, Map<ForeignAnswer, Outcome>> table;

  // One answer for each different effect on any request. None of the redirects
  // is followed: they make a single one.
  late List<ForeignAnswer> kinds;
  final overrides = HttpOverrides.current;
  setUpAll(() async {
    // Nothing reads this log here, and thousands of requests would write it.
    DiagnosticLog.debugFilePathOverride = '';
    HttpOverrides.global = null;
    table = await playForeignAnswers();
    kinds = {
      for (final answer in foreignAnswers.reversed)
        [
          for (final row in table.values) row[answer]!.signature,
        ].join('|').replaceAll(RegExp(r'\b30[0-378]\b'), '30x'): answer,
    }.values.toList();
  });
  tearDownAll(() {
    DiagnosticLog.debugFilePathOverride = null;
    HttpOverrides.global = overrides;
  });

  /// The different failures of [request], each with an answer that causes it.
  Iterable<(ForeignAnswer, Object)> failures(String request) => {
    for (final MapEntry(key: answer, value: outcome)
        in table[request]!.entries)
      if (outcome.error case final error?) outcome.signature: (answer, error),
  }.values;

  for (final request in apiRequests.keys) {
    test('AUDIT8516-540 $request takes none of them for the API', () {
      for (final MapEntry(key: answer, value: outcome)
          in table[request]!.entries) {
        final reason = '$answer: ${outcome.signature}';
        final error = outcome.error;
        if (error == null &&
            answer.name == '204' &&
            answeredWithoutBody.contains(request)) {
          continue;
        }
        expect(error, isNotNull, reason: reason);
        // Only a read is sent again, once, when its connection was cut.
        expect(
          outcome.received,
          lessThanOrEqualTo(error is HttpException ? 2 : 1),
          reason: reason,
        );
        if (error is! ApiException) continue;
        expect(error.apiStatus, isNull, reason: reason);
        expect(error.isUnauthorized, isFalse, reason: reason);
        expect(
          error.retryAfterSeconds,
          anyOf(isNull, inInclusiveRange(1, 60)),
          reason: reason,
        );
      }
    });
  }

  test('the situations below meet every request', () {
    expect({for (final situation in _everySituation) situation.from}, {
      ...names.keys,
    });
  });

  for (final (situation, hides) in [
    for (final situation in _everySituation) (situation, false),
    for (final situation in _everySituation)
      if (!_reads.contains(situation.from)) (situation, true),
  ]) {
    final (:protocol, :start, :renewable, :before, :then, :from) = situation;
    test(
      [
        'AUDIT8516-540 ${protocol.name}',
        if (start != Start.connected) start.name,
        if (renewable) 'renewed session',
        ...before,
        '${then.join(', ')} (from $from${hides ? ', which the API did' : ''})',
      ].join(', '),
      () {
        final unreachable = _play(
          situation,
          (_) => throw const SocketException('Simulated'),
          hides: hides,
        );
        expect(unreachable.asked, isNotEmpty);
        // Two answers that the client makes alike, for every request that any
        // course sends, have the same course.
        final sent = {from, ...unreachable.asked.keys};
        final played = <String>{};
        final found = <String, List<ForeignAnswer>>{};
        final answers = hides
            ? foreignAnswers.where((a) => _hiding.contains(a.name)).toList()
            : kinds;
        for (final answer in answers) {
          if (answer.name == '204' &&
              answeredWithoutBody.contains(names[from])) {
            continue;
          }
          if (!played.add(
            [
              for (final request in sent)
                table[names[request]]![answer]!.signature,
            ].join('|'),
          )) {
            continue;
          }
          final course = _play(situation, (request) {
            final outcome = table[names[request]]![answer]!;
            if (outcome.error case final error?) throw error;
            return outcome.value;
          }, hides: hides, expected: unreachable.after);
          sent.addAll(course.asked.keys);
          void wrong(String what) => (found[what] ??= []).add(answer);
          for (final (rule, _) in course.violations) {
            wrong(rule);
          }
          if (unreachable.connected && !course.connected) {
            wrong('is not connected');
          }
          for (final (name, expected, actual) in [
            ('behind', unreachable.behind, course.behind),
            ('after', unreachable.after, course.after),
          ]) {
            for (final key in {...expected.keys, ...actual.keys}) {
              if (expected[key] == actual[key]) continue;
              wrong('$name, $key: ${actual[key]}\n    not ${expected[key]}');
            }
          }
          for (final MapEntry(key: request, value: count)
              in course.asked.entries) {
            if (count > 2 * (unreachable.asked[request] ?? 0) + 4) {
              wrong('asks $request $count times');
            }
          }
          for (final sentence
              in course.said
                  .difference(unreachable.said)
                  .difference(_saysNothingMore)) {
            wrong('says: $sentence');
          }
        }
        expect(
          [
            for (final MapEntry(:key, :value) in found.entries)
              '$key\n    (${value.length} of ${answers.length}: '
                  '${value.take(6).join('; ')})',
          ].join('\n'),
          isEmpty,
        );
      },
    );
  }

  // What this PC already has connects it without the API, whatever answers in
  // its place, and since when.
  for (final (name, before, behind, killSwitch) in const [
    (
      'a stop, then a press',
      ['press Stop'],
      ['refresh servers', 'press main button'],
      [true, false],
    ),
    (
      'a stop, then a press, the servers read again before',
      ['press Stop', 'refresh servers', 'refresh devices'],
      ['press main button'],
      [true, false],
    ),
    (
      'the direct protocols blocked',
      ['press Stop', 'direct protocols blocked'],
      ['press main button'],
      [true, false],
    ),
    (
      'a server silent for a minute, then a press',
      ['server silent'],
      ['a minute later', 'servers answer', 'press Retry'],
      [true],
    ),
    (
      'a server silent for a minute, then the attempts',
      ['server silent'],
      ['a minute later', 'servers answer', 'two minutes later'],
      [true],
    ),
    (
      'a window opened again',
      ['press Stop'],
      ['reopen the window', 'press main button'],
      [true, false],
    ),
  ]) {
    test('AUDIT8516-605 a filter stops no connection that an API out of order '
        'lets through: $name', () {
      var connected = 0;
      for (final protocol in VpnProtocolPreference.values) {
        for (final protected in killSwitch) {
          bool connects(Object Function(String request) answer) {
            var up = false;
            final run = SequenceRun(
              Settings(protocol, killSwitch: protected),
              const [],
              course: (run) {
                void play(String move) {
                  _moves[move]!(run);
                  run.settle(60);
                }

                before.forEach(play);
                run.world
                  ..api = ApiMode.filtered
                  ..foreign = (request) => throw answer(request);
                behind.forEach(play);
                up = run.world.up;
              },
            );
            expect(run.play(), isEmpty, reason: run.world.log.join('\n'));
            return up;
          }

          final expected = connects(
            (_) => apiRefusal(503, 'service_unavailable'),
          );
          if (expected) connected++;
          for (final status in [200, 302, 401, 403, 404, 407, 429, 451, 503]) {
            expect(
              connects(
                (request) => status == 200
                    ? pageFailure(request)
                    : apiRefusal(
                        status,
                        'api_error',
                        retryAfter: status == 429 || status == 503 ? 60 : null,
                      ),
              ),
              expected,
              reason: '${protocol.name}, kill switch $protected, $status',
            );
          }
        }
      }
      expect(connected, greaterThan(1));
    });
  }

  test('AUDIT8516-545 a report keeps its place, and leaves once the API '
      'answers', () async {
    for (final (answer, failure) in failures('submitDiagnostic')) {
      final (:kept, :paused, :sent, :delivered) = await reportAfter(failure);
      expect(kept, isNotNull, reason: '$answer');
      expect(kept!.terminalCode, isNull, reason: '$answer');
      expect(paused || kept.pausedForAuth, isFalse, reason: '$answer');
      expect(sent, 1, reason: '$answer');
      expect(delivered, isTrue, reason: '$answer');
    }
  });

  test('an update check never ends without an answer of the API', () async {
    for (final (answer, failure) in failures('latestWindowsUpdate')) {
      final (:status, :kept) = await updateCheckAfter(failure);
      expect(status, WindowsUpdateStatus.error, reason: '$answer');
      expect(kept, isTrue, reason: '$answer');
    }
  });

  test('a sign-in by the browser only says that it did not work', () async {
    HttpOverrides.global = null;
    for (final (answer, failure) in failures('exchangeWindowsBrowserCode')) {
      final (:signedIn, :token, :message) = await browserSignInAfter(failure);
      expect((signedIn, token), (false, null), reason: '$answer');
      expect(
        message,
        isIn(const [
          'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
          'Le service de connexion est momentanément indisponible. Réessayez plus tard.',
          'La réponse de connexion du navigateur est invalide. Recommencez depuis FuzeVPN.',
        ]),
        reason: '$answer',
      );
    }
  });
}
