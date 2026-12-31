// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/timed_pause.dart';

/// The only reads of the Windows clock, each compared with a date that comes
/// from elsewhere or that is kept, sent or shown. None is the start of a wait.
const _dates = {
  'lib/app_controller.dart': [
    '_now = now ?? DateTime.now,',
    // The time shown since the connection, then counted on its own clock.
    'final elapsed = _now().difference(value);',
    // The end of a certificate.
    'if (notAfter != null && !notAfter.isAfter(_now())) {',
    '!notAfter.isAfter(_now().add(_openVpnRenewalWindow))) ||',
  ],
  'lib/controller/command_flow.dart': [
    // The time of a tunnel accepted by a server, stored for the next start.
    'final now = _now();',
    'final now = _now();',
  ],
  'lib/controller/openvpn_flow.dart': [
    // The end of a certificate.
    'if (fallback == null || !fallback.notAfter.isAfter(_now())) rethrow;',
    '_knownOpenVpnNotAfter(deviceId)?.isAfter(_now()) ?? false;',
    'final remaining = notAfter.difference(_now());',
  ],
  // The dates the server gives with the Stealth entries.
  'lib/controller/stealth_flow.dart': [
    '!_now().isBefore(tried.grant!.refreshAfter) ||',
    'return cache?.grant?.validUntil.isAfter(_now()) == true ? cache : null;',
    '!grant.validUntil.isAfter(_now())) {',
    '_stealth.nextAutomaticRefresh = grant.refreshAfter.isAfter(_now())',
    'final now = _now();',
    'final current = _now();',
    '!grant.validUntil.isAfter(_now())) {',
  ],
  'lib/controller/tunnel_state_flow.dart': [
    // The time shown since the connection, then counted on its own clock.
    'connectedAt = _now();',
  ],
  // A Retry-After given as a date.
  'lib/core/api_exception.dart': [
    'final clock = (now ?? DateTime.now()).toUtc();',
  ],
  'lib/core/api_client.dart': [
    '_retryAfterClock = retryAfterClock ?? DateTime.now,',
  ],
  // The day a network is remembered, stored.
  'lib/core/automatic_network_memory.dart': [
    'final now = _now().toUtc();',
    'final age = _now().toUtc().difference(attempt.since);',
  ],
  // The dates of a report and of its attempts, stored with it. The store
  // corrects them itself once the clock went back.
  'lib/core/diagnostics_controller.dart': [
    '_now = now ?? DateTime.now,',
    'final delay = at?.difference(_now().toUtc());',
    '.where((report) => _now().toUtc().isBefore(report.expiresAt))',
    'createdAt: _now(),',
    'createdAt: _now(),',
    'createdAt: _now(),',
    'if (!_now().isBefore(report.createdAt.add(const Duration(hours: 24)))) {',
    'final now = _now().toUtc();',
    'at: _now(),',
    '? _now().add(delay)',
    ': _now().add(',
    'final now = _now().toUtc();',
    'final remaining = expiries.first.difference(_now().toUtc());',
  ],
  'lib/core/diagnostic_log.dart': ['DateTime.now().toUtc().toIso8601String(),'],
  // The end of an access token.
  'lib/core/session_renewal.dart': [
    '}) : _now = now ?? DateTime.now,',
    '!_now().isBefore(expiresAt.subtract(renewalMargin));',
  ],
  // The dates written in a report, and that of the checks shown.
  'lib/diagnostic_integration.dart': [
    "'collected_at': _now().toUtc().toIso8601String(),",
    '_diagnosticObservation = (at: _now(), vpn: vpn);',
  ],
};

void main() {
  late Duration time;
  TimedPause pause() => TimedPause(const Duration(seconds: 30), () => time);

  setUp(() => time = const Duration(minutes: 7));

  test('a pause counts down, then ends', () {
    final waiting = pause();
    expect(waiting.isActive, isTrue);
    expect(waiting.remainingSeconds, 30);
    time += const Duration(seconds: 29, milliseconds: 500);
    expect(waiting.isActive, isTrue);
    expect(waiting.remainingSeconds, 1);
    time += const Duration(milliseconds: 500);
    expect(waiting.isActive, isFalse);
    expect(waiting.remaining, Duration.zero);
    expect(waiting.remainingSeconds, 0);
  });

  group('AUDIT8516-527 the Windows clock moves', () {
    late DateTime now;
    late TimedPause waiting;
    setUp(() {
      now = DateTime.utc(2026, 12, 23, 14);
      waiting = TimedPause(
        const Duration(minutes: 1),
        elapsedTimeOf(() => now),
      );
    });

    void elapse(Duration duration) {
      now = now.add(duration);
      waiting.remaining;
    }

    void setBack(Duration duration) {
      now = now.subtract(duration);
      waiting.remaining;
    }

    test('a pause that ended never starts again', () {
      elapse(const Duration(seconds: 61));
      expect(waiting.isActive, isFalse);
      setBack(const Duration(minutes: 10));
      expect(waiting.isActive, isFalse);
      // The time comes when the pause had started.
      for (var second = 0; second < 700; second++) {
        elapse(const Duration(seconds: 1));
        expect(waiting.isActive, isFalse, reason: '$now');
      }
    });

    test('a pause in progress is neither cut short nor made longer', () {
      elapse(const Duration(seconds: 20));
      setBack(const Duration(minutes: 10));
      expect(waiting.remainingSeconds, 40);
      elapse(const Duration(seconds: 39));
      expect(waiting.remainingSeconds, 1);
      elapse(const Duration(seconds: 1));
      expect(waiting.isActive, isFalse);
    });
  });

  test('AUDIT8516-527 the elapsed time of the application follows no clock '
      'that can be set', () async {
    final elapsed = elapsedTime();
    final before = elapsed();
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(elapsed(), greaterThan(before));
  });

  test('AUDIT8516-527 no wait is measured on the Windows clock', () {
    final clock = RegExp(r'\b_now\(\)|\bDateTime\.(now|timestamp)\b');
    final reads = <String, List<String>>{};
    for (final file in Directory('lib').listSync(recursive: true)) {
      final path = file.path.replaceAll('\\', '/');
      if (file is! File ||
          !path.endsWith('.dart') ||
          path.startsWith('lib/l10n/')) {
        continue;
      }
      for (final line in file.readAsLinesSync()) {
        final text = line.trim();
        if (!text.startsWith('//') && clock.hasMatch(text)) {
          (reads[path] ??= []).add(text);
        }
      }
    }
    Map<String, List<String>> sorted(Map<String, List<String>> lines) => {
      for (final MapEntry(:key, :value) in lines.entries) key: value..sort(),
    };
    expect(
      sorted(reads),
      sorted({
        for (final MapEntry(:key, :value) in _dates.entries) key: [...value],
      }),
      reason:
          'A wait belongs to a TimedPause or to _elapsed(), see '
          'lib/core/timed_pause.dart. A date goes in the list above.',
    );
  });
}
