// SPDX-License-Identifier: MPL-2.0
// The local trace is read back through a closed vocabulary: one identifier
// the application writes and the reader does not know drops the line and
// reports a healthy log as rejected. This test compares both sides, and the
// conversion to the support report's version-1 vocabulary.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/runtime_storage_diagnostics.dart';
import 'package:fuzevpn_windows/main.dart' show installGlobalErrorHandlers;

import 'support/backend_support_vocabulary.dart';

/// Functions that end in a trace line, with the field each positional
/// argument fills.
const _writers = <String, List<String>>{
  'DiagnosticLog.record': [],
  'DiagnosticLog.recordFailure': [],
  'traceControllerPhase': ['area', 'stage', 'event'],
  '_traceControllerPhase': ['area', 'stage', 'event'],
  'traceControllerFailure': ['area', 'stage'],
  '_traceControllerFailure': ['area', 'stage'],
  'traceOptionalLoad': [],
  '_traceOptionalLoad': [],
  '_traceNativeState': ['stage'],
  '_traceNativeStateFailure': ['stage'],
  '_readNativeState': [],
  '_traceSavedSessionVerification': ['event'],
  '_recordAmneziaWgApiFailure': ['event'],
  '_trace': ['event'],
  '_traceFailure': ['event'],
  '_traceRequest': ['event'],
  '_traceRequestFailure': ['event'],
  '_traceTransport': ['event'],
  '_traceTransportFailure': ['event'],
  '_tracePhase': ['phase', 'stage'],
  '_traceCheck': ['check', 'stage'],
  '_traceSuccessfulCheck': ['code'],
  'WindowsUpdateFailure': ['code'],
};
const _named = <String, String>{
  'area': 'area',
  'event': 'event',
  'stage': 'stage',
  'traceStage': 'stage',
  'code': 'code',
  'fallback': 'code',
  'completedCode': 'code',
  'family': 'family',
  'errorKind': 'error_kind',
  'reason': 'reason',
};

final _string = RegExp(r"r'[^'\n]*'|'(?:[^'\\\n]|\\.)*'");
final _identifier = RegExp(r"(?<!r)'([a-z0-9_.-]+)'");

String _withoutComments(String source) {
  final out = StringBuffer();
  var i = 0;
  while (i < source.length) {
    if (source.startsWith('//', i)) {
      final end = source.indexOf('\n', i);
      i = end < 0 ? source.length : end;
      continue;
    }
    final literal = _string.matchAsPrefix(source, i)?[0] ?? source[i];
    out.write(literal);
    i += literal.length;
  }
  return out.toString();
}

/// The arguments that start right after an opening parenthesis at [start].
List<String> _arguments(String text, int start) {
  final arguments = <String>[];
  final current = StringBuffer();
  var depth = 1;
  var i = start;
  while (i < text.length) {
    final token = _string.matchAsPrefix(text, i)?[0] ?? text[i];
    if ('([{'.contains(token)) depth++;
    if (')]}'.contains(token) && --depth == 0) break;
    if (token == ',' && depth == 1) {
      arguments.add(current.toString().trim());
      current.clear();
    } else {
      current.write(token);
    }
    i += token.length;
  }
  if (current.toString().trim().isNotEmpty) {
    arguments.add(current.toString().trim());
  }
  return arguments;
}

/// Every literal identifier lib/ gives to a trace field, with its source.
Map<(String, String), String> _written() {
  final written = <(String, String), String>{};
  final calls = RegExp(
    '(?<![\\w.])(${_writers.keys.map(RegExp.escape).join('|')})'
    r'(?:<[^()]*?>)?\(',
  );
  for (final file in Directory('lib').listSync(recursive: true)) {
    if (file is! File || !file.path.endsWith('.dart')) continue;
    final text = _withoutComments(file.readAsStringSync());
    void add(String field, String expression) {
      // A compared value is read, not written.
      final values = expression.replaceAll(RegExp(r"[!=]=\s*'[^']*'"), '');
      for (final literal in _identifier.allMatches(values)) {
        final value = literal[1]!;
        if (field == 'phase' || field == 'check') {
          for (final suffix in [
            'started',
            'completed',
            // A check has a result, and no failure.
            if (field == 'phase') 'failed',
          ]) {
            written[('event', '${value}_$suffix')] = file.path;
          }
          continue;
        }
        written[(field, value)] = file.path;
        // A native observation names its event after its stage.
        if (field == 'stage' &&
            RegExp(r'^(startup|recovery)_.*_connected$').hasMatch(value)) {
          written[('event', value)] = file.path;
          written[('event', '${value}_failed')] = file.path;
        }
      }
    }

    for (final call in calls.allMatches(text)) {
      final fields = _writers[call[1]]!;
      for (final (index, argument) in _arguments(text, call.end).indexed) {
        final name = RegExp(r'^(\w+)\s*:(?!:)').firstMatch(argument);
        if (name != null) {
          final field = _named[name[1]];
          if (field != null) add(field, argument.substring(name.end));
        } else if (index < fields.length) {
          add(fields[index], argument);
        }
      }
    }
    // A step kept in a variable before it is traced.
    for (final assignment in RegExp(
      r"\w*[sS]tage\s*=\s*((?:[\w.\s]+\?\s*'[a-z0-9_]+'\s*:\s*)?'[a-z0-9_]+')\s*;",
    ).allMatches(text)) {
      add('stage', assignment[1]!);
    }
    // Native update codes the update controller keeps as they are.
    final native = RegExp(r'const (?:allowed|localCodes) = \{([^}]*)\}');
    if (file.path.endsWith('windows_update_controller.dart')) {
      for (final codes in native.allMatches(text)) {
        add('code', codes[1]!);
      }
    }
    final category = text.indexOf('String _routeCategory(String path) => switch');
    if (category >= 0) {
      for (final value in RegExp(
        r"=>\s*('[a-z_]+')",
      ).allMatches(text.substring(category, text.indexOf('};', category)))) {
        add('code', value[1]!);
      }
    }
  }
  return written;
}

Map<String, Object?> _event(String field, Object value) => {
  'timestamp': '2026-12-21T10:00:00.000Z',
  'area': 'account',
  'event': 'failed',
  field: value,
};

Future<Map<String, Object?>> _collect(List<String> lines) async {
  final directory = await Directory.systemTemp.createTemp('fuzevpn-trace-');
  addTearDown(() => directory.delete(recursive: true));
  return LocalDiagnosticTrace.collect(
    path: '${directory.path}${Platform.pathSeparator}diagnostic.log',
    currentLines: lines,
  );
}

List<String> _since(int position) =>
    DiagnosticLog.recentLines.skip(position).toList();

/// Every line is read back, and what the report keeps of it is within v1.
Future<List<Map<String, Object?>>> _reported(List<String> lines) async {
  final collected = await _collect(lines);
  expect(collected['status'], 'absent', reason: lines.join('\n'));
  expect(collected['discarded_lines'], 0, reason: lines.join('\n'));
  final reported = [
    for (final event in collected['events']! as List)
      ?LocalDiagnosticTrace.supportEvent(event as Map),
  ];
  for (final event in reported) {
    expect(
      backendSupportViolations({'source': 'application', ...event}),
      isEmpty,
    );
    // A queued report is validated again: a second pass changes nothing.
    expect(LocalDiagnosticTrace.supportEvent(event), event);
  }
  return reported;
}

Set<String> _contractCodes(String channel) {
  final contract = jsonDecode(
    File('test/fixtures/native_channel_contract.json').readAsStringSync(),
  ) as Map<String, Object?>;
  final entry = (contract['channels']! as List).cast<Map>().singleWhere(
    (value) => value['name'] == channel,
  );
  final groups = contract['errorSourceGroups']! as Map;
  return {
    ...(entry['errorCodes'] as List).cast<String>(),
    for (final group in entry['errorSourceGroups'] as List? ?? const [])
      ...((groups[group] as Map)['codes'] as List).cast<String>(),
  }.difference({
    ...(entry['notEmittedOnChannel'] as Map? ?? const {}).keys,
    ...(entry['genericErrorCodes'] as Map? ?? const {}).keys,
  });
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('AUDIT8516-180 every identifier written in lib is read back', () {
    final written = _written();
    // The inventory itself must keep finding the calls it is meant to read.
    expect(written.length, greaterThan(250));
    expect(
      written.keys,
      containsAll([
        ('area', 'app'),
        ('event', 'finished'),
        ('event', 'manifest_failed'),
        ('event', 'uncaught_error'),
        ('stage', 'preferences_ipv4_only'),
        ('stage', 'saved_session_storage'),
        ('stage', 'tcp_connect'),
        ('code', 'superseded'),
        ('code', 'update_archive_unsafe'),
        ('code', 'update_manifest'),
      ]),
    );
    final unknown = [
      for (final MapEntry(key: (field, value), value: path) in written.entries)
        if (LocalDiagnosticTrace.sanitizeEvent(_event(field, value)) == null)
          '$field=$value ($path)',
    ]..sort();
    expect(
      unknown,
      isEmpty,
      reason:
          'Add these identifiers to LocalDiagnosticTrace, and convert in '
          'supportEvent those the backend does not accept.',
    );
  });

  test('AUDIT8516-180 the report only sends what the backend accepts', () {
    final violations = <String>[
      for (final (field, value) in _written().keys)
        if (LocalDiagnosticTrace.supportEvent(_event(field, value))
            case final Map<String, Object?> event)
          for (final problem in backendSupportViolations({
            'source': 'application',
            ...event,
          }))
            '$field=$value: $problem',
    ]..sort();
    expect(violations, isEmpty);
  });

  test('AUDIT8516-475 docs/diagnostics.md lists every conversion of a '
      'report', () {
    final page = File('docs/diagnostics.md').readAsLinesSync();
    // The names of each row, « * » standing for any end of a name.
    final rows = <(List<RegExp>, String)>[
      for (final line in page.skip(
        page.indexOf('| Local trace | Support report |') + 2,
      ).takeWhile((line) => line.startsWith('|')))
        if (line.split('|') case [_, final local, final report, _])
          (
            [
              for (final name in RegExp('`([a-z0-9_*]+)`').allMatches(local))
                RegExp('^${name[1]!.replaceAll('*', '.*')}\$'),
            ],
            report,
          ),
    ];
    expect(rows, isNotEmpty);
    final missing = <String>{};
    void convert(String field, String value, Object? reported) {
      if (reported == value) return;
      final expected = reported == null ? 'omitted' : '`$reported`';
      if (!rows.any(
        (row) =>
            row.$1.any((name) => name.hasMatch(value)) &&
            row.$2.contains(expected),
      )) {
        missing.add('$field $value: $expected');
      }
    }

    // Every name the two conversions know, whichever field carries it.
    final names = {
      for (final path in [
        'lib/core/local_diagnostic_trace.dart',
        'lib/core/diagnostics_models.dart',
      ])
        for (final name in _identifier.allMatches(
          _withoutComments(File(path).readAsStringSync()),
        ))
          name[1]!,
      ...runtimeStorageStages,
      ...secureStoreStages,
      ...DiagnosticLog.networkProtectionStages,
      ...DiagnosticLog.localFailureCodes,
      ...nativeTunnelTraceCodes,
      ...portableRefusalCodes,
    };
    for (final name in names) {
      for (final field in ['area', 'event', 'stage', 'code']) {
        final event = _event(field, name);
        if (LocalDiagnosticTrace.sanitizeEvent(event) == null) continue;
        convert(field, name, LocalDiagnosticTrace.supportEvent(event)?[field]);
      }
      // The error of a report converts its code by itself.
      final code = diagnosticCode(name);
      if (code != 'unknown_error') convert('code', name, code);
    }
    expect(missing, isEmpty);
  });

  test('AUDIT8516-180 an uncaught error reaches the support report', () async {
    final previousFlutter = FlutterError.onError;
    final previousPlatform = PlatformDispatcher.instance.onError;
    addTearDown(() {
      FlutterError.onError = previousFlutter;
      PlatformDispatcher.instance.onError = previousPlatform;
    });
    installGlobalErrorHandlers();
    final position = DiagnosticLog.recentLines.length;
    FlutterError.onError!(
      FlutterErrorDetails(
        exception: const FormatException('secret-value-1'),
        silent: true,
      ),
    );
    PlatformDispatcher.instance.onError!(
      StateError('secret-value-2'),
      StackTrace.empty,
    );
    final reported = await _reported(_since(position));
    expect(reported, hasLength(2));
    for (final event in reported) {
      expect(event['area'], 'runtime_state');
      expect(event['event'], 'error');
    }
    expect(
      reported.map((event) => event['code']),
      unorderedEquals(['invalid_response', 'unexpected_error']),
    );
  });

  test(
    'AUDIT8516-180 a server request reference stays on the device',
    () async {
      final position = DiagnosticLog.recentLines.length;
      await DiagnosticLog.record(
        area: 'account',
        event: 'failed',
        httpStatus: 500,
        serverRequestId: 'req_01-AbC.9',
      );
      await DiagnosticLog.record(
        area: 'amneziawg',
        event: 'profile_read_failed',
        httpStatus: 500,
        serverRequestId: 'req_02',
      );
      final lines = _since(position);
      expect(
        ((await _collect(lines))['events']! as List).map(
          (event) => (event as Map)['server_request_id'],
        ),
        unorderedEquals(['req_01-AbC.9', 'req_02']),
      );
      // AmneziaWG entries stay local as a whole (docs/diagnostics.md).
      final reported = await _reported(lines);
      expect(reported.single, isNot(contains('server_request_id')));
      expect(reported.single['http_status'], 500);
      for (final value in ['', 'a' * 65, 'a/b', 'person@example.invalid']) {
        expect(
          LocalDiagnosticTrace.sanitizeEvent(
            _event('server_request_id', value),
          ),
          isNull,
          reason: value,
        );
      }
    },
  );

  test('AUDIT8516-180 a closed operation keeps a truthful outcome', () async {
    for (final (event, code, outcome) in [
      // The outcome of the request has its own line just before.
      ('finished', 'current_session', null),
      ('finished', 'superseded', 'skipped'),
      ('finished', 'verification_pending', 'deferred'),
      ('finished', 'settled', 'completed'),
      ('discarded', 'superseded', 'skipped'),
    ]) {
      final position = DiagnosticLog.recentLines.length;
      await DiagnosticLog.record(
        area: 'account',
        event: event,
        stage: 'saved_session_recovery',
        code: code,
      );
      final reported = await _reported(_since(position));
      expect(
        reported.map((value) => value['event']),
        outcome == null ? isEmpty : [outcome],
        reason: '$event $code',
      );
    }
  });

  test(
    'AUDIT8516-180 startup and AmneziaWG steps keep their failure',
    () async {
      for (final (area, stage, reportedStage) in [
        ('startup', 'preferences_ipv4_only', 'preferences_security'),
        ('devices', 'amneziawg_profile_refresh', 'device_catalogue_refresh'),
      ]) {
        final position = DiagnosticLog.recentLines.length;
        await DiagnosticLog.recordFailure(
          area: area,
          event: 'failed',
          stage: stage,
          error: PlatformException(code: 'storage_io_error'),
        );
        final reported = await _reported(_since(position));
        expect(reported.single['area'], area);
        expect(reported.single['stage'], reportedStage);
        expect(reported.single['code'], 'storage_io_error');
      }
    },
  );

  test(
    'AUDIT8516-180 a cancelled diagnostic upload is no unknown line',
    () async {
      final position = DiagnosticLog.recentLines.length;
      await DiagnosticLog.record(
        area: 'api_request',
        event: 'cancelled',
        code: 'diagnostic_cancelled',
        stage: 'request',
      );
      expect((await _reported(_since(position))).single['code'], 'cancelled');
    },
  );

  test('AUDIT8516-180 a refusal keeps its reason on the device', () async {
    for (final reason in DiagnosticLog.serverAuthorizationReasons) {
      final position = DiagnosticLog.recentLines.length;
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: PlatformException(
          code: 'invalid_configuration',
          details: {'stage': 'server_authorization', 'reason': reason},
        ),
      );
      final lines = _since(position);
      final local = ((await _collect(lines))['events']! as List).single as Map;
      expect(local['stage'], 'server_authorization');
      expect(local['reason'], reason);
      final reported = (await _reported(lines)).single;
      expect(reported['code'], 'invalid_configuration');
      expect(reported, isNot(contains('reason')));
    }
  });

  test('AUDIT8516-180 a filtering step keeps its Windows error', () async {
    for (final (code, stages, reportedStage) in [
      (
        'network_protection_failed',
        DiagnosticLog.networkProtectionStages,
        'network_protection_prepare',
      ),
      (
        'openvpn_connection_failed',
        {'openvpn_native_exception'},
        'tunnel_start',
      ),
    ]) {
      for (final stage in stages) {
        final position = DiagnosticLog.recentLines.length;
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'native_connect_failed',
          error: PlatformException(
            code: code,
            details: {'stage': stage, 'win32_error': 5},
          ),
        );
        final lines = _since(position);
        expect(lines.single, contains(' stage=$stage '));
        final reported = (await _reported(lines)).single;
        expect(reported['stage'], reportedStage, reason: stage);
        expect(reported['windows_error'], 5, reason: stage);
      }
    }
  });

  for (final (name, area) in [
    ('wireguard', 'wireguard'),
    ('openvpn', 'openvpn'),
  ]) {
    test('AUDIT8516-182 the log keeps every $name connection code', () async {
      final codes = _contractCodes('com.fuzevpn/windows_$name');
      expect(codes, contains('tunnel_active'));
      if (name == 'wireguard') {
        expect(
          codes,
          containsAll([
            'stealth_transport_failed',
            'wireguard_ipv4_unavailable',
          ]),
        );
      }
      final lost = <String>[];
      for (final code in codes) {
        final position = DiagnosticLog.recentLines.length;
        await DiagnosticLog.recordFailure(
          area: area,
          event: 'native_connect_failed',
          error: PlatformException(code: code),
        );
        final lines = _since(position);
        // The log itself writes this reference under its v1 category.
        final kept = openVpnClientCertificateTraceCodes.contains(code)
            ? diagnosticCode(code)
            : code;
        if (!lines.single.contains(' code=$kept ')) lost.add(code);
        final reported = (await _reported(lines)).single;
        expect(reported['code'], isNot('unknown_error'), reason: code);
      }
      expect(lost, isEmpty);
    });
  }

  test('AUDIT8516-182 an unlisted native code cannot drop its line', () {
    expect(
      DiagnosticLog.nativeFailureCode('wireguard_ipv4_unavailable'),
      'wireguard_ipv4_unavailable',
    );
    expect(
      DiagnosticLog.nativeFailureCode('operation_cancelled'),
      'operation_cancelled',
    );
    expect(
      DiagnosticLog.nativeFailureCode('future_native_code'),
      'native_operation_failed',
    );
  });

  test('an API conflict resolved by the client is read back', () async {
    final position = DiagnosticLog.recentLines.length;
    await DiagnosticLog.recordFailure(
      area: 'wireguard',
      event: 'api_enrollment_failed',
      stage: 'enrollment',
      error: ApiException.fromResponse(
        statusCode: 409,
        body: '{"error":"device_location_locked"}',
      ),
    );
    expect((await _reported(_since(position))).single['http_status'], 409);
  });
}
