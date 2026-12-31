// SPDX-License-Identifier: MPL-2.0
// The Dart/Windows platform contract has one source of truth,
// test/fixtures/native_channel_contract.json. This test checks it against
// both sides so neither can drift silently:
//  - the Dart bridges (MethodChannel declarations, invoked methods, handled
//    native-to-Dart calls, error-code handling, executed where Dart maps
//    codes to messages);
//  - the runner sources that register and serve each channel (channel
//    literals, dispatched method names, error codes they return, the native
//    trace vocabulary).
// A failure prints the exact difference: update the contract, and the side
// that is missing, in the same change.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/diagnostics_support.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';

import 'support/backend_support_vocabulary.dart';

const _contractPath = 'test/fixtures/native_channel_contract.json';

final Map<String, Object?> _contract =
    jsonDecode(File(_contractPath).readAsStringSync()) as Map<String, Object?>;

List<Map<String, Object?>> get _channels =>
    (_contract['channels']! as List).cast<Map<String, Object?>>();

Map<String, Object?> get _groups =>
    _contract['errorSourceGroups']! as Map<String, Object?>;

Set<String> _strings(Object? value) =>
    value == null ? <String>{} : (value as List).cast<String>().toSet();

Map<String, String> _reasons(Object? value) =>
    value == null ? <String, String>{} : (value as Map).cast<String, String>();

final _codeShape = RegExp(r'^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$');

/// Source text without comments; string and character literals are kept.
String _withoutComments(String source) {
  final out = StringBuffer();
  var i = 0;
  while (i < source.length) {
    if (source.startsWith('//', i)) {
      final end = source.indexOf('\n', i);
      i = end < 0 ? source.length : end;
    } else if (source.startsWith('/*', i)) {
      final end = source.indexOf('*/', i + 2);
      i = end < 0 ? source.length : end + 2;
    } else if (source[i] == '"' || source[i] == "'") {
      final quote = source[i];
      final start = i++;
      while (i < source.length && source[i] != quote && source[i] != '\n') {
        if (source[i] == r'\') i++;
        i++;
      }
      i = (i + 1).clamp(0, source.length);
      out.write(source.substring(start, i));
    } else {
      out.write(source[i++]);
    }
  }
  return out.toString();
}

final _sourceCache = <String, String>{};
String _source(String path) => _sourceCache.putIfAbsent(path, () {
  final file = File(path);
  expect(file.existsSync(), isTrue, reason: '$path named by $_contractPath');
  return _withoutComments(file.readAsStringSync());
});

Set<String> _literals(String text) => {
  for (final match in RegExp(r'"((?:[^"\\\n]|\\.)*)"').allMatches(text))
    match[1]!,
};

/// The argument list that starts right after an opening parenthesis at
/// [start], split at its top-level commas.
List<String> _arguments(String text, int start) {
  final arguments = <String>[];
  final current = StringBuffer();
  var depth = 1;
  var i = start;
  while (i < text.length) {
    final char = text[i];
    if (char == '"') {
      final end = RegExp(r'"(?:[^"\\\n]|\\.)*"').matchAsPrefix(text, i);
      final literal = end?[0] ?? char;
      current.write(literal);
      i += literal.length;
      continue;
    }
    if (char == '(' || char == '{' || char == '[') depth++;
    if (char == ')' || char == '}' || char == ']') {
      depth--;
      if (depth == 0) break;
    }
    if (char == ',' && depth == 1) {
      arguments.add(current.toString());
      current.clear();
    } else {
      current.write(char);
    }
    i++;
  }
  arguments.add(current.toString());
  return arguments;
}

Set<String> _codeLiterals(String text) =>
    _literals(text).where(_codeShape.hasMatch).toSet();

/// Error codes a runner source returns to Dart: the first argument of
/// Error/SetFailure/Fail/Failed (a ternary included), the code argument of
/// Fail(std::move(result), code) or Fail(failure, code, stage), the
/// `{code, message}` failure pairs, and
/// assignments to a `code` variable. With [returns], `return "code";` too
/// (classifiers and store results).
Set<String> _nativeErrorCodes(String text, {bool returns = false}) {
  final codes = <String>{};
  for (final call in RegExp(
    r'\b(?:Error|SetFailure|Fail|Failed)\s*\(',
  ).allMatches(text)) {
    final arguments = _arguments(text, call.end);
    final first = arguments.first.trim();
    if (first.startsWith('std::move(') || first == 'failure') {
      if (arguments.length > 1) codes.addAll(_codeLiterals(arguments[1]));
    } else {
      codes.addAll(_codeLiterals(first));
    }
  }
  for (final pair in RegExp(
    r'return\s*\{\s*"([a-z0-9_]+)"\s*,',
  ).allMatches(text)) {
    codes.add(pair[1]!);
  }
  for (final assignment in RegExp(r'\bcode\s*=\s*([^;]*);').allMatches(text)) {
    codes.addAll(_codeLiterals(assignment[1]!));
  }
  if (returns) {
    for (final value in RegExp(
      r'return\s+"([a-z0-9_]+)"\s*;',
    ).allMatches(text)) {
      if (_codeShape.hasMatch(value[1]!)) codes.add(value[1]!);
    }
  }
  return codes;
}

Set<String> _nativeMethods(String text) => {
  for (final match in RegExp(
    r'(?:method_name\(\)|job\.method)\s*[!=]=\s*"([A-Za-z][A-Za-z0-9]*)"',
  ).allMatches(text))
    match[1]!,
};

Set<String> _nativeToDartCalls(String text) => {
  for (final match in RegExp(
    r'\b(?:InvokeMethod|NotifyDart)\(\s*"([A-Za-z][A-Za-z0-9]*)"',
  ).allMatches(text))
    match[1]!,
};

final _dartChannel = RegExp(r"""(\w+)\s*=\s*MethodChannel\(\s*'([^']+)'""");

/// Methods each Dart file invokes, per channel name, attributed through the
/// constant holding that channel.
Map<String, Set<String>> _dartInvocations(String text) {
  final result = <String, Set<String>>{};
  for (final declaration in _dartChannel.allMatches(text)) {
    final variable = RegExp.escape(declaration[1]!);
    final methods = result.putIfAbsent(declaration[2]!, () => <String>{});
    for (final call in RegExp(
      '\\b$variable\\s*\\.\\s*invoke(?:Map|List)?Method\\s*'
      r"(?:<[^(]*?>)?\s*\(\s*'([A-Za-z][A-Za-z0-9]*)'",
    ).allMatches(text)) {
      methods.add(call[1]!);
    }
  }
  return result;
}

Set<String> _dartHandledNativeCalls(String text) => {
  for (final match in RegExp(
    r"case\s+'([A-Za-z][A-Za-z0-9]*)'\s*:",
  ).allMatches(text))
    match[1]!,
};

Iterable<File> _files(String root, bool Function(String path) accept) =>
    Directory(root)
        .listSync(recursive: true)
        .whereType<File>()
        .where((file) => accept(file.path.replaceAll(r'\', '/')));

/// The body of the first function whose signature matches [signature].
String _functionBody(String text, String signature) {
  final start = text.indexOf(signature);
  expect(start, isNot(-1), reason: 'missing `$signature`');
  final open = text.indexOf('{', start + signature.length);
  var depth = 0;
  for (var i = open; i < text.length; i++) {
    if (text[i] == '{') depth++;
    if (text[i] == '}' && --depth == 0) return text.substring(open, i + 1);
  }
  fail('unbalanced body for `$signature`');
}

void _expectSame(Set<String> actual, Set<String> expected, String what) {
  final missing = expected.difference(actual).toList()..sort();
  final unexpected = actual.difference(expected).toList()..sort();
  expect(
    missing.isEmpty && unexpected.isEmpty,
    isTrue,
    reason:
        '$what differs from $_contractPath.\n'
        '  in the contract, not found: $missing\n'
        '  found, not in the contract: $unexpected',
  );
}

Set<String> _groupCodes(Map<String, Object?> channel) => {
  for (final group in _strings(channel['errorSourceGroups']))
    ..._strings((_groups[group]! as Map)['codes']),
};

/// Every code Dart may receive on [channel]: its own and its groups'.
Set<String> _channelCodes(Map<String, Object?> channel) => {
  ..._strings(channel['errorCodes']),
  ..._groupCodes(channel),
}.difference(_reasons(channel['notEmittedOnChannel']).keys.toSet());

void main() {
  group('channels', () {
    test(
      'every channel is registered on both sides under its contract name',
      () {
        final names = {
          for (final channel in _channels) channel['name']! as String,
        };
        for (final channel in _channels) {
          final name = channel['name']! as String;
          for (final path in _strings(channel['native'])) {
            expect(
              _literals(_source(path)),
              contains(name),
              reason: '$path must register $name',
            );
          }
          final declared = _strings(
            channel['dart'],
          ).where((path) => _dartInvocations(_source(path)).containsKey(name));
          expect(
            declared.toSet(),
            _strings(channel['dart']),
            reason: 'each Dart file listed for $name declares that channel',
          );
        }
        // No channel outside the contract, on either side.
        final dartNames = <String>{
          for (final file in _files('lib', (path) => path.endsWith('.dart')))
            for (final match in _dartChannel.allMatches(
              _withoutComments(file.readAsStringSync()),
            ))
              match[2]!,
        };
        _expectSame(dartNames, names, 'MethodChannel names declared in lib/');
        final nativeNames = <String>{
          for (final file in _files(
            'windows/runner',
            (path) =>
                !path.contains('/tests/') &&
                (path.endsWith('.cpp') || path.endsWith('.h')),
          ))
            for (final literal in _literals(
              _withoutComments(file.readAsStringSync()),
            ))
              if (RegExp(r'^(?:com\.)?fuzevpn/[a-z_]+$').hasMatch(literal))
                literal,
        };
        _expectSame(nativeNames, names, 'channel names in windows/runner');
      },
    );

    for (final channel in _channels) {
      final name = channel['name']! as String;
      group(name, () {
        test('Dart invokes exactly the contract methods', () {
          final invoked = <String>{
            for (final path in _strings(channel['dart']))
              ...?_dartInvocations(_source(path))[name],
          };
          _expectSame(
            invoked,
            _strings(channel['methods']),
            '$name Dart calls',
          );
        });

        test('the runner dispatches exactly the contract methods', () {
          final handled = <String>{
            for (final path in _strings(channel['native']))
              ..._nativeMethods(_source(path)),
          }.difference(_strings(channel['nativeInternalMethods']));
          _expectSame(
            handled,
            _strings(channel['methods']),
            '$name native dispatch',
          );
        });

        test('native-to-Dart calls are handled by the Dart bridge', () {
          final sent = <String>{
            for (final path in _strings(channel['native']))
              ..._nativeToDartCalls(_source(path)),
          };
          final expected = _strings(channel['nativeToDart']);
          _expectSame(sent, expected, '$name native-to-Dart calls');
          final handled = <String>{
            for (final path in _strings(channel['dart']))
              ..._dartHandledNativeCalls(_source(path)),
          };
          expect(
            handled.containsAll(expected),
            isTrue,
            reason: '$name: Dart handles ${expected.difference(handled)}?',
          );
        });

        test('the runner returns exactly the contract error codes', () {
          final returned = <String>{
            for (final path in [
              ..._strings(channel['native']),
              ..._strings(channel['nativeErrorSources']),
            ])
              ..._nativeErrorCodes(_source(path)),
            for (final path in _strings(channel['nativeErrorReturnSources']))
              ..._nativeErrorCodes(_source(path), returns: true),
          };
          _expectSame(
            returned,
            _strings(channel['errorCodes']),
            '$name native error codes',
          );
        });

        test('Dart handles every error code it may receive', () {
          final codes = _channelCodes(channel);
          final generic = _reasons(channel['genericErrorCodes']);
          final elsewhere = _reasons(channel['handledElsewhere']);
          expect(
            codes.containsAll(generic.keys),
            isTrue,
            reason:
                '$name: stale genericErrorCodes '
                '${generic.keys.toSet().difference(codes)}',
          );
          for (final entry in elsewhere.entries) {
            expect(
              _literals(_source(entry.value).replaceAll("'", '"')),
              contains(entry.key),
              reason: '$name: ${entry.value} handles ${entry.key}',
            );
          }
          final mapping = channel['dartErrorMapping'] as String?;
          final pattern = channel['dartErrorPattern'] as Map?;
          final handlers = <String>{
            for (final path in _strings(channel['dartErrorHandlers']))
              ..._literals(_source(path).replaceAll("'", '"')),
          };
          if (pattern != null) {
            expect(
              _source(pattern['file'] as String),
              contains(pattern['pattern'] as String),
              reason: '$name: ${pattern['file']} maps ${pattern['pattern']}',
            );
          }
          final unhandled = <String>[];
          for (final code in codes) {
            if (generic.containsKey(code) || elsewhere.containsKey(code)) {
              continue;
            }
            final handled = switch (mapping) {
              'wireguard' =>
                wireGuardPlatformErrorMessage(code) !=
                    wireGuardUnidentifiedErrorMessage,
              'openvpn' =>
                openVpnPlatformErrorMessage(code) !=
                    openVpnUnidentifiedErrorMessage,
              _ =>
                handlers.contains(code) ||
                    (pattern != null &&
                        RegExp(pattern['pattern'] as String).hasMatch(code)),
            };
            if (!handled) unhandled.add(code);
          }
          expect(
            unhandled..sort(),
            isEmpty,
            reason:
                '$name: codes the runner returns that Dart shows as a '
                'generic error. Map them, or list them under '
                'genericErrorCodes with the reason.',
          );
        });
      });
    }

    test('AUDIT8516-183 the diagnostic queue sends its codes unchanged', () {
      final channel = _channels.singleWhere(
        (channel) => channel['name'] == 'fuzevpn/diagnostics_store',
      );
      final literals = _literals(
        _functionBody(
          _source('windows/runner/diagnostics_store.cpp'),
          'std::string ChannelError(const std::string& error)',
        ),
      );
      // Only the storage family is folded into one code: another prefix here
      // is a rewritten code, which neither this contract nor Dart knows.
      expect(literals.where((value) => value.endsWith('_')), ['storage_']);
      expect(
        _strings(channel['errorCodes']),
        containsAll(literals.where(_codeShape.hasMatch)),
      );
    });

    // OpenVPN enrolls this PC with its WireGuard identity (getOrCreatePublicKey),
    // so these codes of the other channel reach the OpenVPN texts too.
    test('AUDIT8516-241 the OpenVPN texts cover the identity step', () {
      final wireGuard = _channelCodes(
        (_contract['channels']! as List)
            .cast<Map<String, Object?>>()
            .singleWhere(
              (channel) => channel['dartErrorMapping'] == 'wireguard',
            ),
      );
      const identityCodes = {
        'key_unavailable',
        'network_protection_failed',
        'permission_denied',
        'runtime_unavailable',
        'storage_failure',
        'tunnel_active',
        'tunnel_failure',
      };
      expect(wireGuard, containsAll(identityCodes));
      for (final code in identityCodes) {
        expect(
          openVpnPlatformErrorMessage(code),
          allOf(
            isNot(openVpnUnidentifiedErrorMessage),
            isNot(contains('WireGuard')),
          ),
          reason: code,
        );
      }
    });

    // A service that is disabled, removed or quarantined never comes back by
    // opening the window again, and a missing file never by trying again.
    test('AUDIT151-79 a durable service failure says how to repair', () {
      for (final code in [
        'broker_unavailable',
        'service_configuration_mismatch',
        'service_install_failed',
      ]) {
        for (final message in [
          wireGuardPlatformErrorMessage(code),
          openVpnPlatformErrorMessage(code),
        ]) {
          expect(message, contains('réinstallez FuzeVPN'), reason: code);
        }
      }
    });

    test('AUDIT8516-238 a missing file is not something to retry', () {
      for (final message in [
        wireGuardPlatformErrorMessage('runtime_unavailable'),
        openVpnPlatformErrorMessage('runtime_unavailable'),
      ]) {
        expect(message, contains('antivirus'));
        expect(message, contains('réinstallez FuzeVPN'));
        expect(message, isNot(contains('Réessayez')));
      }
      for (final passing in ['broker_busy', 'maintenance_in_progress']) {
        expect(wireGuardPlatformErrorMessage(passing), contains('Réessayez'));
      }
    });

    for (final entry in _groups.entries) {
      test('the ${entry.key} error source returns exactly its codes', () {
        final group = entry.value! as Map;
        _expectSame(
          {
            for (final path in _strings(group['files']))
              ..._nativeErrorCodes(_source(path)),
          },
          _strings(group['codes']),
          '${entry.key} native error codes',
        );
      });
    }
  });

  group('native trace vocabulary', () {
    final trace = _contract['nativeTrace']! as Map<String, Object?>;
    final areaEvents = (trace['engineAreaEvents']! as Map).map(
      (area, events) => MapEntry(area as String, _strings(events)),
    );
    final operations = _strings(trace['engineOperations']);
    final suffixes = _strings(trace['engineOperationSuffixes']);
    final localOnlyEvents = _reasons(trace['localOnlyEvents']);
    final reportedEvents = _reasons(trace['reportedEvents']);

    test('the native event filter names exactly the contract vocabulary', () {
      final body = _functionBody(
        _source(trace['eventSource']! as String),
        'bool Event(std::string_view area, std::string_view value)',
      );
      _expectSame(_literals(body).where((value) => value.length > 1).toSet(), {
        ..._strings(trace['areas']),
        ..._strings(trace['brokerEvents']),
        ..._strings(trace['runtimeEvents']),
        ..._strings(trace['engineEvents']),
        for (final events in areaEvents.values) ...events,
        ...operations,
        ...suffixes,
      }, 'diagnostics_local.cpp Event()');
    });

    test('the native reader and the v1 export respect both vocabularies', () {
      final events = <(String, String)>[
        for (final event in _strings(trace['brokerEvents'])) ('broker', event),
        for (final event in _strings(trace['runtimeEvents']))
          ('runtime', event),
        for (final area in const ['wireguard', 'openvpn']) ...[
          for (final event in _strings(trace['engineEvents'])) (area, event),
          for (final operation in operations)
            for (final suffix in suffixes) (area, '${operation}_$suffix'),
          for (final event in areaEvents[area] ?? const <String>{})
            (area, event),
        ],
      ];
      for (final (area, event) in events) {
        final raw = {
          'timestamp': '2026-12-05T10:00:00.000Z',
          'area': area,
          'event': event,
        };
        final kept = DiagnosticSupport.sanitizeLocalNativeEvent(raw);
        if (localOnlyEvents.containsKey('$area/$event')) {
          expect(kept, isNull, reason: '$area/$event is local-only');
        } else {
          expect(kept, isNotNull, reason: '$area/$event is dropped by Dart');
          expect(kept!['event'], event);
        }
        final exported = DiagnosticSupport.sanitizeNativeEvent(raw);
        if (backendNativeEvents[area]?.contains(event) == true) {
          expect(exported, raw, reason: '$area/$event must survive in v1');
        } else if (reportedEvents['$area/$event']?.split('/') case [
          final reportedArea,
          final reportedEvent,
        ]) {
          expect(backendNativeEvents[reportedArea], contains(reportedEvent));
          expect(exported, {
            ...raw,
            'area': reportedArea,
            'event': reportedEvent,
          }, reason: '$area/$event is converted for v1');
          // A queued report is validated again: a second pass changes nothing.
          expect(DiagnosticSupport.sanitizeNativeEvent(exported), exported);
        } else {
          expect(exported, isNull, reason: '$area/$event is outside v1');
        }
      }
    });

    test('AUDIT151-4 AUDIT151-23 the service writes what the reader knows', () {
      final source = _source('windows/runner/privileged_broker.cpp');
      Set<String> traced(String signature) => {
        for (final name in _literals(_functionBody(source, signature)))
          if (RegExp(r'^(wireguard|openvpn)\..').hasMatch(name)) name,
      };
      final outcomes = traced(
        'void WriteSafeOperation(const std::string& operation, const char* state)',
      );
      expect(
        {for (final name in outcomes) name.split('.').last}
            .difference(operations),
        isEmpty,
      );
      // Every request that opens a tunnel leaves its outcome and its cause.
      final connects = {
        for (final name in _literals(
          _functionBody(
            source,
            'bool IsCancellableConnectMethod(const std::string& name)',
          ),
        ))
          if (name.contains('.')) name,
      };
      expect(connects, hasLength(6));
      expect(outcomes, containsAll(connects));
      final causes = traced(
        'void WriteSafeDiagnostic(const std::string& operation,',
      );
      expect(causes, containsAll(connects));
      expect(outcomes.difference(causes), {
        'wireguard.disconnect',
        'openvpn.disconnect',
      });
      // A change of location suspends the tunnel of either engine.
      expect(
        outcomes,
        containsAll([
          'wireguard.suspendForMigration',
          'openvpn.suspendForMigration',
        ]),
      );
    });

    test('AUDIT151-4 AUDIT151-23 new operations never reach the backend', () {
      Map<String, Object?> line(String event, [String? code]) => {
        'timestamp': '2026-12-23T10:00:00.000Z',
        'area': 'wireguard',
        'event': event,
        'code': ?code,
      };
      for (final operation in const [
        'connectAmneziaWg',
        'prepareAmneziaWgConnection',
        'getOrCreateAmneziaWgPublicKey',
        'resetAmneziaWgIdentity',
        'connectStealth',
        'reconnect',
      ]) {
        for (final suffix in suffixes) {
          final raw = line('${operation}_$suffix');
          expect(DiagnosticSupport.sanitizeLocalNativeEvent(raw), raw);
          expect(DiagnosticSupport.sanitizeNativeEvent(raw), isNull);
        }
      }
      // The cause itself has a place in the report.
      final cause = line('native_error', 'tunnel_failure');
      final reported = DiagnosticSupport.sanitizeNativeEvent(cause);
      expect(reported, cause);
      expect(
        backendSupportViolations({'source': 'native', ...reported!}),
        isEmpty,
      );
    });

    test('the native code filters name exactly the contract codes', () {
      final codes = _literals(
        _functionBody(
          _source(trace['codeSource']! as String),
          'bool ErrorCode(std::string_view value)',
        ),
      ).where((value) => value.length > 1).toSet();
      _expectSame(codes, _strings(trace['codes']), 'ErrorCode()');
      final openVpn = _literals(
        _functionBody(
          _source(trace['openVpnFailureSource']! as String),
          'inline const char* SafeOpenVpnFailure(std::string_view value)',
        ),
      ).difference({'other'});
      _expectSame(
        openVpn,
        _strings(trace['openVpnFailureCodes']),
        'SafeOpenVpnFailure()',
      );
    });

    test('AUDIT8516-194 the native reader knows every code of an engine', () {
      final known = {
        ..._strings(trace['codes']),
        ..._strings(trace['openVpnFailureCodes']),
        // The writers use its support spelling, certificate_invalid.
        'openvpn_client_certificate_rejected',
      };
      for (final name in const [
        'com.fuzevpn/windows_wireguard',
        'com.fuzevpn/windows_openvpn',
      ]) {
        final channel = _channels.singleWhere((c) => c['name'] == name);
        expect(
          _strings(channel['errorCodes'])
              .difference(_reasons(channel['genericErrorCodes']).keys.toSet())
              .difference(known),
          isEmpty,
          reason: '$name: ErrorCode() turns these into unknown_error',
        );
      }
    });

    test('AUDIT8516-193 a refused release keeps its cause in the report', () {
      for (final (code, area) in [
        ('tunnel_failure', 'wireguard'),
        ('network_protection_release_failed', 'wireguard'),
        ('openvpn_cleanup_failed', 'openvpn'),
      ]) {
        final raw = {
          'timestamp': '2026-12-23T10:00:00.000Z',
          'area': 'broker',
          'event': 'native_error',
          'code': code,
        };
        expect(DiagnosticSupport.sanitizeLocalNativeEvent(raw), raw);
        final reported = DiagnosticSupport.sanitizeNativeEvent(raw)!;
        expect(reported, {...raw, 'area': area, 'event': 'disconnect_failed'});
        expect(
          backendSupportViolations({'source': 'native', ...reported}),
          isEmpty,
        );
      }
    });

    test('the support reader keeps every native code in a reportable form', () {
      final reportedAs = _reasons(trace['reportedAs']);
      final localOnly = _reasons(trace['localOnlyCodes']);
      for (final code in {
        ..._strings(trace['codes']),
        ..._strings(trace['openVpnFailureCodes']),
      }) {
        final kept = DiagnosticSupport.sanitizeNativeEvent({
          'timestamp': '2026-12-05T10:00:00.000Z',
          'area': 'wireguard',
          'event': 'connect_failed',
          'code': code,
        });
        expect(kept, isNotNull, reason: 'an event carrying $code survives');
        expect(
          backendSupportViolations({'source': 'native', ...kept!}),
          isEmpty,
          reason: code,
        );
        if (localOnly.containsKey(code)) {
          expect(kept.containsKey('code'), isFalse, reason: code);
        } else {
          expect(kept['code'], reportedAs[code] ?? code, reason: code);
        }
      }
    });
  });
}
