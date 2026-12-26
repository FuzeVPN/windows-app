// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

typedef _Json = Map<String, dynamic>;

_Json _read(String path) => jsonDecode(File(path).readAsStringSync()) as _Json;

List<String> _strings(_Json? node, String name) =>
    (node?[name] as List<dynamic>? ?? const []).cast<String>();

/// A marker is a whole word unless `*` opens or closes it. Combining marks and
/// zero-width joiners belong to the word in several scripts.
RegExp? _markers(List<String> markers) {
  if (markers.isEmpty) return null;
  const letter = r'[\p{L}\p{M}\u200c\u200d]';
  return RegExp(
    markers
        .map((marker) {
          final open = marker.startsWith('*') ? '' : '(?<!$letter)';
          final close = marker.endsWith('*') ? '' : '(?!$letter)';
          return '$open${RegExp.escape(marker.replaceAll('*', ''))}$close';
        })
        .join('|'),
    unicode: true,
  );
}

bool _has(String text, String part) =>
    text.toLowerCase().contains(part.toLowerCase());

void _expectNone(List<String> faults) {
  if (faults.isEmpty) return;
  fail('${faults.length} translations to correct:\n${faults.join('\n')}');
}

void main() {
  final terminology = _read('tool/l10n/terminology.json');
  final rules = (terminology['languages'] as _Json).cast<String, _Json>();
  final source = _read('lib/l10n/catalogs/source.json').cast<String, String>();
  final installerSource = _read('installer/l10n/source.json')
      .cast<String, String>();
  final catalogs = {
    for (final code in rules.keys)
      code: _read('lib/l10n/catalogs/$code.json').cast<String, String>(),
  };
  final installerCatalogs = {
    for (final code in rules.keys)
      code: _read('installer/l10n/catalogs/$code.json').cast<String, String>(),
  };

  test('the terminology file covers every catalog', () {
    final codes = Directory('lib/l10n/catalogs')
        .listSync()
        .map((file) => file.uri.pathSegments.last.replaceAll('.json', ''))
        .where((code) => code != 'source')
        .toSet();
    expect(rules.keys.toSet(), codes);
    expect(rules, hasLength(70));
    for (final MapEntry(key: code, value: rule) in rules.entries) {
      for (final concept in ['killSwitch', 'splitTunneling']) {
        expect((rule[concept] as _Json)['term'], isNotEmpty, reason: code);
      }
      final address = rule['address'] as _Json;
      expect(
        address['register'],
        isIn(['formal', 'informal', 'neutral']),
        reason: code,
      );
      expect(address['form'], isNotEmpty, reason: code);
    }
    for (final entry in terminology['quotedLabelExceptions'] as List) {
      final exception = entry as _Json;
      expect(rules, contains(exception['language']));
      expect(source, contains(exception['label']));
      expect(exception['reason'], isNotEmpty);
    }
  });

  for (final concept in ['killSwitch', 'splitTunneling']) {
    test('AUDIT151-54 each language keeps one term for $concept', () {
      final label = (terminology[concept] as _Json)['label'] as String;
      final sourceTerm =
          (terminology[concept] as _Json)['sourceTerm'] as String;
      final faults = <String>[];
      for (final MapEntry(key: code, value: catalog) in catalogs.entries) {
        final rule = rules[code]![concept] as _Json;
        final term = rule['term'] as String;
        final forms = _strings(rule, 'forms');
        if (catalog[label]!.toLowerCase() != term.toLowerCase()) {
          faults.add('$code: $label: "${catalog[label]}" instead of "$term"');
        }
        for (final MapEntry(key: key, value: text) in catalog.entries) {
          final wrong = _strings(
            rule,
            'rejected',
          ).where((form) => _has(text, form));
          if (wrong.isNotEmpty) {
            faults.add('$code: $key: "${wrong.first}" instead of "$term"');
          } else if (_has(source[key]!, sourceTerm) &&
              !(forms.isEmpty ? [term] : forms).any(
                (form) => _has(text, form),
              )) {
            faults.add('$code: $key: "$term" is missing');
          }
        }
      }
      _expectNone(faults);
    });
  }

  test('AUDIT8516-365 a named button carries its translated label', () {
    final exceptions = (terminology['quotedLabelExceptions'] as List)
        .cast<_Json>();
    // A button is quoted, or named after "bouton" or "choisissez".
    final names = [
      RegExp('«[ \u00a0\u202f]*([^»]+?)[ \u00a0\u202f]*»'),
      RegExp(r'(?:[Bb]outon|[Cc]hoisissez) (\p{Lu}\p{L}+)', unicode: true),
    ];
    final faults = <String>[];
    void check(String code, String key, String original, String text) {
      for (final name in names) {
        for (final match in name.allMatches(original)) {
          final label = match[1]!;
          final translated = catalogs[code]![label];
          // "{device}" and Windows names are not labels of the application.
          if (translated == null || _has(text, translated)) continue;
          final justified = exceptions.any(
            (exception) =>
                exception['language'] == code &&
                exception['label'] == label &&
                _has(text, exception['form'] as String),
          );
          if (!justified) {
            faults.add('$code: $key: "$translated" is not the name used');
          }
        }
      }
    }

    for (final code in catalogs.keys) {
      for (final entry in catalogs[code]!.entries) {
        check(code, entry.key, source[entry.key]!, entry.value);
      }
      for (final entry in installerCatalogs[code]!.entries) {
        check(code, entry.key, installerSource[entry.key]!, entry.value);
      }
    }
    _expectNone(faults);
  });

  test('AUDIT8516-366 each language addresses the user in one way', () {
    final faults = <String>[];
    for (final code in rules.keys) {
      final address = rules[code]!['address'] as _Json;
      final other = _markers(_strings(address, 'rejected'));
      if (other == null) continue;
      for (final entry in [
        ...catalogs[code]!.entries,
        ...installerCatalogs[code]!.entries,
      ]) {
        // Place names such as Saint-Barthélemy hold unrelated words.
        if (entry.key.startsWith('@country:')) continue;
        final match = other.firstMatch(entry.value);
        if (match != null) {
          faults.add(
            '$code: ${entry.key}: "${match[0]}" instead of the '
            '${address['register']} "${address['form']}"',
          );
        }
      }
    }
    _expectNone(faults);
  });

  test('AUDIT8516-362 "connected" never reads as "while connecting"', () {
    final keys = source.keys
        .where((key) => key.startsWith('Connecté, '))
        .toList();
    expect(keys, isNotEmpty);
    final faults = <String>[];
    for (final MapEntry(key: code, value: catalog) in catalogs.entries) {
      final wrong = _strings(rules[code]!['connected'] as _Json?, 'rejected');
      for (final key in keys) {
        if (wrong.any(catalog[key]!.startsWith)) {
          faults.add('$code: $key: says "while connecting"');
        }
      }
      // The words which open these sentences must not come back later, where
      // the longest one describes the connection being established.
      final texts = [for (final key in keys) catalog[key]!];
      final opening = _commonWords(texts);
      if (opening.isEmpty) continue;
      final again = _markers([opening, opening.toLowerCase()])!;
      for (final key in keys) {
        if (again.allMatches(catalog[key]!).length > 1) {
          faults.add('$code: $key: repeats "$opening"');
        }
      }
    }
    _expectNone(faults);
  });
}

/// Whole words shared by the start of every text.
String _commonWords(List<String> texts) {
  final words = [for (final text in texts) text.split(RegExp(r'[ ,،、]+'))];
  final common = <String>[];
  for (var index = 0; index < words.first.length; index++) {
    if (words.any(
      (text) => index >= text.length || text[index] != words.first[index],
    )) {
      break;
    }
    common.add(words.first[index]);
  }
  return common.join(' ');
}
