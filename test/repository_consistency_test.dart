// SPDX-License-Identifier: MPL-2.0
// Nothing is kept that no longer serves: a translated message no screen shows,
// a declaration nothing calls, or a comment that points to a private document.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

String _path(File file) => file.path.replaceAll('\\', '/');

/// The sources of [roots], without the tests, the generated files and the
/// translations.
List<File> _sources(List<String> roots, List<String> extensions) => [
  for (final root in roots)
    for (final file in Directory(
      root,
    ).listSync(recursive: true).whereType<File>())
      if (extensions.any(file.path.endsWith) &&
          !_path(file).contains('/tests/') &&
          !_path(file).contains('/ephemeral/') &&
          !_path(file).contains('/generated') &&
          !_path(file).contains('/l10n/catalogs/'))
        file,
];

/// Without its comments: a member that only a comment names is not used.
String _code(File file) =>
    file.readAsStringSync().replaceAll(RegExp(r'(?<!:)//.*'), '');

Map<String, int> _words(Iterable<String> texts) {
  final counts = <String, int>{};
  for (final text in texts) {
    for (final word in RegExp(r'[A-Za-z_]\w*').allMatches(text)) {
      counts.update(word[0]!, (count) => count + 1, ifAbsent: () => 1);
    }
  }
  return counts;
}

String _at(File file, String text, int offset) =>
    '${_path(file)}:${'\n'.allMatches(text.substring(0, offset)).length + 1}';

void main() {
  test('every catalog message is shown by the application', () {
    // Adjacent literals joined, then escapes undone.
    final code =
        [
              ..._sources(['lib'], ['.dart']),
              File('tool/l10n/generate_catalogs.dart'),
            ]
            .map((file) => file.readAsStringSync())
            .join('\n')
            .replaceAll(RegExp(r"'\s*\n\s*'"), '')
            .replaceAll(r"\'", "'")
            .replaceAll(r'\$', r'$')
            .replaceAll(r'\n', '\n');
    final messages = jsonDecode(
      File('lib/l10n/catalogs/source.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    expect([
      for (final message in messages.keys)
        if (!message.startsWith('@country:') &&
            !code.contains("'$message'") &&
            !code.contains('"$message"'))
          message,
    ], isEmpty);
  });

  test('comments and pages stand without a private reference', () {
    final reference = RegExp(
      r'\b[Aa]udit,? (?:M\d|L-|v?\d|section \d)|\bAUDIT|\bL-[A-Z][a-z]|\bM\d{1,2}\b',
    );
    expect([
      for (final file in _sources(
        [
          'lib',
          'windows',
          'installer',
          'tools',
          'tool',
          'docs',
          'third_party/tray_manager',
        ],
        [
          '.dart',
          '.cpp',
          '.h',
          '.txt',
          '.cmake',
          '.wxs',
          '.ps1',
          '.psm1',
          '.md',
        ],
      ))
        for (final (index, line) in file.readAsLinesSync().indexed)
          if (reference.hasMatch(line)) '${_path(file)}:${index + 1}',
    ], isEmpty);
  });

  test('every member declared in lib is used by lib', () {
    final files = {
      for (final file in _sources(['lib'], ['.dart'])) file: _code(file),
    };
    final uses = _words(files.values);
    // An annotation says who else calls it: the framework or the tests. A
    // field of a Windows structure is there for its place.
    final member = RegExp(
      r'^ *(?!return|await|throw|else|case|external|library|\s)'
      r'(?:(?:static |final |const |late )+(?:[\w<>?, ().{}]+? )??|'
      r'[\w<>?, ().{}]+? )'
      r'(?:get |set )?([a-z]\w*)(?: =>| =(?!.*,$)|\(|;| \{)',
      multiLine: true,
    );
    expect([
      for (final MapEntry(key: file, value: text) in files.entries)
        for (final match in member.allMatches(text))
          if (uses[match[1]] == 1 &&
              match[1] != 'main' &&
              !text
                  .substring(0, match.start)
                  .trimRight()
                  .split('\n')
                  .last
                  .trimLeft()
                  .startsWith('@'))
            '${_at(file, text, match.start)} ${match[1]}',
    ], isEmpty);
  });

  test('every native function and constant is used outside the tests', () {
    final files = {
      for (final file in _sources(
        ['windows/runner', 'installer'],
        ['.h', '.cpp'],
      ))
        file: _code(file),
    };
    // Those of a namespace start their line, unlike a call or a local.
    final declaration = RegExp(
      r'^(?:\[\[nodiscard\]\] )?'
      r'(?!return|using|namespace|class|struct|enum|typedef|friend)'
      r'(?:[\w:<>,*&\[\]]+ )+[*&]?(\w+)(?:\(|\{| =|\[|;)',
      multiLine: true,
    );
    final uses = _words(files.values);
    final declared = <String, int>{};
    final places = <String, String>{};
    for (final MapEntry(key: file, value: text) in files.entries) {
      for (final match in declaration.allMatches(text)) {
        final name = match[1]!;
        declared.update(name, (count) => count + 1, ifAbsent: () => 1);
        places[name] ??= _at(file, text, match.start);
      }
    }
    expect([
      for (final MapEntry(key: name, value: count) in declared.entries)
        if (uses[name]! <= count && name != 'wWinMain') '${places[name]} $name',
    ], isEmpty);
  });

  // The build of the application leaves the fuzz harnesses out.
  test('AUDIT8516-506 every native name the fuzz harnesses use exists', () {
    final harnesses = {
      for (final file in _sources(['windows/fuzz'], ['.h', '.cpp']))
        file: _code(file),
    };
    final declared = [
      for (final text in [
        for (final file in _sources(['windows/runner'], ['.h', '.cpp']))
          _code(file),
        ...harnesses.values,
      ])
        (
          roots: {
            for (final match in RegExp(
              r'^namespace (\w+)[\w:]* \{',
              multiLine: true,
            ).allMatches(text))
              match[1],
          },
          words: _words([
            // A harness that uses a name does not declare it.
            text.replaceAll(RegExp(r'\bfuzevpn\w*(?:::\w+)+(?![\w:]* \{)'), ''),
          ]),
        ),
    ];
    final missing = <String>[];
    var names = 0;
    for (final MapEntry(key: file, value: text) in harnesses.entries) {
      final aliases = {
        for (final match in RegExp(
          r'^namespace (\w+) = (fuzevpn[\w:]*);',
          multiLine: true,
        ).allMatches(text))
          match[1]!: match[2]!,
      };
      final used = RegExp(
        '\\b(fuzevpn\\w*${aliases.keys.map((name) => '|$name').join()})'
        r'((?:::\w+)+)',
      );
      for (final match in used.allMatches(text)) {
        final root = match[1]!;
        final name = '${aliases[root] ?? root}${match[2]}';
        final parts = name.split('::');
        names++;
        if (!declared.any(
          (file) =>
              file.roots.contains(parts.first) &&
              parts.skip(1).every(file.words.containsKey),
        )) {
          missing.add('${_at(file, text, match.start)} $name');
        }
      }
    }
    expect(names, greaterThan(100));
    expect(missing, isEmpty);
  });
}
