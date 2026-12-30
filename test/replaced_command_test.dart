// SPDX-License-Identifier: MPL-2.0
// A stop, a refused session or a release ends the running command and shows a
// state of its own. The command still goes on until its next answer: from then
// on, it must write nothing on screen.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// The lines of [source], formatted by dart format, where a member that takes
/// an `operationId` writes a message or a card after a wait, without having
/// checked since that this command still runs. A member that takes the run of a
/// command begins after a wait of its caller.
List<String> _uncheckedWrites(
  File source, {
  required void Function() onCommand,
}) {
  // They answer false only while the command still runs, or without waiting.
  const settled =
      '_loadChosenLocation|_refuseMissingEngine|_refuseUnsupportedStealth';
  final member = RegExp(r'^  (?!return |await |//|\}|\))\S.*\w\((.*\{)?$');
  final waits = RegExp('\\bawait (?!($settled)\\()');
  // As a statement, a transition does not tell whether it was made. A command
  // may always take its own message away.
  final checks = RegExp(
    r'_acceptConnectionOperation\(|\b(current|superseded|unfinished)\(\)|'
    r'\S.*(_transitionConnection|_markNativeConnected)\(|'
    r'^_transitionConnection\(.*\) (\{|&&|\|\|)$|'
    r'\berrorMessage == _\w+Message\)',
  );
  final writes = RegExp(
    r'^(\} else )?(errorMessage|deviceEnrollmentIssue|_refusalReason|'
    r'_migration\.error) (\?\?)?=( |$)',
  );
  // These write a message before they wait, or without waiting.
  final refusals = RegExp(
    r'\bawait (_refuseConnection|_settleFailedPreparation|'
    r'_settleFailedIdentityReset|_settleFailedReconnect|'
    r'_followReconnectPlan|_refusePausedAmneziaWg|'
    r'_waitForServerChange|_settleStealthEngineFailure|'
    r'_settleAmneziaRefusal)\(|'
    r'\b_commandRefusal\(|'
    r'^ +(_showReconnectError|_refuseChosenLocation|_applyNativeState|'
    r'_announceStoredChange|_followRunningChange)\(',
  );
  final leaves = RegExp(r'^(return|throw|rethrow|continue|break)\b');
  final found = <String>[];
  var (command, checked) = (false, true);
  // What was known where each open block began, and whether it can be left by
  // its end: the code after a block that returns did not wait for it.
  final blocks = <({bool before, bool? otherEnds, bool closure})>[];
  int? leavesAt;
  bool? both(bool? one, bool? other) =>
      one == null ? other : (other == null ? one : one && other);
  for (final (index, line) in source.readAsLinesSync().indexed) {
    final text = line.trimLeft();
    if (text.isEmpty || text.startsWith('//')) continue;
    final indent = line.length - text.length;
    if (member.hasMatch(line)) {
      (command, checked) = (false, true);
      blocks.clear();
    }
    if (RegExp(r'\bint\?? operationId\b').hasMatch(line)) {
      command = true;
      onCommand();
    }
    if (RegExp(r'\b_PreparedRun run\b').hasMatch(line)) {
      (command, checked) = (true, false);
    }
    var alternative = false;
    ({bool before, bool? otherEnds, bool closure})? closed;
    if (text.startsWith('}') && blocks.isNotEmpty) {
      closed = blocks.removeLast();
      final end = leavesAt == indent + 2 ? null : checked;
      final ends = both(closed.otherEnds, end);
      alternative = text.startsWith('} else');
      if (alternative) {
        closed = (before: closed.before, otherEnds: ends, closure: false);
        checked = closed.before;
      } else if (text.startsWith(RegExp(r'\} (on|catch|finally)\b'))) {
        closed = (before: closed.before, otherEnds: ends, closure: false);
        alternative = true;
        checked = false;
      } else {
        checked = closed.closure
            ? closed.before
            : both(ends, closed.otherEnds == null ? closed.before : null) ??
                  true;
      }
      leavesAt = null;
    }
    if (indent <= (leavesAt ?? -1) && !text.startsWith(RegExp(r'[)\]};]'))) {
      leavesAt = null;
    }
    if (leaves.hasMatch(text)) leavesAt = indent;
    if (text.startsWith(RegExp('(case .*|default|_).*:\$')) &&
        blocks.isNotEmpty) {
      checked = blocks.last.before;
    }
    if (command && !checked && refusals.hasMatch(line)) {
      found.add('${source.path}:${index + 1} $text');
    }
    if (waits.hasMatch(line)) checked = false;
    // Given to what is awaited, or only defined, a check is not made yet.
    if (checks.hasMatch(text.replaceFirst(RegExp(r'\(\) =>.*'), ''))) {
      checked = true;
    }
    if (command && !checked && writes.hasMatch(text)) {
      found.add('${source.path}:${index + 1} $text');
    }
    if (line.endsWith('{') && indent > 2) {
      final closure = line.endsWith('async {');
      blocks.add((
        before: closed != null && alternative ? closed.before : checked,
        otherEnds: alternative ? closed?.otherEnds : null,
        closure: closure,
      ));
      if (closure) checked = true;
    }
  }
  return found;
}

void main() {
  test('AUDIT8516-525 a command checks that it still runs before it writes '
      'what the window shows', () {
    var commands = 0;
    final unchecked = [
      for (final source in [
        File('lib/app_controller.dart'),
        ...Directory('lib/controller').listSync().whereType<File>(),
      ])
        ..._uncheckedWrites(source, onCommand: () => commands++),
    ];
    expect(commands, greaterThan(50));
    expect(unchecked, isEmpty);
  });

  test('a check given to what a command waits for is not one made after the '
      'wait', () {
    final folder = Directory.systemTemp.createTempSync();
    addTearDown(() => folder.deleteSync(recursive: true));
    final source = File('${folder.path}/source.dart')
      ..writeAsStringSync('''
  Future<void> _connect(int operationId) async {
    await _waitWhile(() => _acceptConnectionOperation(operationId), read);
    errorMessage = 'Late';
    await _releaseAmneziaWgLock(
      token,
      current: () => _acceptConnectionOperation(operationId),
    );
    errorMessage = 'Late';
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = 'In time';
  }
''');
    expect(_uncheckedWrites(source, onCommand: () {}), hasLength(2));
  });
}
