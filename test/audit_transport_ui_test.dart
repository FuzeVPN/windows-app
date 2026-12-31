// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_theme.dart';

import 'package:fuzevpn_windows/core/diagnostic_log.dart';

/// Where the application writes its log, which the tests keep in memory.
String? _applicationLog() {
  final redirected = DiagnosticLog.debugFilePathOverride;
  DiagnosticLog.debugFilePathOverride = null;
  final path = DiagnosticLog.filePath;
  DiagnosticLog.debugFilePathOverride = redirected;
  return path;
}

void main() {
  test(
    'diagnostics serialize asynchronous writes and redact unsafe fields',
    () async {
      expect(
        _applicationLog(),
        isNotNull,
        reason: 'Use the isolated project test runner.',
      );
      // This test writes a private file, to read it.
      final redirected = DiagnosticLog.debugFilePathOverride;
      await DiagnosticLog.flush();
      final directory = await Directory.systemTemp.createTemp('fuzevpn-log-');
      final path = '${directory.path}${Platform.pathSeparator}diagnostic.log';
      DiagnosticLog.debugFilePathOverride = path;
      addTearDown(() async {
        await DiagnosticLog.flush();
        DiagnosticLog.debugFilePathOverride = redirected;
        await directory.delete(recursive: true);
      });
      final file = File(path);
      final writes = <Future<void>>[];
      for (var i = 0; i < 30; i++) {
        writes.add(
          DiagnosticLog.record(
            area: 'audit_test',
            event: 'event_$i',
            code: 'secret with spaces',
          ),
        );
      }
      await Future.wait(writes);
      await DiagnosticLog.flush();
      final content = await file.readAsString();
      for (var i = 0; i < 30; i++) {
        expect(content, contains('event=event_$i code=redacted'));
      }
      expect(content, isNot(contains('secret with spaces')));
    },
  );

  test('a test never writes to the log of the application', () async {
    final event = 'event_$pid';
    await DiagnosticLog.record(area: 'audit_test', event: event);
    await DiagnosticLog.flush();
    final log = File(_applicationLog()!);
    expect(
      log.existsSync() ? log.readAsStringSync() : '',
      isNot(contains(event)),
    );
  });

  testWidgets('semantic text colors remain readable in both themes', (
    tester,
  ) async {
    for (final theme in [AppTheme.light(), AppTheme.dark()]) {
      late BuildContext context;
      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Builder(
            builder: (value) {
              context = value;
              return const SizedBox.shrink();
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      final colors = [
        AppTheme.successFor(context),
        AppTheme.warningFor(context),
        theme.colorScheme.error,
      ];
      for (final background in [
        theme.colorScheme.surface,
        theme.colorScheme.surfaceContainerHighest,
        theme.scaffoldBackgroundColor,
      ]) {
        for (final color in colors) {
          final a = color.computeLuminance();
          final b = background.computeLuminance();
          final ratio =
              (a > b ? a + .05 : b + .05) / (a > b ? b + .05 : a + .05);
          expect(
            ratio,
            greaterThanOrEqualTo(4.5),
            reason: '${theme.brightness} $color / $background',
          );
        }
      }
    }
  });
}
