// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostics_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/diagnostics_store.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'diagnostics_api_test.dart' show syntheticReceipt;
import 'support/audit_fixtures.dart' as fixtures;

const _consentLabel =
    'Envoyer automatiquement les rapports d’erreurs importants';
const _saveFailure =
    'Ce choix n’a pas pu être enregistré. Il pourrait être perdu au redémarrage. Réessayez.';
const _localOnly =
    'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier ou l’envoyer à l’assistance.';
const _notDelivered =
    'Le rapport n’a pas pu être envoyé ou enregistré. Cela ne change pas l’état du VPN.';
const _copyKey = ValueKey('diagnostic-copy');
const _sendKey = ValueKey('diagnostic-send');

class _Diagnostics extends DiagnosticsController {
  bool saved = false;
  bool consent = false;
  bool sending = false;
  Completer<bool>? saveGate;
  Completer<Map<String, Object?>?>? runGate;
  Completer<void>? sendGate;
  int runCount = 0;
  final sent = <String>[];
  // The consent mode each sent report carries (true: manual).
  final sentManual = <bool>[];
  final queued = <QueuedDiagnosticReport>[];
  final cancelled = <String>[];
  final retried = <String>[];
  Duration? delay;
  int delayReads = 0;

  void changed() => notifyListeners();

  @override
  Duration? requestedDelay(String reportId) {
    delayReads++;
    return delay;
  }

  @override
  bool get hasSession => true;
  @override
  bool get isSending => sending;
  @override
  bool get automaticConsent => consent;
  @override
  List<QueuedDiagnosticReport> get pendingReports => List.unmodifiable(queued);
  @override
  Future<bool> setAutomaticConsent(bool enabled) async {
    final success = await (saveGate?.future ?? Future.value(saved));
    if (success) consent = enabled;
    notifyListeners();
    return success;
  }

  @override
  Future<Map<String, Object?>?> runChecks() async {
    runCount++;
    if (runGate case final gate?) return gate.future;
    return {
      'checks': [
        {'id': 'dns', 'result': 'unknown'},
      ],
    };
  }

  @override
  Future<bool> sendPreparedReport(FrozenDiagnosticReport report) async {
    sent.add(report.reportId);
    sentManual.add(report.manual);
    await sendGate?.future;
    queued.add(
      QueuedDiagnosticReport(
        report: report,
        expiresAt: report.createdAt.add(const Duration(hours: 24)),
      ),
    );
    notifyListeners();
    return false;
  }

  @override
  Future<void> cancel(String reportId) async {
    cancelled.add(reportId);
    queued.removeWhere((r) => r.reportId == reportId);
    notifyListeners();
  }

  @override
  Future<bool> retry(String reportId) async {
    retried.add(reportId);
    return false;
  }
}

class _FailingStore extends DiagnosticsStore {
  bool failRead = true;
  bool failConsent = false;
  bool failRemove = false;
  bool failEnqueue = false;

  Future<void> _answer(bool fails) async {
    if (fails) throw PlatformException(code: 'diagnostics_storage_failed');
  }

  @override
  Future<void> bindSession({
    required String? accountId,
    required int generation,
    bool purgePrevious = false,
  }) => _answer(false);
  @override
  Future<DiagnosticsStoreState> readState(int generation) async {
    await _answer(failRead);
    return const DiagnosticsStoreState();
  }

  @override
  Future<void> setConsent({required int generation, required bool enabled}) =>
      _answer(failConsent);
  @override
  Future<void> remove({required int generation, required String reportId}) =>
      _answer(failRemove);
  @override
  Future<void> enqueue({
    required int generation,
    required FrozenDiagnosticReport report,
  }) => _answer(failEnqueue);
}

/// Keeps the queued report. Its file is held once [failRemove] is set.
class _HeldAfterSendingStore extends _FailingStore {
  _HeldAfterSendingStore() {
    failRead = false;
  }

  final _queued = <QueuedDiagnosticReport>[];

  @override
  Future<DiagnosticsStoreState> readState(int generation) async {
    await super.readState(generation);
    return DiagnosticsStoreState(reports: List.of(_queued));
  }

  @override
  Future<void> enqueue({
    required int generation,
    required FrozenDiagnosticReport report,
  }) async => _queued.add(
    QueuedDiagnosticReport(
      report: report,
      expiresAt: report.createdAt.add(const Duration(hours: 24)),
    ),
  );
  @override
  Future<void> markAttempt({
    required int generation,
    required String reportId,
    required DateTime at,
    required bool automatic,
  }) async {}
  @override
  Future<void> remove({
    required int generation,
    required String reportId,
  }) async {
    await super.remove(generation: generation, reportId: reportId);
    _queued.removeWhere((report) => report.reportId == reportId);
  }
}

/// Receives the report, while another program takes hold of the local queue.
class _ReceivingApi extends fixtures.ProbeApi {
  _ReceivingApi(this.store);

  final _HeldAfterSendingStore store;
  int received = 0;

  @override
  Future<DiagnosticReceipt> submitDiagnostic({
    required String token,
    required FrozenDiagnosticReport report,
    DiagnosticRequestCancellation? cancellation,
  }) async {
    received++;
    store
      ..failRead = true
      ..failRemove = true;
    return DiagnosticReceipt.fromJson(
      Map<String, dynamic>.from(syntheticReceipt(report.reportId)),
      expectedClientId: report.reportId,
      httpStatus: 201,
    );
  }
}

/// Counts how many times the report is written out.
class _CountedReport extends Fake implements FrozenDiagnosticReport {
  _CountedReport(this._report);

  final FrozenDiagnosticReport _report;
  int written = 0;

  @override
  String get reportId => _report.reportId;
  @override
  Map<String, Object?> get json {
    written++;
    return _report.json;
  }
}

class _UiController extends AppController {
  _UiController(DiagnosticsController diagnostics, {super.now})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        diagnostics: diagnostics,
      ) {
    language = AppLanguage.french;
    profile = fixtures.account;
    section = AppSection.help;
    isInitialized = true;
  }

  @override
  Future<void> initialize() async {}

  void changeAccount() {
    profile = const UserProfile(
      userId: 'second-synthetic-account',
      email: 'second@example.invalid',
      firstName: 'Second',
      emailVerified: true,
    );
    notifyListeners();
  }

  void rebuild() => notifyListeners();
}

Future<void> _mount(WidgetTester tester, _UiController app) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1280, 1000);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(app.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
}

Future<void> _waitForDiagnostic(_UiController app) async {
  final deadline = Stopwatch()..start();
  while (app.diagnosticRunning || app.diagnosticExportRunning) {
    if (deadline.elapsed > const Duration(seconds: 10)) {
      throw StateError('Diagnostic did not complete.');
    }
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
}

void main() {
  test(
    'AUDIT-D05 cancelling a queued report clears its pending message',
    () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final delivery = _Diagnostics();
      final app = _UiController(delivery);
      addTearDown(app.dispose);
      await app.runCompleteDiagnostic();
      expect(app.canSendCompleteDiagnostic, isTrue);
      await app.sendCompleteDiagnostic();
      final id = delivery.queued.single.reportId;
      final pending = app.diagnosticMessage;
      expect(pending, 'Diagnostic complet conservé, en attente d’envoi.');
      await app.cancelDiagnostic(id);
      expect(app.diagnosticDeliveries, isEmpty);
      expect(app.diagnosticMessage, isNot(pending));
    },
  );

  for (final (attempts, paused, message) in [
    (0, false, 'Diagnostic complet conservé, en attente d’envoi.'),
    (4, false, 'Diagnostic complet conservé, en attente d’envoi.'),
    (5, false, 'Envoi suspendu : réessayez manuellement.'),
    (1, true, 'Envoi suspendu : reconnectez-vous au même compte.'),
  ]) {
    test(
      'AUDIT8516-186 the main message agrees with the delivery card '
      '($attempts attempts, account ${paused ? 'paused' : 'active'})',
      () async {
        TestWidgetsFlutterBinding.ensureInitialized();
        final delivery = _Diagnostics();
        final app = _UiController(delivery);
        addTearDown(app.dispose);
        await app.runCompleteDiagnostic();
        await app.sendCompleteDiagnostic();
        final queued = delivery.queued.removeLast();
        delivery.queued.add(
          QueuedDiagnosticReport(
            report: queued.report,
            expiresAt: queued.expiresAt,
            attempts: attempts,
            automaticAttempts: attempts,
            pausedForAuth: paused,
          ),
        );
        delivery.changed();
        expect(app.diagnosticMessage, message);
        if (attempts == 5) {
          // The user asked for a retry, which goes after a short wait.
          delivery
            ..delay = const Duration(seconds: 5)
            ..changed();
          expect(
            app.diagnosticMessage,
            'Diagnostic complet conservé, en attente d’envoi.',
          );
          delivery
            ..delay = null
            ..changed();
          expect(app.diagnosticMessage, message);
        }
        await app.cancelDiagnostic(queued.reportId);
        expect(app.diagnosticMessage, isNull);
      },
    );
  }

  test('AUDIT8516-185 a retry the server holds back shows its wait', () {
    TestWidgetsFlutterBinding.ensureInitialized();
    final diagnostics = _Diagnostics();
    final app = _UiController(diagnostics);
    addTearDown(app.dispose);
    final report = diagnostics.prepareManualReport()!;
    diagnostics.queued.add(
      QueuedDiagnosticReport(
        report: report,
        expiresAt: report.createdAt.add(const Duration(hours: 24)),
        attempts: 5,
        automaticAttempts: 5,
      ),
    );
    String shown() =>
        AppStrings.forLanguage(AppLanguage.french)
            .text(app.diagnosticDeliveries.single.status);
    expect(shown(), 'Envoi suspendu : réessayez manuellement.');
    diagnostics.delay = const Duration(milliseconds: 41200);
    expect(shown(), 'Délai avant réessai : 42 s.');
    expect(app.diagnosticDeliveries.single.retryable, isTrue);
  });

  testWidgets('AUDIT8516-377 the wait of a report counts down while its card '
      'shows it', (tester) async {
    final diagnostics = _Diagnostics();
    final report = diagnostics.prepareManualReport()!;
    diagnostics.queued.add(
      QueuedDiagnosticReport(
        report: report,
        expiresAt: report.createdAt.add(const Duration(hours: 24)),
      ),
    );
    final app = _UiController(diagnostics);
    // Nothing notifies the page: only its own timer can read the delay again.
    Future<bool> readsAgain() async {
      final before = diagnostics.delayReads;
      await tester.pump(const Duration(seconds: 5));
      return diagnostics.delayReads != before;
    }

    await _mount(tester, app);
    expect(find.text('Rapport en attente d’envoi.'), findsOneWidget);
    expect(await readsAgain(), isFalse);

    diagnostics
      ..delay = const Duration(seconds: 3)
      ..changed();
    await tester.pump();
    for (final seconds in [3, 2, 1]) {
      expect(find.text('Délai avant réessai : $seconds s.'), findsOneWidget);
      diagnostics.delay = Duration(seconds: seconds - 1);
      if (seconds == 1) diagnostics.delay = null;
      await tester.pump(const Duration(seconds: 1));
    }
    expect(find.text('Rapport en attente d’envoi.'), findsOneWidget);
    expect(await readsAgain(), isFalse);

    // Neither a hidden window nor another page keeps counting.
    diagnostics
      ..delay = const Duration(seconds: 40)
      ..changed();
    await tester.pump();
    expect(await readsAgain(), isTrue);
    for (final state in [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
    ]) {
      tester.binding.handleAppLifecycleStateChanged(state);
    }
    expect(await readsAgain(), isFalse);
    diagnostics.delay = const Duration(seconds: 20);
    for (final state in [
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ]) {
      tester.binding.handleAppLifecycleStateChanged(state);
    }
    await tester.pump();
    expect(find.text('Délai avant réessai : 20 s.'), findsOneWidget);
    expect(await readsAgain(), isTrue);
    app
      ..section = AppSection.settings
      ..rebuild();
    await tester.pumpAndSettle();
    expect(await readsAgain(), isFalse);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('paused delivery resumes the existing report from its card', (
    tester,
  ) async {
    final diagnostics = _Diagnostics();
    final report = diagnostics.prepareManualReport()!;
    diagnostics.queued.add(
      QueuedDiagnosticReport(
        report: report,
        expiresAt: report.createdAt.add(const Duration(hours: 24)),
        attempts: 6,
        automaticAttempts: 5,
      ),
    );
    final app = _UiController(diagnostics);
    await _mount(tester, app);
    expect(
      find.text('Envoi suspendu : réessayez manuellement.'),
      findsOneWidget,
    );
    final retry = find.widgetWithText(TextButton, 'Réessayer');
    expect(retry, findsOneWidget);
    await tester.ensureVisible(retry);
    await tester.tap(retry);
    await tester.pumpAndSettle();
    expect(diagnostics.retried, [report.reportId]);
    expect(diagnostics.queued.single.report, same(report));
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final blocked in ['authentication', 'terminal', 'sending']) {
    testWidgets('$blocked delivery does not offer a manual retry', (
      tester,
    ) async {
      final diagnostics = _Diagnostics()..sending = blocked == 'sending';
      final report = diagnostics.prepareManualReport()!;
      diagnostics.queued.add(
        QueuedDiagnosticReport(
          report: report,
          expiresAt: report.createdAt.add(const Duration(hours: 24)),
          attempts: 6,
          automaticAttempts: 5,
          pausedForAuth: blocked == 'authentication',
          terminalCode: blocked == 'terminal' ? 'invalid_diagnostic' : null,
        ),
      );
      await _mount(tester, _UiController(diagnostics));
      expect(find.widgetWithText(TextButton, 'Réessayer'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  testWidgets(
    'the Diagnostics tab holds the consent and discloses when it sends',
    (tester) async {
      final app = _UiController(_Diagnostics());
      await _mount(tester, app);
      final run = find.widgetWithText(FilledButton, 'Diagnostic');
      expect(run, findsOneWidget);
      expect(find.byType(CheckboxListTile), findsNothing);
      final consent = find.widgetWithText(SwitchListTile, _consentLabel);
      expect(consent, findsOneWidget);
      expect(tester.widget<SwitchListTile>(consent).value, isFalse);
      expect(tester.widget<SwitchListTile>(consent).onChanged, isNotNull);
      // The switch sits in the Diagnostic surface, above its action.
      expect(
        tester.getBottomLeft(consent).dy,
        lessThanOrEqualTo(tester.getTopLeft(run).dy),
      );
      for (final oldAction in [
        'Diagnostiquer',
        'Consulter le rapport',
        'Consulter le diagnostic',
        'Chronologie locale',
        'Copier le diagnostic local',
        'Copier le diagnostic complet',
        'Envoyer ce rapport',
      ]) {
        expect(find.text(oldAction), findsNothing);
      }
      // Nothing has been collected yet, so nothing can be copied or sent.
      expect(find.byKey(_copyKey), findsNothing);
      expect(find.byKey(_sendKey), findsNothing);
      expect(
        find.textContaining('puis les transmet à l’assistance FuzeVPN'),
        findsNothing,
      );
      expect(
        find.textContaining(
          'les compteurs de trafic et les journaux techniques sur cet appareil. Ils ne sont transmis à l’assistance FuzeVPN que lorsque vous appuyez sur « Envoyer ».',
        ),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('no settings category holds the diagnostic consent', (
    tester,
  ) async {
    final app = _UiController(_Diagnostics())..section = AppSection.settings;
    await _mount(tester, app);
    for (final category in ['general', 'connection', 'privacy', 'updates']) {
      await tester.tap(find.byKey(ValueKey('settings-category-$category')));
      await tester.pumpAndSettle();
      expect(
        find.widgetWithText(SwitchListTile, _consentLabel),
        findsNothing,
        reason: category,
      );
    }
    expect(find.text('Rapports techniques facultatifs.'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'the Diagnostics tab reports a failed consent save and clears it after retry',
    (tester) async {
      final diagnostics = _Diagnostics();
      final app = _UiController(diagnostics);
      await _mount(tester, app);
      final control = find.widgetWithText(SwitchListTile, _consentLabel);
      await tester.ensureVisible(control);
      await tester.pumpAndSettle();
      await tester.tap(control);
      await tester.pumpAndSettle();
      expect(find.text(_saveFailure), findsOneWidget);
      expect(tester.widget<SwitchListTile>(control).value, isFalse);
      diagnostics.saved = true;
      await tester.tap(control);
      await tester.pumpAndSettle();
      expect(find.text(_saveFailure), findsNothing);
      expect(tester.widget<SwitchListTile>(control).value, isTrue);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('late consent failure from a previous account is not displayed', (
    tester,
  ) async {
    final diagnostics = _Diagnostics()..saveGate = Completer<bool>();
    final app = _UiController(diagnostics);
    await _mount(tester, app);
    final control = find.widgetWithText(SwitchListTile, _consentLabel);
    await tester.ensureVisible(control);
    await tester.pumpAndSettle();
    await tester.tap(control);
    await tester.pump();
    expect(tester.widget<SwitchListTile>(control).onChanged, isNull);
    app.changeAccount();
    await tester.pump();
    diagnostics.saveGate!.complete(false);
    await tester.pumpAndSettle();
    expect(find.text(_saveFailure), findsNothing);
    expect(tester.widget<SwitchListTile>(control).onChanged, isNotNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'with automatic consent the complete diagnostic still waits for Envoyer, tagged manual, and delivery can be cancelled',
    (tester) async {
      final diagnostics = _Diagnostics()..consent = true;
      final app = _UiController(diagnostics);
      await _mount(tester, app);
      expect(
        tester
            .widget<SwitchListTile>(
              find.widgetWithText(SwitchListTile, _consentLabel),
            )
            .value,
        isTrue,
      );
      await tester.runAsync(() async {
        await tester.tap(find.widgetWithText(FilledButton, 'Diagnostic'));
        await _waitForDiagnostic(app);
      });
      await tester.pumpAndSettle();
      final created = app.preparedDiagnosticReport!.reportId;
      // The automatic setting covers only short error reports: the complete
      // report (logs, traffic counters) is never sent without Envoyer.
      expect(diagnostics.sent, isEmpty);
      expect(diagnostics.queued, isEmpty);
      expect(find.text(_localOnly), findsOneWidget);
      expect(find.byKey(_copyKey), findsOneWidget);
      final send = find.byKey(_sendKey);
      expect(send, findsOneWidget);
      await tester.ensureVisible(send);
      await tester.tap(send);
      await tester.pumpAndSettle();
      // Sent by the user's explicit action: "manual" is then accurate.
      expect(diagnostics.sent, [created]);
      expect(diagnostics.sentManual, [true]);
      expect(diagnostics.queued.single.reportId, created);
      expect(
        find.text('Diagnostic complet conservé, en attente d’envoi.'),
        findsOneWidget,
      );
      expect(find.text('Rapport en attente d’envoi.'), findsOneWidget);
      expect(find.text('Diagnostic complet'), findsOneWidget);
      expect(find.byKey(_sendKey), findsNothing);
      final cancel = find.widgetWithText(TextButton, 'Annuler l’envoi');
      await tester.ensureVisible(cancel);
      await tester.tap(cancel);
      await tester.pumpAndSettle();
      expect(diagnostics.cancelled, [created]);
      expect(diagnostics.queued, isEmpty);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  /// The label of the control that has the keyboard focus.
  String focusedLabel(WidgetTester tester) => tester
      .widgetList<Text>(
        find.descendant(
          of: find.byElementPredicate(
            (element) => element == FocusManager.instance.primaryFocus!.context,
          ),
          matching: find.byType(Text),
        ),
      )
      .first
      .data!;

  Future<void> press(WidgetTester tester, LogicalKeyboardKey key) async {
    await tester.runAsync(() => tester.sendKeyEvent(key));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 200));
  }

  testWidgets('AUDIT8516-209 a second press on the running diagnostic does '
      'not change the consent', (tester) async {
    final diagnostics = _Diagnostics()
      ..saved = true
      ..runGate = Completer<Map<String, Object?>?>();
    final app = _UiController(diagnostics);
    await _mount(tester, app);
    Focus.of(tester.element(find.text(_consentLabel))).requestFocus();
    await tester.pump();
    await press(tester, LogicalKeyboardKey.tab);
    expect(focusedLabel(tester), 'Diagnostic');

    await press(tester, LogicalKeyboardKey.enter);
    expect(focusedLabel(tester), 'Diagnostic en cours…');
    await press(tester, LogicalKeyboardKey.enter);
    expect(diagnostics.consent, isFalse);
    expect(diagnostics.runCount, 1);

    await tester.runAsync(() async {
      diagnostics.runGate!.complete({'checks': const <Object?>[]});
      await _waitForDiagnostic(app);
    });
    await tester.pumpAndSettle();
    expect(focusedLabel(tester), 'Diagnostic');
    diagnostics.runGate = Completer<Map<String, Object?>?>();
    await press(tester, LogicalKeyboardKey.enter);
    expect(diagnostics.runCount, 2);
    expect(diagnostics.consent, isFalse);
    await tester.runAsync(() async {
      diagnostics.runGate!.complete(null);
      await _waitForDiagnostic(app);
    });
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('AUDIT8516-209 the consent keeps the focus while it is saved', (
    tester,
  ) async {
    final diagnostics = _Diagnostics()..saveGate = Completer<bool>();
    final app = _UiController(diagnostics);
    await _mount(tester, app);
    Focus.of(tester.element(find.text(_consentLabel))).requestFocus();
    await tester.pump();
    await press(tester, LogicalKeyboardKey.space);
    expect(focusedLabel(tester), _consentLabel);
    await press(tester, LogicalKeyboardKey.space);
    diagnostics.saveGate!.complete(true);
    await tester.pumpAndSettle();
    expect(diagnostics.consent, isTrue);
    expect(focusedLabel(tester), _consentLabel);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('AUDIT8516-209 finishing the disconnection moves the focus to '
      'the diagnostic it runs again', (tester) async {
    final diagnostics = _Diagnostics()
      ..saved = true
      ..runGate = Completer<Map<String, Object?>?>();
    final app = _UiController(diagnostics)
      ..diagnosticResults = {
        'checks': const [
          {'id': 'service_availability', 'result': 'failed'},
        ],
        'runtime': const {
          'presence': 'present',
          'cleanup_eligible': true,
          'owned_by_another_user': false,
        },
      };
    await _mount(tester, app);
    Focus.of(tester.element(find.text(_consentLabel))).requestFocus();
    await tester.pump();
    final repair = find.text('Terminer la déconnexion');
    await tester.ensureVisible(repair);
    Focus.of(tester.element(repair)).requestFocus();
    await tester.pumpAndSettle();
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(of: find.byType(AlertDialog), matching: repair).last,
    );
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(find.byType(AlertDialog), findsNothing);
    expect(repair, findsNothing);
    expect(focusedLabel(tester), 'Diagnostic en cours…');
    await press(tester, LogicalKeyboardKey.enter);
    expect(diagnostics.consent, isFalse);
    diagnostics.runGate!.complete(null);
    await tester.pump(const Duration(seconds: 30));
    await tester.pump();
    expect(focusedLabel(tester), 'Diagnostic');
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('diagnostic action prevents overlapping collections', (
    tester,
  ) async {
    final diagnostics = _Diagnostics()
      ..consent = true
      ..runGate = Completer<Map<String, Object?>?>();
    final app = _UiController(diagnostics);
    await _mount(tester, app);
    await tester.runAsync(
      () => tester.tap(find.widgetWithText(FilledButton, 'Diagnostic')),
    );
    await tester.pump();
    final running = find.widgetWithText(FilledButton, 'Diagnostic en cours…');
    expect(running, findsOneWidget);
    expect(tester.widget<FilledButton>(running).onPressed, isNull);
    expect(find.byKey(_copyKey), findsNothing);
    expect(find.byKey(_sendKey), findsNothing);
    expect(diagnostics.queued, isEmpty);
    await tester.runAsync(() async {
      diagnostics.runGate!.complete({
        'checks': [
          {'id': 'dns', 'result': 'unknown'},
        ],
      });
      await _waitForDiagnostic(app);
    });
    await tester.pumpAndSettle();
    expect(diagnostics.runCount, 1);
    // Collected once and kept on this device until Envoyer.
    expect(diagnostics.queued, isEmpty);
    expect(find.byKey(_sendKey), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Diagnostic'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'without automatic consent the diagnostic stays local and Envoyer sends it once',
    (tester) async {
      final diagnostics = _Diagnostics()..sendGate = Completer<void>();
      final app = _UiController(diagnostics);
      await _mount(tester, app);
      Future<void> runDiagnostic() async {
        await tester.runAsync(() async {
          await tester.tap(find.widgetWithText(FilledButton, 'Diagnostic'));
          await _waitForDiagnostic(app);
        });
        await tester.pumpAndSettle();
      }

      await runDiagnostic();
      final first = app.preparedDiagnosticReport!.reportId;
      expect(diagnostics.sent, isEmpty);
      expect(diagnostics.queued, isEmpty);
      expect(find.text(_localOnly), findsOneWidget);
      final copy = find.byKey(_copyKey);
      final send = find.byKey(_sendKey);
      expect(
        find.descendant(of: copy, matching: find.text('Copier')),
        findsOneWidget,
      );
      expect(
        find.descendant(of: send, matching: find.text('Envoyer')),
        findsOneWidget,
      );
      expect(find.byIcon(Icons.copy_outlined), findsOneWidget);
      expect(find.byIcon(Icons.send_outlined), findsOneWidget);

      await tester.ensureVisible(send);
      await tester.tap(send);
      await tester.pump();
      // While the report is being handed over, the action shows its progress.
      expect(diagnostics.sent, [first]);
      expect(
        find.descendant(of: send, matching: find.text('Envoi en cours…')),
        findsOneWidget,
      );
      expect(tester.widget<ButtonStyleButton>(send).onPressed, isNull);
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Diagnostic'),
            )
            .onPressed,
        isNull,
      );
      expect(find.byType(LinearProgressIndicator), findsOneWidget);
      diagnostics.sendGate!.complete();
      await tester.pumpAndSettle();
      expect(diagnostics.sent, [first]);
      expect(diagnostics.queued.single.reportId, first);
      expect(send, findsNothing);
      expect(copy, findsOneWidget);
      expect(
        find.text('Diagnostic complet conservé, en attente d’envoi.'),
        findsOneWidget,
      );
      expect(find.text('Rapport en attente d’envoi.'), findsOneWidget);

      // A new diagnostic prepares a new local report which can be sent again.
      diagnostics.sendGate = null;
      await runDiagnostic();
      final second = app.preparedDiagnosticReport!.reportId;
      expect(second, isNot(first));
      expect(diagnostics.sent, [first]);
      expect(find.text(_localOnly), findsOneWidget);
      expect(send, findsOneWidget);
      await tester.ensureVisible(send);
      await tester.tap(send);
      await tester.pumpAndSettle();
      expect(diagnostics.sent, [first, second]);
      expect(send, findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('Copier puts the complete diagnostic on the clipboard', (
    tester,
  ) async {
    final copied = <Object?>[];
    var clipboardFails = false;
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        if (clipboardFails) {
          throw PlatformException(code: 'clipboard_unavailable');
        }
        copied.add((call.arguments as Map)['text']);
      }
      return null;
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
    );
    // Copying does not depend on the consent: this report was sent already.
    final app = _UiController(_Diagnostics()..consent = true);
    await _mount(tester, app);
    await tester.runAsync(() async {
      await tester.tap(find.widgetWithText(FilledButton, 'Diagnostic'));
      await _waitForDiagnostic(app);
    });
    await tester.pumpAndSettle();
    final copy = find.byKey(_copyKey);
    await tester.ensureVisible(copy);
    await tester.tap(copy);
    await tester.pumpAndSettle();
    expect(copied, [app.diagnosticLocalExport]);
    expect(copied.single, contains(app.preparedDiagnosticReport!.reportId));
    expect(find.text('Diagnostic local copié.'), findsOneWidget);

    clipboardFails = true;
    await tester.tap(copy);
    await tester.pumpAndSettle();
    expect(copied, hasLength(1));
    expect(find.text('Diagnostic local copié.'), findsNothing);
    expect(
      find.text('Le diagnostic local n’a pas pu être copié. Réessayez.'),
      findsOneWidget,
    );

    // A new diagnostic replaces the report, and the earlier feedback with it.
    await tester.runAsync(() async {
      await tester.tap(find.widgetWithText(FilledButton, 'Diagnostic'));
      await _waitForDiagnostic(app);
    });
    await tester.pumpAndSettle();
    expect(
      find.text('Le diagnostic local n’a pas pu être copié. Réessayez.'),
      findsNothing,
    );
    expect(copy, findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('the complete diagnostic is written out only while it is open', (
    tester,
  ) async {
    final diagnostics = _Diagnostics();
    final report = _CountedReport(diagnostics.prepareManualReport()!);
    final app = _UiController(diagnostics)
      ..preparedDiagnosticReport = report
      ..diagnosticMessage = _localOnly;
    await _mount(tester, app);
    final title = find.text('Diagnostic complet');
    Future<void> toggle() async {
      await tester.ensureVisible(title);
      await tester.tap(title);
      await tester.pumpAndSettle();
    }

    Finder shown(FrozenDiagnosticReport report) =>
        find.textContaining(report.reportId);

    app.rebuild();
    await tester.pump();
    expect(title, findsOneWidget);
    expect(report.written, 0);

    await toggle();
    expect(shown(report), findsOneWidget);
    // A new diagnostic replaces the text of an open section.
    final next = _CountedReport(diagnostics.prepareManualReport()!);
    app
      ..preparedDiagnosticReport = next
      ..rebuild();
    await tester.pump();
    expect(shown(report), findsNothing);
    expect(shown(next), findsOneWidget);

    await toggle();
    expect(shown(next), findsNothing);
    final written = next.written;
    app.rebuild();
    await tester.pump();
    expect(next.written, written);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('signed-out diagnostics offer Copier but never Envoyer', (
    tester,
  ) async {
    final diagnostics = _Diagnostics();
    final app = _UiController(diagnostics)..profile = null;
    await _mount(tester, app);
    await tester.tap(find.widgetWithText(TextButton, 'Diagnostic local'));
    await tester.pumpAndSettle();
    final dialog = find.byType(AlertDialog).last;
    final consent = find.descendant(
      of: dialog,
      matching: find.widgetWithText(SwitchListTile, _consentLabel),
    );
    expect(consent, findsOneWidget);
    expect(tester.widget<SwitchListTile>(consent).onChanged, isNull);
    await tester.runAsync(() async {
      await tester.tap(
        find.descendant(
          of: dialog,
          matching: find.widgetWithText(FilledButton, 'Diagnostic'),
        ),
      );
      await _waitForDiagnostic(app);
    });
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: dialog, matching: find.byKey(_copyKey)),
      findsOneWidget,
    );
    expect(find.byKey(_sendKey), findsNothing);
    expect(
      find.descendant(
        of: dialog,
        matching: find.text(
          'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier. Pour en envoyer un, connectez-vous à votre compte, puis relancez le diagnostic.',
        ),
      ),
      findsOneWidget,
    );
    expect(diagnostics.sent, isEmpty);
    expect(diagnostics.queued, isEmpty);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('AUDIT8516-200 technical text reads left to right in Arabic', (
    tester,
  ) async {
    final diagnostics = _Diagnostics();
    final report = diagnostics.prepareManualReport()!;
    diagnostics.queued.add(
      QueuedDiagnosticReport(
        report: report,
        expiresAt: report.createdAt.add(const Duration(hours: 24)),
      ),
    );
    final app = _UiController(diagnostics)..language = AppLanguage.arabic;
    await _mount(tester, app);
    await tester.runAsync(app.runCompleteDiagnostic);
    await tester.pumpAndSettle();
    final document = find.byKey(
      const PageStorageKey('diagnostic-complete-document'),
    );
    await tester.ensureVisible(document);
    await tester.tap(document);
    await tester.pumpAndSettle();
    expect(Directionality.of(tester.element(document)), TextDirection.rtl);
    for (final text in [app.diagnosticLocalExport, report.reportId]) {
      final shown = find.widgetWithText(SelectableText, text);
      expect(shown, findsOneWidget);
      expect(
        tester.widget<SelectableText>(shown).textDirection,
        TextDirection.ltr,
      );
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('diagnostic actions fit narrow windows with large text', (
    tester,
  ) async {
    final app = _UiController(_Diagnostics());
    await _mount(tester, app);
    await tester.runAsync(() async {
      await tester.tap(find.widgetWithText(FilledButton, 'Diagnostic'));
      await _waitForDiagnostic(app);
    });
    await tester.pumpAndSettle();
    expect(find.byKey(_copyKey), findsOneWidget);
    expect(find.byKey(_sendKey), findsOneWidget);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    for (final size in [const Size(640, 360), const Size(1280, 720)]) {
      tester.view.physicalSize = size;
      for (final scale in [1.0, 2.0]) {
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        for (final language in [
          AppLanguage.french,
          AppLanguage.german,
          AppLanguage.tamil,
          AppLanguage.malayalam,
        ]) {
          app.language = language;
          app.rebuild();
          await tester.pumpAndSettle();
          expect(
            tester.takeException(),
            isNull,
            reason: '$size x$scale $language',
          );
          final strings = AppStrings.forLanguage(language);
          for (final (key, label) in [
            (_copyKey, 'Copier'),
            (_sendKey, 'Envoyer'),
          ]) {
            final action = find.byKey(key);
            expect(action, findsOneWidget, reason: '$size x$scale $language');
            expect(
              find.descendant(
                of: action,
                matching: find.text(strings.text(label)),
              ),
              findsOneWidget,
            );
            // Each action stays inside the window width.
            await tester.ensureVisible(action);
            await tester.pumpAndSettle();
            final rect = tester.getRect(action);
            expect(rect.left, greaterThanOrEqualTo(0));
            expect(rect.right, lessThanOrEqualTo(size.width));
          }
          expect(
            find.widgetWithText(SwitchListTile, strings.text(_consentLabel)),
            findsOneWidget,
          );
        }
      }
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final failure in [
    const DiagnosticsFailure('invalid_diagnostic', httpStatus: 422),
    const DiagnosticsFailure(
      'private-secret-should-not-appear',
      httpStatus: 999,
    ),
  ]) {
    testWidgets('delivery failure exposes a safe code and real HTTP status', (
      tester,
    ) async {
      final diagnostics = _Diagnostics()..lastFailure = failure;
      final app = _UiController(diagnostics);
      await _mount(tester, app);
      final known = failure.code == 'invalid_diagnostic';
      expect(
        find.text(
          'Code d’erreur : ${known ? 'invalid_diagnostic' : 'unknown_error'}',
        ),
        findsOneWidget,
      );
      expect(find.text('HTTP : 422'), known ? findsOneWidget : findsNothing);
      expect(find.text('HTTP : 999'), findsNothing);
      expect(
        find.textContaining('private-secret-should-not-appear'),
        findsNothing,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  test('AUDIT8516-183 every delivery code is shown as it is', () {
    TestWidgetsFlutterBinding.ensureInitialized();
    final contract = jsonDecode(
      File('test/fixtures/native_channel_contract.json').readAsStringSync(),
    ) as Map<String, Object?>;
    final store = (contract['channels']! as List).cast<Map>().singleWhere(
      (channel) => channel['name'] == 'fuzevpn/diagnostics_store',
    );
    final literal = RegExp(r"DiagnosticsFailure\(\s*'([a-z_]+)'");
    final codes = {
      // The other codes of the store reach Dart as one of these.
      for (final code in (store['errorCodes'] as List).cast<String>())
        if (code.startsWith('diagnostic')) code,
      for (final file in Directory('lib').listSync(recursive: true))
        if (file is File && file.path.endsWith('.dart'))
          for (final match in literal.allMatches(file.readAsStringSync()))
            match[1]!,
      // The local resolver refused before any request left.
      'maintenance_in_progress',
      'runtime_owned_by_another_user',
    };
    expect(codes, contains('diagnostics_busy'));
    final diagnostics = _Diagnostics();
    final app = _UiController(diagnostics);
    addTearDown(app.dispose);
    final shown = <String, String?>{};
    for (final code in codes) {
      diagnostics.lastFailure = DiagnosticsFailure(code);
      // A failed collection is announced by the diagnostic itself.
      if (app.diagnosticDeliveryError == null) continue;
      shown[code] = app.diagnosticDeliveryCode;
    }
    expect(shown, {for (final code in shown.keys) code: code});
    for (final (code, message) in [
      (
        'diagnostic_queue_full',
        'Trop de rapports attendent déjà leur envoi. Annulez-en un, puis relancez le diagnostic.',
      ),
      (
        'diagnostic_expired',
        'Ce rapport a plus de 24 heures et ne peut plus être envoyé. Relancez le diagnostic.',
      ),
    ]) {
      expect(codes, contains(code));
      diagnostics.lastFailure = DiagnosticsFailure(code);
      expect(app.diagnosticDeliveryError, message);
    }
  });

  test(
    'AUDIT8516-188 a failure without a report speaks of no report',
    () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final store = _FailingStore();
      final diagnostics = DiagnosticsController(
        api: fixtures.ProbeApi(),
        store: store,
      );
      final app = _UiController(diagnostics);
      addTearDown(app.dispose);
      Future<void> bind() async {
        await diagnostics.sessionChanged(
          accountId: fixtures.account.userId,
          tokenProvider: () async => 'synthetic-token',
        );
        await diagnostics.resumePending();
      }

      // The queue cannot be opened at startup; nothing was sent.
      await bind();
      expect(
        app.diagnosticDeliveryError,
        'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.',
      );
      expect(app.diagnosticDeliveryCode, 'diagnostics_storage_failed');
      // The switch announces its own failure.
      store.failRead = false;
      await bind();
      expect(app.diagnosticDeliveryError, isNull);
      store.failConsent = true;
      expect(await app.setDiagnosticAutomaticConsent(true), isFalse);
      expect(app.diagnosticDeliveryError, isNull);
      // An unusable environment.
      diagnostics.updateEnvironment(appVersion: 'invalid', environment: {});
      expect(
        app.diagnosticDeliveryError,
        'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
      );
      expect(app.diagnosticDeliveryCode, 'diagnostic_environment_invalid');
      expect(app.diagnosticDeliveryHttpStatus, isNull);
      diagnostics.updateEnvironment(appVersion: '1.5.1', environment: {});
      expect(app.diagnosticDeliveryError, isNull);
      // A cancellation that storage did not keep.
      store.failRemove = true;
      await app.cancelDiagnostic('a1000000-0000-4000-8000-000000000001');
      expect(app.diagnosticDeliveryError, _saveFailure);
      expect(app.diagnosticDeliveryCode, 'diagnostic_cancel_failed');
      // Kept this time, but the queue cannot be read again.
      store
        ..failRemove = false
        ..failRead = true;
      await app.cancelDiagnostic('a1000000-0000-4000-8000-000000000001');
      expect(
        app.diagnosticDeliveryError,
        'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.',
      );
      expect(app.diagnosticDeliveryCode, 'diagnostics_storage_failed');
      store.failRead = false;
      await app.cancelDiagnostic('a1000000-0000-4000-8000-000000000001');
      expect(app.diagnosticDeliveryError, isNull);
      // A report that could not be stored is still said to be so.
      store.failEnqueue = true;
      expect(
        await diagnostics.sendPreparedReport(
          diagnostics.prepareManualReport()!,
        ),
        isFalse,
      );
      expect(app.diagnosticDeliveryError, _notDelivered);
    },
  );

  test('AUDIT8516-188 a received report whose local copy stays is not said to '
      'be undelivered', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final store = _HeldAfterSendingStore();
    final api = _ReceivingApi(store);
    final diagnostics = DiagnosticsController(api: api, store: store);
    final app = _UiController(diagnostics);
    addTearDown(app.dispose);
    await diagnostics.sessionChanged(
      accountId: fixtures.account.userId,
      tokenProvider: () async => 'synthetic-token',
    );
    await diagnostics.resumePending();
    expect(
      await diagnostics.sendPreparedReport(diagnostics.prepareManualReport()!),
      isTrue,
    );
    expect(app.diagnosticDeliveries.map((delivery) => delivery.status), [
      'Rapport reçu par le serveur.',
    ]);
    // Only the storage is said to have failed, as long as it does.
    expect(
      app.diagnosticDeliveryError,
      'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.',
    );
    store.failRead = false;
    await diagnostics.resumePending();
    expect(app.diagnosticDeliveryError, isNull);
    store.failRemove = false;
    await diagnostics.resumePending();
    expect(app.diagnosticDeliveryError, isNull);
    expect(api.received, 1);
  });

  test('AUDIT8516-198 a delivery failure asserts no VPN state', () {
    TestWidgetsFlutterBinding.ensureInitialized();
    final diagnostics = _Diagnostics()
      ..lastFailure = const DiagnosticsFailure('network_unavailable');
    final app = _UiController(diagnostics);
    addTearDown(app.dispose);
    for (final status in VpnStatus.values) {
      app.vpnStatus = status;
      expect(app.diagnosticDeliveryError, _notDelivered, reason: '$status');
    }
  });

  testWidgets('failed and unknown checks explain suitable next actions', (
    tester,
  ) async {
    final app = _UiController(_Diagnostics())
      ..diagnosticResults = {
        'checks': [
          {
            'id': 'api_reachability',
            'result': 'failed',
            'code': 'request_timeout',
          },
          {'id': 'dns', 'result': 'failed'},
          {'id': 'driver_availability', 'result': 'failed'},
          {'id': 'kill_switch', 'result': 'unknown'},
          {'id': 'routing', 'result': 'unknown'},
        ],
      };
    await _mount(tester, app);
    expect(
      find.text(
        'La tentative de connexion réseau a échoué. Cela ne permet pas de déterminer si le service est indisponible.',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Déconnectez puis reconnectez manuellement le VPN, puis relancez le diagnostic. Si le problème persiste, contactez l’assistance.',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Le pilote VPN doit être vérifié. Contactez l’assistance avant de le modifier.',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Cette protection n’est pas confirmée. Ne supposez pas que le trafic est bloqué. Vérifiez les réglages et contactez l’assistance si le problème persiste.',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Cette mesure est indisponible. Relancez le diagnostic. Si elle reste indéterminée, contactez l’assistance.',
      ),
      findsOneWidget,
    );
    expect(find.text('Terminer la déconnexion'), findsNothing);
    expect(app.diagnosticRepairRunning, isFalse);
    for (final size in [const Size(640, 360), const Size(1280, 720)]) {
      tester.view.physicalSize = size;
      for (final language in [AppLanguage.french, AppLanguage.german]) {
        app.language = language;
        app.rebuild();
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull, reason: '$size $language');
      }
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('each failed or unknown check has its own advice', (
    tester,
  ) async {
    const reconnect =
        'Déconnectez puis reconnectez manuellement le VPN, puis relancez le diagnostic. Si le problème persiste, contactez l’assistance.';
    const unconfirmed =
        'Cette protection n’est pas confirmée. Ne supposez pas que le trafic est bloqué. Vérifiez les réglages et contactez l’assistance si le problème persiste.';
    const unavailable =
        'Cette mesure est indisponible. Relancez le diagnostic. Si elle reste indéterminée, contactez l’assistance.';
    const advice = {
      'connectivity': 'Vérifiez votre connexion Internet, puis relancez le diagnostic. Le tunnel peut fonctionner même si l’API ne répond pas.',
      'tunnel_configuration': reconnect,
      'tunnel_connection': reconnect,
      'handshake': reconnect,
      'routing': reconnect,
      'dns': reconnect,
      'ipv4': reconnect,
      'ipv6': reconnect,
      'driver_availability': 'Le pilote VPN doit être vérifié. Contactez l’assistance avant de le modifier.',
      'service_availability': 'Le moteur VPN n’est pas disponible. Relancez l’application. Si le problème persiste, contactez l’assistance.',
      'secure_storage': 'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.',
      'certificate': 'Le certificat VPN n’est pas confirmé. Réessayez la connexion VPN, puis contactez l’assistance si le problème persiste.',
      'permissions': 'Windows n’a pas confirmé les autorisations nécessaires. Contactez l’assistance pour vérifier les permissions.',
      'cleanup': 'La déconnexion n’est pas confirmée. Utilisez « Terminer la déconnexion » si cette action est proposée. Sinon, contactez l’assistance.',
      'kill_switch': unconfirmed,
      'webrtc': unconfirmed,
      'proxy_settings': 'Cette vérification a échoué. Relancez le diagnostic. Si le problème persiste, contactez l’assistance.',
    };
    final app = _UiController(_Diagnostics());
    await _mount(tester, app);
    for (final MapEntry(key: id, value: failed) in advice.entries) {
      for (final (result, expected) in [
        ('failed', failed),
        ('unknown', failed == unconfirmed ? unconfirmed : unavailable),
      ]) {
        app
          ..diagnosticResults = {
            'checks': [
              {'id': id, 'result': result},
            ],
          }
          ..rebuild();
        await tester.pumpAndSettle();
        expect(find.text(expected), findsOneWidget, reason: '$id $result');
      }
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('AUDIT8516-100 results show their date and a later VPN change', (
    tester,
  ) async {
    var now = DateTime(2026, 12, 23, 14, 5);
    final app = _UiController(_Diagnostics(), now: () => now);
    await _mount(tester, app);
    final changed = find.text(
      'L’état du VPN a changé depuis ce diagnostic. Relancez-le pour connaître l’état actuel.',
    );
    Future<void> show() async {
      app.rebuild();
      await tester.pumpAndSettle();
    }

    await tester.runAsync(app.runCompleteDiagnostic);
    // Time passes with the results on screen.
    now = now.add(const Duration(hours: 2));
    await show();
    expect(
      find.text('Diagnostic effectué le 23 décembre 2026 14:05'),
      findsOneWidget,
    );
    expect(find.textContaining('Ancienneté'), findsNothing);
    expect(changed, findsNothing);

    // The service reports another state without any command.
    app.vpnStatus = VpnStatus.error;
    await show();
    expect(changed, findsOneWidget);
    await tester.runAsync(app.runCompleteDiagnostic);
    await show();
    expect(changed, findsNothing);
    expect(
      find.text('Diagnostic effectué le 23 décembre 2026 16:05'),
      findsOneWidget,
    );

    // A command that ends in the same state still touched the VPN.
    await tester.runAsync(app.quickConnect);
    app.vpnStatus = VpnStatus.error;
    await show();
    expect(app.diagnosticChecks, isNotEmpty);
    expect(changed, findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final requested in [true, false]) {
    testWidgets(
      'a disconnected VPN explains skipped checks without support (kill switch $requested)',
      (tester) async {
        Map<String, Object?> results({required bool otherUser}) => {
          'runtime': {
            'presence': 'present',
            'owned_by_another_user': otherUser,
          },
          'snapshot': {'kill_switch_requested': requested},
          'checks': [
            {'id': 'service_availability', 'result': 'passed'},
            {'id': 'kill_switch', 'result': 'skipped'},
            {'id': 'tunnel_connection', 'result': 'skipped'},
            {'id': 'driver_availability', 'result': 'skipped'},
            {'id': 'api_reachability', 'result': 'passed'},
            {'id': 'connectivity', 'result': 'passed'},
          ],
        };
        final app = _UiController(_Diagnostics())
          ..diagnosticResults = results(otherUser: false);
        await _mount(tester, app);
        final skipped = find.text('Vérifications non exécutées (3)');
        await tester.ensureVisible(skipped);
        await tester.tap(skipped);
        await tester.pumpAndSettle();
        expect(find.text('Aucun tunnel VPN n’est actif.'), findsOneWidget);
        expect(
          find.text('Nécessite une connexion VPN active.'),
          findsNWidgets(requested ? 2 : 1),
        );
        expect(
          find.text('Désactivé'),
          requested ? findsNothing : findsOneWidget,
        );
        expect(find.text('Non exécuté'), findsNWidgets(3));
        expect(find.textContaining('Code d’erreur'), findsNothing);
        expect(
          find.textContaining(RegExp('contactez', caseSensitive: false)),
          findsNothing,
        );
        // Another Windows user's runtime does not prove that no tunnel exists.
        app.diagnosticResults = results(otherUser: true);
        expect(
          app.diagnosticChecks
              .where((check) => check.id != 'kill_switch' || requested)
              .map((check) => check.note),
          everyElement(isNull),
        );
        // A kill switch still holding traffic is never described as idle,
        // even when its runtime is absent.
        app
          ..vpnStatus = VpnStatus.blocked
          ..diagnosticResults = {
            ...results(otherUser: false),
            'runtime': {'presence': 'absent'},
            'checks': [
              {'id': 'service_availability', 'result': 'skipped'},
              {'id': 'kill_switch', 'result': 'skipped'},
              {'id': 'tunnel_connection', 'result': 'skipped'},
              {'id': 'connectivity', 'result': 'skipped'},
            ],
          };
        final notes = {
          for (final check in app.diagnosticChecks) check.id: check.note,
        };
        expect(notes, {
          'service_availability': null,
          'kill_switch': requested ? 'Trafic bloqué par le kill switch' : null,
          'tunnel_connection': null,
          'connectivity': requested ? 'Trafic bloqué par le kill switch' : null,
        });
        await tester.pumpWidget(const SizedBox.shrink());
      },
    );
  }
}
