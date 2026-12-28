// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/app_shell.dart';
import 'package:fuzevpn_windows/app_theme.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

class _DeviceController extends AppController {
  _DeviceController() {
    isInitialized = true;
    isLoadingLocations = false;
    section = AppSection.devices;
    language = AppLanguage.french;
    profile = const UserProfile(
      userId: 'device-layout-user',
      email: 'device-layout@example.invalid',
      firstName: 'Test',
      emailVerified: true,
    );
    deviceLimit = 4;
    devices = List.generate(
      4,
      (index) => VpnDevice(
        deviceId: 'device-$index',
        name: [
          'Ordinateur Windows',
          'Téléphone',
          'Tablette',
          'Portable',
        ][index],
        location: null,
        createdAt: DateTime(2026, 9, 10 + index),
      ),
    );
  }

  final revoked = <String>[];

  /// The local cleanup that follows the removal of this PC.
  Duration? localCleanup;

  void change(void Function() update) {
    update();
    notifyListeners();
  }

  @override
  Future<void> initialize() async {}

  @override
  Future<void> refreshDevices() async {}

  @override
  bool isCurrentDevice(VpnDevice device) => device.deviceId == 'device-0';

  @override
  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) async {
    revoked.add(device.deviceId);
    if (localCleanup case final duration?) {
      change(
        () => devices = [
          for (final other in devices)
            if (other.deviceId != device.deviceId) other,
        ],
      );
      await Future<void>.delayed(duration);
    }
    return DeviceRevocationResult.revoked;
  }
}

void _setSize(WidgetTester tester, Size size) {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

void main() {
  testWidgets('four devices and their actions fit a 1080 by 640 window', (
    tester,
  ) async {
    _setSize(tester, const Size(1080, 640));
    final controller = _DeviceController();
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.text('Appareils : 4 / 4'), findsOneWidget);
    expect(find.text('Cet appareil'), findsOneWidget);
    for (final device in controller.devices) {
      final row = find.byKey(ValueKey('device-row-${device.deviceId}'));
      final action = find.byKey(ValueKey('device-remove-${device.deviceId}'));
      expect(action.hitTestable(), findsOneWidget);
      expect(tester.getRect(row).bottom, lessThanOrEqualTo(640));
      expect(tester.getSize(row).height, lessThan(100));
      expect(tester.getSize(action).height, greaterThanOrEqualTo(44));
    }
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
  });

  for (final language in [AppLanguage.german, AppLanguage.arabic]) {
    testWidgets(
      'device rows reflow with long names and large ${language.name} text',
      (tester) async {
        _setSize(tester, const Size(360, 800));
        final controller = _DeviceController();
        const longName =
            'Ordinateur professionnel personnel avec un nom très long — '
            'ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ';
        controller.devices = [
          VpnDevice(
            deviceId: 'device-0',
            name: longName,
            location: null,
            createdAt: DateTime(2026, 9, 10),
          ),
        ];
        await tester.pumpWidget(
          MaterialApp(
            locale: language.locale,
            supportedLocales: AppStrings.supportedLocales,
            localizationsDelegates: const [
              AppLocalizations.delegate,
              GlobalMaterialLocalizations.delegate,
              GlobalWidgetsLocalizations.delegate,
              GlobalCupertinoLocalizations.delegate,
            ],
            theme: AppTheme.light(locale: language.locale),
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(
                context,
              ).copyWith(textScaler: TextScaler.linear(1.8)),
              child: child!,
            ),
            home: Scaffold(body: DevicesPage(controller: controller)),
          ),
        );
        await tester.pumpAndSettle();
        final action = find.byKey(const ValueKey('device-remove-device-0'));
        await tester.ensureVisible(action);
        await tester.pumpAndSettle();

        expect(find.text(longName), findsOneWidget);
        expect(action.hitTestable(), findsOneWidget);
        expect(tester.getRect(action).left, greaterThanOrEqualTo(0));
        expect(tester.getRect(action).right, lessThanOrEqualTo(360));
        expect(
          Directionality.of(tester.element(action)),
          language == AppLanguage.arabic
              ? TextDirection.rtl
              : TextDirection.ltr,
        );
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
        controller.dispose();
      },
    );
  }

  testWidgets(
    'compact removal actions still require the correct confirmation',
    (tester) async {
      _setSize(tester, const Size(1080, 640));
      final controller = _DeviceController();
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const ValueKey('device-remove-device-0')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Cet appareil est utilisé ici.'),
        findsOneWidget,
      );
      expect(controller.revoked, isEmpty);
      await tester.tap(find.text('Annuler'));
      await tester.pumpAndSettle();
      expect(controller.revoked, isEmpty);

      await tester.tap(find.byKey(const ValueKey('device-remove-device-1')));
      await tester.pumpAndSettle();
      expect(find.textContaining('« Téléphone »'), findsOneWidget);
      expect(controller.revoked, isEmpty);
      await tester.tap(find.widgetWithText(FilledButton, 'Retirer'));
      await tester.pumpAndSettle();
      expect(controller.revoked, ['device-1']);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    },
  );

  group('AUDIT8516-177 a removal confirmed', () {
    late _DeviceController controller;
    final confirm = find.widgetWithText(FilledButton, 'Retirer');
    final propagating = find.text(
      'Appareil retiré. La révocation est en cours de propagation.',
    );

    Future<void> ask(WidgetTester tester) async {
      _setSize(tester, const Size(1080, 640));
      controller = _DeviceController();
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('device-remove-device-1')));
      await tester.pumpAndSettle();
      expect(confirm, findsOneWidget);
    }

    Future<void> answer(WidgetTester tester) async {
      await tester.tap(confirm);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
    }

    Future<void> close(WidgetTester tester) async {
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    }

    for (final during in [false, true]) {
      testWidgets('${during ? 'while' : 'after'} the list loads again is '
          'carried out', (tester) async {
        await ask(tester);
        controller.change(() => controller.isLoadingDevices = true);
        await tester.pump();
        if (!during) {
          controller.change(() => controller.isLoadingDevices = false);
          await tester.pump();
        }
        await answer(tester);
        expect(controller.revoked, ['device-1']);
        expect(propagating, findsOneWidget);
        await close(tester);
      });
    }

    testWidgets('once the list is gone is carried out', (tester) async {
      await ask(tester);
      controller.change(() => controller.devicesReachable = false);
      await tester.pump();
      expect(find.text('Service indisponible'), findsOneWidget);
      // The window moves to another screen: the question is drawn again.
      _setSize(tester, const Size(900, 700));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await answer(tester);
      expect(controller.revoked, ['device-1']);
      expect(propagating, findsOneWidget);
      await close(tester);
    });

    testWidgets('for the former account is not sent for another', (
      tester,
    ) async {
      await ask(tester);
      controller.change(
        () => controller.profile = const UserProfile(
          userId: 'another-user',
          email: 'another@example.invalid',
          firstName: 'Test',
          emailVerified: true,
        ),
      );
      await tester.pump();
      await answer(tester);
      expect(controller.revoked, isEmpty);
      expect(find.text('Cet appareil n’a pas pu être retiré.'), findsOneWidget);
      await close(tester);
    });

    testWidgets('leaves the list in place while it loads', (tester) async {
      _setSize(tester, const Size(1080, 640));
      controller = _DeviceController();
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      controller.change(() => controller.isLoadingDevices = true);
      await tester.pump();
      expect(find.byKey(const ValueKey('device-row-device-3')), findsOneWidget);
      expect(find.byType(CircularProgressIndicator), findsOneWidget);
      // Nothing to show yet, or a list that could not be read: only progress.
      for (final update in [
        () => controller.devicesReachable = false,
        () => controller
          ..devicesReachable = true
          ..devices = const [],
      ]) {
        controller.change(update);
        await tester.pump();
        expect(
          find.byKey(const ValueKey('device-row-device-3')),
          findsNothing,
        );
        expect(find.byType(CircularProgressIndicator), findsOneWidget);
      }
      await close(tester);
    });
  });

  for (final alone in [true, false]) {
    testWidgets('AUDIT8516-178 the removal of this PC is confirmed when it is '
        '${alone ? 'the only device' : 'listed last'}', (tester) async {
      _setSize(tester, const Size(1080, 640));
      final controller = _DeviceController()
        ..localCleanup = const Duration(seconds: 2);
      controller.devices = [
        if (!alone) controller.devices[1],
        controller.devices[0],
      ];
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('device-remove-device-0')));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Retirer'));
      await tester.pumpAndSettle();
      final removed = find.text(
        'Appareil retiré et identité VPN locale supprimée.',
      );
      expect(find.byKey(const ValueKey('device-row-device-0')), findsNothing);
      // Said once the local cleanup is over, not before.
      expect(removed, findsNothing);
      await tester.pump(const Duration(seconds: 2));
      await tester.pump(const Duration(milliseconds: 500));
      expect(removed, findsOneWidget);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    });
  }
}
