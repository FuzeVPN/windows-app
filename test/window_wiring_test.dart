import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fx;

class _Controller extends AppController {
  _Controller()
    : super(
        api: fx.ProbeApi(),
        store: fx.ProbeStore(),
        window: fx.ProbeWindow(),
        wireguard: fx.ProbeWireGuard(),
        openVpn: fx.ProbeOpenVpn(),
      );

  String? notice;
  int renewals = 0;

  @override
  String? get splitTunnelNotice => notice;

  @override
  void renewSessionIfDue() => renewals++;
}

/// Two links between the window and the controller that hold on one line each.
void main() {
  testWidgets('the connection page shows why the split tunnel is not applied', (
    tester,
  ) async {
    final controller = _Controller()..notice = splitTunnelRangesUnroutedMessage;
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    for (var i = 0; i < 10; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    controller.language = AppLanguage.french;
    await tester.pump(const Duration(milliseconds: 100));
    final shown = find.text(splitTunnelRangesUnroutedMessage).evaluate().length;
    await tester.pumpWidget(const SizedBox.shrink());
    // Not in a tearDown: the monitor of the tunnel would leave a pending timer.
    controller.dispose();
    expect(shown, 1);
  });

  testWidgets('the window back in the foreground renews the session', (
    tester,
  ) async {
    final controller = _Controller();
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pump(const Duration(milliseconds: 100));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    final before = controller.renewals;
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    final after = controller.renewals;
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
    expect((before, after), (0, 1));
  });
}
