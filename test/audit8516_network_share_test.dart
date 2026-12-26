// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as fixture;

const _share = r'\\server\partage\FuzeVPN\fuzevpn_windows.exe';
const _unchecked =
    'Windows n’a pas permis de vérifier l’installation de FuzeVPN.';

/// Every command is refused with [code], as the native side does when its own
/// path is not on a drive.
class _Refused extends fixture.ProbeWireGuard {
  String? stateCode;
  String? commandCode;

  void _refuse(String? code) {
    if (code != null) throw PlatformException(code: code);
  }

  @override
  Future<bool> isConnected() async {
    _refuse(stateCode);
    return super.isConnected();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    _refuse(commandCode);
    await super.connect(configuration);
  }

  @override
  Future<void> disconnect() async {
    _refuse(commandCode);
    await super.disconnect();
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

/// The account service cannot be reached without the refused engine.
class _LocalFailureApi extends fixture.ProbeApi {
  @override
  Future<Subscription> subscription(String token) async =>
      throw const ApiException(
        statusCode: 503,
        errorCode: 'api_resolution_unavailable',
        localErrorCode: 'broker_unavailable',
      );
}

class _Controller extends AppController {
  _Controller(_Refused engine, {ApiClient? api})
    : super(
        api: api ?? fixture.ProbeApi(),
        store: fixture.ProbeStore(),
        window: fixture.ProbeWindow(),
        wireguard: engine,
        openVpn: fixture.ProbeOpenVpn(),
        updates: _NoUpdates(),
      );
}

/// As if FuzeVPN had been opened from [path] until the end of the test.
void _openFrom(String path) {
  final actual = applicationPath;
  applicationPath = path;
  addTearDown(() => applicationPath = actual);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('AUDIT8516-304 only a network path is one', () {
    for (final (path, network) in [
      (_share, true),
      (r'\\?\UNC\server\partage\FuzeVPN\fuzevpn_windows.exe', true),
      (r'C:\Program Files\FuzeVPN\fuzevpn_windows.exe', false),
      (r'Z:\FuzeVPN\fuzevpn_windows.exe', false),
      (r'\\?\C:\FuzeVPN\fuzevpn_windows.exe', false),
    ]) {
      _openFrom(path);
      for (final message in [
        wireGuardPlatformErrorMessage,
        openVpnPlatformErrorMessage,
      ]) {
        expect(
          message('runtime_detection_failed'),
          network ? portableFolderUnsupportedMessage : _unchecked,
          reason: path,
        );
        expect(
          message('broker_unavailable'),
          network
              ? portableFolderUnsupportedMessage
              : localServiceUnavailableMessage,
          reason: path,
        );
        // Codes with another cause keep their own text.
        expect(message('runtime_owned_by_another_user'), otherSessionMessage);
      }
    }
  });

  for (final code in ['runtime_detection_failed', 'broker_unavailable']) {
    test('AUDIT8516-304 opened from a share, the state that cannot be read '
        'at startup says to move the folder ($code)', () async {
      _openFrom(_share);
      final app = _Controller(_Refused()..stateCode = code);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.runtimeVerificationPending, isTrue);
      expect(app.runtimeVerificationErrorCode, code);
      expect(app.errorMessage, portableFolderUnsupportedMessage);
      expect(
        app.networkProtectionVerificationNotice,
        portableFolderUnsupportedMessage,
      );
    });
  }

  test('AUDIT8516-304 opened from a share, a refused connection then a '
      'refused stop say to move the folder', () async {
    _openFrom(_share);
    final engine = _Refused();
    final app = _Controller(engine);
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.vpnStatus, VpnStatus.disconnected);
    engine.commandCode = 'broker_unavailable';
    await app.quickConnect();
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(app.errorMessage, portableFolderUnsupportedMessage);
    app.errorMessage = null;
    await app.disconnectVpn();
    expect(app.errorMessage, portableFolderUnsupportedMessage);
  });

  test('AUDIT8516-304 opened from a share, a refused account action says to '
      'move the folder', () async {
    _openFrom(_share);
    final app = _Controller(_Refused(), api: _LocalFailureApi())
      ..profile = fixture.account;
    addTearDown(app.dispose);
    await app.refreshSubscription();
    expect(app.subscriptionErrorMessage, portableFolderUnsupportedMessage);
  });

  testWidgets('AUDIT8516-304 opened from a share, the diagnostic says to move '
      'the folder', (tester) async {
    _openFrom(_share);
    final app = _HelpController()
      ..diagnosticResults = {
        'checks': [
          {
            'id': 'api_reachability',
            'result': 'failed',
            'code': 'broker_unavailable',
          },
        ],
      };
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 3000);
    addTearDown(tester.view.reset);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text(portableFolderUnsupportedMessage), findsOneWidget);
    expect(find.text(localServiceUnavailableMessage), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });
}

class _HelpController extends _Controller {
  _HelpController() : super(_Refused()) {
    language = AppLanguage.french;
    profile = fixture.account;
    section = AppSection.help;
    isInitialized = true;
    isLoadingLocations = false;
    locations = const [fixture.source];
    selectedLocation = fixture.source;
  }

  @override
  Future<void> initialize() async {}
}
