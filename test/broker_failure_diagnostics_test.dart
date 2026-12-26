// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/backend_support_vocabulary.dart';

const _location = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

PlatformException _brokerFailure() => PlatformException(
  code: 'broker_unavailable',
  message: 'private-native-error-message',
  details: {
    'stage': 'broker_connection',
    'win32_error': 50,
    'private': 'private-native-error-detail',
  },
);

class _Api extends fixtures.ProbeApi {
  int deviceCalls = 0;
  int registrationCalls = 0;
  int openVpnActivationCalls = 0;

  @override
  Future<DeviceList> devices(String token) async {
    deviceCalls++;
    return super.devices(token);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registrationCalls++;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    openVpnActivationCalls++;
    return super.createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
    );
  }
}

class _WireGuard extends fixtures.ProbeWireGuard {
  int publicKeyCalls = 0;

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    throw _brokerFailure();
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    publicKeyCalls++;
    return super.getOrCreatePublicKey(accountId: accountId);
  }
}

class _OpenVpn extends fixtures.ProbeOpenVpn {
  int prepareCalls = 0;
  int csrCalls = 0;

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    throw _brokerFailure();
  }

  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async {
    csrCalls++;
    return super.getOrCreateCsr(accountId: accountId, deviceId: deviceId);
  }
}

class _QuietUpdates extends WindowsUpdateController {
  _QuietUpdates() : super(api: fixtures.ProbeApi());

  @override
  Future<void> checkForUpdates() async {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final entry in {
    'installed_copy_active': 1056,
    'portable_file_unavailable': 2,
    'portable_folder_unsupported': 4395,
    'broker_busy': 170,
  }.entries) {
    test('AUDIT8516-305 the log names the refusal ${entry.key}', () async {
      final before = DiagnosticLog.recentLines.length;
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'connection_failed',
        error: PlatformException(
          code: entry.key,
          message: 'private-native-error-message',
          details: {
            'stage': 'broker_connection',
            'win32_error': entry.value,
            'private': 'private-native-error-detail',
          },
        ),
      );
      final line = DiagnosticLog.recentLines.skip(before).single;
      expect(line, contains('code=${entry.key} '));
      expect(line, contains('windows_error=${entry.value} '));
      expect(line, contains('stage=broker_connection '));
      expect(line, isNot(contains('private')));

      // The local trace keeps the reason. A support report must stay within
      // the server's closed vocabulary, or the server refuses all of it.
      final trace = await LocalDiagnosticTrace.collect(
        path: 'build/audit8516-305-no-such-trace/absent.log',
        currentLines: [line],
      );
      expect(trace['status'], isNot('rejected'));
      final event = (trace['events'] as List).single as Map;
      expect(event, containsPair('code', entry.key));
      final sent = LocalDiagnosticTrace.supportEvent(event)!;
      expect(
        sent['code'],
        entry.key == 'broker_busy' ? 'broker_busy' : 'broker_unavailable',
      );
      expect(sent['stage'], 'broker_connection');
      expect(sent['windows_error'], entry.value);
      expect(
        backendSupportViolations({'source': 'application', ...sent}),
        isEmpty,
      );
    });
  }

  for (final protocol in const [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
    test(
      '${protocol.name} preserves broker failure origin before enrollment',
      () async {
        final api = _Api();
        final wireguard = _WireGuard();
        final openVpn = _OpenVpn();
        final updates = _QuietUpdates();
        addTearDown(updates.dispose);
        final controller =
            AppController(
                api: api,
                store: fixtures.ProbeStore(),
                wireguard: wireguard,
                openVpn: openVpn,
                window: fixtures.ProbeWindow(),
                updates: updates,
              )
              ..profile = fixtures.account
              ..locations = [_location]
              ..selectedLocation = _location
              ..currentDeviceId = fixtures.device.deviceId
              ..devices = [fixtures.device]
              ..realDeviceLocation = _location
              ..vpnProtocol = protocol
              ..protocolPreference = protocol == VpnProtocol.wireGuard
                  ? VpnProtocolPreference.wireGuard
                  : VpnProtocolPreference.openVpn
              ..openVpnRuntimeAvailable = true
              ..killSwitchEnabled = true
              ..isInitialized = true
              ..isLoadingLocations = false;
        addTearDown(controller.dispose);
        final firstLine = DiagnosticLog.recentLines.length;

        await controller.quickConnect();

        expect(controller.vpnStatus, VpnStatus.error);
        expect(controller.errorMessage, isNotNull);
        expect(controller.profile, fixtures.account);
        expect(api.deviceCalls, 0);
        expect(api.registrationCalls, 0);
        expect(api.openVpnActivationCalls, 0);
        expect(wireguard.publicKeyCalls, 0);
        expect(openVpn.csrCalls, 0);
        expect(wireguard.connectCalls, 0);
        expect(openVpn.importCalls, 0);
        expect(wireguard.connected, isFalse);
        expect(openVpn.connected, isFalse);
        expect(wireguard.protectionActive, isFalse);
        expect(openVpn.protectionActive, isFalse);
        expect(
          wireguard.prepareCalls,
          protocol == VpnProtocol.wireGuard ? 1 : 0,
        );
        expect(openVpn.prepareCalls, protocol == VpnProtocol.openVpn ? 1 : 0);

        final lines = DiagnosticLog.recentLines.skip(firstLine).toList();
        final failures = lines.where(
          (line) => line.contains('event=network_protection_prepare_failed '),
        );
        expect(failures, hasLength(1));
        final failure = failures.single;
        expect(
          failure,
          contains(
            'area=${protocol == VpnProtocol.wireGuard ? 'wireguard' : 'openvpn'} ',
          ),
        );
        expect(failure, contains('code=broker_unavailable '));
        expect(failure, contains('windows_error=50 '));
        expect(failure, contains('stage=broker_connection '));
        expect(
          lines.join('\n'),
          isNot(contains('private-native-error-message')),
        );
        expect(
          lines.join('\n'),
          isNot(contains('private-native-error-detail')),
        );
        expect(lines.join('\n'), isNot(contains('audit-synthetic-token')));
      },
    );
  }
}
