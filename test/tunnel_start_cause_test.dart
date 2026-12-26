// SPDX-License-Identifier: MPL-2.0
// Why a WireGuard tunnel did not start, when the service names a cause the
// user can act on. Synthetic bridge doubles only: no network, no Windows
// change.
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';

import 'automatic_protocol_test.dart' as fixtures;

const _location = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard},
);

const _openVpnLocation = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.openVpn},
);

const _domainsMessage =
    'Les domaines du tunnel fractionné n’ont pas pu être appliqués. Fermez les autres programmes qui gèrent le DNS ou retirez ces domaines de la liste, puis réessayez.';

const _otherVpnMessage =
    'Un autre VPN semble actif sur cet ordinateur. Déconnectez-le, puis réessayez.';

const _stages = {
  'AUDIT8516-275': (
    'service_name_in_use',
    'Un autre programme utilise déjà un tunnel WireGuard nommé « FuzeVPN ». Renommez ce tunnel, puis réessayez.',
  ),
  'AUDIT8516-276': (
    'service_deleting',
    'Windows n’a pas fini de supprimer l’ancien tunnel VPN. Fermez la fenêtre « Services » de Windows si elle est ouverte ou redémarrez l’ordinateur, puis réessayez.',
  ),
  'AUDIT8516-278': (
    'adapter_pending',
    'Windows prépare encore le composant réseau du VPN. Patientez quelques minutes, puis réessayez.',
  ),
};

class _FailingWireGuard extends fixtures.AutomaticWireGuard {
  PlatformException? prepareFailure;
  PlatformException? connectFailure;

  bool blocked = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async => blocked
      ? const NetworkProtectionStatus(
          active: true,
          killSwitch: true,
          phase: 'prepared',
        )
      : await super.networkProtectionStatus();

  @override
  Future<void> prepareNetworkProtection() async {
    if (prepareFailure case final failure?) throw failure;
    await super.prepareNetworkProtection();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    if (connectFailure case final failure?) throw failure;
    await super.connect(configuration);
  }
}

class _FailingOpenVpn extends fixtures.AutomaticOpenVpn {
  PlatformException? connectFailure;

  bool blocked = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async => blocked
      ? const NetworkProtectionStatus(
          active: true,
          killSwitch: true,
          phase: 'prepared',
        )
      : await super.networkProtectionStatus();

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    if (connectFailure case final failure?) throw failure;
    await super.importAndConnect(activation);
  }
}

Future<String?> _failedOpenVpnConnection(_FailingOpenVpn openVpn) async {
  final controller =
      AppController(
          api: fixtures.AutomaticApi(),
          store: fixtures.AutomaticStore(),
          wireguard: fixtures.AutomaticWireGuard(),
          openVpn: openVpn,
        )
        ..profile = const UserProfile(
          userId: 'user-start-cause',
          email: 'start-cause@example.invalid',
          firstName: 'Test',
          emailVerified: true,
        )
        ..locations = const [_openVpnLocation]
        ..selectedLocation = _openVpnLocation
        ..openVpnRuntimeAvailable = true
        ..killSwitchEnabled = openVpn.blocked
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnProtocol = VpnProtocol.openVpn;
  addTearDown(controller.dispose);
  await controller.quickConnect();
  expect(
    controller.vpnStatus,
    openVpn.blocked ? VpnStatus.blocked : VpnStatus.error,
  );
  return controller.errorMessage;
}

Future<String?> _failedConnection(_FailingWireGuard wireGuard) async {
  final controller =
      AppController(
          api: fixtures.AutomaticApi(),
          store: fixtures.AutomaticStore(),
          wireguard: wireGuard,
          openVpn: fixtures.AutomaticOpenVpn(),
        )
        ..profile = const UserProfile(
          userId: 'user-start-cause',
          email: 'start-cause@example.invalid',
          firstName: 'Test',
          emailVerified: true,
        )
        ..locations = const [_location]
        ..selectedLocation = _location
        // The preparation only runs for the kill switch.
        ..killSwitchEnabled =
            wireGuard.blocked || wireGuard.prepareFailure != null
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard;
  addTearDown(controller.dispose);
  await controller.quickConnect();
  expect(
    controller.vpnStatus,
    wireGuard.blocked ? VpnStatus.blocked : VpnStatus.error,
  );
  return controller.errorMessage;
}

void main() {
  for (final MapEntry(key: audit, value: (stage, message))
      in _stages.entries) {
    test('$audit a tunnel_failure with stage $stage says what to do', () async {
      final failure = PlatformException(
        code: 'tunnel_failure',
        details: {'stage': stage},
      );
      expect(
        await _failedConnection(_FailingWireGuard()..connectFailure = failure),
        message,
      );
      expect(
        await _failedConnection(_FailingWireGuard()..prepareFailure = failure),
        message,
      );
    });
  }

  test('AUDIT8516-283 another VPN that carries the route is named, with the '
      'kill switch or without it', () async {
    final failure = PlatformException(
      code: 'tunnel_handshake_timeout',
      details: const {'stage': 'other_vpn_active'},
    );
    for (final blocked in [false, true]) {
      expect(
        await _failedConnection(
          _FailingWireGuard()
            ..blocked = blocked
            ..connectFailure = failure,
        ),
        _otherVpnMessage,
      );
    }
    expect(
      await _failedConnection(
        _FailingWireGuard()
          ..blocked = true
          ..connectFailure = PlatformException(
            code: 'tunnel_handshake_timeout',
          ),
      ),
      'Le serveur WireGuard n’a pas confirmé la connexion sécurisée.',
    );
  });

  test('AUDIT8516-283 another VPN is named after an OpenVPN failure too, with '
      'the kill switch or without it', () async {
    for (final code in const [
      'openvpn_no_server_response',
      'openvpn_connection_timeout',
    ]) {
      for (final blocked in [false, true]) {
        final openVpn = _FailingOpenVpn()
          ..blocked = blocked
          ..connectFailure = PlatformException(
            code: code,
            details: const {'stage': 'other_vpn_active'},
          );
        expect(await _failedOpenVpnConnection(openVpn), _otherVpnMessage);
        openVpn.connectFailure = PlatformException(code: code);
        expect(
          await _failedOpenVpnConnection(openVpn),
          openVpnPlatformErrorMessage(code),
        );
      }
    }
    // Only a server that did not answer can be behind that VPN.
    expect(
      openVpnPlatformErrorMessage('openvpn_adapter_failed', const {
        'stage': 'other_vpn_active',
      }),
      openVpnPlatformErrorMessage('openvpn_adapter_failed'),
    );
  });

  test('any other start failure keeps the general message', () async {
    for (final details in [
      null,
      const {'stage': 'other'},
    ]) {
      expect(
        await _failedConnection(
          _FailingWireGuard()
            ..connectFailure = PlatformException(
              code: 'tunnel_failure',
              details: details,
            ),
        ),
        'Le service de tunnel WireGuard n’a pas atteint l’état actif.',
      );
    }
  });

  test('AUDIT8516-279 the split-tunnel domains are named when their '
      'resolver did not start, with the kill switch or without it', () async {
    const code = 'split_tunnel_domains_failed';
    for (final blocked in [false, true]) {
      expect(
        await _failedConnection(
          _FailingWireGuard()
            ..blocked = blocked
            ..connectFailure = PlatformException(code: code),
        ),
        _domainsMessage,
      );
    }
    // OpenVPN says it with the same words.
    expect(openVpnPlatformErrorMessage(code), _domainsMessage);
    // Kept in the local trace, reported within the version-1 vocabulary.
    final codes = <String?>[];
    final stop = DiagnosticLog.observe((area, event, code) => codes.add(code));
    addTearDown(stop);
    await DiagnosticLog.recordFailure(
      area: 'wireguard',
      event: 'native_connect_failed',
      error: PlatformException(code: code),
    );
    expect(codes, [code]);
    expect(diagnosticCode(code), 'network_protection_failed');
    expect(
      LocalDiagnosticTrace.supportEvent({
        'timestamp': '2030-01-01T00:00:00.000Z',
        'area': 'wireguard',
        'event': 'native_connect_failed',
        'code': code,
      })?['code'],
      'network_protection_failed',
    );
  });
}
