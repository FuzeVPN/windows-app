// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/models.dart';

const certificatePem = '''-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----''';
const tlsCryptV2ClientKey = '''-----BEGIN OpenVPN tls-crypt-v2 client key-----
QUJD
-----END OpenVPN tls-crypt-v2 client key-----''';

Map<String, dynamic> activation({
  String endpoint = '198.51.100.10',
  Object? remoteCertTlsServer = true,
  Object? dns = const ['10.10.0.1'],
  Object? ciphers = const ['AES-256-GCM'],
  String certificate = certificatePem,
  String caCertificate = certificatePem,
  String tlsCryptV2 = tlsCryptV2ClientKey,
  bool dualStack = false,
}) => {
  'device_id': 'device-123',
  'protocol': 'openvpn',
  'certificate_pem': certificate,
  'ca_certificate_pem': caCertificate,
  'tls_crypt_v2_client_key': tlsCryptV2,
  'endpoint': endpoint,
  'dns': dns,
  'address': '10.10.0.2/24',
  'server_name': 'frankfurt-01.openvpn.fuzevpn.internal',
  'remote_cert_tls_server': remoteCertTlsServer,
  'ciphers': ciphers,
  'not_after': '2027-01-01T12:00:00Z',
  if (dualStack) ...{
    'addresses': ['10.10.0.2/24', 'fd42::2/128'],
    'allowed_ips': ['0.0.0.0/0', '::/0'],
    'ip_families': ['ipv4', 'ipv6'],
  },
};

void main() {
  test('lit les protocoles réellement proposés par un emplacement', () {
    final location = Location.fromJson({
      'id': 'frankfurt-01',
      'display_name': 'Frankfurt 1',
      'city': 'Frankfurt',
      'country_code': 'DE',
      'supported_protocols': ['wireguard', 'openvpn'],
      'supported_ip_families': ['ipv4', 'ipv6'],
    });

    expect(location.supportedProtocols, {
      VpnProtocol.wireGuard,
      VpnProtocol.openVpn,
    });
    expect(location.supportedIpFamilies, {IpFamily.ipv4, IpFamily.ipv6});
    expect(location.supportsIpv6, isTrue);
  });

  test('conserve IPv4 pour une réponse historique sans nouveaux champs', () {
    final profile = OpenVpnActivation.fromJson(
      activation(),
      expectedDeviceId: 'device-123',
    );

    expect(profile.effectiveAddresses, ['10.10.0.2/24']);
    expect(profile.allowedIps, isEmpty);
    expect(profile.ipFamilies, [IpFamily.ipv4]);
    expect(profile.supportsIpv6, isFalse);
  });

  test('valide une activation OpenVPN double pile complète', () {
    final profile = OpenVpnActivation.fromJson(
      activation(dualStack: true),
      expectedDeviceId: 'device-123',
    );

    expect(profile.effectiveAddresses, ['10.10.0.2/24', 'fd42::2/128']);
    expect(profile.allowedIps, ['0.0.0.0/0', '::/0']);
    expect(profile.ipFamilies, dualStackIpFamilies);
    expect(profile.supportsIpv6, isTrue);
  });

  test('valide une configuration WireGuard double pile complète', () {
    final payload = <String, dynamic>{
      'device_id': 'device-123',
      'address': '10.10.0.2/24',
      'addresses': ['10.10.0.2/24', 'fd42::2/128'],
      'dns': ['10.10.0.1'],
      'server_public_key': 'public-key',
      'endpoint': '198.51.100.10:51820',
      'allowed_ips': ['0.0.0.0/0', '::/0'],
      'ip_families': ['ipv4', 'ipv6'],
    };
    final configuration = DeviceConfiguration.fromJson(payload);

    expect(configuration.effectiveAddresses, ['10.10.0.2/24', 'fd42::2/128']);
    expect(configuration.supportsIpv6, isTrue);

    for (final invalid in [
      {
        ...payload,
        'ip_families': ['ipv6', 'ipv4'],
      },
      {
        ...payload,
        'addresses': ['10.10.0.2/24', '2001:db8::2/128'],
      },
      {
        ...payload,
        'allowed_ips': ['::/0', '0.0.0.0/0'],
      },
      {...payload}..remove('ip_families'),
    ]) {
      expect(
        () => DeviceConfiguration.fromJson(invalid),
        throwsFormatException,
      );
    }
  });

  test('refuse les combinaisons double pile incohérentes', () {
    final valid = activation(dualStack: true);
    for (final invalid in [
      {
        ...valid,
        'ip_families': ['ipv6', 'ipv4'],
      },
      {
        ...valid,
        'addresses': ['10.10.0.2/24'],
      },
      {
        ...valid,
        'addresses': ['10.10.0.2/24', '2001:db8::2/128'],
      },
      {
        ...valid,
        'addresses': ['10.10.0.2/24', 'fd42::2/64'],
      },
      {
        ...valid,
        'allowed_ips': ['0.0.0.0/0'],
      },
      {...valid}..remove('addresses'),
    ]) {
      expect(
        () =>
            OpenVpnActivation.fromJson(invalid, expectedDeviceId: 'device-123'),
        throwsFormatException,
      );
    }
  });

  test(
    'valide une activation complète sans rendre ses secrets affichables',
    () {
      final profile = OpenVpnActivation.fromJson(
        activation(),
        expectedDeviceId: 'device-123',
      );

      expect(profile.endpoint, '198.51.100.10');
      expect(profile.address, '10.10.0.2/24');
      expect(profile.dns, ['10.10.0.1']);
      expect(profile.notAfter, DateTime.utc(2027, 1, 1, 12));
      expect(profile.toString(), isNot(contains(tlsCryptV2ClientKey)));
      expect(profile.toString(), isNot(contains(certificatePem)));
    },
  );

  test('accepte CRLF et une chaîne de certificats CA', () {
    final crlfCertificate = certificatePem.replaceAll('\n', '\r\n');
    final profile = OpenVpnActivation.fromJson(
      activation(
        certificate: crlfCertificate,
        caCertificate: '$crlfCertificate\r\n$crlfCertificate',
        tlsCryptV2: tlsCryptV2ClientKey.replaceAll('\n', '\r\n'),
      ),
      expectedDeviceId: 'device-123',
    );

    expect(profile.certificatePem, crlfCertificate);
    expect(profile.caCertificatePem, contains('\r\n'));
  });

  test('refuse les détails d’activation incomplets ou incohérents', () {
    for (final invalid in [
      activation(remoteCertTlsServer: false),
      activation(endpoint: 'vpn.example.com'),
      activation(endpoint: '198.51.100.10\u0000\nscript-security 2'),
      activation(dns: const ['2001:db8::1']),
      activation(dns: const ['1.1.1.1\u0000\nscript-security 2']),
      activation(ciphers: const []),
      {...activation(), 'protocol': 'wireguard'},
      {...activation(), 'device_id': 'other-device'},
      {...activation(), 'address': '10.10.0.2/33'},
      {...activation(), 'not_after': 'not-a-date'},
      activation(certificate: '$certificatePem\n</cert>\nscript-security 2'),
      activation(caCertificate: '$certificatePem\n</ca>\nplugin malicious.dll'),
      activation(
        tlsCryptV2: '$tlsCryptV2ClientKey\n</tls-crypt-v2>\nup malicious.cmd',
      ),
      activation(certificate: '$certificatePem\u0000'),
      activation(certificate: certificatePem.replaceFirst('\n', '\r')),
      activation(certificate: '$certificatePem\n$certificatePem'),
      activation(
        tlsCryptV2: tlsCryptV2ClientKey.replaceFirst(
          'OpenVPN tls-crypt-v2 client key',
          'OpenVPN Static key V1',
        ),
      ),
      activation(
        caCertificate:
            '-----BEGIN CERTIFICATE-----\n${'A' * (64 * 1024)}\n-----END CERTIFICATE-----',
      ),
    ]) {
      expect(
        () =>
            OpenVpnActivation.fromJson(invalid, expectedDeviceId: 'device-123'),
        throwsFormatException,
      );
    }
  });

  test('le serveur pousse la topologie et l adresse OpenVPN', () {
    final nativeSource = File(
      'windows/runner/openvpn_core_module.cpp',
    ).readAsStringSync().replaceAll('\r\n', '\n');
    final start = nativeSource.indexOf(
      'void CoreConnectAttempt::BuildProfile() {',
    );
    expect(start, isNonNegative);
    final end = nativeSource.indexOf('\n}\n', start);
    // Every line of the profile starts in a string of its builder.
    final directives = {
      for (final literal in RegExp(r'"((?:[^"\\]|\\.)*)"').allMatches(
        nativeSource
            .substring(start, end)
            .replaceAll(RegExp('^ *//.*\$', multiLine: true), ''),
      ))
        for (final line in literal[1]!.split(r'\n'))
          line.trim().split(' ').first,
    };

    expect(directives, containsAll(['client', 'dev', 'proto', 'pull-filter']));
    for (final pushed in ['topology', 'ifconfig', 'ifconfig-ipv6']) {
      expect(directives, isNot(contains(pushed)));
    }
  });

  test('OpenVPN accepte IPv6 seulement pour un profil double pile', () {
    final nativeSource = File(
      'windows/runner/openvpn_core_module.cpp',
    ).readAsStringSync();

    expect(nativeSource, contains('proto udp4'));
    expect(nativeSource, contains('config.protoVersionOverride = 4'));
    expect(
      nativeSource,
      contains(
        'SetTunnelNetwork(a.ipv6_enabled && !a.protection.ipv4_only)',
      ),
    );
    expect(nativeSource, contains('if (!tunnel_ipv6_)'));
    expect(nativeSource, contains('pull-filter ignore \\"route-ipv6\\"'));
    expect(nativeSource, contains('pull-filter ignore \\"ifconfig-ipv6\\"'));
  });

  test('le natif canonise les secrets avant de construire le profil', () {
    final nativeSource = File(
      'windows/runner/openvpn_core_module.cpp',
    ).readAsStringSync();
    final connect = nativeSource.indexOf('static bool ConnectLocked');
    final validation = nativeSource.indexOf(
      'CanonicalizeCertificates(a.certificate_pem',
      connect,
    );
    final driver = nativeSource.indexOf(
      'EnsureBundledOpenVpnDcoDriver()',
      connect,
    );
    final profileStart = nativeSource.indexOf(
      'const std::string_view inline_material[] = {',
    );
    final profileEnd = nativeSource.indexOf(
      'erase_remote_material();',
      profileStart,
    );
    final inlineMaterial = nativeSource.substring(profileStart, profileEnd);

    expect(validation, greaterThanOrEqualTo(0));
    expect(profileStart, greaterThan(driver));
    expect(profileEnd, greaterThan(profileStart));
    expect(driver, greaterThan(validation));
    expect(
      nativeSource.substring(validation, driver),
      contains('SetFailure("openvpn_profile_rejected")'),
    );
    expect(nativeSource, contains('NormalizeTlsCryptV2Key('));
    expect(nativeSource, contains('PEM_read_bio_X509('));
    expect(inlineMaterial, isNot(contains('a.certificate_pem')));
    expect(inlineMaterial, isNot(contains('a.ca_certificate_pem')));
    expect(inlineMaterial, isNot(contains('a.tls_crypt_v2_client_key')));
  });

  test('les copies des clés OpenVPN sont effacées après usage', () {
    final nativeSource = File(
      'windows/runner/openvpn_core_module.cpp',
    ).readAsStringSync();
    final profileStart = nativeSource.indexOf(
      'const std::string_view inline_material[] = {',
    );
    final profileEnd = nativeSource.indexOf(
      'erase_remote_material();',
      profileStart,
    );
    expect(profileStart, greaterThanOrEqualTo(0));
    expect(profileEnd, greaterThan(profileStart));
    final inlineMaterial = nativeSource.substring(profileStart, profileEnd);
    // One reservation, then appends: no temporary or reallocation may free
    // an unwiped copy of the private or tls-crypt-v2 key.
    expect(inlineMaterial, contains('profile.reserve(profile_size);'));
    expect(inlineMaterial, isNot(contains('+ identity.key +')));
    expect(inlineMaterial, isNot(contains('+ tls_crypt_v2 +')));

    // The Config copy is wiped as soon as eval_config has parsed it, not
    // kept for the whole tunnel lifetime by the worker thread.
    final evaluate = nativeSource.indexOf('client->eval_config(config);');
    final wipe = nativeSource.indexOf('Erase(&config.content);', evaluate);
    final worker = nativeSource.indexOf('thread = std::thread(', evaluate);
    expect(evaluate, greaterThanOrEqualTo(0));
    expect(wipe, greaterThan(evaluate));
    expect(worker, greaterThan(wipe));
    expect(nativeSource, isNot(contains('config = std::move(config)')));

    // PEM parsing wipes its intermediate buffers on every path.
    expect(
      nativeSource,
      contains('void EraseAll(std::vector<std::string>* values)'),
    );
    expect(nativeSource, contains('if (!keep_blocks) EraseAll(blocks);'));
    expect(nativeSource, contains('value->resize(value->capacity());'));
  });

  test('le profil OpenVPN impose la vérification du certificat serveur', () {
    final nativeSource = File(
      'windows/runner/openvpn_core_module.cpp',
    ).readAsStringSync();
    final profileLiteralStart = nativeSource.indexOf(
      'std::string profile = "client',
    );
    expect(profileLiteralStart, greaterThanOrEqualTo(0));
    final profileLine = nativeSource.substring(
      profileLiteralStart,
      nativeSource.indexOf('\n', profileLiteralStart),
    );
    // CVE-2026-106017 is fixed in OpenVPN 3 >= 3.11.8; the fixed EKU check
    // only runs because the profile asks for it.
    expect(profileLine, contains(r'\nremote-cert-tls server\n'));
    expect(
      profileLine,
      contains(r'\nverify-x509-name " + a.server_name + " name\n'),
    );
    expect(nativeSource, contains('!a.remote_cert_tls_server'));
    expect(nativeSource, contains('!Name(a.server_name)'));
  });

  test('block-local confine le tunnel OpenVPN même sans kill switch', () {
    final nativeSource = File(
      'windows/runner/openvpn_core_module.cpp',
    ).readAsStringSync();
    expect(
      nativeSource,
      contains('if (!split_active) profile += " block-local";'),
    );
    expect(
      nativeSource,
      isNot(contains('a.protection.kill_switch && !split_active')),
    );
  });
}
