// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('transmet les protections choisies au moteur WireGuard', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: false,
        dnsProtection: true,
        webRtcProtection: true,
        ipv4Only: true,
      );
    await bridge.connect(
      const DeviceConfiguration(
        deviceId: 'device-1',
        address: '10.10.0.2/24',
        dns: ['10.10.0.1'],
        serverPublicKey: 'public-key-not-displayed',
        endpoint: '198.51.100.10:51820',
        allowedIps: ['0.0.0.0/0', '::/0'],
        addresses: ['10.10.0.2/24', 'fd00::2/128'],
        ipFamilies: dualStackIpFamilies,
      ),
    );

    expect(received?.method, 'connect');
    final arguments = received?.arguments as Map<Object?, Object?>;
    expect(arguments['killSwitch'], isFalse);
    expect(arguments['dnsProtection'], isTrue);
    expect(arguments.containsKey('ipv6Protection'), isFalse);
    expect(arguments['addresses'], ['10.10.0.2/24', 'fd00::2/128']);
    expect(arguments['webRtcProtection'], isTrue);
    expect(arguments['ipv4Only'], isTrue);
  });

  test('prépare WireGuard avec les protections sélectionnées', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: true,
        dnsProtection: false,
        webRtcProtection: true,
      );
    await bridge.prepareNetworkProtection();

    expect(received?.method, 'prepareConnection');
    expect(received?.arguments, {
      'killSwitch': true,
      'dnsProtection': false,
      'webRtcProtection': true,
      'ipv4Only': false,
    });
  });

  test('prépare AmneziaWG sans exception de tunnel fractionné', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: false,
        dnsProtection: true,
        webRtcProtection: false,
        ipv4Only: true,
      )
      ..configureSplitTunnel(
        SplitTunnelSettings.disabled.copyWith(
          enabled: true,
          allowLocalNetwork: true,
        ),
      );
    await bridge.prepareAmneziaWgConnection();

    expect(received?.method, 'prepareAmneziaWgConnection');
    expect(received?.arguments, {
      'killSwitch': false,
      'dnsProtection': true,
      'webRtcProtection': false,
      'ipv4Only': true,
    });
  });

  test('demande une recréation WireGuard atomique au moteur natif', () async {
    const channel = MethodChannel('com.fuzevpn/windows_wireguard');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    await WireGuardBridge().recreateIdentityForAccount('account-1');

    expect(received?.method, 'recreateIdentityForAccount');
    expect(received?.arguments, {'accountId': 'account-1'});
  });

  test('transmet les protections choisies au moteur OpenVPN', () async {
    const channel = MethodChannel('com.fuzevpn/windows_openvpn');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = OpenVpnBridge()
      ..configureNetworkProtection(
        killSwitch: true,
        dnsProtection: false,
        webRtcProtection: false,
        ipv4Only: true,
      );
    await bridge.importAndConnect(
      OpenVpnActivation(
        deviceId: 'device-1',
        protocol: 'openvpn',
        certificatePem: 'certificate-not-displayed',
        caCertificatePem: 'ca-not-displayed',
        tlsCryptV2ClientKey: 'tls-key-not-displayed',
        endpoint: '198.51.100.10',
        dns: const ['10.10.0.1'],
        address: '10.10.0.2/24',
        serverName: 'frankfurt-01.openvpn.fuzevpn.internal',
        remoteCertTlsServer: true,
        ciphers: const ['AES-256-GCM'],
        notAfter: DateTime.utc(2099),
        addresses: const ['10.10.0.2/24', 'fd00::2/128'],
        allowedIps: const ['0.0.0.0/0', '::/0'],
        ipFamilies: dualStackIpFamilies,
      ),
    );

    expect(received?.method, 'importAndConnect');
    final arguments = received?.arguments as Map<Object?, Object?>;
    expect(arguments['killSwitch'], isTrue);
    expect(arguments['dnsProtection'], isFalse);
    expect(arguments.containsKey('ipv6Protection'), isFalse);
    expect(arguments['ipv6Enabled'], isTrue);
    expect(arguments['addresses'], ['10.10.0.2/24', 'fd00::2/128']);
    expect(arguments['webRtcProtection'], isFalse);
    expect(arguments['ipv4Only'], isTrue);
  });

  test('prépare OpenVPN avec les protections sélectionnées', () async {
    const channel = MethodChannel('com.fuzevpn/windows_openvpn');
    MethodCall? received;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          received = call;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final bridge = OpenVpnBridge()
      ..configureNetworkProtection(
        killSwitch: true,
        dnsProtection: true,
        webRtcProtection: false,
      );
    await bridge.prepareNetworkProtection();

    expect(received?.method, 'prepareConnection');
    expect(received?.arguments, {
      'killSwitch': true,
      'dnsProtection': true,
      'webRtcProtection': false,
      'ipv4Only': false,
    });
  });

  test('transmet toutes les protections à la reconnexion native', () async {
    const wireGuardChannel = MethodChannel('com.fuzevpn/windows_wireguard');
    const openVpnChannel = MethodChannel('com.fuzevpn/windows_openvpn');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final received = <MethodCall>[];
    for (final channel in [wireGuardChannel, openVpnChannel]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        received.add(call);
        return true;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    }

    final wireGuard = WireGuardBridge()
      ..configureNetworkProtection(
        killSwitch: false,
        dnsProtection: true,
        webRtcProtection: true,
        ipv4Only: true,
      );
    expect(await wireGuard.reconnect(), isTrue);
    expect(await OpenVpnBridge().reconnect(), isTrue);

    expect(received.map((call) => call.method), ['reconnect', 'reconnect']);
    expect(received.map((call) => call.arguments), [
      {
        'killSwitch': false,
        'dnsProtection': true,
        'webRtcProtection': true,
        'ipv4Only': true,
      },
      {
        'killSwitch': true,
        'dnsProtection': true,
        'webRtcProtection': true,
        'ipv4Only': false,
      },
    ]);
  });

  test('les moteurs natifs conservent les protections par défaut', () {
    final openVpn = File('windows/runner/openvpn_tunnel.cpp')
        .readAsStringSync();
    final wireGuard = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();
    final options = File('windows/runner/network_protection.h')
        .readAsStringSync();

    expect(openVpn, contains('FlagOrDefault(args, "killSwitch", true)'));
    expect(openVpn, contains('FlagOrDefault(args, "dnsProtection", true)'));
    expect(openVpn, contains('FlagOrDefault(args, "ipv6Enabled", false)'));
    expect(openVpn, contains('FlagOrDefault(args, "webRtcProtection", true)'));
    expect(
      wireGuard,
      contains('BoolArgument(arguments, "webRtcProtection", true)'),
    );
    expect(options, contains('bool web_rtc_protection = true;'));
    expect(options, isNot(contains('ipv6_protection')));
  });

  test('mémorise ensemble les quatre préférences de sécurité', () async {
    final store = _ProtectionStore();
    final controller = AppController(store: store);

    await controller.setKillSwitch(false);
    await controller.setDnsProtection(false);
    await controller.setWebRtcProtection(false);
    await controller.setAutomaticReconnect(false);

    expect(store.killSwitchValue, isFalse);
    expect(store.dnsProtectionValue, isFalse);
    expect(store.webRtcProtectionValue, isFalse);
    expect(store.automaticReconnectValue, isFalse);
  });

  test('migre le stockage v2 sans conserver la préférence IPv6', () async {
    const channel = MethodChannel('com.fuzevpn/windows_secure_store');
    String? committedValue;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'read' &&
              (call.arguments as Map)['key'] == 'security_settings') {
            return 'v2|0|1|0|0|1';
          }
          if (call.method == 'write' &&
              (call.arguments as Map)['key'] == 'security_settings') {
            committedValue = (call.arguments as Map)['value'] as String;
          }
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final settings = await SecureStore().securitySettings();

    expect(settings.killSwitch, isFalse);
    expect(settings.dnsProtection, isTrue);
    expect(settings.webRtcProtection, isFalse);
    expect(settings.automaticReconnect, isTrue);
    expect(committedValue, 'v3|0|1|0|1');
  });

  test('migre le stockage v1 en activant la protection WebRTC', () async {
    const channel = MethodChannel('com.fuzevpn/windows_secure_store');
    String? committedValue;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final key = (call.arguments as Map)['key'];
          if (call.method == 'read' && key == 'security_settings') {
            return 'v1|0|1|0|1';
          }
          if (call.method == 'write' && key == 'security_settings') {
            committedValue = (call.arguments as Map)['value'] as String;
          }
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final settings = await SecureStore().securitySettings();

    expect(settings.killSwitch, isFalse);
    expect(settings.dnsProtection, isTrue);
    expect(settings.webRtcProtection, isTrue);
    expect(settings.automaticReconnect, isTrue);
    expect(committedValue, 'v3|0|1|1|1');
  });

  test('migre les anciennes préférences vers une écriture unique', () async {
    const channel = MethodChannel('com.fuzevpn/windows_secure_store');
    String? committedValue;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final key = (call.arguments as Map)['key'];
          if (call.method == 'read') {
            return switch (key) {
              'kill_switch' => 'false',
              'dns_protection' => 'true',
              'ipv6_protection' => 'false',
              'automatic_reconnect' => 'true',
              _ => null,
            };
          }
          if (call.method == 'write' && key == 'security_settings') {
            committedValue = (call.arguments as Map)['value'] as String;
          }
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null),
    );

    final settings = await SecureStore().securitySettings();

    expect(settings.webRtcProtection, isTrue);
    expect(settings.toStorageValue(), 'v3|0|1|1|1');
    expect(committedValue, 'v3|0|1|1|1');
  });

  test('rétablit la valeur précédente si la persistance échoue', () async {
    final controller = AppController(store: _FailingProtectionStore());

    await controller.setKillSwitch(false);

    expect(controller.killSwitchEnabled, isTrue);
    expect(controller.securitySettingsError, isNotNull);
  });

  test(
    'sérialise les changements rapides sans perdre une préférence',
    () async {
      final store = _ProtectionStore();
      final controller = AppController(store: store);

      await Future.wait([
        controller.setKillSwitch(false),
        controller.setDnsProtection(false),
        controller.setWebRtcProtection(false),
        controller.setAutomaticReconnect(false),
      ]);

      expect(store.savedValues.last, 'v3|0|0|0|0');
    },
  );

  test('le moteur garde une base persistante et des exceptions dynamiques sans secret', () {
    final source = File('windows/runner/network_protection.cpp')
        .readAsStringSync();
    final policy = File('windows/runner/network_protection_lifecycle.h')
        .readAsStringSync();
    expect(source, contains('FWPM_SESSION_FLAG_DYNAMIC'));
    expect(source, contains('FWPM_FILTER_FLAG_PERSISTENT'));
    expect(source, contains('FWPM_FILTER_FLAG_BOOTTIME'));
    expect(source, contains('FWPM_LAYER_ALE_AUTH_CONNECT_V4'));
    expect(source, contains('FWPM_LAYER_ALE_AUTH_CONNECT_V6'));
    expect(source, contains('FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4'));
    expect(source, contains('FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6'));
    expect(source, contains('FWPM_CONDITION_IP_PROTOCOL'));
    expect(source, contains('IPPROTO_UDP'));
    // Tunnel policies confine traffic even with the kill switch off.
    // AmneziaWG starts confinement before bringing up its routes, except for
    // an IPv4-only connection, whose preparation blocks IPv6 alone.
    expect(
      policy.replaceAll(RegExp(r'\s+'), ' '),
      contains(
        'const bool confine = options.kill_switch || !prepared || (options.amneziawg && !options.ipv4_only);',
      ),
    );
    expect(policy, isNot(contains('block_dns')));
    expect(policy, isNot(contains('block_udp')));
    expect(policy, isNot(contains('options.ipv6_protection')));
    expect(source, contains('required IPv6 protection'));
    expect(source, contains('IPv4 kept in the tunnel'));
    expect(source, isNot(contains('protection WebRTC UDP')));
    expect(source, isNot(contains('certificatePem')));
    expect(source, isNot(contains('tlsCryptV2ClientKey')));
    expect(
      policy,
      isNot(contains('options.kill_switch || options.ipv6_protection')),
    );
  });

  test('le trafic transféré (WSL2, Hyper-V, partage de connexion) suit la protection', () {
    final source = File('windows/runner/network_protection.cpp')
        .readAsStringSync();
    expect(source, contains('FWPM_LAYER_IPFORWARD_V4'));
    expect(source, contains('FWPM_LAYER_IPFORWARD_V6'));
    expect(source, contains('FWPM_CONDITION_IP_FORWARD_INTERFACE'));
    expect(source, contains('FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU'));
    expect(source, contains('FuzeVPN - forwarded traffic outside the VPN'));
    expect(source, contains('FuzeVPN - forwarded traffic through the VPN'));
  });

  test('seul le filtre d’intention est lisible par tous les comptes', () {
    final persistence = File('windows/runner/network_protection_persistence.h')
        .readAsStringSync();
    final management = RegExp(r'kManagementSddl\[\] = L"([^"]*)"')
        .firstMatch(persistence);
    final intent = RegExp(r'kIntentSddl\[\] = L"([^"]*)"')
        .firstMatch(persistence);
    expect(management, isNotNull);
    expect(intent, isNotNull);
    expect(management!.group(1), isNot(contains(';;;WD)')));
    expect(intent!.group(1), contains('(A;;GR;;;WD)'));
    expect(intent.group(1), startsWith(management.group(1)!));
  });

  test('WireGuard génère une interface avec les deux adresses', () {
    final source = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();

    expect(source, contains('configuration.addresses[index]'));
    expect(source, contains('configuration.allowed_ips[1] != "::/0"'));
    expect(
      source,
      contains('fuzevpn::IsWireGuardUlaHostCidr(configuration.addresses[1])'),
    );
    expect(source, contains('fuzevpn::IsWireGuardDnsAddress(dns)'));
    expect(source, contains('StringListArgument(*arguments, "addresses"'));
  });

  test('WireGuard protège tunnel, clé et kill switch', () {
    final source = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();

    // Account change with an active session: refused, nothing released.
    final definition = source.indexOf(
      'bool release_network_protection = true) {',
    );
    expect(definition, greaterThanOrEqualTo(0));
    final reset = source.substring(definition);
    final guard = reset.indexOf('IsWireGuardSessionActive()');
    expect(guard, greaterThanOrEqualTo(0));
    expect(reset.indexOf('StopServiceForReuse('), greaterThan(guard));
    expect(reset.indexOf('DisableNetworkProtection('), greaterThan(guard));
    expect(source, contains('return {"tunnel_active",'));
    // The historical API form cannot narrow AllowedIPs.
    expect(source, contains('configuration.allowed_ips.size() != 1 ||'));
    // The private configuration leaves disk once the service has loaded it.
    String method(String signature) {
      final from = source.indexOf(
        signature,
        source.indexOf('class CandidateAttempt {'),
      );
      expect(from, greaterThanOrEqualTo(0), reason: signature);
      return source.substring(from, source.indexOf('\n  }', from));
    }

    const startService =
        'StartServiceForConfig(*path, connection_.failure, connection_.attempts_deadline)';
    const openAdapter =
        'TunnelRuntime::AdapterLuid(&interface_luid_, connection_.attempts_deadline)';
    expect(method('bool StartService() {'), contains(startService));
    expect(method('bool Authenticate() {'), contains(openAdapter));
    expect(startService.allMatches(source), hasLength(1));
    expect(openAdapter.allMatches(source), hasLength(1));
    // RemoveLoadedConfiguration is only called once the service is RUNNING,
    // unlike the RemoveRestrictedConfiguration of the failure branches.
    final run = method('Outcome Run() {');
    final start = run.indexOf(
      'if (!StartService()) return Finish(Outcome::failed);',
    );
    final removal = run.indexOf('RemoveLoadedConfiguration();', start);
    final adapter = run.indexOf('Authenticate()');
    expect(start, greaterThanOrEqualTo(0));
    expect(removal, greaterThan(start));
    expect(adapter, greaterThan(removal));
    expect('RemoveLoadedConfiguration();'.allMatches(source), hasLength(1));
    // A briefly held file is retried for its overwrite, then still unlinked.
    expect(
      source,
      contains('if (RemoveRestrictedConfiguration(true)) return;'),
    );
    expect(source, contains('event=config_removal_failed'));
    // A START_PENDING service is awaited, then stopped.
    expect(source, contains('fuzevpn::StopWireGuardServiceWithin('));
    expect(source, contains('fuzevpn::kWireGuardCleanupReserveMs'));
  });

  test('remplace la session WFP seulement après le commit candidat', () {
    final source = File('windows/runner/network_protection.cpp')
        .readAsStringSync();

    final commit = source.indexOf('FwpmTransactionCommit0(candidate_engine)');
    final swap = source.indexOf('HANDLE previous_engine = engine_handle;');
    final closePrevious = source.indexOf('CloseEngine(&previous_engine);');
    expect(commit, greaterThanOrEqualTo(0));
    expect(swap, greaterThan(commit));
    expect(closePrevious, greaterThan(swap));
    expect(source, contains('CloseEngine(&candidate_engine);'));
    expect(source, isNot(contains('AdapterIndexForAddress')));
    expect(source, contains('ConvertInterfaceLuidToIndex'));
    expect(source, contains('interface_luid.Value == 0'));
  });

  test(
    'la phase préparée autorise le service et la GUI attendus seulement',
    () {
      final source = File('windows/runner/network_protection.cpp')
          .readAsStringSync();

      expect(source, contains('kUiExecutableName[] = L"fuzevpn_windows.exe"'));
      expect(
        source,
        contains('kServiceExecutableName[] = L"fuzevpn-service.exe"'),
      );
      expect(source, contains('WinVerifyTrust'));
      expect(source, contains('current.filename().wstring()'));
      expect(source, contains('if (prepared)'));
      expect(source, contains('FuzeVPN - VPN engine'));
      expect(source, contains('FuzeVPN - application preparation'));
      expect(source, isNot(contains('résolution DNS de préparation')));
      expect(source, contains('FuzeVPN - VPN interface'));
      expect(source, contains('FWP_CONDITION_FLAG_IS_LOOPBACK'));
      expect(source, contains('FuzeVPN - kill switch IPv4'));
      expect(source, contains('FuzeVPN - required IPv6 protection'));
    },
  );

  test('la promotion refuse un propriétaire ou des options différents', () {
    final source = File('windows/runner/network_protection_lifecycle.h')
        .readAsStringSync();

    expect(
      source,
      contains(
        'if (phase_ == NetworkProtectionPhase::inactive) '
        'return unprepared(options);',
      ),
    );
    expect(source, contains('owner_ == owner'));
    expect(source, contains('SameNetworkProtectionOptions(options_, options)'));
    expect(source, contains('NetworkProtectionPhase::tunnel'));
    expect(source, contains('NetworkProtectionPhase::inactive'));
  });

  // DNS filtering is exercised by the native filter-capture regression,
  // including ordinary application port-53 traffic during preparation.

  test('les échecs de connexion ne désactivent plus la protection WFP', () {
    final wireGuard = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();
    final openVpn = File('windows/runner/openvpn_core_module.cpp')
        .readAsStringSync();

    // The connection and the steps it is made of.
    final connectStart = wireGuard.indexOf('bool LoadTunnelIdentity(');
    final disconnectStart = wireGuard.indexOf(
      'bool DisconnectTunnel(',
      connectStart,
    );
    expect(connectStart, greaterThanOrEqualTo(0));
    expect(disconnectStart, greaterThan(connectStart));
    expect(
      wireGuard.substring(connectStart, disconnectStart),
      isNot(contains('DisableNetworkProtection')),
    );
    // AUDIT8516-140: a stopped OpenVPN tunnel only takes with it a policy
    // without kill switch.
    const releaseOpenVpn =
        'DisableNetworkProtection(NetworkProtectionOwner::open_vpn)';
    expect(releaseOpenVpn.allMatches(wireGuard), hasLength(1));
    expect(
      wireGuard,
      contains('if (left.active && !left.kill_switch && !$releaseOpenVpn) {'),
    );
    expect(
      RegExp('DisableNetworkProtection').allMatches(openVpn),
      hasLength(1),
    );
    expect(wireGuard, contains('isNetworkProtectionActive'));
    expect(openVpn, contains('OpenVpnCoreDisconnect()'));
    final suspendStart = openVpn.indexOf(
      'bool OpenVpnCoreSuspendForMigration()',
    );
    final explicitDisconnectStart = openVpn.indexOf(
      'bool OpenVpnCoreDisconnect()',
      suspendStart,
    );
    expect(suspendStart, greaterThanOrEqualTo(0));
    expect(explicitDisconnectStart, greaterThan(suspendStart));
    expect(
      openVpn.substring(suspendStart, explicitDisconnectStart),
      isNot(contains('DisableNetworkProtection')),
    );
    final deleteIdentityStart = openVpn.indexOf(
      'bool OpenVpnCoreDeleteIdentity()',
      explicitDisconnectStart,
    );
    expect(deleteIdentityStart, greaterThan(explicitDisconnectStart));
    expect(
      openVpn.substring(deleteIdentityStart),
      isNot(contains('DisableNetworkProtection')),
    );
  });

  test('prépare avant le moteur et promeut seulement avec le LUID', () {
    final wireGuard = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();
    final openVpn = File('windows/runner/openvpn_core_module.cpp')
        .readAsStringSync();

    final steps = wireGuard.indexOf('bool LoadTunnelIdentity(');
    expect(steps, greaterThanOrEqualTo(0));
    final start = wireGuard.indexOf('bool ConnectTunnel(', steps);
    expect(start, greaterThan(steps));
    final end = wireGuard.indexOf('bool DisconnectTunnel(', start);
    expect(end, greaterThan(start));
    String flat(int from, int to) =>
        wireGuard.substring(from, to).replaceAll(RegExp(r'\s+'), ' ');
    String function(String signature, {String end = '\n}'}) {
      final from = wireGuard.indexOf(signature, steps);
      expect(from, greaterThanOrEqualTo(0), reason: signature);
      return flat(from, wireGuard.indexOf(end, from));
    }

    void expectOrder(String text, List<String> expected) {
      var position = 0;
      for (final step in expected) {
        final next = text.indexOf(step, position);
        expect(next, greaterThanOrEqualTo(position), reason: step);
        position = next + step.length;
      }
    }

    expect(
      'PromoteNetworkProtection('.allMatches(flat(steps, end)),
      hasLength(1),
    );
    // Both branches arm the same WFP owner. Only the direct branch allows
    // the external UDP endpoints. Both join the authenticated adapter path.
    final stealth = function('bool PrepareStealthEndpoint(');
    expectOrder(stealth, [
      'DeclareStealthTransport(transport.address, transport.port)',
      'if (!relay->declaration.declared || !PrepareNetworkProtection(kWireGuardOwner, configuration.protection))',
      'if (!StopPreviousTunnels(connection_deadline, failure)) return false;',
      'StartStealthTransport(transport, configuration.endpoint',
      'numeric_endpoints->push_back(std::move(loopback))',
    ]);
    expect(stealth, isNot(contains('ApplyNetworkProtectionEngineEndpoints')));
    expectOrder(function('bool PrepareDirectEndpoints('), [
      'PrepareWireGuardEndpoints(configuration.endpoint, [&] { return PrepareNetworkProtection(kWireGuardOwner, configuration.protection); }, [&] { return StopPreviousTunnels(connection_deadline, &stop_failure); }',
      'if (!ApplyNetworkProtectionEngineEndpoints(kWireGuardOwner, *numeric_endpoints))',
    ]);
    expectOrder(flat(start, end), [
      'stealth ? PrepareStealthEndpoint(',
      ': PrepareDirectEndpoints(',
      'if (!prepared) return false;',
      'CandidateAttempt(connection, endpoint',
    ]);
    // Each candidate, then what each of its steps does.
    expectOrder(function('Outcome Run() {', end: '\n  }'), [
      'if (!WriteConfiguration()) return Finish(Outcome::failed);',
      'if (!StartService()) return Finish(Outcome::failed);',
      'if (!Authenticate() || fuzevpn_cancel::ConnectCancellationRequested()) return Finish(AbandonUnanswered());',
      'if (!PromoteAndAttach()) return Finish(Outcome::failed);',
      'Commit();',
      'return Finish(Outcome::connected);',
    ]);
    expect(
      function('bool StartService() {', end: '\n  }'),
      contains(
        'StartServiceForConfig(*path, connection_.failure, connection_.attempts_deadline)',
      ),
    );
    expectOrder(function('bool Authenticate() {', end: '\n  }'), [
      'TunnelRuntime::AdapterLuid(&interface_luid_, connection_.attempts_deadline)',
      'authenticated = WaitForPeer(connection_.relay.get())',
    ]);
    expect(
      function('bool WaitForPeer(', end: '\n  }'),
      contains('return WaitForAuthenticatedPeer(resolved_, interface_luid_'),
    );
    expectOrder(function('bool PromoteAndAttach() {', end: '\n  }'), [
      'PromoteNetworkProtection(kWireGuardOwner, interface_luid_, protection)',
      'const bool answers = promoted &&',
      'const bool attached = answers &&',
      'if (attached && ',
      'return true;',
    ]);
    expect(
      function('void Commit() {', end: '\n  }'),
      contains('active_peer.Activate('),
    );
    expect('active_peer.Activate('.allMatches(wireGuard), hasLength(1));
    final openVpnPrepare = openVpn.indexOf(
      '!PrepareNetworkProtection(NetworkProtectionOwner::open_vpn',
    );
    final openVpnDriver = openVpn.indexOf(
      'EnsureBundledOpenVpnDcoDriver()',
      openVpnPrepare,
    );
    final openVpnConnect = openVpn.indexOf(
      'connecting_client->connect()',
      openVpnDriver,
    );
    final openVpnPromote = openVpn.indexOf(
      'PromoteNetworkProtection(NetworkProtectionOwner::open_vpn',
    );

    expect(openVpnPrepare, greaterThanOrEqualTo(0));
    expect(openVpnDriver, greaterThan(openVpnPrepare));
    expect(openVpnConnect, greaterThan(openVpnDriver));
    expect(openVpnPromote, greaterThanOrEqualTo(0));
    expect(openVpn, contains('event.name == "CONNECTED"'));
    expect(openVpn, contains('stop();'));
  });

  test('les moteurs utilisent l’identité de leur véritable adaptateur', () {
    final wireGuard = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();
    final openVpn = File('windows/runner/openvpn_core_module.cpp')
        .readAsStringSync();
    expect(wireGuard, contains('WireGuardGetAdapterLUID'));
    expect(wireGuard, contains('WireGuardOpenAdapter'));
    expect(openVpn, contains('connected->vpn_interface_index'));
    expect(openVpn, contains('ConvertInterfaceIndexToLuid'));
    expect(openVpn, isNot(contains('AdapterIndexForAddress')));
  });

  test('le stockage Windows remplace atomiquement les préférences', () {
    final source = File('windows/runner/secure_store_channel.cpp')
        .readAsStringSync();
    expect(source, contains('MOVEFILE_REPLACE_EXISTING'));
    expect(source, contains('MOVEFILE_WRITE_THROUGH'));
    expect(source, contains('security_settings'));
  });

  test('supprime complètement le service WireGuard à la sortie du broker', () {
    final source = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();
    expect(source, contains('WaitForServiceDeletion'));
    expect(source, contains('ERROR_SERVICE_MARKED_FOR_DELETE'));
    expect(source, contains('service.reset()'));
    expect(source, contains('void RemoveWireGuardTunnelService()'));
  });

  test('réutilise le service WireGuard entre deux connexions', () {
    final wireGuard = File('windows/runner/wireguard_tunnel.cpp')
        .readAsStringSync();

    expect(wireGuard, isNot(contains('ShutdownPrivilegedBroker();')));
    expect(wireGuard, contains('StopServiceForReuse(failure)'));
    expect(
      wireGuard,
      contains('StopServiceForReuse(failure, connection_deadline)'),
    );
    expect(wireGuard, contains('ChangeServiceConfigW('));
    expect(wireGuard, contains('OpenServiceW('));
  });

  test('termine uniquement le moteur OpenVPN de façon déterministe', () {
    final openVpn = File('windows/runner/openvpn_core_module.cpp')
        .readAsStringSync();

    expect(openVpn, contains('bool Stop()'));
    expect(openVpn, contains('WaitForCompletion(std::chrono::seconds(20))'));
    expect(openVpn, contains('if (!Stop()) return false;'));
    expect(openVpn, contains('OpenVpnCoreDisconnect()'));
    expect(openVpn, contains('Client* const connecting_client = client.get()'));
    expect(openVpn, isNot(contains('retiring_thread')));
    expect(openVpn, isNot(contains('std::async')));
    expect(openVpn, isNot(contains('StopBrokerTunnels')));
    expect(openVpn, isNot(contains('ShutdownPrivilegedBroker')));
  });
}

class _ProtectionStore extends SecureStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  bool? killSwitchValue;
  bool? dnsProtectionValue;
  bool? webRtcProtectionValue;
  bool? automaticReconnectValue;
  final List<String> savedValues = [];

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async {
    killSwitchValue = value.killSwitch;
    dnsProtectionValue = value.dnsProtection;
    webRtcProtectionValue = value.webRtcProtection;
    automaticReconnectValue = value.automaticReconnect;
    savedValues.add(value.toStorageValue());
  }
}

class _FailingProtectionStore extends SecureStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) =>
      Future.error(StateError('storage unavailable'));
}
