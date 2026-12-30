// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'support/controller_source.dart';

void main() {
  String source(String relativePath) =>
      File('${Directory.current.path}${Platform.pathSeparator}$relativePath')
          .readAsStringSync();

  test('the VPN service exposes only a local authenticated pipe', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final endpoint = source('windows/runner/service_pipe_endpoint.h');

    expect(broker, contains(r'--fuzevpn-vpn-service'));
    expect(broker, contains('fuzevpn_ipc::ServicePipeEndpoint endpoint'));
    expect(endpoint, contains('PIPE_REJECT_REMOTE_CLIENTS'));
    expect(endpoint, contains('FILE_FLAG_FIRST_PIPE_INSTANCE'));
    expect(broker, contains('GetNamedPipeClientProcessId'));
    expect(broker, contains('IsTrustedUiProcess'));
    expect(broker, contains('ScopedProtectedStoreUser'));
    expect(broker, isNot(contains('access_token')));
    expect(broker, isNot(contains('"Authorization"')));
    expect(broker, isNot(contains("'Authorization'")));
  });

  test('the privileged service is separated from the Flutter executable', () {
    final cmake = source('windows/runner/CMakeLists.txt');
    final uiMain = source('windows/runner/main.cpp');
    final serviceMain = source('windows/runner/service_main.cpp');
    final signing = source('tools/sign-windows-release.ps1');

    expect(cmake, contains('OUTPUT_NAME "fuzevpn-service"'));
    expect(cmake, contains('FUZEVPN_SERVICE_PROCESS'));
    expect(cmake, contains('fuzevpn_service_codec STATIC'));
    expect(uiMain, isNot(contains('RunPrivilegedBrokerIfRequested')));
    expect(uiMain, isNot(contains('RunWireGuardServiceCommandIfRequested')));
    expect(serviceMain, contains('RunPrivilegedBrokerIfRequested'));
    expect(serviceMain, contains('RunWireGuardServiceCommandIfRequested'));
    expect(signing, contains("'fuzevpn-service.exe'"));
  });

  test('le client graphique Windows est limité à une seule instance', () {
    final main = source('windows/runner/main.cpp');
    final window = source('windows/runner/flutter_window.cpp');
    final singleInstance = source('windows/runner/single_instance.h');

    expect(singleInstance, contains(r'Local\\FuzeVPN.Windows.SingleInstance'));
    expect(main, contains('CreateMutexW'));
    expect(main, contains('FuzeVpnDecideSingleInstanceStartup('));
    expect(singleInstance, contains('ERROR_ALREADY_EXISTS'));
    expect(
      main,
      contains('instance_decision != FuzeVpnSingleInstanceDecision::primary'),
    );
    expect(main, contains('FuzeVpnStartedMinimized(command_line_arguments)'));
    expect(main, contains('ReuseExistingInstance(minimized, &instance_mutex)'));
    expect(main, contains('FuzeVpnTryReuseExistingWindow('));
    expect(singleInstance, contains('minimized || post_activation(window)'));
    expect(main, contains('FindWindowExW'));
    expect(main, contains('QueryFullProcessImageNameW'));
    expect(main, contains('PostMessageW'));
    expect(window, contains('FuzeVpnSingleInstanceMessage'));
    expect(window, contains('ActivateFuzeVpnWindow'));
    expect(singleInstance, contains('FlashWindowEx'));
    expect(main, isNot(contains('TerminateProcess')));
    expect(main, isNot(contains('fuzevpn-service')));
  });

  test('the window does not wait for the shaders of the default renderer', () {
    final main = source('windows/runner/main.cpp');
    final project = main.indexOf('\n  flutter::DartProject project(L"data");');
    final renderer = main.indexOf(
      '\n  project.set_impeller_switch(flutter::ImpellerSwitch::Disabled);',
    );
    // The window copies the project: a later choice would change nothing.
    final window = main.indexOf('\n  FlutterWindow window(project);');

    expect(project, isNot(-1));
    expect(renderer, greaterThan(project));
    expect(window, greaterThan(renderer));
  });

  test(
    'le nom d’appareil Windows expose les versions sans numéro de build',
    () {
      final bridge = source('lib/core/window_bridge.dart');
      final window = source('windows/runner/flutter_window.cpp');
      final cmake = source('windows/runner/CMakeLists.txt');

      expect(bridge, contains("'getDeviceName'"));
      expect(window, contains('getDeviceName'));
      expect(window, contains('FLUTTER_VERSION'));
      expect(window, contains("version.find('+')"));
      expect(window, isNot(contains('"1.0.1"')));
      expect(window, contains('version.empty()'));
      expect(window, contains('RtlGetVersion'));
      expect(window, contains('version.dwBuildNumber >= 22000'));
      expect(window, contains('Windows 11'));
      expect(window, contains('Windows 10'));
      expect(window, contains('return "Windows";'));
      expect(cmake, contains('FLUTTER_VERSION='));
    },
  );

  test('AUDIT8516-379 a service the application creates is named and '
      'described in the language of Windows', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final creation = broker.substring(
      broker.indexOf('int InstallVpnService()'),
      broker.indexOf('int UninstallVpnService()'),
    );
    final native = source('windows/runner/generated_native_catalogs.h');

    expect(broker, isNot(contains('Gère les tunnels')));
    expect(broker, isNot(contains('service VPN"')));
    expect(creation, contains('NativeSystemCatalog('));
    expect(creation, contains('.service_display_name'));
    expect(creation, contains('.service_description'));
    // The reviewed sentences of the installer, not a second translation.
    for (final code in ['en', 'es', 'fr']) {
      final installer =
          jsonDecode(source('installer/l10n/catalogs/$code.json')) as Map;
      final line = native
          .split('\n')
          .firstWhere((line) => line.startsWith('  {L"$code"'));
      final description = (installer['msi.ServiceDescription'] as String)
          .replaceAllMapped(
            RegExp(r'[^\x00-\x7f]'),
            (match) =>
                '\\u${match[0]!.codeUnitAt(0).toRadixString(16).padLeft(4, '0')}',
          );
      expect(line, contains('L"$description"'));
    }
  });

  test('service installation requires a valid Authenticode signature', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final signing = source('tools/sign-windows-release.ps1');

    expect(broker, contains('WinVerifyTrust'));
    expect(broker, contains('!IsCurrentExecutableTrusted()'));
    expect(signing, contains("'/fd', 'SHA256'"));
    expect(signing, contains("'/td', 'SHA256'"));
    expect(signing, contains(r"'/tr', $policy.TimestampUrl"));
    expect(signing, contains('signtool verification failed'));
  });

  test('service DPAPI impersonation is scoped to protected-store calls', () {
    final header = source('windows/runner/protected_store.h');
    final store = source('windows/runner/secure_store_channel.cpp');

    expect(header, contains('class ScopedProtectedStoreUser final'));
    expect(store, contains('class ScopedStoreImpersonation final'));
    expect(store, contains('ImpersonateLoggedOnUser'));
    expect(store, contains('RevertToSelf'));
  });

  test('la lecture reste locale et la recréation passe par le service', () {
    final wireGuard = source('windows/runner/wireguard_tunnel.cpp');
    final openVpn = source('windows/runner/openvpn_tunnel.cpp');

    final wireGuardChannel = wireGuard.indexOf('void RegisterWireGuardChannel');
    final wireGuardRoute = wireGuard.substring(
      wireGuard.indexOf(
        'if (call.method_name() == "getOrCreatePublicKey")',
        wireGuardChannel,
      ),
      wireGuard.indexOf(
        'if (call.method_name() == "prepareIdentityForAccount")',
        wireGuardChannel,
      ),
    );
    expect(
      wireGuardRoute,
      contains('RouteGetOrCreatePublicKey(call, std::move(result));'),
    );
    expect(wireGuardRoute, isNot(contains('ForwardPrivilegedCall')));
    final wireGuardIdentityStart = wireGuard.indexOf(
      'void RouteGetOrCreatePublicKey(',
    );
    final wireGuardIdentity = wireGuard.substring(
      wireGuardIdentityStart,
      wireGuard.indexOf('\n}', wireGuardIdentityStart),
    );
    expect(wireGuardIdentity, contains('ReadStoredPublicKeyForAccount'));
    expect(wireGuardIdentity, contains('ForwardPrivilegedCall'));
    expect(
      wireGuardIdentity.indexOf('ReadStoredPublicKeyForAccount'),
      lessThan(wireGuardIdentity.indexOf('ForwardPrivilegedCall')),
    );

    final openVpnIdentity = openVpn.substring(
      openVpn.indexOf(
        'if (call.method_name() == "getOrCreateCsr" ||',
        openVpn.indexOf('void RegisterOpenVpnChannel'),
      ),
      openVpn.indexOf(
        'if (call.method_name() == "prepareConnection" ||',
        openVpn.indexOf('void RegisterOpenVpnChannel'),
      ),
    );
    expect(openVpnIdentity, isNot(contains('ForwardPrivilegedCall')));
  });

  test('la recréation WireGuard est une seule opération native sérialisée', () {
    final wireGuard = source('windows/runner/wireguard_tunnel.cpp');
    final bridge = source('lib/core/wireguard_bridge.dart');
    final controller = controllerLibrarySource();

    expect(wireGuard, contains('bool RecreateIdentityForAccount('));
    expect(wireGuard, contains('if (!ResetIdentity(failure, false))'));
    expect(wireGuard, contains('bool release_network_protection = true'));
    expect(wireGuard, contains('CreateIdentityForAccount('));
    expect(
      wireGuard,
      contains('call.method_name() == "recreateIdentityForAccount"'),
    );
    expect(bridge, contains(".invokeMethod('recreateIdentityForAccount'"));
    expect(controller, contains('_wireguard.recreateIdentityForAccount('));
  });

  test('le diagnostic natif ne conserve que des opérations non sensibles', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final diagnostic = source('lib/core/diagnostic_log.dart');

    expect(broker, contains('native_last_operation.txt'));
    expect(broker, contains('native_diagnostic.log'));
    expect(broker, contains('operation == "wireguard.connect"'));
    expect(
      broker,
      contains('operation == "wireguard.recreateIdentityForAccount"'),
    );
    expect(broker, contains('operation == "openvpn.importAndConnect"'));
    expect(diagnostic, contains('diagnostic.log'));
    expect(diagnostic, contains("'redacted'"));
    expect(diagnostic, isNot(contains('access_token')));
    expect(diagnostic, isNot(contains('csr_pem')));
    expect(diagnostic, isNot(contains('private_key')));
    expect(broker, isNot(contains('native_request.txt')));
    expect(broker, isNot(contains('native_response.txt')));
  });

  test('le broker attend la lecture complète de sa réponse', () {
    final broker = source('windows/runner/privileged_broker.cpp');

    expect(broker, contains('kResponseAckMagic'));
    expect(broker, contains('response_acknowledged'));
    expect(broker, contains('ReadExactOverlapped'));
    expect(
      broker,
      contains(
        'WriteExactOverlapped(pipe, client_cancel_event, &kResponseAckMagic',
      ),
    );
  });

  test('the kill switch is owned by the privileged VPN runtime', () {
    final protection = source('windows/runner/network_protection.cpp');
    final runtime = source('windows/runner/privileged_runtime.cpp');
    final main = source('windows/runner/main.cpp');

    expect(protection, contains('CanManageNetworkProtection()'));
    expect(runtime, contains('PrivilegedRuntimeKind::vpn_service'));
    expect(runtime, contains('PrivilegedRuntimeKind::elevated_broker'));
    expect(main, contains('if (!IsPersistentVpnServiceRunning())'));
  });

  test('pre-connect UI access stays bound to authenticated runtimes', () {
    final protection = source('windows/runner/network_protection.cpp');
    final broker = source('windows/runner/privileged_broker.cpp');

    expect(
      protection,
      contains('kUiExecutableName[] = L"fuzevpn_windows.exe"'),
    );
    expect(
      protection,
      contains('kServiceExecutableName[] = L"fuzevpn-service.exe"'),
    );
    expect(protection, contains('if (IsVpnServiceRuntime())'));
    expect(protection, contains('!IsFileTrusted(candidate_text)'));
    expect(protection, contains('current.filename().wstring()'));
    expect(
      protection,
      isNot(
        contains(
          '_wcsicmp(candidate_text.c_str(), current_executable.c_str())',
        ),
      ),
    );
    expect(
      broker,
      contains('IsDevelopmentBrokerImage(parent, kUiExecutableName)'),
    );
    expect(broker, contains('IsUnsignedDevelopmentPair()'));
    expect(
      broker,
      contains(
        'SetPrivilegedRuntimeKind(PrivilegedRuntimeKind::elevated_broker)',
      ),
    );
  });

  test(
    'runtime recovery restores protection before cleanup and availability',
    () {
      final broker = source('windows/runner/privileged_broker.cpp');

      expect(broker, contains('SERVICE_CONFIG_FAILURE_ACTIONS'));
      final recovery = broker.indexOf(
        'const bool recovered = RestoreNetworkProtection(recovered_user, &recovered_session_user)',
      );
      final ownership = broker.indexOf(
        'runtime_ownership.AuthorizeMutation(*recovered_user, true)',
        recovery,
      );
      // The cleanup is skipped, as before, when the recovery failed.
      final cleanup = broker.indexOf(
        'if (!recovered || !StopBrokerTunnels())',
        recovery,
      );
      expect(recovery, greaterThan(-1));
      expect(ownership, greaterThan(recovery));
      expect(cleanup, greaterThan(ownership));
      expect('RestoreNetworkProtection('.allMatches(broker), hasLength(1));
      for (final runtime in ['int RunVpnServiceLoop()', 'int RunBroker(']) {
        final start = broker.indexOf(runtime);
        final recovered = broker.indexOf(
          'RecoverPreviousRuntime(&recovered_user)',
          start,
        );
        final status = broker.indexOf('PublishTunnelStatus', start);
        expect(recovered, greaterThan(start));
        expect(status, greaterThan(recovered));
      }
      expect(broker, contains('RemoveWireGuardTunnelService();'));
      expect(broker, contains('runtime_lock.AcquireMachineRuntime()'));
      expect(broker, contains('OpenVpnCoreRecoverNetworkState()'));
    },
  );

  // The behaviours below are executed by the native broker_service and
  // native_security tests; these checks only keep the wiring in place.
  test('every service pipe listen is armed early and never spins', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final listener = source('windows/runner/broker_pipe_listener.h');
    final endpoint = source('windows/runner/service_pipe_endpoint.h');

    expect(listener, contains('ERROR_NO_DATA'));
    expect(listener, contains('Api::Disconnect(pipe_)'));
    expect(listener, contains('kListenRetryMaximumMs'));
    expect(endpoint, contains('if (!arm(pipe_,'));
    expect(
      endpoint.indexOf('if (!arm(pipe_,'),
      lessThan(endpoint.indexOf('Store<Api>::Publish(record_, &error)')),
    );
    expect(broker, isNot(contains('WaitForPipeClient')));
    final serviceLoop = broker.substring(
      broker.indexOf('int RunVpnServiceLoop()'),
    );
    expect(serviceLoop.indexOf('request_workers.Arm(created)'), isNot(-1));
    expect(
      serviceLoop.indexOf('request_workers.Arm(created)'),
      lessThan(serviceLoop.indexOf('SetVpnServiceStatus(SERVICE_RUNNING)')),
    );
    expect(broker, contains('kServerRequestReadTimeoutMs'));
  });

  // Executed by broker_service (TestConcurrentInstancesRealPipe) and
  // native_security (TestConcurrentServiceInstances).
  test('the service serves several request instances concurrently', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final server = source('windows/runner/broker_pipe_server.h');
    final endpoint = source('windows/runner/service_pipe_endpoint.h');

    expect(server, contains('kServiceRequestPipeInstances = 6'));
    expect(server, contains('kMaxConnectionsPerAccount = 4'));
    expect(endpoint, contains('first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0'));
    final serviceLoop = broker.substring(
      broker.indexOf('void RunServiceControlLoop('),
      broker.indexOf('void WINAPI VpnServiceMain('),
    );
    expect(serviceLoop, contains('fuzevpn_ipc::kServiceRequestPipeInstances'));
    expect(serviceLoop, contains('ServeServiceClient(pipe, stop, &gate)'));
    // The control thread never serves a client; runtime decisions share the
    // requests' gate.
    expect(serviceLoop, isNot(contains('ReadFrameOverlapped')));
    expect(serviceLoop, contains('ProcessOwnerLogoffs(gate->wireguard_status'));
    final client = broker.substring(
      broker.indexOf('void ServeServiceClient('),
      broker.indexOf('int RunVpnServiceLoop()'),
    );
    // The account lease is charged before the caller authentication, so an
    // over-quota connection never reaches the signature check.
    final lease = client.indexOf('AccountConnectionQuota::Lease');
    final authentication = client.indexOf('service_client_token(pipe)');
    final read = client.indexOf('ReadFrameOverlapped');
    final gate = client.indexOf('LockGateForClient(gate, pipe, stop, &lock)');
    final dispatch = client.indexOf('Dispatch(request');
    final write = client.indexOf('SendResponse(pipe, stop');
    expect(lease, greaterThan(-1));
    expect(authentication, greaterThan(lease));
    expect(read, greaterThan(authentication));
    expect(gate, greaterThan(read));
    expect(dispatch, greaterThan(gate));
    expect(write, greaterThan(dispatch));
    expect(
      broker.substring(
        broker.indexOf('void SendResponse('),
        broker.indexOf('void ServeServiceClient('),
      ),
      contains('WriteFrameOverlapped(pipe, stop, *response'),
    );
    expect(client, contains('TokenUserSidString(user_token) == lease.account()'));
    expect(client, contains('PipeClientAwaitingResponse(pipe)'));
    // A worker queued behind a long dispatch notices an abandoned client.
    expect(broker, contains('std::timed_mutex mutex;'));
    expect(broker, contains('lock->try_lock_for(kGateClientPollInterval)'));
    expect(broker, contains('available == 0;'));
  });

  // Executed by native_security_production, the same suite compiled with
  // FUZEVPN_ALLOW_PORTABLE_DEV=0 in every build.
  test('production-policy builds contain no development broker', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final policy = source('windows/runner/broker_development_policy.h');
    final cmake = source('windows/runner/CMakeLists.txt');

    expect(policy, contains('#define FUZEVPN_DEVELOPMENT_BROKER 0'));
    expect(policy, isNot(contains('CanSkipProtectedInstallation')));
    expect(
      broker,
      contains('constexpr bool IsUnsignedDevelopmentPair() { return false; }'),
    );
    final switchDeclaration = broker.indexOf(
      'constexpr wchar_t kBrokerSwitch[]',
    );
    expect(
      broker.lastIndexOf('#if FUZEVPN_DEVELOPMENT_BROKER', switchDeclaration),
      greaterThan(-1),
    );
    final launch = broker.indexOf('HANDLE LaunchBroker(');
    expect(
      broker.substring(launch - 40, launch),
      contains('#if FUZEVPN_DEVELOPMENT_BROKER'),
    );
    expect(
      'kBrokerSwitch'.allMatches(broker).length,
      equals(3),
      reason: 'declaration, launch and command line, all development-only',
    );
    expect(
      broker,
      contains(
        'if (!portable && !fuzevpn_broker::kDevelopmentBrokerCompiled) '
        'return EXIT_FAILURE;',
      ),
    );
    expect(cmake, contains('FUZEVPN_ALLOW_PORTABLE_DEV=0)'));
    expect(
      cmake,
      contains(
        'fuzevpn_add_native_test(native_security_production '
        'fuzevpn_native_security_production_test)',
      ),
    );
  });

  test('a shared PC is released at logoff or by an administrator only', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final ownership = source('windows/runner/runtime_ownership.h');
    final main = source('windows/runner/main.cpp');

    expect(broker, contains('SERVICE_ACCEPT_SESSIONCHANGE'));
    expect(broker, contains('WTS_SESSION_LOGOFF'));
    expect(broker, contains('service_logoff_queue.Shutdown()'));
    // Fast Startup and hibernation never deliver SERVICE_CONTROL_SHUTDOWN.
    expect(broker, contains('SERVICE_ACCEPT_POWEREVENT'));
    expect(broker, contains('service_logoff_queue.Suspend()'));
    expect(broker, contains('GetSystemMetrics(SM_SHUTTINGDOWN)'));
    // Only the explicit recovery request stops another account's runtime.
    expect(
      broker,
      contains('caller_is_administrator && IsAdministratorReleaseMethod(name)'),
    );
    expect(broker, contains('IsElevatedAdministratorToken(user_token)'));
    expect(broker, contains('"broker.releaseRuntime"'));
    expect(ownership, contains('administrator_release'));
    expect(main, contains('RunElevatedRuntimeReleaseIfRequested()'));
  });

  test('the service gates connect requests and the UI resists injection', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    final authorization = source('windows/runner/server_authorization.h');
    final main = source('windows/runner/main.cpp');

    expect(
      broker,
      contains('AuthorizeConnectServer(name, arguments, &sanitized_arguments)'),
    );
    expect(broker, contains('"server_authorization"'));
    expect(authorization, contains('BCRYPT_ECDSA_P256_ALGORITHM'));
    expect(authorization, contains('kRequireApiAttestation'));
    expect(main, contains('ProcessExtensionPointDisablePolicy'));
    expect(main, contains('ProcessImageLoadPolicy'));
    expect(main, contains(';;;OW)'));
    expect(main, isNot(contains('ProcessDynamicCodePolicy')));
    expect(main, isNot(contains('ProcessSignaturePolicy')));
    expect(main, isNot(contains('PROCESS_VM_WRITE |')));
  });

  test(
    'the service upgrades an outdated ovpn-dco driver in the background',
    () {
      final broker = source('windows/runner/privileged_broker.cpp');

      expect(broker, contains('UpgradeInstalledDcoDriverIfOutdated(&error)'));
      final serviceLoop = broker.substring(
        broker.indexOf('int RunVpnServiceLoop()'),
      );
      expect(
        serviceLoop.indexOf('SetVpnServiceStatus(SERVICE_RUNNING)'),
        lessThan(serviceLoop.indexOf('dco_upgrade.Start()')),
      );
    },
  );

  test('a service configuration mismatch is diagnosed by the parent', () {
    final broker = source('windows/runner/privileged_broker.cpp');
    expect(broker, contains('SetLastError(ERROR_BAD_CONFIGURATION)'));
    expect(broker, contains('static_cast<int>(ERROR_BAD_CONFIGURATION)'));
    expect(broker, contains('GetExitCodeProcess(installer, &exit_code)'));
    expect(broker, contains('RecordServiceInstallerResult(installer)'));
    expect(broker, contains('"service_configuration_mismatch"'));
    expect(broker, contains('"broker.installService="'));
  });

  test('WireGuard keeps its pinned runtime and per-candidate wiring', () {
    final tunnel = source('windows/runner/wireguard_tunnel.cpp');
    // The tunnel-service process (fuzevpn-tunnel.exe) loads tunnel.dll.
    final host = source('windows/runner/wireguard_tunnel_host.h');

    // tunnel.dll stays pinned in the tunnel-service process and never maps
    // its Go runtime elsewhere: keys come from the OpenSSL implementation.
    expect(host, contains('GET_MODULE_HANDLE_EX_FLAG_PIN'));
    expect(tunnel, contains('fuzevpn::GenerateWireGuardKeypair('));
    expect(tunnel, isNot(contains('WireGuardGenerateKeypair')));
    for (final file in [tunnel, host]) {
      expect(file, isNot(contains('FreeLibrary(module_)')));
      expect(file, isNot(contains('FreeLibrary(loaded)')));
      expect(file, isNot(contains('FreeLibrary(runtime_module)')));
    }
    // Every candidate gets the same handshake window, then a bounded wait
    // for traffic beyond the handshake bytes. The simulated-clock native
    // tests exercise both timeouts and early success on received packets.
    final endpoints = source('windows/runner/wireguard_endpoint.h');
    expect(endpoints, contains('kWireGuardHandshakeWaitMs = 8000;'));
    expect(endpoints, contains('kWireGuardInitialTrafficWaitMs = 15000;'));
    final handshake = endpoints.indexOf(
      'WaitForWireGuardHandshake(kWireGuardHandshakeWaitMs, attempt_deadline',
    );
    final traffic = endpoints.indexOf(
      'WaitForWireGuardHandshake(kWireGuardInitialTrafficWaitMs, attempt_deadline',
    );
    expect(handshake, greaterThanOrEqualTo(0));
    expect(traffic, greaterThan(handshake));
    expect(endpoints.indexOf('observed->rx > first.rx'), greaterThan(traffic));
    expect(
      tunnel,
      contains('fuzevpn::WaitForWireGuardTraffic(connection_deadline,'),
    );
    expect(
      tunnel,
      contains(
        'SolicitTunnelTraffic(configuration.dns, configuration.addresses, interface_luid)',
      ),
    );
    expect(tunnel, contains('tick + fuzevpn::kWireGuardHandshakeWaitMs'));
    expect(tunnel, contains('tick + fuzevpn::kWireGuardInitialTrafficWaitMs'));
    expect(tunnel, isNot(contains('WireGuardHandshakeWindow(')));
    expect(tunnel, isNot(contains('8000, connection_deadline')));
    // A stuck adapter lookup is reported as adapter_open, not starting.
    final adapterStage = tunnel.indexOf(
      'snapshot_.stage = Stage::adapter_open;',
    );
    final adapterLookup = tunnel.indexOf(
      'TunnelRuntime::AdapterLuid(&interface_luid_, connection_.attempts_deadline)',
    );
    expect(adapterStage, isNot(-1));
    expect(adapterLookup, greaterThan(adapterStage));
    // Every exit of a candidate attempt writes its snapshot.
    final attemptStart = tunnel.indexOf('class CandidateAttempt {');
    final attemptEnd = tunnel.indexOf('\n};', attemptStart);
    expect(attemptStart, greaterThanOrEqualTo(0));
    expect(attemptEnd, greaterThan(adapterLookup));
    final attempt = tunnel.substring(attemptStart, attemptEnd);
    String method(String signature) {
      final from = attempt.indexOf(signature);
      expect(from, greaterThanOrEqualTo(0), reason: signature);
      return attempt.substring(from, attempt.indexOf('\n  }', from));
    }

    expect(
      attempt,
      contains('WaitForAuthenticatedPeer(resolved_, interface_luid_'),
    );
    expect(
      method('Outcome Finish(Outcome outcome) {'),
      contains('WriteAttemptSnapshot(snapshot_);'),
    );
    // Run is the only way in, and Finish its only way out.
    expect(
      attempt.substring(0, attempt.indexOf(' private:')),
      contains('Outcome Run() {'),
    );
    final run = method('Outcome Run() {');
    expect('return Finish('.allMatches(run), hasLength(5));
    expect(RegExp(r'\breturn\b').allMatches(run), hasLength(5));
  });

  test('the announced Stealth engine is the one of the helper', () {
    // The API refuses Stealth to an engine it finds too old.
    final built = RegExp(r'stealthBuild=([\d.]+)')
        .firstMatch(source('tools/build-amneziawg.ps1'))
        ?.group(1);
    final announced = RegExp(
      r'"stealthEngineVersion".*?EncodableValue\("(.*?)"\)',
      dotAll: true,
    ).firstMatch(source('windows/runner/wireguard_tunnel.cpp'))?.group(1);
    expect(built, isNotNull);
    expect(announced, built);
  });
}
