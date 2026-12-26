// SPDX-License-Identifier: MPL-2.0
// Every state the window can show, reached as a person would.
import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';

import 'press_bench.dart';
import 'window_world.dart';

Future<void> _connect(Bench b) async {
  unawaited(b.controller.quickConnect());
  await b.pass(700);
}

Future<void> _breakTunnel(Bench b) async {
  await _connect(b);
  b.world
    ..breakTunnel()
    ..reachable = false
    ..connectFailure = 'wireguard_start_failed';
  for (var i = 0; i < 2; i++) {
    unawaited(b.controller.checkTunnelHealthNow());
    await b.pass(300);
  }
}

Future<void> _move(Bench b) async {
  await _connect(b);
  unawaited(b.controller.prepareLocationChange(worldLocations[3]));
  await b.pass(200);
  unawaited(b.controller.confirmPreparedLocationChange());
  await b.pass(1000);
}

/// Opens [category] of the settings, whose field gets [entry].
Future<void> _settings(Bench b, String category, {String? entry}) async {
  await b.settle();
  final routes = b.routes;
  do {
    // The window has a page of the same name, before them.
    final control = b.controls().lastWhere((c) => c.says(category));
    await b.press((await b.show(control))!, Input.mouse);
    await b.settle();
    // A small window has them in a menu.
  } while (b.routes > routes);
  if (entry == null) return;
  final field = find.byKey(const ValueKey('split-tunnel-range-field'));
  await b.tester.enterText(field, entry);
  await b.settle();
}

Scene _refused(
  String code, {
  required bool killSwitch,
  int status = 409,
  String protocol = 'wireguard',
  bool enrolled = true,
  int? retryAfter,
}) => Scene(
  'refused, $code',
  () => World(killSwitch: killSwitch, protocol: protocol, enrolled: enrolled),
  before: (w) {
    final error = refusal(status, code, retryAfter: retryAfter);
    for (final call in ['register', 'attach', 'openVpnProfile']) {
      w.refusals[call] = error;
    }
  },
  reach: _connect,
);

Scene _failed(
  String code, {
  required bool killSwitch,
  String protocol = 'wireguard',
  bool automaticReconnect = false,
}) => Scene(
  'failed, $code, $protocol',
  () => World(
    killSwitch: killSwitch,
    protocol: protocol,
    automaticReconnect: automaticReconnect,
    splitTunnel: protocol != 'amneziawg',
  ),
  before: (w) => w
    ..connectFailure = code
    ..amneziaWg = protocol == 'amneziawg',
  reach: _connect,
);

List<Scene> scenes({required bool killSwitch}) {
  World world() => World(killSwitch: killSwitch);
  return [
    Scene('disconnected', world),
    Scene(
      'connecting',
      world,
      reach: (b) async {
        b.world.answers = Answers.slow;
        unawaited(b.controller.quickConnect());
      },
    ),
    Scene('connected', world, reach: _connect),
    Scene(
      'disconnecting',
      world,
      reach: (b) async {
        await _connect(b);
        b.world.answers = Answers.slow;
        unawaited(b.controller.disconnectVpn());
      },
    ),
    Scene(
      'stop refused',
      world,
      reach: (b) async {
        await _connect(b);
        b.world.disconnectFailure = 'broker_response_timeout';
        unawaited(b.controller.disconnectVpn());
        await b.pass(3000);
      },
    ),
    _failed('wireguard_start_failed', killSwitch: killSwitch),
    _failed(
      'wireguard_start_failed',
      killSwitch: killSwitch,
      automaticReconnect: true,
    ),
    _failed('key_unavailable', killSwitch: killSwitch),
    _failed('wireguard_start_failed', killSwitch: killSwitch, protocol: 'auto'),
    _failed(
      'wireguard_start_failed',
      killSwitch: killSwitch,
      protocol: 'amneziawg',
    ),
    _failed(
      'openvpn_local_identity_failed',
      killSwitch: killSwitch,
      protocol: 'openvpn',
    ),
    Scene('reconnection planned', world, reach: _breakTunnel),
    Scene(
      'tunnel lost',
      () => World(killSwitch: killSwitch, automaticReconnect: false),
      reach: _breakTunnel,
    ),
    Scene('state unknown', world, before: (w) => w.readable = false),
    Scene(
      'state no longer known',
      world,
      reach: (b) async {
        await _connect(b);
        b.world.readable = false;
        for (var i = 0; i < 4; i++) {
          unawaited(b.controller.checkTunnelHealthNow());
          await b.pass(300);
        }
      },
    ),
    _refused('subscription_required', killSwitch: killSwitch, status: 403),
    _refused(
      'email_verification_required',
      killSwitch: killSwitch,
      status: 403,
    ),
    _refused('device_limit', killSwitch: killSwitch),
    _refused('device_exists', killSwitch: killSwitch),
    _refused(
      'device_identity_revoked',
      killSwitch: killSwitch,
      enrolled: false,
    ),
    _refused('node_unavailable', killSwitch: killSwitch, status: 503),
    _refused('server_full', killSwitch: killSwitch),
    _refused('capacity_unavailable', killSwitch: killSwitch, status: 503),
    _refused(
      'rate_limited',
      killSwitch: killSwitch,
      status: 429,
      retryAfter: 30,
    ),
    _refused('internal_error', killSwitch: killSwitch, status: 500),
    _refused('unauthorized', killSwitch: killSwitch, status: 401),
    for (final (code, status) in const [
      ('openvpn_profile_exists', 409),
      ('openvpn_profile_revoked', 409),
      ('openvpn_operation_pending', 409),
      ('openvpn_signer_unavailable', 503),
    ])
      _refused(
        code,
        killSwitch: killSwitch,
        status: status,
        protocol: 'openvpn',
      ),
    Scene('signed out', () => World(killSwitch: killSwitch, signedIn: false)),
    Scene('session not checked yet', world, before: (w) => w.reachable = false),
    Scene(
      'session refused',
      world,
      before: (w) => w.refusals['me'] = refusal(403, 'forbidden'),
      reach: (b) => b.pass(9000),
    ),
    Scene(
      'session unreadable',
      world,
      before: (w) => w.sessionReadable = false,
      reach: (b) => b.pass(9000),
    ),
    Scene(
      'PC removed, connected',
      world,
      reach: (b) async {
        await _connect(b);
        b.world.devices = [b.world.devices.last];
        unawaited(b.controller.refreshDevices());
      },
    ),
    Scene(
      'PC removed',
      world,
      before: (w) => w.devices = [w.devices.last],
      reach: (b) async => unawaited(b.controller.refreshDevices()),
    ),
    Scene(
      'update available',
      world,
      before: (w) => w.release = newerRelease,
      reach: (b) async => unawaited(b.controller.updates.checkForUpdates()),
    ),
    Scene(
      'update available, failed',
      () => World(killSwitch: killSwitch, automaticReconnect: false),
      before: (w) => w
        ..release = newerRelease
        ..connectFailure = 'wireguard_start_failed',
      reach: (b) async {
        unawaited(b.controller.updates.checkForUpdates());
        await b.pass(200);
        await _connect(b);
      },
    ),
    for (final (name, reconnects) in const [
      ('server change', true),
      ('server change, stopped', false),
    ])
      Scene(
        name,
        () => World(killSwitch: killSwitch, protocol: 'openvpn'),
        reach: (b) async {
          await _move(b);
          if (!reconnects) unawaited(b.controller.disconnectVpn());
        },
      ),
    Scene(
      'server change no longer followed',
      () => World(killSwitch: killSwitch, protocol: 'openvpn'),
      reach: (b) async {
        await _move(b);
        b.world.reachable = false;
        await b.pass(4000);
      },
    ),
    Scene(
      'server change failed',
      () => World(killSwitch: killSwitch, protocol: 'openvpn'),
      reach: (b) async {
        await _move(b);
        b.world.moveStatus = 'blocked';
        await b.pass(4000);
      },
    ),
    Scene(
      'other Windows account',
      world,
      before: (w) => w
        ..connected = w.protection = true
        ..ownedByAnotherUser = true,
    ),
    Scene(
      'kill switch choice not applied',
      world,
      reach: (b) async {
        await _connect(b);
        unawaited(b.controller.setKillSwitch(!killSwitch));
      },
    ),
    Scene(
      'update required by Stealth',
      world,
      reach: (b) async => b.controller
        ..errorMessage = stealthUpdateRequiredMessage
        ..selectSection(AppSection.connection),
    ),
    Scene('locations', world, section: AppSection.locations),
    Scene(
      'locations, connected',
      world,
      section: AppSection.locations,
      reach: _connect,
    ),
    Scene(
      'locations, failed',
      () => World(killSwitch: killSwitch, automaticReconnect: false),
      section: AppSection.locations,
      before: (w) => w.connectFailure = 'wireguard_start_failed',
      reach: _connect,
    ),
    Scene(
      'locations, none',
      world,
      section: AppSection.locations,
      before: (w) => w.locations = const [],
    ),
    Scene(
      'locations, unavailable',
      world,
      section: AppSection.locations,
      before: (w) => w.refusals['locations'] = refusal(503, 'unavailable'),
    ),
    Scene(
      'locations, AmneziaWG',
      () => World(
        killSwitch: killSwitch,
        protocol: 'amneziawg',
        splitTunnel: false,
      ),
      section: AppSection.locations,
      before: (w) => w.amneziaWg = true,
    ),
    Scene('devices', world, section: AppSection.devices),
    Scene(
      'devices, connected',
      world,
      section: AppSection.devices,
      reach: _connect,
    ),
    Scene(
      'devices, unavailable',
      world,
      section: AppSection.devices,
      before: (w) => w.refusals['devices'] = refusal(503, 'unavailable'),
    ),
    Scene('settings', world, section: AppSection.settings),
    Scene(
      'settings, connected',
      world,
      section: AppSection.settings,
      reach: _connect,
    ),
    Scene(
      'settings, ad blocker unavailable',
      world,
      section: AppSection.settings,
      before: (w) => w.refusals['dnsFilter'] = refusal(503, 'unavailable'),
    ),
    Scene(
      'settings, launch blocked by Windows',
      world,
      section: AppSection.settings,
      before: (w) => w.launchBlocked = true,
    ),
    Scene(
      'settings, protections',
      world,
      section: AppSection.settings,
      reach: (b) => _settings(b, 'Sécurité'),
    ),
    Scene(
      'settings, entry that is no address',
      world,
      section: AppSection.settings,
      reach: (b) => _settings(b, 'Sécurité', entry: 'not an address'),
    ),
    Scene(
      'settings, application already in the list',
      world,
      section: AppSection.settings,
      reach: (b) async {
        await _settings(b, 'Sécurité');
        b.world.windowsDialog = Completer()..complete(r'C:\Apps\one.exe');
      },
    ),
    for (final (name, section, category) in const [
      ('settings', AppSection.settings, null),
      ('settings, protections', AppSection.settings, 'Sécurité'),
      ('settings, connection', AppSection.settings, 'Connexion'),
      ('locations', AppSection.locations, null),
      ('help', AppSection.help, null),
    ])
      Scene(
        '$name, store that refuses to be written',
        world,
        section: section,
        reach: (b) async {
          if (category != null) await _settings(b, category);
          b.world.storeWritable = false;
        },
      ),
    Scene(
      'AmneziaWG with the split tunnel',
      () => World(killSwitch: killSwitch, protocol: 'amneziawg'),
      before: (w) => w.amneziaWg = true,
    ),
    Scene('help', world, section: AppSection.help),
    Scene(
      'diagnostic done',
      world,
      section: AppSection.help,
      before: (w) => w
        ..connected = true
        ..protection = true
        ..diagnosticRuntime = {
          'presence': 'present',
          'cleanup_eligible': true,
          'owned_by_another_user': false,
        },
      reach: (b) async => unawaited(b.controller.runCompleteDiagnostic()),
    ),
    Scene(
      'diagnostic not sent',
      world,
      section: AppSection.help,
      reach: (b) async {
        unawaited(b.controller.runCompleteDiagnostic());
        await b.pass(1000);
        b.world.reachable = false;
        unawaited(b.controller.sendCompleteDiagnostic());
      },
    ),
    Scene(
      'diagnostic not sent, store that refuses to be written',
      world,
      section: AppSection.help,
      reach: (b) async {
        unawaited(b.controller.runCompleteDiagnostic());
        await b.pass(1000);
        b.world.reachable = false;
        unawaited(b.controller.sendCompleteDiagnostic());
        await b.pass(1000);
        b.world.storeWritable = false;
      },
    ),
    Scene(
      'several diagnostics not sent',
      world,
      section: AppSection.help,
      before: (w) =>
          w.refusals['submitDiagnostic'] = refusal(503, 'unavailable'),
      reach: (b) async {
        for (var i = 0; i < 3; i++) {
          unawaited(b.controller.runCompleteDiagnostic());
          await b.pass(3000);
          unawaited(b.controller.sendCompleteDiagnostic());
          await b.pass(3000);
        }
      },
    ),
  ];
}
