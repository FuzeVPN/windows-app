// SPDX-License-Identifier: MPL-2.0
// The launch connection while a stored OpenVPN server change ends. Synthetic
// data only.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/main.dart';

import 'support/audit_fixtures.dart' as audit;

const _protocols = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const _a = Location(
  id: 'server-a',
  city: 'A',
  countryCode: 'DE',
  displayName: 'Server A',
  supportedProtocols: _protocols,
);
const _b = Location(
  id: 'server-b',
  city: 'B',
  countryCode: 'DE',
  displayName: 'Server B',
  supportedProtocols: _protocols,
);
final _marker = StoredLocationMigration(
  migrationId: 'migration-1',
  deviceId: audit.device.deviceId,
  targetLocationId: _b.id,
  userId: audit.account.userId,
  targetProtocols: _protocols,
);

LocationMigration _migration(String status) => LocationMigration.fromJson({
  'migration_id': 'migration-1',
  'device_id': audit.device.deviceId,
  'source_location_id': _a.id,
  'target_location_id': _b.id,
  'status': status,
  'retry_after_seconds': 2,
}, expectedDeviceId: audit.device.deviceId);

class _Api extends audit.ProbeApi {
  Location deviceLocation = _b;
  bool devicesFail = false;
  int deviceReads = 0;
  // The reads of the device list that get no answer, counted from 1.
  Set<int> lostDeviceReads = const {};
  List<LocationMigration> polls = [];
  int pollCalls = 0;
  int startCalls = 0;

  @override
  Future<List<Location>> locations() async {
    if (offline) throw const SocketException('Simulated offline');
    return const [_a, _b];
  }

  @override
  Future<DeviceList> devices(String token) async {
    deviceReads++;
    if (offline || devicesFail || lostDeviceReads.contains(deviceReads)) {
      throw const SocketException('Simulated offline');
    }
    return DeviceList(
      limit: 2,
      devices: [
        VpnDevice(
          deviceId: audit.device.deviceId,
          name: audit.device.name,
          location: deviceLocation,
          createdAt: null,
        ),
      ],
    );
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    pollCalls++;
    return polls.length > 1 ? polls.removeAt(0) : polls.single;
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    startCalls++;
    throw const SocketException('No other change is expected');
  }
}

class _Store extends audit.ProbeStore {
  _Store({this.marker, this.selected = 'server-a'}) {
    killSwitchSetting = false;
    autoConnect = true;
  }

  StoredLocationMigration? marker;
  String selected;

  @override
  Future<String?> vpnProtocol() async => 'openvpn';
  @override
  Future<String?> selectedLocation() async => selected;
  @override
  Future<void> saveSelectedLocation(String value) async => selected = value;
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) async => autoConnect = value;
  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async =>
      marker = value;
  @override
  Future<void> clearLocationMigration() async => marker = null;
}

class _OpenVpn extends audit.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Harness {
  _Harness(List<String> polls, {bool changing = true})
    : store = _Store(
        marker: changing ? _marker : null,
        selected: changing ? _a.id : _b.id,
      ) {
    api.polls = polls.map(_migration).toList();
    app = AppController(
      api: api,
      store: store,
      wireguard: audit.ProbeWireGuard(),
      openVpn: openVpn,
      window: window,
      updates: _NoUpdates(),
    );
  }

  final api = _Api();
  final _Store store;
  final openVpn = _OpenVpn();
  final window = audit.ProbeWindow();
  late final AppController app;

  String get seen =>
      'state=${app.vpnStatus} imports=${openVpn.importCalls} '
      'selected=${app.selectedLocation?.id} stored=${store.selected} '
      'marker=${store.marker?.targetLocationId} polls=${api.pollCalls} '
      'message=${app.errorMessage} change=${app.locationMigrationMessage}/'
      '${app.locationMigrationError}';
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var i = 0; i < seconds * 2; i++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final (name, changing, polls) in const [
    ('without a stored change (witness)', false, <String>[]),
    ('with a change already ready', true, ['ready']),
    ('with a change ready later', true, ['draining', 'activating', 'ready']),
  ]) {
    testWidgets('AUDIT151-41 the launch connection starts $name', (
      tester,
    ) async {
      final h = _Harness(polls, changing: changing);
      try {
        await h.app.initialize();
        expect(h.app.profile, audit.account);
        expect(h.app.autoConnectOnLaunch, isTrue);
        await _elapse(tester, 60);
        // The server change itself is settled first.
        expect(h.app.selectedLocation?.id, _b.id, reason: h.seen);
        expect(h.store.marker, isNull, reason: h.seen);
        expect(h.openVpn.importCalls, 1, reason: h.seen);
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(h.api.startCalls, 0);
      } finally {
        h.app.dispose();
      }
    });
  }

  for (final (name, lost, reads) in const <(String, Set<int>, int)>[
    // The start of the window reads it, then the connection.
    ('once', {}, 2),
    ('again when its answer is lost', {2}, 3),
  ]) {
    testWidgets('the launch connection reads the device list $name', (
      tester,
    ) async {
      final h = _Harness(const [], changing: false);
      h.api.lostDeviceReads = lost;
      try {
        await h.app.initialize();
        await _elapse(tester, 5);
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(h.openVpn.importCalls, 1);
        expect(h.api.deviceReads, reads);

        // A connection the user asks for reads it itself.
        await h.app.disconnectVpn();
        await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
        expect(h.api.deviceReads, reads + 1);
      } finally {
        h.app.dispose();
      }
    });
  }

  testWidgets('AUDIT151-41 an offline launch connects once the network is back '
      'and the server change has ended', (tester) async {
    final h = _Harness(['draining', 'ready']);
    h.api.offline = true;
    try {
      await h.app.initialize();
      expect(h.app.profile, isNull);
      h.api.offline = false;
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      expect(h.app.profile, audit.account);
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.openVpn.importCalls, 0);
      await _elapse(tester, 60);
      expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
      expect(h.app.selectedLocation?.id, _b.id, reason: h.seen);
      expect(h.openVpn.importCalls, 1);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('AUDIT151-41 a change the server cannot carry on does not lose '
      'the launch connection', (tester) async {
    // The device list, which says where this PC now is, answers later.
    // It names the server without its protocols.
    final h = _Harness(['draining', 'blocked']);
    h.api.deviceLocation = Location.ofDevice({
      'id': _a.id,
      'city': _a.city,
      'country_code': _a.countryCode,
      'display_name': _a.displayName,
      'supported_protocols': null,
    })!;
    try {
      await h.app.initialize();
      expect(h.app.isLocationMigrationActive, isTrue);
      h.api.devicesFail = true;
      await _elapse(tester, 20);
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.openVpn.importCalls, 0);
      h.api.devicesFail = false;
      await _elapse(tester, 60);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.store.marker, isNull);
      expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
      expect(h.app.selectedLocation?.id, _a.id, reason: h.seen);
      expect(h.openVpn.importCalls, 1);
      expect(h.api.startCalls, 0);
    } finally {
      h.app.dispose();
    }
  });

  for (final (name, cancel) in <(String, Future<void> Function(AppController))>[
    ('Cancel', (app) => app.disconnectVpn()),
    ('the preference turned off', (app) => app.setAutoConnectOnLaunch(false)),
  ]) {
    testWidgets('AUDIT151-41 $name ends the launch connection that waits for '
        'a server change', (tester) async {
      final h = _Harness(['draining', 'activating', 'ready']);
      try {
        await h.app.initialize();
        expect(h.app.isLocationMigrationActive, isTrue);
        // The window offers to cancel it, as after a change made by hand.
        expect(h.app.canCancelPlannedConnection, isTrue);
        await cancel(h.app);
        expect(h.app.canCancelPlannedConnection, isFalse);
        await _elapse(tester, 60);
        // The change still ends, without any connection.
        expect(h.app.selectedLocation?.id, _b.id, reason: h.seen);
        expect(h.store.marker, isNull, reason: h.seen);
        expect(h.app.vpnStatus, VpnStatus.disconnected, reason: h.seen);
        expect(h.openVpn.importCalls, 0);
      } finally {
        h.app.dispose();
      }
    });
  }

  for (final keyboard in [false, true]) {
    testWidgets('AUDIT8516-403 a double press on Cancel does not plan the '
        'connection again (${keyboard ? 'keyboard' : 'mouse'})', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1200);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final h = _Harness(['draining', 'activating', 'ready']);
      await h.app.initialize();
      await tester.pumpWidget(FuzeVpnApp(controller: h.app));
      await tester.pump(const Duration(milliseconds: 500));
      final primary = find.byKey(const ValueKey('connection-primary-action'));
      Finder label(String text) =>
          find.descendant(of: primary, matching: find.text(text));
      expect(label('Annuler'), findsOneWidget);
      final focus = Focus.of(tester.element(label('Annuler')));
      for (
        var press = 0;
        keyboard && press < 40 && !focus.hasPrimaryFocus;
        press++
      ) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
      }
      Future<void> press() => keyboard
          ? tester.sendKeyEvent(LogicalKeyboardKey.enter)
          : tester.tap(primary);

      await press();
      await tester.pump(const Duration(milliseconds: 150));
      expect(label('Connexion rapide'), findsOneWidget);
      await press();
      await tester.pump(const Duration(milliseconds: 150));
      expect(h.app.canCancelPlannedConnection, isFalse);
      await _elapse(tester, 60);
      // The change still ends, without any connection.
      expect(h.app.selectedLocation?.id, _b.id, reason: h.seen);
      expect(h.store.marker, isNull, reason: h.seen);
      expect(h.app.vpnStatus, VpnStatus.disconnected, reason: h.seen);
      expect(h.openVpn.importCalls, 0);

      // The same button connects after that.
      await press();
      await _elapse(tester, 5);
      expect(h.app.vpnStatus, VpnStatus.connected, reason: h.seen);
      expect(h.openVpn.importCalls, 1);
      await tester.pumpWidget(const SizedBox());
      h.app.dispose();
    });
  }
}
