// SPDX-License-Identifier: MPL-2.0
// A stored OpenVPN server change met by a launch that could not verify the
// account at once. Synthetic data only.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as fixture;

const _protocols = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const _former = Location(
  id: 'server-a',
  city: 'A',
  countryCode: 'DE',
  displayName: 'Server A',
  supportedProtocols: _protocols,
);
const _requested = Location(
  id: 'server-b',
  city: 'B',
  countryCode: 'DE',
  displayName: 'Server B',
  supportedProtocols: _protocols,
);

LocationMigration _migration(LocationMigrationStatus status) =>
    LocationMigration(
      migrationId: 'migration-1',
      deviceId: fixture.device.deviceId,
      sourceLocationId: _former.id,
      targetLocationId: _requested.id,
      status: status,
      retryAfterSeconds: 2,
    );

class _Api extends fixture.ProbeApi {
  Object? profileFailure = const SocketException('Simulated offline');
  LocationMigrationStatus status = LocationMigrationStatus.ready;
  int followed = 0;
  int started = 0;

  @override
  Future<UserProfile> me(String token) async {
    meCalls++;
    if (profileFailure case final failure?) throw failure;
    return fixture.account;
  }

  @override
  Future<List<Location>> locations() async => const [_former, _requested];

  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 2,
    devices: [
      VpnDevice(
        deviceId: fixture.device.deviceId,
        name: fixture.device.name,
        location: status == LocationMigrationStatus.ready
            ? _requested
            : _former,
        createdAt: null,
      ),
    ],
  );

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    followed++;
    return _migration(status);
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    started++;
    return _migration(LocationMigrationStatus.draining);
  }
}

class _Store extends fixture.ProbeStore {
  _Store() {
    killSwitchSetting = false;
  }

  StoredLocationMigration? marker = StoredLocationMigration(
    migrationId: 'migration-1',
    deviceId: fixture.device.deviceId,
    targetLocationId: _requested.id,
    userId: fixture.account.userId,
    targetProtocols: _protocols,
  );
  String selected = _former.id;

  @override
  Future<String?> vpnProtocol() async => 'openvpn';
  @override
  Future<String?> selectedLocation() async => selected;
  @override
  Future<void> saveSelectedLocation(String value) async => selected = value;
  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> clearLocationMigration() async => marker = null;
}

class _OpenVpn extends fixture.ProbeOpenVpn {
  bool resumes = false;

  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<bool> reconnect() async => connected = resumes;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Harness {
  final api = _Api();
  final store = _Store();
  final openVpn = _OpenVpn();
  final window = fixture.ProbeWindow();
  late final app = AppController(
    api: api,
    store: store,
    wireguard: fixture.ProbeWireGuard(),
    openVpn: openVpn,
    window: window,
    updates: _NoUpdates(),
  );
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var i = 0; i < seconds * 2; i++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('AUDIT151-42 a stored server change after an unverified launch', () {
    for (final (name, recover) in <(String, Future<void> Function(_Harness)?)>[
      ('the automatic retries', null),
      ('the retry button', (h) => h.app.retrySavedSessionVerification()),
    ]) {
      testWidgets('is finished by $name', (tester) async {
        final h = _Harness();
        await h.app.initialize();
        expect(h.app.profile, isNull);
        expect(h.app.savedSessionVerificationPending, isTrue);
        expect(h.api.followed, 0);

        h.api.profileFailure = null;
        if (recover != null) await recover(h);
        await _elapse(tester, 60);
        expect(h.app.profile, fixture.account);
        expect(h.api.followed, greaterThan(0));
        expect(h.app.selectedLocation?.id, _requested.id);
        expect(h.store.selected, _requested.id);
        expect(h.store.marker, isNull);
        // Following a change connects nothing.
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.openVpn.importCalls, 0);

        // The next connection does not move the device back.
        await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.api.started, 0);
        h.app.dispose();
      });
    }

    testWidgets('is followed while it still runs', (tester) async {
      final h = _Harness()..api.status = LocationMigrationStatus.draining;
      await h.app.initialize();
      h.api.profileFailure = null;
      await _elapse(tester, 30);
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.app.pendingTargetLocation?.id, _requested.id);
      final followed = h.api.followed;
      expect(followed, greaterThan(1));

      h.api.status = LocationMigrationStatus.ready;
      await _elapse(tester, 30);
      expect(h.api.followed, greaterThan(followed));
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.app.selectedLocation?.id, _requested.id);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      h.app.dispose();
    });

    testWidgets('is finished once a retained kill switch is resumed', (
      tester,
    ) async {
      final h = _Harness();
      h.api.profileFailure = null;
      h.store.killSwitchSetting = true;
      h.openVpn.protectionActive = true;
      await h.app.initialize();
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.profile, isNull);
      expect(h.api.followed, 0);

      h.openVpn.resumes = true;
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, 60);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.profile, fixture.account);
      expect(h.api.followed, greaterThan(0));
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _requested.id);
      h.app.dispose();
    });
  });
}
