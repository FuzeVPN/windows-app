// SPDX-License-Identifier: MPL-2.0
import 'package:fuzevpn_windows/core/models.dart';

/// Shared contract for local bridge doubles. WFP presence and its full IPv4
/// block are separate values, just as they are in the native lifecycle.
mixin NativeProtectionStatusFixture {
  // Only fixtures exercising the transport expose the embedded engine.
  Future<String?> stealthEngineVersion() async => null;

  // Every tunnel found up asks for it. Null: a service that does not say.
  Future<VpnProtocol?> activeProtocol() async => null;

  // Every removal of this PC asks for it, whatever the engines present.
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {}

  // A connection that needs the API first stops the tunnel these doubles
  // report as lost. The service has nothing to do when none runs any more.
  Future<void> suspendForMigration() async {}

  bool appliedKillSwitch = true;
  bool ownedByAnotherUser = false;
  // Null: a service that does not list them in the state it reports.
  List<String>? unroutedRangesInStatus;
  Future<bool> isNetworkProtectionActive();

  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final active = await isNetworkProtectionActive();
    return NetworkProtectionStatus(
      active: active,
      killSwitch: appliedKillSwitch,
      phase: active ? 'tunnel' : 'inactive',
      ownedByAnotherUser: ownedByAnotherUser,
      unroutedRanges: active ? unroutedRangesInStatus : null,
    );
  }
}
