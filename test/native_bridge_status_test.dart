// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/openvpn_bridge.dart';
import 'package:fuzevpn_windows/core/wireguard_bridge.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const wireGuardChannel = MethodChannel('com.fuzevpn/windows_wireguard');
  const openVpnChannel = MethodChannel('com.fuzevpn/windows_openvpn');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() {
    messenger.setMockMethodCallHandler(wireGuardChannel, null);
    messenger.setMockMethodCallHandler(openVpnChannel, null);
  });

  test(
    'only an explicit native empty address list authorizes pre-runtime DNS',
    () async {
      messenger.setMockMethodCallHandler(wireGuardChannel, (_) async => null);
      await expectLater(
        WireGuardBridge().resolveApiAddresses(),
        throwsFormatException,
      );
      messenger.setMockMethodCallHandler(
        wireGuardChannel,
        (_) async => <String>[],
      );
      expect(await WireGuardBridge().resolveApiAddresses(), isEmpty);
    },
  );

  test(
    'both bridges preserve actual partial-policy and Windows ownership flags',
    () async {
      Future<Object?> status(MethodCall call) async => {
        'active': true,
        'killSwitch': false,
        'phase': 'tunnel',
        'ownedByAnotherUser': true,
      };
      messenger.setMockMethodCallHandler(wireGuardChannel, status);
      messenger.setMockMethodCallHandler(openVpnChannel, status);
      for (final state in [
        await WireGuardBridge().networkProtectionStatus(),
        await OpenVpnBridge().networkProtectionStatus(),
      ]) {
        expect(state.active, isTrue);
        expect(state.blocksTraffic, isFalse);
        expect(state.ownedByAnotherUser, isTrue);
      }
    },
  );

  test('AUDIT8516-237 both bridges read the ranges without a route', () async {
    Future<List<List<String>?>> ranges(Object? reported) async {
      Future<Object?> status(MethodCall call) async => {
        'active': true,
        'killSwitch': true,
        'phase': 'tunnel',
        'splitTunnelUnroutedRanges': ?reported,
      };
      messenger.setMockMethodCallHandler(wireGuardChannel, status);
      messenger.setMockMethodCallHandler(openVpnChannel, status);
      return [
        (await WireGuardBridge().networkProtectionStatus()).unroutedRanges,
        (await OpenVpnBridge().networkProtectionStatus()).unroutedRanges,
      ];
    }

    for (final (reported, read) in const [
      // An older service.
      (null, null),
      (<Object?>[], <String>[]),
      (['2001:db8::/32', 7], ['2001:db8::/32']),
      ('2001:db8::/32', null),
    ]) {
      expect(await ranges(reported), [read, read], reason: '$reported');
    }
  });

  test(
    'malformed or absent native state cannot become a full-block claim',
    () async {
      for (final value in [
        null,
        {'active': true, 'killSwitch': true, 'phase': 'inactive'},
      ]) {
        messenger.setMockMethodCallHandler(
          wireGuardChannel,
          (_) async => value,
        );
        await expectLater(
          WireGuardBridge().networkProtectionStatus(),
          throwsFormatException,
        );
      }
    },
  );
}
