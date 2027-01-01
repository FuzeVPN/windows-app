// SPDX-License-Identifier: MPL-2.0
// Replies the server or an intermediary may legitimately send in another form
// than usual, over a real loopback connection. Synthetic data only.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/models.dart';

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'openvpn_contract_test.dart' show activation;

const _amneziaDevice = 'dev-test-01';
const _amneziaPath = '/v1/devices/$_amneziaDevice/profiles/amneziawg';

Map<String, dynamic> _migrationJson({Object? retryAfter = 2}) => {
  'migration_id': 'migration-1',
  'device_id': 'device-1',
  'source_location_id': 'frankfurt-01',
  'target_location_id': 'frankfurt-02',
  'status': 'draining',
  'retry_after_seconds': retryAfter,
};

Map<String, dynamic> _locationJson(String id) => {
  'id': id,
  'city': 'Paris',
  'country_code': 'FR',
  'display_name': 'Paris $id',
  'supported_protocols': ['wireguard', 'openvpn'],
};

Future<ApiClient> _serve(void Function(HttpRequest) answer) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    await request.drain<void>();
    request.response.headers.contentType = ContentType.json;
    answer(request);
    await request.response.close();
  });
  final api = ApiClient(baseUri: Uri.parse('http://127.0.0.1:${server.port}'));
  addTearDown(() async {
    api.close();
    await server.close(force: true);
  });
  return api;
}

/// Sends [values] on as many header lines, as an intermediary adding its own
/// does.
void _lines(HttpRequest request, String name, List<String> values) {
  final headers = request.response.headers..noFolding(name);
  for (final value in values) {
    headers.add(name, value);
  }
}

Future<LocationMigration> _start(ApiClient api) => api.startLocationMigration(
  token: 'synthetic',
  deviceId: 'device-1',
  locationId: 'frankfurt-02',
);

void main() {
  group('AUDIT8516-171 Cache-Control on two lines', () {
    final operations =
        <(String, int, Object?, Future<Object?> Function(ApiClient))>[
          ('a server change', HttpStatus.accepted, _migrationJson(), _start),
          (
            'a followed server change',
            HttpStatus.ok,
            _migrationJson(),
            (api) => api.getLocationMigration(
              token: 'synthetic',
              deviceId: 'device-1',
              migrationId: 'migration-1',
            ),
          ),
          (
            'an OpenVPN activation',
            HttpStatus.created,
            activation(),
            (api) => api.createOpenVpnProfile(
              token: 'synthetic',
              deviceId: 'device-123',
              csrPem: 'csr',
            ),
          ),
          (
            'an AmneziaWG profile',
            HttpStatus.ok,
            amneziaWgProfileJson(),
            (api) => api.getAmneziaWgProfile(
              token: 'synthetic',
              deviceId: _amneziaDevice,
            ),
          ),
          (
            'the removal of an AmneziaWG profile',
            HttpStatus.noContent,
            null,
            (api) async {
              await api.revokeAmneziaWgProfile(
                token: 'synthetic',
                deviceId: _amneziaDevice,
              );
              return true;
            },
          ),
          (
            'Stealth availability',
            HttpStatus.ok,
            {'available': false},
            (api) => api.getStealth('synthetic'),
          ),
        ];
    for (final (name, status, body, call) in operations) {
      for (final lines in const [
        ['no-store', 'private'],
        ['private', 'max-age=0, No-Store'],
      ]) {
        test('$name is accepted with $lines', () async {
          final api = await _serve((request) {
            request.response.statusCode = status;
            _lines(request, HttpHeaders.cacheControlHeader, lines);
            if (body != null) request.response.write(jsonEncode(body));
          });
          expect(await call(api), isNotNull);
        });
      }

      test('$name still requires no-store', () async {
        final api = await _serve((request) {
          request.response.statusCode = status;
          _lines(request, HttpHeaders.cacheControlHeader, [
            'private',
            'max-age=60',
          ]);
          if (body != null) request.response.write(jsonEncode(body));
        });
        await expectLater(
          call(api),
          throwsA(
            isA<ApiException>().having(
              (error) => error.statusCode,
              'status',
              HttpStatus.badGateway,
            ),
          ),
        );
      });
    }

    test('a repeated Retry-After keeps its longest wait', () async {
      final api = await _serve((request) {
        request.response.headers.set(
          HttpHeaders.cacheControlHeader,
          'no-store',
        );
        _lines(request, HttpHeaders.retryAfterHeader, ['5', '7']);
        if (request.uri.path == _amneziaPath) {
          request.response
            ..statusCode = HttpStatus.accepted
            ..headers.set(HttpHeaders.locationHeader, _amneziaPath)
            ..write(jsonEncode(amneziaWgProfileJson(ready: false)));
        } else if (request.uri.path == '/v1/locations') {
          request.response
            ..statusCode = HttpStatus.tooManyRequests
            ..write('{"error":"rate_limited"}');
        } else {
          request.response
            ..statusCode = HttpStatus.accepted
            ..write(jsonEncode(_migrationJson()));
        }
      });
      expect((await _start(api)).retryAfterSeconds, 7);
      final pending = await api.attachAmneziaWgProfile(
        token: 'synthetic',
        deviceId: _amneziaDevice,
        publicKey: base64Encode(List.filled(32, 123)),
        locationId: 'test-01',
      );
      expect(pending.ready, isFalse);
      expect(pending.retryAfterSeconds, 7);
      await expectLater(
        api.locations(),
        throwsA(
          isA<ApiException>().having(
            (error) => error.retryAfterSeconds,
            'retry delay',
            7,
          ),
        ),
      );
    });
  });

  group('AUDIT8516-173 a server change with a long wait', () {
    for (final (name, header, body) in [
      ('in Retry-After', '300', 2),
      ('in the body', null, 300),
      ('far beyond any wait', null, 1e300),
    ]) {
      test('$name is accepted and capped', () async {
        final api = await _serve((request) {
          request.response.statusCode = HttpStatus.accepted;
          request.response.headers.set(
            HttpHeaders.cacheControlHeader,
            'no-store',
          );
          if (header != null) {
            request.response.headers.set(HttpHeaders.retryAfterHeader, header);
          }
          request.response.write(jsonEncode(_migrationJson(retryAfter: body)));
        });
        final migration = await _start(api);
        expect(migration.migrationId, 'migration-1');
        expect(migration.status, LocationMigrationStatus.draining);
        expect(migration.retryAfterSeconds, 120);
      });
    }

    test('a negative wait is still refused', () {
      expect(
        () => LocationMigration.fromJson(
          _migrationJson(retryAfter: -1),
          expectedDeviceId: 'device-1',
        ),
        throwsFormatException,
      );
    });
  });

  group('AUDIT8516-174 an incomplete location', () {
    for (final field in ['id', 'city', 'country_code', 'display_name']) {
      for (final missing in [true, false]) {
        test(
          'leaves the others listed ($field ${missing ? 'absent' : 'null'})',
          () async {
            final incomplete = _locationJson('incomplete');
            if (missing) {
              incomplete.remove(field);
            } else {
              incomplete[field] = null;
            }
            final api = await _serve(
              (request) => request.response.write(
                jsonEncode({
                  'locations': [
                    _locationJson('a'),
                    incomplete,
                    _locationJson('b'),
                  ],
                }),
              ),
            );
            final events = <String>[];
            final stop = DiagnosticLog.observe(
              (area, event, code) => events.add('$area $event $code'),
            );
            addTearDown(stop);
            expect((await api.locations()).map((location) => location.id), [
              'a',
              'b',
            ]);
            expect(events, contains('locations rejected invalid_response'));
          },
        );
      }
    }

    test('is still a failure when nothing can be read', () async {
      final api = await _serve(
        (request) => request.response.write(
          jsonEncode({
            'locations': [
              {'id': 'a'},
              'b',
            ],
          }),
        ),
      );
      await expectLater(api.locations(), throwsFormatException);
    });

    test('leaves the devices of the account listed', () async {
      final unnamed = _locationJson('server-a')
        ..['city'] = null
        ..remove('display_name');
      final api = await _serve(
        (request) => request.response.write(
          jsonEncode({
            'limit': 5,
            'devices': [
              {
                'device_id': 'device-1',
                'name': 'PC',
                'location': _locationJson('server-b'),
              },
              {'device_id': 'device-2', 'name': 'Phone', 'location': unnamed},
              {
                'device_id': 'device-3',
                'name': 'Tablet',
                'location': _locationJson('server-c')..['id'] = null,
              },
              {
                'device_id': 'device-4',
                'name': 'Browser',
                'location': {'id': 'server-d', 'supported_protocols': 'none'},
              },
            ],
          }),
        ),
      );
      final devices = (await api.devices('synthetic')).devices;
      expect(devices.map((device) => device.deviceId), [
        'device-1',
        'device-2',
        'device-3',
        'device-4',
      ]);
      expect(devices[0].location?.displayName, 'Paris server-b');
      // The server a device is on decides its next connection: it stays known
      // when only its texts are missing.
      expect(devices[1].location?.id, 'server-a');
      expect(devices[1].location?.displayName, 'server-a');
      expect(devices[1].location?.supportedProtocols, {
        VpnProtocol.wireGuard,
        VpnProtocol.openVpn,
      });
      expect(devices[2].location, isNull);
      expect(devices[3].location, isNull);
    });

    test('a null protocol list withdraws no protocol', () async {
      final api = await _serve(
        (request) => request.response.write(
          jsonEncode({
            'limit': 5,
            'devices': [
              for (final location in [
                _locationJson('server-a')..['supported_protocols'] = null,
                _locationJson('server-b')..remove('supported_protocols'),
                _locationJson('server-c')..['supported_protocols'] = <String>[],
              ])
                {
                  'device_id': location['id'],
                  'name': 'PC',
                  'location': location,
                },
            ],
          }),
        ),
      );
      final locations = [
        for (final device in (await api.devices('synthetic')).devices)
          device.location!,
      ];
      expect(locations.map((location) => location.protocolsAdvertised), [
        false,
        false,
        true,
      ]);
      // Nothing is assumed from a null list: no access is prepared from it.
      expect(locations.map((location) => location.supportedProtocols), [
        <VpnProtocol>{},
        {VpnProtocol.wireGuard},
        <VpnProtocol>{},
      ]);
    });
  });
}
