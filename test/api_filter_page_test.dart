// SPDX-License-Identifier: MPL-2.0
// Something on the network answers in place of the API, with a page of its
// own: no request takes that page for its answer. Synthetic data only, over a
// real loopback connection.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/api_client.dart';

import 'support/connection_world.dart' show pageFailure;
import 'support/foreign_answers.dart' show answeredWithoutBody, apiRequests;

void main() {
  test('every request of the client is tried below', () {
    final source = File('lib/core/api_client.dart').readAsStringSync();
    final client = source.substring(source.indexOf('\nclass ApiClient'));
    expect(
      RegExp(r'^  Future<.*> ([a-z]\w*)\(', multiLine: true)
          .allMatches(client)
          .map((match) => match[1]),
      unorderedEquals(apiRequests.keys),
    );
  });

  for (final MapEntry(key: name, value: (request, call))
      in apiRequests.entries) {
    test('AUDIT8516-522 $name never takes a page for its answer', () async {
      var status = 0;
      var page = const <int>[];
      var received = 0;
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((incoming) async {
        received++;
        await incoming.drain<void>();
        incoming.response
          ..statusCode = status
          ..headers.contentType = ContentType.html
          ..add(page);
        await incoming.response.close();
      });
      final api = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      );
      addTearDown(() async {
        api.close();
        await server.close(force: true);
      });
      Future<Object> failure() async {
        final before = received;
        try {
          await call(api);
        } catch (error) {
          expect(received, before + 1);
          return error;
        }
        fail('$name took the page sent with $status for its answer');
      }

      const start = '<!doctype html><title>Acc';
      for (final text in [
        '${start}ess blocked</title>'.codeUnits,
        // In the encoding of Western Windows.
        '$start\u00e8s bloqu\u00e9</title>'.codeUnits,
      ]) {
        page = text;
        for (status in const [200, 201, 202]) {
          final error = await failure();
          if (status != 200 || request == null || text.contains(0xe8)) continue;
          // The sequence bench answers as the client does.
          final expected = pageFailure(request);
          expect(error.runtimeType, expected.runtimeType);
          if (expected is ApiException) {
            expect((error as ApiException).errorCode, expected.errorCode);
            expect(error.observedHttpStatus, expected.observedHttpStatus);
          }
        }
        for (status in const [302, 401, 403, 404, 407]) {
          expect(
            await failure(),
            isA<ApiException>()
                .having((error) => error.errorCode, 'code', 'api_error')
                .having((error) => error.observedHttpStatus, 'status', status)
                .having((error) => error.apiStatus, 'API status', isNull),
          );
        }
      }
    });
  }

  /// A client of a server that answers every request alike.
  Future<ApiClient> behind(
    int status, [
    String? body,
    bool noStore = false,
  ]) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((incoming) async {
      await incoming.drain<void>();
      incoming.response.statusCode = status;
      if (noStore) {
        incoming.response.headers.set(
          HttpHeaders.cacheControlHeader,
          'no-store',
        );
      }
      if (body != null) incoming.response.write(body);
      await incoming.response.close();
    });
    final api = ApiClient(
      baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
    );
    addTearDown(() async {
      api.close();
      await server.close(force: true);
    });
    return api;
  }

  // Without its status, a diagnostic report puts the failure on this PC.
  test('an answer that is not the expected one keeps its status', () async {
    for (final request in const [
      'registerDevice',
      'attachWireGuardProfile',
      'startLocationMigration',
      'getLocationMigration',
      'createOpenVpnProfile',
      'renewOpenVpnProfile',
    ]) {
      for (final status in const [200, 201, 202]) {
        for (final noStore in const [false, true]) {
          await expectLater(
            apiRequests[request]!.$2(await behind(status, '{}', noStore)),
            throwsA(
              isA<ApiException>()
                  .having((error) => error.statusCode, 'status', 502)
                  .having((error) => error.observedHttpStatus, 'seen', status)
                  .having((error) => error.apiStatus, 'API status', isNull),
            ),
            reason: '$request, $status, no-store: $noStore',
          );
        }
      }
    }
  });

  for (final request in answeredWithoutBody) {
    test('AUDIT8516-541 only an empty answer confirms $request', () async {
      final call = apiRequests[request]!.$2;
      await call(await behind(HttpStatus.noContent));
      for (final (status, body) in [
        (HttpStatus.ok, null),
        (HttpStatus.ok, '{"status":"ok"}'),
        (HttpStatus.accepted, null),
        (HttpStatus.resetContent, null),
      ]) {
        await expectLater(
          call(await behind(status, body)),
          throwsA(
            isA<ApiException>()
                .having((error) => error.isForeign, 'foreign', isTrue)
                .having((error) => error.observedHttpStatus, 'status', status),
          ),
        );
      }
    });
  }

  test('AUDIT8516-542 an answer without an account is not an account', () async {
    for (final body in [
      {},
      {'status': 'ok'},
      {'user_id': ''},
    ]) {
      await expectLater(
        (await behind(HttpStatus.ok, jsonEncode(body))).me('session'),
        throwsA(
          isA<ApiException>().having((e) => e.isForeign, 'foreign', isTrue),
        ),
      );
    }
    final account = await behind(HttpStatus.ok, '{"user_id":"user"}');
    expect((await account.me('session')).userId, 'user');
  });

  test('AUDIT8516-543 a filter does not choose how long this PC waits', () {
    int? wait(String header, {String body = '<!doctype html>'}) =>
        ApiException.fromResponse(
          statusCode: HttpStatus.tooManyRequests,
          body: body,
          retryAfterHeader: header,
        ).retryAfterSeconds;

    expect(wait('0'), isNull);
    expect(wait('17'), 17);
    expect(wait('86400'), 60);
    expect(wait('Thu, 31 Dec 2099 23:59:59 GMT'), 60);
    // The API does.
    expect(wait('0', body: '{"error":"rate_limited"}'), 0);
    expect(wait('3600', body: '{"error":"rate_limited"}'), 3600);
  });
}
