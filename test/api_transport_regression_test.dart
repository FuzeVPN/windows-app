// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';

void main() {
  for (final browser in [false, true]) {
    final method = browser ? 'browser exchange' : 'email login';
    test('$method accepts printable tokens at both size boundaries', () async {
      Object? token;
      final fixture = await _sessionServer(() => token);
      addTearDown(fixture.close);
      for (final value in ['!', '~', List.filled(8192, 't').join()]) {
        token = value;
        expect((await _authenticate(fixture.api, browser)).accessToken, value);
      }
    });
    test('$method rejects malformed and oversized session tokens', () async {
      Object? token;
      final fixture = await _sessionServer(() => token);
      addTearDown(fixture.close);
      for (final value in [
        null,
        42,
        '',
        'synthetic token',
        'synthetic\ntoken',
        'synthetic\rtoken',
        'synthetic\u0000token',
        'synthetic\u007ftoken',
        'synthetic-é',
        List.filled(8193, 't').join(),
      ]) {
        token = value;
        await expectLater(
          _authenticate(fixture.api, browser),
          browser
              ? throwsA(
                  isA<ApiException>().having(
                    (error) => error.errorCode,
                    'code',
                    'browser_auth_invalid_response',
                  ),
                )
              : throwsFormatException,
        );
      }
    });
  }

  for (final stage in _FailureStage.values) {
    test(
      'aborts an opened request after any failure during ${stage.name}',
      () async {
        for (final error in [
          const FormatException('synthetic'),
          StateError('synthetic'),
          const SocketException('synthetic'),
          const ApiException(statusCode: 502, errorCode: 'synthetic_failure'),
        ]) {
          // The client under test closes or aborts it; the test checks which.
          // ignore: close_sinks
          final request = _FailingRequest(stage, error);
          final api = ApiClient(
            client: _FailingClient(request),
            baseUri: Uri.parse('http://127.0.0.1'),
          );
          addTearDown(api.close);
          await expectLater(
            api.login(
              email: 'synthetic@example.invalid',
              password: 'synthetic',
            ),
            throwsA(same(error)),
          );
          expect(request.aborted, isTrue);
        }
      },
    );
  }

  test(
    'invalid bearer closes the TCP transport without sending HTTP',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final peerClosed = Completer<void>();
      var bytesSeen = 0;
      server.listen((socket) {
        addTearDown(socket.destroy);
        var responded = false;
        socket.listen(
          (data) async {
            bytesSeen += data.length;
            if (responded) return;
            responded = true;
            const body = '{"locations":[]}';
            socket.write(
              'HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n'
              'Connection: close\r\n\r\n$body',
            );
            await socket.close();
          },
          onDone: () {
            if (!peerClosed.isCompleted) peerClosed.complete();
          },
          onError: (Object _) {
            if (!peerClosed.isCompleted) peerClosed.complete();
          },
        );
      });
      final api = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        requestTimeout: const Duration(seconds: 2),
      );
      addTearDown(api.close);
      await expectLater(api.me('synthetic\ninvalid'), throwsFormatException);
      await peerClosed.future.timeout(const Duration(seconds: 1));
      expect(bytesSeen, 0);
      expect(await api.locations(), isEmpty);
    },
  );

  test('a read repeats once when its kept connection was closed', () async {
    final fixture = await _closingServer();
    addTearDown(fixture.close);
    expect(await fixture.api.locations(), isEmpty);
    // The kept connection dies under this request; another one answers it.
    expect(await fixture.api.locations(), isEmpty);
    expect(fixture.connections(), 2);
    expect(fixture.requests(), 3);
  });

  for (final kept in [2, 3]) {
    test('AUDIT8516-172 a read survives $kept dead kept connections', () async {
      final fixture = await _closingServer(simultaneous: kept);
      addTearDown(fixture.close);
      await Future.wait([
        for (var i = 0; i < kept; i++) fixture.api.locations(),
      ]);
      expect(fixture.connections(), kept);
      expect(await fixture.api.locations(), isEmpty);
      // One dead connection was tried, then a new one.
      expect(fixture.connections(), kept + 1);
      expect(fixture.requests(), kept + 2);
    });
  }

  test('AUDIT8516-172 a tunnel change leaves the kept connections', () async {
    for (final renew in <void Function(ApiClient)>[
      (api) => api.renewConnections(),
      (api) => api.invalidateBootstrapCache(),
    ]) {
      final fixture = await _closingServer(simultaneous: 2);
      addTearDown(fixture.close);
      await Future.wait([fixture.api.locations(), fixture.api.locations()]);
      renew(fixture.api);
      // Never sent twice, so never risked on a connection that may be dead.
      await fixture.api.revokeDevice(token: 'synthetic', deviceId: 'device-1');
      expect(fixture.connections(), 3);
      expect(fixture.requests(), 3);
      await fixture.closed(2).timeout(const Duration(seconds: 15));
    }
  });

  test('AUDIT8516-172 a tunnel change leaves requests in progress', () async {
    final fixture = await _closingServer(simultaneous: 2);
    addTearDown(fixture.close);
    // The server answers once both are there: the first is still waiting.
    final first = fixture.api.locations();
    await fixture.received(1);
    fixture.api.renewConnections();
    final second = fixture.api.locations();
    expect(await first, isEmpty);
    expect(await second, isEmpty);
    expect(fixture.connections(), 2);
  });

  test('AUDIT8516-172 closing the API ends requests of every client', () async {
    final fixture = await _closingServer(simultaneous: 3);
    addTearDown(fixture.close);
    final failures = [expectLater(fixture.api.locations(), throwsA(anything))];
    await fixture.received(1);
    fixture.api.renewConnections();
    failures.add(expectLater(fixture.api.locations(), throwsA(anything)));
    await fixture.received(2);
    fixture.api.close();
    await Future.wait(failures).timeout(const Duration(seconds: 15));
    fixture.api.renewConnections();
    expect(() => fixture.api.locations(), throwsStateError);
  });

  test('a request that changes state is never sent twice', () async {
    final fixture = await _closingServer();
    addTearDown(fixture.close);
    expect(await fixture.api.locations(), isEmpty);
    await expectLater(
      fixture.api.login(email: 'synthetic@example.invalid', password: 's'),
      throwsA(isA<HttpException>()),
    );
    expect(fixture.connections(), 1);
    expect(fixture.requests(), 2);
  });
}

/// Every connection answers its first request and keeps the connection, then
/// closes it without a reply when a second request arrives on it. The first
/// answers wait for [simultaneous] requests, so that as many connections open.
Future<
  ({
    ApiClient api,
    int Function() connections,
    int Function() requests,
    Future<void> Function(int) received,
    Future<void> Function(int) closed,
    Future<void> Function() close,
  })
>
_closingServer({int simultaneous = 1}) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final sockets = <Socket>[];
  final ready = Completer<void>();
  var connections = 0;
  var requests = 0;
  var closed = 0;
  Future<void> reached(int Function() counter, int count) async {
    while (counter() < count) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
  }

  server.listen((socket) {
    sockets.add(socket);
    connections++;
    var answered = false;
    final pending = BytesBuilder(copy: false);
    socket.listen(
      (data) {
        pending.add(data);
        final text = latin1.decode(pending.toBytes());
        final end = text.indexOf('\r\n\r\n');
        if (end < 0) return;
        final length = RegExp(
          r'content-length: (\d+)',
          caseSensitive: false,
        ).firstMatch(text.substring(0, end));
        final bodyLength = length == null ? 0 : int.parse(length.group(1)!);
        if (pending.length < end + 4 + bodyLength) return;
        pending.clear();
        requests++;
        if (answered) {
          socket.destroy();
          return;
        }
        answered = true;
        final removal = text.startsWith('DELETE ');
        if (requests >= simultaneous && !ready.isCompleted) ready.complete();
        unawaited(
          ready.future.then((_) {
            const body = '{"locations":[]}';
            socket.write(
              removal
                  ? 'HTTP/1.1 204 No Content\r\n\r\n'
                  : 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
                        'Content-Length: ${body.length}\r\n\r\n$body',
            );
          }),
        );
      },
      onError: (Object _) {},
      onDone: () => closed++,
    );
  });
  final api = ApiClient(
    baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
    requestTimeout: const Duration(seconds: 5),
  );
  return (
    api: api,
    connections: () => connections,
    requests: () => requests,
    received: (count) => reached(() => requests, count),
    closed: (count) => reached(() => closed, count),
    close: () async {
      api.close();
      for (final socket in sockets) {
        socket.destroy();
      }
      await server.close();
    },
  );
}

Future<AuthSession> _authenticate(ApiClient api, bool browser) => browser
    ? api.exchangeWindowsBrowserCode(
        code: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        redirectUri: Uri.parse('http://127.0.0.1:49152/auth/callback'),
        codeVerifier: 'synthetic-proof-abcdefghijklmnopqrstuvwxyz01',
      )
    : api.login(email: 'synthetic@example.invalid', password: 'synthetic');

Future<({ApiClient api, Future<void> Function() close})> _sessionServer(
  Object? Function() token,
) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    await request.drain<void>();
    request.response
      ..statusCode = request.uri.path == '/v1/auth/desktop/token' ? 201 : 200
      ..headers.contentType = ContentType.json
      ..write(
        jsonEncode({
          'access_token': token(),
          'expires_at': '2030-01-01T00:00:00Z',
        }),
      );
    await request.response.close();
  });
  final api = ApiClient(baseUri: Uri.parse('http://127.0.0.1:${server.port}'));
  return (
    api: api,
    close: () async {
      api.close();
      await server.close(force: true);
    },
  );
}

enum _FailureStage { headers, body, synchronousSend, asynchronousSend }

class _FailingClient implements HttpClient {
  _FailingClient(this.request);
  final HttpClientRequest request;
  @override
  set connectionTimeout(Duration? value) {}
  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async => request;
  @override
  void close({bool force = false}) {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FailingRequest implements HttpClientRequest {
  _FailingRequest(this.stage, this.error);
  final _FailureStage stage;
  final Object error;
  bool aborted = false;
  @override
  final headers = _RequestHeaders();
  @override
  set followRedirects(bool value) {
    if (stage == _FailureStage.headers) throw error;
  }

  @override
  void write(Object? value) {
    if (stage == _FailureStage.body) throw error;
  }

  @override
  Future<HttpClientResponse> close() {
    if (stage == _FailureStage.synchronousSend) throw error;
    return Future.error(error);
  }

  @override
  void abort([Object? exception, StackTrace? stackTrace]) => aborted = true;
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _RequestHeaders implements HttpHeaders {
  @override
  set contentType(ContentType? value) {}
  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
