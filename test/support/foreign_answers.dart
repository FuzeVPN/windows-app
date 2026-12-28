// SPDX-License-Identifier: MPL-2.0
// Every request of the API client, and what a filter, a captive portal or a
// proxy answers in place of the API. Synthetic data only, over a real loopback
// connection.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:fuzevpn_windows/core/api_client.dart';

import '../diagnostics_models_test.dart' show syntheticReport;

const _token = 'synthetic';
const _device = 'device-1';
const _location = 'frankfurt-02';
const _publicKey = 'AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=';
final _code = 'A' * 43;

/// Each request of [ApiClient], with the name the sequence bench gives it.
final apiRequests = <String, (String?, Future<Object?> Function(ApiClient api))>{
  'latestWindowsUpdate': (null, (api) => api.latestWindowsUpdate()),
  'login': ('login', (api) => api.login(email: 'a@example.test', password: 'p')),
  'exchangeWindowsBrowserCode': (
    null,
    (api) => api.exchangeWindowsBrowserCode(
      code: _code,
      redirectUri: Uri.parse('http://127.0.0.1:49152/auth/callback'),
      codeVerifier: _code,
    ),
  ),
  'locations': ('locations', (api) => api.locations()),
  'getStealth': ('getStealth', (api) => api.getStealth(_token)),
  'requestStealth': (
    'requestStealth',
    (api) => api.requestStealth(
      _token,
      deviceId: _device,
      engineVersion: '26.11.9',
    ),
  ),
  'createAmneziaWgDevice': (
    'createAmneziaWg',
    (api) => api.createAmneziaWgDevice(
      token: _token,
      name: 'PC',
      publicKey: _publicKey,
      locationId: _location,
    ),
  ),
  'attachAmneziaWgProfile': (
    'attachAmneziaWg',
    (api) => api.attachAmneziaWgProfile(
      token: _token,
      deviceId: _device,
      publicKey: _publicKey,
      locationId: _location,
    ),
  ),
  'getAmneziaWgProfile': (
    'getAmneziaWg',
    (api) => api.getAmneziaWgProfile(token: _token, deviceId: _device),
  ),
  'revokeAmneziaWgProfile': (
    'revokeAmneziaWg',
    (api) => api.revokeAmneziaWgProfile(token: _token, deviceId: _device),
  ),
  'registerDevice': (
    'registerDevice',
    (api) => api.registerDevice(
      token: _token,
      name: 'PC',
      publicKey: _publicKey,
      locationId: _location,
    ),
  ),
  'attachWireGuardProfile': (
    'attachWireGuard',
    (api) => api.attachWireGuardProfile(
      token: _token,
      deviceId: _device,
      publicKey: _publicKey,
    ),
  ),
  'devices': ('devices', (api) => api.devices(_token)),
  'revokeDevice': (
    'revokeDevice',
    (api) => api.revokeDevice(token: _token, deviceId: _device),
  ),
  'startLocationMigration': (
    'startMove',
    (api) => api.startLocationMigration(
      token: _token,
      deviceId: _device,
      locationId: _location,
    ),
  ),
  'getLocationMigration': (
    'getMove',
    (api) => api.getLocationMigration(
      token: _token,
      deviceId: _device,
      migrationId: 'migration-1',
    ),
  ),
  'createOpenVpnProfile': (
    'createOpenVpn',
    (api) => api.createOpenVpnProfile(
      token: _token,
      deviceId: _device,
      csrPem: 'csr',
    ),
  ),
  'renewOpenVpnProfile': (
    'createOpenVpn',
    (api) => api.renewOpenVpnProfile(
      token: _token,
      deviceId: _device,
      csrPem: 'csr',
    ),
  ),
  'revokeOpenVpnProfile': (
    'revokeOpenVpn',
    (api) => api.revokeOpenVpnProfile(token: _token, deviceId: _device),
  ),
  'rotateSession': (
    'renewSession',
    (api) =>
        api.rotateSession(upgrade: true, token: _token, requestId: _code),
  ),
  'logout': ('logout', (api) => api.logout(_token)),
  'resendVerificationEmail': (
    'resendVerificationEmail',
    (api) => api.resendVerificationEmail(_token),
  ),
  'me': ('me', (api) => api.me(_token)),
  'dnsFilter': ('dnsFilter', (api) => api.dnsFilter(_token)),
  'setAdBlocking': (
    'setAdBlocking',
    (api) => api.setAdBlocking(token: _token, enabled: true),
  ),
  'subscription': ('subscription', (api) => api.subscription(_token)),
  'submitDiagnostic': (
    null,
    (api) => api.submitDiagnostic(token: _token, report: syntheticReport()),
  ),
};

/// The requests whose answer says nothing but its status: the API answers 204,
/// and so could anything else.
const answeredWithoutBody = {
  'revokeDevice',
  'revokeOpenVpnProfile',
  'logout',
  'resendVerificationEmail',
};

/// One answer that does not come from the API.
class ForeignAnswer {
  const ForeignAnswer(this.name, this.send, {this.ends = true});
  final String name;
  final Future<void> Function(HttpRequest request) send;

  /// Otherwise it never comes, or its body never ends.
  final bool ends;

  @override
  String toString() => name;
}

const _page = '<!doctype html><title>Access blocked</title>';

/// What it says: none of these is a form the API writes.
final _bodies = <String, (String type, List<int> bytes)>{
  'a page': ('text/html; charset=utf-8', utf8.encode(_page)),
  // "bloqué", in the encoding of Western Windows.
  'a page of another encoding': (
    'text/html; charset=windows-1252',
    '<title>bloqu\u00e9</title>'.codeUnits,
  ),
  'nothing': ('text/plain', const []),
  'a JSON object': ('application/json', utf8.encode('{"captive":true}')),
  'a JSON error': (
    'application/json',
    utf8.encode(
      '{"status":403,"error":"Forbidden","message":"Blocked by policy"}',
    ),
  ),
  'a JSON error object': (
    'application/json',
    utf8.encode('{"success":false,"error":{"code":1020,"message":"denied"}}'),
  ),
};

/// Also met as a success, where the client reads the body.
final _successBodies = <String, (String type, List<int> bytes)>{
  ..._bodies,
  'a page announced as JSON': ('application/json', utf8.encode(_page)),
  'a word': ('text/plain', utf8.encode('OK')),
  'an empty JSON object': ('application/json', utf8.encode('{}')),
  'a JSON success': ('application/json', utf8.encode('{"status":"ok"}')),
  'a JSON list': ('application/json', utf8.encode('[]')),
  'a JSON string': ('application/json', utf8.encode('"blocked"')),
  'null': ('application/json', utf8.encode('null')),
};

const _errorStatuses = [
  400, 401, 403, 404, 405, 407, 408, 409, 410, 413, 429, 451, //
  500, 502, 503, 504, 511,
];

ForeignAnswer _answer(
  int status,
  String body,
  (String, List<int>) content, {
  Map<String, String> headers = const {},
  String note = '',
}) => ForeignAnswer('$status with $body$note', (request) async {
  final response = request.response..statusCode = status;
  response.headers.set(HttpHeaders.contentTypeHeader, content.$1);
  headers.forEach(response.headers.set);
  response.add(content.$2);
  await response.close();
});

/// Bytes that dart:io would not send, before the connection ends.
Future<void> _raw(HttpRequest request, String bytes, {bool ends = true}) async {
  final socket = await request.response.detachSocket(writeHeaders: false);
  socket.write(bytes);
  await socket.flush();
  if (ends) return socket.destroy();
  // The client gives up: its side then closes.
  unawaited(
    socket.drain<void>().catchError((_) {}).whenComplete(socket.destroy),
  );
}

final foreignAnswers = <ForeignAnswer>[
  for (final MapEntry(:key, :value) in _successBodies.entries)
    _answer(200, key, value),
  for (final status in const [201, 202, 203])
    for (final body in const ['a page', 'nothing', 'a JSON object'])
      _answer(status, body, _bodies[body]!),
  for (final status in const [204, 205, 304])
    ForeignAnswer('$status', (request) async {
      request.response.statusCode = status;
      await request.response.close();
    }),
  for (final status in const [300, 301, 302, 303, 307, 308])
    for (final body in const ['a page', 'nothing'])
      _answer(
        status,
        body,
        _bodies[body]!,
        headers: const {'Location': '/portal'},
      ),
  for (final status in _errorStatuses)
    for (final MapEntry(:key, :value) in _bodies.entries)
      _answer(
        status,
        key,
        value,
        headers: switch (status) {
          401 => const {'WWW-Authenticate': 'Basic realm="Proxy"'},
          407 => const {'Proxy-Authenticate': 'Basic realm="Proxy"'},
          _ => const {},
        },
      ),
  for (final status in const [403, 429, 503, 511])
    for (final wait in const [
      '0',
      '86400',
      'Thu, 31 Dec 2099 23:59:59 GMT',
      'soon',
    ])
      _answer(
        status,
        'a page',
        _bodies['a page']!,
        headers: {'Retry-After': wait},
        note: ', Retry-After $wait',
      ),
  for (final status in const [200, 403, 404]) ...[
    ForeignAnswer(
      '$status with a body cut short',
      (request) => _raw(
        request,
        'HTTP/1.1 $status X\r\nContent-Length: 500\r\n\r\n$_page',
      ),
    ),
    ForeignAnswer(
      '$status with a body too large',
      (request) => _raw(
        request,
        'HTTP/1.1 $status X\r\nContent-Length: 9999999\r\n\r\n$_page',
      ),
    ),
    ForeignAnswer(
      '$status with a body that never ends',
      (request) => _raw(
        request,
        'HTTP/1.1 $status X\r\nContent-Length: 500\r\n\r\n$_page',
        ends: false,
      ),
      ends: false,
    ),
  ],
  ForeignAnswer('headers cut short', (request) => _raw(request, 'HTTP/1.1 20')),
  ForeignAnswer(
    'another protocol',
    (request) => _raw(request, '$_page\r\n\r\n'),
  ),
  ForeignAnswer(
    'a connection closed after the request',
    (request) => _raw(request, ''),
  ),
  ForeignAnswer(
    'silence',
    (request) => _raw(request, '', ends: false),
    ends: false,
  ),
];

/// What a request of the real client makes of one answer: [received] is how
/// many times it was sent.
class Outcome {
  Outcome({this.value, this.error, required this.received});
  final Object? value;
  final Object? error;
  final int received;

  /// All that the interface can act upon.
  late final String signature = switch (error) {
    null => 'value ${value.runtimeType}',
    final ApiException error =>
      '${error.statusCode} ${error.errorCode} ${error.observedHttpStatus} '
          '${error.retryAfterSeconds} ${error.serverRequestId}',
    final Object error => '${error.runtimeType}',
  };
}

/// Sends every request, with the real client, to something that gives it each
/// answer in turn. Every request has its own server: they do not wait for each
/// other.
Future<Map<String, Map<ForeignAnswer, Outcome>>> playForeignAnswers() async {
  final table = {
    for (final request in apiRequests.keys) request: <ForeignAnswer, Outcome>{},
  };
  await Future.wait([
    for (final MapEntry(key: request, value: row) in table.entries)
      _playRow(apiRequests[request]!.$2, row),
  ]);
  return table;
}

Future<void> _playRow(
  Future<Object?> Function(ApiClient api) ask,
  Map<ForeignAnswer, Outcome> row,
) async {
  await _playOnOneServer(ask, foreignAnswers.where((a) => a.ends), row);
  // A request that the client gave up may still come: not to the next answer.
  for (final answer in foreignAnswers) {
    if (!answer.ends) await _playOnOneServer(ask, [answer], row);
  }
}

Future<void> _playOnOneServer(
  Future<Object?> Function(ApiClient api) ask,
  Iterable<ForeignAnswer> answers,
  Map<ForeignAnswer, Outcome> row,
) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final client = ApiClient(
    baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
    requestTimeout: answers.first.ends
        ? const Duration(seconds: 20)
        : const Duration(milliseconds: 100),
  );
  var answer = answers.first;
  var received = 0;
  server.listen((request) async {
    received++;
    try {
      await request.drain<void>();
      await answer.send(request);
    } on Object {
      // The client left first.
    }
  });
  for (answer in answers) {
    received = 0;
    try {
      final value = await ask(client);
      row[answer] = Outcome(value: value, received: received);
    } catch (error) {
      row[answer] = Outcome(error: error, received: received);
    }
  }
  client.close();
  await server.close(force: true);
}
