// SPDX-License-Identifier: MPL-2.0
// Session renewal contract: synthetic tokens only, a fake API or a loopback
// server, and an in-memory protected store. No network or Windows changes.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/diagnostic_log.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/session_renewal.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as f;

const _channel = MethodChannel('com.fuzevpn/windows_secure_store');
const _record = 'renewable_session';

// Synthetic API-shaped values: 43 base64url characters.
String _token(String letter) => letter * 43;
String _refreshToken(int generation) =>
    'fr1.00000000-0000-4000-8000-000000000000.$generation.${'r' * 43}';

final _classic = _token('c');
final _access1 = _token('a');
final _access2 = _token('b');
final _access3 = _token('d');
final _refresh1 = _refreshToken(1);
final _refresh2 = _refreshToken(2);
final _refresh3 = _refreshToken(3);

SessionTokens _pair(String access, String refresh, DateTime expiresAt) =>
    SessionTokens(
      accessToken: access,
      expiresAt: expiresAt,
      refreshToken: refresh,
      refreshExpiresAt: expiresAt.add(const Duration(days: 365)),
    );

ApiException _answer(int status, String code, {int? retryAfter}) =>
    ApiException(
      statusCode: status,
      errorCode: code,
      observedHttpStatus: status,
      retryAfterSeconds: retryAfter,
    );

class _Sent {
  _Sent(this.upgrade, this.token, this.requestId, this.storedBefore);
  final bool upgrade;
  final String token;
  final String requestId;
  // The protected record as it was when the request left.
  final String? storedBefore;
}

mixin _ScriptedSessionRoutes on ApiClient {
  late Map<String, String> disk;
  final sent = <_Sent>[];
  final answers = <Object>[];
  final logouts = <String>[];
  Object? logoutFailure;
  final _requestIdOfRefreshToken = <String, String>{};

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    sent.add(_Sent(upgrade, token, requestId, disk[_record]));
    if (!upgrade) {
      // A refresh token is never presented with a second request ID: that
      // would be a replay, which revokes the session.
      // May run while a widget test advances its fake clock with pump().
      expectSync(
        _requestIdOfRefreshToken.putIfAbsent(token, () => requestId),
        requestId,
      );
    }
    var answer = answers.removeAt(0);
    if (answer is Future<Object>) answer = await answer;
    if (answer is SessionTokens) return answer;
    throw answer;
  }

  @override
  Future<void> logout(String refreshToken) async {
    logouts.add(refreshToken);
    if (logoutFailure case final failure?) throw failure;
  }
}

class _Api extends ApiClient with _ScriptedSessionRoutes {}

class _ControllerApi extends f.ProbeApi with _ScriptedSessionRoutes {
  final meTokens = <String>[];
  ApiException? meFailure;
  @override
  Future<UserProfile> me(String token) async {
    meTokens.add(token);
    if (meFailure case final failure?) {
      // What the client does with a refused access before reporting it.
      if (failure.isUnauthorized &&
          await retryTokenAfterUnauthorized!(token) != null) {
        return f.account;
      }
      throw failure;
    }
    return f.account;
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => AuthSession(accessToken: _classic);
}

class _WireGuard extends f.ProbeWireGuard {
  String? identityFailure;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    if (identityFailure case final code?) throw PlatformException(code: code);
  }
}

// The fixture's preferences with the real session storage code.
class _ControllerStore extends f.ProbeStore {
  final real = SecureStore();
  @override
  Future<String?> token() => real.token();
  @override
  Future<void> saveToken(String value) => real.saveToken(value);
  @override
  Future<void> clearToken() => real.clearToken();
  @override
  Future<RenewableSession?> renewableSession() => real.renewableSession();
  @override
  Future<void> saveRenewableSession(RenewableSession value) =>
      real.saveRenewableSession(value);
  @override
  Future<void> clearRenewableSession() => real.clearRenewableSession();
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

final _requestId = RegExp(r'^[A-Za-z0-9_-]{43}$');

void main() {
  testWidgets(
    'AUDIT-C04 previous server replay cannot hold local sign-out past its deadline',
    (tester) async {
      final oldRequest = Completer<Object>();
      final scripted = _Api()..disk = {};
      scripted.answers.add(oldRequest.future);
      final store = SecureStore();
      final sessions = SessionRenewal(api: scripted, store: store);
      final expires = DateTime.utc(2099);
      await store.saveRenewableSession(
        RenewableSession(tokens: _pair(_access1, _refresh1, expires)),
      );
      await const SessionRevocationStore().write([
        PendingRevocation.classic(_classic, 'q' * 43),
      ]);
      final replay = sessions.replayRevocations(force: true);
      await tester.pump();
      expect(scripted.sent, hasLength(1));
      var finished = false;
      final signOut = sessions.signOut().then((_) {
        finished = true;
      });
      await tester.pump();
      await tester.pump(
        SessionRenewal.signOutRevocationWait + const Duration(seconds: 1),
      );
      final finishedInTime = finished;
      final endedInTime = await store.token() == null;
      final pending = await const SessionRevocationStore().read();
      oldRequest.complete(_answer(404, 'not_found'));
      await tester.pump();
      await replay;
      await signOut;
      expect(await store.token(), isNull);
      expect(pending.map((item) => item.token), [_classic, _refresh1]);
      expect(scripted.logouts, [_refresh1]);
      expect(await const SessionRevocationStore().read(), isEmpty);
      expect(
        (finishedInTime, endedInTime),
        (true, true),
        reason: 'One previous server request delayed the local sign-out beyond the advertised budget.',
      );
    },
  );

  TestWidgetsFlutterBinding.ensureInitialized();

  late Map<String, String> disk;
  late DateTime now;
  late List<Duration> waits;
  late _Api api;
  String? unreadable;
  late String unreadableCode;
  String? undeletable;

  SessionRenewal renewal({ApiClient? using}) => SessionRenewal(
    api: using ?? api,
    store: SecureStore(),
    now: () => now,
    wait: (delay) async {
      waits.add(delay);
      now = now.add(delay);
    },
  );

  RenewableSession? stored() {
    final value = disk[_record];
    return value == null ? null : RenewableSession.decode(value);
  }

  void storeRenewable(SessionTokens tokens, {PendingSessionRequest? pending}) =>
      disk[_record] = RenewableSession(
        tokens: tokens,
        pending: pending,
      ).encode();

  setUp(() {
    disk = {};
    unreadable = undeletable = null;
    unreadableCode = 'storage_decryption_failed';
    now = DateTime.utc(2026, 11, 17, 12);
    waits = [];
    api = _Api()..disk = disk;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (call) async {
          final key = (call.arguments as Map)['key'] as String;
          switch (call.method) {
            case 'read':
              if (key == unreadable) {
                throw PlatformException(code: unreadableCode);
              }
              return disk[key];
            case 'write':
              disk[key] = (call.arguments as Map)['value'] as String;
              // A damaged record is replaced whole.
              if (key == unreadable &&
                  const {
                    'storage_corrupt',
                    'storage_decryption_failed',
                  }.contains(unreadableCode)) {
                unreadable = null;
              }
            case 'delete':
              if (key == undeletable) {
                throw PlatformException(code: 'storage_access_denied');
              }
              disk.remove(key);
          }
          return null;
        });
  });
  tearDown(
    () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, null),
  );

  group('storage', () {
    test('one record holds the pair and the pending request', () async {
      final store = SecureStore();
      disk['access_token'] = _classic;
      expect(await store.token(), _classic);
      final session = RenewableSession(
        tokens: _pair(_access1, _refresh1, now),
        pending: PendingSessionRequest(
          upgrade: false,
          token: _refresh1,
          requestId: 'q' * 43,
        ),
      );
      await store.saveRenewableSession(session);
      expect(await store.token(), _access1);
      final read = (await store.renewableSession())!;
      expect(read.tokens!.expiresAt, now);
      expect(read.tokens!.refreshToken, _refresh1);
      expect(read.pending!.requestId, 'q' * 43);
      // A sign-in replaces the renewable session; sign-out removes both.
      await store.saveToken(_token('n'));
      expect(disk.containsKey(_record), isFalse);
      expect(await store.token(), _token('n'));
      await store.saveRenewableSession(session);
      await store.clearToken();
      expect(disk, isEmpty);
    });

    test('an unreadable record never repeats its content', () async {
      disk[_record] = '{"version":1,"access_token":"$_access1"}';
      await expectLater(
        SecureStore().token(),
        throwsA(
          isA<FormatException>().having(
            (error) => '${error.message} ${error.source}',
            'text',
            isNot(contains(_access1)),
          ),
        ),
      );
    });
  });

  // Versions up to 1.0.17 only know the classic token and the device: they
  // change these two records and leave the renewable session behind.
  group('AUDIT8516-175 after a run of version 1.0.17', () {
    const deviceKey = 'current_device_id';

    // The session as this version leaves it, then a new process.
    Future<void> convert() async {
      disk['access_token'] = _classic;
      disk[deviceKey] = 'device-1';
      api.answers.add(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      expect(await renewal().current(_classic, upgrade: true), _access1);
      expect(await SecureStore().token(), _access1);
    }

    test('an account signed in there is the one that opens', () async {
      await convert();
      disk['access_token'] = _token('n');
      final store = SecureStore();
      expect(await store.token(), _token('n'));
      expect(await store.renewableSession(), isNull);
      expect(disk.containsKey(_record), isFalse);
      expect(disk['access_token'], _token('n'));
    });

    test('an account signed out there stays signed out', () async {
      await convert();
      disk
        ..remove('access_token')
        ..remove(deviceKey);
      expect(await SecureStore().token(), isNull);
      expect(disk, isEmpty);
    });

    test('a token refused there at startup ends nothing', () async {
      // The conversion retired that token on the server, which refuses it:
      // that version then removes it alone, without any request from the
      // person.
      await convert();
      disk.remove('access_token');
      expect(await SecureStore().token(), _access1);
      // Neither does the removal of this device later on.
      disk.remove(deviceKey);
      expect(await SecureStore().token(), _access1);
      // An account signed in there afterwards is still noticed.
      disk['access_token'] = _token('n');
      expect(await SecureStore().token(), _token('n'));
      expect(disk.containsKey(_record), isFalse);
    });

    test('a record written before this check is kept, then followed', () async {
      disk['access_token'] = _classic;
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      expect(await SecureStore().token(), _access1);
      expect(stored()!.tokens!.refreshToken, _refresh1);
      disk['access_token'] = _token('n');
      expect(await SecureStore().token(), _token('n'));
    });

    test('a session renewed or in use is not taken for another', () async {
      await convert();
      now = now.add(const Duration(hours: 1));
      api.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      final sessions = renewal();
      expect(await sessions.accessToken(), _access2);
      disk.remove(deviceKey);
      expect(await sessions.accessToken(), _access2);
      expect(await SecureStore().token(), _access2);
      expect(stored()!.tokens!.refreshToken, _refresh2);
    });

    for (final failing in ['access_token', deviceKey]) {
      test('an unreadable $failing never ends the session', () async {
        await convert();
        if (failing == deviceKey) disk.remove('access_token');
        final before = disk[_record];
        unreadable = failing;
        expect(await SecureStore().token(), _access1);
        expect(disk[_record], before);
      });
    }

    test('a session left there is never opened while it cannot be '
        'erased', () async {
      await convert();
      disk['access_token'] = _token('n');
      undeletable = _record;
      final store = SecureStore();
      await expectLater(store.token(), throwsA(isA<PlatformException>()));
      undeletable = null;
      expect(await store.token(), _token('n'));
    });
  });

  group('upgrade', () {
    test('converts a classic session and stores the pair atomically', () async {
      disk['access_token'] = _classic;
      api.answers.add(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      expect(await renewal().current(_classic, upgrade: true), _access1);
      final request = api.sent.single;
      expect(request.upgrade, isTrue);
      expect(request.token, _classic);
      expect(request.requestId, matches(_requestId));
      expect(base64Url.decode('${request.requestId}=').length, 32);
      // Stored with its route, token and request ID before it was sent.
      final before = RenewableSession.decode(request.storedBefore!);
      expect(before.tokens, isNull);
      expect(before.pending!.upgrade, isTrue);
      expect(before.pending!.token, _classic);
      expect(before.pending!.requestId, request.requestId);
      expect(stored()!.pending, isNull);
      expect(stored()!.tokens!.refreshToken, _refresh1);
      expect(await SecureStore().token(), _access1);
    });

    test('404 keeps the classic session for the rest of the run', () async {
      disk['access_token'] = _classic;
      api.answers.add(_answer(404, 'not_found'));
      final sessions = renewal();
      expect(await sessions.current(_classic, upgrade: true), _classic);
      expect(disk.containsKey(_record), isFalse);
      expect(disk['access_token'], _classic);
      expect(await sessions.current(_classic, upgrade: true), _classic);
      expect(api.sent, hasLength(1));
      expect(waits, isEmpty);
    });

    test(
      'a lost answer is retried identically, also after a restart',
      () async {
        disk['access_token'] = _classic;
        api.answers.addAll([
          TimeoutException('lost'),
          const SocketException('lost'),
          _answer(503, 'server_error'),
        ]);
        expect(await renewal().current(_classic, upgrade: true), _classic);
        expect(api.sent, hasLength(3));
        expect(waits, [const Duration(seconds: 1), const Duration(seconds: 3)]);
        expect(stored()!.pending!.requestId, api.sent.first.requestId);

        // A new process resumes the stored request before anything else.
        now = now.add(const Duration(minutes: 1));
        api.answers.add(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        expect(await renewal().accessToken(), _access1);
        expect(api.sent, hasLength(4));
        for (final request in api.sent) {
          expect(request.upgrade, isTrue);
          expect(request.token, _classic);
          expect(request.requestId, api.sent.first.requestId);
        }
        expect(stored()!.pending, isNull);
      },
    );

    test(
      '409 session_upgrade_conflict rereads storage, then stays classic',
      () async {
        disk['access_token'] = _classic;
        api.answers.add(_answer(409, 'session_upgrade_conflict'));
        final sessions = renewal();
        expect(await sessions.current(_classic, upgrade: true), _classic);
        expect(disk.containsKey(_record), isFalse);
        expect(disk['access_token'], _classic);
        expect(await sessions.current(_classic, upgrade: true), _classic);
        expect(api.sent, hasLength(1));
        // A later 401 with that token goes to the sign-in-again flow.
        expect(await sessions.retryToken(_classic), isNull);
      },
    );

    test(
      '409 session_upgrade_conflict adopts a pair stored meanwhile',
      () async {
        disk['access_token'] = _classic;
        final elsewhere = _pair(
          _access2,
          _refresh2,
          now.add(const Duration(hours: 1)),
        );
        final answered = Completer<Object>();
        api.answers.add(answered.future);
        final result = renewal().current(_classic, upgrade: true);
        await pumpEventQueue();
        storeRenewable(elsewhere);
        answered.complete(_answer(409, 'session_upgrade_conflict'));
        expect(await result, _access2);
        expect(stored()!.tokens!.refreshToken, _refresh2);
      },
    );

    test(
      '401 rereads storage, then leaves sign-in again to the account call',
      () async {
        disk['access_token'] = _classic;
        api.answers.add(_answer(401, 'unauthorized'));
        final sessions = renewal();
        expect(await sessions.current(_classic, upgrade: true), _classic);
        // The refused request is never sent again in this run.
        expect(await sessions.accessToken(), _classic);
        expect(await sessions.retryToken(_classic), isNull);
        expect(api.sent, hasLength(1));
      },
    );

    group('AUDIT151-47 after a session converted elsewhere', () {
      final next = _token('n');

      Future<SessionRenewal> refusedOnce(ApiException answer) async {
        disk['access_token'] = _classic;
        api.answers.add(answer);
        final sessions = renewal();
        expect(await sessions.current(_classic, upgrade: true), _classic);
        expect(await sessions.retryToken(_classic), isNull);
        return sessions;
      }

      // The session is over, then someone signs in again.
      Future<SessionRenewal> signedInAgain(ApiException answer) async {
        final sessions = await refusedOnce(answer);
        await sessions.clear();
        await sessions.save(next);
        await pumpEventQueue();
        expect(await SecureStore().token(), next);
        expect(api.sent, hasLength(1));
        return sessions;
      }

      for (final (name, answer) in [
        ('a conflict', _answer(409, 'session_upgrade_conflict')),
        ('an unknown route', _answer(404, 'not_found')),
      ]) {
        test('the next one is converted after $name', () async {
          final sessions = await signedInAgain(answer);
          api.answers.add(
            _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
          );
          expect(await sessions.current(next, upgrade: true), _access2);
          expect(api.sent.map((request) => request.token), [_classic, next]);
        });

        test('the next one is ended on the server after $name', () async {
          final sessions = await signedInAgain(answer);
          api.answers.add(const SocketException('Synthetic offline'));
          await sessions.signOut();
          expect(await SecureStore().token(), isNull);
          final pending = await const SessionRevocationStore().read();
          expect(pending.map((item) => item.token), [next]);
        });
      }

      test('its own sign-out leaves nothing to end', () async {
        final conflict = _answer(409, 'session_upgrade_conflict');
        final sessions = await refusedOnce(conflict);
        api.answers.add(conflict);
        await sessions.signOut();
        expect(api.logouts, isEmpty);
        expect(disk, isEmpty);
      });

      test('a sign-in that does not go through is ended too', () async {
        final sessions = await refusedOnce(
          _answer(409, 'session_upgrade_conflict'),
        );
        api.answers.add(
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        );
        await sessions.abandon(next);
        expect(api.sent.last.token, next);
        expect(api.logouts, [_refresh2]);
        // The session in use is left alone, and not converted again.
        expect(await sessions.current(_classic, upgrade: true), _classic);
        expect(api.sent, hasLength(2));
      });
    });
  });

  group('refresh', () {
    test(
      'renews before a call when access expires within five minutes',
      () async {
        storeRenewable(
          _pair(_access1, _refresh1, now.add(const Duration(minutes: 6))),
        );
        final sessions = renewal();
        expect(await sessions.accessToken(), _access1);
        expect(api.sent, isEmpty);

        now = now.add(const Duration(minutes: 1, seconds: 1));
        api.answers.add(
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        );
        expect(await sessions.accessToken(), _access2);
        final request = api.sent.single;
        expect(request.upgrade, isFalse);
        expect(request.token, _refresh1);
        expect(
          RenewableSession.decode(request.storedBefore!).pending!.token,
          _refresh1,
        );
        expect(stored()!.pending, isNull);
        expect(stored()!.tokens!.refreshToken, _refresh2);
      },
    );

    test('concurrent callers share one renewal', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      final answered = Completer<Object>();
      api.answers.add(answered.future);
      final sessions = renewal();
      final tokens = Future.wait([
        sessions.accessToken(),
        sessions.accessToken(),
        sessions.current(_access1),
      ]);
      await pumpEventQueue();
      answered.complete(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      expect(await tokens, [_access2, _access2, _access2]);
      expect(api.sent, hasLength(1));
    });

    test(
      '409 session_transition, 429 and 5xx are retried identically',
      () async {
        storeRenewable(_pair(_access1, _refresh1, now));
        api.answers.addAll([
          _answer(409, 'session_transition'),
          _answer(429, 'rate_limited', retryAfter: 7),
          _pair(_access2, _refresh2, now.add(const Duration(hours: 2))),
        ]);
        expect(await renewal().accessToken(), _access2);
        expect(waits, [const Duration(seconds: 1), const Duration(seconds: 7)]);
        expect(
          api.sent.map((request) => request.requestId).toSet(),
          hasLength(1),
        );
        expect(api.sent.map((request) => request.token).toSet(), {_refresh1});
      },
    );

    test(
      'Retry-After is honoured across calls and the session is kept',
      () async {
        storeRenewable(_pair(_access1, _refresh1, now));
        api.answers.add(_answer(503, 'server_error', retryAfter: 120));
        final sessions = renewal();
        // The expired access is kept: the next account call decides.
        expect(await sessions.accessToken(), _access1);
        expect(waits, isEmpty);
        // Before Retry-After nothing is sent, and a 401 is a temporary failure.
        await expectLater(
          sessions.retryToken(_access1),
          throwsA(
            isA<ApiException>().having((e) => e.statusCode, 'status', 503),
          ),
        );
        expect(api.sent, hasLength(1));
        expect(disk.containsKey(_record), isTrue);

        now = now.add(const Duration(seconds: 120));
        api.answers.add(
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        );
        expect(await sessions.retryToken(_access1), _access2);
        expect(api.sent, hasLength(2));
        expect(api.sent.last.requestId, api.sent.first.requestId);
      },
    );

    group('AUDIT8516-600 the network is back, or the person connects:', () {
      final done = _pair(
        _access2,
        _refresh2,
        DateTime.utc(2026, 11, 17, 14),
      );
      const offline = SocketException('Simulated offline');

      test('a renewal that failed is sent again at once', () async {
        storeRenewable(_pair(_access1, _refresh1, now));
        api.answers.addAll([offline, offline, offline]);
        final sessions = renewal();
        expect(await sessions.accessToken(), _access1);
        // The pause of background work.
        expect(await sessions.accessToken(), _access1);
        expect(api.sent, hasLength(3));
        api.answers.add(done);
        sessions.retryNow();
        expect(await sessions.accessToken(), _access2);
      });

      test('also when it began before', () async {
        storeRenewable(_pair(_access1, _refresh1, now));
        final last = Completer<Object>();
        api.answers.addAll([offline, offline, last.future]);
        final sessions = renewal();
        final token = sessions.accessToken();
        await pumpEventQueue();
        sessions.retryNow();
        last.complete(offline);
        expect(await token, _access1);
        api.answers.add(done);
        expect(await sessions.accessToken(), _access2);
      });

      test('the wait that the API asked for stays', () async {
        for (final (code, waits) in [
          ('server_error', true),
          // The page of a filter.
          ('api_error', false),
        ]) {
          api = _Api()..disk = disk;
          storeRenewable(_pair(_access1, _refresh1, now));
          final last = Completer<Object>();
          api.answers.add(last.future);
          final sessions = renewal();
          final token = sessions.accessToken();
          await pumpEventQueue();
          sessions.retryNow();
          last.complete(_answer(503, code, retryAfter: 40));
          expect(await token, _access1);
          if (!waits) api.answers.add(done);
          sessions.retryNow();
          expect(await sessions.accessToken(), waits ? _access1 : _access2);
          if (!waits) continue;
          now = now.add(const Duration(seconds: 40));
          api.answers.add(done);
          expect(await sessions.accessToken(), _access2);
        }
      });
    });

    test('a restored access already expired is renewed at once', () async {
      final restoredExpiry = now.subtract(const Duration(minutes: 1));
      storeRenewable(
        _pair(_access1, _refresh1, now.subtract(const Duration(hours: 2))),
        pending: PendingSessionRequest(
          upgrade: false,
          token: _refresh1,
          requestId: 'p' * 43,
        ),
      );
      api.answers.addAll([
        _pair(_access2, _refresh2, restoredExpiry),
        _pair(_access3, _refresh3, now.add(const Duration(hours: 1))),
      ]);
      expect(await renewal().accessToken(), _access3);
      expect(api.sent, hasLength(2));
      expect(api.sent[0].token, _refresh1);
      expect(api.sent[0].requestId, 'p' * 43);
      expect(api.sent[1].token, _refresh2);
      expect(api.sent[1].requestId, isNot('p' * 43));
      expect(stored()!.tokens!.refreshToken, _refresh3);
    });

    test('401 adopts a pair another instance stored, else refuses', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      final answered = Completer<Object>();
      api.answers.add(answered.future);
      final sessions = renewal();
      final result = sessions.accessToken();
      await pumpEventQueue();
      storeRenewable(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      answered.complete(_answer(401, 'unauthorized'));
      expect(await result, _access2);

      now = now.add(const Duration(hours: 1));
      api.answers.add(_answer(401, 'unauthorized'));
      expect(await sessions.accessToken(), _access2);
      // Refused for good: no new request ID for that refresh token, and the
      // next 401 goes to the sign-in-again flow.
      expect(await sessions.retryToken(_access2), isNull);
      expect(api.sent, hasLength(2));
    });
  });

  group('401 on an account route', () {
    test('retries once with a renewed token, even when the local clock does '
        'not call the access due', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      final sessions = renewal();
      // A token that is not the stored session's (a sign-in in progress).
      expect(await sessions.retryToken(_access3), isNull);
      expect(api.sent, isEmpty);

      // The server expired the access before the local clock says so (a
      // clock running behind): one renewal, one retry.
      api.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      expect(await sessions.retryToken(_access1), _access2);
      // A call still carrying the replaced token retries with the new one,
      // without another renewal.
      expect(await sessions.retryToken(_access1), _access2);
      expect(api.sent, hasLength(1));

      // A session the server revoked: its renewal is refused, and the 401
      // goes to the sign-in-again flow.
      api.answers.add(_answer(401, 'unauthorized'));
      expect(await sessions.retryToken(_access2), isNull);
      expect(api.sent, hasLength(2));
    });

    test('concurrent 401s for one token share one renewal', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      api.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      final sessions = renewal();
      final results = await Future.wait([
        sessions.retryToken(_access1),
        sessions.retryToken(_access1),
      ]);
      expect(results, [_access2, _access2]);
      expect(api.sent, hasLength(1));
    });

    test('a restored access already expired is never handed out when its '
        'renewal fails', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.subtract(const Duration(hours: 2))),
        pending: PendingSessionRequest(
          upgrade: false,
          token: _refresh1,
          requestId: 'p' * 43,
        ),
      );
      api.answers.addAll([
        _pair(_access2, _refresh2, now.subtract(const Duration(minutes: 1))),
        _answer(503, 'server_error'),
        _answer(503, 'server_error'),
        _answer(503, 'server_error'),
      ]);
      await expectLater(
        renewal().retryToken(_access1),
        throwsA(isA<ApiException>()),
      );
      // The restored pair is stored, and its renewal waits as it is.
      expect(stored()!.tokens!.refreshToken, _refresh2);
      expect(stored()!.pending!.token, _refresh2);
    });
  });

  group('clock and storage', () {
    test('AUDIT8516-163 a clock set back does not hold the renewal', () async {
      final right = now;
      now = right.add(const Duration(hours: 3));
      storeRenewable(_pair(_access1, _refresh1, right));
      api.answers.addAll([
        for (var attempt = 0; attempt < 3; attempt++)
          const SocketException('Synthetic offline'),
      ]);
      final sessions = renewal();
      expect(await sessions.accessToken(), _access1);
      expect(api.sent, hasLength(3));
      // The wait still holds while the clock runs normally.
      await expectLater(
        sessions.retryToken(_access1),
        throwsA(isA<SocketException>()),
      );
      expect(api.sent, hasLength(3));

      // Windows corrects its clock, and the network is back: the wait is
      // what was left of it, no more.
      now = right;
      await expectLater(
        sessions.retryToken(_access1),
        throwsA(isA<SocketException>()),
      );
      expect(api.sent, hasLength(3));
      now = right.add(const Duration(seconds: 10));
      api.answers.add(
        _pair(_access2, _refresh2, right.add(const Duration(hours: 1))),
      );
      expect(await sessions.retryToken(_access1), _access2);
      expect(api.sent, hasLength(4));
      expect(api.sent.last.requestId, api.sent.first.requestId);
    });

    test('AUDIT8516-163 nor the sign-outs still to confirm', () async {
      final right = now;
      now = right.add(const Duration(hours: 3));
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      api.logoutFailure = const SocketException('Synthetic offline');
      final sessions = renewal();
      await sessions.signOut();
      await sessions.replayRevocations();
      expect(api.logouts, [_refresh1]);

      now = right;
      api.logoutFailure = null;
      await sessions.replayRevocations();
      expect(api.logouts, [_refresh1]);
      now = right.add(SessionRenewal.revocationRetryPause);
      await sessions.replayRevocations();
      expect(api.logouts, [_refresh1, _refresh1]);
      expect(disk, isEmpty);
    });

    test('AUDIT8516-501 with a clock ahead, requests sent together share one '
        'token', () async {
      final expiry = now.subtract(const Duration(hours: 1));
      storeRenewable(_pair(_access1, _refresh1, expiry));
      api.answers.addAll([
        _pair(_access2, _refresh2, expiry),
        _pair(_access3, _refresh3, expiry),
      ]);
      final sessions = renewal();
      // Each renewal retires the token of the requests still in flight.
      expect(await sessions.accessToken(), _access2);
      expect(await sessions.accessToken(), _access2);
      // One sent before is only now answered 401: its single retry carries a
      // token that nothing replaces meanwhile.
      expect(await sessions.retryToken(_access1), _access2);
      expect(await sessions.accessToken(), _access2);
      expect(api.sent, hasLength(1));
      // The server refuses it, whatever its age: it is renewed.
      expect(await sessions.retryToken(_access2), _access3);
      expect(api.sent, hasLength(2));
    });

    group('AUDIT151-45 with a clock ahead, a token replaced', () {
      for (final rotations in [1, 2, 8]) {
        test('$rotations times still gives the current one', () async {
          // The server issues one-hour tokens and this clock runs two hours
          // ahead: every call five minutes after the last renews the access.
          final expiry = now.subtract(const Duration(hours: 1));
          storeRenewable(_pair(_access1, _refresh1, expiry));
          api.answers.addAll([
            for (var index = 1; index <= rotations; index++)
              _pair(_token('$index'), _refreshToken(1 + index), expiry),
          ]);
          final sessions = renewal();
          for (var call = 0; call < rotations; call++) {
            now = now.add(SessionRenewal.renewalMargin);
            await sessions.accessToken();
          }
          expect(api.sent, hasLength(rotations));
          // A request sent before all of them is only now answered 401.
          expect(await sessions.retryToken(_access1), _token('$rotations'));
          expect(await SecureStore().token(), _token('$rotations'));
        });
      }

      test('belongs to that session only', () async {
        final expiry = now.subtract(const Duration(hours: 1));
        storeRenewable(_pair(_access1, _refresh1, expiry));
        api.answers.addAll([
          _pair(_access2, _refresh2, expiry),
          _pair(_access3, _refresh3, expiry),
        ]);
        final sessions = renewal();
        await sessions.accessToken();
        now = now.add(SessionRenewal.renewalMargin);
        await sessions.accessToken();
        await sessions.save(_token('n'));
        for (final former in [_access1, _access2, _access3]) {
          expect(await sessions.retryToken(former), isNull);
        }
      });
    });

    test('a fresh renewal is never followed by another, even when the clock '
        'runs ahead', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      // Inside the margin by this clock: a clock running ahead of the server.
      api.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(minutes: 2))),
      );
      expect(await renewal().accessToken(), _access2);
      expect(api.sent, hasLength(1));
      expect(stored()!.pending, isNull);
    });

    test('a request that cannot be stored is not sent, and the session in '
        'use stays', () async {
      disk['access_token'] = _classic;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, (call) async {
            final key = (call.arguments as Map)['key'] as String;
            switch (call.method) {
              case 'read':
                return disk[key];
              case 'write':
                if (key == _record) {
                  throw PlatformException(code: 'secure_store_write_failed');
                }
                disk[key] = (call.arguments as Map)['value'] as String;
              case 'delete':
                disk.remove(key);
            }
            return null;
          });
      expect(await renewal().current(_classic, upgrade: true), _classic);
      expect(api.sent, isEmpty);
      expect(disk.containsKey(_record), isFalse);
      expect(disk['access_token'], _classic);
    });
  });

  group('sign-out', () {
    testWidgets(
      'a slow renewal leaves the same pending request for later sign-out',
      (tester) async {
        storeRenewable(_pair(_access1, _refresh1, now));
        final stalled = Completer<Object>();
        final rotated = _pair(
          _access2,
          _refresh2,
          now.add(const Duration(hours: 1)),
        );
        api.answers.addAll([stalled.future, rotated]);
        final sessions = renewal();
        final rotating = sessions.accessToken();
        await tester.pump();
        final requestId = api.sent.single.requestId;
        final queued = sessions.retryToken(_access1);
        await tester.pump();
        var ended = false;
        final leaving = sessions.signOut().then((_) {
          ended = true;
        });
        await tester.pump(const Duration(seconds: 9));
        expect(ended, isFalse);
        expect(await SecureStore().token(), isNull);
        await tester.pump(const Duration(seconds: 1));
        expect(ended, isTrue);
        expect(await SecureStore().token(), isNull);
        final pending = (await const SessionRevocationStore().read()).single;
        expect(pending.renewsFirst, isTrue);
        expect(pending.requestId, requestId);
        expect(pending.token, _refresh1);
        stalled.complete(rotated);
        await tester.pump();
        await rotating;
        await queued;
        await leaving;
        expect(await SecureStore().token(), isNull);
        await sessions.replayRevocations(force: true);
        expect(api.sent.map((item) => item.requestId), [requestId, requestId]);
        expect(api.logouts, [_refresh2]);
        expect(disk, isEmpty);
      },
    );

    test(
      'ends the server session with the refresh token, best effort',
      () async {
        disk['access_token'] = _classic;
        storeRenewable(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        api.logoutFailure = const SocketException('unreachable');
        final sessions = renewal();
        await sessions.signOut();
        expect(api.logouts, [_refresh1]);
        // The session ends locally; the unconfirmed revocation is kept,
        // protected, for a later attempt.
        expect(disk.keys, [SessionRevocationStore.key]);
        expect(disk[SessionRevocationStore.key], contains(_refresh1));

        // Throttled until the pause has passed, then sent again once.
        api.logoutFailure = null;
        await sessions.replayRevocations();
        expect(api.logouts, [_refresh1]);
        now = now.add(SessionRenewal.revocationRetryPause);
        await sessions.replayRevocations();
        expect(api.logouts, [_refresh1, _refresh1]);
        expect(disk, isEmpty);
      },
    );

    test('AUDIT8516-509 the session leaves this PC before the VPN stops and '
        'the server answers', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      final stopped = Completer<void>();
      final leaving = renewal().signOut(stopped: stopped.future);
      await pumpEventQueue();
      expect(disk.keys, [SessionRevocationStore.key]);
      expect(api.logouts, isEmpty);
      stopped.complete();
      await leaving;
      expect(api.logouts, [_refresh1]);
      expect(disk, isEmpty);
    });

    test('AUDIT8516-509 a sign-out ends its own session, not the one a former '
        'renewal gave', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      api.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      final sessions = renewal();
      expect(await sessions.accessToken(), _access2);
      await sessions.clear();
      storeRenewable(
        _pair(_classic, _refresh1, now.add(const Duration(hours: 1))),
      );
      await sessions.signOut();
      expect(api.logouts, [_refresh1]);
      expect(disk, isEmpty);
    });

    test('AUDIT8516-509 a session Windows cannot erase is ended on the server, '
        'and the failure told', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      undeletable = _record;
      await expectLater(renewal().signOut(), throwsA(isA<PlatformException>()));
      expect(api.logouts, [_refresh1]);
    });

    test('a failed revocation is replayed by a later run', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      api.logoutFailure = _answer(503, 'server_error');
      await renewal().signOut();
      expect(disk.keys, [SessionRevocationStore.key]);
      api.logoutFailure = null;
      // A new run (the next launch) sends it at startup.
      await renewal().replayRevocations();
      expect(api.logouts, [_refresh1, _refresh1]);
      expect(disk, isEmpty);
    });

    group('AUDIT8516-520 a sign-in', () {
      final next = _token('n');

      // What the filter of a network left in place, refused by nobody.
      for (final (name, leave, bearers) in <(
        String,
        void Function(),
        List<String>,
      )>[
        (
          'a renewable session',
          () => storeRenewable(
            _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
          ),
          [_refresh1],
        ),
        (
          'a session being renewed',
          () => storeRenewable(
            _pair(_access1, _refresh1, now),
            pending: PendingSessionRequest(
              upgrade: false,
              token: _refresh1,
              requestId: 'q' * 43,
            ),
          ),
          [_refresh2],
        ),
        ('a classic session', () => disk['access_token'] = _classic, [
          _refresh2,
        ]),
      ]) {
        test('ends $name that it replaces', () async {
          leave();
          final sessions = renewal();
          // The startup of the window has just sent what was waiting.
          await sessions.replayRevocations();
          api.answers.add(
            _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
          );
          await sessions.save(next);
          expect(disk['access_token'], next);
          expect(disk.containsKey(_record), isFalse);
          await pumpEventQueue();
          expect(api.logouts, bearers);
          expect(disk.keys, ['access_token']);
        });
      }

      test('keeps the request until the server answers it', () async {
        storeRenewable(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        api.logoutFailure = const SocketException('unreachable');
        await renewal().save(next);
        await pumpEventQueue();
        expect(disk[SessionRevocationStore.key], contains(_refresh1));
        api.logoutFailure = null;
        await renewal().replayRevocations();
        expect(api.logouts, [_refresh1, _refresh1]);
        expect(disk.keys, ['access_token']);
      });

      test('does not end the session it gives', () async {
        disk['access_token'] = next;
        await renewal().save(next);
        await pumpEventQueue();
        expect(api.sent, isEmpty);
        expect(disk, {'access_token': next});
      });

      test('that cannot be stored ends nothing', () async {
        storeRenewable(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        undeletable = _record;
        await expectLater(
          renewal().save(next),
          throwsA(isA<PlatformException>()),
        );
        await pumpEventQueue();
        expect(await SecureStore().token(), _access1);
        expect(api.logouts, isEmpty);
        expect(disk.keys, [_record]);
      });

      test('replaces a session that cannot be read', () async {
        disk[_record] = '{"version":1,"access_token":"$_access1"}';
        await renewal().save(next);
        await pumpEventQueue();
        expect(api.logouts, isEmpty);
        expect(disk, {'access_token': next});
      });
    });

    test('a definitive refusal is not retried', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      api.logoutFailure = _answer(401, 'unauthorized');
      await renewal().signOut();
      expect(api.logouts, [_refresh1]);
      expect(disk, isEmpty);
    });

    // What a filter, a firewall or a proxy sends in place of the API.
    for (final (name, answer) in [
      for (final status in [302, 401, 403, 404, 407, 451])
        ('$status without a code of the API', _answer(status, 'api_error')),
      ('401 with another code', _answer(401, 'login_required')),
      (
        'its own page as a success',
        const ApiException(
          statusCode: 502,
          errorCode: 'invalid_api_response',
          observedHttpStatus: 200,
        ),
      ),
    ]) {
      Future<void> passes(SessionRenewal sessions) async {
        await sessions.signOut();
        expect(await SecureStore().token(), isNull);
        expect(disk.keys, [SessionRevocationStore.key]);
        // The filter is gone, and the pause over.
        api.logoutFailure = null;
        now = now.add(SessionRenewal.revocationRetryPause);
      }

      test('AUDIT8516-516 $name does not end a sign-out', () async {
        storeRenewable(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        api.logoutFailure = answer;
        final sessions = renewal();
        await passes(sessions);
        await sessions.replayRevocations();
        expect(api.logouts, [_refresh1, _refresh1]);
        expect(disk, isEmpty);
      });

      for (final classic in [true, false]) {
        test('AUDIT8516-516 $name does not end one that '
            '${classic ? 'converts' : 'renews'} the session first', () async {
          if (classic) {
            disk['access_token'] = _classic;
          } else {
            storeRenewable(
              _pair(_access1, _refresh1, now),
              pending: PendingSessionRequest(
                upgrade: false,
                token: _refresh1,
                requestId: 'q' * 43,
              ),
            );
          }
          api
            ..answers.add(answer)
            ..logoutFailure = answer;
          await passes(renewal());
          // The next run sends the same request again.
          api.answers.add(
            _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
          );
          await renewal().replayRevocations();
          expect(api.sent, hasLength(2));
          expect(api.sent.last.requestId, api.sent.first.requestId);
          expect(api.logouts, [_refresh2]);
          expect(disk, isEmpty);
        });
      }
    }

    test('a classic session is converted, then ended on the server', () async {
      disk['access_token'] = _classic;
      api.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      await renewal().signOut();
      expect(api.sent.single.upgrade, isTrue);
      expect(api.sent.single.token, _classic);
      expect(api.sent.single.requestId, matches(_requestId));
      // The conversion was stored before it left.
      expect(
        api.sent.single.storedBefore,
        isNull,
        reason: 'the session record itself is not used for a sign-out',
      );
      expect(api.logouts, [_refresh2]);
      expect(disk, isEmpty);
    });

    test(
      'an unanswered classic conversion is replayed with the same request',
      () async {
        disk['access_token'] = _classic;
        api.answers.addAll([
          const SocketException('lost answer'),
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        ]);
        final sessions = renewal();
        await sessions.signOut();
        expect(disk.keys, [SessionRevocationStore.key]);
        expect(disk[SessionRevocationStore.key], contains(_classic));
        await sessions.replayRevocations(force: true);
        expect(api.sent, hasLength(2));
        expect(api.sent[1].requestId, api.sent[0].requestId);
        expect(api.logouts, [_refresh2]);
        expect(disk, isEmpty);
      },
    );

    test(
      'a pending renewal is replayed first, and the session it returns ended',
      () async {
        // The server may have committed the renewal and retired _refresh1:
        // a logout with it would be refused while _refresh2 stays alive.
        storeRenewable(
          _pair(_access1, _refresh1, now),
          pending: PendingSessionRequest(
            upgrade: false,
            token: _refresh1,
            requestId: 'q' * 43,
          ),
        );
        api.answers.add(
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        );
        await renewal().signOut();
        expect(api.sent.single.upgrade, isFalse);
        expect(api.sent.single.token, _refresh1);
        expect(api.sent.single.requestId, 'q' * 43);
        expect(api.logouts, [_refresh2]);
        expect(disk, isEmpty);
      },
    );

    test(
      'an unanswered pending renewal stays stored with its request',
      () async {
        storeRenewable(
          _pair(_access1, _refresh1, now),
          pending: PendingSessionRequest(
            upgrade: false,
            token: _refresh1,
            requestId: 'q' * 43,
          ),
        );
        api.answers.addAll([
          const SocketException('lost answer'),
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        ]);
        final sessions = renewal();
        await sessions.signOut();
        expect(api.logouts, isEmpty);
        expect(disk.keys, [SessionRevocationStore.key]);
        expect(disk[SessionRevocationStore.key], contains('"renewal"'));
        // The next run presents the same renewal, then ends its result.
        await renewal().replayRevocations();
        expect(api.sent, hasLength(2));
        expect(api.sent[1].requestId, 'q' * 43);
        expect(api.logouts, [_refresh2]);
        expect(disk, isEmpty);
      },
    );

    test(
      'a pending renewal refused otherwise than 401 ends the token it holds',
      () async {
        storeRenewable(
          _pair(_access1, _refresh1, now),
          pending: PendingSessionRequest(
            upgrade: false,
            token: _refresh1,
            requestId: 'q' * 43,
          ),
        );
        api.answers.add(_answer(400, 'invalid_request'));
        await renewal().signOut();
        expect(api.logouts, [_refresh1]);
        expect(disk, isEmpty);
      },
    );

    test('a classic token already retired needs nothing more', () async {
      disk['access_token'] = _classic;
      api.answers.add(_answer(401, 'unauthorized'));
      await renewal().signOut();
      expect(api.logouts, isEmpty);
      expect(disk, isEmpty);
    });

    test(
      'a token of another form is removed locally and sent nowhere',
      () async {
        disk['access_token'] = 'legacy-token-of-another-form';
        await renewal().signOut();
        expect(api.logouts, isEmpty);
        expect(api.sent, isEmpty);
        expect(disk, isEmpty);
      },
    );

    test(
      'an unreadable revocation record is dropped without being repeated',
      () async {
        disk[SessionRevocationStore.key] = '{"version":1,"entries":[{}]}';
        await renewal().replayRevocations();
        expect(api.logouts, isEmpty);
        expect(api.sent, isEmpty);
        expect(disk, isEmpty);
      },
    );

    group('AUDIT151-49 sign-outs still to confirm that', () {
      const key = SessionRevocationStore.key;

      // Another sign-out waits in a record which cannot be read just then.
      Future<SessionRenewal> signedOutMeanwhile(String code) async {
        await const SessionRevocationStore().write([
          PendingRevocation.refresh(_refresh1),
        ]);
        storeRenewable(
          _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
        );
        api.logoutFailure = const SocketException('Synthetic offline');
        unreadable = key;
        unreadableCode = code;
        final sessions = renewal();
        await sessions.signOut();
        expect(await SecureStore().token(), isNull);
        expect(api.logouts, [_refresh2]);
        return sessions;
      }

      Future<List<String>> kept() async => [
        for (final entry in await const SessionRevocationStore().read())
          entry.token,
      ];

      for (final code in ['storage_access_denied', 'storage_io_error']) {
        test('cannot be read for a moment are kept ($code)', () async {
          final sessions = await signedOutMeanwhile(code);
          unreadable = null;
          expect(await kept(), [_refresh1]);
          // Readable again: both are stored together, then sent.
          await sessions.replayRevocations(force: true);
          expect(await kept(), [_refresh1, _refresh2]);
          expect(api.logouts, [_refresh2, _refresh1, _refresh2]);
          api.logoutFailure = null;
          await renewal().replayRevocations();
          expect(api.logouts.skip(3), [_refresh1, _refresh2]);
          expect(disk, isEmpty);
        });
      }

      for (final code in ['storage_corrupt', 'storage_decryption_failed']) {
        test('can never be read again give way ($code)', () async {
          await signedOutMeanwhile(code);
          unreadable = null;
          expect(await kept(), [_refresh2]);
        });
      }

      test('are confirmed while unreadable are not kept in memory', () async {
        final sessions = await signedOutMeanwhile('storage_access_denied');
        api.logoutFailure = null;
        await sessions.replayRevocations(force: true);
        expect(api.logouts, [_refresh2, _refresh2]);
        unreadable = null;
        await sessions.replayRevocations(force: true);
        expect(api.logouts.skip(2), [_refresh1]);
        expect(disk, isEmpty);
      });
    });

    test('the queue is not held past the retry budget', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      // Waiting 11 s inline would hold every queued caller past the
      // budget: the request waits for a later use instead.
      api.answers.add(_answer(429, 'rate_limited', retryAfter: 11));
      expect(await renewal().accessToken(), _access1);
      expect(api.sent, hasLength(1));
      expect(waits, isEmpty);
    });

    test('waits for a renewal in flight and uses its result', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      final answered = Completer<Object>();
      api.answers.add(answered.future);
      final sessions = renewal();
      final renewing = sessions.accessToken();
      await pumpEventQueue();
      final signingOut = sessions.signOut();
      await pumpEventQueue();
      expect(api.logouts, isEmpty);
      answered.complete(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      await renewing;
      await signingOut;
      expect(api.logouts, [_refresh2]);
      expect(disk, isEmpty);
    });
  });

  test(
    'the API client sends the contract and keeps secrets out of traces',
    () async {
      // The test binding answers every HttpClient request with 400; this
      // client talks to the loopback server below.
      final overrides = HttpOverrides.current;
      HttpOverrides.global = null;
      addTearDown(() => HttpOverrides.global = overrides);
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final client = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      );
      final seen =
          <({String path, String? bearer, String body, HttpHeaders headers})>[];
      var refreshAnswers = 0;
      server.listen((request) async {
        final body = await utf8.decoder.bind(request).join();
        final bearer = request.headers.value(HttpHeaders.authorizationHeader);
        seen.add((
          path: request.uri.path,
          bearer: bearer,
          body: body,
          headers: request.headers,
        ));
        final response = request.response
          ..headers.set(HttpHeaders.cacheControlHeader, 'no-store');
        switch (request.uri.path) {
          case '/v1/me' when bearer == 'Bearer $_access2':
            response.write(jsonEncode({'user_id': 'synthetic-user'}));
          case '/v1/me':
            response.statusCode = 401;
            response.write(jsonEncode({'error': 'unauthorized'}));
          case '/v1/auth/session/refresh' when refreshAnswers++ == 0:
            response.statusCode = 429;
            response.headers.set(HttpHeaders.retryAfterHeader, '2');
            response.write(jsonEncode({'error': 'rate_limited'}));
          case '/v1/auth/session/refresh':
            response.write(
              jsonEncode(
                _pair(
                  _access2,
                  _refresh2,
                  now.add(const Duration(hours: 1)),
                ).toJson(),
              ),
            );
          case '/v1/auth/logout':
            response.statusCode = 204;
        }
        await response.close();
      });
      addTearDown(() async {
        client.close();
        await server.close(force: true);
      });
      storeRenewable(
        _pair(_access1, _refresh1, now.subtract(const Duration(seconds: 1))),
      );
      final sessions = renewal(using: client);
      client.retryTokenAfterUnauthorized = sessions.retryToken;
      final firstLine = DiagnosticLog.recentLines.length;

      expect((await client.me(_access1)).userId, 'synthetic-user');
      await sessions.signOut();

      expect(seen.map((request) => request.path), [
        '/v1/me',
        '/v1/auth/session/refresh',
        '/v1/auth/session/refresh',
        '/v1/me',
        '/v1/auth/logout',
      ]);
      final requestId =
          (jsonDecode(seen[1].body) as Map)['request_id'] as String;
      expect(requestId, matches(_requestId));
      expect(seen[1].bearer, 'Bearer $_refresh1');
      expect(seen[2].bearer, 'Bearer $_refresh1');
      expect(jsonDecode(seen[2].body), {'request_id': requestId});
      expect(waits, [const Duration(seconds: 2)]);
      expect(seen[3].bearer, 'Bearer $_access2');
      expect(seen[4].bearer, 'Bearer $_refresh2');
      expect(seen[4].body, isEmpty);
      seen[4].headers.forEach(
        (name, _) => expect(name, isNot(contains('context'))),
      );
      expect(disk, isEmpty);

      final trace = DiagnosticLog.recentLines.skip(firstLine).join('\n');
      expect(trace, contains('area=api_request'));
      for (final secret in [
        _access1,
        _access2,
        _refresh1,
        _refresh2,
        requestId,
        'r' * 43,
      ]) {
        expect(trace, isNot(contains(secret)));
      }
    },
  );

  for (final status in [200, 302, 401, 403, 404]) {
    test('AUDIT8516-516 the page of a filter, sent with $status, does not end '
        'a sign-out', () async {
      final overrides = HttpOverrides.current;
      HttpOverrides.global = null;
      addTearDown(() => HttpOverrides.global = overrides);
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final client = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      );
      addTearDown(() async {
        client.close();
        await server.close(force: true);
      });
      var filtered = true;
      final ended = <String?>[];
      server.listen((request) async {
        await request.drain<void>();
        final response = request.response;
        if (filtered) {
          response
            ..statusCode = status
            ..headers.contentType = ContentType.html
            ..write('<!doctype html><title>Blocked</title>');
        } else {
          ended.add(request.headers.value(HttpHeaders.authorizationHeader));
          response.statusCode = 204;
        }
        await response.close();
      });
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      await renewal(using: client).signOut();
      expect(await SecureStore().token(), isNull);
      filtered = false;
      await renewal(using: client).replayRevocations();
      expect(ended, ['Bearer $_refresh1']);
      expect(disk, isEmpty);
    });

    for (final leaves in [false, true]) {
      test('AUDIT8516-523 nor, met at startup, one asked for '
          '${leaves ? 'behind' : 'after'} that filter, sent with $status',
          () async {
        final overrides = HttpOverrides.current;
        HttpOverrides.global = null;
        addTearDown(() => HttpOverrides.global = overrides);
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        final client = ApiClient(
          baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        );
        addTearDown(() async {
          client.close();
          await server.close(force: true);
        });
        var filtered = true;
        final answered = <String?>[];
        server.listen((request) async {
          await request.drain<void>();
          final response = request.response;
          if (filtered) {
            response
              ..statusCode = status
              ..headers.contentType = ContentType.html
              ..write('<!doctype html><title>Blocked</title>');
          } else {
            answered.add(
              '${request.uri.path} '
              '${request.headers.value(HttpHeaders.authorizationHeader)}',
            );
            if (request.uri.path == '/v1/auth/session/upgrade') {
              response.write(
                jsonEncode(
                  _pair(
                    _access1,
                    _refresh1,
                    now.add(const Duration(hours: 1)),
                  ).toJson(),
                ),
              );
            } else {
              response.statusCode = 204;
            }
          }
          await response.close();
        });
        // Not converted yet, as a former version left it.
        disk['access_token'] = _classic;
        final sessions = renewal(using: client);
        expect(await sessions.current(_classic, upgrade: true), _classic);
        if (!leaves) filtered = false;
        await sessions.signOut();
        expect(await SecureStore().token(), isNull);
        if (leaves) {
          expect(disk.keys, [SessionRevocationStore.key]);
          filtered = false;
          await renewal(using: client).replayRevocations();
        }
        expect(answered, [
          '/v1/auth/session/upgrade Bearer $_classic',
          '/v1/auth/logout Bearer $_refresh1',
        ]);
        expect(disk, isEmpty);
      });
    }
  }

  group('controller', () {
    late _ControllerApi controllerApi;
    late _ControllerStore store;
    late _WireGuard wireguard;

    AppController make() {
      final app = AppController(
        api: controllerApi,
        store: store,
        wireguard: wireguard,
        openVpn: f.ProbeOpenVpn(),
        window: f.ProbeWindow(),
        updates: _NoUpdates(),
        now: () => now,
      );
      addTearDown(app.dispose);
      return app;
    }

    setUp(() {
      controllerApi = _ControllerApi()..disk = disk;
      store = _ControllerStore();
      wireguard = _WireGuard();
    });

    test('AUDIT8516-161 a store that cannot be written is not taken for an '
        'unavailable service', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, (call) async {
            if (call.method == 'read') {
              return disk[(call.arguments as Map)['key']];
            }
            throw PlatformException(code: 'storage_error');
          });
      // The expired access cannot be renewed: the server refuses it.
      controllerApi.meFailure = _answer(401, 'unauthorized');
      final app = make();
      await app.initialize();
      expect(controllerApi.sent, isEmpty);
      expect(app.savedSessionVerificationPending, isTrue);
      expect(
        app.savedSessionVerificationErrorMessage,
        'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.',
      );
      expect(stored()!.tokens!.accessToken, _access1);
    });

    test('AUDIT8516-164 a renewal refused without ending the session leaves a '
        'way to sign in', () async {
      storeRenewable(_pair(_access1, _refresh1, now));
      controllerApi
        ..meFailure = _answer(401, 'unauthorized')
        ..answers.add(_answer(403, 'account_suspended', retryAfter: 120));
      final app = make();
      await app.initialize();
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.savedSessionOffersSignIn, isFalse);
      for (var retry = 0; retry < 3; retry++) {
        await app.retrySavedSessionVerification();
      }
      expect(app.savedSessionVerificationPending, isTrue);
      expect(app.savedSessionOffersSignIn, isTrue);
      expect(controllerApi.sent, hasLength(1));
      // Nothing is given up: the same request can still be sent again.
      expect(stored()!.pending!.token, _refresh1);
    });

    group('AUDIT8516-162 a sign-in that does not go through', () {
      final opened = _pair(_access1, _refresh1, DateTime.utc(2099));

      Future<bool> signIn(AppController app) =>
          app.signIn(email: 'synthetic@example.invalid', password: 'x');

      test('ends the session the server opened', () async {
        controllerApi
          ..meFailure = _answer(503, 'server_error')
          ..answers.add(opened);
        final app = make()..isInitialized = true;
        expect(await signIn(app), isFalse);
        expect(app.errorMessage, isNotNull);
        await pumpEventQueue();
        expect(controllerApi.sent.single.token, _classic);
        expect(controllerApi.sent.single.upgrade, isTrue);
        expect(controllerApi.logouts, [_refresh1]);
        expect(disk, isEmpty);
      });

      test('keeps that request until the server answers it', () async {
        controllerApi
          ..meFailure = _answer(503, 'server_error')
          ..answers.add(const SocketException('Synthetic offline'));
        final app = make()..isInitialized = true;
        expect(await signIn(app), isFalse);
        await pumpEventQueue();
        expect(disk.keys, [SessionRevocationStore.key]);
        final requestId = controllerApi.sent.single.requestId;
        // The next launch sends the same request again.
        controllerApi.answers.add(opened);
        await renewal(using: controllerApi).replayRevocations();
        expect(controllerApi.sent.last.requestId, requestId);
        expect(controllerApi.logouts, [_refresh1]);
        expect(disk, isEmpty);
      });

      test('never ends a session that is in use', () async {
        controllerApi.answers.add(opened);
        final app = make()..isInitialized = true;
        expect(await signIn(app), isTrue);
        await pumpEventQueue();
        expect(controllerApi.sent, hasLength(1));
        expect(controllerApi.logouts, isEmpty);
        expect(stored()!.tokens!.accessToken, _access1);
      });

      test('waits for the choice of a new identity', () async {
        wireguard.identityFailure = 'key_unavailable';
        final app = make()..isInitialized = true;
        expect(await signIn(app), isFalse);
        expect(app.canSignInWithNewIdentity, isTrue);
        await pumpEventQueue();
        expect(controllerApi.sent, isEmpty);

        controllerApi.answers.add(opened);
        app.abandonSignInWithNewIdentity();
        expect(app.canSignInWithNewIdentity, isFalse);
        await pumpEventQueue();
        expect(controllerApi.sent.single.token, _classic);
        expect(controllerApi.logouts, [_refresh1]);
      });
    });

    test(
      'startup converts the saved classic session before checking it',
      () async {
        disk['access_token'] = _classic;
        controllerApi.answers.add(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        final firstLine = DiagnosticLog.recentLines.length;
        final app = make();
        await app.initialize();
        expect(controllerApi.sent.single.upgrade, isTrue);
        expect(controllerApi.sent.single.token, _classic);
        expect(controllerApi.meTokens, [_access1]);
        expect(app.profile, same(f.account));
        expect(stored()!.tokens!.accessToken, _access1);
        final trace = DiagnosticLog.recentLines.skip(firstLine).join('\n');
        for (final secret in [
          _classic,
          _access1,
          _refresh1,
          controllerApi.sent.single.requestId,
        ]) {
          expect(trace, isNot(contains(secret)));
        }
      },
    );

    test('sign-in converts the new session once it is complete', () async {
      controllerApi.answers.add(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      final app = make()..isInitialized = true;
      expect(
        await app.signIn(email: 'synthetic@example.invalid', password: 'x'),
        isTrue,
      );
      // The sign-in itself used the classic session it stored.
      expect(controllerApi.meTokens, [_classic]);
      await pumpEventQueue();
      expect(controllerApi.sent.single.token, _classic);
      expect(stored()!.tokens!.accessToken, _access1);
    });

    test('an account call and the foreground renew a due session', () async {
      storeRenewable(
        _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
      );
      final app = make()
        ..profile = f.account
        ..isInitialized = true;
      app.renewSessionIfDue();
      await pumpEventQueue();
      expect(controllerApi.sent, isEmpty);

      now = now.add(const Duration(minutes: 56));
      controllerApi.answers.add(
        _pair(_access2, _refresh2, now.add(const Duration(hours: 1))),
      );
      app.renewSessionIfDue();
      await pumpEventQueue();
      expect(controllerApi.sent.single.token, _refresh1);
      expect(stored()!.tokens!.accessToken, _access2);
      // The API client asks the same place after a 401.
      expect(
        await controllerApi.retryTokenAfterUnauthorized!(_access1),
        _access2,
      );
    });

    test(
      'sign-out ends the renewable session even when the server fails',
      () async {
        storeRenewable(
          _pair(_access1, _refresh1, now.add(const Duration(hours: 1))),
        );
        controllerApi.logoutFailure = _answer(503, 'server_error');
        final app = make()
          ..profile = f.account
          ..isInitialized = true;
        await app.signOut();
        expect(controllerApi.logouts, [_refresh1]);
        expect(app.profile, isNull);
        expect(app.errorMessage, isNull);
        expect(disk.containsKey(_record), isFalse);
        expect(disk.containsKey('access_token'), isFalse);
      },
    );
  });
}
