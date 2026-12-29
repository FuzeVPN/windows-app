// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';

import 'api_client.dart';
import 'models.dart';
import 'secure_store.dart';
import 'timed_pause.dart';

enum _Answer { renewed, refused, upgradeConflict, upgradeUnknown, unavailable }

typedef _Outcome = ({String? token, Object? failure});

/// A sign-out the server has not confirmed yet: the request that ends the
/// session, sent again until the server answers it.
class PendingRevocation {
  /// Ends a renewable session with its refresh token.
  const PendingRevocation.refresh(this.token)
    : requestId = null,
      renewsFirst = false;

  /// Ends a classic session: the API has no route that ends one, so it is
  /// converted (which retires the classic token) and the session that the
  /// conversion returns is ended at once. [requestId] is the conversion's,
  /// stored before it is first sent: only that same request may be
  /// presented again, as for any session request.
  const PendingRevocation.classic(this.token, String this.requestId)
    : renewsFirst = false;

  /// Ends a renewable session whose renewal was stored but never answered:
  /// the server may have committed it, which retires [token]. That same
  /// renewal ([requestId]) is presented again to learn the current refresh
  /// token, which is then ended. A renewal the server refuses otherwise than
  /// with 401 leaves [token] current: it is ended directly.
  const PendingRevocation.renewal(this.token, String this.requestId)
    : renewsFirst = true;

  final String token;
  final String? requestId;

  /// The pending renewal is presented again before the logout.
  final bool renewsFirst;

  /// The classic token is converted before the logout.
  bool get convertsFirst => requestId != null && !renewsFirst;

  Map<String, String> toJson() => {
    'kind': renewsFirst
        ? 'renewal'
        : convertsFirst
        ? 'classic'
        : 'refresh',
    'token': token,
    if (requestId case final id?) 'request_id': id,
  };

  static PendingRevocation? tryParse(Object? value) {
    if (value is! Map) return null;
    final token = value['token'];
    if (token is! String ||
        RegExp(r'^[\x21-\x7e]{1,8192}$').stringMatch(token) != token) {
      return null;
    }
    switch (value['kind']) {
      case 'refresh':
        return PendingRevocation.refresh(token);
      case 'classic':
        final requestId = value['request_id'];
        if (!SessionRenewal.isApiToken(token) ||
            requestId is! String ||
            !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(requestId)) {
          return null;
        }
        return PendingRevocation.classic(token, requestId);
      case 'renewal':
        final requestId = value['request_id'];
        if (requestId is! String ||
            !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(requestId)) {
          return null;
        }
        return PendingRevocation.renewal(token, requestId);
    }
    return null;
  }
}

/// Where unconfirmed sign-outs wait, protected like the session itself
/// (the same DPAPI-backed native store, its own record).
class SessionRevocationStore {
  const SessionRevocationStore();

  static const _channel = MethodChannel('com.fuzevpn/windows_secure_store');
  static const key = 'pending_session_revocations';

  /// An unreadable record holds nothing that could still be sent safely.
  Future<List<PendingRevocation>> read() async {
    final value = await _channel.invokeMethod<String>('read', {'key': key});
    if (value == null) return const [];
    var entries = const <PendingRevocation>[];
    var valid = false;
    try {
      final json = jsonDecode(value);
      if (json is Map && json['version'] == 1 && json['entries'] is List) {
        final stored = json['entries'] as List;
        entries = stored
            .map(PendingRevocation.tryParse)
            .whereType<PendingRevocation>()
            .toList(growable: false);
        valid = entries.length == stored.length;
      }
    } on FormatException {
      // Falls through: never repeats the stored value.
    }
    // An unreadable part is dropped at once: the readable entries are kept.
    if (!valid) await write(entries);
    return entries;
  }

  Future<void> write(List<PendingRevocation> entries) => entries.isEmpty
      ? _channel.invokeMethod<void>('delete', {'key': key})
      : _channel.invokeMethod<void>('write', {
          'key': key,
          'value': jsonEncode({
            'version': 1,
            'entries': [for (final entry in entries) entry.toJson()],
          }),
        });
}

/// Converts, renews and ends the account session as the API's session
/// renewal contract describes.
///
/// Every operation and every replacement or removal of the stored session
/// runs in one queue, so none of them overlap. A request is stored with its
/// route, presented token and request ID before it is sent and, until it is
/// answered, only that same request is sent again. A refresh token that a
/// rotation may have retired is therefore never presented with a new request
/// ID, which the server would treat as a replay and revoke the session.
class SessionRenewal {
  SessionRenewal({
    required this._api,
    required this._store,
    DateTime Function()? now,
    ElapsedTime? elapsed,
    Future<void> Function(Duration delay)? wait,
    Random? random,
    this._revocations = const SessionRevocationStore(),
  }) : _now = now ?? DateTime.now,
       _elapsed = elapsed ?? (now == null ? elapsedTime() : elapsedTimeOf(now)),
       _wait = wait ?? Future<void>.delayed,
       _random = random ?? Random.secure();

  /// Access that expires within this margin is renewed before it is used.
  static const renewalMargin = Duration(minutes: 5);
  // Waits between the attempts of one operation when the server gave no
  // Retry-After. After the last attempt, or before a longer Retry-After, the
  // request stays stored and is sent again by a later use after that time.
  static const _retryDelays = [Duration(seconds: 1), Duration(seconds: 3)];
  static const _retryPause = Duration(seconds: 10);
  static const _longestWait = Duration(seconds: 30);
  // Every caller waits behind the operation in the queue: a new attempt
  // starts only while the time spent and the wait before it stay within
  // this budget. With the client's own request timeout, one operation then
  // holds the queue for about 30 s at most, never minutes.
  static const _retryBudget = Duration(seconds: 10);
  // How long a sign-out waits for the server's confirmation; the revocation
  // is then sent again later.
  static const signOutRevocationWait = Duration(seconds: 10);
  // Unconfirmed revocations are sent again at most this often, from the
  // next sign-in or authenticated call.
  static const revocationRetryPause = Duration(minutes: 5);
  static const _maxPendingRevocations = 8;
  // Far more than the calls that can wait for their answer at once.
  static const _maxRetiredTokens = 16;

  final ApiClient _api;
  final SecureStore _store;
  final DateTime Function() _now;
  final ElapsedTime _elapsed;
  final Future<void> Function(Duration) _wait;
  final Random _random;
  final SessionRevocationStore _revocations;
  // Serialize the local record independently of the network. A slow replay
  // must not delay recording another sign-out before clearing its session.
  Future<void> _revocationQueue = Future.value();
  Future<void> _revocationSends = Future.value();
  void Function()? _releaseRotationWait;
  // The request sent last, and its answer: null when it failed.
  (String requestId, Future<SessionTokens?> answer)? _rotation;
  int _pendingSignOuts = 0;
  TimedPause? _revocationPause;
  // Entries the native store refused to keep: still sent again in this run.
  // They wait here as well while its record cannot be read: writing it then
  // would erase the ones it holds.
  final _unstoredRevocations = <PendingRevocation>[];
  bool _revocationsReadable = true;

  Future<void> _queue = Future.value();
  int _running = 0;
  Future<_Outcome>? _settling;
  // Changes when the stored session is replaced or ended: retries stop.
  int _generation = 0;
  // The upgrade route is unknown: classic sessions stay as they are until
  // the next sign-in.
  bool _upgradeClosed = false;
  // A presented token the server refused in this run.
  String? _refused;
  // The access tokens the last rotations replaced, oldest first. Requests
  // still carrying one are answered 401 and are retried once with the new one.
  // A clock running ahead can replace several while a request is in flight.
  final _retired = <String>{};
  // The access just obtained is used until then, even when a clock running
  // ahead already calls it due: each renewal retires the token of the requests
  // in flight, and a request is retried only once. One that did expire is
  // renewed when the server answers 401.
  TimedPause? _fresh;
  TimedPause? _retry;
  // The API asked for that pause: only its end allows another request.
  bool _retryAsked = false;
  // Counts the calls of [retryNow]: one made while a request is under way,
  // which may have left without a network, allows the next one as well.
  int _retriesNow = 0;
  Object? _failure;

  /// The API gives every access token as 43 base64url characters (32 bytes)
  /// and its upgrade route refuses any other bearer. A stored token of
  /// another form is a classic session this client neither converts nor
  /// renews.
  static bool isApiToken(String value) =>
      RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(value);

  /// The access token for an authenticated call, renewed first when it
  /// expires within [renewalMargin]. Null when no session is stored.
  Future<String?> accessToken() => _store.token().then<String?>((token) {
    // An authenticated call means the API may be reachable again: a
    // sign-out it never confirmed is sent again, without delaying the call.
    if (token != null) unawaited(replayRevocations());
    // A classic token of another form is handed out as stored, without
    // delaying the caller.
    if (token == null || !isApiToken(token)) return token;
    return current(token);
  });

  /// [token], as just read from storage, once a pending request has been
  /// answered, the access renewed when due and, with [upgrade], a classic
  /// session converted. A temporary failure keeps the token in use.
  Future<String> current(String token, {bool upgrade = false}) async {
    if (!isApiToken(token)) return token;
    return (await _settle(upgrade: upgrade)).token ?? token;
  }

  /// After an account route answered [rejected] with 401: the token for a
  /// single retry when the stored session was renewed meanwhile, or when its
  /// access had expired and renewing it succeeded. A temporary renewal
  /// failure is thrown instead of the 401, so the local session is kept.
  /// Null leaves the 401 to the caller's usual handling.
  Future<String?> retryToken(String rejected) async {
    if (!isApiToken(rejected)) return null;
    if (!_retired.contains(rejected) && rejected != await _store.token()) {
      return null;
    }
    // The server refused this access: it is renewed without waiting for the
    // local clock, which may run behind the server's, to call it due.
    final outcome = await _serial(
      () => _run(upgrade: false, expired: rejected),
    );
    // A failure first: a token restored by the request may itself have
    // expired, and presenting it would end the session.
    if (outcome.failure case final failure?) throw failure;
    final token = outcome.token;
    return token != null && token != rejected ? token : null;
  }

  /// Stores a new classic session (sign-in). One it replaces is ended on the
  /// server, like that of a sign-out: only an answer that was not the API's
  /// may have refused it to this PC.
  Future<void> save(String token) {
    var replaced = false;
    return _replace(() async {
      PendingRevocation? former;
      try {
        former = await _revocationForStoredSession();
      } catch (_) {
        // Unreadable: nothing is left to end it with.
      }
      _upgradeClosed = false;
      await _store.saveToken(token);
      if (former == null || former.token == token) return;
      await _enqueueRevocation(former);
      replaced = true;
    }).whenComplete(
      // The network answered a sign-in: a previous sign-out that the
      // server never confirmed is sent again, in the background.
      () => unawaited(replayRevocations(force: replaced)),
    );
  }

  /// Removes the stored session (expired or refused).
  Future<void> clear() => _replace(_store.clearToken);

  /// Removes the stored session, then ends it on the server once the VPN
  /// has [stopped]. The removal waits for nothing else: a window closed
  /// meanwhile would open the account again. A renewable session is ended
  /// with its refresh token; a classic one is converted and the resulting
  /// session ended (see [PendingRevocation.classic]). The revocation is
  /// stored before the session is removed; one the server has not confirmed
  /// within [signOutRevocationWait] (unreachable, timeout, 429, 5xx, answered
  /// by something else than the API) stays stored and is sent again by a later
  /// sign-in or authenticated call, or by [replayRevocations] at startup.
  Future<void> signOut({Future<void>? stopped}) {
    _pendingSignOuts++;
    final deadline = Completer<void>();
    final timer = Timer(signOutRevocationWait, deadline.complete);
    // The request ID of a renewal under way is already durable: its answer
    // can no longer restore the session, only tell which one to end.
    final rotation = _rotation;
    _releaseRotationWait?.call();

    Future<void> confirm(PendingRevocation revocation) async {
      await stopped;
      final renewed = rotation != null && rotation.$1 == revocation.requestId
          ? await rotation.$2
          : null;
      if (deadline.isCompleted) return;
      if (renewed != null) {
        await _enqueueRevocation(
          PendingRevocation.refresh(renewed.refreshToken),
          instead: revocation,
        );
      }
      _revocationPause = TimedPause(revocationRetryPause, _elapsed);
      await _sendRevocations();
    }

    return _replace(() async {
      PendingRevocation? revocation;
      try {
        revocation = await _revocationForStoredSession();
        if (revocation != null) await _enqueueRevocation(revocation);
      } catch (_) {
        // The local session ends now whatever happens on the server.
      }
      try {
        await _store.clearToken();
      } finally {
        if (revocation != null) {
          await Future.any([
            confirm(revocation).catchError((Object _) {}),
            deadline.future,
          ]);
        }
      }
    }).whenComplete(() {
      timer.cancel();
      _pendingSignOuts--;
    });
  }

  /// Ends a session the server opened for a sign-in that did not go through:
  /// nothing else keeps [token]. Stored before it is sent, like a sign-out
  /// (see [_revocationForStoredSession] for what the API cannot end).
  Future<void> abandon(String token) async {
    if (!isApiToken(token) || _upgradeClosed) return;
    await _enqueueRevocation(PendingRevocation.classic(token, _requestId()));
    await replayRevocations(force: true);
  }

  /// Sends again the sign-outs the server has not confirmed. At most once
  /// per [revocationRetryPause] unless [force]; never throws.
  Future<void> replayRevocations({bool force = false}) {
    if (!force && (_revocationPause?.isActive ?? false)) {
      return Future<void>.value();
    }
    _revocationPause = TimedPause(revocationRetryPause, _elapsed);
    return _sendRevocations().catchError((Object _) {});
  }

  Future<PendingRevocation?> _revocationForStoredSession() async {
    final token = await _store.token();
    // A token of another form: the session contract offers no request that
    // ends it, and a token is never sent to a route that does not expect
    // it. It is removed locally. (Only an API-form token can belong to a
    // renewable session, as in [accessToken].)
    if (token == null || !isApiToken(token)) return null;
    final session = await _store.renewableSession();
    if (session != null) {
      final pending = session.pending;
      if (pending == null) {
        return PendingRevocation.refresh(session.tokens!.refreshToken);
      }
      // A request is pending and the server may have committed it, which
      // retires the token it presents: the same request is replayed to
      // learn the session that is current, which is then ended.
      return pending.upgrade
          ? PendingRevocation.classic(pending.token, pending.requestId)
          : PendingRevocation.renewal(pending.token, pending.requestId);
    }
    // A classic session is converted, then ended; a server without the
    // conversion route leaves no request that can end it.
    if (_upgradeClosed) return null;
    return PendingRevocation.classic(token, _requestId());
  }

  Future<T> _serialRevocations<T>(Future<T> Function() operation) {
    final result = _revocationQueue.then((_) => operation());
    _revocationQueue = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  Future<List<PendingRevocation>> _readRevocations() async {
    var stored = const <PendingRevocation>[];
    try {
      stored = await _revocations.read();
      _revocationsReadable = true;
    } catch (error) {
      // Only this run's entries remain. A damaged record, or one Windows can
      // no longer decrypt, gives way to them; any other may be read later.
      _revocationsReadable =
          error is PlatformException &&
          (error.code == 'storage_corrupt' ||
              error.code == 'storage_decryption_failed');
    }
    final entries = <PendingRevocation>[];
    for (final entry in [...stored, ..._unstoredRevocations]) {
      if (!entries.any((known) => known.token == entry.token)) {
        entries.add(entry);
      }
    }
    return entries;
  }

  Future<void> _writeRevocations(List<PendingRevocation> entries) async {
    final kept = entries.length > _maxPendingRevocations
        ? entries.sublist(entries.length - _maxPendingRevocations)
        : entries;
    if (_revocationsReadable) {
      try {
        await _revocations.write(kept);
        _unstoredRevocations.clear();
        return;
      } catch (_) {
        // Kept in memory instead: sent again in this run only.
      }
    }
    _unstoredRevocations
      ..clear()
      ..addAll(kept);
  }

  // Stored before it is first sent: a lost answer is recovered by sending
  // the same request again.
  Future<void> _enqueueRevocation(
    PendingRevocation entry, {
    PendingRevocation? instead,
  }) => _serialRevocations(() async {
    final entries = await _readRevocations()
      ..removeWhere(
        (known) => known.token == entry.token || known.token == instead?.token,
      )
      ..add(entry);
    await _writeRevocations(entries);
  });

  Future<void> _sendRevocations() {
    final sending = _revocationSends.then((_) async {
      final entries = await _serialRevocations(() async {
        final entries = await _readRevocations();
        if (_unstoredRevocations.isNotEmpty) await _writeRevocations(entries);
        return entries;
      });
      for (final entry in entries) {
        final next = await _revoke(entry);
        // Other sign-outs can be stored during the network call. Apply
        // only this answer to the corresponding request in the latest list.
        await _serialRevocations(() async {
          final latest = await _readRevocations();
          final index = latest.indexWhere(
            (item) =>
                item.token == entry.token &&
                item.requestId == entry.requestId &&
                item.renewsFirst == entry.renewsFirst,
          );
          if (index < 0) return;
          if (next == null) {
            latest.removeAt(index);
          } else {
            latest[index] = next;
          }
          await _writeRevocations(latest);
        });
      }
    });
    _revocationSends = sending.catchError((Object _) {});
    return sending;
  }

  /// Null once the server ended the session, or can never be asked to;
  /// otherwise the request to send again.
  Future<PendingRevocation?> _revoke(PendingRevocation entry) async {
    var refreshToken = entry.token;
    if (entry.convertsFirst || entry.renewsFirst) {
      try {
        refreshToken = (await _api.rotateSession(
          upgrade: entry.convertsFirst,
          token: entry.token,
          requestId: entry.requestId!,
        )).refreshToken;
      } on ApiException catch (error) {
        if (!_isRefusal(error)) return entry;
        if (entry.convertsFirst) {
          if (error.observedHttpStatus == HttpStatus.notFound) {
            // The server has no conversion route: no request of its contract
            // can end the classic token, and its logout route expects a
            // refresh token, never a classic one. Nothing is left to send.
            _upgradeClosed = true;
          }
          // 401: the token no longer opens a session. 409
          // session_upgrade_conflict: it was converted elsewhere and is
          // retired. Other refusals do not change on a new attempt.
          return null;
        }
        // 401: the presented token no longer opens a session, so a rotation
        // it committed would have been answered; nothing is left to end.
        if (error.observedHttpStatus == HttpStatus.unauthorized) return null;
        // Refused for another reason: the renewal was never committed and
        // the token it presents is still the current one.
      } catch (_) {
        return entry;
      }
    }
    final ended = PendingRevocation.refresh(refreshToken);
    try {
      await _api.logout(refreshToken);
      return null;
    } on ApiException catch (error) {
      // 401: the session is already ended or unknown.
      return _isRefusal(error) ? null : ended;
    } catch (_) {
      return ended;
    }
  }

  /// The request may succeed later: the server or the network failed, or
  /// the server asked to come back.
  static bool isTemporary(ApiException error) {
    final status = error.observedHttpStatus;
    if (status == null) return true;
    if (status == HttpStatus.conflict) {
      return error.errorCode == 'session_transition';
    }
    return status == HttpStatus.requestTimeout ||
        status == HttpStatus.tooManyRequests ||
        status >= 500;
  }

  /// The API itself refuses for good.
  static bool _isRefusal(ApiException error) =>
      !error.isForeign &&
      !isTemporary(error) &&
      (error.observedHttpStatus != HttpStatus.unauthorized ||
          error.isUnauthorized);

  /// The network is back, or the person asks for a connection: a renewal that
  /// just failed is sent again by its next use, without the usual pause. The
  /// API may have asked for one: it is respected.
  void retryNow() {
    _retriesNow++;
    if (!_retryAsked) _retry = null;
  }

  /// Stops retrying (the controller is disposed).
  void close() => _generation++;

  Future<void> _replace(Future<void> Function() change) {
    _generation++;
    return _serial(() {
      _refused = null;
      _retired.clear();
      _fresh = null;
      _retry = null;
      _failure = null;
      return change();
    });
  }

  // Runs at once when nothing else runs, else after everything queued.
  Future<T> _serial<T>(Future<T> Function() operation) {
    Future<T> run() async {
      try {
        return await operation();
      } finally {
        _running--;
      }
    }

    final result = _running++ == 0 ? run() : _queue.then((_) => run());
    _queue = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  // Concurrent callers share one operation. A conversion is queued on its own.
  Future<_Outcome> _settle({required bool upgrade}) {
    if (upgrade) return _serial(() => _run(upgrade: true));
    return _settling ??= _serial(() => _run(upgrade: false))
        .whenComplete(() => _settling = null);
  }

  /// [expired]: an access token the server refused, renewed even when the
  /// local clock does not call it due, if it is still the stored one.
  Future<_Outcome> _run({required bool upgrade, String? expired}) async {
    // A caller queued before sign-out may start after its deadline. It must
    // not start a second renewal while sign-out is waiting to clear storage.
    if (_pendingSignOuts > 0) return (token: null, failure: null);
    final generation = _generation;
    var session = await _store.renewableSession();
    final classic = session == null ? await _store.token() : null;
    Object? failure;
    // A pending request found in storage may restore an access that has
    // expired since: then, and only then, one new request follows at once.
    // A fresh request is never followed by another, so that a clock running
    // ahead cannot rotate twice and retire tokens still in use.
    final rotations = session?.pending != null ? 2 : 1;
    for (
      var rotation = 0;
      rotation < rotations && generation == _generation;
      rotation++
    ) {
      final tokens = session?.tokens;
      var pending = session?.pending;
      // One found in storage may bring back an access of long ago.
      final replayed = pending != null;
      if (pending == null) {
        pending = _requestDue(
          tokens,
          classic,
          upgrade: upgrade,
          expired: rotation == 0 ? expired : null,
        );
        if (pending == null) break;
        final next = RenewableSession(tokens: tokens, pending: pending);
        // Stored before it is sent: the server may commit it and its answer
        // be lost, and only this same request can then recover the result.
        // Unstored, it is not sent, and the session in use stays as it is.
        try {
          await _store.saveRenewableSession(next);
        } catch (error) {
          failure = error;
          break;
        }
        session = next;
      } else if (pending.token == _refused) {
        break;
      }
      final (answer, renewed) = await _send(pending, generation);
      if (answer == _Answer.renewed) {
        _retire(session!.accessToken);
        _fresh = replayed ? null : TimedPause(renewalMargin, _elapsed);
        session = RenewableSession(tokens: renewed);
        // One replacement stores the pair and drops the answered request.
        await _store.saveRenewableSession(session);
      } else if (answer == _Answer.refused ||
          answer == _Answer.upgradeConflict) {
        // Another instance may have stored a newer result meanwhile.
        final latest = await _store.renewableSession();
        if (latest != null &&
            latest.pending == null &&
            latest.accessToken != session!.accessToken) {
          session = latest;
        } else if (answer == _Answer.refused) {
          // Sign-in again follows from the 401 of the next account call.
          _refused = pending.token;
          break;
        } else {
          // Only this session was converted elsewhere, not the next one.
          _refused = pending.token;
          await _store.clearRenewableSession();
          session = null;
        }
      } else if (answer == _Answer.upgradeUnknown) {
        // The server does not know the contract yet.
        _upgradeClosed = true;
        await _store.clearRenewableSession();
        session = null;
      } else {
        // The request stays stored, to be sent again as it is.
        failure = _failure;
        break;
      }
    }
    return (token: session?.accessToken ?? classic, failure: failure);
  }

  /// The request that renews [tokens], or converts [classic] when there are
  /// none; null when nothing is due.
  PendingSessionRequest? _requestDue(
    SessionTokens? tokens,
    String? classic, {
    required bool upgrade,
    required String? expired,
  }) {
    if (tokens != null) {
      final refused = tokens.accessToken == expired;
      final fresh = _fresh?.isActive ?? false;
      final due = !fresh && _due(tokens.expiresAt);
      if ((!due && !refused) || tokens.refreshToken == _refused) return null;
      return PendingSessionRequest(
        upgrade: false,
        token: tokens.refreshToken,
        requestId: _requestId(),
      );
    }
    if (!upgrade ||
        classic == null ||
        !isApiToken(classic) ||
        _upgradeClosed ||
        classic == _refused) {
      return null;
    }
    return PendingSessionRequest(
      upgrade: true,
      token: classic,
      requestId: _requestId(),
    );
  }

  // Only network waits are interruptible, by a sign-out: a late answer cannot
  // restore the session it removes.
  Future<T?> _waitForRotation<T>(Future<T> operation) async {
    final interrupted = Completer<T?>();
    _releaseRotationWait = () {
      if (!interrupted.isCompleted) interrupted.complete(null);
    };
    try {
      return await Future.any<T?>([operation, interrupted.future]);
    } finally {
      _releaseRotationWait = null;
    }
  }

  Future<(_Answer, SessionTokens?)> _send(
    PendingSessionRequest pending,
    int generation,
  ) async {
    if (_retry?.isActive ?? false) return (_Answer.unavailable, null);
    final started = _elapsed();
    final retriesNow = _retriesNow;
    for (var attempt = 0; generation == _generation; attempt++) {
      Duration? retryAfter;
      _retryAsked = false;
      try {
        final request = _api.rotateSession(
          upgrade: pending.upgrade,
          token: pending.token,
          requestId: pending.requestId,
        );
        _rotation = (
          pending.requestId,
          request.then<SessionTokens?>(
            (tokens) => tokens,
            onError: (Object _) => null,
          ),
        );
        final tokens = await _waitForRotation(request);
        if (tokens == null) return (_Answer.unavailable, null);
        _retry = null;
        _failure = null;
        return (_Answer.renewed, tokens);
      } on ApiException catch (error) {
        final answer = _finalAnswer(error, upgrade: pending.upgrade);
        if (answer != null) return (answer, null);
        // 409 session_transition, 429, 5xx, an invalid answer or a local
        // failure: the request may or may not have been committed.
        _failure = error;
        if (error.retryAfterSeconds case final seconds?) {
          retryAfter = Duration(seconds: seconds);
          _retryAsked = !error.isForeign;
        }
      } catch (error) {
        // A lost answer or an unreachable server.
        _failure = error;
      }
      final delay =
          retryAfter ??
          (attempt < _retryDelays.length ? _retryDelays[attempt] : _retryPause);
      // Callers queue behind this operation: past the budget (a slow
      // attempt, a long Retry-After), the request waits for a later use.
      final spent = _elapsed() - started;
      if (attempt == _retryDelays.length ||
          delay > _longestWait ||
          spent + delay > _retryBudget) {
        _retry = _retryAsked || retriesNow == _retriesNow
            ? TimedPause(delay, _elapsed)
            : null;
        break;
      }
      if (generation == _generation) await _waitForRotation(_wait(delay));
    }
    return (_Answer.unavailable, null);
  }

  /// What the API answered for good, null when the same request may still
  /// succeed.
  static _Answer? _finalAnswer(ApiException error, {required bool upgrade}) {
    final status = error.observedHttpStatus;
    if (error.isUnauthorized && status == HttpStatus.unauthorized) {
      return _Answer.refused;
    }
    if (upgrade && status == HttpStatus.notFound && _isRefusal(error)) {
      return _Answer.upgradeUnknown;
    }
    if (upgrade &&
        status == HttpStatus.conflict &&
        error.errorCode == 'session_upgrade_conflict') {
      return _Answer.upgradeConflict;
    }
    return null;
  }

  void _retire(String token) {
    _retired.add(token);
    if (_retired.length > _maxRetiredTokens) _retired.remove(_retired.first);
  }

  bool _due(DateTime expiresAt) =>
      !_now().isBefore(expiresAt.subtract(renewalMargin));

  String _requestId() => base64Url
      .encode(List<int>.generate(32, (_) => _random.nextInt(256)))
      .replaceAll('=', '');
}
