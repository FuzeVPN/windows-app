// SPDX-License-Identifier: MPL-2.0
// The world around one FuzeVPN window: the Windows service, the network, two
// VPN servers and the API, on a simulated clock. Synthetic values only: no
// network call, no Windows change.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:fuzevpn_windows/core/amneziawg_models.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/dns_filter.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/stealth_models.dart';
import 'package:fuzevpn_windows/core/traffic_statistics.dart';

import '../amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'audit_fixtures.dart' as audit;

const firstDeviceId = 'device-test';
const _engineVersion = '26.11.9';
const _stealthTransports = ['vless-reality-raw', 'vless-reality-xhttp'];

const sourceServer = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {
    VpnProtocol.wireGuard,
    VpnProtocol.amneziaWg,
    VpnProtocol.openVpn,
  },
);
const targetServer = Location(
  id: 'target',
  city: 'Target',
  countryCode: 'DE',
  displayName: 'Target',
  supportedProtocols: {
    VpnProtocol.wireGuard,
    VpnProtocol.amneziaWg,
    VpnProtocol.openVpn,
  },
);

String _key(int byte) => base64.encode(List.filled(32, byte));

ApiException apiRefusal(int status, String code, {int? retryAfter}) =>
    ApiException(
      statusCode: status,
      observedHttpStatus: status,
      errorCode: code,
      retryAfterSeconds: retryAfter,
    );
final _notFound = apiRefusal(HttpStatus.notFound, 'not_found');
ApiException _conflict(String code) => apiRefusal(HttpStatus.conflict, code);

enum ApiMode { ok, silent, failing, slow, flaky, filtered }

/// What [ApiClient] makes of a page that something on the network sends in
/// place of the API, as a success (see api_filter_page_test.dart).
Exception pageFailure(String request) {
  final (code, observed) = switch (request) {
    'getStealth' => ('invalid_stealth_availability', true),
    'requestStealth' => ('invalid_stealth_grant', true),
    'createAmneziaWg' ||
    'attachAmneziaWg' ||
    'getAmneziaWg' ||
    'revokeAmneziaWg' => ('invalid_amneziawg_profile', true),
    'renewSession' ||
    'logout' ||
    'revokeDevice' ||
    'revokeOpenVpn' ||
    'resendVerificationEmail' => ('invalid_api_response', true),
    'registerDevice' ||
    'attachWireGuard' => ('invalid_device_configuration', false),
    'createOpenVpn' => ('invalid_activation_response', false),
    'startMove' || 'getMove' => ('invalid_migration_response', false),
    'subscription' => ('subscription_response_invalid', false),
    _ => (null, false),
  };
  if (code == null) return const FormatException('Simulated page');
  return ApiException(
    statusCode: HttpStatus.badGateway,
    errorCode: code,
    observedHttpStatus: observed ? HttpStatus.ok : null,
  );
}

/// What the service can connect again from its own memory.
typedef _Kept = ({VpnProtocol protocol, String location});

/// The tunnel the service runs, or keeps after its loss.
class SimulatedTunnel {
  SimulatedTunnel(this.protocol, this.location);
  final VpnProtocol protocol;
  final String location;
  bool answering = true;
  // The server has forgotten it: it never answers this one again.
  bool forgotten = false;
  // That of OpenVPN goes away with its tunnel.
  bool interfaceUp = true;
  // Its loss is due to be followed by a reconnection. Not when the window was
  // told that this connection failed, and has not seen the tunnel since.
  bool followed = true;
}

class ConnectionWorld {
  ConnectionWorld({
    required int seed,
    required this.elapsed,
    this.cancelSupported = true,
    this.renewable = false,
  }) : random = Random(seed);

  final Duration Function() elapsed;
  final Random random;

  /// Whether the service can interrupt a connection in progress.
  final bool cancelSupported;

  /// Whether the API converts and renews the session, as it does for a window
  /// that knows how. Otherwise its one token never ends.
  final bool renewable;

  final log = <String>[];

  /// The rule that was broken, then what was seen.
  final violations = <(String, String)>[];

  /// The right time, and that of the Windows clock.
  DateTime get now => DateTime.utc(2030).add(elapsed());
  DateTime get shownTime => now.add(clockError);
  Duration clockError = Duration.zero;
  bool clockWentBack = false;
  void note(String text) =>
      log.add('${(elapsed().inMilliseconds / 1000).toStringAsFixed(1)}s $text');
  void violate(String rule, String detail) {
    note('*** $rule: $detail');
    violations.add((rule, detail));
  }

  Future<void> delay(int milliseconds) =>
      Future<void>.delayed(Duration(milliseconds: milliseconds));

  // ----- What the person wants, as the window was told.

  /// A stop was confirmed: nothing may connect any more.
  bool stopped = false;

  /// A stop was asked for since the block was armed: it may lift it.
  bool stopAsked = false;
  bool wantsVpn = false;

  /// An administrator released the VPN of this account, and the person has not
  /// asked for it since.
  bool released = false;

  /// A window set to connect was just opened, and has not read the service
  /// yet. A release found by that first read has no date: it may as well have
  /// come before the window, which then connects.
  bool opensToConnect = false;

  /// The same for a connection just asked for, which reads the service first.
  bool asksToConnect = false;

  /// A tunnel was lost, and nothing that happened since ends its recovery.
  bool recoveryExpected = false;
  bool Function() reconnects = () => false;

  /// The window has shown that tunnel, or that it was lost.
  bool Function() knowsTunnel = () => true;

  // ----- The network, the servers and the account.

  bool network = true;
  final silentServers = <String>{};
  final blockedProtocols = <VpnProtocol>{};
  final serversGone = <String>{};
  final serversFull = <String>{};

  // Raised when the servers change their keys, or the Stealth entries.
  int serverKeys = 0;
  int grantNumber = 1;
  int validGrant = 1;
  DateTime grantEnd = DateTime.utc(2030, 1, 1, 0, 9);
  bool stealthOffered = true;
  bool stealthAdmits = true;

  bool sessionValid = true;
  bool hasAccess = true;
  bool adBlocking = false;
  int emailsSent = 0;
  bool deviceExists = true;
  int _deviceNumber = 1;
  String get deviceId =>
      _deviceNumber == 1 ? firstDeviceId : '$firstDeviceId-$_deviceNumber';
  String deviceServer = sourceServer.id;
  bool hasWireGuard = false;
  bool hasAmneziaWg = false;
  bool hasOpenVpn = false;
  String _registeredKey = '';
  LocationMigrationStatus? moveStatus;
  String _moveSource = '';
  String _moveTarget = '';
  int _moves = 0;

  // The tokens that open a session: one of a sign-in, then a pair at a time,
  // the refresh token and its access.
  final _signInTokens = <String>{};
  final _pairs = <String, String>{};
  final _accessEnds = <String, DateTime>{};
  final _replacedTokens = <String>{};
  // A request sent again gets the same answer.
  final _renewals = <String, SessionTokens>{};
  int _tokens = 0;

  String _token(String kind) =>
      'audit-synthetic-$kind-${++_tokens}-'.padRight(43, 'x');

  String openSession() {
    if (!renewable) return 'audit-synthetic-token';
    if (!sessionValid) {
      _signInTokens.clear();
      _pairs.clear();
      _accessEnds.clear();
    }
    final token = _token('sign-in');
    _signInTokens.add(token);
    return token;
  }

  /// Forgets a session that a sign-in opened, but whose window was closed
  /// before Windows kept it: nobody on this PC has its token any more. It ends
  /// by itself on the server.
  void dropSession(String token) => _signInTokens.remove(token);
  void dropSessionsOutOf(Iterable<String> stored) => _signInTokens.removeWhere(
    (token) => !stored.any((record) => record.contains(token)),
  );

  bool _accepts(String token) =>
      !renewable ||
      _signInTokens.contains(token) ||
      now.isBefore(_accessEnds[token] ?? now);

  /// The tokens of [stored] that still open the account.
  Iterable<String> openedBy(String stored) => sessionValid && renewable
      ? [..._signInTokens, ..._pairs.keys].where(stored.contains)
      : const [];

  SessionTokens renewSession(String token, String requestId) {
    if (!sessionValid) throw apiRefusal(401, 'unauthorized');
    if (_renewals[requestId] case final again?) {
      if (_pairs.containsKey(again.refreshToken)) return again;
      throw apiRefusal(401, 'unauthorized');
    }
    if (!_signInTokens.remove(token)) {
      if (_replacedTokens.contains(token)) {
        // As a stolen one would be: the server then ends the session.
        violate('presents a token already replaced', token);
      }
      final access = _pairs.remove(token);
      if (access == null) throw apiRefusal(401, 'unauthorized');
      _accessEnds.remove(access);
      _replacedTokens.add(token);
    }
    final (access, refresh) = (_token('access'), _token('refresh'));
    _pairs[refresh] = access;
    return _renewals[requestId] = SessionTokens(
      accessToken: access,
      expiresAt: _accessEnds[access] = now.add(const Duration(minutes: 15)),
      refreshToken: refresh,
      refreshExpiresAt: now.add(const Duration(days: 90)),
    );
  }

  void endSession(String refresh) => _accessEnds.remove(_pairs.remove(refresh));

  /// The sessions that still open the account, but that no record of [stored]
  /// has: this PC can neither use nor end them any more.
  int sessionsLeft(Iterable<String> stored) => !sessionValid
      ? 0
      : [..._signInTokens, ..._pairs.keys]
            .where((token) => !stored.any((record) => record.contains(token)))
            .length;

  /// The account lost this PC, and nobody asked for a connection since.
  bool removed = false;

  /// The last device list asked for since could not be read: nothing tells the
  /// window of that removal.
  bool listUnread = false;

  /// The account loses this PC: its tunnel is never answered again.
  void removeDevice() {
    deviceExists = hasWireGuard = hasAmneziaWg = hasOpenVpn = false;
    moveStatus = null;
    forgetTunnel();
    recoveryExpected = false;
    listUnread = false;
  }

  void renewServerKeys() {
    serverKeys++;
    if (tunnel?.protocol != VpnProtocol.openVpn) forgetTunnel();
  }

  void renewStealthEntries() {
    validGrant = grantNumber + 1;
    if (tunnel?.protocol == VpnProtocol.stealth) forgetTunnel();
  }

  /// The account shows the devices of now for [seconds] more.
  void keepDeviceList(int seconds) =>
      staleList = (until: now.add(Duration(seconds: seconds)), list: deviceList());

  bool get listIsLate => staleList != null && now.isBefore(staleList!.until);

  bool reaches(String server, VpnProtocol protocol) =>
      network &&
      deviceExists &&
      hasAccess &&
      !serversGone.contains(server) &&
      !silentServers.contains(server) &&
      !blockedProtocols.contains(protocol) &&
      switch (protocol) {
        VpnProtocol.wireGuard ||
        VpnProtocol.stealth => hasWireGuard && _registeredKey == wireGuardKey,
        VpnProtocol.amneziaWg => hasAmneziaWg,
        VpnProtocol.openVpn => hasOpenVpn,
      };

  // ----- The service.

  bool serviceUp = true;
  Timer? serviceReturn;
  SimulatedTunnel? get tunnel => _tunnel;
  SimulatedTunnel? _tunnel;
  set tunnel(SimulatedTunnel? value) {
    if (value == null && _tunnel != null) _tunnelEnded = elapsed();
    _tunnel = value;
  }

  /// Whether there was one a moment ago, which was just told.
  bool get hadTunnel =>
      _tunnel != null ||
      elapsed() - _tunnelEnded < const Duration(milliseconds: 100);
  Duration _tunnelEnded = const Duration(days: -1);

  /// The engine reaches its server.
  bool get answers => tunnel?.answering ?? false;

  /// The service says that it is connected: the protection must be the one of
  /// that tunnel too. A connection that prepares its own takes it away, and the
  /// former tunnel then carries nothing under a kill switch (see
  /// PreparedOverRunningTunnel in network_filter_test.cpp).
  bool get up => answers && phase == 'tunnel';

  bool policyActive = false;
  bool _policyKillSwitch = false;
  bool _policyIpv4Only = false;
  bool get policyKillSwitch => _policyKillSwitch;
  String phase = 'inactive';
  VpnProtocol policyProtocol = VpnProtocol.wireGuard;
  bool get blocks => policyActive && _policyKillSwitch;

  /// Nothing goes out beside the tunnel, whether it still answers or not.
  bool get confines => blocks || phase == 'tunnel';
  bool ipv4Only = false;

  /// The last tunnel that ran was stopped by a command of this window.
  bool stoppedHere = false;

  /// The service keeps the VPN for this account: see runtime_ownership.h.
  bool _owned = false;
  bool get owned => _owned;

  /// Nobody has it since the last attempt of this account, which failed.
  bool _retrying = false;
  bool releasedBetweenAttempts = false;

  /// What the service says of the last release by an administrator, as long as
  /// it runs, and whether this account has read it.
  int _release = 0;
  bool _releaseRead = true;
  bool _releaseLiftedBlock = false;
  int _releases = 0;

  /// Another Windows account runs FuzeVPN. The service tells every account
  /// that a tunnel is up: only the state of its protection names the owner.
  bool otherAccount = false;
  bool otherAccountBlocks = false;
  bool otherUp = false;
  VpnProtocol otherProtocol = VpnProtocol.wireGuard;

  /// The window has read whose it is, and has shown it. The person has not
  /// asked for the VPN since.
  bool readOther = false;
  bool knowsOther = false;
  bool Function() asked = () => false;
  bool _runsForOther({required bool openVpn}) =>
      otherAccount &&
      otherUp &&
      serviceUp &&
      (otherProtocol == VpnProtocol.openVpn) == openVpn;

  /// That account takes the VPN, when nothing of this one is in the way.
  /// [meanwhile] tells that an attempt of this window is under way.
  void otherTakes(
    VpnProtocol protocol, {
    required bool blocks,
    bool up = true,
    bool meanwhile = false,
  }) {
    if (policyActive || tunnel != null) return;
    _otherCameMeanwhile = meanwhile;
    startService();
    otherAccount = true;
    otherUp = up;
    otherAccountBlocks = blocks;
    otherProtocol = protocol;
    recoveryExpected = false;
    note('service: tunnel of another account');
  }

  /// That account waits for the next attempt that fails, or the next stop, to
  /// leave the VPN free.
  ({VpnProtocol protocol, bool up})? otherWaits;
  bool _otherCameMeanwhile = false;

  /// What was asked for meanwhile goes on.
  void otherLeaves() {
    otherAccount = otherLeavesOnceRead = false;
    if (asked()) knowsOther = false;
  }

  /// That account is done as soon as the service has told that its tunnel is
  /// up: before it tells whose it is.
  bool otherLeavesOnceRead = false;
  bool _isConnected({required bool openVpn}) {
    if (!_runsForOther(openVpn: openVpn)) {
      return up && (tunnel!.protocol == VpnProtocol.openVpn) == openVpn;
    }
    if (otherLeavesOnceRead) otherLeaves();
    return true;
  }

  /// Without a kill switch, a stopped service leaves nothing of it.
  bool get _heldByOther => otherAccount && (serviceUp || otherAccountBlocks);

  /// The code the next call of each operation fails with, once.
  final faults = <String, String>{};
  bool stopFailed = false;

  int _wireGuardIdentity = 1;
  int _amneziaWgIdentity = 40;
  String get wireGuardKey => _key(_wireGuardIdentity);
  String get amneziaWgKey => _key(_amneziaWgIdentity);

  // What the service resumes from its memory.
  _Kept? _wireGuardKept;
  _Kept? _amneziaWgKept;
  _Kept? _amneziaWgRecord;
  _Kept? _openVpnKept;
  final _keptKeys = <VpnProtocol, int>{};
  int _keptGrant = 1;
  _Kept? get _nativeKept =>
      _amneziaWgKept ??
      (policyActive && policyProtocol == VpnProtocol.amneziaWg
          ? _amneziaWgRecord ?? _wireGuardKept
          : _wireGuardKept);

  // The last tunnel that came up. The PC keeps its activation, except that of
  // OpenVPN, which only the service has.
  _Kept? _last;
  int _lastIdentity = 1;

  VpnProtocol? get lastProtocol => _last?.protocol;

  /// What this PC keeps still connects, without a new answer of the API.
  bool get resumesWithoutApi {
    final last = _last;
    return last != null &&
        reaches(last.location, last.protocol) &&
        switch (last.protocol) {
          VpnProtocol.openVpn => _openVpnKept != null,
          VpnProtocol.stealth =>
            _keptGrant >= validGrant && now.isBefore(grantEnd),
          _ => true,
        } &&
        _keptKeys[last.protocol] == serverKeys &&
        _lastIdentity == _wireGuardIdentity;
  }

  /// Whether the service could connect again the tunnel of its policy.
  bool get canResume =>
      policyActive &&
      (policyProtocol == VpnProtocol.openVpn ? _openVpnKept : _nativeKept) !=
          null;

  void _fail(String operation) {
    final code = faults.remove(operation);
    if (code == null) return;
    note('service: $operation fails ($code)');
    if (operation == 'disconnect') stopFailed = true;
    throw PlatformException(code: code);
  }

  /// Windows starts the service again by itself after [seconds], or a command
  /// does so before. Its persistent policy stays meanwhile.
  void stopService(int seconds) {
    if (!serviceUp) return;
    note('service: stops for $seconds s');
    final wasFollowed = up && tunnel!.followed;
    if (answers) stoppedHere = false;
    _inFlight?.complete();
    tunnel = null;
    _wireGuardKept = _amneziaWgKept = _openVpnKept = null;
    serviceUp = false;
    // It forgets a release that the window has not read yet, and only the end
    // of a kill switch still tells it.
    if (!_releaseRead && !_releaseLiftedBlock) released = false;
    _release = 0;
    _releaseRead = true;
    _owned = blocks;
    _retrying = false;
    if (blocks) {
      phase = 'prepared';
      if (wasFollowed) _expectRecovery();
    } else if (policyActive) {
      policyActive = false;
      phase = 'inactive';
    }
    serviceReturn = Timer(Duration(seconds: seconds), startService);
  }

  void startService() {
    if (serviceUp) return;
    serviceUp = true;
    serviceReturn?.cancel();
    note('service: starts');
  }

  void _expectRecovery() {
    if (reconnects() &&
        !stopped &&
        !stopAsked &&
        wantsVpn &&
        sessionValid) {
      recoveryExpected = true;
    }
  }

  void _setPolicy(
    String cause, {
    required String? next,
    bool killSwitch = false,
    VpnProtocol? protocol,
  }) {
    final blocked = blocks;
    policyActive = next != null;
    phase = next ?? 'inactive';
    _policyKillSwitch = policyActive && killSwitch;
    _policyIpv4Only = policyActive && ipv4Only;
    policyProtocol = protocol ?? policyProtocol;
    if (blocked && !blocks) {
      note('protection lifted ($cause)');
      if (!stopAsked) violate('lifts the protection unasked', cause);
    }
  }

  void _attempt(String what) {
    note('service: $what');
    _owned = true;
    _retrying = false;
    if (stopped) violate('connects after a confirmed stop', what);
    if (released) violate('takes back unasked a VPN that was released', what);
    if (knowsOther && !asked()) {
      violate('connects unasked after another account', what);
    }
  }

  /// A failed attempt frees the VPN when it leaves neither tunnel nor block.
  void _endAttempt() {
    _owned = policyActive || tunnel != null;
    _retrying = !_owned;
    _leave();
  }

  void _leave() {
    if (otherWaits case (:final protocol, :final up)?
        when serviceUp && !_owned) {
      otherWaits = null;
      otherTakes(protocol, blocks: true, up: up, meanwhile: true);
    }
  }

  /// An attempt that began before a release does not go on after it.
  void _refuseUnreadRelease() {
    if (_releaseRead) return;
    note('service: refuses, an administrator released the VPN');
    throw PlatformException(code: connectionCancelledCode);
  }

  Future<void> _queue = Future.value();

  /// Requests the service has not answered yet.
  int pendingCommands = 0;

  /// The number of the window that is open. Each one runs in a zone that
  /// carries its own. Once it is closed, its process is gone: what it had not
  /// sent yet never starts, and nothing answers it any more.
  int window = 0;
  static const windowKey = #connectionWindow;
  int get caller => Zone.current[windowKey] as int? ?? window;

  Future<T> _whileOpen<T>(int caller, Future<T> answer) {
    final received = Completer<T>();
    unawaited(
      answer.then<void>(
        (value) {
          if (caller == window) received.complete(value);
        },
        onError: (Object error, StackTrace stack) {
          if (caller == window) received.completeError(error, stack);
        },
      ),
    );
    return received.future;
  }

  Future<T> _enqueue<T>(Future<T> Function() run) {
    final asking = caller;
    pendingCommands++;
    final answer = _queue.then((_) {
      if (asking != window) throw StateError('Never sent');
      return run();
    });
    _queue = answer.then<void>((_) {}, onError: (Object _) {});
    return _whileOpen(asking, answer.whenComplete(() => pendingCommands--));
  }

  /// The service takes seconds to tell its state.
  bool slowReads = false;

  /// Windows takes three seconds to find the engines.
  bool slowEngines = false;

  /// The next reads of the running protocol that take three seconds, or fail.
  int slowProtocolReads = 0;
  int failingProtocolReads = 0;

  /// The first read, counted from now, that the service does not answer, and
  /// how many it leaves so.
  (int, int) unansweredReads = (0, 0);

  /// Until when the service answers no read.
  Duration unreadableUntil = Duration.zero;

  /// The service answers one request at a time: a read waits for the command
  /// before it, that of a window closed since included.
  Future<T> read<T>(T Function() value) {
    Future<T> answer() async {
      await delay(slowReads ? 1500 + random.nextInt(6000) : 5);
      if (unansweredReads case (final first, final count) when count > 0) {
        unansweredReads = first > 1 ? (first - 1, count) : (1, count - 1);
        if (first <= 1) {
          throw PlatformException(code: 'broker_response_timeout');
        }
      }
      if (elapsed() < unreadableUntil) {
        await delay(2000);
        throw PlatformException(code: 'broker_unavailable');
      }
      return value();
    }

    return serviceUp && !otherAccount ? _enqueue(answer) : answer();
  }

  /// A command starts the installed service when it is stopped.
  Future<T> command<T>(Future<T> Function() run) => _enqueue(() async {
    if (!serviceUp) {
      final asking = caller;
      await delay(1500);
      startService();
      if (asking != window) throw StateError('Never sent');
    }
    if (otherAccount) {
      await delay(20);
      throw PlatformException(code: 'runtime_owned_by_another_user');
    }
    return run();
  });

  Future<void> prepare(VpnProtocol protocol, bool killSwitch) =>
      command(() async {
        _refuseUnreadRelease();
        _attempt('prepare ${protocol.name}');
        try {
          await delay(50 + random.nextInt(300));
          _fail('prepare');
          _refuseBesideAmneziaWg(protocol);
        } catch (_) {
          _endAttempt();
          rethrow;
        }
        _prepare(protocol, killSwitch);
        // The protection is in place, for this protocol now.
        _fail(
          protocol == VpnProtocol.openVpn
              ? 'prepareOpenVpn answer'
              : 'prepare answer',
        );
      });

  void _refuseBesideAmneziaWg(VpnProtocol protocol) {
    if (protocol == VpnProtocol.openVpn &&
        tunnel?.protocol == VpnProtocol.amneziaWg) {
      throw PlatformException(code: 'tunnel_active');
    }
  }

  void _prepare(VpnProtocol protocol, bool killSwitch) {
    final kept = killSwitch || blocks;
    if (kept || ipv4Only || policyActive) {
      _setPolicy(
        'prepare',
        next: kept || ipv4Only || _policyIpv4Only ? 'prepared' : null,
        killSwitch: kept,
        protocol: protocol,
      );
    }
  }

  Completer<void>? _inFlight;
  bool get connecting => _inFlight != null;

  /// [keys] and [grant] tell which server keys and Stealth entries the
  /// configuration was made for. A resumed tunnel uses those it was kept with.
  Future<void> connect(
    VpnProtocol protocol,
    String server,
    bool killSwitch, {
    String what = 'connect',
    int? keys,
    int? grant,
  }) async {
    final usedKeys = keys ?? _keptKeys[protocol] ?? serverKeys;
    final usedGrant = grant ?? _keptGrant;
    bool answers() =>
        reaches(server, protocol) &&
        (protocol == VpnProtocol.openVpn || usedKeys == serverKeys) &&
        (protocol != VpnProtocol.stealth || usedGrant >= validGrant);
    _refuseUnreadRelease();
    _refuseBesideAmneziaWg(protocol);
    _attempt('$what ${protocol.name} $server');
    final cancelled = _inFlight = Completer<void>();
    Future<void> wait(int milliseconds) async {
      await Future.any([delay(milliseconds), cancelled.future]);
      if (!cancelled.isCompleted) return;
      final code = serviceUp ? connectionCancelledCode : 'broker_unavailable';
      throw PlatformException(code: code);
    }

    try {
      _prepare(protocol, killSwitch);
      if (protocol != VpnProtocol.openVpn) {
        if (protocol != VpnProtocol.amneziaWg) _amneziaWgKept = null;
        if (protocol != VpnProtocol.wireGuard) _wireGuardKept = null;
      }
      tunnel = null;
      await wait(800 + random.nextInt(2500));
      final openVpn = protocol == VpnProtocol.openVpn;
      _fail(openVpn ? 'connectOpenVpn' : 'connect');
      // An OpenVPN server that answers says so; WireGuard stays silent.
      final refusesCertificate =
          openVpn &&
          !hasOpenVpn &&
          network &&
          !silentServers.contains(server) &&
          !serversGone.contains(server);
      for (
        var left = refusesCertificate ? 0 : (openVpn ? 25 : 11);
        left > 0 && !answers();
        left--
      ) {
        await wait(1000);
      }
      if (!answers()) {
        throw PlatformException(
          code: refusesCertificate
              ? 'openvpn_client_certificate_rejected'
              : openVpn
              ? 'openvpn_connection_timeout'
              : 'tunnel_handshake_timeout',
        );
      }
      tunnel = SimulatedTunnel(protocol, server);
      _setPolicy(
        'connect',
        next: 'tunnel',
        killSwitch: killSwitch,
        protocol: protocol,
      );
      final kept = _last = (protocol: protocol, location: server);
      _lastIdentity = _wireGuardIdentity;
      switch (protocol) {
        case VpnProtocol.wireGuard:
          _wireGuardKept = kept;
        case VpnProtocol.amneziaWg:
          _amneziaWgKept = _amneziaWgRecord = kept;
        case VpnProtocol.openVpn:
          _openVpnKept = kept;
        case VpnProtocol.stealth:
          break;
      }
      _keptKeys[protocol] = usedKeys;
      _keptGrant = usedGrant;
      final recovers = recoveryExpected;
      recoveryExpected = false;
      returnedAlone = false;
      note('service: tunnel ${protocol.name} $server');
      tunnel!.followed = recovers;
      _fail('answer');
      tunnel?.followed = true;
    } on PlatformException catch (error) {
      note('service: $what ends with ${error.code}');
      _endAttempt();
      rethrow;
    } finally {
      _inFlight = null;
    }
  }

  Future<bool> cancelConnect() async {
    await delay(20);
    final running = _inFlight;
    if (!cancelSupported || running == null || !serviceUp) return false;
    if (!running.isCompleted) running.complete();
    return true;
  }

  Future<bool> resume({required bool openVpn, required bool killSwitch}) =>
      command(() async {
        final kept = openVpn ? _openVpnKept : _nativeKept;
        if (kept == null) return false;
        await connect(kept.protocol, kept.location, killSwitch, what: 'resume');
        return true;
      });

  void _stopEngine(bool openVpn) {
    if (openVpn) {
      _openVpnKept = null;
    } else {
      _wireGuardKept = _amneziaWgKept = null;
    }
    if ((tunnel?.protocol == VpnProtocol.openVpn) == openVpn) {
      if (answers) stoppedHere = true;
      tunnel = null;
    }
  }

  Future<void> disconnect({required bool openVpn}) => command(() async {
    note('service: disconnect ${openVpn ? 'openVpn' : 'wireGuard'}');
    await delay(100 + random.nextInt(900));
    _fail('disconnect');
    _stopEngine(openVpn);
    if (policyActive && (policyProtocol == VpnProtocol.openVpn) == openVpn) {
      _setPolicy('disconnect', next: null);
    }
    _owned = policyActive || tunnel != null;
    _retrying = false;
    _leave();
    _fail('disconnect answer');
  });

  /// Stops the engine alone: neither the kill switch nor the IPv6 block goes.
  Future<void> suspend({required bool openVpn}) => command(() async {
    note('service: suspend ${openVpn ? 'openVpn' : 'wireGuard'}');
    await delay(100 + random.nextInt(400));
    _fail('suspend');
    _stopEngine(openVpn);
    if (!policyActive || _policyKillSwitch) return;
    _policyIpv4Only ? phase = 'prepared' : _setPolicy('suspend', next: null);
  });

  Future<void> deleteOpenVpnProfile() async {
    if (tunnel?.protocol == VpnProtocol.openVpn) tunnel = null;
    _openVpnKept = null;
  }

  Future<void> renewWireGuardIdentity({bool replacing = false}) async {
    final native =
        tunnel != null && tunnel!.protocol != VpnProtocol.openVpn ||
        policyActive && policyProtocol != VpnProtocol.openVpn;
    if (native && !replacing) throw PlatformException(code: 'tunnel_active');
    // The service stops the tunnel that uses the former key.
    if (const {
      VpnProtocol.wireGuard,
      VpnProtocol.stealth,
    }.contains(tunnel?.protocol)) {
      tunnel = null;
    }
    keyUnreadable = false;
    _wireGuardIdentity++;
  }

  Future<void> renewAmneziaWgIdentity() async {
    if (tunnel?.protocol == VpnProtocol.amneziaWg) {
      throw PlatformException(code: 'tunnel_active');
    }
    _amneziaWgIdentity++;
    _amneziaWgKept = _amneziaWgRecord = null;
  }

  /// Windows can no longer read the key of this PC: the next read makes
  /// another one.
  void loseWireGuardKey() => _wireGuardIdentity++;

  /// Windows can no longer read the key of this PC, and says so: it is never
  /// replaced unasked.
  bool keyUnreadable = false;
  void checkKey() {
    if (keyUnreadable) throw PlatformException(code: 'key_unavailable');
  }

  // ----- The life of a tunnel.

  /// The engine found the server again without the window.
  bool returnedAlone = false;

  void _lose(SimulatedTunnel running) {
    if (!identical(tunnel, running) || !running.answering) return;
    // A failed server change can have left it under a prepared block: the
    // window already shows that one, and nothing reconnects by design.
    if (up && running.followed) _expectRecovery();
    running.answering = stoppedHere = false;
    note('tunnel lost (${running.protocol.name})');
    if (running.protocol == VpnProtocol.openVpn) _loseInterface(running);
  }

  void _loseInterface(SimulatedTunnel running) {
    running.interfaceUp = false;
    // Without the kill switch, the policy follows its interface a little
    // later.
    unawaited(
      delay(3000).then((_) {
        if (_policyKillSwitch ||
            phase != 'tunnel' ||
            (tunnel?.interfaceUp ?? false)) {
          return;
        }
        if (_policyIpv4Only) {
          phase = 'prepared';
          return;
        }
        _setPolicy('interface gone', next: null);
        // A window opened meanwhile, whose first reads end only now, finds
        // what a PC that never connected shows.
        if (!knowsTunnel()) recoveryExpected = false;
      }),
    );
  }

  /// Windows loses the interface of the tunnel, whose engine ends.
  void removeInterface() {
    final running = tunnel;
    if (running == null) return;
    forgetTunnel();
    note('interface removed (${running.protocol.name})');
    if (running.interfaceUp) _loseInterface(running);
  }

  /// An administrator releases the VPN of this account, from the session of
  /// another one, or removes what a stopped service left (see
  /// network-protection-recovery.md). The service does it after the command
  /// it runs, so between two commands of an attempt.
  void releaseForAnotherAccount() {
    void release() {
      if (otherAccount || !(serviceUp ? _owned || _retrying : policyActive)) {
        return;
      }
      note('released by an administrator');
      releasedBetweenAttempts |= serviceUp && !_owned;
      _releaseLiftedBlock = blocks;
      stoppedHere = false;
      tunnel = null;
      _wireGuardKept = _amneziaWgKept = _openVpnKept = null;
      policyActive = _policyKillSwitch = _policyIpv4Only = false;
      _owned = _retrying = false;
      phase = 'inactive';
      recoveryExpected = false;
      released = true;
      if (!serviceUp) return;
      _release = ++_releases;
      _releaseRead = false;
    }

    if (pendingCommands == 0) return release();
    _queue = _queue.then((_) => release());
  }

  /// The server never answers the running tunnel again.
  void forgetTunnel() {
    final running = tunnel;
    if (running == null) return;
    running.forgotten = true;
    _lose(running);
  }

  /// The engine notices after a while that its server answers or not, and
  /// comes back by itself unless the server has forgotten its tunnel.
  void noticeChange() {
    final running = tunnel;
    if (running == null) return;
    final reached = reaches(running.location, running.protocol);
    final after = reached
        ? 3000 + random.nextInt(6000)
        : 8000 + random.nextInt(12000);
    unawaited(
      delay(after).then((_) {
        if (!identical(tunnel, running) ||
            running.forgotten ||
            reaches(running.location, running.protocol) != reached ||
            running.answering == reached) {
          return;
        }
        if (!reached) return _lose(running);
        // OpenVPN takes its policy back when it returns, unless it is gone or
        // is the one of another protocol.
        if (running.protocol == VpnProtocol.openVpn) {
          if (!policyActive || policyProtocol != VpnProtocol.openVpn) return;
          phase = 'tunnel';
        }
        running.answering = running.interfaceUp = true;
        recoveryExpected = false;
        returnedAlone = true;
        note('tunnel back by itself (${running.protocol.name})');
      }),
    );
  }

  /// What the service says of its protection. Only the full state tells of a
  /// release: a window that [asksOnlyIfActive] learns nothing of it.
  NetworkProtectionStatus protection({
    required bool openVpn,
    bool asksOnlyIfActive = false,
  }) {
    if (!asksOnlyIfActive) {
      _releaseRead = true;
      if (opensToConnect || asksToConnect) {
        opensToConnect = asksToConnect = released = false;
      }
    }
    if (_heldByOther) {
      if (!asksOnlyIfActive) readOther = true;
      // Without a kill switch, a lost OpenVPN tunnel leaves nothing: see
      // [_loseInterface]. The VPN stays with that account all the same.
      final active =
          openVpn == (otherProtocol == VpnProtocol.openVpn) &&
          (otherUp || otherAccountBlocks || !openVpn);
      return NetworkProtectionStatus(
        active: active,
        killSwitch: active && otherAccountBlocks,
        phase: active ? 'tunnel' : 'inactive',
        // Said of both protocols, whichever one that account uses.
        ownedByAnotherUser: true,
        administratorRelease: serviceUp ? _release : null,
        runtimeAbsent: !serviceUp,
      );
    }
    final owned =
        policyActive && (policyProtocol == VpnProtocol.openVpn) == openVpn;
    return NetworkProtectionStatus(
      active: owned,
      killSwitch: owned && _policyKillSwitch,
      phase: owned ? phase : 'inactive',
      ownedByAnotherUser: false,
      administratorRelease: serviceUp ? _release : null,
      // Said of both protocols, whether one of them protects anything or not.
      runtimeAbsent: !serviceUp,
    );
  }

  // ----- The API.

  ApiMode api = ApiMode.ok;

  /// What the client makes of the answer of [ApiMode.filtered] to a request,
  /// which it returns or throws. Otherwise the world draws one.
  Object? Function(String request)? foreign;

  /// The request that is the first one to meet it.
  String? foreignFrom;

  /// The API did what was asked: the filter only hides its answer.
  bool foreignHides = false;
  int apiCalls = 0;
  final pendingCalls = <String, int>{};

  /// The next answer of each request, once.
  final refusals = <String, ApiException>{};
  int listFailures = 0;

  /// The device list keeps an older answer until then.
  ({DateTime until, DeviceList list})? staleList;

  bool get reachesApi {
    if (!network) return false;
    // The tunnel of another account carries the traffic of the whole PC.
    if (otherAccount && !otherUp) return !otherAccountBlocks;
    final running = tunnel;
    if (running != null && running.interfaceUp) return running.answering;
    return !policyActive || phase == 'prepared';
  }

  // Only the person can answer these: no attempt follows by itself.
  static const _refusedForGood = {'device_identity_revoked', 'device_limit'};
  static const _enrolls = {'registerDevice', 'createAmneziaWg'};
  static const _changesAccount = {
    ..._enrolls,
    'attachWireGuard',
    'attachAmneziaWg',
    'createOpenVpn',
    'startMove',
  };
  static const _needsAccess = {
    'registerDevice',
    'attachWireGuard',
    'createAmneziaWg',
    'attachAmneziaWg',
    'createOpenVpn',
    'requestStealth',
  };

  Future<T> call<T>(
    String request,
    T Function() answer, {
    String? token,
    bool needsSession = true,
    bool commits = false,
  }) {
    if (caller != window) return Completer<T>().future;
    if (request == foreignFrom) {
      foreignFrom = null;
      api = ApiMode.filtered;
    }
    apiCalls++;
    note('api: $request');
    if (stopped && request == 'startMove') {
      violate('moves the PC after a confirmed stop', request);
    }
    // A list that comes late, or not at all, cannot tell the removal.
    if (removed && !listIsLate && !listUnread && _enrolls.contains(request)) {
      violate('adds a removed PC again unasked', request);
    }
    if (otherAccount &&
        readOther &&
        !_otherCameMeanwhile &&
        _changesAccount.contains(request)) {
      violate('changes the account while another one has the VPN', request);
    }
    pendingCalls.update(request, (count) => count + 1, ifAbsent: () => 1);
    final answered =
        _answer(
          request,
          answer,
          token: token,
          needsSession: needsSession,
          commits: commits,
        ).whenComplete(() {
          final left = pendingCalls[request]! - 1;
          left == 0
              ? pendingCalls.remove(request)
              : pendingCalls[request] = left;
        });
    return _whileOpen(caller, answered);
  }

  Future<T> _answer<T>(
    String request,
    T Function() answer, {
    required String? token,
    required bool needsSession,
    required bool commits,
  }) async {
    if (!network) {
      await delay(30);
      throw const SocketException('Simulated offline');
    }
    if (!reachesApi) {
      // Windows still sends the request into the interface of a lost tunnel.
      await delay(tunnel?.interfaceUp ?? false ? 10000 : 200);
      throw const SocketException('Simulated block');
    }
    final mode = api;
    await delay(80 + random.nextInt(500));
    // Done, even when its answer is then lost.
    final done = commits && mode != ApiMode.failing && mode != ApiMode.filtered
        ? answer()
        : null;
    if (mode == ApiMode.filtered && foreignHides) {
      try {
        answer();
      } on ApiException {
        // Its refusal is hidden as well.
      }
    }
    if (mode == ApiMode.silent || !reachesApi) {
      await delay(19000);
      throw const ApiException(
        statusCode: HttpStatus.requestTimeout,
        errorCode: 'request_timeout',
      );
    }
    if (mode == ApiMode.slow) await delay(2000 + random.nextInt(14000));
    if (mode == ApiMode.flaky) {
      final roll = random.nextInt(100);
      if (roll < 10) {
        throw apiRefusal(429, 'rate_limited', retryAfter: 5);
      }
      if (roll < 20) throw const SocketException('Simulated reset');
      if (roll < 28) await delay(9000);
      if (roll > 75) throw apiRefusal(503, 'service_unavailable');
    }
    if (mode == ApiMode.failing) throw apiRefusal(503, 'service_unavailable');
    if (mode == ApiMode.filtered) return _filter(request) as T;
    if (needsSession && (!sessionValid || token != null && !_accepts(token))) {
      throw apiRefusal(401, 'unauthorized');
    }
    if (refusals.remove(request) case final refusal?) {
      note('api: $request refused (${refusal.errorCode})');
      if (_refusedForGood.contains(refusal.errorCode)) recoveryExpected = false;
      throw refusal;
    }
    if (!hasAccess && _needsAccess.contains(request)) {
      throw apiRefusal(403, 'subscription_required');
    }
    return done ?? answer();
  }

  /// The filter of a company or of a school answers in place of the API, with
  /// a page of its own.
  Object? _filter(String request) {
    if (foreign case final foreign?) return foreign(request);
    const statuses = [
      200, 302, 400, 401, 403, 404, 407, 409, 410, 429, 451, 500, 503, 511, //
    ];
    final status = statuses[random.nextInt(statuses.length)];
    if (status == 200) throw pageFailure(request);
    throw apiRefusal(
      status,
      'api_error',
      retryAfter: status == 429 || status == 503 ? 60 : null,
    );
  }

  // ----- What the API does.

  Location _server(String id) =>
      id == sourceServer.id ? sourceServer : targetServer;

  int _answers = 0;
  DeviceConfiguration _configuration() {
    final source = deviceServer == sourceServer.id;
    return DeviceConfiguration(
      deviceId: deviceId,
      address: '10.0.0.2/32',
      dns: const ['10.0.0.1'],
      // Tells the server and its generation of keys.
      serverPublicKey: _key((source ? 2 : 3) + 10 * serverKeys),
      endpoint: source ? '198.51.100.10:51820' : '198.51.100.20:51820',
      allowedIps: const ['0.0.0.0/0'],
      serverAuthorization: ServerAuthorization(
        keyId: 'test',
        expires: '${2000000000 + _answers++}',
        signature: 'c2lnbmF0dXJl',
      ),
    );
  }

  AmneziaWgProfile _amneziaWgProfile({bool created = false}) =>
      AmneziaWgProfile.fromJson({
        ...amneziaWgProfileJson(),
        'device_id': deviceId,
        'location_id': deviceServer,
        'endpoint': deviceServer == sourceServer.id
            ? '192.0.2.10:51821'
            : '192.0.2.20:51821',
        'server_public_key': _key(100 + serverKeys),
      }, createdByRequest: created);

  /// A server that is gone or full takes no new device.
  void _admit(String server) {
    if (serversGone.contains(server)) throw _conflict('node_unavailable');
    if (serversFull.contains(server) &&
        !(deviceExists && deviceServer == server)) {
      throw _conflict('server_full');
    }
  }

  void _enroll(String server) {
    if (!deviceExists) _deviceNumber++;
    // Registered elsewhere since, it is where the last request put it.
    if (server != deviceServer) moveStatus = null;
    deviceExists = true;
    deviceServer = server;
  }

  DeviceConfiguration registerDevice(String publicKey, String server) {
    _admit(server);
    if (deviceExists && hasWireGuard && _registeredKey != publicKey) {
      // Another key is another device.
      deviceExists = hasAmneziaWg = hasOpenVpn = false;
    }
    _registeredKey = publicKey;
    if (deviceExists &&
        server != deviceServer &&
        (hasAmneziaWg || hasOpenVpn)) {
      throw _conflict('device_location_locked');
    }
    _enroll(server);
    hasWireGuard = true;
    return _configuration();
  }

  DeviceConfiguration attachWireGuard(String publicKey) {
    if (!deviceExists) throw _notFound;
    if (hasWireGuard && _registeredKey != publicKey) {
      throw _conflict('wireguard_profile_exists');
    }
    _registeredKey = publicKey;
    hasWireGuard = true;
    return _configuration();
  }

  AmneziaWgProfile createAmneziaWg(String server) {
    _admit(server);
    if (deviceExists && server != deviceServer) {
      throw _conflict('device_location_locked');
    }
    final created = !hasAmneziaWg;
    _enroll(server);
    hasAmneziaWg = true;
    return _amneziaWgProfile(created: created);
  }

  void revokeAmneziaWg() {
    if (!deviceExists || !hasAmneziaWg) throw _notFound;
    hasAmneziaWg = false;
  }

  AmneziaWgProfile attachAmneziaWg(String server) {
    if (!deviceExists) throw _notFound;
    if (server != deviceServer) throw _conflict('device_location_locked');
    final created = !hasAmneziaWg;
    hasAmneziaWg = true;
    return _amneziaWgProfile(created: created);
  }

  AmneziaWgProfile readAmneziaWg() {
    if (!deviceExists || !hasAmneziaWg) throw _notFound;
    return _amneziaWgProfile();
  }

  OpenVpnActivation createOpenVpn() {
    if (!deviceExists) throw _notFound;
    if (moveStatus == LocationMigrationStatus.draining) {
      throw _conflict('openvpn_operation_pending');
    }
    hasOpenVpn = true;
    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: 'certificate-not-logged',
      caCertificatePem: 'ca-not-logged',
      tlsCryptV2ClientKey: 'secret-not-logged',
      endpoint: deviceServer == sourceServer.id
          ? '198.51.100.10'
          : '198.51.100.20',
      dns: const ['1.1.1.1'],
      address: '10.20.0.2/24',
      serverName: '$deviceServer.openvpn.internal',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
    );
  }

  DeviceList deviceList() => DeviceList(
    limit: 3,
    devices: [
      if (deviceExists)
        VpnDevice(
          deviceId: deviceId,
          name: 'Audit',
          location: _server(deviceServer),
          hasWireGuardProfile: hasWireGuard,
          hasAmneziaWgProfile: hasAmneziaWg,
          createdAt: null,
        ),
    ],
  );

  LocationMigration move() => moveStatus == null
      ? throw _notFound
      : LocationMigration(
          migrationId: 'migration-$_moves',
          deviceId: deviceId,
          sourceLocationId: _moveSource,
          targetLocationId: _moveTarget,
          status: moveStatus!,
          retryAfterSeconds: 2,
        );

  LocationMigration startMove(String server) {
    if (!deviceExists) throw _notFound;
    if (serversFull.contains(server)) {
      // By design, the tunnel stopped for this change waits for the person.
      recoveryExpected = false;
      throw _conflict('server_full');
    }
    if (serversGone.contains(server)) throw _conflict('target_unavailable');
    if (hasAmneziaWg) throw _conflict('device_location_locked');
    if (moveStatus == LocationMigrationStatus.draining) {
      if (_moveTarget == server) return move();
      throw _conflict('location_migration_in_progress');
    }
    final number = ++_moves;
    _moveSource = deviceServer;
    _moveTarget = server;
    moveStatus = LocationMigrationStatus.draining;
    unawaited(
      delay(2000 + random.nextInt(15000)).then((_) {
        if (_moves != number || moveStatus == null) return;
        moveStatus = LocationMigrationStatus.ready;
        deviceServer = server;
        note('api: the move to $server is over');
      }),
    );
    return move();
  }

  StealthAvailability stealthOffer() => StealthAvailability.fromJson({
    'available': stealthOffered,
    if (stealthOffered) ...{
      'location_ids': [
        if (stealthAdmits) ...[sourceServer.id, targetServer.id],
      ],
      'transports': _stealthTransports,
      'engine': {'name': 'xray-core', 'min_version': _engineVersion},
    },
  });

  StealthGrant stealthEntries(String device) {
    if (!deviceExists || deviceId != device) throw _notFound;
    if (!hasWireGuard) throw _conflict('device_not_wireguard');
    if (!stealthOffered) throw _conflict('stealth_unavailable');
    if (now.isAfter(grantEnd) || grantNumber < validGrant) {
      grantNumber++;
      grantEnd = now.add(const Duration(minutes: 9));
    }
    String after(int minutes) =>
        '${now.add(Duration(minutes: minutes)).toIso8601String().substring(0, 19)}Z';
    return StealthGrant.fromJson({
      'device_id': deviceId,
      'wireguard': {'persistent_keepalive': 19},
      'entries': [
        {
          'entry_id': 'ent_1',
          'address': '203.0.113.1',
          'port': 443,
          'transports': [
            for (final type in _stealthTransports)
              {
                'type': type,
                'uuid':
                    'e62a1d9a-3afb-4d15-b3d4-0dd4854${10000 + grantNumber}',
                'server_name': 'relay.example.test',
                'public_key': _key(3)
                    .replaceAll('+', '-')
                    .replaceAll('/', '_')
                    .replaceAll('=', ''),
                'short_id': 'cafe',
                'fingerprint': 'chrome',
                if (type.endsWith('xhttp')) ...{'path': '/test', 'mode': 'auto'},
              },
          ],
        },
      ],
      'policy': {'max_parallel_connections': 2, 'order': 'as_listed'},
      'refresh_after': after(9),
      'valid_until': after(35),
    });
  }
}

class WorldApi extends audit.ProbeApi {
  WorldApi(this.world);
  final ConnectionWorld world;

  @override
  void close() {}
  @override
  void invalidateBootstrapCache() {}
  @override
  void renewConnections() {}

  /// Like [ApiClient], asks once more with the token of a renewed session.
  Future<T> _call<T>(String token, String request, T Function() answer) async {
    try {
      return await world.call(request, answer, token: token);
    } on ApiException catch (error) {
      final renewed = error.observedHttpStatus == HttpStatus.unauthorized
          ? await retryTokenAfterUnauthorized?.call(token)
          : null;
      if (renewed == null) rethrow;
      return world.call(request, answer, token: renewed);
    }
  }

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) => world.call(
    'renewSession',
    () => world.renewSession(token, requestId),
    needsSession: false,
    commits: true,
  );
  @override
  Future<void> logout(String refreshToken) => world.call(
    'logout',
    () => world.endSession(refreshToken),
    needsSession: false,
  );
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) => world.call('login', () {
    final session = AuthSession(accessToken: world.openSession());
    if (world.caller != world.window) world.dropSession(session.accessToken);
    world.sessionValid = true;
    return session;
  }, needsSession: false);
  @override
  Future<UserProfile> me(String token) =>
      _call(token, 'me', () => audit.account);
  @override
  Future<DnsFilterSettings> dnsFilter(String token) => _call(
    token,
    'dnsFilter',
    () => DnsFilterSettings(adBlocking: world.adBlocking, available: true),
  );
  @override
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) => _call(token, 'setAdBlocking', () {
    world.adBlocking = enabled;
    return DnsFilterSettings(adBlocking: enabled, available: true);
  });
  @override
  Future<void> resendVerificationEmail(String token) =>
      _call(token, 'resendVerificationEmail', () => world.emailsSent++);
  @override
  Future<Subscription> subscription(String token) => _call(
    token,
    'subscription',
    () => Subscription(
      status: world.hasAccess
          ? SubscriptionStatus.active
          : SubscriptionStatus.canceled,
      hasAccess: world.hasAccess,
      renewsAutomatically: false,
      cancelAtPeriodEnd: false,
    ),
  );

  @override
  Future<List<Location>> locations() => world.call(
    'locations',
    () => [
      for (final server in [sourceServer, targetServer])
        if (!world.serversGone.contains(server.id) &&
            !world.serversFull.contains(server.id))
          server,
    ],
    needsSession: false,
  );
  @override
  Future<DeviceList> devices(String token) async {
    try {
      final list = await _call(token, 'devices', () {
        if (world.listFailures > 0) {
          world.listFailures--;
          throw apiRefusal(503, 'service_unavailable');
        }
        return world.listIsLate ? world.staleList!.list : world.deviceList();
      });
      world.listUnread = false;
      return list;
    } catch (_) {
      world.listUnread = true;
      rethrow;
    }
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) => _call(
    token,
    'registerDevice',
    () => world.registerDevice(publicKey, locationId),
  );
  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) => _call(token, 'attachWireGuard', () => world.attachWireGuard(publicKey));
  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) => _call(token, 'revokeDevice', world.removeDevice);

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) =>
      _call(token, 'createAmneziaWg', () => world.createAmneziaWg(locationId));
  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) =>
      _call(token, 'attachAmneziaWg', () => world.attachAmneziaWg(locationId));
  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) => _call(token, 'getAmneziaWg', world.readAmneziaWg);
  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) => _call(token, 'revokeAmneziaWg', world.revokeAmneziaWg);

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => _call(token, 'createOpenVpn', world.createOpenVpn);
  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => _call(token, 'createOpenVpn', world.createOpenVpn);
  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) => _call(token, 'revokeOpenVpn', () => world.hasOpenVpn = false);

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) => _call(token, 'startMove', () => world.startMove(locationId));
  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) => _call(token, 'getMove', world.move);

  @override
  Future<StealthAvailability> getStealth(String token) =>
      _call(token, 'getStealth', world.stealthOffer);
  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) => _call(token, 'requestStealth', () => world.stealthEntries(deviceId));
}

class WorldWireGuard extends audit.ProbeWireGuard {
  WorldWireGuard(this.world);
  final ConnectionWorld world;
  bool _killSwitch = true;

  @override
  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
    bool ipv4Only = false,
  }) {
    _killSwitch = killSwitch;
    world.ipv4Only = ipv4Only;
  }

  @override
  Future<String?> stealthEngineVersion() => _engine(_engineVersion);
  @override
  Future<bool> isAmneziaWgAvailable() => _engine(true);

  Future<T> _engine<T>(T value) async {
    if (world.slowEngines) await world.delay(3000);
    return value;
  }

  bool get _runs =>
      world.tunnel != null && world.tunnel!.protocol != VpnProtocol.openVpn;
  @override
  Future<VpnProtocol?> activeProtocol() async {
    if (world.slowProtocolReads > 0) {
      world.slowProtocolReads--;
      await world.delay(3000);
    }
    return world.read(() {
      if (world.failingProtocolReads > 0) {
        world.failingProtocolReads--;
        throw PlatformException(code: 'broker_response_timeout');
      }
      return world._runsForOther(openVpn: false)
          ? world.otherProtocol
          : _runs
          ? world.tunnel!.protocol
          : world.policyActive && world.policyProtocol != VpnProtocol.openVpn
          ? world.policyProtocol
          : null;
    });
  }

  @override
  Future<bool> isConnected() =>
      world.read(() => world._isConnected(openVpn: false));
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() =>
      world.read(() => world.protection(openVpn: false));
  @override
  Future<bool> isNetworkProtectionActive() =>
      world.read(
        () => world.protection(openVpn: false, asksOnlyIfActive: true).active,
      );
  @override
  Future<TrafficStatistics?> trafficStatistics() async => world.up
      ? TrafficStatistics(received: world.now.second * 1000, sent: 10)
      : null;

  @override
  Future<void> prepareNetworkProtection() =>
      world.prepare(VpnProtocol.wireGuard, _killSwitch);
  @override
  Future<void> prepareStealthConnection() =>
      world.prepare(VpnProtocol.stealth, _killSwitch);
  @override
  Future<void> prepareAmneziaWgConnection() =>
      world.prepare(VpnProtocol.amneziaWg, _killSwitch);

  // See [ConnectionWorld._configuration].
  static String _server(String key) => base64.decode(key).first % 10 == 2
      ? sourceServer.id
      : targetServer.id;
  static int _keys(String key) => base64.decode(key).first ~/ 10;

  @override
  Future<void> connect(DeviceConfiguration configuration) => world.command(() {
    world.checkKey();
    return world.connect(
      VpnProtocol.wireGuard,
      _server(configuration.serverPublicKey),
      _killSwitch,
      keys: _keys(configuration.serverPublicKey),
    );
  });
  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) => world.command(
    () => world.connect(
      VpnProtocol.amneziaWg,
      configuration.locationId,
      _killSwitch,
      keys: base64.decode(configuration.serverPublicKey).first - 100,
    ),
  );
  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) => world.command(() async {
    world.checkKey();
    // The service refuses an activation made for another key at once.
    if (clientPublicKey != world.wireGuardKey) {
      throw PlatformException(code: 'key_unavailable');
    }
    final uuid = attempt['uuid']! as String;
    await world.connect(
      VpnProtocol.stealth,
      _server(configuration.serverPublicKey),
      _killSwitch,
      keys: _keys(configuration.serverPublicKey),
      grant: int.parse(uuid.substring(uuid.length - 5)) - 10000,
    );
  });
  @override
  Future<bool> reconnect() =>
      world.resume(openVpn: false, killSwitch: _killSwitch);
  @override
  Future<bool> cancelConnect() => world.cancelConnect();
  @override
  Future<void> disconnect() => world.disconnect(openVpn: false);
  @override
  Future<void> suspendForMigration() => world.suspend(openVpn: false);

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    world.checkKey();
    return world.wireGuardKey;
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async =>
      world.amneziaWgKey;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async =>
      world.checkKey();
  @override
  Future<void> recreateIdentityForAccount(String accountId) =>
      world.renewWireGuardIdentity(replacing: true);
  @override
  Future<void> resetIdentity() => world.renewWireGuardIdentity();
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) =>
      world.renewAmneziaWgIdentity();
}

class WorldOpenVpn extends audit.ProbeOpenVpn {
  WorldOpenVpn(this.world);
  final ConnectionWorld world;
  bool _killSwitch = true;

  @override
  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
    bool ipv4Only = false,
  }) => _killSwitch = killSwitch;

  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<bool> isConnected() =>
      world.read(() => world._isConnected(openVpn: true));
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() =>
      world.read(() => world.protection(openVpn: true));
  @override
  Future<bool> isNetworkProtectionActive() =>
      world.read(
        () => world.protection(openVpn: true, asksOnlyIfActive: true).active,
      );

  @override
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async => 'csr-renewed';
  @override
  Future<void> prepareNetworkProtection() =>
      world.prepare(VpnProtocol.openVpn, _killSwitch);
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) => world.command(
    () => world.connect(
      VpnProtocol.openVpn,
      activation.endpoint == '198.51.100.10'
          ? sourceServer.id
          : targetServer.id,
      _killSwitch,
    ),
  );
  @override
  Future<bool> reconnect() =>
      world.resume(openVpn: true, killSwitch: _killSwitch);
  @override
  Future<bool> cancelConnect() => world.cancelConnect();
  @override
  Future<void> disconnect() => world.disconnect(openVpn: true);
  @override
  Future<void> suspendForMigration() => world.suspend(openVpn: true);
  @override
  Future<void> deleteProfile() => world.deleteOpenVpnProfile();
}

class WorldWindow extends audit.ProbeWindow {
  void Function(String notification)? onNotification;
  @override
  Future<String?> physicalNetworkId() async => 'physical-1';
  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<bool> isLaunchAtStartupBlocked() async => false;
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => onNotification?.call('$title: $message');
}
