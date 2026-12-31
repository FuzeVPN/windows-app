// SPDX-License-Identifier: MPL-2.0
// Plays a sequence of presses and events on the real controller, in the
// simulated world of connection_world.dart, and checks what the person sees.
import 'dart:async';
import 'dart:math';

// flutter_test brings it, in the version of the SDK.
// ignore: depend_on_referenced_packages
import 'package:fake_async/fake_async.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/block_messages.dart';
import 'package:fuzevpn_windows/core/diagnostics_controller.dart';
import 'package:fuzevpn_windows/core/diagnostics_models.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart'
    show otherSessionMessage;
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/session_renewal.dart';
import 'package:fuzevpn_windows/core/tray_controller.dart';
import 'package:fuzevpn_windows/core/window_bridge.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';
import 'package:fuzevpn_windows/l10n/app_localizations.dart';

import 'audit_fixtures.dart' as audit;
import 'connection_world.dart';
import 'shown_state.dart';

/// Where a sequence begins.
enum Start {
  /// A PC the account does not know yet.
  fresh,
  connected,

  /// Connected, then the server went silent and the tunnel was lost.
  lost,

  /// Connected, then the network of the PC went away.
  offline,

  /// Connected, then Windows restarted: a kill switch blocks at launch.
  restarted,
}

class Settings {
  const Settings(
    this.protocol, {
    this.start = Start.connected,
    this.killSwitch = true,
    this.automaticReconnect = true,
    this.launchConnect = false,
    this.cancelSupported = true,
    this.renewable = false,
    this.other = VpnProtocol.wireGuard,
    this.seed = 1,
  });
  final VpnProtocolPreference protocol;
  final Start start;
  final bool killSwitch;
  final bool automaticReconnect;
  final bool launchConnect;
  final bool cancelSupported;

  /// See [ConnectionWorld.renewable].
  final bool renewable;

  /// What the other Windows account connects with.
  final VpnProtocol other;

  /// Draws the length of each native and API answer.
  final int seed;

  @override
  String toString() =>
      '${protocol.name}, ${start.name}, '
      '${killSwitch ? '' : 'no '}kill switch, '
      '${automaticReconnect ? '' : 'no '}automatic reconnection'
      '${launchConnect ? ', connects at launch' : ''}'
      '${cancelSupported ? '' : ', older service'}'
      '${renewable ? ', renewed session' : ''}'
      '${other == VpnProtocol.wireGuard ? '' : ', other account with ${other.name}'}'
      ', seed $seed';
}

/// One press or event of [moves], [after] tenths of a second after the last.
typedef Step = ({int after, String move});

String describe(List<Step> steps) =>
    steps.map((step) => '+${step.after / 10} s ${step.move}').join(', ');

/// Everything the person can press and everything that can happen around.
final Map<String, void Function(SequenceRun run)> moves = {
  // The person.
  'press main button': (run) => run.pressMain(),
  'press main button twice': (run) => run
    ..pressMain()
    ..advance(3)
    ..pressMain(),
  'press Retry': (run) => run.pressRetry(),
  'press card button': (run) => run.pressCard(),
  'press Stop': (run) => run.pressStop(),
  'choose the other server': (run) => run.chooseServer(targetServer),
  'choose the same server': (run) => run.chooseServer(sourceServer),
  'choose a server, not confirmed': (run) =>
      run.chooseServer(targetServer, confirm: false),
  for (final value in VpnProtocolPreference.values)
    'choose ${value.name}': (run) => run.chooseProtocol(value),
  'choose another protocol while blocked': (run) => run.leaveAmneziaWg(),
  'toggle kill switch': (run) => run.setting(
    (app) => app.setKillSwitch(!app.killSwitchEnabled),
    protection: true,
  ),
  'toggle IPv4 only': (run) => run.setting(
    (app) => app.setIpv4Only(!app.ipv4OnlyEnabled),
    protection: true,
  ),
  'toggle automatic reconnection': (run) => run.setting((app) {
    // What was lost before stays with the person.
    run.world.recoveryExpected = false;
    return app.setAutomaticReconnect(!app.automaticReconnectEnabled);
  }),
  'toggle connection at launch': (run) => run.setting(
    (app) => app.setAutoConnectOnLaunch(!app.autoConnectOnLaunch),
  ),
  'sign out': (run) => run.signOut(),
  'remove this PC': (run) => run.removeThisPc(),
  'refresh devices': (run) =>
      run.whenSignedIn((app) => app.refreshDevices()),
  'refresh account': (run) =>
      run.whenSignedIn((app) => app.refreshSubscription()),
  'refresh servers': (run) =>
      run.whenSignedIn((app) => app.refreshLocations()),
  'reopen the window': (run) => run.reopen(10),
  'reopen the window later': (run) => run.reopen(300),

  // The PC and its network.
  'tunnel forgotten': (run) => run.world.forgetTunnel(),
  'network cut': (run) => run.change(() => run.world.network = false),
  'network back': (run) {
    if (run.world.network) return;
    run
      ..change(() => run.world.network = true)
      ..event(WindowsConnectivityEvent.networkAvailable);
  },
  'network changed': (run) =>
      run.event(WindowsConnectivityEvent.networkAvailable),
  'PC resumed': (run) => run.event(WindowsConnectivityEvent.systemResumed),
  'standby ended': (run) => run.event(WindowsConnectivityEvent.standbyEnded),
  'service stopped': (run) => run.world.stopService(4),
  'service stopped for long': (run) => run.world.stopService(90),
  'service answers slowly': (run) => run.world.slowReads = true,
  'state unreadable for a minute': (run) => run.world.unreadableUntil =
      run.world.elapsed() + const Duration(minutes: 1),
  // Which read that is depends on the seed.
  'two states unanswered': (run) =>
      run.world.unansweredReads = (1 + run.settings.seed % 8, 2),
  'engines found slowly': (run) => run.world.slowEngines = true,
  'protocol read slow': (run) => run.world.slowProtocolReads = 1,
  'protocol read fails': (run) => run.world.failingProtocolReads = 1,
  'other Windows user': (run) => run.otherUser(blocks: true),
  'other Windows user, no kill switch': (run) => run.otherUser(blocks: false),
  'other Windows user once the VPN is free': (run) =>
      run.world.otherWaits = (protocol: run.settings.other, up: true),
  'other Windows user blocks once the VPN is free': (run) =>
      run.world.otherWaits = (protocol: run.settings.other, up: false),
  'other Windows user after a release': (run) => run
    ..world.releaseForAnotherAccount()
    ..otherUser(blocks: true, after: 2),
  'other Windows user loses its tunnel': (run) => run.world.otherUp = false,
  'other Windows user released': (run) => run.releaseOther(),
  'other Windows user gone between two reads': (run) =>
      run.world.otherLeavesOnceRead = true,
  'other Windows user gone': (run) => run.world.otherLeaves(),
  'local key lost': (run) => run.world.loseWireGuardKey(),
  'local key unreadable': (run) => run.world.keyUnreadable = true,
  'clock ten minutes ahead': (run) =>
      run.world.clockError = const Duration(minutes: 10),
  'clock set right': (run) => run.world
    ..clockWentBack |= run.world.clockError > Duration.zero
    ..clockError = Duration.zero,

  // The servers.
  'server silent': (run) => run.change(
    () => run.world.silentServers.add(
      run.world.tunnel?.location ?? run.world.deviceServer,
    ),
  ),
  'all servers silent': (run) => run.change(
    () => run.world.silentServers.addAll([sourceServer.id, targetServer.id]),
  ),
  'servers answer': (run) => run.change(() {
    run.world.silentServers.clear();
    run.world.blockedProtocols.clear();
  }),
  'WireGuard blocked': (run) =>
      run.change(() => run.world.blockedProtocols.add(VpnProtocol.wireGuard)),
  'direct protocols blocked': (run) => run.change(
    () => run.world.blockedProtocols.addAll([
      VpnProtocol.wireGuard,
      VpnProtocol.amneziaWg,
    ]),
  ),
  'server keys renewed': (run) => run.world.renewServerKeys(),
  'Stealth entries renewed': (run) => run.world.renewStealthEntries(),

  // The API and the account.
  'API silent': (run) => run.world.api = ApiMode.silent,
  'API failing': (run) => run.world.api = ApiMode.failing,
  'API slow': (run) => run.world.api = ApiMode.slow,
  'API unstable': (run) => run.world.api = ApiMode.flaky,
  'API back': (run) => run.world.api = ApiMode.ok,
  'session refused': (run) {
    run.world
      ..sessionValid = false
      ..recoveryExpected = false;
  },
  'subscription ended': (run) => run.change(() {
    run.world.hasAccess = false;
  }, endsRecovery: true),
  'subscription back': (run) => run.change(() => run.world.hasAccess = true),
  // What a running command does was asked for before. A sign-in may add a PC
  // that this window never saw in the account.
  'PC removed from the account': (run) => run.world
    ..removeDevice()
    ..removed =
        !run.app.isConnectionBusy &&
        !run.app.isSigningIn &&
        run.app.currentDeviceId != null,
  'WireGuard profile removed': (run) =>
      run.change(() => run.world.hasWireGuard = false),
  'AmneziaWG profile removed': (run) =>
      run.change(() => run.world.hasAmneziaWg = false),
  'OpenVPN profile removed': (run) =>
      run.change(() => run.world.hasOpenVpn = false),
  'server retired': (run) => run.change(
    () => run.world.serversGone.add(run.world.deviceServer),
    endsRecovery: true,
  ),
  'server full': (run) => run.world.serversFull.add(sourceServer.id),
  'other server full': (run) => run.world.serversFull.add(targetServer.id),
  'servers offered again': (run) => run.change(() {
    run.world.serversGone.clear();
    run.world.serversFull.clear();
  }),
  'Stealth closed': (run) => run.world.stealthOffered = false,
  'Stealth without this server': (run) => run.world.stealthAdmits = false,
  'Stealth offered again': (run) =>
      run.world.stealthOffered = run.world.stealthAdmits = true,
  'device list late': (run) => run.world.keepDeviceList(20),
  'device list fails twice': (run) => run.world.listFailures = 2,

  // The next request of one kind fails once.
  for (final (operation, code) in serviceFaults)
    '$operation fails: $code': (run) => run.world.faults[operation] = code,
  for (final (request, status, code, wait) in apiRefusals)
    '$request refused: $status $code': (run) => run.world.refusals[request] =
        apiRefusal(status, code, retryAfter: wait),
  'storage write fails': (run) => run.storeWritesToFail = 2,
  'storage read fails': (run) => run.storeReadsToFail = 2,

  // The protection goes, or part of it, and nobody tells the window.
  'tunnel interface removed': (run) => run.world.removeInterface(),
  'released by an administrator': (run) => run.world.releaseForAnotherAccount(),

  // Something on the network answers in place of the API.
  'API behind a filter': (run) => run.world.api = ApiMode.filtered,

  // The network comes back a few seconds after the PC.
  'PC asleep for two hours': (run) =>
      run.sleep(const Duration(hours: 2), networkBackIn: 60),
};

/// The operations of the service, as [ConnectionWorld.faults] names them.
const serviceFaults = [
  ('prepare', 'network_protection_failed'),
  ('prepare', 'broker_unavailable'),
  ('prepare answer', 'broker_response_timeout'),
  ('prepareOpenVpn answer', 'broker_response_timeout'),
  ('connect', 'tunnel_failure'),
  ('connect', 'stealth_transport_failed'),
  ('connect', 'endpoint_resolution_failed'),
  ('connect', 'broker_response_timeout'),
  ('connect', 'key_unavailable'),
  ('connectOpenVpn', 'openvpn_connection_failed'),
  ('connectOpenVpn', 'openvpn_certificate_expired'),
  ('connectOpenVpn', 'openvpn_client_certificate_rejected'),
  ('connectOpenVpn', 'broker_response_timeout'),
  ('answer', 'broker_response_timeout'),
  ('disconnect', 'broker_response_timeout'),
  ('disconnect', 'network_protection_failed'),
  ('disconnect answer', 'broker_response_timeout'),
  ('suspend', 'broker_response_timeout'),
];

const apiRefusals = [
  ('registerDevice', 429, 'rate_limited', 30),
  ('registerDevice', 409, 'device_limit', null),
  ('registerDevice', 409, 'device_identity_revoked', null),
  ('registerDevice', 503, 'node_unavailable', null),
  ('registerDevice', 503, 'capacity_unavailable', null),
  ('registerDevice', 503, 'service_unavailable', null),
  ('attachWireGuard', 503, 'node_unavailable', null),
  ('attachWireGuard', 429, 'rate_limited', 60),
  ('attachWireGuard', 404, 'not_found', null),
  ('attachAmneziaWg', 503, 'node_unavailable', null),
  ('attachAmneziaWg', 409, 'device_identity_revoked', null),
  ('attachAmneziaWg', 429, 'rate_limited', 60),
  ('createAmneziaWg', 503, 'node_unavailable', null),
  ('getAmneziaWg', 503, 'service_unavailable', null),
  ('createOpenVpn', 409, 'openvpn_operation_pending', null),
  ('createOpenVpn', 503, 'openvpn_signer_unavailable', null),
  ('createOpenVpn', 429, 'rate_limited', 20),
  ('startMove', 503, 'service_unavailable', null),
  ('getMove', 503, 'service_unavailable', null),
  ('devices', 503, 'service_unavailable', null),
  ('locations', 503, 'service_unavailable', null),
  ('me', 503, 'service_unavailable', null),
  ('me', 429, 'rate_limited', 30),
  ('getStealth', 503, 'service_unavailable', null),
  ('requestStealth', 409, 'stealth_unavailable', null),
  ('requestStealth', 429, 'rate_limited', 60),
  ('requestStealth', 503, 'service_unavailable', null),
  ('requestStealth', 404, 'not_found', null),
  ('subscription', 503, 'service_unavailable', null),
];

class _Diagnostics extends DiagnosticsController {
  @override
  void recordTerminalError(
    DiagnosticError error, {
    String protocol = 'unknown',
    String state = 'error',
    bool terminal = true,
  }) {}
}

class _Updates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _ReleaseBridge extends RuntimeReleaseBridge {
  const _ReleaseBridge(this.world);
  final ConnectionWorld world;

  @override
  Future<({RuntimeReleaseStatus status, int? windowsError})>
  releaseRuntimeAsAdministrator() async {
    await world.delay(3000);
    world.otherAccount = false;
    return (status: RuntimeReleaseStatus.released, windowsError: null);
  }
}

class SequenceRun {
  SequenceRun(this.settings, this.steps, {this.course});
  final Settings settings;
  final List<Step> steps;

  /// Played in place of [steps] and of what checks their end.
  final void Function(SequenceRun run)? course;

  late ConnectionWorld world;
  late WorldWindow _window;
  late FakeAsync _clock;
  Duration _slept = Duration.zero;
  AppController? _app;
  AppController get app => _app!;

  /// The secure store of Windows, and what it refuses next.
  final _stored = <String, String>{};
  Map<String, String> get stored => Map.of(_stored);
  int storeReadsToFail = 0;
  int storeWritesToFail = 0;

  /// What the last press led to while something was still missing, and what
  /// was missing: only for the reports of an exploration.
  (String, String)? outcome;

  /// The window has shown a tunnel, a block or a failure of this account, or
  /// was about to connect when an administrator released its VPN, and has told
  /// nothing of its end.
  bool _mayLose = false;

  /// It rested at least once over a tunnel that a prepared block holds.
  bool restedOnHeldTunnel = false;

  late TrayController _tray;

  /// The state that the last Windows notification told, or a tunnel that the
  /// window opened over, until the person asks for another one: nothing else
  /// tells of it while the window is hidden.
  VpnStatus? _told;

  /// A notification told the block since the VPN was last up: the failures of
  /// one loss are told once each.
  bool _toldBlock = false;

  /// The person asked for a connection, and no notification told its outcome.
  bool _awaitsOutcome = false;

  /// What the open window shows, read in the frame that follows each change
  /// that it is told of.
  Map<String, Object?>? _drawn;
  Timer? _frame;

  /// Where the open window runs: see [ConnectionWorld.window].
  Zone _zone = Zone.current;
  int _busySeconds = 0;
  int _connectionsAsked = 0;
  int _stopsAsked = 0;

  /// The person left the account.
  bool _signsOut = false;

  /// A window closed since then, and Windows erased all it was asked to: the
  /// next one opens without that account.
  bool _leftForGood = false;
  bool _storeKeepsSession = false;
  bool _storeFailed = false;

  /// The server ended a session that Windows could not erase, or refuses it.
  bool get _sessionOver =>
      !world.sessionValid || _signsOut && _storeKeepsSession;

  /// The person chose another protocol after the failure on screen.
  bool _protocolChosen = false;

  SimulatedTunnel? get _workingTunnel => world.up ? world.tunnel : null;

  /// The one that worked when the last command began.
  SimulatedTunnel? _keptTunnel;

  /// Lost before this window opened: it may not say so.
  SimulatedTunnel? _lostBeforeOpening;

  // ----- The course of a sequence.

  /// Returns what broke a rule, as (rule, detail). The zone of a test records
  /// a stack trace for each callback, which takes longer than the sequence:
  /// this one leaves them as they are.
  List<(String, String)> play() => runZoned(
    _play,
    zoneSpecification: ZoneSpecification(
      registerCallback: <R>(_, _, _, callback) => callback,
      registerUnaryCallback: <R, T>(_, _, _, callback) => callback,
      registerBinaryCallback: <R, T1, T2>(_, _, _, callback) => callback,
      errorCallback: (_, _, _, _, _) => null,
    ),
  );

  List<(String, String)> _play() {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    fakeAsync((async) {
      _clock = async;
      world = ConnectionWorld(
        seed: settings.seed,
        elapsed: () => async.elapsed + _slept,
        cancelSupported: settings.cancelSupported,
        renewable: settings.renewable,
      );
      messenger.allMessagesHandler = (channel, handler, message) =>
          _platformAnswer(channel, message);
      runZonedGuarded(() {
        _begin();
        if (course case final course?) return course(this);
        for (final step in steps) {
          advance(step.after);
          world.note('> ${step.move}');
          moves[step.move]!(this);
        }
        _end();
      }, _uncaught);
      world.serviceReturn?.cancel();
      if (_app != null) _dispose();
      async.elapse(const Duration(minutes: 3));
      messenger.allMessagesHandler = null;
    });
    return world.violations;
  }

  void _begin() {
    final store = SecureStore();
    final known = settings.start != Start.fresh;
    world.deviceExists = known;
    unawaited(() async {
      await store.saveToken(world.openSession());
      await store.saveVpnProtocol(
        settings.protocol == VpnProtocolPreference.automatic
            ? 'auto'
            : settings.protocol.name.toLowerCase(),
      );
      await store.saveSelectedLocation(sourceServer.id);
      if (known) {
        await store.saveCurrentDeviceId(firstDeviceId);
        await store.saveDeviceAccount(firstDeviceId, audit.account.userId);
      }
      await store.saveSecuritySettings(
        SecuritySettings(
          killSwitch: settings.killSwitch,
          dnsProtection: true,
          webRtcProtection: true,
          automaticReconnect: settings.automaticReconnect,
        ),
      );
      await store.saveAutoConnectOnLaunch(settings.launchConnect);
      await store.saveWindowsNotifications(true);
      await store.saveAppLanguage(AppLanguage.french.storageValue);
    }());
    _clock.flushMicrotasks();
    if (settings.launchConnect) world.wantsVpn = true;
    _open();
    advance(30);
    if (settings.start == Start.fresh) return;
    settle(60);
    if (!world.up) {
      pressMain();
      settle(60);
    }
    if (!world.up) world.violate('the sequence cannot begin', _state);
    switch (settings.start) {
      case Start.fresh || Start.connected:
        break;
      case Start.lost:
        moves['server silent']!(this);
        advance(210);
      case Start.offline:
        moves['network cut']!(this);
        advance(210);
      case Start.restarted:
        _close();
        world
          ..stopService(1)
          ..startService();
        _reopened();
        _open();
        advance(30);
    }
  }

  void _end() {
    // Nothing changes any more: each command and observation ends.
    advance(900);
    final callsBefore = world.apiCalls;
    advance(900);
    // A sign-out reads the state many times, one after the other: it ends, but
    // minutes later when each answer takes seconds.
    if (world.slowReads) settle(240);
    checkSettled('at rest');
    if (world.apiCalls - callsBefore > 40) {
      world.violate('calls the API without end', _state);
    }

    // The network, the API and the service work again.
    world.note('=== network, API and service back');
    storeReadsToFail = storeWritesToFail = 0;
    world
      ..api = ApiMode.ok
      ..faults.clear()
      ..refusals.clear()
      ..listFailures = 0
      ..slowReads = false
      ..unreadableUntil = Duration.zero
      ..unansweredReads = (0, 0)
      ..slowEngines = false
      ..slowProtocolReads = 0
      ..failingProtocolReads = 0
      ..staleList = null
      ..otherAccount = false
      ..otherWaits = null
      ..otherLeavesOnceRead = false
      ..startService();
    final cut = !world.network;
    world.network = true;
    world.noticeChange();
    if (cut) event(WindowsConnectivityEvent.networkAvailable);
    advance(1500);
    checkSettled('network and API back');
    if (missing.isNotEmpty) {
      if (!world.up) {
        final asked = _connectionsAsked;
        _pressOffered();
        settle(240);
        if (asked == _connectionsAsked && !world.up) {
          // That one only read a state or an account again.
          _pressOffered();
          settle(240);
        }
        if (!world.up) _checkReason();
        // An automatic attempt may follow. It must not hide the reason.
        advance(1000);
        if (!world.up) _checkReason();
        checkSettled('after a press with something missing');
        // Without a block, only a few attempts follow the return of the
        // network: what came back after them waits for the person.
        if (!world.blocks) world.recoveryExpected = false;
      }
      _returnEverything();
      advance(1500);
      checkSettled('everything back');
    }
    // A refusal of the API holds for five minutes, the last attempts are 90
    // seconds apart.
    for (var left = 45; left > 0 && _connectsByItself(cut: cut); left--) {
      advance(100);
    }
    if (_connectsByItself(cut: cut)) {
      world.violate('never connects again by itself', _state);
    }

    // One press connects, whatever happened before.
    if (!world.up) _connects('after the return');
    checkSettled('after the return');
    if (_stopOffered) {
      pressStop();
      settle(60);
      if (world.up || world.policyActive) {
        world.violate('the stop has no effect', _state);
      }
      if (app.vpnStatus != VpnStatus.disconnected) {
        world.violate('does not show the stop', _state);
      }
    }
    advance(600);
    checkSettled('after the stop');
    _connects('after the stop');
    checkSettled('at the end');
    _checkSessions();
  }

  int get _sessionsLeft => world.sessionsLeft([
    for (final MapEntry(:key, :value) in _stored.entries)
      if (key != SessionRevocationStore.key) value,
  ]);

  /// A session the person left is over on the server too, whatever answered
  /// when it was asked to end it: what Windows did not keep excepted.
  void _checkSessions() {
    if (!settings.renewable || _storeFailed) return;
    for (var turn = 0; turn < 3 && _sessionsLeft > 0; turn++) {
      // Sent again every five minutes at most, by the next use of the account.
      advance(3100);
      whenSignedIn((app) => app.refreshDevices());
      advance(100);
    }
    if (_sessionsLeft > 0) {
      world.violate('leaves a session open on the server', _state);
    }
  }

  /// A lost tunnel is due to come back without the person.
  bool _connectsByItself({required bool cut}) =>
      !world.up &&
      world.recoveryExpected &&
      app.automaticReconnectEnabled &&
      app.deviceEnrollmentIssue == null &&
      !_asksForServer &&
      (world.blocks || cut) &&
      // By design, a window opened over a block does not verify the account by
      // itself: only what the PC still has can bring the tunnel back.
      (app.profile != null ||
          world.resumesWithoutApi &&
              (app.protocolPreference == VpnProtocolPreference.automatic ||
                  app.protocolPreference.name == world.lastProtocol?.name));

  /// What the last known obstacles of the world are.
  Set<String> get missing => {
    if (!world.hasAccess) 'subscription',
    if (world.silentServers.isNotEmpty) 'silent ${world.silentServers}',
    if (world.blockedProtocols.isNotEmpty) 'blocked protocols',
    if (world.serversGone.isNotEmpty) 'retired ${world.serversGone}',
    if (world.serversFull.isNotEmpty) 'full ${world.serversFull}',
    if (!world.stealthOffered) 'Stealth',
    if (!world.stealthAdmits) 'Stealth servers',
  };

  void _returnEverything() {
    world.note('=== everything back');
    world
      ..hasAccess = true
      ..stealthOffered = true
      ..stealthAdmits = true
      ..silentServers.clear()
      ..blockedProtocols.clear()
      ..serversGone.clear()
      ..serversFull.clear()
      ..noticeChange();
  }

  /// The button that connects, whichever the window offers. [chooses] when the
  /// person first chooses a server, if none is chosen any more.
  void _pressOffered({bool chooses = true}) {
    // The main button would stop an attempt in progress.
    for (var left = 90; left > 0 && app.isConnectionBusy; left--) {
      advance(10);
    }
    if (world.up || pressCard()) return;
    if (chooses && app.profile != null && app.selectedLocation == null) {
      // « Choisissez un emplacement » is an answer of its own.
      _run(app.refreshLocations);
      advance(20);
      chooseServer(
        app.locations.contains(sourceServer)
            ? sourceServer
            : app.locations.firstOrNull ?? sourceServer,
      );
      settle(60);
      if (world.up) return;
    }
    if (app.offersRetryWhileBlocked) return pressRetry();
    if (app.requiresExplicitDisconnect && !app.runtimeVerificationPending) {
      pressStop();
      settle(60);
    }
    pressMain();
  }

  void _connects(String when) {
    for (var press = 1; press <= 4 && !world.up; press++) {
      final asked = _connectionsAsked;
      final account =
          app.profile != null || app.savedSessionVerificationPending;
      // The former server is offered again: it needs no other choice.
      _pressOffered(chooses: press > 1);
      settle(240);
      if (press == 1 &&
          !world.up &&
          asked != _connectionsAsked &&
          account &&
          !_offersCard &&
          !_asksToSignIn) {
        world.violate(
          'the first press does not connect',
          '$when « ${app.errorMessage} » $_state',
        );
      }
    }
    if (!world.up || app.vpnStatus != VpnStatus.connected) {
      world.violate('cannot connect any more', '$when $_state');
    }
  }

  // ----- Time.

  void advance(int tenths) {
    for (var left = tenths * 100; left > 0;) {
      final piece = min(left, 1000);
      _clock.elapse(Duration(milliseconds: piece));
      left -= piece;
      if (_app?.isConnectionBusy ?? false) {
        if (piece == 1000 && ++_busySeconds == 240) {
          world.violate('a command never ends', _state);
        }
      } else {
        _busySeconds = 0;
      }
    }
  }

  /// Until the command and what follows it end, [seconds] at most.
  void settle(int seconds) {
    advance(10);
    for (var left = seconds, quiet = 0; left > 0 && quiet < 2; left--) {
      final waits =
          app.isConnectionBusy ||
          app.isSigningIn ||
          app.isSigningOut ||
          app.isLocationMigrationActive;
      quiet = waits ? 0 : quiet + 1;
      advance(10);
    }
  }

  // ----- The window.

  void _open() {
    _window = WorldWindow();
    final number = world.window;
    _zone = Zone.current.fork(
      zoneValues: {ConnectionWorld.windowKey: number},
      specification: ZoneSpecification(
        handleUncaughtError: (_, _, _, error, stack) {
          // Its process is gone.
          if (number == world.window) _uncaught(error, stack);
        },
      ),
    );
    final created = _zone.run(
      () => AppController(
        api: WorldApi(world),
        store: SecureStore(),
        wireguard: WorldWireGuard(world),
        openVpn: WorldOpenVpn(world),
        window: _window,
        updates: _Updates(),
        diagnostics: _Diagnostics(),
        now: () => world.shownTime,
        elapsed: world.elapsed,
      ),
    );
    _app = created;
    world.reconnects = () =>
        created.automaticReconnectEnabled &&
        // It may not have seen a tunnel that came back for a moment.
        (!world.returnedAlone || created.vpnStatus == VpnStatus.connected);
    var knowsTunnel = false;
    world.knowsTunnel = () => knowsTunnel;
    // What this window learns from now on.
    world
      ..readOther = world.knowsOther = false
      ..asked = () => created.isUserConnectRunning;
    (VpnStatus, String?)? shown;
    var busy = false;
    var released = false;
    created.addListener(() {
      _frame ??= Timer(const Duration(milliseconds: 16), () {
        _frame = null;
        _drawn = shownState(created);
        if (created.runtimeOwnedByAnotherUser ||
            created.errorMessage == otherSessionMessage) {
          world.knowsOther = true;
        }
      });
      if (created.vpnStatus != VpnStatus.disconnected) knowsTunnel = true;
      if (created.vpnStatus == VpnStatus.connected) {
        world.tunnel?.followed = true;
      }
      if (const {
            VpnStatus.connected,
            VpnStatus.blocked,
            VpnStatus.error,
          }.contains(_own(created)) ||
          created.releasedByAdministrator && !released) {
        _mayLose = true;
      }
      released = created.releasedByAdministrator;
      if (created.runtimeOwnedByAnotherUser &&
          !created.isConnectionBusy &&
          created.tunnelLocationId != null) {
        world.violate('gives a server to the VPN of another account', _state);
      }
      if (created.runtimeOwnedByAnotherUser && world.owned) {
        world.violate('takes its own VPN for the one of another', _state);
      }
      if (created.isConnectionBusy && !busy) _keptTunnel = _workingTunnel;
      busy = created.isConnectionBusy;
      if (!busy) world.asksToConnect = false;
      if (!busy &&
          !created.isSigningOut &&
          created.isInitialized &&
          !created.runtimeOwnedByAnotherUser &&
          created.vpnStatus == VpnStatus.connected) {
        _told ??= VpnStatus.connected;
      }
      // Only the person can go on.
      if (_offersCard ||
          (created.errorMessage?.contains('Déconnectez-vous avant') ??
              false) ||
          !busy &&
              _asksForServer &&
              world.serversFull.length + world.serversGone.length > 0) {
        world.recoveryExpected = false;
      }
      final (status, message) = (created.vpnStatus, created.errorMessage);
      if (world.stopped &&
          const {VpnStatus.preparing, VpnStatus.connecting}.contains(status)) {
        world.violate('shows an attempt after a confirmed stop', _state);
      }
      if ((status, message) == shown) return;
      shown = (status, message);
      world.note('shown: ${status.name}${message == null ? '' : ' « $message »'}');
    });
    _window.onNotification = (notification) {
      if (notification.startsWith('VPN déconnecté') && world.stoppedHere) {
        world.violate('presents as a loss a VPN that it stopped', _state);
      }
      if (world.otherAccount &&
          notification.startsWith('VPN connecté') &&
          !notification.contains('autre session')) {
        world.violate('tells the VPN of another account as its own', _state);
      }
      // The one of another account may have ended since it was read.
      if (notification.startsWith('VPN connecté') &&
          !world.hadTunnel &&
          !world.otherAccount &&
          !notification.contains('autre session')) {
        world.violate('tells a connection that nothing carries', _state);
      }
      if (notification.startsWith('VPN déconnecté') && !_mayLose) {
        world.violate('tells a loss when nothing was left to lose', _state);
      }
      _told = _own(created);
      _mayLose = _told != VpnStatus.disconnected;
      _toldBlock =
          _told == VpnStatus.blocked ||
          _toldBlock && _told != VpnStatus.connected;
      _awaitsOutcome = false;
      world.note('notified: ${notification.replaceAll('\n', ' ')}');
    };
    _tray = TrayController(created, window: _window);
    _run(() async {
      await _tray.initialize();
      await created.initialize();
      return null;
    });
  }

  void _close() {
    world.window++;
    _dispose();
  }

  void _dispose() {
    _tray.dispose();
    app.dispose();
    _app = null;
    _frame?.cancel();
    _frame = _drawn = null;
    _told = null;
    _toldBlock = _mayLose = false;
    _awaitsOutcome = false;
  }

  void reopen(int closedTenths) {
    final launches = app.autoConnectOnLaunch;
    // Nobody closes it sooner after that press.
    if (_signsOut) _clock.elapse(const Duration(milliseconds: 300));
    if (app.isSigningIn) world.dropSessionsOutOf(_stored.values);
    _close();
    advance(closedTenths);
    if (world.pendingCommands == 0) world.stopAsked = false;
    if (launches || world.blocks || world.up || world.connecting) {
      world.stopped = false;
    }
    // The person set that window to connect.
    if (launches) world.released = false;
    world.opensToConnect = launches;
    _reopened();
    _open();
  }

  void _reopened() {
    _leftForGood = _signsOut && !_storeKeepsSession;
    // Neither a block nor the protection of a tunnel: nothing tells the
    // window that there was one.
    if (!world.blocks && (world.tunnel == null || !world.policyActive)) {
      world.recoveryExpected = false;
    }
    _lostBeforeOpening = world.up ? null : world.tunnel;
  }

  void _run(Future<Object?> Function() action) =>
      _zone.run(() => unawaited(action()));

  void _uncaught(Object error, StackTrace stack) {
    final place = '$stack'
        .split('\n')
        .where((line) => line.contains('fuzevpn_windows'))
        .take(8)
        .join('\n');
    world.violate('throws', '$error\n$place');
  }

  void event(WindowsConnectivityEvent event) {
    if (_window.listener case final listener?) _run(() => listener(event));
  }

  /// Something changes around the tunnel: its engine notices later.
  void change(void Function() apply, {bool endsRecovery = false}) {
    apply();
    world.noticeChange();
    if (endsRecovery) world.recoveryExpected = false;
  }

  /// Every clock goes on, but no timer ends. The server forgets an OpenVPN
  /// tunnel; the others open a session again. The network comes back
  /// [networkBackIn] tenths of a second after the PC.
  void sleep(Duration length, {required int networkBackIn}) {
    change(() => world.network = false);
    _slept += length;
    if (world.tunnel?.protocol == VpnProtocol.openVpn) world.forgetTunnel();
    event(WindowsConnectivityEvent.systemResumed);
    _run(
      () => world
          .delay(networkBackIn * 100)
          .then((_) => moves['network back']!(this)),
    );
  }

  /// Another account connects, [after] tenths of a second, if the service has
  /// nothing left of this one.
  void otherUser({required bool blocks, int after = 0}) {
    if (after > 0) {
      return unawaited(
        world.delay(after * 100).then((_) => otherUser(blocks: blocks)),
      );
    }
    if (world.pendingCommands > 0) return;
    world.otherTakes(settings.other, blocks: blocks);
  }

  /// The person ends it with the password of an administrator.
  void releaseOther() {
    final window = app;
    if (!window.runtimeOwnedByAnotherUser || window.isConnectionBusy) return;
    _run(
      () => window.releaseRuntimeAsAdministrator(bridge: _ReleaseBridge(world)),
    );
  }

  // ----- The buttons, only as the window offers them.

  bool get _stopOffered =>
      app.canCancelConnection ||
      app.canCancelPlannedConnection ||
      app.canCancelAutomaticConnection ||
      (!app.isConnectionBusy &&
          (app.requiresExplicitDisconnect || app.runtimeVerificationPending) &&
          app.canDisconnectVpn);

  void _asksConnection() {
    _connectionsAsked++;
    _protocolChosen = false;
    _told = null;
    _toldBlock = false;
    // Under the VPN of another account, it only says so, at once.
    _awaitsOutcome = !app.runtimeOwnedByAnotherUser;
    if (_awaitsOutcome) world.readOther = world.knowsOther = false;
    world
      ..asksToConnect = true
      ..stopped = false
      ..stopAsked = false
      ..removed = false
      ..released = false
      ..wantsVpn = true;
  }

  void _asksStop() {
    _stopsAsked++;
    _told = null;
    _toldBlock = false;
    _awaitsOutcome = false;
    world
      ..stopAsked = true
      ..wantsVpn = false
      ..recoveryExpected = false;
  }

  void _connect(Future<Object?> Function() action) {
    _asksConnection();
    _run(action);
  }

  bool _stillStopped(AppController window, int asked) =>
      identical(_app, window) &&
      asked == _connectionsAsked &&
      window.vpnStatus == VpnStatus.disconnected &&
      !window.requiresExplicitDisconnect &&
      !window.runtimeVerificationPending;

  void pressStop() {
    final window = app;
    if (!window.isInitialized &&
        !window.canCancelConnection &&
        !window.canDisconnectDuringLaunch) {
      return;
    }
    if (!_stopOffered) return;
    _asksStop();
    final asked = _connectionsAsked;
    _run(() async {
      await window.disconnectVpn();
      if (_stillStopped(window, asked)) world.stopped = true;
      return null;
    });
  }

  void pressMain() {
    final window = app;
    if (window.canCancelConnection ||
        window.canCancelPlannedConnection ||
        window.canDisconnectDuringLaunch) {
      return pressStop();
    }
    if (!window.isInitialized && !window.canConnectDuringLaunch) return;
    if (window.isConnectionBusy || window.isSigningOut) return;
    if (window.isSigningIn && !window.requiresExplicitDisconnect) return;
    if (window.runtimeVerificationPending) {
      return _run(window.retryRuntimeVerification);
    }
    if (window.requiresExplicitDisconnect) return pressStop();
    if (window.savedSessionVerificationPending) {
      if (window.canResumeOffline) return _connect(window.quickConnect);
      if (!window.savedSessionOffersSignIn) {
        return _run(window.retrySavedSessionVerification);
      }
    }
    if (window.profile != null) return _connect(window.quickConnect);
    _signsOut = _leftForGood = false;
    _connect(() async {
      final signedIn =
          await window.signIn(
            email: 'audit@example.invalid',
            password: 'synthetic',
          ) ||
          window.canSignInWithNewIdentity &&
              await window.signInWithNewIdentity();
      if (signedIn &&
          identical(_app, window) &&
          !window.requiresExplicitDisconnect) {
        _asksConnection();
        await window.quickConnect();
      }
      return null;
    });
    // So far, only a sign-in, that the window itself answers.
    _awaitsOutcome = false;
  }

  void pressRetry() {
    if (!app.isInitialized || !app.offersRetryWhileBlocked) return;
    _connect(app.retryConnection);
  }

  /// The button of the card on screen.
  Future<Object?> Function()? get _card {
    if (app.isConnectionBusy) return null;
    return switch (app.deviceEnrollmentIssue?.kind) {
      DeviceEnrollmentIssueKind.deviceRemoved when app.canRetryConnection =>
        app.retryConnection,
      DeviceEnrollmentIssueKind.localIdentityUnavailable =>
        () => app.retryAfterIdentityReset(replaceCurrentDevice: true),
      DeviceEnrollmentIssueKind.deviceIdentityRevoked =>
        app.retryAfterIdentityReset,
      DeviceEnrollmentIssueKind.openVpnProfileExists ||
      DeviceEnrollmentIssueKind.openVpnIdentityUnreadable
          when app.canRenewOpenVpnProfile =>
        app.renewOpenVpnProfile,
      DeviceEnrollmentIssueKind.openVpnProfileRevoked
          when app.canRenewOpenVpnProfile =>
        app.replaceRevokedOpenVpnProfile,
      _ => null,
    };
  }

  bool get _offersCard => _card != null;

  /// « Votre session a expiré », when it has.
  bool get _asksToSignIn => _sessionOver && app.profile == null;

  /// « Choisissez un emplacement », when none is chosen any more.
  bool get _asksForServer =>
      app.selectedLocation == null &&
      (app.errorMessage?.contains('emplacement') ?? false);

  bool pressCard() {
    final action = _card;
    if (action == null) return false;
    _connect(action);
    return true;
  }

  void chooseServer(Location server, {bool confirm = true}) {
    final window = app;
    if (!window.isInitialized || window.isConnectionBusy) return;
    if (window.profile == null || !window.locations.contains(server)) return;
    final stops = _stopsAsked;
    // An interrupted tunnel is then due to come back there.
    world.removed = false;
    _run(() async {
      final result = await window.prepareLocationChange(server);
      if (result != LocationChangePreparation.confirmationRequired) return null;
      await world.delay(500);
      if (!confirm || !identical(_app, window)) return null;
      // Another press closed that dialog.
      if (stops != _stopsAsked) return null;
      if (window.isSigningOut || window.profile == null) return null;
      if (!window.isStoppingVpn) _asksConnection();
      // By design, a server change waits for the person when it fails after
      // it stopped a tunnel, or because the server takes no new device.
      bool refusedThere() =>
          world.serversFull.contains(server.id) ||
          world.serversGone.contains(server.id);
      final waits = window.vpnStatus == VpnStatus.connected || refusedThere();
      if (waits) world.recoveryExpected = false;
      await window.confirmPreparedLocationChange();
      // The server can have filled up meanwhile.
      if ((waits || refusedThere()) && !world.up) {
        world.recoveryExpected = false;
      }
      return null;
    });
  }

  void chooseProtocol(VpnProtocolPreference value) {
    if (!app.isInitialized || !app.canChangeNetworkProtection) return;
    world.recoveryExpected = false;
    _protocolChosen = true;
    _run(() => app.setProtocolPreference(value));
  }

  /// « Essayer WireGuard », offered while a lost AmneziaWG tunnel blocks.
  void leaveAmneziaWg() {
    if (!app.isInitialized || !app.canSwitchFromBlockedAmneziaWg) return;
    _connect(
      () => app.chooseAmneziaWgAlternative(VpnProtocolPreference.wireGuard),
    );
  }

  void setting(
    Future<Object?> Function(AppController app) apply, {
    bool protection = false,
  }) {
    if (!app.isInitialized) return;
    if (protection && !app.canChangeNetworkProtection) return;
    _run(() => apply(app));
  }

  void whenSignedIn(Future<Object?> Function(AppController app) action) {
    if (!app.isInitialized || app.profile == null) return;
    _run(() => action(app));
  }

  void signOut() {
    final window = app;
    if (!window.isInitialized || window.profile == null) return;
    if (window.isConnectionBusy) return;
    _asksStop();
    _signsOut = true;
    _storeKeepsSession = false;
    _keptTunnel = _workingTunnel;
    final asked = _connectionsAsked;
    _run(() async {
      await window.signOut();
      if (window.profile == null && _stillStopped(window, asked)) {
        world.stopped = true;
      }
      return null;
    });
  }

  void removeThisPc() {
    final window = app;
    final device = window.devices.where(window.isCurrentDevice).firstOrNull;
    if (!window.isInitialized || device == null || window.profile == null) {
      return;
    }
    if (window.isConnectionBusy || window.isSigningOut) return;
    final (stopAsked, wantsVpn) = (world.stopAsked, world.wantsVpn);
    final (told, awaitsOutcome) = (_told, _awaitsOutcome);
    _asksStop();
    _keptTunnel = _workingTunnel;
    final asked = _connectionsAsked;
    _run(() async {
      final result = await window.revokeDevice(device);
      if (!identical(_app, window)) return null;
      if (result != DeviceRevocationResult.failed &&
          world.deviceExists &&
          world.deviceId == device.deviceId) {
        world.violate('announces a removal that was not made', _state);
      }
      if (asked != _connectionsAsked) return null;
      if (result == DeviceRevocationResult.failed) {
        // Nothing was stopped: what was lost meanwhile still has to be told.
        _told ??= told;
        _awaitsOutcome = awaitsOutcome && _told == null;
        world
          ..stopAsked = stopAsked
          ..wantsVpn = wantsVpn;
      } else {
        world
          ..removed = true
          ..stopped = _stillStopped(window, asked);
      }
      return null;
    });
  }

  // ----- What must always hold.

  /// An observation takes a few seconds: only what lasts is a violation.
  void checkSettled(String when) {
    for (var turn = 0; ; turn++) {
      final found = _wrong();
      if (found.isEmpty) return;
      if (turn == 19) {
        for (final rule in found) {
          world.violate(rule, '$when, $_state');
        }
        return;
      }
      advance(20);
    }
  }

  /// What the VPN of this account does, as [window] shows it: that of another
  /// one is nothing that the person connected, or could lose.
  static VpnStatus _own(AppController window) =>
      window.runtimeOwnedByAnotherUser
      ? VpnStatus.disconnected
      : window.vpnStatus;

  List<String> _wrong() {
    if (app.isConnectionBusy) return const [];
    if (world.otherAccount) return _wrongUnderAnother();
    final shown = app.vpnStatus;
    final message = app.errorMessage;
    final connected = shown == VpnStatus.connected;
    final running = world.up ? world.tunnel : null;
    final wanted = app.protocolPreference;
    if (world.answers && running == null && world.blocks) {
      restedOnHeldTunnel = true;
    }
    return [
      if (_drawn case final drawn?)
        for (final MapEntry(key: name, :value) in shownState(app).entries)
          if (_frame == null && drawn[name] != value)
            'goes on showing the former $name',
      if (app.runtimeOwnedByAnotherUser) 'still shows the other Windows user',
      if (connected && running == null) 'shows a tunnel that does not exist',
      if (!connected &&
          world.answers &&
          // Refused before it stopped the former tunnel, a connection has
          // prepared the block: that tunnel then carries nothing.
          (running != null || !world.blocks) &&
          !identical(world.tunnel, _lostBeforeOpening) &&
          !world.stopFailed)
        'does not show the running tunnel',
      if (message?.startsWith('L’état de la protection réseau ne peut pas') ??
          false)
        'does not read an unknown state again',
      if (connected && running != null) ...[
        if (app.activeProtocol != running.protocol) 'shows another protocol',
        if ((app.tunnelLocationId ?? running.location) != running.location)
          'shows another server',
        // A tunnel the engine found again is the former one.
        // The message already tells about one that a stop left there.
        if (!world.returnedAlone &&
            !(message ?? '').contains('Réessayez la déconnexion')) ...[
          if (!app.isLocationMigrationActive &&
              app.profile != null &&
              (app.selectedLocation?.id ?? running.location) !=
                  running.location)
            'uses another server than the chosen one',
          if (wanted != VpnProtocolPreference.automatic &&
              wanted.name != running.protocol.name)
            'uses another protocol than the chosen one',
        ],
        // It may tell why a stop or a change that kept this tunnel failed.
        // So does one that failed to reach the server chosen since.
        if (message != null &&
            !identical(running, _keptTunnel) &&
            app.selectedLocation?.id == running.location &&
            !message.contains('Réessayez la déconnexion') &&
            !message.startsWith('Le changement de serveur') &&
            !message.startsWith('La session enregistrée'))
          'shows a failure over a running tunnel',
      ],
      if (shown == VpnStatus.disconnected &&
          world.blocks &&
          !app.requiresExplicitDisconnect &&
          !app.runtimeVerificationPending)
        'does not show the block',
      if (shown == VpnStatus.blocked && !world.blocks)
        'shows a block that does not exist',
      if (!connected &&
          !world.blocks &&
          (message ?? '').contains('kill switch bloque'))
        'speaks of a block that does not exist',
      // That of a lost tunnel does not need the kill switch.
      if (!connected &&
          !world.confines &&
          (message ?? '').contains('reste bloqué jusqu'))
        'says that a lost tunnel still blocks',
      if (!connected &&
          !world.policyActive &&
          message == partialProtectionMessage)
        'speaks of a protection that does not exist',
      if (!connected && !world.policyActive && app.retainsBlockingProtection)
        'shows a protection that is gone',
      if ((shown == VpnStatus.error || shown == VpnStatus.blocked) &&
          !_protocolChosen &&
          !_asksToSignIn &&
          message == null &&
          app.deviceEnrollmentIssue == null &&
          app.locationMigrationMessage == null &&
          app.locationMigrationError == null)
        'fails without a reason',
      if (world.stopped && app.canCancelAutomaticConnection)
        'plans a connection after a confirmed stop',
      if ((app.profile != null || app.savedSessionVerificationPending) &&
          !_stored.entries.any(
            (entry) =>
                entry.key != SessionRevocationStore.key &&
                entry.value.contains('audit-synthetic'),
          ))
        'shows an account without its session',
      if (_leftForGood &&
          (app.profile != null || app.savedSessionVerificationPending))
        'opens again an account that was signed out',
      if (world.serviceUp &&
          world.policyActive &&
          !world.policyKillSwitch &&
          world.tunnel == null &&
          !_stopOffered)
        'leaves a protection nobody can remove',
      if (const {
        VpnStatus.preparing,
        VpnStatus.connecting,
        VpnStatus.disconnecting,
      }.contains(shown))
        'shows a command that is over',
      if (world.blocks && running == null && !_stopOffered)
        'blocks without offering anything',
      if (!app.runtimeVerificationPending)
        if (_told case final told?
            when _means(told) != _means(shown) &&
                !(shown == VpnStatus.blocked && _toldBlock))
          'loses the protection, or gets it back, without a notification',
      if (_awaitsOutcome &&
          // The connection follows by itself.
          !app.isWaitingForLocationChange &&
          (shown == VpnStatus.blocked || shown == VpnStatus.error))
        'a connection that was asked for fails without a notification',
    ];
  }

  /// A window that never read the service since may not know of it.
  List<String> _wrongUnderAnother() {
    final own = _own(app);
    return [
      if (own == VpnStatus.connected || own == VpnStatus.blocked)
        'shows the VPN of another account as its own',
      if (app.runtimeOwnedByAnotherUser) ...[
        if (app.connectedAt != null)
          'tells since when another account is connected',
        if ((app.vpnStatus == VpnStatus.connected) != world.otherUp &&
            world.serviceUp)
          'does not follow the VPN of another account',
        if (app.errorMessage != otherSessionMessage)
          'does not say that another account has the VPN',
        if (_stopOffered) 'offers to stop the VPN of another account',
      ],
      if (_told case final told? when _means(told) != VpnStatus.disconnected)
        'loses the protection, or gets it back, without a notification',
      if (_awaitsOutcome && app.runtimeOwnedByAnotherUser)
        'a connection that was asked for fails without a notification',
    ];
  }

  /// What a state means for the traffic of the PC.
  static VpnStatus _means(VpnStatus status) => switch (status) {
    VpnStatus.connected || VpnStatus.blocked => status,
    _ => VpnStatus.disconnected,
  };

  /// A press failed while something is [missing], with the network and the API
  /// back: the reason shown must be the right one.
  void _checkReason() {
    if (app.isConnectionBusy ||
        app.locationMigrationMessage != null ||
        _asksToSignIn) {
      return;
    }
    final reasons = [
      ?app.deviceEnrollmentIssue?.kind.name,
      ?app.errorMessage,
      ?app.locationMigrationError,
    ];
    outcome = (
      reasons.join(' + '),
      '${missing.join(', ')}${world.sessionValid ? '' : ', session'}',
    );
    if (reasons.isEmpty) {
      if (app.profile != null) {
        world.violate('a press fails without a reason', _state);
      }
    } else if (!reasons.any(_isTrue)) {
      world.violate(
        'gives a wrong reason',
        '« ${reasons.join(' + ')} » without ${missing.join(', ')}: $_state',
      );
    }
  }

  /// What makes each reason true. One that is not here has to be added.
  bool _isTrue(String reason) {
    final noServer =
        world.serversGone.isNotEmpty || world.serversFull.isNotEmpty;
    final noStealth = !world.stealthOffered || !world.stealthAdmits;
    final noAnswer =
        world.silentServers.isNotEmpty ||
        world.blockedProtocols.isNotEmpty ||
        world.serversGone.isNotEmpty;
    bool says(String text) => reason.contains(text);
    if (reason == 'subscriptionRequired') return !world.hasAccess;
    if (reason == 'sessionExpired' || says('Connectez-vous à votre compte')) {
      return _sessionOver;
    }
    if (reason == 'serverFull' || says('plus de place')) {
      return world.serversFull.isNotEmpty;
    }
    if (says('L’heure de ce PC a reculé')) return world.clockWentBack;
    if (says('mode furtif est indisponible')) return noStealth;
    if (reason == 'nodeUnavailable' ||
        reason == 'unknown' ||
        says('Choisissez un emplacement') ||
        says('n’est plus disponible')) {
      return noServer;
    }
    if (says('emplacement')) return noServer || noStealth;
    // The attempts go on, and connect once the server answers.
    if (says('La reconnexion automatique')) return noAnswer;
    // The new identity it offers does not depend on anything else.
    if (reason == 'localIdentityUnavailable') return true;
    return noAnswer &&
        (says('n’a pas confirmé') ||
            says('a échoué') ||
            says('n’a pas répondu') ||
            says('Aucun des protocoles'));
  }

  String get _state =>
      'shown=${app.vpnStatus.name}/${app.activeProtocol?.name}/'
      '${app.tunnelLocationId} '
      'chosen=${app.protocolPreference.name}/${app.selectedLocation?.id} '
      'busy=${app.isConnectionBusy} account=${app.profile != null} '
      'unverified=${app.savedSessionVerificationPending} '
      'issue=${app.deviceEnrollmentIssue?.kind.name} '
      'message=${app.errorMessage} '
      'move=${app.locationMigrationError ?? app.isLocationMigrationActive} | '
      'tunnel=${world.tunnel?.protocol.name}/${world.tunnel?.location}/'
      '${world.up} policy=${world.phase}/${world.policyProtocol.name}'
      '${world.blocks ? '/blocks' : ''} service=${world.serviceUp}';

  // ----- The secure store of Windows.

  Future<ByteData?>? _platformAnswer(String channel, ByteData? message) {
    const codec = StandardMethodCodec();
    if (world.caller != world.window) return Completer<ByteData?>().future;
    final done = Future.value(codec.encodeSuccessEnvelope(null));
    if (channel == 'tray_manager') return done;
    if (!channel.startsWith('com.fuzevpn/') &&
        !channel.startsWith('fuzevpn/')) {
      return Future.value(null);
    }
    if (channel != 'com.fuzevpn/windows_secure_store') return done;
    final call = codec.decodeMethodCall(message);
    final arguments = call.arguments as Map;
    final key = arguments['key'] as String;
    final reads = call.method == 'read';
    if (reads ? storeReadsToFail > 0 : storeWritesToFail > 0) {
      reads ? storeReadsToFail-- : storeWritesToFail--;
      _storeFailed = true;
      if (!reads) _storeKeepsSession = true;
      world.note('storage: ${call.method} of $key fails');
      return Future.value(codec.encodeErrorEnvelope(code: 'storage_io_error'));
    }
    if (reads) return Future.value(codec.encodeSuccessEnvelope(_stored[key]));
    if (call.method == 'delete' && key != SessionRevocationStore.key) {
      if (_stored[key] case final erased?) {
        _checkErased(erased, _state, signsOut: _signsOut);
      }
    }
    call.method == 'write'
        ? _stored[key] = arguments['value'] as String
        : _stored.remove(key);
    return done;
  }

  /// Only the person leaves a session that still opens the account, by a
  /// sign-out or a new sign-in. The request that ends it is then stored.
  void _checkErased(
    String erased,
    String state, {
    // Before a sign-in that may follow at once.
    required bool signsOut,
  }) => unawaited(
    world.delay(1000).then((_) {
      final left =
          signsOut ||
          _stored.containsKey('access_token') ||
          _stored.containsKey('renewable_session');
      if (left && _storeFailed) return;
      final kept = [
        for (final MapEntry(:key, :value) in _stored.entries)
          if (left || key != SessionRevocationStore.key) value,
      ];
      if (world
          .openedBy(erased)
          .any((token) => !kept.any((record) => record.contains(token)))) {
        world.violate('leaves a session the server still accepts', state);
      }
    }),
  );
}

/// Null when every rule holds. Otherwise the rule, the shortest sequence that
/// still breaks it, and its course.
String? failureOf(Settings settings, List<Step> steps) {
  final found = SequenceRun(settings, steps).play();
  if (found.isEmpty) return null;
  final rule = found.first.$1;
  final reduced = reduceSequence(settings, steps, rule);
  final run = SequenceRun(settings, reduced);
  final detail = run.play().firstWhere((violation) => violation.$1 == rule).$2;
  return '$rule\n  $settings\n  ${describe(reduced)}\n  $detail\n'
      '    ${run.world.log.join('\n    ')}';
}

/// Removes every step the violation does not need.
List<Step> reduceSequence(Settings settings, List<Step> steps, String rule) {
  bool breaks(List<Step> candidate) => SequenceRun(
    settings,
    candidate,
  ).play().any((violation) => violation.$1 == rule);
  var current = steps;
  for (var i = current.length - 1; i >= 0; i--) {
    final candidate = [...current]..removeAt(i);
    if (!breaks(candidate)) continue;
    current = candidate;
    i = current.length;
  }
  return current;
}

/// The settings and the sequence of a [seed].
(Settings, List<Step>) drawSequence(int seed) {
  final random = Random(seed);
  bool chance(int percent) => random.nextInt(100) < percent;
  T pick<T>(List<T> values) => values[random.nextInt(values.length)];
  final settings = Settings(
    pick(VpnProtocolPreference.values),
    start: pick(Start.values),
    killSwitch: chance(65),
    automaticReconnect: chance(80),
    launchConnect: chance(30),
    cancelSupported: chance(75),
    renewable: seed.isOdd,
    other: VpnProtocol.values[seed ~/ 4 % 4],
    seed: seed,
  );
  final names = moves.keys.toList();
  // Without them, most sequences would never connect.
  const usual = [
    'press main button',
    'press main button',
    'press Retry',
    'press Stop',
    'choose the other server',
    'tunnel forgotten',
    'network cut',
    'network back',
    'reopen the window',
    'API back',
    'servers answer',
  ];
  return (
    settings,
    [
      // The access of the session is about to end: a request renews it.
      if (seed % 4 == 1) (after: 6100, move: 'clock ten minutes ahead'),
      for (var left = 4 + random.nextInt(9); left > 0; left--)
        (
          after: pick([random.nextInt(25), random.nextInt(150), 600]),
          move: chance(45) ? pick(usual) : pick(names),
        ),
    ],
  );
}

/// Plays every pair of moves: one test for each first move, one out of [of]
/// here. The protocol, the start, the protections and the pause between both
/// take turns: a pair is played once, in one of these 300 ways.
void testPairs(int part, {required int of}) {
  TestWidgetsFlutterBinding.ensureInitialized();
  const pauses = [10, 80, 1200];
  final names = moves.keys.toList();
  for (var first = part; first < names.length; first += of) {
    test('${names[first]}, then anything', () {
      for (var second = 0; second < names.length; second++) {
        // 37 shares no factor with the 100 settings: neighbours differ.
        final way = first * 37 + second;
        final settings = Settings(
          VpnProtocolPreference.values[way % 5],
          start: Start.values[way ~/ 5 % 5],
          killSwitch: way ~/ 25 % 2 == 0,
          automaticReconnect: way ~/ 50 % 2 == 0,
          renewable: way % 3 > 0,
          other: VpnProtocol.values[way ~/ 100 % 4],
          seed: way,
        );
        final failure = failureOf(settings, [
          (after: 10, move: names[first]),
          (after: pauses[(first + second) % 3], move: names[second]),
        ]);
        expect(failure, isNull);
      }
    }, timeout: const Timeout(Duration(minutes: 5)));
  }
}
