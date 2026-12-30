// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' show max;

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher.dart';

import 'brand_config.dart';
import 'controller/account_session.dart';
import 'controller/app_preferences.dart';
import 'controller/controller_trace.dart';
import 'controller/device_registry.dart';
import 'controller/location_migration_tracker.dart';
import 'core/amneziawg_models.dart';
import 'core/answers.dart';
import 'core/api_client.dart';
import 'core/automatic_network_memory.dart';
import 'core/block_messages.dart';
import 'core/browser_auth.dart';
import 'core/connection_state_machine.dart';
import 'core/diagnostic_log.dart';
import 'core/diagnostics_bridge.dart';
import 'core/diagnostics_controller.dart';
import 'core/diagnostics_models.dart';
import 'core/diagnostics_store.dart';
import 'core/diagnostics_support.dart';
import 'core/dns_filter.dart';
import 'core/local_diagnostic_trace.dart';
import 'core/location_directory.dart';
import 'core/models.dart';
import 'core/native_tunnel_errors.dart';
import 'core/openvpn_bridge.dart';
import 'core/secure_store.dart';
import 'core/session_renewal.dart';
import 'core/split_tunnel.dart';
import 'core/stealth_cache.dart';
import 'core/stealth_models.dart';
import 'core/timed_pause.dart';
import 'core/traffic_statistics.dart';
import 'core/wireguard_bridge.dart';
import 'core/window_bridge.dart';
import 'core/windows_tls_trust.dart';
import 'core/windows_update_controller.dart';
import 'core/windows_update_bridge.dart';
import 'l10n/app_localizations.dart';

part 'controller/amneziawg_flow.dart';
part 'controller/automatic_flow.dart';
part 'controller/device_flow.dart';
part 'controller/location_migration_flow.dart';
part 'controller/session_flow.dart';
part 'controller/stealth_flow.dart';
part 'diagnostic_integration.dart';

const stealthUpdateRequiredMessage =
    'Mettez à jour FuzeVPN pour utiliser le mode furtif.';

enum AppSection { connection, locations, devices, settings, help }

enum _SignInPrompt { account, connect }

enum DeviceRevocationResult { revoked, revokedWithLocalCleanupWarning, failed }

/// Outcome of [AppController.signOutAndForgetDevice].
enum DeviceForgetResult {
  /// The server removed this device, its local VPN identity is erased and
  /// the session is closed.
  forgotten,

  /// No server binding was known for this PC: its local VPN identity is
  /// erased and the session closed, but a device record may stay listed on
  /// the account until it is removed from another device.
  forgottenLocallyOnly,

  /// The server removed this device, but a local step (tunnel stop,
  /// identity erasure or session cleanup) could not be confirmed;
  /// [AppController.errorMessage] says which.
  forgottenWithLocalCleanupWarning,

  /// Nothing changed: the removal was refused, could not reach the server
  /// or could not start. The session stays open.
  failed,
}

enum BrowserSignInStatus {
  idle,
  openingBrowser,
  waitingForBrowser,
  completingSignIn,
}

enum LocationChangePreparation {
  selectedLocally,
  saveFailed,
  alreadyOnTarget,
  confirmationRequired,
  unavailable,
  migrationInProgress,
}

enum DeviceEnrollmentIssueKind {
  sessionExpired,
  subscriptionRequired,
  emailVerificationRequired,
  deviceLimit,
  deviceExists,
  deviceIdentityRevoked,
  deviceRemoved,
  localIdentityUnavailable,
  openVpnIdentityUnreadable,
  openVpnProfileExists,
  openVpnProfileRevoked,
  openVpnOperationPending,
  openVpnSignerUnavailable,
  nodeUnavailable,
  serverFull,
  capacityUnavailable,
  rateLimited,
  unknown,
}

class DeviceEnrollmentIssue {
  const DeviceEnrollmentIssue({
    required this.kind,
    required this.title,
    required this.message,
    this.retryAfterSeconds,
  });

  final DeviceEnrollmentIssueKind kind;
  final String title;
  final String message;
  final int? retryAfterSeconds;
}

/// The traces of one native state read. Those of a follow-up wait until its
/// end, and are dropped when it observed the same state as the read before.
class _StateRead {
  _StateRead({required this.deferred, required this.generation});
  bool deferred;
  final int generation;
  final outcomes = <String>{};
  final pending = <void Function()>[];

  bool sameAs(_StateRead? other) =>
      other != null &&
      generation == other.generation &&
      setEquals(outcomes, other.outcomes);

  void close({required bool changed}) {
    deferred = false;
    if (changed) {
      for (final write in pending) {
        write();
      }
    }
    pending.clear();
  }
}

/// The clock of this PC when a tunnel of one of its keys was last up.
class _TunnelClock {
  DateTime? seen;
  DateTime? saved;

  /// A server left a handshake of the running attempt unanswered.
  bool unanswered = false;

  void load(DateTime? value) {
    saved ??= value;
    seen ??= value;
  }

  bool explainsSilence(DateTime now) {
    final seen = this.seen;
    // The last handshake can be this much older than the last check.
    return unanswered &&
        seen != null &&
        seen.difference(now) >= const Duration(minutes: 2);
  }
}

/// The automatic recovery that follows a command which fails, because it
/// replaced one or because nobody watched it: the protocol, the server the
/// service was known to resume, the generation it belongs to, and whether its
/// attempts serve the launch connection (see [_reconnectLoadsAccount]).
typedef _SuspendedReconnect = ({
  VpnProtocol protocol,
  String? locationId,
  int generation,
  bool loadsAccount,
});

/// What a connection starts from: whether it was asked for Stealth, the saved
/// activation it replays without the API, and whether the policy of a lost
/// tunnel holds back the requests it needs until it is prepared.
typedef _ConnectionStart = ({
  bool stealth,
  StealthCache? replay,
  bool apiBlocked,
});

/// How an automatic attempt comes back: the server a Connect that failed asked
/// for, whether the user chose another server than the cached one, whether the
/// service would resume another server than the one wanted, and whether the
/// protocol is chosen again ([forced] is then null).
typedef _ReconnectPlan = ({
  Location? requested,
  bool replaced,
  bool otherServer,
  bool automatic,
  VpnProtocol? forced,
});

/// A tunnel that the service reports up, and the state of its protection when
/// it belongs to another account.
typedef _RunningTunnel = ({
  VpnProtocol protocol,
  NetworkProtectionStatus? anothers,
});

class AppController extends ChangeNotifier {
  AppController({
    ApiClient? api,
    SecureStore? store,
    WireGuardBridge? wireguard,
    OpenVpnBridge? openVpn,
    WindowBridge? window,
    WindowsUpdateController? updates,
    DiagnosticsController? diagnostics,
    DiagnosticsBridge? diagnosticsBridge,
    BrowserAuth? browserAuth,
    Future<bool> Function(Uri)? browserLauncher,
    DateTime Function()? now,
    ElapsedTime? elapsed,
  }) : _api = api ?? ApiClient(),
       _store = store ?? SecureStore(),
       _wireguard = wireguard ?? WireGuardBridge(),
       _openVpn = openVpn ?? OpenVpnBridge(),
       _window = window ?? const WindowBridge(),
       _browserAuth = browserAuth ?? BrowserAuth(),
       _browserLauncher =
           browserLauncher ??
           ((url) => launchUrl(url, mode: LaunchMode.externalApplication)),
       updates = updates ?? WindowsUpdateController(),
       _now = now ?? DateTime.now,
       _elapsed =
           elapsed ?? (now == null ? elapsedTime() : elapsedTimeOf(now)) {
    this.updates.addListener(_onUpdateChanged);
    _sessions = SessionRenewal(
      api: _api,
      store: _store,
      now: _now,
      elapsed: _elapsed,
    );
    _api.retryTokenAfterUnauthorized = _sessions.retryToken;
    _diagnosticsBridge = diagnosticsBridge ?? DiagnosticsBridge();
    this.diagnostics =
        diagnostics ??
        DiagnosticsController(
          api: _api,
          collectSnapshot: _collectDiagnosticSnapshot,
          now: _now,
        );
    this.diagnostics.addListener(_onDiagnosticsChanged);
    _stopDiagnosticObserver = DiagnosticLog.observe(_observeDiagnosticEvent);
  }

  final ApiClient _api;
  final SecureStore _store;
  // Converts, renews and ends the stored session; it also stores and
  // removes it, so that none of these overlap.
  late final SessionRenewal _sessions;
  final WireGuardBridge _wireguard;
  final OpenVpnBridge _openVpn;
  final WindowBridge _window;
  final BrowserAuth _browserAuth;
  final Future<bool> Function(Uri) _browserLauncher;
  BrowserAuthAttempt? _browserAuthAttempt;
  Uri? _browserAuthorizationUri;
  Completer<void>? _browserCancellation;
  String _browserAuthStage = 'browser_auth_listener';
  BrowserSignInStatus browserSignInStatus = BrowserSignInStatus.idle;
  String? browserSignInErrorMessage;
  bool get browserSignInBusy => browserSignInStatus != BrowserSignInStatus.idle;

  /// The signed-in account and its saved-session verification (see
  /// [AccountSession]).
  final AccountSession _session = AccountSession();

  /// An account sign-in runs: Connect requests are ignored meanwhile, so
  /// the interface offers none.
  bool get isSigningIn => _session.signInInProgress;
  final DateTime Function() _now;

  /// Measures every wait: see [ElapsedTime].
  final ElapsedTime _elapsed;
  final WindowsUpdateController updates;
  late final DiagnosticsController diagnostics;
  late final DiagnosticsBridge _diagnosticsBridge;
  late final void Function() _stopDiagnosticObserver;
  Map<String, Object?>? diagnosticResults;
  // When the shown checks were made, and the VPN state they describe.
  ({DateTime at, Object vpn})? _diagnosticObservation;
  // Why the last check of the API, or of the local service, failed.
  _LocalDiagnosticApiFailure? _diagnosticApiFailure;
  _LocalDiagnosticApiFailure? _diagnosticNativeFailure;
  FrozenDiagnosticReport? preparedDiagnosticReport;
  bool diagnosticRunning = false;
  bool diagnosticRepairRunning = false;
  bool diagnosticExportRunning = false;
  Map<String, Object?>? _diagnosticSupport;
  Future<String>? _diagnosticExport;
  bool _completeDiagnosticRunning = false;
  bool diagnosticSendRunning = false;
  // A complete diagnostic always waits here
  // until one explicit send action; any new run replaces or clears it.
  String? _unsentCompleteDiagnosticId;
  String? _unsentCompleteDiagnosticAccount;
  String? _pendingCompleteDiagnosticId;
  String? diagnosticMessage;

  /// The last press on a report that ended with [diagnosticDeliveryError].
  int? diagnosticFailureAnswer;
  int _diagnosticGeneration = 0;
  DiagnosticError? _diagnosticCandidate;
  String _diagnosticOperation = 'connect';
  String? _lastDiagnosticUpdateCode;

  void _notifyDiagnosticView() {
    if (!_disposed) notifyListeners();
  }

  /// [notifyListeners] for the controller's extensions (session, devices,
  /// location migration flows), which cannot call a protected member.
  void _notify() => notifyListeners();

  /// An answer may still come once the window is closed: nobody listens.
  @override
  void notifyListeners() {
    if (!_disposed) super.notifyListeners();
  }

  bool _isInstallingUpdate = false;
  bool get isInstallingUpdate => _isInstallingUpdate;
  String? updateInstallationError;

  static const _updateCheckInterval = Duration(hours: 24);
  static const _updateCheckRetry = Duration(minutes: 30);
  Timer? _updateCheckTimer;
  Duration? _lastUpdateCheck;
  bool _repeatsUpdateCheck = false;

  /// An application left open for days learns of a new version too.
  void _startUpdateChecks() {
    _lastUpdateCheck = _elapsed();
    // An unavailable update endpoint never blocks account or VPN startup.
    unawaited(updates.checkForUpdates());
    _updateCheckTimer?.cancel();
    _updateCheckTimer = Timer.periodic(
      _updateCheckRetry,
      (_) => unawaited(_repeatUpdateCheck()),
    );
  }

  /// Repeats a check that failed, or one a day old. An offer, an operation
  /// in progress and its result stay as they are.
  Future<void> _repeatUpdateCheck() async {
    if (_disposed ||
        _isInstallingUpdate ||
        isConnectionBusy ||
        vpnStatus == VpnStatus.blocked) {
      return;
    }
    final now = _elapsed();
    final age = now - (_lastUpdateCheck ?? now);
    final due = switch (updates.status) {
      WindowsUpdateStatus.error => updates.release == null,
      WindowsUpdateStatus.idle ||
      WindowsUpdateStatus.noUpdate => age >= _updateCheckInterval,
      _ => false,
    };
    if (!due) return;
    _lastUpdateCheck = _elapsed();
    _repeatsUpdateCheck = true;
    try {
      await updates.checkForUpdates();
    } finally {
      _repeatsUpdateCheck = false;
    }
  }

  void _onUpdateChanged() {
    final failure = updates.error;
    if (failure == null) {
      // The same failure of a repeated check is reported once.
      if (!_repeatsUpdateCheck ||
          updates.status != WindowsUpdateStatus.checking) {
        _lastDiagnosticUpdateCode = null;
      }
    } else if (_lastDiagnosticUpdateCode != failure.code) {
      _lastDiagnosticUpdateCode = failure.code;
      unawaited(
        DiagnosticLog.record(
          area: 'update',
          event: updates.requiresManualInstallation
              ? 'manual_installation_required'
              : 'failed',
          code: failure.code,
          stage: failure.stage,
          windowsError: failure.windowsError,
          trustStatus: failure.trustStatus,
          httpStatus: failure.statusCode,
        ),
      );
      _emitDiagnosticFailure(
        _updateReportCode(failure.code),
        operation: 'update',
        stage: 'startup',
        httpStatus: failure.statusCode,
      );
    }
    if (!_disposed) notifyListeners();
  }

  bool get canInstallUpdate =>
      isInitialized &&
      !_disposed &&
      !_session.isSigningOut &&
      !isConnectionBusy &&
      !isLocationMigrationActive &&
      !runtimeOwnedByAnotherUser;

  /// Why [canInstallUpdate] refuses, or null. It is read, never stored: a
  /// reason that is over must not hide the failure of a later update.
  String? get updateInstallationBlocker => canInstallUpdate
      ? null
      : runtimeOwnedByAnotherUser
      ? _otherSessionMessage
      : _runtimeVerificationInProgress &&
            _connectionCommand == null &&
            _stopRequest == null
      ? _vpnStateUnconfirmedMessage
      : 'Terminez l’opération VPN en cours avant de mettre à jour.';

  /// Why Windows stops this app from downloading an update, or null. Under the
  /// kill switch without a tunnel, the service lets it reach nothing but the
  /// known API addresses, and no name is resolved.
  String? get updateNetworkBlocker {
    final blocked =
        vpnStatus == VpnStatus.blocked ||
        (vpnStatus != VpnStatus.connected && _retainedProtectionBlocksTraffic);
    if (!blocked) return null;
    return runtimeOwnedByAnotherUser
        ? _otherSessionMessage
        : blockMayBePartial
        ? trafficBlockMessage
        : 'Le kill switch bloque Internet. Reconnectez ou déconnectez le VPN, puis réessayez.';
  }

  /// The publication and signed download are checked before this callback
  /// releases the VPN. The MSI repeats its own checks for manual launches.
  Future<void> installPreparedUpdate() async {
    // The periodic tunnel check is no operation to finish: it ends by itself.
    while (_tunnelHealthCheck != null) {
      await _tunnelHealthCheck!.future;
    }
    if (!canInstallUpdate) {
      if (!_disposed) notifyListeners();
      return;
    }
    _isInstallingUpdate = true;
    updateInstallationError = null;
    // Suspended, not forgotten: an abandoned update gives back what it
    // suspended, including the tunnel its own cleanup stopped.
    final suspendedReconnect = _automaticReconnectIntent;
    final suspendedReconnectLocation = _automaticReconnectLocation;
    final suspendedMigrationReconnect = _migration.reconnectProtocol;
    final tunnelBeforeUpdate = vpnStatus == VpnStatus.connected
        ? activeProtocol
        : null;
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    notifyListeners();
    void resumeAfterFailure() {
      _isInstallingUpdate = false;
      if (_disposed) return;
      updateInstallationError = null;
      _restoreReconnectAfterAbandonedUpdate(
        intent: suspendedReconnect,
        intentLocation: suspendedReconnectLocation,
        migrationReconnect: suspendedMigrationReconnect,
        tunnelBeforeUpdate: tunnelBeforeUpdate,
      );
    }

    var launched = false;
    try {
      launched = await updates.installPreparedUpdate(
        beforeInstall: _releaseVpnForUpdate,
      );
      if (launched && !_disposed) await _quitForUpdate(resumeAfterFailure);
    } finally {
      if (!launched) resumeAfterFailure();
      // An administrator may just have been refused in a dialog of Windows.
      if (!launched && !_disposed) pressesOutside.value++;
      if (!_disposed) notifyListeners();
    }
  }

  /// Stops the tunnel, and throws unless nothing of it is left.
  Future<void> _releaseVpnForUpdate() async {
    var confirmed = false;
    // With an unknown state, the command only reads it again.
    final stateUnknown = _runtimeVerificationPending;
    await _runConnectionCommand(
      (operationId) async {
        try {
          await _disconnectActiveTunnel();
          final states = await Future.wait([
            _safe<bool>(_wireguard.isConnected()),
            _safe<bool>(_openVpn.isConnected()),
            _nativeProtectionActive(VpnProtocol.wireGuard),
            _nativeProtectionActive(VpnProtocol.openVpn),
          ]);
          if (_disposed ||
              !states.every((value) => value == false) ||
              !_markNativeDisconnected(operationId: operationId)) {
            throw PlatformException(code: 'update_vpn_cleanup_failed');
          }
          confirmed = true;
        } catch (_) {
          await _readAndShowNativeState(
            activeProtocol ?? _retainedProtectionProtocol,
            operationId: operationId,
          );
          throw PlatformException(code: 'update_vpn_cleanup_failed');
        }
      },
      initialState: VpnStatus.disconnecting,
      allowDuringUpdate: true,
      // This cleanup is itself the stop: nothing may interrupt it.
      cancellable: false,
    );
    if (!confirmed) {
      throw PlatformException(
        code: stateUnknown ? 'runtime_status_unavailable' : 'update_busy',
      );
    }
  }

  Future<void> _quitForUpdate(VoidCallback onAbandoned) async {
    // Release the executable before either MSI or the portable helper
    // replaces it. Keep reconnect disabled while either updater is waiting.
    if (updates.isPortable) {
      var cancel = false;
      try {
        // The window channel acknowledges the queued close request
        // without waiting for process termination.
        await _window.quit().timeout(const Duration(seconds: 5));
      } catch (_) {
        cancel = true;
      }
      unawaited(
        updates.watchPortableExit(cancel: cancel, onAbandoned: onAbandoned),
      );
    } else {
      try {
        await _window.quit();
      } catch (_) {
        updateInstallationError =
            'L’installateur est ouvert. Fermez FuzeVPN pour continuer.';
      }
    }
  }

  void _restoreReconnectAfterAbandonedUpdate({
    required VpnProtocol? intent,
    required Location? intentLocation,
    required VpnProtocol? migrationReconnect,
    required VpnProtocol? tunnelBeforeUpdate,
  }) {
    // Nothing comes back after an explicit stop or a session change.
    if (_userStoppedVpn || _session.isSigningOut || !_hasSession) return;
    _migration.reconnectProtocol ??= migrationReconnect;
    final stoppedByUpdate =
        tunnelBeforeUpdate != null && vpnStatus != VpnStatus.connected
        ? tunnelBeforeUpdate
        : null;
    final restored = intent ?? stoppedByUpdate;
    if (restored == null ||
        !automaticReconnectEnabled ||
        vpnStatus == VpnStatus.connected) {
      return;
    }
    if (_removedFromAccount) {
      // Connecting would add this PC again: the user learns why the tunnel
      // stopped by the update does not come back.
      _profiles.removalEndedVpn = true;
      return;
    }
    _automaticReconnectIntent = restored;
    if (intent != null) _automaticReconnectLocation = intentLocation;
    _automaticReconnectAttempts = 0;
    _scheduleAutomaticReconnect();
  }

  AppSection section = AppSection.connection;

  /// The answers to the presses, for the messages that tell them.
  final answers = Answers();

  /// Runs what the person asked for. An attempt that begins by itself does not
  /// come through here: what it leaves unchanged is no news.
  Future<void> _asked(Asked kind, Future<void> Function() action) async {
    final press = answers.begin(kind);
    try {
      await action();
    } finally {
      answers.end(kind, press);
      if (!_disposed) notifyListeners();
    }
  }

  /// The user's preferences and their durable writes (see [AppPreferences]).
  late final AppPreferences _preferences = AppPreferences(
    store: _store,
    window: _window,
    answers: answers,
    notify: notifyListeners,
    isDisposed: () => _disposed,
  );
  ThemeMode get themeMode => _preferences.themeMode;
  set themeMode(ThemeMode value) => _preferences.themeMode = value;
  AppLanguage get language => _preferences.language;
  set language(AppLanguage value) => _preferences.language = value;
  VpnProtocolPreference get protocolPreference =>
      _preferences.protocolPreference;
  set protocolPreference(VpnProtocolPreference value) =>
      _preferences.protocolPreference = value;
  VpnProtocol get vpnProtocol => _preferences.vpnProtocol;
  set vpnProtocol(VpnProtocol value) => _preferences.vpnProtocol = value;
  bool get killSwitchEnabled => _preferences.killSwitchEnabled;
  set killSwitchEnabled(bool value) => _preferences.killSwitchEnabled = value;
  bool get dnsProtectionEnabled => _preferences.dnsProtectionEnabled;
  set dnsProtectionEnabled(bool value) =>
      _preferences.dnsProtectionEnabled = value;
  bool get webRtcProtectionEnabled => _preferences.webRtcProtectionEnabled;
  set webRtcProtectionEnabled(bool value) =>
      _preferences.webRtcProtectionEnabled = value;
  bool get ipv4OnlyEnabled => _preferences.ipv4OnlyEnabled;
  // A kill-switch block already in place, left by another account's
  // interrupted attempt, only lets a prepared attempt and its API calls out.
  bool get _preparesConnectionNetworkProtection =>
      killSwitchEnabled ||
      ipv4OnlyEnabled ||
      _nativeProtectionStates.values.any(
        (status) =>
            status != null &&
            status.blocksTraffic &&
            !status.ownedByAnotherUser,
      );
  bool get automaticReconnectEnabled => _preferences.automaticReconnectEnabled;
  set automaticReconnectEnabled(bool value) =>
      _preferences.automaticReconnectEnabled = value;
  SplitTunnelSettings get splitTunnel => _preferences.splitTunnel;
  set splitTunnel(SplitTunnelSettings value) =>
      _preferences.splitTunnel = value;
  bool get launchWithWindows => _preferences.launchWithWindows;
  set launchWithWindows(bool value) => _preferences.launchWithWindows = value;
  bool get launchBlockedByWindows => _preferences.launchBlockedByWindows;
  bool get otherCopyLaunchesWithWindows =>
      _preferences.otherCopyLaunchesWithWindows;
  bool get autoConnectOnLaunch => _preferences.autoConnectOnLaunch;
  set autoConnectOnLaunch(bool value) =>
      _preferences.autoConnectOnLaunch = value;
  bool get windowsNotificationsEnabled =>
      _preferences.windowsNotificationsEnabled;
  set windowsNotificationsEnabled(bool value) =>
      _preferences.windowsNotificationsEnabled = value;
  Set<String> get favoriteLocationIds => _preferences.favoriteLocationIds;
  set favoriteLocationIds(Set<String> value) =>
      _preferences.favoriteLocationIds = value;
  List<String> get recentLocationIds => _preferences.recentLocationIds;
  set recentLocationIds(List<String> value) =>
      _preferences.recentLocationIds = value;
  String? get securitySettingsError =>
      _preferences.securitySettingsError ?? _preferences.ipv4OnlySettingsError;
  set securitySettingsError(String? value) =>
      _preferences.securitySettingsError = value;
  String? get splitTunnelSettingsError => _preferences.splitTunnelSettingsError;
  set splitTunnelSettingsError(String? value) =>
      _preferences.splitTunnelSettingsError = value;
  String? get experienceSettingsError => _preferences.experienceSettingsError;
  String? get settingsPageError => _preferences.settingsPageError;
  String? get locationSettingsError => _preferences.locationSettingsError;
  set experienceSettingsError(String? value) =>
      _preferences.experienceSettingsError = value;
  bool isInitialized = false;
  VpnProtocol? _activeProtocol;
  VpnProtocol? get activeProtocol => _activeProtocol;
  set activeProtocol(VpnProtocol? value) {
    _activeProtocol = value;
    if (value == VpnProtocol.openVpn) _openVpnEngineMayRun = true;
    if (value?.nativeOwner == VpnProtocol.wireGuard) {
      _lostInterfaceMayRemain = true;
    }
  }

  // An OpenVPN tunnel was up and its stop was never confirmed. A tunnel lost
  // by itself leaves its engine in the service, retrying on its own.
  bool _openVpnEngineMayRun = false;
  // The same for a tunnel of the WireGuard family: once silent, it keeps the
  // interface that takes the requests of this window. An attempt can prepare
  // its protection, then end before the service replaces that tunnel.
  bool _lostInterfaceMayRemain = false;
  VpnProtocol? _retainedProtectionProtocol;
  final Map<VpnProtocol, NetworkProtectionStatus?> _nativeProtectionStates = {};
  final Map<VpnProtocol, bool?> _nativeProtectionPresence = {};
  // The last protection status that answered was the interface's own reading
  // of the persisted policy: no privileged runtime process existed. A read
  // that fails afterwards proves nothing, so this holds until a runtime
  // answers or a tunnel state is confirmed.
  bool _runtimeAbsentObserved = false;

  // The last release by an administrator that this window knows of. The first
  // answer of the service may tell one from before it opened.
  int? _administratorRelease;
  bool _administratorReleaseRead = false;
  DateTime? _connectedAt;
  final Stopwatch _connectedClock = Stopwatch();
  Duration _connectedOffset = Duration.zero;
  DateTime? get connectedAt => _connectedAt;
  set connectedAt(DateTime? value) {
    _connectedAt = value;
    _connectedClock
      ..stop()
      ..reset();
    _connectedOffset = Duration.zero;
    if (value != null) {
      final elapsed = _now().difference(value);
      _connectedOffset = Duration(
        seconds: elapsed.inSeconds.clamp(0, 365 * 24 * 60 * 60),
      );
      _connectedClock.start();
    }
  }

  Duration get connectedDuration => _connectedOffset + _connectedClock.elapsed;

  /// Traffic counters of the current tunnel, read passively for display.
  /// Null whenever they cannot be read: they never affect the connection.
  Future<TrafficStatistics?> trafficStatistics() async {
    final protocol = activeProtocol;
    if (_disposed || vpnStatus != VpnStatus.connected || protocol == null) {
      return null;
    }
    try {
      return await switch (protocol) {
        VpnProtocol.wireGuard ||
        VpnProtocol.stealth ||
        VpnProtocol.amneziaWg => _wireguard.trafficStatistics(),
        VpnProtocol.openVpn => _openVpn.trafficStatistics(),
      };
    } catch (_) {
      return null;
    }
  }

  final VpnConnectionStateMachine _connectionStateMachine =
      VpnConnectionStateMachine();
  Future<void>? _connectionCommand;
  // Whether an explicit stop may interrupt the running command. A command
  // that only disconnects is joined instead.
  bool _connectionCommandCancellable = false;
  bool _connectionRequestedByUser = false;
  // The explicit stop in progress: the window, the notification-area menu
  // and the Quit dialog all share it.
  Future<void>? _stopRequest;
  // The user stopped the VPN: until the user connects again, nothing in this
  // session connects or reconnects on its own.
  bool _userStoppedVpn = false;
  // An administrator released the VPN, and no command ran since.
  bool _releasedByAdministrator = false;
  // The passive runtime observation in flight, which a stop lets finish
  // before it starts its own disconnect.
  Future<void>? _runtimeVerificationRun;
  Future<DeviceRevocationResult>? _deviceRevocationCommand;
  bool _isRevokingCurrentDevice = false;
  Location? _connectionTargetLocation;
  final Map<VpnProtocol, String> _knownTunnelLocationIds = {};
  // The server the user chose last, as saved. Unlike [selectedLocation], it
  // outlives the catalogue: a server that fills up leaves the list.
  String? _chosenLocationId;
  // The server of the last confirmed tunnel, which the native caches go back
  // to. Empty once a later attempt may have replaced it.
  String? _cachedLocationId;
  // The saved activation was renewed since the service last connected, or no
  // server answered the copy the service resumed: the next attempt uses the
  // saved one. Or another protocol was chosen instead of the AmneziaWG tunnel
  // it holds.
  bool _serviceCacheOutdated = false;
  Location? get _requestedLocation =>
      _connectionCommand != null ? _connectionTargetLocation : selectedLocation;

  VpnStatus get vpnStatus => _connectionStateMachine.state;
  set vpnStatus(VpnStatus value) => _connectionStateMachine.restore(value);
  bool get isConnectionBusy =>
      _isVpnOperationRunning ||
      _preferences.experienceWritesPending > 0 ||
      isSavingNetworkProtection;

  bool get _isVpnOperationRunning =>
      _isInstallingUpdate ||
      _runtimeVerificationInProgress ||
      _connectionCommand != null ||
      // Between the command a stop cancelled and its own disconnect.
      _stopRequest != null ||
      _isRevokingCurrentDevice;

  /// A protection or split-tunnel preference is not durable yet.
  bool get isSavingNetworkProtection => _preferences.securityWritesPending > 0;

  /// A command runs, whatever started it: the startup resume included, which
  /// runs before [isInitialized].
  bool get isConnectionCommandRunning => _connectionCommand != null;

  /// The running command is a connection the user asked for, not an automatic
  /// attempt.
  bool get isUserConnectRunning =>
      _connectionCommand != null && _connectionRequestedByUser;

  /// An explicit stop is in progress (see [disconnectVpn]).
  bool get isStoppingVpn => _stopRequest != null;

  /// The account sign-out runs: the VPN it stops is stopped on purpose.
  bool get isSigningOut => _session.isSigningOut;

  /// This device is being removed from the account: the VPN it stops is
  /// stopped on purpose.
  bool get isRevokingCurrentDevice => _isRevokingCurrentDevice;

  /// The running command connects, reconnects or renews, and
  /// [disconnectVpn] may interrupt it. Never true for a command that only
  /// disconnects, during an update installation, a sign-out or the
  /// revocation of this device, which stop the VPN themselves.
  bool get canCancelConnection =>
      !_disposed &&
      !_session.isSigningOut &&
      !_isInstallingUpdate &&
      !_isRevokingCurrentDevice &&
      !runtimeOwnedByAnotherUser &&
      _stopRequest == null &&
      _connectionCommand != null &&
      _connectionCommandCancellable;

  /// [disconnectVpn] has something to stop right now: a running command it
  /// may cancel, or, with nothing else running, a tunnel, a retained
  /// protection, a runtime whose state is unknown or a connection to come.
  bool get canDisconnectVpn =>
      canCancelConnection ||
      canCancelPlannedConnection ||
      canCancelAutomaticConnection ||
      (!isConnectionBusy &&
          !runtimeOwnedByAnotherUser &&
          (requiresExplicitDisconnect || _runtimeVerificationPending));

  /// The launch still awaits the account and the servers, but the state of the
  /// VPN has been read and [disconnectVpn] can already stop it. Nothing watches
  /// that state before the launch ends: it is not shown as the current one.
  bool get canDisconnectDuringLaunch =>
      !isInitialized &&
      !_vpnStateUnknown &&
      requiresExplicitDisconnect &&
      canDisconnectVpn;

  /// The launch still awaits the account and the servers, but nothing is up
  /// and the saved activation lets [quickConnect] do without them. Never while
  /// the launch is to connect by itself: a press would take the place of that
  /// connection, and nothing would connect any more if it failed.
  bool get canConnectDuringLaunch =>
      !isInitialized &&
      !_vpnStateUnknown &&
      _noStoredServerChange &&
      !_canAutoConnectOnLaunch &&
      !isLocationMigrationActive &&
      !requiresExplicitDisconnect &&
      !runtimeOwnedByAnotherUser &&
      canResumeOffline;

  /// The launch still awaits the account and the servers, but this window has
  /// just connected or stopped the VPN, or nothing is left of it. That can be
  /// shown before anything watches it, unlike a tunnel found up, which has no
  /// [connectedAt].
  bool get settledDuringLaunch =>
      !isInitialized &&
      !_vpnStateUnknown &&
      (vpnStatus == VpnStatus.connected
          ? connectedAt != null
          : _connectionStateMachine.generation > 0 ||
                _userStoppedVpn && vpnStatus == VpnStatus.disconnected);

  /// With no tunnel and no protection left, the VPN still connects by itself
  /// once the server change in progress ends. [disconnectVpn] cancels that
  /// connection; the change goes on without it.
  bool get canCancelPlannedConnection =>
      !_disposed &&
      !isConnectionBusy &&
      !_session.isSigningOut &&
      !runtimeOwnedByAnotherUser &&
      !requiresExplicitDisconnect &&
      !_runtimeVerificationPending &&
      (_migrationReconnects ||
          (isLocationMigrationActive &&
              _deferredStartupAutoConnect &&
              _canAutoConnectOnLaunch));

  /// With no tunnel and no protection left, the VPN still connects by itself
  /// later: at the next attempt of a recovery, when the network comes back
  /// after the last one, or once a launch connection has its account.
  /// [disconnectVpn] cancels that. Unlike [canCancelPlannedConnection], this
  /// leaves Connect available.
  bool get canCancelAutomaticConnection =>
      !_disposed &&
      !isConnectionBusy &&
      !_session.isSigningOut &&
      !runtimeOwnedByAnotherUser &&
      !requiresExplicitDisconnect &&
      !_runtimeVerificationPending &&
      !canCancelPlannedConnection &&
      !_userStoppedVpn &&
      !_removedFromAccount &&
      _hasSession &&
      ((automaticReconnectEnabled && _automaticReconnectIntent != null) ||
          (_deferredStartupAutoConnect && _canAutoConnectOnLaunch));

  /// The server change in progress connects by itself once it ends.
  bool get _migrationReconnects =>
      _migration.reconnectProtocol != null &&
      (isLocationMigrationActive || _migration.hasScheduledPoll);

  /// No tunnel is up while a protection of ours may still block the network.
  bool get retainsBlockingProtection =>
      vpnStatus != VpnStatus.connected &&
      (_retainedProtectionProtocol != null || vpnStatus == VpnStatus.blocked);

  /// In inclusion mode, the kill switch lets out what is outside the list,
  /// except after a crash or a restart, which this window cannot tell. Nothing
  /// may then say that Internet is blocked: see [blockNotice].
  bool get blockMayBePartial =>
      splitTunnel.effectiveMode == 'include' && !runtimeOwnedByAnotherUser;

  /// What the block of a lost tunnel means, for the window and the
  /// notifications.
  String get trafficBlockMessage => blockMayBePartial
      ? partialBlockMessage
      : 'Internet est bloqué par les protections du VPN.';

  /// [message] as the window and the notifications say it.
  String blockNotice(String message) =>
      blockMayBePartial ? asPartialBlock(message) : message;

  /// [errorMessage] as the window says it.
  String? get shownErrorMessage => switch (errorMessage) {
    final message? => blockNotice(message),
    _ => null,
  };
  bool get runtimeOwnedByAnotherUser => _nativeProtectionStates.values.any(
    (status) => status?.ownedByAnotherUser ?? false,
  );

  /// No privileged runtime process exists, and the protection one persisted
  /// before it stopped is still applied by Windows (after a reboot before
  /// the installed service has started, a portable relaunch, a stopped
  /// service). Only an explicit Disconnect starts a runtime to release it:
  /// nothing automatic may, so every automatic reconnect waits until a
  /// runtime is observed again.
  bool get _retainedProtectionRuntimeAbsent =>
      _retainedProtectionProtocol != null && _runtimeAbsentObserved;

  /// An automatic attempt would start the runtime that does not exist. It
  /// waits under a retained protection and, in a portable copy, in any case:
  /// Windows must never ask for elevation without a request from the user.
  /// Without a protection, the installed service starts without elevation.
  bool get _automaticReconnectAwaitsRuntime =>
      _retainedProtectionRuntimeAbsent ||
      (_runtimeAbsentObserved && updates.isPortable);
  static const _otherSessionMessage = otherSessionMessage;
  static const _vpnStateUnconfirmedMessage =
      'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.';
  static const _localIdentityUnavailableMessage =
      localIdentityUnavailableMessage;
  // The native store cannot read this PC's WireGuard key or account binding:
  // only a new identity, replacing this device, lets WireGuard connect again.
  static const _localIdentityUnavailableIssue = DeviceEnrollmentIssue(
    kind: DeviceEnrollmentIssueKind.localIdentityUnavailable,
    title: 'Identité VPN à renouveler',
    message: _localIdentityUnavailableMessage,
  );
  static const _openVpnPreparationProgressMessage = openVpnPreparationMessage;
  bool get requiresExplicitDisconnect =>
      vpnStatus == VpnStatus.connected ||
      vpnStatus == VpnStatus.blocked ||
      _retainedProtectionProtocol != null ||
      _disconnectUnconfirmed;
  bool get runtimeVerificationPending => _runtimeVerificationPending;

  /// Counts the presses outside the window that act in it: those in the
  /// notification area, and the one that closed a dialog of Windows.
  final pressesOutside = ValueNotifier(0);

  /// How slow a double click may be: the person can change it at any time.
  Duration get doubleClickTime => _window.doubleClickTime;
  @visibleForTesting
  String? get runtimeVerificationErrorCode => _runtimeVerificationFailureCode;
  int? get runtimeVerificationWindowsError => _runtimeVerificationWindowsError;
  List<Location> locations = const [];
  Location? selectedLocation;
  bool _locationSelectionUnavailable = false;

  /// Why the last connection was refused before any tunnel was tried.
  String? _refusalReason;
  String? _unavailableLocationId;
  UserProfile? get profile => _session.profile;
  set profile(UserProfile? value) {
    if (_session.profile?.userId != value?.userId) {
      if (_session.profile != null ||
          (_stealth.cache != null &&
              _stealth.cache!.accountId != value?.userId)) {
        _resetStealthAccount();
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      if (_session.profile != null) {
        // A subsequent read failure may retain a snapshot only for its owner.
        devices = const [];
        isLoadingDevices = false;
        deviceErrorMessage = null;
      }
    }
    _session.profile = value;
  }

  Subscription? subscription;
  bool isLoadingSubscription = false;
  String? subscriptionErrorMessage;
  Future<void>? _subscriptionRequest;
  int _subscriptionGeneration = 0;

  /// The account's ad blocker, read when its settings panel appears.
  DnsFilterSettings? dnsFilter;
  bool isLoadingDnsFilter = false;
  String? dnsFilterErrorMessage;
  bool? _requestedAdBlocking;

  /// The change the shown error is about, for [retryDnsFilter] to send again.
  bool? _failedAdBlocking;
  Future<void>? _dnsFilterRequest;
  int _dnsFilterGeneration = 0;

  /// The switch position: the requested value while it is being saved.
  bool get adBlockingShown =>
      _requestedAdBlocking ?? dnsFilter?.adBlocking ?? false;
  bool get isSavingDnsFilter => _requestedAdBlocking != null;

  /// The account's devices and this PC's binding (see [DeviceRegistry]).
  late final DeviceRegistry _deviceRegistry = DeviceRegistry(window: _window);
  List<VpnDevice> get devices => _deviceRegistry.devices;
  set devices(List<VpnDevice> value) => _deviceRegistry.devices = value;
  int get deviceLimit => _deviceRegistry.limit;
  set deviceLimit(int value) => _deviceRegistry.limit = value;
  String? get currentDeviceId => _deviceRegistry.currentDeviceId;
  set currentDeviceId(String? value) {
    if (value != currentDeviceId && currentDeviceId != null) {
      _profiles.removedAt = null;
      _forgetStealthActivation();
    }
    // This PC holds a device again: the removal is over.
    if (value != null) _forgetDeviceRemoval();
    // Another device can never replay this one's pending renewal.
    final requested = _openVpnRenewalRequestedDeviceId;
    if (value != null && requested != null && requested != value) {
      unawaited(_forgetOpenVpnRenewalRequest());
    }
    _deviceRegistry.bind(value);
    _noteDeviceAccount();
  }

  void _forgetDeviceRemoval() {
    if (_profiles.removedDeviceFor == null) return;
    _profiles
      ..removedDeviceFor = null
      ..removalEndedVpn = false;
    unawaited(_safe<void>(_store.clearRemovedDeviceAccount()));
  }

  /// This PC's device belongs to the signed-in account, which enrolled or
  /// listed it: another account that does not list it has not removed it.
  void _noteDeviceAccount() {
    final deviceId = currentDeviceId;
    final userId = profile?.userId;
    if (deviceId == null ||
        userId == null ||
        userId == _deviceRegistry.currentDeviceAccount) {
      return;
    }
    _deviceRegistry.currentDeviceAccount = userId;
    unawaited(_safe<void>(_store.saveDeviceAccount(deviceId, userId)));
  }

  /// Location saved as the active user choice. It only changes after ready.
  Location? realDeviceLocation;

  /// Location used by the currently connected tunnel, if any.
  String? tunnelLocationId;
  Location? get tunnelLocation =>
      locations
          .where((location) => location.id == tunnelLocationId)
          .firstOrNull ??
      (realDeviceLocation?.id == tunnelLocationId
          ? realDeviceLocation
          : null) ??
      (_deviceRegistry.current?.location?.id == tunnelLocationId
          ? _deviceRegistry.current?.location
          : null);

  /// The location migration this device follows (see
  /// [LocationMigrationTracker]).
  late final LocationMigrationTracker _migration = LocationMigrationTracker(
    elapsed: _elapsed,
  );

  /// Public destination selected for the pending migration, never active early.
  Location? get pendingTargetLocation => _migration.pendingTargetLocation;
  set pendingTargetLocation(Location? value) =>
      _migration.pendingTargetLocation = value;
  LocationMigration? get locationMigration => _migration.migration;
  set locationMigration(LocationMigration? value) =>
      _migration.migration = value;
  String? get locationMigrationMessage => _migration.message;
  set locationMigrationMessage(String? value) => _migration.message = value;
  String? get locationMigrationError =>
      _migration.resumeMarkerMissing && isLocationMigrationActive
      ? 'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.'
      : _migration.error;
  set locationMigrationError(String? value) => _migration.error = value;
  bool get isPollingLocationMigration => _migration.isPolling;
  set isPollingLocationMigration(bool value) => _migration.isPolling = value;
  bool isLoadingLocations = true;
  int _locationsRefreshEpoch = 0;
  bool get isLoadingDevices => _deviceRegistry.isLoading;
  set isLoadingDevices(bool value) => _deviceRegistry.isLoading = value;
  bool apiReachable = true;
  bool openVpnRuntimeAvailable = false;
  final _stealth = _StealthState();
  bool get stealthAvailable => _canOfferStealth;
  bool get stealthUpdateRequired => _stealth.outdated;

  /// Whether Stealth is available was never read: no account is open, or the
  /// API has not answered. This says nothing about the service itself.
  bool get stealthUnverified => _stealthUnverified;
  final _profiles = _PreparationState();
  late final _networkMemory = AutomaticNetworkMemory(
    window: _window,
    store: _store,
    now: _now,
  );
  bool get canResumeOffline => _offlineActivation(selectedLocation) != null;

  bool _amneziaWgRuntimeAvailable = false;

  bool get amneziaWgAvailable =>
      _amneziaWgRuntimeAvailable &&
      (_stealth.cache?.amneziaWg != null ||
          locations.any(
            (location) =>
                location.supportedProtocols.contains(VpnProtocol.amneziaWg),
          ));

  /// The engine [protocol] needs cannot run on this PC, whatever the
  /// location. Null while it can.
  String? _engineIssue(VpnProtocol protocol) => switch (protocol) {
    VpnProtocol.openVpn when !openVpnRuntimeAvailable => 'Le composant OpenVPN intégré n’a pas pu être préparé sur cet ordinateur. Fermez puis rouvrez FuzeVPN et acceptez la demande Windows.',
    VpnProtocol.amneziaWg when !_amneziaWgRuntimeAvailable =>
      'AmneziaWG est indisponible sur cet ordinateur.',
    _ => null,
  };

  /// [_engineIssue] of the protocol chosen in the settings.
  String? get protocolEngineIssue => switch (protocolPreference) {
    VpnProtocolPreference.openVpn => _engineIssue(VpnProtocol.openVpn),
    VpnProtocolPreference.amneziaWg => _engineIssue(VpnProtocol.amneziaWg),
    _ => null,
  };

  /// Why no location can be offered for the chosen protocol.
  String get noCompatibleLocationReason =>
      protocolEngineIssue ??
      (locations.isEmpty && (isLoadingLocations || !apiReachable)
          ? 'La liste des emplacements ne peut pas être chargée pour le moment.'
          : 'Aucun emplacement compatible n’est disponible pour ce protocole.');

  // An unknown profile is distinct from a confirmed absence on this device.
  ({String deviceId, bool present})? _amneziaWgProfile;
  ({String userId, TimedPause pause})? _amneziaWgRetry;
  bool? get _currentAmneziaWgPresence {
    final known = _amneziaWgProfile;
    if (known != null && currentDeviceId == known.deviceId) {
      return known.present;
    }
    return _deviceRegistry.current?.hasAmneziaWgProfile == true ? true : null;
  }

  bool get currentDeviceHasAmneziaWgProfile =>
      _currentAmneziaWgPresence == true;

  bool locationLockedByAmneziaWg(Location target) =>
      currentDeviceHasAmneziaWgProfile &&
      (_currentStealthLocation?.id ?? tunnelLocationId) != target.id;

  static const _amneziaWgConnectionFailedMessage =
      'La connexion AmneziaWG a échoué. Vérifiez le réseau ou choisissez un autre protocole.';

  static String _amneziaWgFailureMessage(PlatformException error) {
    // The local key, not the network: another protocol would not repair it.
    if (error.code == 'key_unavailable') {
      return _localIdentityUnavailableMessage;
    }
    if (error.code == 'storage_failure') {
      return wireGuardPlatformErrorMessage('storage_error');
    }
    // Such as a file quarantined since the start: checking the network finds
    // nothing.
    final cause = wireGuardPlatformErrorMessage(error.code, error.details);
    return asksForUserAction(cause) ? cause : _amneziaWgConnectionFailedMessage;
  }

  static const _amneziaWgEnrollmentRetries = 2;

  static const _nativeOwners = [VpnProtocol.wireGuard, VpnProtocol.openVpn];
  bool get devicesReachable => _deviceRegistry.reachable;
  set devicesReachable(bool value) => _deviceRegistry.reachable = value;
  String? get revokingDeviceId => _deviceRegistry.revokingDeviceId;
  set revokingDeviceId(String? value) =>
      _deviceRegistry.revokingDeviceId = value;
  String? errorMessage;
  // The kill switch the service applies to a tunnel this window found up or
  // resumed, instead of connecting it with its own settings: the setting may
  // have changed since. Null until the service says so.
  bool _tunnelFound = false;
  bool? _foundKillSwitch;
  // The one asked for when this window had that tunnel resumed.
  bool _resumedKillSwitch = false;
  // The included ranges it has no route for, by the same reading. Null also
  // from a service that does not say.
  List<String>? _foundUnroutedRanges;

  /// The running tunnel does not follow the kill switch setting shown.
  String? get killSwitchNotice =>
      vpnStatus == VpnStatus.connected &&
          !runtimeOwnedByAnotherUser &&
          (_foundKillSwitch ?? killSwitchEnabled) != killSwitchEnabled
      ? 'Cette connexion n’utilise pas votre réglage du kill switch. Déconnectez puis reconnectez le VPN pour l’appliquer.'
      : null;

  String? _splitTunnelNotice;
  String? get splitTunnelNotice => vpnStatus == VpnStatus.connected
      ? _splitTunnelNotice ?? _unroutedRangesNotice
      : null;

  /// Whether each native owner's tunnel carries IPv6: the activation this
  /// process sent, then what the engine replied.
  final Map<VpnProtocol, bool> _tunnelIpv6 = {};
  String? get deviceErrorMessage => _deviceRegistry.errorMessage;
  set deviceErrorMessage(String? value) => _deviceRegistry.errorMessage = value;
  DeviceEnrollmentIssue? deviceEnrollmentIssue;
  bool isResendingVerificationEmail = false;

  /// Source text shown on the e-mail confirmation card after a resend.
  /// [verificationEmailRetryAfterSeconds] fills its `{seconds}` placeholder.
  String? verificationEmailNotice;
  int? verificationEmailRetryAfterSeconds;

  _SignInPrompt? _pendingSignIn;
  Timer? _automaticReconnectTimer;
  int _reconnectGeneration = 0;
  bool _automaticReconnectInProgress = false;
  int _automaticReconnectAttempts = 0;
  static const _reconnectDelays = [3, 6, 12, 24, 48];
  // The pace that follows them while a kill switch blocks the network. It
  // also blocks the probes Windows uses to say that the network is back:
  // without another attempt, the block could outlast the outage for good.
  static const _slowReconnectDelay = Duration(seconds: 90);
  // The last attempt found no configuration to resume with, neither in the
  // service nor on this PC: only a connection through the API brings one, and
  // the account is not loaded.
  bool _reconnectConfigurationMissing = false;
  // The launch connection was asked for: like a retry of the user, the
  // attempts may then verify the saved session under the kill switch.
  bool _reconnectLoadsAccount = false;
  // The times a connectivity hint restarted the attempt cycle since the
  // episode began: the adapter events of a failed attempt would otherwise
  // restart it without end. A successful connection, an explicit user
  // action, a system resume and a fresh tunnel drop each open a new episode.
  int _connectivityCycleRestarts = 0;
  int _standbyCheck = 0;
  static const _connectivityCycleRestartLimit = 5;
  // The attempt a network hint scheduled. Windows can report one return of
  // the network several times (per interface and address family before
  // Windows 10 2004): the hints received before that attempt are the same
  // restart.
  Timer? _connectivityRestart;
  // A network hint came during an automatic attempt, or while the hints of
  // its adapter were expected: if it was the last attempt, nothing else would
  // tell that the network is back.
  bool _connectivityHintHeld = false;
  bool get savedSessionVerificationPending => _session.verificationPending;
  @visibleForTesting
  bool get sessionStorageUnavailable => _session.storageUnavailable;

  /// The saved session could not be read by any automatic retry: the
  /// interface offers a new sign-in besides another verification.
  bool get savedSessionStaysUnreadable => _session.staysUnreadable;

  /// The service keeps refusing the saved session without ending it.
  bool get savedSessionStaysRefused => _session.staysRefused;
  bool get savedSessionOffersSignIn =>
      savedSessionStaysUnreadable || savedSessionStaysRefused;
  bool get isVerifyingSavedSession => _session.recoveryInProgress;

  /// An account is signed in, or its saved session is not verified yet. The
  /// service and a saved activation connect without the API: an interrupted
  /// tunnel is resumed in both cases.
  bool get _hasSession => profile != null || savedSessionVerificationPending;
  String? get savedSessionVerificationErrorMessage =>
      _session.verificationErrorMessage;
  bool _windowListenerStarted = false;
  bool _bootstrapInvalidationDeferred = false;
  VpnProtocol? _automaticReconnectIntent;
  // The server a failed Connect asked for: the attempts that follow it go
  // there, and not back to the server of the interrupted tunnel.
  Location? _automaticReconnectLocation;
  TimedPause? _connectivityEventsPause;

  bool _disposed = false;
  bool _disconnectUnconfirmed = false;
  bool _runtimeVerificationPending = false;
  bool _runtimeVerificationInProgress = false;
  // The first state read of this window has not answered: a tunnel may run
  // while the state shown is still the initial one.
  bool _startupStatePending = false;
  // This launch has read that no server change of an earlier run is left to
  // resume, which needs the account.
  bool _noStoredServerChange = false;
  bool _collectingStartupState = false;
  _StateRead? _lastStateRead;
  bool _runtimeInteractionStarted = false;
  String? _runtimeVerificationFailureCode;
  int? _runtimeVerificationWindowsError;
  Timer? _runtimeVerificationTimer;
  int _runtimeVerificationRetries = 0;
  static const _runtimeVerificationDelays = [250, 1000, 2000];
  // Windows starts the installed service with delayed auto-start. Keep passive
  // observations alive for about five minutes instead of abandoning it before
  // SCM has started the service. Other observation failures remain short-lived.
  static const _serviceStartupVerificationDelays = [
    250,
    1000,
    2000,
    5000,
    10000,
    15000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
  ];
  // A launch request belongs to this startup. Enabling the preference while
  // offline applies to the next launch, never to an account check in flight.
  bool _startupAutoConnectRequested = false;
  bool _deferredStartupAutoConnect = false;
  bool get _canAutoConnectOnLaunch =>
      _startupAutoConnectRequested && autoConnectOnLaunch && !_userStoppedVpn;

  void _cancelStartupAutoConnect() {
    _startupAutoConnectRequested = false;
    _deferredStartupAutoConnect = false;
  }

  static const _runtimeVerificationMessage =
      'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.';
  Timer? _tunnelHealthTimer;
  Completer<void>? _tunnelHealthCheck;
  bool get _tunnelHealthCheckInProgress => _tunnelHealthCheck != null;
  set _tunnelHealthCheckInProgress(bool value) {
    _tunnelHealthCheck?.complete();
    _tunnelHealthCheck = value ? Completer<void>() : null;
  }

  int _consecutiveDisconnectedChecks = 0;
  int _consecutiveHealthFailures = 0;
  bool _tunnelHealthUnconfirmed = false;
  // The runtime owner of a tunnel that went down by itself, until something
  // replaces or stops its engine: the runtime may still bring it back. Read
  // every third period of the monitor (12 s).
  VpnProtocol? _interruptedOwner;
  int _interruptedPeriods = 0;
  static const _interruptedReadPeriods = 3;
  ({int operationId, String code})? _nativeConnectionFailure;

  // Until it expires, creating the OpenVPN profile again returns the same
  // certificate, and the servers re-verify it at every TLS renegotiation, so
  // expiry also ends an established tunnel. A connection renews it first
  // when it expires within this window.
  static const _openVpnRenewalWindow = Duration(days: 14);
  // Native codes for a server that refused this device's certificate, and
  // the renewal trigger each one gives the next attempt.
  static const _openVpnCertificateRefusals = {
    'openvpn_certificate_expired': 'openvpn_certificate_expired',
    'openvpn_client_certificate_rejected': 'certificate_invalid',
  };
  // Dates only: the certificate itself never enters Dart memory beyond
  // import. Known from the last activation the control plane returned.
  ({String deviceId, DateTime notAfter})? _openVpnCertificate;
  // The server refused that certificate when a tunnel used it.
  ({String deviceId, String trigger})? _openVpnCertificateRefusal;
  // This PC can no longer read its active key: the native layer keeps the
  // lost record until a renewed certificate connects or the identity goes.
  static const _openVpnIdentityUnreadableCode = 'openvpn_local_identity_failed';
  bool _openVpnIdentityUnreadable = false;
  // The device whose renewal was requested and whose renewed certificate has
  // not connected yet, with the SHA-256 of the pending CSR it was requested
  // for. Persisted before /renew: the server may issue the certificate (and
  // revoke the previous one) without its answer ever arriving, and replaying
  // the same pending CSR is free.
  String? _openVpnRenewalRequestedDeviceId;
  String? _openVpnRenewalCsrSha256;
  // The server's Retry-After after a 429: no OpenVPN creation or renewal
  // for that device is sent before this pause ends.
  ({String deviceId, TimedPause pause})? _openVpnRequestsBlocked;

  /// [cancellable] is false for a command that only disconnects: an explicit
  /// stop joins it instead of interrupting it. It cannot be derived from
  /// [initialState], since a location change starts by disconnecting and
  /// then reconnects. [fromStop] marks the disconnect of an explicit stop,
  /// the only command that may start while that stop is in progress or while
  /// the runtime state is unknown. [userConnect] marks a connection the user
  /// asked for, which ends what an earlier explicit stop suspended.
  /// [keepLaunchConnection] is for a command that neither connects nor stops
  /// anything: the launch connection still starts after it. [recoverFailure]
  /// marks the launch connection, which the automatic recovery follows when it
  /// fails. [replacesRecovery] is the protocol chosen instead of the one an
  /// automatic recovery was connecting with, which that choice has ended.
  /// [onlyUnprotected] is for a connection that must find nothing to stop: a
  /// tunnel or a protection that appeared since the click is left as it is.
  Future<void> _runConnectionCommand(
    Future<void> Function(int operationId) action, {
    VpnStatus? initialState,
    bool allowDuringUpdate = false,
    bool cancellable = true,
    bool fromStop = false,
    bool userConnect = false,
    bool keepLaunchConnection = false,
    bool recoverFailure = false,
    bool onlyUnprotected = false,
    VpnProtocol? replacesRecovery,
  }) {
    final refusal = _commandRefusal(
      allowDuringUpdate: allowDuringUpdate,
      fromStop: fromStop,
      keepLaunchConnection: keepLaunchConnection,
      onlyUnprotected: onlyUnprotected,
    );
    if (refusal != null) return refusal;

    _SuspendedReconnect? suspendedReconnect;
    var perform = action;
    if (userConnect) {
      _sessions.retryNow();
      perform = (operationId) => _performUserConnection(operationId, action);
      suspendedReconnect = _suspendAutomaticReconnect(replacesRecovery);
      _userStoppedVpn = false;
      // A new attempt can fail before enrollment (e.g. incompatible
      // protocol). A previous enrollment card must not hide that reason.
      deviceEnrollmentIssue = null;
      errorMessage = null;
    } else if (recoverFailure) {
      _reconnectLoadsAccount = true;
      suspendedReconnect = (
        protocol: vpnProtocol,
        locationId: _resumableLocationId(vpnProtocol),
        generation: _reconnectGeneration,
        loadsAccount: true,
      );
    }
    final firstState =
        initialState ??
        (requiresExplicitDisconnect
            ? VpnStatus.disconnecting
            : VpnStatus.preparing);
    final operationId = _connectionStateMachine.begin(firstState);
    _runtimeInteractionStarted = true;
    _diagnosticGeneration++;
    _diagnosticCandidate = null;
    _diagnosticOperation = firstState == VpnStatus.disconnecting
        ? 'disconnect'
        : 'connect';
    _connectionTargetLocation = selectedLocation;
    _nativeConnectionFailure = null;
    _wireGuardClock.unanswered = _amneziaWgClock.unanswered = false;
    _locationChangeLostTunnel = false;
    _locationChangeSessionExpired = false;
    _releasedByAdministrator = false;
    final completion = Completer<void>();
    _connectionCommand = completion.future;
    _connectionCommandCancellable = cancellable;
    _connectionRequestedByUser = userConnect;
    notifyListeners();
    unawaited(
      _executeConnectionCommand(
        operationId,
        perform,
        completion,
        press: userConnect ? answers.begin(Asked.connection) : null,
        suspendedReconnect: suspendedReconnect,
      ),
    );
    return completion.future;
  }

  /// What a new command gives back instead of starting: the operation that
  /// runs in its place, or nothing to wait for. Null when it may start.
  Future<void>? _commandRefusal({
    required bool allowDuringUpdate,
    required bool fromStop,
    required bool keepLaunchConnection,
    required bool onlyUnprotected,
  }) {
    if (_disposed ||
        (_isInstallingUpdate && !allowDuringUpdate) ||
        _session.isSigningOut ||
        _isRevokingCurrentDevice ||
        _preferences.experienceWritesPending > 0 ||
        _preferences.securityWritesPending > 0) {
      return Future<void>.value();
    }
    // Nothing else may start between the command a stop cancelled and the
    // disconnect of that stop.
    final stopping = _stopRequest;
    if (stopping != null && !fromStop) return stopping;
    // An account sign-in may replace the native identity: no command may
    // enroll or connect with the previous session's token meanwhile. A
    // sign-in only starts when no tunnel, protection or command remains, so
    // nothing needs a Disconnect during it.
    if (_session.signInInProgress && !fromStop) return Future<void>.value();
    if (runtimeOwnedByAnotherUser) {
      errorMessage = _otherSessionMessage;
      notifyListeners();
      return Future<void>.value();
    }
    if (!keepLaunchConnection) _cancelStartupAutoConnect();
    if (_runtimeVerificationPending && !fromStop) {
      return retryRuntimeVerification();
    }
    final running = _connectionCommand;
    if (running != null) return running;
    if (onlyUnprotected && requiresExplicitDisconnect) {
      return Future<void>.value();
    }
    return null;
  }

  /// A release can also have come just before a stop, or while nothing was
  /// connected: found only later, it would pass for one of this connection.
  /// So can another account have taken the VPN: the service would refuse.
  Future<void> _performUserConnection(
    int operationId,
    Future<void> Function(int operationId) action,
  ) async {
    final another = await _acknowledgeAdministratorRelease();
    if (another != null &&
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          another: another,
        )) {
      return;
    }
    if (_acceptConnectionOperation(operationId)) {
      // That account has neither a tunnel nor a block any more: the
      // service refuses this attempt if it still keeps the VPN for it.
      _nativeProtectionStates.removeWhere(
        (_, status) => status?.ownedByAnotherUser ?? false,
      );
      await action(operationId);
    }
  }

  /// Ends the automatic recovery for a connection of the user. Returns what
  /// to resume if that connection does not succeed, null for nothing.
  _SuspendedReconnect? _suspendAutomaticReconnect(
    VpnProtocol? replacesRecovery,
  ) {
    final intent = _automaticReconnectIntent ?? replacesRecovery;
    final loadsAccount = _reconnectLoadsAccount;
    _cancelAutomaticReconnect();
    if (intent == null) return null;
    return (
      protocol: intent,
      locationId: _resumableLocationId(intent),
      generation: _reconnectGeneration,
      loadsAccount: loadsAccount,
    );
  }

  Future<void> _executeConnectionCommand(
    int operationId,
    Future<void> Function(int operationId) action,
    Completer<void> completion, {
    int? press,
    _SuspendedReconnect? suspendedReconnect,
  }) async {
    try {
      try {
        await action(operationId);
      } finally {
        await _settleUnfinishedConnection(operationId);
        if (suspendedReconnect != null) {
          _restoreSuspendedReconnect(operationId, suspendedReconnect);
        }
        await _releaseIdleIpv4OnlyProtection(operationId: operationId);
        _explainClockSetBack(operationId);
      }
      if (!completion.isCompleted) completion.complete();
    } catch (error, stackTrace) {
      if (!completion.isCompleted) completion.completeError(error, stackTrace);
    } finally {
      _finishDiagnosticOperation(operationId);
      if (_nativeConnectionFailure?.operationId == operationId) {
        _nativeConnectionFailure = null;
      }
      _connectionStateMachine.finish(operationId);
      if (identical(_connectionCommand, completion.future)) {
        _connectionCommand = null;
        if (!_disposed &&
            activeProtocol != null &&
            vpnStatus == VpnStatus.connected) {
          _scheduleStealthRefresh();
          if (_needsProfilePreparation) {
            _scheduleProfilePreparation();
          }
          if (savedSessionVerificationPending &&
              !_automaticReconnectInProgress) {
            unawaited(
              _safe<void>(_recoverSavedSession(allowAutoConnect: false)),
            );
          }
        }
        // The account check that came due meanwhile gave way to this command.
        _scheduleSavedSessionVerificationRetry();
        _connectionCommandCancellable = false;
        _connectionRequestedByUser = false;
        _connectionTargetLocation = null;
        _refreshMissingDeviceOnDisplay();
        if (_bootstrapInvalidationDeferred) {
          _bootstrapInvalidationDeferred = false;
          if (!_disposed) _api.invalidateBootstrapCache();
        }
      }
      if (press != null) answers.end(Asked.connection, press);
      if (!_disposed) notifyListeners();
    }
  }

  /// A command can give way without an outcome, for instance when this PC is
  /// removed from the account meanwhile. Nothing runs any more then: instead
  /// of a connection in progress, the window shows what the runtime reports.
  Future<void> _settleUnfinishedConnection(int operationId) async {
    bool unfinished() =>
        _acceptConnectionOperation(operationId) &&
        (vpnStatus == VpnStatus.preparing || vpnStatus == VpnStatus.connecting);
    if (!unfinished() ||
        await _restoreRetainedNetworkProtection(operationId: operationId) ||
        !unfinished()) {
      return;
    }
    _transitionConnection(operationId, VpnStatus.error);
    if (deviceEnrollmentIssue == null) {
      errorMessage ??=
          'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.';
    }
  }

  // A server refuses a handshake dated before the last one it accepted from
  // the same key: a clock set back is then the likely cause of its silence.
  // AmneziaWG has a key of its own.
  final _wireGuardClock = _TunnelClock();
  final _amneziaWgClock = _TunnelClock();
  static const _clockSetBackMessage =
      'L’heure de ce PC a reculé depuis la dernière connexion : le serveur peut refuser le VPN. Vérifiez la date et l’heure de Windows. Si elles sont exactes, choisissez un autre emplacement.';

  Future<void> _loadTunnelClocks() async {
    _wireGuardClock.load(await _safe<DateTime?>(_store.tunnelClock()));
    _amneziaWgClock.load(await _safe<DateTime?>(_store.amneziaWgTunnelClock()));
  }

  /// A [fresh] tunnel was accepted with the present time, even an earlier
  /// one. While it lasts, the latest time seen counts.
  void _noteTunnelClock(VpnProtocol protocol, {required bool fresh}) {
    if (protocol == VpnProtocol.openVpn) return;
    final amneziaWg = protocol == VpnProtocol.amneziaWg;
    final clock = amneziaWg ? _amneziaWgClock : _wireGuardClock;
    final now = _now();
    final seen = clock.seen;
    if (!fresh && seen != null && !now.isAfter(seen)) return;
    clock.seen = now;
    final saved = clock.saved;
    if (!fresh &&
        saved != null &&
        now.difference(saved).abs() < const Duration(minutes: 30)) {
      return;
    }
    clock.saved = now;
    unawaited(
      _safe<void>(
        amneziaWg
            ? _store.saveAmneziaWgTunnelClock(now)
            : _store.saveTunnelClock(now),
      ),
    );
  }

  /// No server has accepted anything from the new AmneziaWG key yet.
  Future<void> _resetAmneziaWgIdentity(String accountId) async {
    await _wireguard.resetAmneziaWgIdentity(accountId: accountId);
    _amneziaWgClock
      ..seen = null
      ..saved = null;
    unawaited(_safe<void>(_store.saveAmneziaWgTunnelClock(null)));
  }

  Future<T> _watchHandshake<T>(
    Future<T> connecting, {
    bool amneziaWg = false,
  }) async {
    try {
      return await connecting;
    } on PlatformException catch (error) {
      if (error.code == 'tunnel_handshake_timeout') {
        (amneziaWg ? _amneziaWgClock : _wireGuardClock).unanswered = true;
      }
      rethrow;
    }
  }

  void _explainClockSetBack(int operationId) {
    final now = _now();
    if ((!_wireGuardClock.explainsSilence(now) &&
            !_amneziaWgClock.explainsSilence(now)) ||
        !_acceptConnectionOperation(operationId) ||
        (vpnStatus != VpnStatus.error && vpnStatus != VpnStatus.blocked) ||
        runtimeOwnedByAnotherUser ||
        deviceEnrollmentIssue != null ||
        _connectCancelled(operationId)) {
      return;
    }
    errorMessage = _clockSetBackMessage;
  }

  /// A Connect clicked during an outage replaces the automatic recovery in
  /// progress. When it fails too, the recovery goes on with what was asked
  /// for: the click must not be what leaves the VPN down once the network is
  /// back. The launch connection starts from the saved activation without
  /// waiting for the network: its failure is followed the same way. When the
  /// Connect has only started a server change, which connects by itself once it
  /// ends, the recovery waits behind it. A stop, a cancellation, a session
  /// change or a refusal that only the user can answer still ends it.
  void _restoreSuspendedReconnect(
    int operationId,
    _SuspendedReconnect suspended,
  ) {
    final behindServerChange =
        _migrationReconnects && vpnStatus != VpnStatus.connected;
    if (_disposed ||
        !_acceptConnectionOperation(operationId) ||
        (vpnStatus != VpnStatus.error &&
            vpnStatus != VpnStatus.blocked &&
            !behindServerChange) ||
        // Whatever cancels the recovery meanwhile moves the generation on.
        suspended.generation != _reconnectGeneration ||
        _userStoppedVpn ||
        _connectCancelled(operationId) ||
        runtimeOwnedByAnotherUser ||
        !automaticReconnectEnabled ||
        _enrollmentIssueNeedsUser ||
        _chosenLocationUnavailable(suspended.protocol) ||
        (!_hasSession && _retainedProtectionProtocol == null) ||
        (!behindServerChange &&
            (_migration.reconnectProtocol != null ||
                isLocationMigrationActive))) {
      return;
    }
    final protocol = protocolPreference == VpnProtocolPreference.automatic
        ? suspended.protocol
        : vpnProtocol;
    final requested = _requestedLocation;
    // Same tunnel, same server: whichever configuration the service kept
    // from the failed attempt leads there.
    if (requested != null &&
        protocol == suspended.protocol &&
        requested.id == suspended.locationId) {
      _knownTunnelLocationIds[protocol] = requested.id;
    }
    _automaticReconnectIntent = protocol;
    _automaticReconnectLocation = requested;
    // The option may have been turned off meanwhile.
    _reconnectLoadsAccount = suspended.loadsAccount && autoConnectOnLaunch;
    _scheduleAutomaticReconnect();
  }

  Future<void> _releaseIdleIpv4OnlyProtection({
    required int operationId,
  }) async {
    final owner = _retainedProtectionProtocol;
    if (owner == null ||
        !ipv4OnlyEnabled ||
        killSwitchEnabled ||
        vpnStatus == VpnStatus.connected ||
        _retainedProtectionBlocksTraffic ||
        _retainedProtectionRuntimeAbsent ||
        runtimeOwnedByAnotherUser ||
        _disconnectUnconfirmed ||
        _stopRequest != null ||
        _automaticReconnectTimer != null ||
        _migration.reconnectProtocol != null ||
        !_acceptConnectionOperation(operationId)) {
      return;
    }
    // Keep the prepared filter across protocol fallback and retries. Only a
    // completed command with no pending replacement can release it here.
    final cancelled = _connectCancelled(operationId);
    final partialMessage = errorMessage == _partialProtectionMessage;
    try {
      await _disconnectActiveTunnel();
      if (!_acceptConnectionOperation(operationId)) return;
      // No adapter was removed: the next hint is about the network.
      _connectivityEventsPause = null;
      if (cancelled) {
        _markNativeDisconnected(operationId: operationId);
      } else if (partialMessage) {
        errorMessage = 'La connexion VPN s’est interrompue.';
      }
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      _retainedProtectionProtocol = owner;
      _disconnectUnconfirmed = true;
      errorMessage = _unknownProtectionMessage;
    }
  }

  bool _acceptConnectionOperation(int? operationId) =>
      _connectionStateMachine.owns(operationId);

  bool _isCurrentConnectionGeneration(int generation) =>
      !_disposed && _connectionStateMachine.generation == generation;

  bool _transitionConnection(int? operationId, VpnStatus state) {
    final changed = state != vpnStatus;
    if (!_connectionStateMachine.transition(operationId, state)) return false;
    // The service is about to replace the engine of this owner.
    if (state == VpnStatus.connecting &&
        vpnProtocol.nativeOwner == _interruptedOwner) {
      _interruptedOwner = null;
    }
    // A tunnel that came up or ended takes the routes of the connections kept
    // to the API with it.
    if (changed &&
        state != VpnStatus.preparing &&
        state != VpnStatus.connecting &&
        state != VpnStatus.disconnecting) {
      _api.renewConnections();
    }
    return true;
  }

  Future<void>? _invalidateConnectionOperation({VpnStatus? state}) {
    final running = _connectionCommand;
    _nativeConnectionFailure = null;
    _connectionStateMachine.invalidate(state: state);
    _profiles.signal();
    return running;
  }

  /// Ends the running command before a stop, a sign-out or the removal of
  /// this device. The native layer is strictly first in, first out: waiting
  /// for the call in flight puts the disconnect that follows behind a late
  /// connection. The runtime interrupts that connect first when it can; a
  /// command that only disconnects is never interrupted.
  Future<void> _endRunningCommand({required VpnStatus state}) async {
    final interrupt = _connectionCommandCancellable;
    final running = _invalidateConnectionOperation(state: state);
    if (!_disposed) notifyListeners();
    if (running == null) return;
    await (interrupt ? _interruptConnect(running) : _safe<void>(running));
  }

  void _recordNativeConnectionFailure(int? operationId, String code) {
    if (operationId != null && _acceptConnectionOperation(operationId)) {
      _nativeConnectionFailure = (operationId: operationId, code: code);
    }
  }

  /// Whether the current command [operationId] ended in a connect already
  /// settled by [_settleCancelledConnect].
  bool _connectCancelled(int operationId) {
    final failure = _nativeConnectionFailure;
    return _acceptConnectionOperation(operationId) &&
        failure != null &&
        failure.operationId == operationId &&
        failure.code == connectionCancelledCode;
  }

  /// The notice shown is a connect cancelled while its kill switch is kept:
  /// a calm outcome, which the notification area does not report as a
  /// failed connection.
  bool get connectCancelledWhileBlocked =>
      vpnStatus == VpnStatus.blocked &&
      errorMessage == connectionCancelledBlockedMessage;

  /// A dismissed Windows elevation prompt or an interrupted native connect
  /// ends the attempt without a failure alert, fallback or automatic retry.
  /// A prepared kill switch stays until explicit Disconnect, and
  /// [_restoreRetainedNetworkProtection] confirms what the runtime kept.
  Future<void> _settleCancelledConnect(
    int? operationId, {
    required String area,
    required PlatformException error,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    _recordNativeConnectionFailure(operationId, connectionCancelledCode);
    _cancelAutomaticReconnect();
    await DiagnosticLog.recordFailure(
      area: area,
      event: 'native_connect_cancelled',
      error: error,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    if (!await _restoreRetainedNetworkProtection(operationId: operationId)) {
      _markNativeDisconnected(operationId: operationId);
    }
  }

  bool takeSignInPrompt() {
    final pending = _pendingSignIn;
    _pendingSignIn = null;
    return pending != null;
  }

  /// The account gate can also be opened by a passive request (billing,
  /// devices, etc.). Only a request to connect can resume a VPN command.
  bool takeResumeConnectionAfterSignIn() {
    final resume = _pendingSignIn == _SignInPrompt.connect;
    return takeSignInPrompt() && resume;
  }

  /// The signed-in account no longer lists this PC, and the user has not
  /// asked for a connection since.
  bool get _removedFromAccount {
    final userId = profile?.userId;
    return userId != null && _profiles.removedDeviceFor == userId;
  }

  /// A connection nobody asked for may learn the removal of this PC on its
  /// way. It ends before the enrollment, its protection kept: the server could
  /// accept the key and add this PC again, which only the user may ask.
  bool get _enrollmentNeedsUser =>
      !_connectionRequestedByUser && _removedFromAccount;

  /// This PC was removed from the account while its VPN ran. The tunnel is
  /// never stopped for it, which would let traffic out unasked: the user
  /// learns why it is about to end, and what adds this PC again.
  String? get removedDeviceNotice =>
      _removedFromAccount &&
          (requiresExplicitDisconnect || _profiles.removalEndedVpn)
      ? 'Ce PC a été retiré de votre compte : son accès au VPN prend fin. Relancez la connexion VPN pour l’ajouter de nouveau.'
      : null;

  bool get isLocationMigrationActive => _migration.isActive;

  /// A server change stopped the tunnel, then ended or was given up without
  /// bringing it back. Every new command starts over.
  bool get locationChangeLostTunnel => _locationChangeLostTunnel;
  bool _locationChangeLostTunnel = false;
  // It ended with the account session, or the connection under the block did.
  bool _locationChangeSessionExpired = false;
  // The session epoch begun when the account session expired during such a
  // connection, until what that connection leaves is read.
  int? _expiredConnectionEpoch;

  /// The account session just ended a connection made under a block. The state
  /// shown meanwhile is not its outcome, which is about to be read.
  bool get isSettlingExpiredConnection =>
      _expiredConnectionEpoch == _session.epoch &&
      !isStoppingVpn &&
      !isSigningOut;

  /// Nothing reconnects after a server change that failed, or a connection
  /// that ended with the account session, and the kill switch keeps blocking.
  bool get locationChangeFailedWhileBlocked =>
      vpnStatus == VpnStatus.blocked && _locationChangeLostTunnel;

  /// [locationChangeFailedWhileBlocked] because the account session expired:
  /// only a new sign-in, or Disconnect, ends the block.
  bool get sessionExpiredWhileBlocked =>
      locationChangeFailedWhileBlocked && _locationChangeSessionExpired;

  /// Nothing protects this PC or blocks its traffic any more, and neither this
  /// window nor the network ended that: see [_leaveVpnReleased].
  bool get releasedByAdministrator => _releasedByAdministrator;

  /// The kill switch blocks while the server prepares the destination: the
  /// connection follows by itself.
  bool get isWaitingForLocationChange =>
      isLocationMigrationActive && _migration.reconnectProtocol != null;

  bool isFavoriteLocation(Location location) =>
      _preferences.isFavorite(location);

  bool isRecentLocation(Location location) => _preferences.isRecent(location);

  List<Location> get orderedLocations => _preferences.order(
    protocolPreference == VpnProtocolPreference.stealth
        ? _stealthLocations
        : _locationsWithActivation,
  );

  Future<void> initialize() async {
    _startupStatePending = true;
    final clock = Stopwatch()..start();
    _traceControllerPhase('startup', 'initialize', 'begin');
    // A sign-out the server never confirmed is sent again (best effort,
    // never awaited, never throws).
    unawaited(_sessions.replayRevocations());
    try {
      await _initialize();
      _traceControllerPhase(
        'startup',
        'initialize',
        'completed',
        code: _disposed ? 'cancelled' : 'initialized',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'startup',
        'initialize',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    } finally {
      _startupStatePending = false;
      _store.endLaunch();
    }
  }

  Future<void> _initialize() async {
    // Asked before any VPN command: Windows may end the session during
    // startup. Not awaited: a lost reply never holds startup.
    unawaited(updates.ensureInstallationMode());
    final savedLocation = await _loadSavedChoices();
    final deviceBindingRead = await _loadDeviceBinding();
    unawaited(_loadTunnelClocks());
    await _loadOpenVpnRenewalRequest();
    final startupSessionEpoch = _session.epoch;
    bool currentStartupSession() =>
        !_disposed &&
        !_session.isSigningOut &&
        startupSessionEpoch == _session.epoch;
    final token = await _readSavedSessionToken();
    if (currentStartupSession()) {
      _session.validationPending = token != null || _session.storageUnavailable;
    }
    // Resolve native protection before making GUI API requests. A retained
    // lock may outlive this window, and only the native cache can resume it.
    final runtimeClock = Stopwatch()..start();
    _traceControllerPhase('startup', 'runtime_observation', 'begin');
    await Future.wait([
      _loadProtocolRuntimes(),
      _loadTunnelState().whenComplete(() {
        _startupStatePending = false;
        if (!_disposed) notifyListeners();
      }),
    ]);
    if (currentStartupSession()) {
      if (token != null && (currentDeviceId != null || !deviceBindingRead)) {
        await _loadStealthCache();
        // No tunnel was ever confirmed: the saved choice may be newer than
        // the activation the service has.
        if (recentLocationIds.isEmpty && !_preferences.lastServerInDoubt) {
          _cachedLocationId = _stealth.cache?.location.id ?? _cachedLocationId;
        }
      } else if (!_session.storageUnavailable) {
        // Nobody is signed in, or this PC holds no device: nothing may be
        // left of an earlier one.
        _forgetStealthActivation();
      }
    }
    if (currentStartupSession()) _settleLaunchRequest(token);
    _traceControllerPhase(
      'startup',
      'runtime_observation',
      'completed',
      code: _runtimeVerificationPending ? 'verification_pending' : 'observed',
      durationMs: runtimeClock.elapsedMilliseconds,
    );
    if (_disposed) return;
    if (currentStartupSession() && token != null) {
      final retainedProtocol = _armRetainedReconnect();
      if (retainedProtocol != null) {
        // With no runtime process, the resume would start one: the intent,
        // and the launch request, wait for the tunnel monitor to observe a
        // runtime instead.
        if (_retainedProtectionRuntimeAbsent) {
          _deferredStartupAutoConnect = _canAutoConnectOnLaunch;
        } else {
          await _reconnectAutomatically(retainedProtocol);
        }
      }
    }
    if (vpnStatus != VpnStatus.blocked &&
        !_disconnectUnconfirmed &&
        !_runtimeVerificationPending) {
      await _loadStartupRemoteData(
        savedLocation,
        token,
        startupSessionEpoch,
        current: currentStartupSession,
      );
    } else {
      _deferStartupRemoteData();
    }
    isInitialized = true;
    _settleUnstartedLaunchRequest();
    _scheduleRuntimeVerificationRetry();
    _scheduleSavedSessionVerificationRetry();
    _startTunnelHealthMonitoring();
    notifyListeners();
    _startUpdateChecks();
    if (currentStartupSession() &&
        _canAutoConnectOnLaunch &&
        ((apiReachable && profile != null) || canResumeOffline) &&
        vpnStatus == VpnStatus.disconnected &&
        !isLocationMigrationActive &&
        !isConnectionBusy) {
      await _startQuickConnect(requestedByUser: false);
    }
  }

  /// Reads the preferences and starts to listen to Windows. Returns the saved
  /// server.
  Future<String?> _loadSavedChoices() async {
    await _preferences.load();
    _startupAutoConnectRequested = autoConnectOnLaunch;
    _traceControllerPhase('startup', 'native_preferences', 'begin');
    _preferences.configureNative(_wireguard, _openVpn);
    _traceControllerPhase('startup', 'native_preferences', 'completed');
    _traceControllerPhase('startup', 'connectivity_listener', 'begin');
    _window.startConnectivityListener(_handleWindowsEvent);
    _windowListenerStarted = true;
    _traceControllerPhase('startup', 'connectivity_listener', 'completed');
    await _preferences.loadLanguage();
    // The theme and the language do not wait for the native services.
    if (!_disposed) notifyListeners();
    final savedLocation = await _preferences.loadSelectedLocation();
    _unavailableLocationId = savedLocation;
    _chosenLocationId = savedLocation;
    // The native caches outlive this window. Every confirmed tunnel puts its
    // server first in the saved recent ones; with none, assume the saved
    // choice, as nothing says otherwise. After an attempt to another server,
    // neither is known to be there.
    _cachedLocationId = _preferences.lastServerInDoubt
        ? ''
        : recentLocationIds.firstOrNull ?? savedLocation;
    return savedLocation;
  }

  /// Returns whether the storage answered: no device is then really none.
  Future<bool> _loadDeviceBinding() async {
    var deviceBindingRead = false;
    currentDeviceId = await _traceOptionalLoad<String?>(
      _store.currentDeviceId().then((value) {
        deviceBindingRead = true;
        return value;
      }),
      stage: 'stored_device_binding',
    );
    final storedDevice = currentDeviceId;
    if (storedDevice == null) {
      _profiles.removedDeviceFor = await _safe<String?>(
        _store.removedDeviceAccount(),
      );
    } else {
      // Not awaited: startup does not depend on it, and an unknown account
      // keeps the cautious reading of a missing device.
      unawaited(
        _safe<String?>(_store.deviceAccount(storedDevice)).then((userId) {
          if (currentDeviceId == storedDevice) {
            _deviceRegistry.currentDeviceAccount ??= userId;
          }
        }),
      );
    }
    return deviceBindingRead;
  }

  /// Preserves only the launch request that was deferred by an unavailable
  /// service. A later preference change or an explicit retry is not a request
  /// to connect automatically.
  /// A connectivity hint received during this startup deferred it too (see
  /// [_handleWindowsConnectivityEvent]).
  void _settleLaunchRequest(String? token) {
    // An unreadable storage does not say that no session exists.
    if (token == null && !_session.storageUnavailable) {
      _cancelStartupAutoConnect();
    }
    _deferredStartupAutoConnect =
        _canAutoConnectOnLaunch &&
        (_deferredStartupAutoConnect ||
            (_runtimeVerificationPending &&
                _runtimeVerificationFailureCode == 'broker_unavailable'));
  }

  Future<void> _loadStartupRemoteData(
    String? savedLocation,
    String? token,
    int sessionEpoch, {
    required bool Function() current,
  }) async {
    if (canResumeOffline) {
      try {
        final change = await _store.locationMigration();
        _noStoredServerChange = current() && change == null;
      } catch (_) {
        // Unreadable: one may be left.
      }
    }
    await Future.wait([
      refreshLocations(savedLocation),
      // Resuming a retained protection may have verified the account already.
      // Another check that got no answer would put it in doubt again, and a
      // refusal that came later would leave it on screen without its session.
      if (profile == null || savedSessionVerificationPending)
        _loadProfile(token, expectedSessionEpoch: sessionEpoch),
    ]);
    if (current() && profile != null) {
      await refreshDevices();
      await _resumeStoredLocationMigration();
    }
  }

  void _deferStartupRemoteData() {
    // Keep the saved token for validation after protection is restored or
    // explicitly released. Do not send requests into a known/unknown lock.
    // What resuming it loaded for a newly chosen server stays.
    if (profile == null) {
      isLoadingLocations = false;
      apiReachable = false;
      devicesReachable = false;
    }
    _traceControllerPhase(
      'startup',
      'initial_remote_data',
      'deferred',
      code: _runtimeVerificationPending
          ? 'runtime_verification_pending'
          : 'retained_protection',
    );
  }

  void _settleUnstartedLaunchRequest() {
    // A hint received after [_settleLaunchRequest] may have deferred a launch
    // connection for a session that does not exist: nothing is left for a
    // later retry to start after a manual sign-in.
    if (profile == null && !savedSessionVerificationPending) {
      _cancelStartupAutoConnect();
    } else if (_canAutoConnectOnLaunch &&
        vpnStatus == VpnStatus.disconnected &&
        (profile == null || !apiReachable || isLocationMigrationActive)) {
      // The network may not be ready yet when Windows starts FuzeVPN: the
      // launch connection waits until the account is verified and the
      // catalogue, from which quickConnect chooses a server, is loaded.
      // It also waits for the end of a server change, which refuses every
      // connection meanwhile.
      _deferredStartupAutoConnect = true;
    }
  }

  /// The kill switch a previous run left blocking traffic is resumed by
  /// itself, except another account's or after an explicit stop. Without the
  /// automatic reconnection, the launch connection alone resumes it, once.
  /// Without a kill switch, the automatic reconnection also replaces a tunnel
  /// lost while no window was open, whose policy still confines traffic.
  /// Returns the protocol to resume, null when there is nothing to do.
  VpnProtocol? _armRetainedReconnect() {
    final retained = _retainedProtectionProtocol;
    final launching = _canAutoConnectOnLaunch;
    if (retained == null ||
        (!automaticReconnectEnabled && !launching) ||
        (vpnStatus != VpnStatus.blocked &&
            !(automaticReconnectEnabled &&
                vpnStatus == VpnStatus.error &&
                _lostTunnelConfinesTraffic)) ||
        runtimeOwnedByAnotherUser ||
        _userStoppedVpn) {
      return null;
    }
    // Chosen over a blocked AmneziaWG, another protocol replaces it.
    final intent = switch (protocolPreference) {
      VpnProtocolPreference.stealth when retained == VpnProtocol.wireGuard =>
        VpnProtocol.stealth,
      VpnProtocolPreference.wireGuard when retained == VpnProtocol.amneziaWg =>
        VpnProtocol.wireGuard,
      VpnProtocolPreference.openVpn when retained == VpnProtocol.amneziaWg =>
        VpnProtocol.openVpn,
      _ => retained,
    };
    _reconnectLoadsAccount = launching;
    if (automaticReconnectEnabled) _automaticReconnectIntent = intent;
    return intent;
  }

  Future<void> _loadProtocolRuntimes() async {
    // Asked once for this window, of this PC alone: a late answer is not an
    // absent engine.
    final stealthRuntime = _safe(_wireguard.stealthEngineVersion());
    final amneziaWgRuntime = _safe(_wireguard.isAmneziaWgAvailable());
    final clock = Stopwatch()..start();
    _traceControllerPhase('runtime_state', 'openvpn_availability', 'begin');
    try {
      openVpnRuntimeAvailable = await _openVpn.isAvailable();
      _traceControllerPhase(
        'runtime_state',
        'openvpn_availability',
        'completed',
        code: openVpnRuntimeAvailable ? 'available' : 'unavailable',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'runtime_state',
        'openvpn_availability',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      openVpnRuntimeAvailable = false;
    }
    _amneziaWgRuntimeAvailable = await amneziaWgRuntime ?? false;
    _stealth.version = await stealthRuntime;
    if (!_disposed) notifyListeners();
  }

  Future<T?> _safe<T>(Future<T> action) async {
    try {
      return await action;
    } catch (_) {
      return null;
    }
  }

  static const _sessionUnreadableMessage =
      'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.';

  /// An ended session has no profile left, so no sign-out to try again: the
  /// next launch finds it, is refused and erases it.
  static const _staleSessionKeptMessage =
      'La session enregistrée n’a pas pu être effacée. Relancez FuzeVPN pour réessayer.';
  static const _identityNotPreparedMessage =
      'Impossible de préparer l’identité VPN sécurisée de cet appareil.';

  /// [unreadable] tells a protected store that failed from a missing session:
  /// asking a signed-in user to sign in would not help.
  Future<({String? token, bool unreadable})> _readSession(
    Future<String?> read, {
    int? operationId,
  }) async {
    try {
      return (token: await _readFor(operationId, read), unreadable: false);
    } catch (_) {
      return (token: null, unreadable: true);
    }
  }

  /// For a command that prepares its connection next. The policy a lost tunnel
  /// left would hold the renewal of an expired access until it times out, and
  /// its failure would then refuse the command: the API asks for it instead.
  Future<({String? token, bool unreadable})> _readSessionBeforePreparation(
    int operationId,
  ) => _readSession(
    activeProtocol == null && _retainedProtectionHoldsApi
        ? _store.token()
        : _accessToken(),
    operationId: operationId,
  );

  // Tracing is best-effort and records fixed phase names and bounded metadata.
  // It must not change the optional-load fallback or persist returned values.
  Future<T?> _traceOptionalLoad<T>(
    Future<T> action, {
    required String stage,
    String area = 'startup',
  }) => traceOptionalLoad(action, stage: stage, area: area);

  void _traceControllerPhase(
    String area,
    String stage,
    String event, {
    String? code,
    int? durationMs,
  }) => traceControllerPhase(
    area,
    stage,
    event,
    code: code,
    durationMs: durationMs,
  );

  void _traceControllerFailure(
    String area,
    String stage,
    Object error, {
    String event = 'failed',
    int? durationMs,
  }) => traceControllerFailure(
    area,
    stage,
    error,
    event: event,
    durationMs: durationMs,
  );

  /// Requests a new confirmation e-mail from the e-mail confirmation card.
  Future<void> resendVerificationEmail() =>
      _asked(Asked.connection, _resendVerificationEmail);

  Future<void> _resendVerificationEmail() async {
    if (isResendingVerificationEmail) return;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    isResendingVerificationEmail = true;
    verificationEmailNotice = null;
    verificationEmailRetryAfterSeconds = null;
    notifyListeners();
    const failed = 'L’e-mail n’a pas pu être envoyé. Réessayez plus tard.';
    String notice;
    int? retryAfter;
    try {
      final (:token, :unreadable) = await _readSession(_accessToken());
      if (token == null) {
        notice = unreadable
            ? _sessionUnreadableMessage
            : _signInToConnectMessage;
      } else {
        await _api.resendVerificationEmail(token);
        notice = 'E-mail envoyé. Ouvrez le lien qu’il contient, puis réessayez de vous connecter.';
      }
    } on ApiException catch (error) {
      if (_sessionRefused(error) && _isCurrentSession(sessionEpoch, userId)) {
        // Asking again would get the same answer: only a sign-in helps.
        await _safe<void>(_expireLocalSession());
        if (_disposed) return;
        isResendingVerificationEmail = false;
        _setSessionExpiredIssue();
        notifyListeners();
        return;
      }
      retryAfter = error.errorCode == 'verification_email_cooldown'
          ? error.retryAfterSeconds
          : null;
      notice = retryAfter == null ? failed : 'Un e-mail vient d’être envoyé. Vous pourrez en demander un autre dans {seconds} s.';
    } catch (_) {
      notice = failed;
    }
    if (_disposed) return;
    isResendingVerificationEmail = false;
    if (_isCurrentSession(sessionEpoch, userId)) {
      verificationEmailNotice = notice;
      verificationEmailRetryAfterSeconds = retryAfter;
    }
    notifyListeners();
  }

  Future<VpnProtocol?> _networkProtectionOwner({String? tracePrefix}) async {
    final wireGuardActive = await _nativeProtectionActive(
      VpnProtocol.wireGuard,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_wireguard_protection',
    );
    final openVpnActive = await _nativeProtectionActive(
      VpnProtocol.openVpn,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_openvpn_protection',
    );
    if (wireGuardActive == true) return _wireGuardBackend();
    if (openVpnActive == true) return VpnProtocol.openVpn;

    // A transient broker query must not make a known fail-closed state appear
    // unprotected. An explicit false response still clears the remembered
    // owner once the native service confirms the filters are gone.
    if (_retainedProtectionProtocol?.nativeOwner == VpnProtocol.wireGuard &&
        wireGuardActive == null) {
      return _retainedProtectionProtocol;
    }
    if (_retainedProtectionProtocol == VpnProtocol.openVpn &&
        openVpnActive == null) {
      return _retainedProtectionProtocol;
    }
    return null;
  }

  /// Which protocol the WireGuard runtime holds. It is waited for as long as
  /// the state it completes. A lost answer leaves the protocol known before,
  /// or else the chosen one: the next health checks read it again.
  Future<VpnProtocol> _wireGuardBackend() async {
    if (await _safe(_wireguard.activeProtocol()) case final protocol?) {
      return protocol;
    }
    final known = activeProtocol ?? _retainedProtectionProtocol;
    if (known?.nativeOwner == VpnProtocol.wireGuard) return known!;
    return switch (protocolPreference) {
      VpnProtocolPreference.stealth => VpnProtocol.stealth,
      VpnProtocolPreference.amneziaWg => VpnProtocol.amneziaWg,
      _ => VpnProtocol.wireGuard,
    };
  }

  /// The state of the protection of [owner], null without an answer. Every
  /// read goes through here: any of them may tell that an administrator
  /// released the VPN of this account.
  Future<NetworkProtectionStatus?> _readProtection(
    VpnProtocol owner, {
    String? traceStage,
  }) async {
    final generation = _connectionStateMachine.generation;
    final status = await _readNativeState<NetworkProtectionStatus>(
      owner == VpnProtocol.wireGuard
          ? _wireguard.networkProtectionStatus()
          : _openVpn.networkProtectionStatus(),
      traceStage: traceStage,
    );
    // A command began meanwhile: it reads again by itself.
    if (status == null || !_isCurrentConnectionGeneration(generation)) {
      return status;
    }
    if (_learnsAdministratorRelease(status) || _lostItsBlock(owner, status)) {
      _leaveVpnReleased();
    }
    return status;
  }

  /// Whether [status] tells of a release that this window did not know of.
  bool _learnsAdministratorRelease(NetworkProtectionStatus status) {
    final release = status.administratorRelease;
    final known =
        !_administratorReleaseRead ||
        release == null ||
        release == 0 ||
        release == _administratorRelease;
    _administratorReleaseRead = true;
    _administratorRelease = release ?? _administratorRelease;
    return !known;
  }

  /// Whether [status] proves that nothing blocks any more. A kill switch
  /// outlives its tunnel and the service: when this window did not lift it, an
  /// administrator did. Only a service that tells of releases, or that is
  /// stopped, proves it: the first may have restarted since, and forgotten.
  bool _nothingBlocks(NetworkProtectionStatus status) =>
      !status.active &&
      !status.ownedByAnotherUser &&
      (status.runtimeAbsent || status.administratorRelease != null);

  /// Whether the kill switch that blocked for [owner] is gone. That of another
  /// account ends without a loss for this one.
  bool _lostItsBlock(VpnProtocol owner, NetworkProtectionStatus status) =>
      _nothingBlocks(status) &&
      !runtimeOwnedByAnotherUser &&
      _retainedProtectionProtocol?.nativeOwner == owner &&
      _retainedProtectionBlocksTraffic &&
      !_connectionRequestedByUser &&
      !_stopsVpnItself;

  /// The same for a tunnel just lost, whose kill switch was on. One found up,
  /// but whose protection was never seen, was already being released.
  bool _lostItsKillSwitch(VpnProtocol owner) {
    final status = _nativeProtectionStates[owner];
    return status != null &&
        _nothingBlocks(status) &&
        (_tunnelFound
            ? _foundKillSwitch ??
                  (_resumedKillSwitch || (status.administratorRelease ?? 0) > 0)
            : killSwitchEnabled);
  }

  bool get _stopsVpnItself =>
      _stopRequest != null ||
      _session.isSigningOut ||
      _isInstallingUpdate ||
      _isRevokingCurrentDevice ||
      _connectionCommand != null && !_connectionCommandCancellable;

  /// An administrator released the VPN from another account, which may be using
  /// this PC now. As after an explicit stop, only the person connects again:
  /// an attempt already running ends here.
  void _leaveVpnReleased() {
    _cancelStartupAutoConnect();
    _userStoppedVpn = true;
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    _releasedByAdministrator = !_stopsVpnItself;
    if (_connectionCommand == null || _stopsVpnItself) return;
    final attempt = _invalidateConnectionOperation(
      state: VpnStatus.disconnected,
    );
    _nativeProtectionStates.clear();
    _nativeProtectionPresence.clear();
    _markTunnelInterrupted();
    unawaited(_safe<void>(_readWhatAttemptLeft(attempt)));
  }

  /// Nothing reads the state of a disconnected window again: a block left by
  /// [attempt] would have no way out.
  Future<void> _readWhatAttemptLeft(Future<void>? attempt) async {
    final generation = _connectionStateMachine.generation;
    if (attempt != null) await _safe<void>(attempt);
    if (!_isCurrentConnectionGeneration(generation) || isConnectionBusy) return;
    await _followTunnelState(
      observationOnly: true,
      expectedGeneration: generation,
      keepStateIfUnanswered: true,
    );
  }

  /// The person asks for the VPN again: a release from before no longer stands
  /// in the way, neither here nor in the service. Gives the state of the VPN
  /// when another account has it.
  Future<NetworkProtectionStatus?> _acknowledgeAdministratorRelease() async {
    final status = await _readNativeState<NetworkProtectionStatus>(
      _wireguard.networkProtectionStatus(),
    );
    if (status == null) return null;
    _learnsAdministratorRelease(status);
    return status.ownedByAnotherUser ? status : null;
  }

  Future<bool?> _nativeProtectionActive(
    VpnProtocol protocol, {
    String? tracePrefix,
  }) async {
    final generation = _connectionStateMachine.generation;
    final status = await _readProtection(
      protocol,
      traceStage: tracePrefix == null ? null : '${tracePrefix}_snapshot',
    );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    // An older/unavailable status endpoint may still expose filter presence.
    // That bit preserves a stop action, never a claim of full protection.
    final active =
        status?.active ??
        await _readNativeState<bool>(
          protocol == VpnProtocol.wireGuard
              ? _wireguard.isNetworkProtectionActive()
              : _openVpn.isNetworkProtectionActive(),
          traceStage: tracePrefix == null ? null : '${tracePrefix}_fallback',
        );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    // An unanswered read does not prove that another account released the
    // runtime: that owner stays known until a read says otherwise.
    final known = _nativeProtectionStates[protocol];
    _nativeProtectionStates[protocol] =
        status ??
        (active != false && (known?.ownedByAnotherUser ?? false)
            ? known
            : null);
    _nativeProtectionPresence[protocol] = active;
    if (status != null) _runtimeAbsentObserved = status.runtimeAbsent;
    if (active == true) _runtimeInteractionStarted = true;
    return active;
  }

  // These local traces deliberately use a separate area from automatic report
  // hooks. Only fixed stages, tri-state values and platform error codes enter
  // the log; exception messages/details and native payloads never do.
  void _traceNativeState(String stage, bool? value, {int? durationMs}) {
    _traceStateRead(
      '$stage=$value',
      () => DiagnosticLog.record(
        area: 'runtime_state',
        event: stage,
        stage: stage,
        durationMs: durationMs,
        code: value == null
            ? 'unknown'
            : value
            ? 'true'
            : 'false',
      ),
    );
  }

  void _traceNativeStateBegin(String stage) => _traceStateRead(
    null,
    () => _traceControllerPhase('runtime_state', stage, 'begin'),
  );

  /// Writes now, or when the follow-up around it ends (see
  /// [_followTunnelState]). [outcome] tells one state from another.
  void _traceStateRead(String? outcome, void Function() write) {
    final read = Zone.current[_StateRead] as _StateRead?;
    if (outcome != null) read?.outcomes.add(outcome);
    if (read != null && read.deferred) {
      read.pending.add(write);
    } else {
      write();
    }
  }

  void _traceNativeStateFailure(String stage, Object error, {int? durationMs}) {
    if (_collectingStartupState) {
      _runtimeVerificationFailureCode ??= switch (error) {
        PlatformException() => error.code,
        MissingPluginException() => 'missing_plugin',
        FormatException() => 'invalid_response',
        _ => 'unknown_error',
      };
      if (error is PlatformException && error.details is Map) {
        final code = (error.details as Map)['win32_error'];
        if (code is int && code >= 0 && code <= 0xffffffff) {
          _runtimeVerificationWindowsError ??= code;
        }
      }
    }
    _traceStateRead(
      '$stage=${error is PlatformException ? error.code : error.runtimeType}',
      () => DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: '${stage}_failed',
        stage: stage,
        error: error,
        durationMs: durationMs,
      ),
    );
  }

  Future<T?> _readNativeState<T>(Future<T> action, {String? traceStage}) async {
    final clock = Stopwatch()..start();
    if (traceStage != null) _traceNativeStateBegin(traceStage);
    try {
      final value = await action;
      if (traceStage != null) {
        _traceNativeState(traceStage, switch (value) {
          bool() => value,
          NetworkProtectionStatus() => value.active,
          _ => null,
        }, durationMs: clock.elapsedMilliseconds);
      }
      return value;
    } catch (error) {
      if (traceStage != null) {
        _traceNativeStateFailure(
          traceStage,
          error,
          durationMs: clock.elapsedMilliseconds,
        );
        _traceNativeState(traceStage, null);
      }
      return null;
    }
  }

  bool get _protectionPartlyUnread => _nativeOwners.any(
    (protocol) => _nativeProtectionPresence[protocol] == null,
  );

  bool get _retainedProtectionBlocksTraffic =>
      _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner]
          ?.blocksTraffic ??
      false;

  /// A tunnel-phase policy left by a lost tunnel blocks everything outside
  /// it, even without the kill switch: not a partial protection. Without it,
  /// the service releases that policy once the tunnel's interface is gone,
  /// which each read of this status checks first. A silent tunnel of the
  /// WireGuard family keeps its interface, so nothing ends that block by
  /// itself.
  bool get _lostTunnelConfinesTraffic {
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    return status != null &&
        status.phase == 'tunnel' &&
        !status.runtimeAbsent &&
        !status.ownedByAnotherUser;
  }

  /// The engine of a tunnel lost before this window opened may bring it back
  /// by itself, as one whose loss it saw: it is watched the same way.
  void _noteFoundInterruption() {
    if (activeProtocol != null) return;
    final owner = _retainedProtectionProtocol?.nativeOwner;
    // An attempt of a former window can have prepared the protection, and left
    // the silent tunnel behind it.
    if (owner == VpnProtocol.wireGuard) _lostInterfaceMayRemain = true;
    if (_lostTunnelConfinesTraffic) _interruptedOwner = owner;
  }

  /// A command found the tunnel it was about to replace already lost: its
  /// engine may bring it back, as after any other interruption.
  void _noteLostTunnel(VpnProtocol owner) {
    if (activeProtocol?.nativeOwner != owner.nativeOwner) return;
    _interruptedOwner = owner.nativeOwner;
    _interruptedPeriods = 0;
  }

  /// Nothing this window asks reaches the API until the protection is
  /// prepared for a connection.
  bool get _retainedProtectionHoldsApi =>
      _retainedProtectionBlocksTraffic || _lostTunnelConfinesTraffic;

  String get _partialProtectionMessage {
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    if (status == null) {
      return 'L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
    }
    if (!status.killSwitch && _lostTunnelConfinesTraffic) {
      if (_retainedProtectionProtocol?.nativeOwner == VpnProtocol.wireGuard) {
        return 'Le tunnel VPN est interrompu, mais le trafic réseau reste bloqué jusqu’à votre déconnexion.';
      }
      // OpenVPN's interface goes down with its tunnel: a few seconds.
      return 'La connexion VPN s’est interrompue. Sans kill switch, le trafic reste bloqué quelques secondes, puis passe sans protection VPN.';
    }
    return partialProtectionMessage;
  }

  void _forgetActiveTunnel() {
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
  }

  /// [another] is the state just read of a VPN that another account has: the
  /// reads made here may stay without an answer.
  Future<bool> _restoreRetainedNetworkProtection({
    int? operationId,
    int? expectedGeneration,
    String? message,
    NetworkProtectionStatus? another,
  }) async {
    final endpointResolutionFailed =
        operationId != null &&
        _nativeConnectionFailure?.operationId == operationId &&
        _nativeConnectionFailure?.code == 'endpoint_resolution_failed';
    bool superseded() =>
        (expectedGeneration != null &&
            !_isCurrentConnectionGeneration(expectedGeneration)) ||
        !_acceptConnectionOperation(operationId);
    // A tunnel that still runs is shown connected: a failed preparation,
    // suspension, renewal or reconnection over a working tunnel is never
    // shown as blocked or failed while traffic flows through it. The service
    // does not say so of a tunnel that a newly prepared block holds.
    final runningTunnel = await _runningTunnel(another);
    if (superseded()) return false;
    if (runningTunnel != null) {
      return runningTunnel.anothers == null
          ? _restoreRunningTunnel(
              runningTunnel.protocol,
              operationId: operationId,
            )
          : _showTunnelOfAnotherUser(runningTunnel, operationId: operationId);
    }
    final owner = await _networkProtectionOwner();
    if (superseded()) return false;
    _retainedProtectionProtocol = owner;
    if (owner == null) {
      if (!_protectionPartlyUnread) return false;
      // An unknown protection is not an absent one: it may still block
      // traffic, so the state keeps its explicit Disconnect.
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      _disconnectUnconfirmed = true;
      _forgetActiveTunnel();
      errorMessage = runtimeOwnedByAnotherUser
          ? _otherSessionMessage
          : _unknownProtectionMessage;
      return true;
    }
    final fullyBlocked = _retainedProtectionBlocksTraffic;
    if (!_transitionConnection(
      operationId,
      fullyBlocked ? VpnStatus.blocked : VpnStatus.error,
    )) {
      return false;
    }
    _noteLostTunnel(owner);
    _forgetActiveTunnel();
    errorMessage = _retainedProtectionMessage(
      owner,
      message,
      fullyBlocked: fullyBlocked,
      operationId: operationId,
      endpointResolutionFailed: endpointResolutionFailed,
    );
    return true;
  }

  /// What the window says over the protection that [owner] left, the most
  /// precise cause first. [message] replaces the general text of a block.
  String? _retainedProtectionMessage(
    VpnProtocol owner,
    String? message, {
    required bool fullyBlocked,
    required int? operationId,
    required bool endpointResolutionFailed,
  }) {
    if (runtimeOwnedByAnotherUser) return _otherSessionMessage;
    final failure = _nativeConnectionFailure;
    final code = failure?.operationId == operationId ? failure?.code : null;
    if (isNetworkShareRefusal(code) ||
        const {
          'installation_required',
          'runtime_owned_by_another_user',
          'openvpn_driver_restart_required',
          'openvpn_cleanup_failed',
          'openvpn_dns_configuration_failed',
          'openvpn_network_configuration_failed',
          ...portableRefusalCodes,
        }.contains(code)) {
      return _openVpnPlatformErrorMessage(code!);
    }
    if (code == 'wireguard_ipv4_unavailable' ||
        splitTunnelResolverErrorCodes.contains(code)) {
      return _wireGuardPlatformErrorMessage(code!);
    }
    // A connect the service cancelled is no failure: its prepared kill
    // switch stays until the explicit Disconnect, and says so calmly.
    if (fullyBlocked && code == connectionCancelledCode) {
      return connectionCancelledBlockedMessage;
    }
    if (endpointResolutionFailed) {
      return fullyBlocked
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. Le kill switch bloque toujours le trafic réseau. Réessayez lorsque le réseau est disponible.'
          : _nativeProtectionStates[owner.nativeOwner] == null
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.'
          : 'Le nom du serveur WireGuard n’a pas pu être résolu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
    }
    if (fullyBlocked) {
      return message ??
          (isTunnelStartCause(errorMessage)
              ? errorMessage
              : 'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.');
    }
    return ipv4OnlyEnabled && !killSwitchEnabled && errorMessage != null
        ? errorMessage
        : _partialProtectionMessage;
  }

  /// What a failed attempt says over a kill switch that still blocks traffic:
  /// its own cause, which nothing else on screen carries. The hero already
  /// states the block. With a card, the card holds the cause and the notice
  /// keeps its general text.
  String? get _blockedFailureMessage =>
      deviceEnrollmentIssue == null ? errorMessage : null;

  static const _unknownProtectionMessage =
      'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';

  /// The tunnel the runtime reports up, read passively. An unanswered read
  /// proves nothing and counts as not running. See [_tunnelOf] for [another].
  Future<_RunningTunnel?> _runningTunnel([
    NetworkProtectionStatus? another,
  ]) async {
    final tunnels = await Future.wait([
      for (final owner in _nativeOwners)
        _readNativeState(_tunnelOf(owner, another)),
    ]);
    return tunnels.nonNulls.firstOrNull;
  }

  Future<bool> _isRuntimeConnected(VpnProtocol protocol) =>
      protocol.nativeOwner == VpnProtocol.wireGuard
      ? _wireguard.isConnected()
      : _openVpn.isConnected();

  /// The tunnel that the runtime of [owner] reports up, null without one. The
  /// service tells it to every account: only the state of the protection says
  /// when it belongs to another one. Without an answer, [another] still says
  /// it when it was just read, and the next health check reads it again.
  Future<_RunningTunnel?> _tunnelOf(
    VpnProtocol owner, [
    NetworkProtectionStatus? another,
  ]) async {
    if (!await _isRuntimeConnected(owner)) return null;
    final status = await _readProtection(owner);
    // A tunnel and its protection go together: this one ended in between.
    if (status?.active == false && !await _isRuntimeConnected(owner)) {
      return null;
    }
    final known = status ?? another;
    return (
      protocol: owner == VpnProtocol.wireGuard
          ? await _wireGuardBackend()
          : VpnProtocol.openVpn,
      anothers: known != null && known.ownedByAnotherUser ? known : null,
    );
  }

  /// Nothing is left to resume, not even once that account releases the VPN.
  void _leaveVpnToAnotherUser() {
    _cancelStartupAutoConnect();
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
  }

  /// Shows [tunnel] as the one of another account: neither its server nor its
  /// beginning is known here, and nothing that this window knew still holds.
  bool _showTunnelOfAnotherUser(_RunningTunnel tunnel, {int? operationId}) {
    if (!_transitionConnection(operationId, VpnStatus.connected)) return false;
    _leaveVpnToAnotherUser();
    final owner = tunnel.protocol.nativeOwner;
    _nativeProtectionStates
      ..clear()
      ..[owner] = tunnel.anothers;
    _nativeProtectionPresence
      ..clear()
      ..[owner] = true;
    _runtimeInteractionStarted = true;
    _runtimeAbsentObserved = false;
    _clearRuntimeVerification();
    _disconnectUnconfirmed = _tunnelHealthUnconfirmed = false;
    _consecutiveDisconnectedChecks = _consecutiveHealthFailures = 0;
    _interruptedOwner = _retainedProtectionProtocol = null;
    activeProtocol = tunnel.protocol;
    tunnelLocationId = null;
    connectedAt = null;
    _noteFoundTunnel(activeProtocol);
    errorMessage = _otherSessionMessage;
    deviceEnrollmentIssue = null;
    return true;
  }

  /// Shows the tunnel [protocol] the runtime still reports up as connected,
  /// keeping the failure notice of the operation that could not replace it.
  bool _restoreRunningTunnel(VpnProtocol protocol, {int? operationId}) {
    final notice = errorMessage;
    final issue = deviceEnrollmentIssue;
    final migrationError = _migration.error;
    final since = activeProtocol == protocol ? connectedAt : null;
    if (!_markNativeConnected(
      protocol,
      operationId: operationId,
      cached: true,
    )) {
      return false;
    }
    if (since != null) connectedAt = since;
    errorMessage = notice;
    deviceEnrollmentIssue = issue;
    _migration.error = migrationError;
    return true;
  }

  /// [refreshLocations], asked by the person.
  Future<void> reloadLocations() => _asked(Asked.locations, refreshLocations);

  Future<void> refreshLocations([String? savedLocation]) async {
    if (_disposed) return;
    if (profile != null) unawaited(refreshStealth());
    // Keep an unresolved preference through a failed or superseded fetch.
    // A successful explicit selection supersedes it, even during the fetch.
    if (selectedLocation == null && savedLocation != null) {
      _unavailableLocationId = savedLocation;
      _preferences.markRead(ShownSetting.selectedLocation);
    }
    final clock = Stopwatch()..start();
    _traceControllerPhase('locations', 'catalogue_refresh', 'begin');
    final epoch = ++_locationsRefreshEpoch;
    final sessionEpoch = _session.epoch;
    bool current() =>
        !_disposed &&
        epoch == _locationsRefreshEpoch &&
        sessionEpoch == _session.epoch;
    isLoadingLocations = true;
    notifyListeners();
    try {
      final refreshed = await _api.locations();
      if (!current()) {
        _traceControllerPhase(
          'locations',
          'catalogue_refresh',
          'discarded',
          code: 'superseded',
          durationMs: clock.elapsedMilliseconds,
        );
        return;
      }
      final preferredId = selectedLocation?.id ?? _unavailableLocationId;
      locations = refreshed;
      selectedLocation = preferredId == null
          ? preferredLocation(locations)
          : locations.where((item) => item.id == preferredId).firstOrNull;
      _locationSelectionUnavailable =
          preferredId != null && selectedLocation == null;
      _unavailableLocationId = _locationSelectionUnavailable
          ? preferredId
          : null;
      _restoreStealthSelection();
      apiReachable = true;
      if (_deviceRegistry.refreshEpoch > 0 &&
          !isLoadingDevices &&
          _needsProfilePreparation) {
        _scheduleProfilePreparation();
      }
      _traceControllerPhase(
        'locations',
        'catalogue_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'locations',
        'catalogue_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) apiReachable = false;
    } finally {
      if (!_disposed && epoch == _locationsRefreshEpoch) {
        isLoadingLocations = false;
        notifyListeners();
      }
    }
  }

  /// Loads the catalogue an earlier failure left missing, once [allowed]
  /// after the saved location is read, or [again] when the last one no longer
  /// has the chosen server. The Stealth offer, read with it, then counts as
  /// much. A request slower than this wait still fills the list when it ends.
  Future<void> _reloadMissingLocations(
    bool Function() allowed, {
    bool again = false,
  }) async {
    if (!again && apiReachable && locations.isNotEmpty) return;
    final saved = await _safe(_store.selectedLocation());
    if (!allowed()) return;
    final servers = refreshLocations(saved);
    final offer = again && protocolPreference == VpnProtocolPreference.stealth
        ? _stealth.reading
        : null;
    await _readWhile(
      allowed,
      offer == null ? servers : servers.then((_) => offer),
    ).timeout(const Duration(seconds: 10), onTimeout: () {});
  }

  DeviceEnrollmentIssue? _locationCapacityIssue(ApiException error) => switch ((
    error.statusCode,
    error.errorCode,
  )) {
    (409, 'server_full') => const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.serverFull,
      title: 'Serveur complet',
      message: 'Ce serveur n’a plus de place. Choisissez un autre emplacement.',
    ),
    (503, 'capacity_unavailable') => const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.capacityUnavailable,
      title: 'Disponibilité non confirmée',
      message: 'La disponibilité de ce serveur ne peut pas être confirmée pour le moment. Choisissez un autre emplacement ou réessayez plus tard.',
    ),
    _ => null,
  };

  void _refreshAfterCapacityRejection(
    DeviceEnrollmentIssue issue,
    Location? rejectedLocation,
  ) {
    if (_disposed) return;
    if (issue.kind == DeviceEnrollmentIssueKind.serverFull &&
        rejectedLocation != null) {
      locations = locations
          .where((item) => item.id != rejectedLocation.id)
          .toList();
      if (selectedLocation?.id == rejectedLocation.id) {
        selectedLocation = null;
        _locationSelectionUnavailable = true;
        _unavailableLocationId = rejectedLocation.id;
      }
    }
    // Fetch a catalogue newer than the rejection. It must not delay native
    // cleanup or let an earlier, still pending GET reintroduce the full node.
    // Unknown capacity is not evidence that a server is full.
    unawaited(refreshLocations());
  }

  /// [refreshDevices], asked by the person.
  Future<void> reloadDevices() => _asked(Asked.devices, refreshDevices);

  Future<void> refreshDevices() async {
    final availability = refreshStealth();
    await _refreshDevices();
    if (protocolPreference == VpnProtocolPreference.stealth) await availability;
    if (!_disposed) {
      _restoreStealthSelection();
      _scheduleProfilePreparation();
    }
  }

  bool _isCurrentSession(int epoch, String? userId) =>
      !_disposed && _session.isCurrent(epoch, userId);

  void _clearSubscriptionState() {
    _subscriptionGeneration++;
    _subscriptionRequest = null;
    subscription = null;
    isLoadingSubscription = false;
    subscriptionErrorMessage = null;
  }

  void _clearDnsFilterState() {
    _dnsFilterGeneration++;
    _dnsFilterRequest = null;
    dnsFilter = null;
    isLoadingDnsFilter = false;
    dnsFilterErrorMessage = null;
    _requestedAdBlocking = null;
    _failedAdBlocking = null;
  }

  /// Reads the account's ad blocker. Called by its settings panel when it
  /// appears or on retry, never by startup. Concurrent calls share a request.
  Future<void> refreshDnsFilter() => _startDnsFilterRequest(null);

  /// Repeats what the shown error is about: the change, which is idempotent,
  /// or the read.
  Future<void> retryDnsFilter() => _asked(Asked.adBlocker, () {
    final change = _failedAdBlocking;
    return change == null ? refreshDnsFilter() : _startDnsFilterRequest(change);
  });

  /// Saves the account's choice. It applies to every device within seconds,
  /// connected or not. Ignored until the current value is known.
  Future<void> setAdBlocking(bool value) {
    if (dnsFilter == null || value == adBlockingShown) return Future.value();
    return _asked(Asked.adBlocker, () => _startDnsFilterRequest(value));
  }

  Future<void> _startDnsFilterRequest(bool? adBlocking) {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearDnsFilterState();
      notifyListeners();
      return Future.value();
    }
    final running = _dnsFilterRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      dnsFilterErrorMessage = _subscriptionApiBlockedMessage;
      notifyListeners();
      return Future.value();
    }
    final epoch = _session.epoch;
    final userId = profile!.userId;
    final generation = ++_dnsFilterGeneration;
    final completion = Completer<void>();
    // Reserved before notifying, so that a listener joins this request.
    _dnsFilterRequest = completion.future;
    if (adBlocking == null) {
      isLoadingDnsFilter = true;
    } else {
      _requestedAdBlocking = adBlocking;
    }
    _failedAdBlocking = null;
    dnsFilterErrorMessage = null;
    notifyListeners();
    unawaited(
      _exchangeDnsFilter(
        epoch,
        userId,
        generation,
        adBlocking,
      ).whenComplete(completion.complete),
    );
    return completion.future;
  }

  Future<void> _exchangeDnsFilter(
    int epoch,
    String userId,
    int generation,
    bool? adBlocking,
  ) async {
    bool current() =>
        _isCurrentSession(epoch, userId) && generation == _dnsFilterGeneration;
    const notLoaded =
        'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.';
    const notChanged = 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    var failure = adBlocking == null ? notLoaded : notChanged;
    try {
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        dnsFilterErrorMessage = failure;
        return;
      }
      if (adBlocking == null) {
        final value = await _api.dnsFilter(token);
        if (!current()) return;
        dnsFilter = value;
        return;
      }
      try {
        final value = await _api.setAdBlocking(
          token: token,
          enabled: adBlocking,
        );
        if (!current()) return;
        dnsFilter = value;
      } catch (error) {
        if (!current()) return;
        if (!_mayHaveChangedDnsFilter(error)) rethrow;
        // The answer is lost, not necessarily the change: read the value
        // before saying anything about it.
        failure = notLoaded;
        final value = await _api.dnsFilter(token);
        if (!current()) return;
        dnsFilter = value;
        if (value.adBlocking != adBlocking) dnsFilterErrorMessage = notChanged;
      }
    } on ApiException catch (error) {
      if (!current()) return;
      if (_sessionRefused(error)) {
        await _safe<void>(_expireLocalSession());
      } else {
        dnsFilterErrorMessage = _localApiFailureMessage(error) ?? failure;
      }
    } catch (_) {
      if (!current()) return;
      dnsFilterErrorMessage = failure;
    } finally {
      if (current()) {
        isLoadingDnsFilter = false;
        _requestedAdBlocking = null;
        if (dnsFilterErrorMessage != null) _failedAdBlocking = adBlocking;
        _dnsFilterRequest = null;
      }
      if (!_disposed) notifyListeners();
    }
  }

  /// A refusal proves the setting unchanged, and a local failure that nothing
  /// was sent. Any other error may hide a change the server applied.
  bool _mayHaveChangedDnsFilter(Object error) =>
      error is! ApiException ||
      (!_hasLocalApiCause(error) &&
          (error.isForeign ||
              error.statusCode == HttpStatus.requestTimeout ||
              error.statusCode >= HttpStatus.internalServerError));

  bool get _subscriptionApiBlocked =>
      runtimeOwnedByAnotherUser ||
      _runtimeVerificationPending ||
      _disconnectUnconfirmed;

  String get _subscriptionApiBlockedMessage => _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : runtimeOwnedByAnotherUser
      ? _otherSessionMessage
      : _vpnStateUnconfirmedMessage;

  Future<void> retrySubscription() =>
      _asked(Asked.subscription, refreshSubscription);

  /// Called by the account panel on opening or retry, never by startup.
  /// Concurrent refreshes share a request; only the owning account/session can
  /// publish its result. The previous same-account value survives a failed retry.
  Future<void> refreshSubscription() {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearSubscriptionState();
      notifyListeners();
      return Future.value();
    }
    final running = _subscriptionRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      subscriptionErrorMessage = _subscriptionApiBlockedMessage;
      notifyListeners();
      return Future.value();
    }
    final epoch = _session.epoch;
    final userId = profile!.userId;
    final generation = ++_subscriptionGeneration;
    // Reserve before notifying: a listener can synchronously request the same
    // refresh, and must share this request rather than start another one.
    final completion = Completer<void>();
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    notifyListeners();
    unawaited(
      _refreshSubscription(epoch, userId, generation).then(
        (_) => completion.complete(),
        onError: (Object error, StackTrace stack) =>
            completion.completeError(error, stack),
      ),
    );
    return completion.future;
  }

  Future<void> _refreshSubscription(
    int epoch,
    String userId,
    int generation,
  ) async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_refresh', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration;
    try {
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'skipped',
          code: 'session_unavailable',
          durationMs: clock.elapsedMilliseconds,
        );
        _clearSubscriptionState();
        notifyListeners();
        return;
      }
      // The native state can change while protected storage is being read.
      if (_subscriptionApiBlocked) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'deferred',
          code: 'runtime_not_ready',
          durationMs: clock.elapsedMilliseconds,
        );
        subscriptionErrorMessage = _subscriptionApiBlockedMessage;
        return;
      }
      final loaded = await _api.subscription(token);
      if (!current()) return;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (_sessionRefused(error)) {
        // The in-memory cache is invalidated before any protected-store work.
        // Storage failures must not escape into the account dialog's callback.
        await _safe<void>(_expireLocalSession());
        if (!_disposed) notifyListeners();
      } else {
        subscriptionErrorMessage =
            _localApiFailureMessage(error) ?? _subscriptionUnavailableMessage;
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      subscriptionErrorMessage = _subscriptionUnavailableMessage;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        notifyListeners();
      }
    }
  }

  static const _subscriptionUnavailableMessage =
      'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';

  /// Re-read access before preparing WFP. Cached billing cannot decide a new
  /// connection: the user may have subscribed since the previous refusal.
  /// Failed or unrecognized billing responses leave enrollment authoritative.
  /// Once [stillNeeded] says otherwise, a late answer decides nothing.
  Future<bool> _checkSubscriptionBeforeConnection(
    String token, {
    int? operationId,
    bool Function()? stillNeeded,
  }) async {
    final userId = profile?.userId;
    if (userId == null || !_acceptConnectionOperation(operationId)) {
      return false;
    }
    final epoch = _session.epoch;
    final generation = ++_subscriptionGeneration;
    final completion = Completer<void>();
    // Supersede older panel responses and let an account panel opened during
    // this check join it without issuing a competing request.
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_preflight', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration &&
        _acceptConnectionOperation(operationId) &&
        stillNeeded?.call() != false;
    notifyListeners();
    try {
      final loaded = await _readWhile(current, _api.subscription(token));
      if (loaded == null || !current()) return false;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      final denied =
          loaded.status != SubscriptionStatus.unknown && !loaded.hasAccess;
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'completed',
        code: denied
            ? 'access_denied'
            : loaded.status == SubscriptionStatus.unknown
            ? 'access_unknown'
            : 'access_allowed',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!denied) return true;
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      errorMessage = null;
      _setSubscriptionRequiredIssue();
      _diagnosticCandidate = DiagnosticError(
        code: 'subscription_required',
        domain: 'api',
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
      await _showBlockedTrafficAfterRefusal(operationId);
      return false;
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      if (!_hasLocalApiCause(error) &&
          (error.isUnauthorized ||
              (error.statusCode == HttpStatus.forbidden &&
                  error.observedHttpStatus == HttpStatus.forbidden &&
                  error.errorCode == 'subscription_required'))) {
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: false,
          operationId: operationId,
        );
        await _showBlockedTrafficAfterRefusal(operationId);
        return false;
      }
      subscriptionErrorMessage =
          _localApiFailureMessage(error) ?? _subscriptionUnavailableMessage;
      return true;
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      subscriptionErrorMessage = _subscriptionUnavailableMessage;
      return true;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (_isCurrentSession(epoch, userId) &&
          generation == _subscriptionGeneration) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        notifyListeners();
      }
      completion.complete();
    }
  }

  void _finishAbandonedSubscriptionPreflight(int? operationId) {
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus != VpnStatus.preparing) {
      return;
    }
    if (requiresExplicitDisconnect) {
      _transitionConnection(
        operationId,
        _retainedProtectionBlocksTraffic ? VpnStatus.blocked : VpnStatus.error,
      );
      return;
    }
    _transitionConnection(
      operationId,
      activeProtocol == null &&
              !_runtimeVerificationPending &&
              !runtimeOwnedByAnotherUser
          ? VpnStatus.disconnected
          : VpnStatus.error,
    );
  }

  // ApiException also carries local resolver/bridge failures. A synthesized
  // status (e.g. 503) is not proof that the server replied or caused the error.
  bool _hasLocalApiCause(ApiException error) =>
      error.observedHttpStatus == null && error.localErrorCode != null;

  /// The server itself no longer accepts the session.
  bool _sessionRefused(ApiException error) =>
      error.isUnauthorized && !_hasLocalApiCause(error);

  static bool _isProtectedStorageFailure(Object error) =>
      error is PlatformException &&
      (error.code.startsWith('storage_') ||
          error.code.startsWith('secure_storage_'));

  String? _localApiFailureMessage(ApiException error) {
    if (!_hasLocalApiCause(error)) return null;
    final code = _localDiagnosticCode(error.diagnosticErrorCode)!;
    if (code.startsWith('storage_') || code.startsWith('secure_storage_')) {
      return 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
    }
    return switch (code) {
      'api_bootstrap_unavailable' ||
      'api_resolution_unavailable' ||
      'api_resolver_invalid_response' ||
      'endpoint_resolution_failed' =>
        'FuzeVPN ne peut pas résoudre l’adresse du service de connexion.',
      _ when isNetworkShareRefusal(code) => portableFolderUnsupportedMessage,
      // Shared by every account action and protocol: the texts of the
      // WireGuard channel do not belong here.
      'broker_unavailable' ||
      'service_unavailable' ||
      'broker_write_failed' ||
      'broker_response_timeout' ||
      'broker_protocol_error' ||
      'service_configuration_mismatch' => localServiceUnavailableMessage,
      'runtime_owned_by_another_user' => _otherSessionMessage,
      'runtime_detection_failed' =>
        'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
      'permission_denied' =>
        'Windows n’a pas autorisé cette action. Réessayez.',
      'runtime_unavailable' => installedFileMissingMessage,
      'native_bridge_unavailable' ||
      'native_operation_failed' ||
      'broker_busy' ||
      'runtime_status_unavailable' ||
      'maintenance_in_progress' =>
        'Le composant Windows de FuzeVPN n’est pas disponible. Réessayez.',
      'network_timeout' || 'request_timeout' => 'La tentative de connexion réseau a échoué. Cela ne permet pas de déterminer si le service est indisponible.',
      _ =>
        'La vérification n’a pas abouti. La cause n’est pas encore identifiée.',
    };
  }

  DiagnosticError _apiFailureDiagnostic(
    ApiException error, {
    required String operation,
    required String stage,
  }) {
    final code = error.diagnosticErrorCode;
    final local = _hasLocalApiCause(error);
    final domain = error.observedHttpStatus != null
        ? 'api'
        : local &&
              (code.startsWith('storage_') ||
                  code.startsWith('secure_storage_'))
        ? 'storage'
        : local &&
              const {
                'broker_unavailable',
                'broker_write_failed',
                'broker_response_timeout',
                'broker_protocol_error',
                'broker_busy',
                'runtime_owned_by_another_user',
                'runtime_detection_failed',
                'runtime_status_unavailable',
                'runtime_unavailable',
                'native_bridge_unavailable',
                'native_operation_failed',
                'service_configuration_mismatch',
                'service_unavailable',
                'maintenance_in_progress',
                'permission_denied',
              }.contains(code)
        ? 'system'
        : 'client';
    final native = error.windowsError;
    final windowsError =
        native != null && native >= -0x80000000 && native <= 0xffffffff
        ? native
        : null;
    return DiagnosticError(
      code: code,
      domain: domain,
      operation: operation,
      stage: stage,
      httpStatus: error.observedHttpStatus,
      nativeDomain: windowsError == null ? null : 'win32',
      nativeCode: windowsError,
    );
  }

  /// The token of every authenticated API call: a renewable session is
  /// renewed first when its access expires within five minutes.
  Future<String?> _accessToken() => _sessions.accessToken();

  /// The window is back in the foreground: renew the session now if its
  /// access expires within five minutes, as before an authenticated call.
  void renewSessionIfDue() {
    if (_disposed ||
        _session.isSigningOut ||
        profile == null ||
        vpnStatus == VpnStatus.blocked ||
        _subscriptionApiBlocked) {
      return;
    }
    unawaited(_safe(_accessToken()));
  }

  /// The same read, repeated by the health timer under a runtime this window
  /// does not drive. Only a change is traced and shown: the timer alone would
  /// otherwise push every other line out of the local trace within minutes.
  Future<void> _followTunnelState({
    bool observationOnly = false,
    int? expectedGeneration,
    bool keepStateIfUnanswered = false,
  }) async {
    final before = _observedTunnelState;
    final generation = _connectionStateMachine.generation;
    final retained =
        _retainedProtectionProtocol != null && !runtimeOwnedByAnotherUser;
    await _loadTunnelState(
      observationOnly: observationOnly,
      expectedGeneration: expectedGeneration,
      keepStateIfUnanswered: keepStateIfUnanswered,
      followUp: true,
    );
    if (_disposed || _observedTunnelState == before) return;
    if (retained &&
        vpnStatus == VpnStatus.disconnected &&
        _isCurrentConnectionGeneration(generation)) {
      // Released by an administrator while the service was stopped.
      _markTunnelInterrupted();
    } else {
      notifyListeners();
    }
  }

  /// Everything [_loadTunnelState] may change on screen.
  Object get _observedTunnelState => (
    activeProtocol,
    vpnStatus,
    _retainedProtectionProtocol,
    _disconnectUnconfirmed,
    _runtimeVerificationPending,
    _runtimeVerificationFailureCode,
    _runtimeAbsentObserved,
    tunnelLocationId,
    connectedAt,
    errorMessage,
    splitTunnelNotice,
    _foundKillSwitch,
    _observedProtection(VpnProtocol.wireGuard),
    _observedProtection(VpnProtocol.openVpn),
  );

  Object _observedProtection(VpnProtocol owner) {
    final status = _nativeProtectionStates[owner];
    return (
      _nativeProtectionPresence[owner],
      status?.active,
      status?.killSwitch,
      status?.phase,
      status?.ownedByAnotherUser,
      status?.runtimeAbsent,
      status?.splitAppsState,
    );
  }

  /// [expectedGeneration] makes a passive observation give way to any command
  /// that began meanwhile: its state writes are not scoped to an operation.
  /// [keepStateIfUnanswered] leaves the known state in place when the runtime
  /// does not answer, for a caller that reads again shortly.
  Future<void> _loadTunnelState({
    bool observationOnly = false,
    int? expectedGeneration,
    bool keepStateIfUnanswered = false,
    bool followUp = false,
  }) async {
    final read = _StateRead(
      deferred: followUp,
      generation: _connectionStateMachine.generation,
    );
    try {
      await runZoned(
        () => _readTunnelState(
          observationOnly: observationOnly,
          expectedGeneration: expectedGeneration,
          keepStateIfUnanswered: keepStateIfUnanswered,
          notify: !followUp,
        ),
        zoneValues: {_StateRead: read},
      );
    } finally {
      read.close(changed: !read.sameAs(_lastStateRead));
      _lastStateRead = read;
    }
  }

  Future<void> _readTunnelState({
    required bool observationOnly,
    required int? expectedGeneration,
    required bool keepStateIfUnanswered,
    required bool notify,
  }) async {
    final sessionEpoch = _session.epoch;
    bool superseded() =>
        _disposed ||
        sessionEpoch != _session.epoch ||
        (expectedGeneration != null &&
            !_isCurrentConnectionGeneration(expectedGeneration));
    _collectingStartupState = true;
    final wasOwnedByAnotherUser =
        runtimeOwnedByAnotherUser || errorMessage == _otherSessionMessage;
    var stage = 'startup_wireguard_connected';
    final queryClock = Stopwatch()..start();
    var disconnectAttempted = false;
    try {
      _traceNativeStateBegin(stage);
      final wireGuardConnected = await _wireguard.isConnected();
      _traceNativeState(
        stage,
        wireGuardConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      final wireGuardBackend = wireGuardConnected
          ? await _wireGuardBackend()
          : null;
      if (superseded()) return;
      if (wireGuardConnected) {
        _runtimeInteractionStarted = true;
        activeProtocol = wireGuardBackend;
      }
      stage = 'startup_openvpn_connected';
      queryClock.reset();
      _traceNativeStateBegin(stage);
      final openVpnConnected = await _openVpn.isConnected();
      _traceNativeState(
        stage,
        openVpnConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      if (openVpnConnected) {
        _runtimeInteractionStarted = true;
        activeProtocol ??= VpnProtocol.openVpn;
      }
      if (wireGuardConnected && openVpnConnected && !observationOnly) {
        // Never leave two tunnels active after a stale or interrupted switch.
        stage = 'startup_duplicate_openvpn_disconnect';
        disconnectAttempted = true;
        await _openVpn.disconnect();
      }
      activeProtocol =
          wireGuardBackend ?? (openVpnConnected ? VpnProtocol.openVpn : null);
      stage = 'startup_protection_owner';
      final protectionOwner = await _networkProtectionOwner(
        tracePrefix: 'startup',
      );
      if (superseded()) return;
      if (activeProtocol case final protocol?
          when _nativeProtectionPresence[protocol.nativeOwner] == false) {
        // A tunnel and its protection go together: this one ended in between.
        final connected = await _isRuntimeConnected(protocol);
        if (superseded()) return;
        if (!connected) {
          return await _readTunnelState(
            observationOnly: observationOnly,
            expectedGeneration: expectedGeneration,
            keepStateIfUnanswered: keepStateIfUnanswered,
            notify: notify,
          );
        }
      }
      if (activeProtocol == null &&
          protectionOwner == null &&
          _protectionPartlyUnread) {
        // A stopped tunnel does not prove that its persistent filters are
        // absent. Retry the snapshot and retain a stop action if still unknown.
        await _readAndShowNativeState(
          null,
          expectedSessionEpoch: sessionEpoch,
          restoringStartupState: true,
        );
        if (notify && !_disposed) notifyListeners();
        return;
      }
      stage = 'startup_state_commit';
      _commitTunnelState(
        protectionOwner,
        // Passive verification cannot resolve duplicate tunnels by stopping one.
        // Preserve the explicit stop-both path until the user requests it.
        duplicateTunnels:
            observationOnly && wireGuardConnected && openVpnConnected,
      );
      if (notify) notifyListeners();
    } catch (error) {
      if (superseded()) return;
      _traceNativeStateFailure(
        stage,
        error,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (keepStateIfUnanswered && activeProtocol == null) return;
      // A failed observation cannot confirm absence. Initial uncertainty is
      // distinct from a previous tunnel/protection that needs to be stopped.
      await _readAndShowNativeState(
        activeProtocol,
        expectedSessionEpoch: sessionEpoch,
        restoringStartupState: !disconnectAttempted,
      );
      if (notify && !_disposed) notifyListeners();
    } finally {
      _collectingStartupState = false;
      // The saved session waited for the other account's VPN to end.
      if (wasOwnedByAnotherUser && !superseded()) {
        _scheduleSavedSessionVerificationRetry();
      }
    }
  }

  /// Shows what was just read: [activeProtocol] is the running tunnel, and
  /// [protectionOwner] the engine whose protection is in place.
  void _commitTunnelState(
    VpnProtocol? protectionOwner, {
    required bool duplicateTunnels,
  }) {
    _noteFoundTunnel(activeProtocol);
    if (_runtimeVerificationPending) errorMessage = null;
    _clearRuntimeVerification();
    _disconnectUnconfirmed = duplicateTunnels;
    _retainedProtectionProtocol = activeProtocol == null
        ? protectionOwner
        : null;
    _noteFoundInterruption();
    connectedAt = null;
    vpnStatus = activeProtocol != null
        ? VpnStatus.connected
        : _retainedProtectionProtocol != null
        ? _retainedProtectionBlocksTraffic
              ? VpnStatus.blocked
              : VpnStatus.error
        : VpnStatus.disconnected;
    if (vpnStatus == VpnStatus.disconnected) {
      _runtimeInteractionStarted = false;
    }
    if (activeProtocol != null) {
      _ignoreConnectivityEvents(const Duration(seconds: 10));
    }
    tunnelLocationId = runtimeOwnedByAnotherUser
        ? null
        : _knownTunnelLocationIds[activeProtocol];
    if (vpnStatus == VpnStatus.blocked) {
      errorMessage = _interruptedWhileBlockedMessage;
    } else if (_retainedProtectionProtocol != null) {
      errorMessage = _partialProtectionMessage;
    }
    if (runtimeOwnedByAnotherUser) {
      errorMessage = _otherSessionMessage;
      _leaveVpnToAnotherUser();
    } else if (errorMessage == _otherSessionMessage ||
        errorMessage == _unknownProtectionMessage) {
      // That account released its VPN, or the state is known again: the
      // notice ends with it.
      errorMessage = null;
    }
  }

  String get _runtimeVerificationFailureMessage =>
      switch (_runtimeVerificationFailureCode) {
        final code when isNetworkShareRefusal(code) =>
          portableFolderUnsupportedMessage,
        'runtime_detection_failed' =>
          'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
        'broker_unavailable' ||
        'broker_write_failed' ||
        'broker_response_timeout' ||
        'broker_protocol_error' => localServiceUnavailableMessage,
        _ => _runtimeVerificationMessage,
      };

  void _clearRuntimeVerification() {
    _runtimeVerificationPending = false;
    _runtimeVerificationFailureCode = null;
    _runtimeVerificationWindowsError = null;
    _runtimeVerificationRetries = 0;
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
  }

  void _scheduleRuntimeVerificationRetry() {
    final delays = _runtimeVerificationFailureCode == 'broker_unavailable'
        ? _serviceStartupVerificationDelays
        : _runtimeVerificationDelays;
    if (_disposed ||
        _session.isSigningOut ||
        !isInitialized ||
        !_runtimeVerificationPending ||
        _runtimeVerificationTimer != null ||
        _runtimeVerificationRetries >= delays.length) {
      return;
    }
    final epoch = _session.epoch;
    final delay = delays[_runtimeVerificationRetries++];
    _runtimeVerificationTimer = Timer(Duration(milliseconds: delay), () {
      _runtimeVerificationTimer = null;
      if (!_disposed && epoch == _session.epoch) {
        unawaited(retryRuntimeVerification(automatic: true));
      }
    });
  }

  /// Repeats passive observations without stopping a tunnel or releasing
  /// filters. An automatic retry may resume a deferred launch connection only
  /// after confirming that both tunnels and their filters are absent, or that
  /// a kill switch of this account blocks traffic: it then connects under it.
  /// Explicit retries cancel that launch request. Either way, such a kill
  /// switch then starts the automatic reconnection.
  Future<void> retryRuntimeVerification({bool automatic = false}) => automatic
      ? _verifyRuntime(automatic: true)
      : _asked(Asked.connection, () => _verifyRuntime(automatic: false));

  Future<void> _verifyRuntime({required bool automatic}) async {
    if (!automatic) _cancelStartupAutoConnect();
    if (_disposed ||
        _session.isSigningOut ||
        !_runtimeVerificationPending ||
        _runtimeVerificationInProgress ||
        // An explicit stop is disconnecting and will confirm the state by
        // itself: an observation must not write in the middle of it.
        _stopRequest != null) {
      return;
    }
    if (!automatic) {
      _runtimeVerificationTimer?.cancel();
      _runtimeVerificationTimer = null;
      _runtimeVerificationRetries = 0;
    }
    final epoch = _session.epoch;
    _runtimeVerificationInProgress = true;
    notifyListeners();
    // Only the observation itself is kept: an explicit stop waits for its
    // unscoped state writes, never for the requests that follow it.
    final observation = _loadTunnelState(observationOnly: true);
    _runtimeVerificationRun = observation;
    try {
      await observation;
    } finally {
      if (identical(_runtimeVerificationRun, observation)) {
        _runtimeVerificationRun = null;
      }
      _runtimeVerificationInProgress = false;
      if (!_disposed && epoch == _session.epoch) {
        _scheduleRuntimeVerificationRetry();
        notifyListeners();
      }
    }
    if (_disposed || epoch != _session.epoch || _runtimeVerificationPending) {
      return;
    }
    await _loadProtocolRuntimes();
    if (_disposed || epoch != _session.epoch) return;
    if (_session.validationPending && !_session.storageUnavailable) {
      // This service gives the engine versions the saved activation needs.
      await _loadStealthCache();
      if (_disposed || epoch != _session.epoch) return;
      // A kill switch found only now is resumed as if the first read of this
      // launch had answered.
      if (_connectionCommand == null && _armRetainedReconnect() != null) {
        _scheduleAutomaticReconnect();
      }
    }
    if (_session.validationPending) {
      await _recoverSavedSession(allowAutoConnect: false);
    } else if (!requiresExplicitDisconnect) {
      final saved = await _safe(_store.selectedLocation());
      if (!_disposed && epoch == _session.epoch) await refreshLocations(saved);
    }
    if (automatic && !_disposed && epoch == _session.epoch) {
      await _resumeDeferredStartupAutoConnect();
    }
  }

  Future<void> _resumeDeferredStartupAutoConnect() async {
    if (!_deferredStartupAutoConnect || _disposed || _session.isSigningOut) {
      return;
    }
    final underBlock =
        vpnStatus == VpnStatus.blocked &&
        _retainedProtectionBlocksTraffic &&
        !_disconnectUnconfirmed;
    if (!_canAutoConnectOnLaunch ||
        runtimeOwnedByAnotherUser ||
        (requiresExplicitDisconnect && !underBlock) ||
        vpnStatus == VpnStatus.connected ||
        (profile == null && !savedSessionVerificationPending)) {
      _cancelStartupAutoConnect();
      return;
    }
    if (underBlock) {
      // One attempt that never lifts the block. With the automatic
      // reconnection, the attempts already scheduled serve this request.
      if (automaticReconnectEnabled ||
          _retainedProtectionRuntimeAbsent ||
          _runtimeVerificationPending ||
          _isInstallingUpdate ||
          isConnectionBusy ||
          isLocationMigrationActive) {
        return;
      }
      final protocol = _armRetainedReconnect();
      if (protocol != null) await _reconnectAutomatically(protocol);
      return;
    }
    if (_runtimeVerificationPending ||
        _isInstallingUpdate ||
        isConnectionBusy ||
        isLocationMigrationActive ||
        vpnStatus != VpnStatus.disconnected ||
        // As at an ordinary launch, a saved activation needs no API.
        (!canResumeOffline &&
            (savedSessionVerificationPending ||
                isLoadingLocations ||
                !apiReachable ||
                profile == null))) {
      return;
    }
    _cancelStartupAutoConnect();
    if (!savedSessionVerificationPending) {
      _cancelSavedSessionVerificationRetry();
    }
    await _startQuickConnect(requestedByUser: false);
  }

  void selectSection(AppSection value) {
    section = value;
    if (value == AppSection.devices) _refreshMissingDeviceOnDisplay();
    notifyListeners();
  }

  /// The choice alone, from which the tests start: the pages go through
  /// [prepareLocationChange].
  @visibleForTesting
  Future<void> selectLocation(Location value) async {
    if (isConnectionBusy) return;
    await _selectLocation(value);
  }

  Future<bool> _selectLocation(Location value, {int? operationId}) async {
    final saved = await _preferences.persistExperience(
      () => _saveSelectedLocation(value.id),
      () {
        _chosenLocationId = value.id;
        selectedLocation = value;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
        if (operationId != null && _acceptConnectionOperation(operationId)) {
          _connectionTargetLocation = value;
        } else if (operationId == null) {
          // The next attempts of a pending recovery go there.
          if (_automaticReconnectIntent != null) {
            _automaticReconnectLocation = value;
          }
          _forgetSettledFailure(
            const {
              DeviceEnrollmentIssueKind.nodeUnavailable,
              DeviceEnrollmentIssueKind.serverFull,
              DeviceEnrollmentIssueKind.capacityUnavailable,
            },
            preferredLocation([value]) == null
                ? const {_chooseLocationMessage}
                : _otherLocationMessages,
          );
        }
      },
      'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.',
      locationPreference: true,
    );
    return saved;
  }

  Future<void> toggleFavoriteLocation(Location location) =>
      _preferences.toggleFavorite(location);

  Future<void> setLaunchWithWindows(bool value) =>
      _preferences.setLaunchWithWindows(value);

  Future<void> refreshLaunchWithWindows() =>
      _preferences.refreshLaunchWithWindows();

  /// Opens the page of the Windows settings that lists the startup apps. The
  /// notice beside the button also says where it is, should this fail.
  Future<void> openWindowsStartupApps() async {
    try {
      await _browserLauncher(Uri.parse('ms-settings:startupapps'));
    } catch (_) {}
  }

  Future<void> setAutoConnectOnLaunch(bool value) async {
    if (await _preferences.setAutoConnectOnLaunch(value) && !value) {
      _cancelStartupAutoConnect();
      _reconnectLoadsAccount = false;
    }
  }

  Future<void> setWindowsNotifications(bool value) =>
      _preferences.setWindowsNotifications(value);

  void _startTunnelHealthMonitoring() {
    _tunnelHealthTimer?.cancel();
    _tunnelHealthTimer = Timer.periodic(
      const Duration(seconds: 4),
      (_) => unawaited(_monitorTunnel()),
    );
  }

  Future<void> _monitorTunnel() async {
    // The sign-out stops the VPN and tells how that ends.
    if (_session.isSigningOut) return;
    // Checked first, in the same turn: the health check below starts at
    // once whenever a runtime exists.
    if (_observesProtectionWithoutRuntime) {
      await _observeProtectionWithoutRuntime();
    }
    if (_observesInterruptedTunnel) await _observeInterruptedTunnel();
    await _checkTunnelHealth();
  }

  /// The service answered nothing when an attempt ended, or when this window
  /// opened. Read again, or only a stop would leave that state.
  bool get _protectionUnknown =>
      vpnStatus == VpnStatus.error && errorMessage == _unknownProtectionMessage;

  bool get _observesInterruptedTunnel =>
      !_disposed &&
      (_interruptedOwner != null ||
          _retainedProtectionProtocol != null ||
          _protectionUnknown) &&
      vpnStatus != VpnStatus.connected &&
      // A scheduled attempt settles the state by itself.
      _automaticReconnectTimer == null &&
      !_retainedProtectionRuntimeAbsent &&
      !runtimeOwnedByAnotherUser &&
      !_runtimeVerificationPending &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy;

  /// After an interruption that no automatic attempt follows, OpenVPN keeps
  /// trying by itself and a silent WireGuard peer can answer again. The
  /// protection left there can also go without this window, or have stayed
  /// unread (see [_protectionUnknown]). Only these reads are sent to the
  /// runtime, and only their answers change the state shown.
  /// The saved session, left unverified under the interruption, can be
  /// validated then.
  Future<void> _observeInterruptedTunnel() async {
    if (++_interruptedPeriods < _interruptedReadPeriods) return;
    _interruptedPeriods = 0;
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      final running = await _runningTunnel();
      if (!_isCurrentConnectionGeneration(generation) || isConnectionBusy) {
        return;
      }
      if (running == null) {
        await _followRetainedProtection(generation);
        return;
      }
      if (running.anothers != null) {
        if (_showTunnelOfAnotherUser(running)) notifyListeners();
        return;
      }
      if (!_markNativeConnected(running.protocol, cached: true)) return;
      _scheduleStealthRefresh();
      notifyListeners();
      unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
  }

  /// Without the kill switch, the service lifts the protection of a lost
  /// tunnel when it stops, or once the interface of that tunnel is gone. An
  /// administrator can release a kill switch from another account. The window
  /// must not say that traffic is still blocked then.
  Future<void> _followRetainedProtection(int generation) async {
    final owner = _retainedProtectionProtocol?.nativeOwner;
    if (owner == null && !_protectionUnknown) return;
    final states = await Future.wait([
      for (final protocol in _nativeOwners) _readProtection(protocol),
    ]);
    if (!_isCurrentConnectionGeneration(generation) || isConnectionBusy) return;
    final answered = states.nonNulls.toList();
    if (answered.length != states.length) return;
    if (owner == null ||
        _protectionUnknown ||
        answered.any((status) => status.ownedByAnotherUser)) {
      await _followTunnelState(
        observationOnly: true,
        expectedGeneration: generation,
        keepStateIfUnanswered: true,
      );
      return;
    }
    final status = answered[_nativeOwners.indexOf(owner)];
    if (status.blocksTraffic) return;
    final gone = !answered.any((status) => status.active);
    if (!gone && !status.active) return;
    final partialMessage = errorMessage == _partialProtectionMessage;
    _nativeProtectionStates[owner] = status;
    _nativeProtectionPresence[owner] = status.active;
    if (gone) {
      _markTunnelInterrupted();
      _scheduleSavedSessionVerificationRetry();
    } else if (partialMessage && errorMessage != _partialProtectionMessage) {
      errorMessage = _partialProtectionMessage;
      notifyListeners();
    }
  }

  /// Neither the lost tunnel nor any protection is left.
  void _markTunnelInterrupted() {
    if (!_transitionConnection(null, VpnStatus.disconnected)) return;
    activeProtocol = null;
    _retainedProtectionProtocol = null;
    _disconnectUnconfirmed = false;
    tunnelLocationId = null;
    connectedAt = null;
    _profiles.removalEndedVpn = _removedFromAccount;
    // Without the kill switch the service releases the confinement by
    // itself once the tunnel is gone: traffic now flows without the VPN.
    errorMessage = killSwitchEnabled && _foundKillSwitch != false
        ? 'La connexion VPN s’est interrompue.'
        : 'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.';
    notifyListeners();
  }

  bool get _observesProtectionWithoutRuntime =>
      !_disposed &&
      isInitialized &&
      _retainedProtectionRuntimeAbsent &&
      !runtimeOwnedByAnotherUser &&
      !_runtimeVerificationPending &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy;

  /// While no runtime process exists under a persisted protection, nothing
  /// publishes a change: the state is read again, passively, so that the
  /// window follows the service once Windows starts it. No call made here
  /// starts a runtime. The automatic reconnect that waited for one, or the
  /// launch connection, starts as soon as a runtime answers under the same
  /// protection. A service that is still starting exists but does not answer:
  /// that read changes nothing, and the next period reads again.
  Future<void> _observeProtectionWithoutRuntime() async {
    if (!_observesProtectionWithoutRuntime) return;
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      await _followTunnelState(
        observationOnly: true,
        expectedGeneration: generation,
        keepStateIfUnanswered: true,
      );
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
    if (!_isCurrentConnectionGeneration(generation) ||
        isConnectionBusy ||
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (_retainedProtectionProtocol == null) {
      // The protection is gone as well: the saved session, left unverified
      // under it, can be validated now.
      _scheduleSavedSessionVerificationRetry();
      return;
    }
    _scheduleAutomaticReconnect();
    await _resumeDeferredStartupAutoConnect();
  }

  /// The tunnel is shown connected, or was until its checks went unanswered.
  bool get _tunnelExpected =>
      vpnStatus == VpnStatus.connected || _tunnelHealthUnconfirmed;

  Future<void> _checkTunnelHealth() async {
    // A skipped timer tick is not a new observation. In particular it
    // cannot break a sequence of negative replies from a slow runtime.
    if (_disposed || _tunnelHealthCheckInProgress || isConnectionBusy) return;
    if (runtimeOwnedByAnotherUser) {
      _tunnelHealthCheckInProgress = true;
      try {
        // Ownership can be released from the other desktop. Refresh the
        // read-only snapshot so this window does not remain disabled forever.
        await _followTunnelState(keepStateIfUnanswered: true);
      } finally {
        _tunnelHealthCheckInProgress = false;
      }
      return;
    }
    final protocol = activeProtocol;
    if (!_tunnelExpected || protocol == null) {
      _consecutiveDisconnectedChecks = 0;
      return;
    }
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      final tunnel = await _tunnelOf(protocol.nativeOwner);
      if (!_isCurrentConnectionGeneration(generation) ||
          !_tunnelExpected ||
          activeProtocol != protocol) {
        _consecutiveDisconnectedChecks = 0;
        return;
      }
      if (isConnectionBusy) return;
      if (tunnel?.anothers != null) {
        // That of this window ended before: another account took its place.
        if (_showTunnelOfAnotherUser(tunnel!)) notifyListeners();
        return;
      }
      if (tunnel?.protocol == protocol) {
        _noteRunningTunnel(protocol);
        final excludesApps =
            splitTunnel.effectiveMode == 'exclude' &&
            splitTunnel.excludedApps.isNotEmpty &&
            protocol != VpnProtocol.amneziaWg;
        final killSwitchUnread = _tunnelFound && _foundKillSwitch == null;
        if (excludesApps || killSwitchUnread) {
          await _readRunningProtection(
            protocol,
            generation,
            excludesApps: excludesApps,
            killSwitchUnread: killSwitchUnread,
          );
        }
        return;
      }
      _consecutiveHealthFailures = 0;
      _consecutiveDisconnectedChecks++;
      if (_consecutiveDisconnectedChecks < 2) return;
      _consecutiveDisconnectedChecks = 0;
      await _settleLostTunnel(protocol, generation);
    } catch (_) {
      _noteUnansweredHealthCheck(protocol, generation);
    } finally {
      _tunnelHealthCheckInProgress = false;
      if (_isCurrentConnectionGeneration(generation) && !_tunnelExpected) {
        _scheduleAutomaticReconnect();
      }
    }
  }

  void _noteRunningTunnel(VpnProtocol protocol) {
    _noteTunnelClock(protocol, fresh: false);
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    if (_tunnelHealthUnconfirmed) {
      _tunnelHealthUnconfirmed = false;
      _disconnectUnconfirmed = false;
      _transitionConnection(null, VpnStatus.connected);
      errorMessage = null;
      notifyListeners();
      // Nothing could verify the saved session in that unknown state.
      unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
    }
  }

  /// Reads what only the service knows of the running tunnel: whether the
  /// chosen apps are excluded, and the kill switch of a tunnel found running.
  Future<void> _readRunningProtection(
    VpnProtocol protocol,
    int generation, {
    required bool excludesApps,
    required bool killSwitchUnread,
  }) async {
    final status = await _readProtection(protocol.nativeOwner);
    if (!_isCurrentConnectionGeneration(generation) ||
        isConnectionBusy ||
        activeProtocol != protocol ||
        vpnStatus != VpnStatus.connected ||
        status?.ownedByAnotherUser == true) {
      return;
    }
    if (killSwitchUnread) {
      final rangesNotice = splitTunnelNotice;
      _readFoundTunnel(status);
      if (killSwitchNotice != null || splitTunnelNotice != rangesNotice) {
        notifyListeners();
      }
    }
    if (!excludesApps) return;
    // An older broker has no app state. Keep its original notice.
    final state = status?.phase == 'tunnel'
        ? status?.splitAppsState
        : SplitAppsState.unknown;
    if (state == null) return;
    final notice = state == SplitAppsState.applied
        ? null
        : splitTunnelAppsUnavailableMessage;
    if (_splitTunnelNotice != notice) {
      _splitTunnelNotice = notice;
      notifyListeners();
    }
  }

  /// Two checks in a row found the tunnel down.
  Future<void> _settleLostTunnel(VpnProtocol protocol, int generation) async {
    // The person stopped it, and only the answer of the service was lost.
    final stopped = _userStoppedVpn && _tunnelHealthUnconfirmed;
    _tunnelHealthUnconfirmed = false;
    _disconnectUnconfirmed = false;
    _interruptedOwner = protocol.nativeOwner;
    _interruptedPeriods = 0;
    if (automaticReconnectEnabled && _hasSession) {
      _automaticReconnectIntent = protocol;
      _automaticReconnectAttempts = 0;
      // A fresh tunnel drop opens a new episode.
      _connectivityCycleRestarts = 0;
      _connectivityEventsPause = null;
    }
    final retainedProtection = await _restoreRetainedNetworkProtection(
      expectedGeneration: generation,
      message: _interruptedWhileBlockedMessage,
    );
    if (!_isCurrentConnectionGeneration(generation)) return;
    if (retainedProtection) {
      notifyListeners();
      return;
    }
    if (stopped) {
      _markNativeDisconnected();
      notifyListeners();
      return;
    }
    if (_lostItsKillSwitch(protocol.nativeOwner)) _leaveVpnReleased();
    _markTunnelInterrupted();
  }

  void _noteUnansweredHealthCheck(VpnProtocol protocol, int generation) {
    // Failure to observe the tunnel does not prove it is down. Bound the
    // time for which the UI may retain its last verified connected status.
    if (_isCurrentConnectionGeneration(generation) &&
        !isConnectionBusy &&
        activeProtocol == protocol &&
        _tunnelExpected) {
      _consecutiveDisconnectedChecks = 0;
      _consecutiveHealthFailures++;
      if (_consecutiveHealthFailures >= 3) {
        if (_consecutiveHealthFailures == 3) {
          _emitDiagnosticFailure(
            'runtime_status_unavailable',
            operation: 'probe',
            stage: 'network_check',
          );
        }
        _tunnelHealthUnconfirmed = true;
        _disconnectUnconfirmed = true;
        _transitionConnection(null, VpnStatus.error);
        errorMessage = 'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.';
        notifyListeners();
      }
    }
  }

  @visibleForTesting
  Future<void> checkTunnelHealthNow() => _monitorTunnel();

  @visibleForTesting
  Future<void> loadOpenVpnRenewalMarkerNow() => _loadOpenVpnRenewalRequest();

  /// Chooses [target], or prepares the move that the UI then asks the user to
  /// confirm. The server is asked nothing yet, and the target never appears
  /// active early.
  Future<LocationChangePreparation> prepareLocationChange(
    Location target,
  ) async {
    if (isConnectionBusy) return LocationChangePreparation.unavailable;
    if (isLocationMigrationActive) {
      return LocationChangePreparation.migrationInProgress;
    }
    // Under a retained kill switch, only a new connection leaves the block:
    // the choice alone would change nothing.
    if (!runtimeOwnedByAnotherUser &&
        (vpnStatus == VpnStatus.connected ||
            (vpnStatus == VpnStatus.blocked && canRetryConnection))) {
      final activeLocationId = tunnelLocationId;
      if (activeLocationId == target.id) {
        return LocationChangePreparation.alreadyOnTarget;
      }
      pendingTargetLocation = target;
      locationMigrationError = null;
      notifyListeners();
      return LocationChangePreparation.confirmationRequired;
    }
    // WireGuard keeps its original direct-selection flow. POST /v1/devices
    // applies the selected location when the user connects; the asynchronous
    // location-migration contract is only needed for OpenVPN.
    if (vpnProtocol.usesWireGuardActivation) {
      if (!await _selectLocation(target)) {
        return LocationChangePreparation.saveFailed;
      }
      locationMigrationError = null;
      notifyListeners();
      return LocationChangePreparation.selectedLocally;
    }
    // While disconnected, choosing an OpenVPN location is only a local UI
    // preference. Pressing Connect is the explicit action that starts the
    // server-side drain/activation workflow. So is it under the tunnel of
    // another account, which this one cannot move.
    if (!await _selectLocation(target)) {
      return LocationChangePreparation.saveFailed;
    }
    pendingTargetLocation = target;
    locationMigrationError = null;
    notifyListeners();
    return LocationChangePreparation.selectedLocally;
  }

  /// Applies the single confirmation shared by WireGuard and OpenVPN.
  Future<void> confirmPreparedLocationChange() {
    final target = pendingTargetLocation;
    if (target == null) {
      if (!isConnectionBusy) {
        _explainUnstartedLocationChange();
        notifyListeners();
      }
      return Future<void>.value();
    }
    final attempt = _automaticReconnectInProgress ? _connectionCommand : null;
    if (attempt != null) {
      // This attempt began behind the confirmation, for the previous server:
      // joining it would forget the one just chosen.
      final sessionEpoch = _session.epoch;
      return attempt.then((_) async {
        if (_disposed ||
            _userStoppedVpn ||
            sessionEpoch != _session.epoch ||
            (vpnStatus == VpnStatus.connected &&
                tunnelLocationId == target.id)) {
          return;
        }
        pendingTargetLocation = target;
        await confirmPreparedLocationChange();
      });
    }
    final wasConnected = vpnStatus == VpnStatus.connected;
    return _runConnectionCommand(
      (operationId) => _confirmPreparedLocationChange(operationId),
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  static const _locationChangeFailedMessage =
      'Le changement de serveur n’a pas pu être effectué.';
  static const _incompatibleLocationMessage =
      'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';
  static const _chooseLocationMessage =
      'Choisissez un emplacement avant de vous connecter.';
  static const _removedLocationMessage =
      'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';
  static const _currentLocationMessage =
      'Sélectionnez le serveur actuel de cet appareil.';
  static const _noProtocolHereMessage =
      'Aucun protocole compatible n’est disponible sur cet emplacement.';
  static const _openVpnNotHereMessage =
      'OpenVPN n’est pas encore disponible sur cet emplacement.';
  static const _protocolNotHereMessage =
      'Ce protocole n’est pas disponible sur cet emplacement.';
  static const _amneziaWgSplitTunnelMessage =
      'Désactivez le tunnel fractionné pour utiliser AmneziaWG.';

  static const _locationUnverifiedMessage =
      'Impossible de vérifier l’emplacement de cet appareil.';
  static const _signInToConnectMessage =
      'Connectez-vous à votre compte avant de vous connecter.';
  static const _openVpnNotStartedMessage =
      'Le tunnel OpenVPN n’a pas pu être démarré.';
  static const _interruptedWhileBlockedMessage =
      'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
  static const _reconnectUnfinishedMessage =
      'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
  static const _serverChangeInProgressMessage = locationChangeMessage;
  static const _serverChangePendingMessage =
      'Le changement de serveur est en cours. Réessayez dans quelques instants.';

  /// The failures that another server settles.
  static const _otherLocationMessages = {
    _incompatibleLocationMessage,
    _chooseLocationMessage,
    _removedLocationMessage,
    _currentLocationMessage,
    _noProtocolHereMessage,
    _openVpnNotHereMessage,
    _protocolNotHereMessage,
    _clockSetBackMessage,
  };

  /// The user just made the choice that a card of [kinds] or one of [messages]
  /// asked for: only another attempt can tell what is still wrong.
  void _forgetSettledFailure(
    Set<DeviceEnrollmentIssueKind> kinds,
    Set<String> messages,
  ) {
    final issue = deviceEnrollmentIssue;
    final cardSettled =
        kinds.contains(issue?.kind) || messages.contains(issue?.message);
    final textSettled = messages.contains(errorMessage);
    if (cardSettled) deviceEnrollmentIssue = null;
    if (textSettled) errorMessage = null;
    if (cardSettled || textSettled) _endExplainedFailure();
  }

  /// Why a connection sent the user to the locations, until a location that
  /// can be used is selected.
  String? get locationChoiceError {
    final message = errorMessage;
    if (message != _incompatibleLocationMessage &&
        message != _removedLocationMessage) {
      return null;
    }
    final selected = selectedLocation;
    return selected != null && preferredLocation([selected]) != null
        ? null
        : message;
  }

  /// Errors after which the server no longer carries the migration on.
  /// Transient ones (an unavailable signer, a pending migration, unknown
  /// codes) keep following it.
  static const _terminalLocationMigrationErrorCodes = {
    'location_migration_blocked',
    'target_ca_mismatch',
    'target_unavailable',
    'invalid_location',
    'location_migration_conflict',
  };

  /// Used by the interface and tests to retry a persisted migration without
  /// creating a second migration request.
  Future<void> pollLocationMigrationNow() => _asked(Asked.serverChange, () {
    notifyListeners();
    return _pollLocationMigration();
  });

  Future<void> setTheme(ThemeMode value) async {
    await _preferences.persistExperience(
      () => _store.saveThemeMode(value.name),
      () => themeMode = value,
      'Le thème n’a pas pu être enregistré sur cet ordinateur.',
      setting: ShownSetting.theme,
    );
  }

  Future<void> setLanguage(AppLanguage value) async {
    await _preferences.persistExperience(
      () => _store.saveAppLanguage(value.storageValue),
      () => language = value,
      'La langue n’a pas pu être enregistrée sur cet ordinateur.',
      setting: ShownSetting.language,
    );
  }

  Future<void> setProtocolPreference(VpnProtocolPreference value) async {
    if (!canChangeNetworkProtection) {
      // The first state read ends by itself: no message may outlive it.
      if (_startupStatePending) return;
      errorMessage =
          networkProtectionVerificationNotice ??
          'Déconnectez-vous avant de modifier le protocole VPN.';
      notifyListeners();
      return;
    }
    await _persistProtocolPreference(value);
  }

  bool get canSwitchFromBlockedAmneziaWg =>
      !isConnectionBusy &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      profile != null &&
      activeProtocol == null &&
      vpnStatus == VpnStatus.blocked &&
      _retainedProtectionProtocol == VpnProtocol.amneziaWg;

  Future<void> chooseAmneziaWgAlternative(VpnProtocolPreference value) async {
    if (!requiresExplicitDisconnect) {
      // Refused, it says why by itself.
      final refused = !canChangeNetworkProtection;
      await setProtocolPreference(value);
      if (!refused && protocolPreference != value) _showProtocolNotSaved();
      return;
    }
    final attempt = _automaticReconnectInProgress ? _connectionCommand : null;
    if (attempt != null) {
      // It began behind the dialog, as in [confirmPreparedLocationChange].
      final sessionEpoch = _session.epoch;
      await attempt;
      if (_disposed || _userStoppedVpn || sessionEpoch != _session.epoch) {
        return;
      }
    }
    final selected = selectedLocation;
    if (!canSwitchFromBlockedAmneziaWg || selected == null) return;
    final protocol = switch (value) {
      VpnProtocolPreference.wireGuard => VpnProtocol.wireGuard,
      VpnProtocolPreference.openVpn when openVpnRuntimeAvailable =>
        VpnProtocol.openVpn,
      _ => null,
    };
    if (!selected.supportedProtocols.contains(protocol)) return;
    final recovering = _automaticReconnectIntent != null;
    if (!await _persistProtocolPreference(value)) {
      return _showProtocolNotSaved();
    }
    // Resumed, the service would bring AmneziaWG back, here or in a window
    // opened again.
    _serviceCacheOutdated = true;
    _doubtCachedLocation();
    if (!canSwitchFromBlockedAmneziaWg || selectedLocation?.id != selected.id) {
      return;
    }
    await _runConnectionCommand(
      (operationId) async {
        await _quickConnect(operationId);
        await _showBlockedTrafficAfterRefusal(operationId);
      },
      initialState: VpnStatus.preparing,
      userConnect: true,
      replacesRecovery: recovering ? protocol : null,
    );
  }

  /// The connection page shows nothing of what the Settings say.
  void _showProtocolNotSaved() {
    if (_disposed) return;
    errorMessage = settingsPageError;
    answers.add(Asked.connection);
    notifyListeners();
  }

  Future<bool> _persistProtocolPreference(VpnProtocolPreference value) =>
      _preferences.persistExperience(
        () => _store.saveVpnProtocol(switch (value) {
          VpnProtocolPreference.automatic => 'auto',
          VpnProtocolPreference.wireGuard => 'wireguard',
          VpnProtocolPreference.openVpn => 'openvpn',
          VpnProtocolPreference.amneziaWg => 'amneziawg',
          VpnProtocolPreference.stealth => 'stealth',
        }),
        () {
          // The write queue blocks starts until this choice is durable.
          // Keep tracking any server-side move, without reconnecting the
          // protocol that the user just replaced.
          _cancelAutomaticReconnect();
          _migration.reconnectProtocol = null;
          protocolPreference = value;
          vpnProtocol = switch (value) {
            VpnProtocolPreference.openVpn => VpnProtocol.openVpn,
            VpnProtocolPreference.amneziaWg => VpnProtocol.amneziaWg,
            VpnProtocolPreference.stealth => VpnProtocol.stealth,
            _ => VpnProtocol.wireGuard,
          };
          _forgetSettledFailure(
            {
              DeviceEnrollmentIssueKind.unknown,
              if (value != VpnProtocolPreference.openVpn) ...{
                DeviceEnrollmentIssueKind.openVpnIdentityUnreadable,
                DeviceEnrollmentIssueKind.openVpnProfileExists,
                DeviceEnrollmentIssueKind.openVpnProfileRevoked,
                DeviceEnrollmentIssueKind.openVpnOperationPending,
                DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
              },
            },
            {?errorMessage},
          );
          // A device enrolled under a manual choice has no alternative
          // profile yet: prepare them before the first blocked network.
          if (value == VpnProtocolPreference.automatic) {
            _scheduleProfilePreparation();
          }
        },
        'Le protocole VPN n’a pas pu être enregistré sur cet ordinateur.',
        setting: ShownSetting.protocol,
      );

  Future<bool> _prepareConnectionNetworkProtection(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    if (!_preparesConnectionNetworkProtection) return true;
    final area = protocol.diagnosticArea;
    await DiagnosticLog.record(
      area: area,
      event: 'network_protection_prepare_started',
    );
    try {
      await switch (protocol) {
        VpnProtocol.wireGuard => _wireguard.prepareNetworkProtection(),
        VpnProtocol.stealth => _wireguard.prepareStealthConnection(),
        VpnProtocol.openVpn => _replacingAmneziaWgEngine(
          _openVpn.prepareNetworkProtection,
          operationId: operationId,
        ),
        VpnProtocol.amneziaWg => _wireguard.prepareAmneziaWgConnection(),
      };
      if (!_acceptConnectionOperation(operationId)) return false;
      _retainedProtectionProtocol = protocol;
      await DiagnosticLog.record(
        area: area,
        event: 'network_protection_prepare_succeeded',
      );
      return true;
    } on PlatformException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      // Preparing the kill switch can be the first call to request elevation.
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(operationId, area: area, error: error);
        notifyListeners();
        return false;
      }
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      final failure = protocol.nativeOwner == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage(error.code, error.details)
          : _openVpnPlatformErrorMessage(error.code, error.details);
      await _settleFailedPreparation(operationId, failure);
      return false;
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      final failure = killSwitchEnabled
          ? 'Windows n’a pas pu préparer le kill switch avant la connexion VPN.'
          : protocol.nativeOwner == VpnProtocol.wireGuard
          ? 'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.'
          : 'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.';
      await _settleFailedPreparation(operationId, failure);
      return false;
    }
  }

  Future<void> _settleFailedPreparation(
    int? operationId,
    String failure,
  ) async {
    // Set first: a tunnel still up keeps this notice over its connected
    // state; a retained partial protection replaces it with its own.
    errorMessage = failure;
    final retained = await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: failure,
    );
    if (!retained && _transitionConnection(operationId, VpnStatus.error)) {
      if (!requiresExplicitDisconnect) _forgetActiveTunnel();
      errorMessage = failure;
    }
    notifyListeners();
  }

  /// Lets this window reach the API again before a connection that needs it.
  /// The tunnel that connection replaces may only be silent: its interface
  /// then still takes the requests of this window, whatever the prepared
  /// policy lets through. It is stopped first, which lifts neither the kill
  /// switch nor the IPv6 block. With neither, its own policy goes with it, as
  /// when the service replaces it.
  Future<bool> _prepareConnectionThroughApi(
    VpnProtocol protocol, {
    required int? operationId,
  }) async {
    if (_lostTunnelConfinesTraffic ||
        (_lostInterfaceMayRemain &&
            _preparesConnectionNetworkProtection &&
            activeProtocol == null &&
            _retainedProtectionProtocol?.nativeOwner ==
                VpnProtocol.wireGuard)) {
      try {
        if (!_preparesConnectionNetworkProtection) {
          await _disconnectActiveTunnel();
        } else if (_retainedProtectionProtocol?.nativeOwner ==
            VpnProtocol.wireGuard) {
          // OpenVPN's interface goes down with its tunnel.
          await _wireguard.suspendForMigration();
          _lostInterfaceMayRemain = false;
        }
      } catch (_) {
        if (!_acceptConnectionOperation(operationId)) return false;
        // Still in place, that tunnel still blocks the traffic: the next
        // attempt stops it again.
        if (await _restoreRetainedNetworkProtection(operationId: operationId)) {
          notifyListeners();
          return false;
        }
      }
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    return _prepareConnectionNetworkProtection(
      protocol,
      operationId: operationId,
    );
  }

  /// Whether the VPN leaves the protections and the protocol editable. A
  /// preference being written does not count: it only holds connections back,
  /// and its own control must not be disabled, and lose the focus, meanwhile.
  /// A tunnel that keeps the former settings may run while its state is not
  /// known.
  bool get canChangeNetworkProtection =>
      !requiresExplicitDisconnect &&
      !_isVpnOperationRunning &&
      !_vpnStateUnknown;

  bool get _vpnStateUnknown =>
      _startupStatePending || _runtimeVerificationPending;

  /// Why the protections and the protocol are locked when there is no known
  /// tunnel to disconnect, null otherwise.
  String? get networkProtectionVerificationNotice => requiresExplicitDisconnect
      ? null
      : _startupStatePending || _runtimeVerificationInProgress
      ? 'Vérification de la protection…'
      : _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : null;

  bool get _canSaveDisconnectedSecuritySettings =>
      !requiresExplicitDisconnect &&
      !_vpnStateUnknown &&
      !_isInstallingUpdate &&
      !_session.isSigningOut &&
      _connectionCommand == null &&
      !_isRevokingCurrentDevice;

  bool get _canWritePreferences =>
      !_disposed && !_session.isSigningOut && !_isInstallingUpdate;

  Future<void> _persistSecuritySettingsChange({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? ipv4Only,
    bool? automaticReconnect,
    bool requiresDisconnectedTunnel = false,
  }) {
    if (!_canWritePreferences) return Future<void>.value();
    return _preferences.persistSecurity(
      killSwitch: killSwitch,
      dnsProtection: dnsProtection,
      webRtcProtection: webRtcProtection,
      ipv4Only: ipv4Only,
      automaticReconnect: automaticReconnect,
      mayStart: () => _canWritePreferences,
      mayCommit: () =>
          !requiresDisconnectedTunnel || _canSaveDisconnectedSecuritySettings,
      onApplied: () {
        _preferences.configureNative(_wireguard, _openVpn);
        if (!automaticReconnectEnabled) _cancelAutomaticReconnect();
      },
    );
  }

  Future<void> setKillSwitch(bool value) => _persistSecuritySettingsChange(
    killSwitch: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setDnsProtection(bool value) => _persistSecuritySettingsChange(
    dnsProtection: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setWebRtcProtection(bool value) =>
      _persistSecuritySettingsChange(
        webRtcProtection: value,
        requiresDisconnectedTunnel: true,
      );

  Future<void> setIpv4Only(bool value) => _persistSecuritySettingsChange(
    ipv4Only: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setAutomaticReconnect(bool value) =>
      _persistSecuritySettingsChange(automaticReconnect: value);

  /// Whether applications can be excluded from the tunnel on this computer.
  Future<SplitTunnelAppsAvailability> splitTunnelAppsAvailability() =>
      _window.splitTunnelAppsAvailability();

  /// Opens the Windows file picker for an executable to exclude; null when
  /// cancelled. Throws a PlatformException for a file that cannot be
  /// excluded.
  Future<String?> pickSplitTunnelApplication({required String title}) =>
      _inWindowsDialog(() => _window.pickSplitTunnelApplication(title: title));

  /// Once [dialog] is closed, the second press of a double one lands here.
  Future<T> _inWindowsDialog<T>(Future<T> Function() dialog) async {
    try {
      return await dialog();
    } finally {
      if (!_disposed) pressesOutside.value++;
    }
  }

  /// Saves the split-tunnel preferences, only while disconnected like the
  /// other network protections. They take effect at the next connection.
  Future<void> setSplitTunnel(SplitTunnelSettings value) {
    if (!_canWritePreferences) return Future<void>.value();
    return _preferences.persistSplitTunnel(
      value,
      mayStart: () => _canWritePreferences,
      mayCommit: () => _canSaveDisconnectedSecuritySettings,
      onApplied: () {
        _preferences.configureNative(_wireguard, _openVpn);
        _forgetSettledFailure(const {}, {
          if (!splitTunnel.enabled) _amneziaWgSplitTunnelMessage,
          if (!splitTunnel.enabled || splitTunnel.domains.isEmpty)
            for (final code in splitTunnelResolverErrorCodes)
              _wireGuardPlatformErrorMessage(code),
        });
      },
    );
  }

  void _ignoreConnectivityEvents(Duration duration) {
    if (duration > (_connectivityEventsPause?.remaining ?? Duration.zero)) {
      _connectivityEventsPause = TimedPause(duration, _elapsed);
    }
  }

  bool get _ignoresConnectivityEvents =>
      _connectivityEventsPause?.isActive ?? false;

  void _cancelAutomaticReconnect() {
    _reconnectGeneration++;
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectIntent = null;
    _automaticReconnectLocation = null;
    _reconnectLoadsAccount = false;
    _automaticReconnectAttempts = 0;
    _connectivityCycleRestarts = 0;
  }

  /// The pause before the next automatic attempt, null when none follows.
  Duration? get _nextReconnectDelay =>
      _pacedReconnectDelay ?? _delayedReconnect;

  Duration? get _pacedReconnectDelay {
    if (_automaticReconnectAttempts < _reconnectDelays.length) {
      return Duration(seconds: _reconnectDelays[_automaticReconnectAttempts]);
    }
    final trafficHeld =
        _retainedProtectionProtocol != null &&
        (killSwitchEnabled || _retainedProtectionBlocksTraffic);
    return trafficHeld &&
            !_reconnectConfigurationMissing &&
            !_enrollmentIssueNeedsUser
        ? _slowReconnectDelay
        : null;
  }

  /// Stealth waits five minutes before it asks again for entries it was
  /// refused. A cycle is shorter: its attempts may all have failed without
  /// asking. One more follows that wait, a second later so as not to come just
  /// before its end.
  Duration? get _delayedReconnect {
    final wait =
        protocolPreference == VpnProtocolPreference.automatic ||
            _automaticReconnectIntent == VpnProtocol.stealth
        ? _stealthEntriesPause
        : Duration.zero;
    return wait > Duration.zero &&
            _automaticReconnectAttempts == _reconnectDelays.length &&
            !_enrollmentIssueNeedsUser
        ? wait + const Duration(seconds: 1)
        : null;
  }

  /// The card shown is a refusal that only the user's action can change:
  /// another attempt would get the same answer and clear the card meanwhile.
  bool get _enrollmentIssueNeedsUser => switch (deviceEnrollmentIssue?.kind) {
    null ||
    DeviceEnrollmentIssueKind.openVpnOperationPending ||
    DeviceEnrollmentIssueKind.openVpnSignerUnavailable ||
    DeviceEnrollmentIssueKind.nodeUnavailable ||
    DeviceEnrollmentIssueKind.serverFull ||
    DeviceEnrollmentIssueKind.capacityUnavailable ||
    DeviceEnrollmentIssueKind.rateLimited ||
    DeviceEnrollmentIssueKind.unknown => false,
    _ => true,
  };

  void _scheduleAutomaticReconnect({Duration? delay}) {
    final nextDelay = _nextReconnectDelay;
    if (_disposed ||
        _isInstallingUpdate ||
        _session.isSigningOut ||
        // After an explicit stop, only the user connects again.
        _userStoppedVpn ||
        // So does a PC removed from the account: an attempt would fail, or
        // add it again unasked.
        _removedFromAccount ||
        // An attempt would start the runtime that does not exist: the tunnel
        // monitor schedules it once a runtime answers.
        _automaticReconnectAwaitsRuntime ||
        runtimeOwnedByAnotherUser ||
        !automaticReconnectEnabled ||
        _automaticReconnectIntent == null ||
        nextDelay == null ||
        _automaticReconnectTimer != null) {
      return;
    }
    final generation = ++_reconnectGeneration;
    _automaticReconnectTimer = Timer(delay ?? nextDelay, () {
      if (generation == _reconnectGeneration) {
        unawaited(_reconnectAfterWindowsEvent());
      }
    });
  }

  /// Validates the saved account without login, native identity work, cached
  /// tunnel reconnection or a new location migration. Only confirmed
  /// authentication rejection may remove the saved credential.
  Future<void> retrySavedSessionVerification() {
    // The launch is checking it already: this would check nothing, and only
    // give up the connection at launch.
    if (!isInitialized) return Future<void>.value();
    return _asked(Asked.account, () {
      _cancelStartupAutoConnect();
      _cancelSavedSessionVerificationRetry();
      _sessions.retryNow();
      _api.invalidateBootstrapCache();
      return _recoverSavedSession(allowAutoConnect: false);
    });
  }

  Future<void> _handleWindowsEvent(WindowsConnectivityEvent event) async {
    if (event != WindowsConnectivityEvent.standbyEnded) {
      return _handleWindowsConnectivityEvent(event);
    }
    // Windows can announce one wake-up twice: only the last check goes on.
    final check = ++_standbyCheck;
    final answers = await _tunnelAnswersAfterStandby(check);
    if (_disposed || check != _standbyCheck) return;
    await _handleWindowsConnectivityEvent(
      answers
          ? WindowsConnectivityEvent.networkAvailable
          : WindowsConnectivityEvent.systemResumed,
    );
  }

  /// Whether modern standby left the tunnel as it was. It begins each time the
  /// screen turns off: restarting a tunnel that still works would cut it at
  /// every wake-up, while the engine takes minutes to notice that the server
  /// has forgotten the session. The replies to the applications that wake up,
  /// or the server's keepalive, show that it still works.
  Future<bool> _tunnelAnswersAfterStandby(int check) async {
    final protocol = activeProtocol;
    if (vpnStatus != VpnStatus.connected || protocol == null) return false;
    // It opens a new session by itself with the next packet.
    if (protocol == VpnProtocol.wireGuard) return true;
    final generation = _connectionStateMachine.generation;
    // First read after a second: packets that waited for the wake-up in the
    // PC's own queues prove nothing.
    TrafficStatistics? before;
    for (var second = 0; second < 15; second++) {
      await Future<void>.delayed(const Duration(seconds: 1));
      // Stopped or replaced meanwhile: there is nothing left to restart.
      if (_disposed ||
          check != _standbyCheck ||
          !_isCurrentConnectionGeneration(generation)) {
        return true;
      }
      final now = await trafficStatistics();
      if (now == null) continue;
      if (before != null && now.received > before.received) return true;
      before = now;
    }
    return false;
  }

  Future<void> _handleWindowsConnectivityEvent(
    WindowsConnectivityEvent event,
  ) async {
    _sessions.retryNow();
    if (_connectionCommand != null) {
      // The adapter being started fires these hints. A fresh API resolution
      // would queue behind that connect on the single privileged worker and
      // outlive its own timeout, so the refresh waits for the command.
      _bootstrapInvalidationDeferred = true;
    } else {
      _api.invalidateBootstrapCache();
    }
    unawaited(_resumeDiagnostics());
    if (_isInstallingUpdate) return;
    // Without a saved session, the startup assignment (before it) or the end
    // of initialization (after it) clears this flag again.
    if (!isInitialized && _canAutoConnectOnLaunch) {
      // Before initialization ends, this hint cannot let the saved session
      // be verified nor the launch connection start, and the startup request
      // it may have disturbed fails meanwhile. The launch connection is
      // deferred, not dropped: the verification retries resume it once the
      // session is confirmed (see [_resumeDeferredStartupAutoConnect]).
      _deferredStartupAutoConnect = true;
    }
    // The verification may have started, or used up its retries, without the
    // network: this hint gives it all of them again.
    _session.verificationRetries = 0;
    final catalogueRequests = _locationsRefreshEpoch;
    // After an explicit stop the saved session is still validated, but the
    // launch connection it could start is not.
    await _recoverSavedSession(allowAutoConnect: !_userStoppedVpn);
    // A recovered session has just requested the catalogue itself.
    if (event == WindowsConnectivityEvent.networkAvailable &&
        catalogueRequests == _locationsRefreshEpoch) {
      unawaited(_reloadMissingLocations(() => _mayReloadCatalogue));
    }
    if (!isConnectionBusy &&
        isInitialized &&
        profile != null &&
        !_ignoresConnectivityEvents) {
      _scheduleProfilePreparation();
    }
    if (_disposed || _session.isSigningOut || runtimeOwnedByAnotherUser) return;
    if (!automaticReconnectEnabled ||
        (!_hasSession &&
            (_automaticReconnectIntent == null ||
                _retainedProtectionProtocol == null))) {
      return;
    }
    if (_ignoresConnectivityEvents || _automaticReconnectInProgress) {
      _connectivityHintHeld = true;
      return;
    }
    if (vpnStatus == VpnStatus.connected && activeProtocol != null) {
      final protocol = activeProtocol!;
      if (event != WindowsConnectivityEvent.systemResumed) {
        // A connectivity hint (any interface change, the tunnel's own
        // adapter included) is no evidence against a running tunnel: only a
        // tunnel the runtime reports down is reconnected. An unanswered read
        // is left to the health monitor, which bounds that uncertainty.
        // Nor is the return of a person: the wake-up before it has already
        // scheduled or made its own reconnection.
        final generation = _connectionStateMachine.generation;
        final running = await _safe<bool>(_isTunnelStillConnected(protocol));
        if (!_isCurrentConnectionGeneration(generation) ||
            vpnStatus != VpnStatus.connected ||
            activeProtocol != protocol ||
            running != false) {
          return;
        }
      }
      _automaticReconnectIntent = protocol;
    }
    _restartReconnectCycle(event);
  }

  /// Whether a hint may ask for a catalogue still missing. Nothing is sent
  /// into a retained or unknown protection.
  bool get _mayReloadCatalogue =>
      !_disposed &&
      isInitialized &&
      !isLoadingLocations &&
      !_session.recoveryInProgress &&
      !_session.signInInProgress &&
      !_session.isSigningOut &&
      !isConnectionBusy &&
      !_runtimeVerificationPending &&
      !_disconnectUnconfirmed &&
      (!requiresExplicitDisconnect || vpnStatus == VpnStatus.connected) &&
      !runtimeOwnedByAnotherUser;

  /// Starts the attempts again from the first one, now that Windows reports a
  /// change. The hints that the network is back are rationed in an episode.
  void _restartReconnectCycle(WindowsConnectivityEvent event) {
    if (_automaticReconnectIntent == null ||
        _automaticReconnectInProgress ||
        isConnectionBusy ||
        // Nothing is attempted while no runtime exists or while a server
        // change is to connect: the hint must not use up the restarts of the
        // cycle that follows.
        _migrationReconnects ||
        _automaticReconnectAwaitsRuntime) {
      return;
    }
    if (event != WindowsConnectivityEvent.networkAvailable) {
      _connectivityCycleRestarts = 0;
    } else if (_automaticReconnectTimer != null &&
        identical(_connectivityRestart, _automaticReconnectTimer)) {
      return;
    } else if (_connectivityCycleRestarts >= _connectivityCycleRestartLimit) {
      // The cycle already restarted that many times in this episode: the
      // attempts left in it still run, then the slow ones if a kill switch
      // blocks the network.
      return;
    } else {
      _connectivityCycleRestarts++;
    }
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectAttempts = 0;
    final delay = event == WindowsConnectivityEvent.networkAvailable
        ? const Duration(seconds: 3)
        : const Duration(seconds: 2);
    _scheduleAutomaticReconnect(delay: delay);
    if (event == WindowsConnectivityEvent.networkAvailable) {
      _connectivityRestart = _automaticReconnectTimer;
    }
  }

  /// Starts the attempts that are over again, within the limit of the hints.
  void _followHeldConnectivityHint() {
    if (!_connectivityHintHeld) return;
    _connectivityHintHeld = false;
    if (_pacedReconnectDelay == null &&
        _connectivityCycleRestarts < _connectivityCycleRestartLimit) {
      _connectivityCycleRestarts++;
      _automaticReconnectAttempts = 0;
    }
  }

  Future<void> _reconnectAfterWindowsEvent() async {
    _automaticReconnectTimer = null;
    final protocol = _automaticReconnectIntent;
    if (!automaticReconnectEnabled ||
        protocol == null ||
        (!_hasSession && _retainedProtectionProtocol == null) ||
        // Before the account is verified, the server may not be known: the
        // service resumes its own, or the attempt loads the account first.
        (profile != null &&
            selectedLocation == null &&
            _knownTunnelLocationIds[protocol] == null &&
            _retainedProtectionProtocol == null) ||
        _automaticReconnectInProgress ||
        // Whatever armed this timer, nothing reconnects after an explicit
        // stop, or once the account is known to have removed this PC.
        _userStoppedVpn ||
        _removedFromAccount ||
        // No runtime process exists: the attempt would start one. The
        // intent is kept, and the tunnel monitor schedules the attempt
        // again once a runtime answers.
        _automaticReconnectAwaitsRuntime) {
      return;
    }
    if (isConnectionBusy) {
      _scheduleAutomaticReconnect(delay: const Duration(seconds: 1));
      return;
    }
    if (_migrationReconnects) {
      // Nothing to attempt until the server change ends. Looking again later,
      // rather than at each of its ends, never loses the recovery.
      _scheduleAutomaticReconnect();
      return;
    }
    _automaticReconnectAttempts++;
    await _reconnectAutomatically(protocol);
  }

  Future<void> _reconnectAutomatically(VpnProtocol protocol) =>
      _runConnectionCommand(
        (operationId) =>
            _performAutomaticReconnect(operationId, protocol: protocol),
        initialState: VpnStatus.preparing,
      );

  /// Without the automatic reconnection, only the launch connection makes an
  /// automatic attempt.
  String get _reconnectFailedWhileBlockedMessage => automaticReconnectEnabled
      ? 'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.'
      : 'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.';

  /// Whether the user chose another server than the one a reconnection of
  /// [protocol] would go back to from its cache, without asking the API.
  bool _cachedLocationReplaced(VpnProtocol protocol) {
    final chosen = _chosenLocationId;
    final prepared =
        protocol == VpnProtocol.stealth ||
            protocolPreference == VpnProtocolPreference.automatic
        ? _stealth.cache?.location.id
        : null;
    return chosen != null && chosen != (prepared ?? _cachedLocationId);
  }

  /// The server chosen instead of the cached one is full or gone: every
  /// attempt would get the same answer until the user chooses another one.
  bool _chosenLocationUnavailable(VpnProtocol protocol) =>
      _cachedLocationReplaced(protocol) &&
      (_locationSelectionUnavailable ||
          deviceEnrollmentIssue?.kind == DeviceEnrollmentIssueKind.serverFull);

  /// The server a reconnection of [protocol] goes back to from the cache of
  /// the service. A window opened over a running tunnel only knows the server
  /// of the last confirmed one.
  String? _resumableLocationId(VpnProtocol protocol) =>
      _knownTunnelLocationIds[protocol] ??
      (_knownTunnelLocationIds.isEmpty ? _cachedLocationId : null);

  /// Before a native connection. If it fails ambiguously, its cache may
  /// already contain the new destination. Only a confirmed success can attest
  /// it again.
  void _forgetTunnelLocation(VpnProtocol protocol) {
    _knownTunnelLocationIds.remove(protocol);
    if (_cachedLocationId != _requestedLocation?.id) _doubtCachedLocation();
  }

  void _doubtCachedLocation() {
    _cachedLocationId = '';
    _preferences.doubtLastServer();
  }

  /// Every choice of a server is saved here.
  Future<void> _saveSelectedLocation(String locationId) async {
    await _preferences.saveLastServer(locationId);
    await _store.saveSelectedLocation(locationId);
    _preferences.markRead(ShownSetting.selectedLocation);
  }

  /// A window opened again under the kill switch knows the chosen server by
  /// its identifier only. Preparing the same protection again lets this window
  /// alone reach the API, for the account and the catalogue. Returns false
  /// when the preparation failed, which settles the state itself.
  Future<bool> _loadChosenLocation(
    VpnProtocol protocol, {
    required int operationId,
  }) async {
    if (_retainedProtectionProtocol != null &&
        !await _prepareConnectionThroughApi(
          protocol,
          operationId: operationId,
        )) {
      return false;
    }
    if (profile == null) {
      await _loadAccountForConnection(operationId);
    } else {
      await _readFor(operationId, refreshLocations(_chosenLocationId));
    }
    return _acceptConnectionOperation(operationId);
  }

  Future<void> _performAutomaticReconnect(
    int operationId, {
    required VpnProtocol protocol,
  }) async {
    _automaticReconnectInProgress = true;
    _reconnectConfigurationMissing = false;
    _connectivityHintHeld = false;
    _refusalReason = null;
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    vpnProtocol = protocol;
    deviceEnrollmentIssue = null;
    errorMessage = null;
    notifyListeners();
    try {
      final protectionBefore = await _networkProtectionOwner();
      if (!_acceptConnectionOperation(operationId)) return;
      if (runtimeOwnedByAnotherUser) {
        _leaveVpnToAnotherUser();
        if (!await _restoreRetainedNetworkProtection(
          operationId: operationId,
        )) {
          _markNativeDisconnected(operationId: operationId);
        }
        return;
      }
      if (protectionBefore != null) {
        _retainedProtectionProtocol = protectionBefore;
      } else if (activeProtocol == protocol &&
          _lostItsKillSwitch(protocol.nativeOwner)) {
        // Windows woke up: nothing had seen that the tunnel was gone.
        _leaveVpnReleased();
        return;
      }
      if (_automaticReconnectAwaitsRuntime) {
        // The runtime stopped since this attempt was scheduled. Preparing
        // the protection would start one: the retained state is shown
        // again and the attempt waits for the tunnel monitor.
        await _leaveReconnectToRuntime(operationId);
        return;
      }
      final plan = _planReconnect(protocol);
      if (plan.replaced &&
          !_locationSelectionUnavailable &&
          !_chosenLocationReady(plan.forced) &&
          !await _loadChosenLocation(protocol, operationId: operationId)) {
        return;
      }
      // Going back to the cached server would leave by the one the user moved
      // away from: the retained state is settled below instead.
      if ((!plan.replaced || _chosenLocationReady(plan.forced)) &&
          !await _followReconnectPlan(
            operationId,
            protocol,
            plan,
            protectionBefore: protectionBefore,
          )) {
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.connected &&
          (activeProtocol == protocol || plan.automatic)) {
        _automaticReconnectIntent = null;
        errorMessage = null;
        // A window reopened under a retained lock could not validate its saved
        // session yet. Once native resume succeeds, API access is safe again.
        if (profile == null && isInitialized) {
          await _loadAccountAfterResume(operationId);
        }
      } else if (_connectCancelled(operationId)) {
        // The full connect this attempt fell back to was cancelled at the
        // user's request and already settled calmly by
        // [_settleCancelledConnect]: no failure notice, no further attempt.
        _cancelAutomaticReconnect();
      } else if (_migrationReconnects) {
        // This attempt did not fail: it started a server change, or joined
        // one, whose own notice stays. A new cycle follows if that fails.
        _automaticReconnectAttempts = 0;
      } else {
        await _settleFailedReconnect(operationId, protocol);
      }
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (error is PlatformException && error.code == connectionCancelledCode) {
        // Cancelled at the user's request: no further automatic attempt.
        await _settleCancelledConnect(
          operationId,
          area: protocol.diagnosticArea,
          error: error,
        );
        return;
      }
      if (protocol == VpnProtocol.openVpn && error is PlatformException) {
        _rememberOpenVpnCertificateRefusal(error.code);
      }
      await _readAndShowNativeState(protocol, operationId: operationId);
      if (!_acceptConnectionOperation(operationId)) return;
      _showReconnectError(operationId, protocol, error);
    } finally {
      _automaticReconnectInProgress = false;
      if (vpnStatus != VpnStatus.connected) {
        _connectivityEventsPause = null;
        _followHeldConnectivityHint();
        _scheduleAutomaticReconnect();
      } else {
        _automaticReconnectAttempts = 0;
      }
      if (!_disposed) notifyListeners();
    }
  }

  /// Chosen before any wait: what [protocol] can resume, and what cannot come
  /// back that way.
  _ReconnectPlan _planReconnect(VpnProtocol protocol) {
    // The service resumes the server it last connected to: any other one,
    // chosen since or asked for by a Connect that failed, needs a full
    // connection. So does a configuration renewed since.
    final replaced = _cachedLocationReplaced(protocol);
    final requested = _automaticReconnectLocation;
    final otherServer =
        replaced ||
        _serviceCacheOutdated ||
        (requested != null && _resumableLocationId(protocol) != requested.id);
    final automatic =
        protocolPreference == VpnProtocolPreference.automatic &&
        (_stealth.cache != null ||
            protocol == VpnProtocol.openVpn ||
            otherServer);
    return (
      requested: requested,
      replaced: replaced,
      otherServer: otherServer,
      automatic: automatic,
      forced: automatic ? null : protocol,
    );
  }

  /// The chosen server, once the catalogue has given it.
  Location? get _loadedChosenLocation =>
      selectedLocation?.id == _chosenLocationId ? selectedLocation : null;

  /// Whether a connection can go to the chosen server. A saved activation needs
  /// neither the account nor the API.
  bool _chosenLocationReady(VpnProtocol? forced) =>
      _loadedChosenLocation != null &&
      (profile != null ||
          _offlineActivation(_loadedChosenLocation, forced: forced) != null);

  /// Shows the retained state again, for an attempt that waits for a runtime.
  Future<void> _leaveReconnectToRuntime(int operationId) async {
    if (!await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: _interruptedWhileBlockedMessage,
        ) &&
        vpnStatus == VpnStatus.preparing) {
      // Nothing is retained any more: the attempt must still end in a
      // state the next command can begin from.
      if (_transitionConnection(operationId, VpnStatus.error)) {
        if (!requiresExplicitDisconnect) _forgetActiveTunnel();
        errorMessage ??= _reconnectUnfinishedMessage;
      }
    }
  }

  /// Connects again by a full connection, or through the service when it can
  /// resume. Returns false once the outcome is settled.
  Future<bool> _followReconnectPlan(
    int operationId,
    VpnProtocol protocol,
    _ReconnectPlan plan, {
    required VpnProtocol? protectionBefore,
  }) async {
    if (protocol == VpnProtocol.stealth || plan.automatic || plan.otherServer) {
      // Never replay the broker's ordinary WireGuard or AmneziaWG cache.
      _connectionTargetLocation = plan.replaced
          ? _loadedChosenLocation
          : plan.requested ?? _stealth.cache?.location ?? selectedLocation;
      await _startAutomaticConnection(operationId, forcedProtocol: plan.forced);
      return true;
    }
    if (protocol == VpnProtocol.openVpn && _openVpnRenewalDueForReconnect) {
      // The broker would replay its cached certificate without any date
      // check: one due for renewal is renewed through the control plane
      // first. Like [retryConnection], this never disconnects first: the
      // native prepare rebuilds a retained kill switch candidate-first, so
      // traffic stays blocked until the new tunnel is up.
      await _startDeviceConnection(
        identityWasReset: false,
        forcedProtocol: VpnProtocol.openVpn,
        operationId: operationId,
      );
      return true;
    }
    if (protocol == VpnProtocol.amneziaWg && splitTunnel.enabled) {
      // Turned on since the connection: refused as a connection would be,
      // before anything is prepared. Resumed, the tunnel would carry what
      // the setting leaves out.
      errorMessage = _amneziaWgSplitTunnelMessage;
      if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _amneziaWgSplitTunnelMessage,
      )) {
        _transitionConnection(operationId, VpnStatus.error);
      }
      return false;
    }
    return _resumeThroughService(
      operationId,
      protocol,
      requested: plan.requested,
      protectionBefore: protectionBefore,
    );
  }

  /// Native resume can repair a protected tunnel even while WFP prevents this
  /// GUI from contacting the API. No tunnel material enters Dart. Returns
  /// false once the outcome is settled.
  Future<bool> _resumeThroughService(
    int operationId,
    VpnProtocol protocol, {
    required Location? requested,
    required VpnProtocol? protectionBefore,
  }) async {
    if (!await _prepareConnectionNetworkProtection(
      protocol,
      operationId: operationId,
    )) {
      return false;
    }
    if (!_transitionConnection(operationId, VpnStatus.connecting)) return false;
    // Null once the saved copy of what the service resumed was read again.
    bool? restored;
    try {
      restored = protocol.nativeOwner == VpnProtocol.wireGuard
          ? await _watchHandshake(
              _wireguard.reconnect(),
              amneziaWg: protocol == VpnProtocol.amneziaWg,
            )
          : await _openVpn.reconnect();
    } on PlatformException catch (error) {
      if (!await _renewUnansweredResume(
        error,
        protocol,
        operationId,
        requested: requested,
      )) {
        rethrow;
      }
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    // The caller settles the outcome, as after a full connection.
    if (restored == null) return true;
    if (restored) {
      if (!_markNativeConnected(
        protocol,
        operationId: operationId,
        cached: true,
      )) {
        return false;
      }
      _resumedKillSwitch = killSwitchEnabled;
      if (protocol != VpnProtocol.amneziaWg) {
        _noteUnroutedSplitTunnelRanges(protocol);
      }
      return true;
    }
    return await _resumeSavedActivation(protocol, operationId) ||
        await _replaceMissingConfiguration(
          operationId,
          protocol,
          requested: requested,
          protectionBefore: protectionBefore,
        );
  }

  /// The tunnel is back: loads the account that this window has not yet.
  Future<void> _loadAccountAfterResume(int operationId) async {
    final token = await _safe(_store.token());
    if (!_acceptConnectionOperation(operationId)) return;
    if (token != null) {
      final savedLocation = await _safe(_store.selectedLocation());
      if (!_acceptConnectionOperation(operationId)) return;
      await _readFor(
        operationId,
        Future.wait([refreshLocations(savedLocation), _loadProfile(token)]),
      );
      if (!_acceptConnectionOperation(operationId)) return;
      if (profile != null) {
        await _readFor(operationId, _loadAccountDevices(operationId));
      }
      // Native cache restoration does not attest a server destination.
    }
  }

  /// Shows why an attempt ended without a connection, over the protection that
  /// remains, and gives up the next ones when they would get the same answer.
  Future<void> _settleFailedReconnect(
    int operationId,
    VpnProtocol protocol,
  ) async {
    final cause = _blockedFailureMessage;
    // Its card, or this notice, asks for another server.
    final chosenUnavailable = _chosenLocationUnavailable(protocol);
    if (chosenUnavailable) errorMessage = _removedLocationMessage;
    final noLocation =
        _locationSelectionUnavailable && cause == _chooseLocationMessage;
    // What the connection lacks. Said by the next attempts too: a general
    // failure would hide it, and what the user can do about it.
    final refused =
        profile != null &&
        cause != null &&
        (cause == _refusalReason || cause == _stealthUnavailableMessage);
    final existingTunnelConnected =
        await _safe<bool>(_isTunnelStillConnected(protocol)) ?? false;
    if (existingTunnelConnected &&
        _markNativeConnected(
          protocol,
          operationId: operationId,
          cached: true,
        )) {
      _automaticReconnectIntent = null;
    } else if (!await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: chosenUnavailable
          ? _removedLocationMessage
          : refused || asksForUserAction(cause)
          ? cause!
          : _reconnectFailedWhileBlockedMessage,
    )) {
      if (!_acceptConnectionOperation(operationId)) return;
      // With no retained protection, the attempt must still end in a
      // state the next command can begin from.
      if (vpnStatus == VpnStatus.preparing ||
          vpnStatus == VpnStatus.connecting) {
        _transitionConnection(operationId, VpnStatus.error);
      }
      // With no Disconnect offered any more, the lost tunnel would refuse a
      // sign-in. Until then, the health check needs it to settle its state.
      if (!requiresExplicitDisconnect) _forgetActiveTunnel();
      if (deviceEnrollmentIssue?.kind !=
          DeviceEnrollmentIssueKind.deviceRemoved) {
        errorMessage ??= _reconnectUnfinishedMessage;
      }
    }
    // Every request would get the same answer: only the card's action
    // replaces a revoked profile, an identity that is revoked or cannot
    // be read, or adds a removed PC back, and only the user chooses
    // another server. Nor does the VPN of another account come back here.
    if (chosenUnavailable ||
        noLocation ||
        _onlyCardHelps ||
        runtimeOwnedByAnotherUser ||
        errorMessage == _otherSessionMessage) {
      _cancelAutomaticReconnect();
    }
  }

  /// Whether nothing but the action of the card shown can bring the VPN back.
  bool get _onlyCardHelps => switch (deviceEnrollmentIssue?.kind) {
    DeviceEnrollmentIssueKind.openVpnProfileRevoked ||
    DeviceEnrollmentIssueKind.openVpnIdentityUnreadable ||
    DeviceEnrollmentIssueKind.deviceIdentityRevoked ||
    DeviceEnrollmentIssueKind.deviceRemoved => true,
    _ => false,
  };

  /// Shows [error], which ended an attempt, over the state just read again.
  void _showReconnectError(
    int operationId,
    VpnProtocol protocol,
    Object error,
  ) {
    if (runtimeOwnedByAnotherUser) {
      _cancelAutomaticReconnect();
      errorMessage = _otherSessionMessage;
      return;
    }
    if (vpnStatus == VpnStatus.connected) {
      _automaticReconnectIntent = null;
      errorMessage = null;
    } else if (error is PlatformException &&
        (error.code == 'wireguard_ipv4_unavailable' ||
            splitTunnelResolverErrorCodes.contains(error.code))) {
      if (vpnStatus != VpnStatus.blocked) {
        _transitionConnection(operationId, VpnStatus.error);
      }
      errorMessage = _wireGuardPlatformErrorMessage(error.code);
    } else {
      final blocked = vpnStatus == VpnStatus.blocked;
      if (!blocked) _transitionConnection(operationId, VpnStatus.error);
      final cause = switch (error) {
        PlatformException() when protocol == VpnProtocol.openVpn =>
          _openVpnPlatformErrorMessage(error.code, error.details),
        PlatformException() when protocol == VpnProtocol.amneziaWg =>
          _amneziaWgFailureMessage(error),
        PlatformException() => _wireGuardPlatformErrorMessage(
          error.code,
          error.details,
        ),
        _ => null,
      };
      errorMessage = asksForUserAction(cause)
          ? cause
          : _disconnectUnconfirmed
          // The service answered nothing: only a stop is offered.
          ? _unknownProtectionMessage
          : _locationSelectionUnavailable && selectedLocation == null
          // Only the former server could be tried: the way out is another.
          ? _removedLocationMessage
          : blocked
          ? _reconnectFailedWhileBlockedMessage
          : _reconnectUnfinishedMessage;
    }
  }

  /// The service has nothing to resume: a full connection replaces what it
  /// lost, under the protection still in place. Returns false once the outcome
  /// is settled.
  Future<bool> _replaceMissingConfiguration(
    int operationId,
    VpnProtocol protocol, {
    required Location? requested,
    required VpnProtocol? protectionBefore,
  }) async {
    final protectionNow = await _networkProtectionOwner();
    if (!_acceptConnectionOperation(operationId)) return false;
    final ipv4OnlyPrepared = _ipv4OnlyPrepared(protocol, protectionNow);
    final owner = protectionNow ?? protectionBefore;
    if (!ipv4OnlyPrepared && owner != null) {
      return _replaceUnderProtection(
        operationId,
        protocol,
        requested: requested,
        owner: owner,
        confirmed:
            _nativeProtectionStates[protectionNow?.nativeOwner]?.active ??
            false,
      );
    }
    // A verified IPv4-only preparation can remain in place while the
    // control plane supplies a replacement for the missing cache.
    if (!ipv4OnlyPrepared) {
      final protectionStates = await Future.wait([
        _safe<bool>(_wireguard.isNetworkProtectionActive()),
        _safe<bool>(_openVpn.isNetworkProtectionActive()),
      ]);
      if (!_acceptConnectionOperation(operationId)) return false;
      if (protectionStates.any((active) => active != false)) {
        _disconnectUnconfirmed = true;
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _unknownProtectionMessage;
        return false;
      }
    }
    _transitionConnection(operationId, VpnStatus.disconnected);
    _transitionConnection(operationId, VpnStatus.preparing);
    await _startAutomaticConnection(operationId, forcedProtocol: protocol);
    return true;
  }

  /// Whether the protection of [owner] is only the verified IPv4-only
  /// preparation made for [protocol].
  bool _ipv4OnlyPrepared(VpnProtocol protocol, VpnProtocol? owner) {
    final status = _nativeProtectionStates[owner?.nativeOwner];
    return ipv4OnlyEnabled &&
        !killSwitchEnabled &&
        owner?.nativeOwner == protocol.nativeOwner &&
        status != null &&
        status.active &&
        !status.killSwitch &&
        !status.runtimeAbsent &&
        status.phase == 'prepared';
  }

  /// [confirmed] tells that the runtime reports the protection of [owner]
  /// active. Returns false once the outcome is settled.
  Future<bool> _replaceUnderProtection(
    int operationId,
    VpnProtocol protocol, {
    required Location? requested,
    required VpnProtocol owner,
    required bool confirmed,
  }) async {
    if (confirmed && profile == null && _reconnectLoadsAccount) {
      await _loadAccountForConnection(operationId);
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    _retainedProtectionProtocol = owner;
    _transitionConnection(
      operationId,
      _retainedProtectionBlocksTraffic ? VpnStatus.blocked : VpnStatus.error,
    );
    _forgetActiveTunnel();
    if (profile == null || !confirmed) {
      // Advise no Disconnect, which would let traffic out in clear:
      // [retryConnection] connects under the same protection.
      _reconnectConfigurationMissing =
          profile == null && !_reconnectLoadsAccount;
      errorMessage = _retainedProtectionBlocksTraffic
          ? _reconnectFailedWhileBlockedMessage
          : _partialProtectionMessage;
      return false;
    }
    // The cleanup of an abandoned update, like a restart, leaves the
    // service nothing to resume. With the account loaded, the control
    // plane replaces it, under the same confirmed protection.
    _transitionConnection(operationId, VpnStatus.preparing);
    if (selectedLocation == null) {
      await _readFor(operationId, refreshLocations(_chosenLocationId));
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    _connectionTargetLocation = requested ?? selectedLocation;
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: protocol,
      operationId: operationId,
    );
    return true;
  }

  /// The full connection of an automatic attempt. With neither the account
  /// nor a saved activation, the saved session is verified first; when that
  /// fails too, the attempt just fails, without asking to sign in. While a
  /// kill switch blocks traffic, only a retry asked for by the user does so,
  /// the launch connection, or an attempt that goes to a newly chosen server.
  Future<void> _startAutomaticConnection(
    int operationId, {
    required VpnProtocol? forcedProtocol,
  }) async {
    if (profile == null &&
        savedSessionVerificationPending &&
        _mayVerifyAccountToConnect &&
        _offlineActivation(_requestedLocation, forced: forcedProtocol) ==
            null) {
      final target = _connectionTargetLocation;
      if (!await (_retainedProtectionHoldsApi
          ? _loadAccountUnderProtection(operationId)
          : _loadAccountForConnection(operationId))) {
        return;
      }
      _connectionTargetLocation = target ?? selectedLocation;
    }
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: forcedProtocol,
      operationId: operationId,
    );
  }

  /// The service keeps its resume configuration in memory only, and has none
  /// after a restart. While a kill switch blocks traffic, the activation
  /// saved on this PC then brings the same tunnel back, without the API and
  /// without releasing the protection. False when nothing can be resumed.
  Future<bool> _resumeSavedActivation(
    VpnProtocol protocol,
    int operationId,
  ) async {
    final location = _stealth.cache?.location;
    if (_offlineActivation(location, forced: protocol) == null) return false;
    final owner = await _networkProtectionOwner();
    if (!_acceptConnectionOperation(operationId)) return true;
    if (owner == null) return false;
    _retainedProtectionProtocol = owner;
    if (!_retainedProtectionBlocksTraffic) return false;
    _connectionTargetLocation = location;
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: protocol,
      operationId: operationId,
    );
    return true;
  }

  Future<bool> signIn({required String email, required String password}) =>
      _performSignIn(() => _api.login(email: email, password: password));

  /// The last sign-in was accepted, but this PC's VPN identity is lost.
  bool get canSignInWithNewIdentity => _session.awaitingIdentity != null;

  /// Finishes that sign-in with a new VPN identity for this PC.
  Future<bool> signInWithNewIdentity() async {
    final session = _session.awaitingIdentity;
    if (session == null) return false;
    return _performSignIn(() async => session, replaceIdentity: true);
  }

  /// The person left the sign-in without replacing the identity.
  void abandonSignInWithNewIdentity() {
    final session = _session.awaitingIdentity;
    _session.awaitingIdentity = null;
    if (session != null) _endUnusedSession(session);
  }

  Future<bool> signInWithBrowser() async {
    if (_session.signInInProgress ||
        browserSignInBusy ||
        _session.isSigningOut ||
        _session.isExpiring ||
        _disposed) {
      return false;
    }
    browserSignInErrorMessage = null;
    final cancellation = Completer<void>();
    _browserCancellation = cancellation;
    var succeeded = false;
    try {
      succeeded = await _performSignIn(
        () => _authenticateWithBrowser(cancellation),
        browser: true,
      );
      if (!succeeded && !cancellation.isCompleted && !_disposed) {
        browserSignInErrorMessage = errorMessage;
      }
      return succeeded;
    } finally {
      if (identical(_browserCancellation, cancellation)) {
        if (!cancellation.isCompleted) cancellation.complete();
        _browserCancellation = null;
        final attempt = _browserAuthAttempt;
        _browserAuthAttempt = null;
        _browserAuthorizationUri = null;
        if (attempt != null) await attempt.dispose();
        browserSignInStatus = BrowserSignInStatus.idle;
        if (!_disposed) notifyListeners();
      }
    }
  }

  Future<bool> reopenBrowserSignIn() async {
    final url = _browserAuthorizationUri;
    final cancellation = _browserCancellation;
    if (url == null ||
        cancellation == null ||
        cancellation.isCompleted ||
        browserSignInStatus != BrowserSignInStatus.waitingForBrowser) {
      return false;
    }
    bool current() =>
        !_disposed &&
        identical(_browserCancellation, cancellation) &&
        !cancellation.isCompleted &&
        browserSignInStatus == BrowserSignInStatus.waitingForBrowser;
    try {
      final opened = await _browserWork(
        _browserLauncher(url).timeout(const Duration(seconds: 10)),
        cancellation,
      );
      if (!opened) throw BrowserAuthException.launchFailed;
      if (!current()) return false;
      browserSignInErrorMessage = null;
      notifyListeners();
      return opened;
    } catch (_) {
      if (current()) {
        browserSignInErrorMessage = _browserSignInFailureMessage(
          'browser_auth_launch_failed',
        );
        _traceControllerPhase(
          'account',
          'browser_auth_open',
          'failed',
          code: 'browser_auth_launch_failed',
        );
        notifyListeners();
      }
      return false;
    }
  }

  void cancelBrowserSignIn() {
    final cancellation = _browserCancellation;
    if (cancellation == null || cancellation.isCompleted) return;
    cancellation.complete();
    _session.signInGeneration++;
    final attempt = _browserAuthAttempt;
    if (attempt != null) unawaited(attempt.cancel());
    browserSignInErrorMessage = null;
    errorMessage = null;
    _traceControllerPhase('account', 'account_authentication', 'cancelled');
    if (!_disposed) notifyListeners();
  }

  static String _browserSignInFailureMessage(String code) => switch (code) {
    'browser_auth_timeout' => 'La demande de connexion a expiré. Ouvrez à nouveau le navigateur depuis FuzeVPN.',
    'browser_auth_denied' => 'La connexion a été annulée dans le navigateur.',
    'browser_auth_launch_failed' => 'Le navigateur n’a pas pu être ouvert. Vérifiez votre navigateur par défaut puis réessayez.',
    'browser_auth_callback_unavailable' => 'FuzeVPN ne peut pas recevoir la connexion du navigateur sur cet appareil. Réessayez ou utilisez votre adresse e-mail et votre mot de passe.',
    _ => 'La réponse de connexion du navigateur est invalide. Recommencez depuis FuzeVPN.',
  };

  static const _disconnectBeforeSignInMessage =
      'Déconnectez le VPN avant de vous connecter à votre compte.';

  /// Native code of an identity change refused because a tunnel or a
  /// protection of the current identity is still active.
  static const _tunnelActiveCode = 'tunnel_active';

  /// A sign-in may replace the local identity, which stops a tunnel and
  /// releases its protection natively. It waits for no tunnel, no retained
  /// or unconfirmed protection and no VPN command or stop to remain.
  bool get _signInBlockedByVpn =>
      requiresExplicitDisconnect ||
      activeProtocol != null ||
      _connectionCommand != null ||
      _stopRequest != null ||
      _runtimeVerificationInProgress ||
      _isRevokingCurrentDevice ||
      _isInstallingUpdate;

  /// Another Windows account left its VPN runtime (and possibly a persistent
  /// kill switch) engaged: an administrator of this PC releases it. The
  /// service asks for administrator credentials itself; the native state is
  /// read again once it reports the release.
  Future<RuntimeReleaseStatus> releaseRuntimeAsAdministrator({
    RuntimeReleaseBridge bridge = const RuntimeReleaseBridge(),
  }) async {
    if (_disposed || !runtimeOwnedByAnotherUser) {
      return RuntimeReleaseStatus.failed;
    }
    final outcome = await _inWindowsDialog(
      bridge.releaseRuntimeAsAdministrator,
    );
    // The service writes its own lines in the profile of the administrator,
    // which this account may not be.
    unawaited(
      DiagnosticLog.record(
        area: 'runtime_state',
        event: switch (outcome.status) {
          RuntimeReleaseStatus.released => 'completed',
          RuntimeReleaseStatus.cancelled => 'cancelled',
          RuntimeReleaseStatus.refused => 'rejected',
          RuntimeReleaseStatus.unsupported => 'skipped',
          RuntimeReleaseStatus.failed => 'failed',
        },
        stage: 'administrator_release',
        code: 'runtime_owned_by_another_user',
        windowsError: outcome.windowsError,
      ),
    );
    if (outcome.status == RuntimeReleaseStatus.released &&
        !_disposed &&
        _connectionCommand == null &&
        _stopRequest == null) {
      await _safe<void>(
        _loadTunnelState(
          observationOnly: true,
          expectedGeneration: _connectionStateMachine.generation,
        ),
      );
      if (!_disposed) {
        if (!runtimeOwnedByAnotherUser &&
            errorMessage == _otherSessionMessage) {
          errorMessage = null;
        }
        notifyListeners();
      }
    }
    return outcome.status;
  }

  static String _signInFailureMessage({
    required bool credentialsAccepted,
    required bool profileLoaded,
    required bool networkFailure,
  }) {
    if (profileLoaded) {
      return 'Impossible de finaliser la connexion à ce compte. Réessayez.';
    }
    if (credentialsAccepted) {
      return 'Votre connexion a été acceptée, mais les informations du compte ne peuvent pas être chargées pour le moment. Réessayez plus tard.';
    }
    return networkFailure
        ? 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.'
        : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.';
  }

  /// The explicit Disconnect: the only path that releases the protections.
  /// With [confirmIdle] (after a cancelled command, or from an unknown
  /// runtime state), the disconnected state is published only once native
  /// reads show both tunnels and both protections absent; otherwise the
  /// native truth is restored, as after any failed disconnect.
  ///
  /// It leaves an OpenVPN renewal as it stands: the marker and its CSR
  /// fingerprint, the known certificate date and any server refusal are
  /// kept, so the next connection replays the same pending CSR or renews as
  /// needed.
  Future<void> _explicitDisconnect(
    int operationId, {
    bool confirmIdle = false,
  }) async {
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    // Nothing connects on its own after this for the rest of the session.
    _userStoppedVpn = true;
    // Releasing a prepared kill switch is an explicit cancellation of any
    // delayed OpenVPN reconnect. The remote migration may keep progressing,
    // but it must not silently re-arm the tunnel afterwards.
    _migration.reconnectProtocol = null;
    try {
      await _disconnectActiveTunnel();
      if (confirmIdle) {
        // A command cancelled mid-flight may have left a tunnel or a policy
        // this window never recorded: an acknowledged disconnect is not
        // proof enough.
        final states = await Future.wait([
          _safe<bool>(_wireguard.isConnected()),
          _safe<bool>(_openVpn.isConnected()),
          _nativeProtectionActive(VpnProtocol.wireGuard),
          _nativeProtectionActive(VpnProtocol.openVpn),
        ]);
        if (!states.every((value) => value == false)) {
          throw PlatformException(code: 'vpn_cleanup_unconfirmed');
        }
      }
      _markNativeDisconnected(operationId: operationId);
    } catch (error) {
      await _readAndShowNativeState(
        activeProtocol ?? _retainedProtectionProtocol,
        operationId: operationId,
      );
      // Another try alone would not help for these.
      if (error is PlatformException &&
          (error.code == 'openvpn_cleanup_failed' ||
              error.code == 'runtime_owned_by_another_user' ||
              portableRefusalCodes.contains(error.code) ||
              isNetworkShareRefusal(error.code)) &&
          _acceptConnectionOperation(operationId) &&
          requiresExplicitDisconnect &&
          !runtimeOwnedByAnotherUser) {
        errorMessage = _openVpnPlatformErrorMessage(error.code);
      }
    }
    if (_disposed || !_acceptConnectionOperation(operationId)) return;
    notifyListeners();
  }

  /// Stops the VPN on the user's request, from the window, the
  /// notification-area menu or the Quit dialog: a running connection,
  /// reconnection or renewal is cancelled, then both tunnels are stopped and
  /// the protections released, exactly as Disconnect does.
  ///
  /// Nothing aborts a native call or a request already in flight: the
  /// cancelled command ends at its next checkpoint, when that one call
  /// returns, and the disconnect is sent only then, so that it runs after a
  /// connection that completed late. A request that only reads is not waited
  /// for (see [_readWhile]). The state is `disconnecting` meanwhile.
  /// After a cancellation, or from an unknown runtime state, the
  /// disconnected state is shown only once native reads confirm it; a
  /// failure leaves the native truth and the protections in place.
  ///
  /// Requests are single-flight. A command that already only disconnects is
  /// joined. Nothing happens during an update installation, a sign-out or
  /// the revocation of this device, which stop the VPN themselves, nor
  /// while another Windows session owns the runtime.
  Future<void> disconnectVpn() {
    if (_disposed ||
        _session.isSigningOut ||
        _isInstallingUpdate ||
        _isRevokingCurrentDevice ||
        runtimeOwnedByAnotherUser) {
      return Future<void>.value();
    }
    final stopping = _stopRequest;
    if (stopping != null) return stopping;
    final running = _connectionCommand;
    final cancelRunning = running != null && _connectionCommandCancellable;
    if (running != null && !cancelRunning) return running;
    final cancelsPlanned =
        canCancelPlannedConnection || canCancelAutomaticConnection;
    if (cancelsPlanned &&
        _interruptedOwner != null &&
        !_runtimeAbsentObserved) {
      // The engine of the lost tunnel may bring it back by itself: it is
      // stopped as well, whichever one it is.
      _disconnectUnconfirmed = true;
    }
    if (!cancelRunning &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending) {
      // An offline launch may still be waiting for its account or catalogue.
      _cancelStartupAutoConnect();
      if (cancelsPlanned) {
        // As after any explicit stop, only the user connects again.
        _userStoppedVpn = true;
        _cancelAutomaticReconnect();
        _migration.reconnectProtocol = null;
        notifyListeners();
      }
      return Future<void>.value();
    }
    final press = answers.begin(Asked.connection);
    final completion = Completer<void>();
    _stopRequest = completion.future;
    unawaited(() async {
      var confirmed = false;
      try {
        confirmed = await _stopVpn(cancelRunning: cancelRunning);
      } catch (_) {
        // The state already tells the outcome; a stop never throws.
      } finally {
        _stopRequest = null;
        completion.complete();
        answers.end(Asked.connection, press);
        if (!_disposed) notifyListeners();
      }
      // The saved session could not be validated under the protection just
      // released. It is now, without the launch connection.
      if (confirmed &&
          !_disposed &&
          !_session.isSigningOut &&
          savedSessionVerificationPending) {
        unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
      }
    }());
    return completion.future;
  }

  /// Waits for the cancelled command [running], asking the service to
  /// interrupt its connect. A connect the service has not begun yet (service
  /// starting, other request being served) is not in flight there: the
  /// request is repeated until it interrupts one or the command ends.
  Future<void> _interruptConnect(Future<void> running) async {
    var ended = false;
    final end = _safe<void>(running).whenComplete(() => ended = true);
    var pause = const Duration(milliseconds: 250);
    while (true) {
      final answers = await Future.wait([
        _safe<bool>(_wireguard.cancelConnect()),
        _safe<bool>(_openVpn.cancelConnect()),
      ]);
      if (ended || _disposed || answers.contains(true)) break;
      final elapsed = Completer<void>();
      final timer = Timer(pause, elapsed.complete);
      await Future.any([end, elapsed.future]);
      timer.cancel();
      if (ended) break;
      if (pause < const Duration(seconds: 1)) pause *= 2;
    }
    await end;
  }

  /// Returns whether the disconnected state was confirmed.
  Future<bool> _stopVpn({required bool cancelRunning}) async {
    final stateUnknown = _runtimeVerificationPending;
    _cancelStartupAutoConnect();
    _userStoppedVpn = true;
    // Before the invalidation: the cancelled command then finds no intent
    // to schedule another attempt from, nor a migration to reconnect after.
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    if (cancelRunning || stateUnknown) {
      // The cancelled command may have prepared or connected either
      // protocol without recording it: the disconnect addresses both.
      _disconnectUnconfirmed = true;
    }
    // The explicit disconnect below is still sent.
    if (cancelRunning) {
      await _endRunningCommand(state: VpnStatus.disconnecting);
    } else {
      notifyListeners();
    }
    // A passive observation writes its state outside any command.
    final observation = _runtimeVerificationRun;
    if (observation != null) await _safe<void>(observation);
    // A preference being saved refuses every command for that short write.
    await _safe<void>(_preferences.securityWriteQueue);
    await _safe<void>(_preferences.experienceWriteQueue);
    // A sign-out performs its own stop.
    if (_disposed || _session.isSigningOut) return false;
    // So does the removal of this device, but only once the server has
    // accepted it: when that request fails, the stop asked for here is
    // still owed, and the cancelled state must not be left behind.
    final revocation = _deviceRevocationCommand;
    if (_isRevokingCurrentDevice && revocation != null) {
      await _safe<DeviceRevocationResult>(revocation);
      if (_disposed || _session.isSigningOut) return false;
    }
    if (cancelRunning || stateUnknown) _disconnectUnconfirmed = true;
    await _safe<void>(
      _runConnectionCommand(
        (operationId) => _explicitDisconnect(
          operationId,
          confirmIdle: cancelRunning || stateUnknown,
        ),
        initialState: VpnStatus.disconnecting,
        cancellable: false,
        fromStop: true,
      ),
    );
    if (_disposed || _session.isSigningOut || _isRevokingCurrentDevice) {
      return false;
    }
    if (_connectionCommand == null && vpnStatus == VpnStatus.disconnecting) {
      // The disconnect could not even start: never leave the transient
      // state behind, and never claim a release. The native truth decides.
      await _readAndShowNativeState(null);
      if (_disposed) return false;
    }
    return vpnStatus == VpnStatus.disconnected &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending;
  }

  /// Connects with the selected compatible location. A first compatible
  /// location is chosen only when the user has never selected one; an
  /// incompatible existing selection is never replaced silently. It never
  /// disconnects: only [disconnectVpn] stops a tunnel or lifts a block.
  Future<void> quickConnect() => _startQuickConnect(requestedByUser: true);

  Future<void> _startQuickConnect({required bool requestedByUser}) {
    if (!requestedByUser && requiresExplicitDisconnect) {
      return Future<void>.value();
    }
    return _runConnectionCommand(
      _quickConnect,
      initialState: VpnStatus.preparing,
      onlyUnprotected: true,
      userConnect: requestedByUser,
      recoverFailure: !requestedByUser && canResumeOffline,
    );
  }

  Future<void> _quickConnect(int operationId) async {
    if (profile == null && !canResumeOffline) {
      _pendingSignIn = _connectionRequestedByUser
          ? _SignInPrompt.connect
          : _SignInPrompt.account;
      _transitionConnection(operationId, VpnStatus.disconnected);
      errorMessage = null;
      notifyListeners();
      return;
    }
    if (protocolPreference == VpnProtocolPreference.stealth &&
        (_stealthOfferRefuses(selectedLocation) ||
            (_stealth.unavailableLocation == selectedLocation?.id &&
                selectedLocation != null))) {
      await _readStealthFor(operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (protocolPreference == VpnProtocolPreference.stealth) {
      await _checkRejectedDevice(operationId);
      if (!_acceptConnectionOperation(operationId)) return;
      await _restoreWireGuardProfile(operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (protocolPreference == VpnProtocolPreference.stealth &&
        (!stealthAvailable || _stealthUnknownFor(selectedLocation))) {
      await _settleUnavailableStealth(operationId);
      notifyListeners();
      return;
    }
    // Another location cannot replace a missing engine.
    if (protocolPreference != VpnProtocolPreference.automatic &&
        await _refuseMissingEngine(operationId, vpnProtocol)) {
      return;
    }
    // An offline resume always has its location selected: it never waits. The
    // chosen server is gone from the last catalogue, which may be old: a
    // connection the user asks for reads it again before it says so.
    final again = _locationSelectionUnavailable && _connectionRequestedByUser;
    if (selectedLocation == null &&
        (again ||
            !_locationSelectionUnavailable &&
                _firstCompatibleLocation == null)) {
      await _reloadMissingLocations(
        () => _acceptConnectionOperation(operationId),
        again: again,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      _connectionTargetLocation = selectedLocation;
    }
    if (selectedLocation != null &&
        preferredLocation([selectedLocation!]) == null) {
      _refuseChosenLocation(operationId, _incompatibleLocationMessage);
      return;
    }
    if (selectedLocation == null) {
      if (_locationSelectionUnavailable) {
        _refuseChosenLocation(operationId, _removedLocationMessage);
        return;
      }
      final fallback = _firstCompatibleLocation;
      if (fallback == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = noCompatibleLocationReason;
        notifyListeners();
        return;
      }
      if (!await _selectLocation(fallback, operationId: operationId)) {
        if (_transitionConnection(operationId, VpnStatus.error)) {
          errorMessage = experienceSettingsError;
        }
        return;
      }
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _startDeviceConnection(
      identityWasReset: false,
      operationId: operationId,
    );
  }

  Location? get _firstCompatibleLocation => preferredLocation(
    protocolPreference == VpnProtocolPreference.stealth
        ? _stealthLocations
        : locations,
  );

  /// Only the user replaces the server they chose: the list opens.
  void _refuseChosenLocation(int operationId, String message) {
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = message;
    section = AppSection.locations;
    notifyListeners();
  }

  /// The directory and Quick Connect use the same local engines and catalogue.
  Location? preferredLocation(List<Location> group) =>
      preferredLocationForGroup(
        group,
        selectedLocationId: selectedLocation?.id,
        protocolPreference: protocolPreference,
        openVpnRuntimeAvailable: openVpnRuntimeAvailable,
        amneziaWgRuntimeAvailable: _amneziaWgRuntimeAvailable,
        supportsStealth: _supportsStealth,
      );

  VpnProtocol? _protocolForLocation(Location location) {
    if (protocolPreference == VpnProtocolPreference.automatic) {
      if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
        return VpnProtocol.wireGuard;
      }
      return null;
    }
    if (vpnProtocol == VpnProtocol.stealth) {
      return _supportsStealth(location) ? VpnProtocol.stealth : null;
    }
    if (!location.supportedProtocols.contains(vpnProtocol) ||
        (vpnProtocol == VpnProtocol.openVpn && !openVpnRuntimeAvailable) ||
        (vpnProtocol == VpnProtocol.amneziaWg && !_amneziaWgRuntimeAvailable)) {
      return null;
    }
    return vpnProtocol;
  }

  VpnProtocol? _protocolForConnection({VpnProtocol? forcedProtocol}) {
    if (forcedProtocol != null) return forcedProtocol;
    if (protocolPreference != VpnProtocolPreference.automatic) {
      // Keep [vpnProtocol] as the concrete source for backwards-compatible
      // callers and for an in-progress manual location change.
      return vpnProtocol;
    }
    final location = _requestedLocation;
    if (location == null) return null;
    if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return VpnProtocol.wireGuard;
    }
    return null;
  }

  Future<void> _disconnectActiveTunnel() async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (_disconnectUnconfirmed) {
      Object? failure;
      StackTrace? failureStack;
      for (final protocol in _nativeOwners) {
        try {
          await _disconnectProtocol(protocol);
        } catch (error, stackTrace) {
          failure ??= error;
          failureStack ??= stackTrace;
        }
      }
      if (failure != null) Error.throwWithStackTrace(failure, failureStack!);
      return;
    }
    final requestedProtocol =
        activeProtocol ?? _retainedProtectionProtocol ?? VpnProtocol.wireGuard;
    await _disconnectProtocol(requestedProtocol);

    // A prepared policy can atomically change the native WFP owner before the
    // UI has replaced its last connected protocol. If that operation is then
    // interrupted, stopping the cached protocol succeeds but intentionally
    // cannot remove the other protocol's filters. Resolve the authoritative
    // native owner once more so an explicit Disconnect always releases the
    // remaining FuzeVPN policy instead of requiring an application restart.
    final protectionStates = await Future.wait([
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    final remainingOwner = protectionStates[0] == true
        ? VpnProtocol.wireGuard
        : protectionStates[1] == true
        ? VpnProtocol.openVpn
        : null;
    if (remainingOwner != null) {
      await _disconnectProtocol(remainingOwner);
    } else {
      final otherProtocol =
          requestedProtocol.nativeOwner == VpnProtocol.wireGuard
          ? VpnProtocol.openVpn
          : VpnProtocol.wireGuard;
      final otherState = requestedProtocol.nativeOwner == VpnProtocol.wireGuard
          ? protectionStates[1]
          : protectionStates[0];
      if (otherState == null) {
        // An unavailable status read is not evidence that the other owner's
        // dynamic filters are absent. Its disconnect is idempotent and lets
        // the authenticated broker release a transferred prepared policy.
        await _disconnectProtocol(otherProtocol);
      }
    }
  }

  Future<VpnProtocol?> _protocolRequiringDisconnect() async {
    final states = await Future.wait([
      _safe<bool>(_wireguard.isConnected()),
      _safe<bool>(_openVpn.isConnected()),
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    _disconnectUnconfirmed =
        _disconnectUnconfirmed || states.any((state) => state == null);
    if (activeProtocol case final protocol?) return protocol;
    if (states[0] == true || states[2] == true) {
      return _wireGuardBackend();
    }
    if (states[1] == true || states[3] == true) {
      return VpnProtocol.openVpn;
    }
    if (_retainedProtectionProtocol case final protocol?) return protocol;
    if (_disconnectUnconfirmed) {
      return states[0] == null || states[2] == null
          ? VpnProtocol.wireGuard
          : VpnProtocol.openVpn;
    }
    return null;
  }

  /// Stops the engine of an OpenVPN tunnel lost by itself: it would refuse
  /// or cut the tunnel of another protocol. Under a prepared protection the
  /// stop releases no policy.
  Future<void> _stopLostOpenVpnEngine() async {
    if (_retainedProtectionProtocol == null) {
      await _disconnectProtocol(VpnProtocol.openVpn);
      return;
    }
    await _openVpn.suspendForMigration();
    _openVpnEngineMayRun = false;
  }

  /// The service stops an OpenVPN engine left running before AmneziaWG, which
  /// this window cannot know of when it opened after the loss of that tunnel.
  /// Asked once more here when that engine did not stop in time.
  Future<void> _connectAmneziaWgTunnel(
    AmneziaWgConfiguration configuration, {
    required String accountId,
    int? operationId,
  }) => _replacingEngine(
    () => _watchHandshake(
      _wireguard.connectAmneziaWg(configuration, accountId: accountId),
      amneziaWg: true,
    ),
    stopEngine: _stopLostOpenVpnEngine,
    operationId: operationId,
  );

  /// The service refuses OpenVPN beside an AmneziaWG engine. That of a lost
  /// tunnel still runs behind an attempt that ended before the service replaced
  /// it. Its stop lifts neither the kill switch nor the IPv6 block.
  Future<void> _replacingAmneziaWgEngine(
    Future<void> Function() request, {
    int? operationId,
  }) => _replacingEngine(
    request,
    stopEngine: _wireguard.suspendForMigration,
    operationId: operationId,
  );

  /// Sends [request] once more after [stopEngine] when the service refuses it
  /// because of the other engine.
  Future<void> _replacingEngine(
    Future<void> Function() request, {
    required Future<void> Function() stopEngine,
    required int? operationId,
  }) async {
    try {
      await request();
    } on PlatformException catch (error) {
      if (error.code != _tunnelActiveCode ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      try {
        await stopEngine();
      } catch (_) {
        throw error;
      }
      if (!_acceptConnectionOperation(operationId)) rethrow;
      await request();
    }
  }

  Future<void> _disconnectProtocol(VpnProtocol protocol) async {
    final area = protocol.diagnosticArea;
    await DiagnosticLog.record(area: area, event: 'disconnect_started');
    try {
      switch (protocol) {
        case VpnProtocol.openVpn:
          await _openVpn.disconnect();
          _openVpnEngineMayRun = false;
          break;
        case VpnProtocol.wireGuard:
        case VpnProtocol.stealth:
        case VpnProtocol.amneziaWg:
          await _wireguard.disconnect();
          _lostInterfaceMayRemain = false;
          break;
      }
      if (_retainedProtectionProtocol?.nativeOwner == protocol.nativeOwner) {
        _retainedProtectionProtocol = null;
      }
      if (_interruptedOwner == protocol.nativeOwner) _interruptedOwner = null;
      await DiagnosticLog.record(area: area, event: 'disconnect_acknowledged');
    } on PlatformException catch (error) {
      // The broker publishes its status before writing the IPC response. A
      // lost response must not turn a completed disconnection into a GUI
      // error.
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: DiagnosticLog.nativeFailureCode(error.code),
      );
      rethrow;
    } catch (_) {
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: 'unexpected_error',
      );
      rethrow;
    }
  }

  /// Refuses to request a tunnel configuration for a location that the API has
  /// not yet confirmed for this logical device. The list is asked for unless
  /// this connection has [devicesRead] already.
  Future<bool> _ensureSelectedLocationMatchesDevice({
    required bool devicesRead,
    int? operationId,
  }) async {
    final desired = _requestedLocation;
    if (desired == null || currentDeviceId == null || profile == null) {
      return false;
    }
    if (!devicesRead) await _readFor(operationId, refreshDevices());
    if (!_acceptConnectionOperation(operationId)) return true;
    if (!devicesReachable) {
      // A failure, which an automatic recovery then follows.
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _locationUnverifiedMessage;
      notifyListeners();
      return true;
    }
    final device = _deviceRegistry.current;
    if (device == null) return false;
    final deviceLocation = device.location;
    if (deviceLocation == null) {
      // Browser extensions and other account entries can have no VPN
      // location. That is missing metadata, not a failed device request.
      final migration = locationMigration;
      if (migration != null && migration.targetLocationId == desired.id) {
        _followRunningChange(migration);
        notifyListeners();
        return true;
      }
      final marker = await _safe(_store.locationMigration());
      if (!_acceptConnectionOperation(operationId)) return true;
      if (marker != null &&
          marker.targetLocationId == desired.id &&
          marker.userId == profile?.userId &&
          marker.deviceId == device.deviceId) {
        _announceStoredChange(marker.targetLocationId, desired);
        await _resumeStoredLocationMigration(operationId: operationId);
        notifyListeners();
        return true;
      }
      errorMessage = null;
      notifyListeners();
      return false;
    }
    realDeviceLocation = deviceLocation;
    if (deviceLocation.id == desired.id) return false;
    if (_unidentifiedMigrationTarget case final target?
        when target.id == deviceLocation.id) {
      // The change whose answer was lost went through before the list was
      // read again: connect there instead of moving the device back.
      if (await _selectLocation(target, operationId: operationId)) {
        _migration.clear();
        return !_acceptConnectionOperation(operationId);
      }
      if (!_acceptConnectionOperation(operationId)) return true;
      errorMessage = experienceSettingsError;
      notifyListeners();
      return true;
    }
    final migration = locationMigration;
    if (migration != null && migration.targetLocationId == desired.id) {
      _followRunningChange(migration);
    } else {
      final marker = await _safe(_store.locationMigration());
      if (!_acceptConnectionOperation(operationId)) return true;
      if (marker != null &&
          marker.targetLocationId == desired.id &&
          marker.userId == profile?.userId &&
          marker.deviceId == device.deviceId) {
        _announceStoredChange(marker.targetLocationId, desired);
        await _resumeStoredLocationMigration(operationId: operationId);
      } else {
        // The user selected this destination while disconnected. Connecting
        // is the explicit confirmation: start the migration now and reconnect
        // OpenVPN only after the API confirms `ready`.
        pendingTargetLocation = desired;
        errorMessage = null;
        await _startPreparedLocationMigration(
          operationId: operationId,
          reconnectProtocol: VpnProtocol.openVpn,
        );
      }
    }
    notifyListeners();
    return true;
  }

  void _followRunningChange(LocationMigration migration) {
    locationMigrationMessage ??= _serverChangeInProgressMessage;
    _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
    errorMessage = locationMigrationMessage;
  }

  /// The change to [targetId] that this PC noted was asked for before: it is
  /// about to be followed again.
  void _announceStoredChange(String targetId, Location desired) {
    pendingTargetLocation =
        locations.where((item) => item.id == targetId).firstOrNull ?? desired;
    _migration.reconnectProtocol = VpnProtocol.openVpn;
    errorMessage = _serverChangePendingMessage;
  }

  /// A retry is offered only when it cannot hide a state that needs an
  /// explicit Disconnect: an unconfirmed or foreign runtime, partial or
  /// unknown protection, a live tunnel or a server migration in progress.
  /// A window opened under a kill switch that blocks traffic could not
  /// verify its saved session yet: the retry does it first.
  bool get canRetryConnection =>
      (profile != null ||
          (savedSessionVerificationPending &&
              _retainedProtectionBlocksTraffic)) &&
      !isConnectionBusy &&
      activeProtocol == null &&
      vpnStatus != VpnStatus.connected &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      (_retainedProtectionProtocol == null || _retainedProtectionBlocksTraffic);

  /// Traffic is blocked and [retryConnection] can connect again without
  /// lifting the block, unlike a Disconnect followed by a Connect. Not
  /// offered for a problem that only its own notice can solve: the same
  /// attempt would fail again or, for a PC removed from the account, add it
  /// again without saying so.
  bool get offersRetryWhileBlocked =>
      vpnStatus == VpnStatus.blocked &&
      canRetryConnection &&
      !const {
        DeviceEnrollmentIssueKind.sessionExpired,
        DeviceEnrollmentIssueKind.deviceRemoved,
        DeviceEnrollmentIssueKind.deviceIdentityRevoked,
        DeviceEnrollmentIssueKind.localIdentityUnavailable,
        DeviceEnrollmentIssueKind.openVpnIdentityUnreadable,
        DeviceEnrollmentIssueKind.openVpnProfileExists,
        DeviceEnrollmentIssueKind.openVpnProfileRevoked,
      }.contains(deviceEnrollmentIssue?.kind);

  /// Re-runs the same connection, under a retained kill switch too: the
  /// native prepare rebuilds the same policy candidate-first, so traffic
  /// stays blocked until the tunnel is up.
  Future<void> retryConnection() {
    if (!canRetryConnection) return Future<void>.value();
    return _runConnectionCommand(
      _retryConnection,
      initialState: VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _retryConnection(int operationId) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (profile == null &&
        !canResumeOffline &&
        !await _loadAccountUnderProtection(operationId)) {
      return;
    }
    await _startDeviceConnection(
      identityWasReset: false,
      operationId: operationId,
    );
    // Some early exits of a connection attempt assume they started idle. From
    // a retained kill switch, never leave an idle state over blocked traffic.
    // Their own text (e.g. a migration in progress) would promise a resumption
    // that nothing schedules, so the plain kill-switch notice replaces it. A
    // failure that ended in error has already restored the retained state, or
    // shown it through [_showBlockedTrafficAfterRefusal].
    if (_idleOverRetainedProtection(operationId)) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
  }

  bool _idleOverRetainedProtection(int operationId) =>
      _acceptConnectionOperation(operationId) &&
      activeProtocol == null &&
      (vpnStatus == VpnStatus.disconnected ||
          vpnStatus == VpnStatus.preparing) &&
      _retainedProtectionProtocol != null;

  /// The prepared policy lets this interface reach the API and nothing else:
  /// the saved session is verified there without releasing the kill switch.
  Future<bool> _loadAccountUnderProtection(int operationId) async {
    if (!await _prepareConnectionThroughApi(
      vpnProtocol,
      operationId: operationId,
    )) {
      return false;
    }
    if (!await _loadAccountForConnection(operationId)) {
      if (_acceptConnectionOperation(operationId)) {
        await _restoreRetainedNetworkProtection(operationId: operationId);
      }
      return false;
    }
    _connectionTargetLocation = selectedLocation;
    return true;
  }

  /// While a kill switch blocks traffic, only a connection the user asked for,
  /// now or for the launch, verifies the saved session. Without that block,
  /// any attempt does.
  bool get _mayVerifyAccountToConnect =>
      !_retainedProtectionBlocksTraffic ||
      _connectionRequestedByUser ||
      _reconnectLoadsAccount;

  /// Verifies the saved session, then loads what a connection needs. False
  /// when the account is still unknown or the command gave way.
  Future<bool> _loadAccountForConnection(int operationId) async {
    final token = await _safe(_store.token());
    if (!_acceptConnectionOperation(operationId)) return false;
    // Once the command gives way, these reads go on without it.
    await _readFor(operationId, _loadAccount(operationId, token));
    return _acceptConnectionOperation(operationId) && profile != null;
  }

  Future<void> _loadAccount(int operationId, String? token) async {
    final epoch = _session.epoch;
    await _loadProfile(token);
    final accepted = _acceptConnectionOperation(operationId);
    if (token != null &&
        profile == null &&
        !savedSessionVerificationPending &&
        epoch == _session.epoch &&
        _retainedProtectionBlocksTraffic &&
        // The answer can come once the attempt stopped waiting for it.
        (accepted || !isConnectionBusy)) {
      // The server refused the saved session. No sign-in opens by itself
      // under a block: the reason is shown as for a session that expires
      // during a connection.
      await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      _setSessionExpiredIssue();
      if (!_disposed) notifyListeners();
    }
    if (profile == null ||
        epoch != _session.epoch ||
        // The recovery that follows a stop loads the same lists.
        (!accepted && _session.recoveryInProgress)) {
      return;
    }
    final savedLocation = await _safe(_store.selectedLocation());
    if (epoch != _session.epoch) return;
    await refreshLocations(savedLocation);
    if (epoch != _session.epoch) return;
    await _loadAccountDevices(operationId);
  }

  /// As whenever the account is verified: a server change still running is
  /// followed, and the connection [operationId] waits for it.
  Future<void> _loadAccountDevices(int operationId) async {
    await refreshDevices();
    await _resumeStoredLocationMigration(
      operationId: _acceptConnectionOperation(operationId) ? operationId : null,
    );
  }

  /// [replaceCurrentDevice] retires this PC's device on the server first: an
  /// unreadable local key leaves a live device that would otherwise keep
  /// counting against the account's device limit.
  Future<void> retryAfterIdentityReset({bool replaceCurrentDevice = false}) =>
      _runConnectionCommand(
        (operationId) => _retryAfterIdentityReset(
          operationId,
          replaceCurrentDevice: replaceCurrentDevice,
        ),
        initialState: VpnStatus.preparing,
        userConnect: true,
      );

  Future<void> _retryAfterIdentityReset(
    int operationId, {
    required bool replaceCurrentDevice,
  }) async {
    // A saved activation can show this card before the account is loaded.
    if (profile == null && savedSessionVerificationPending) {
      await _loadAccountUnderProtection(operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    // OpenVPN uses the logical device this key enrolls.
    final openVpn = vpnProtocol == VpnProtocol.openVpn;
    if (openVpn &&
        await _refuseMissingEngine(operationId, VpnProtocol.openVpn)) {
      return;
    }
    final activeProfile = profile;
    final (:token, :unreadable) = await _readSessionBeforePreparation(
      operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    if (activeProfile == null || token == null || _requestedLocation == null) {
      await _refuseConnection(
        operationId,
        unreadable
            ? _sessionUnreadableMessage
            : activeProfile != null && token != null
            ? _chooseLocationMessage
            : savedSessionVerificationErrorMessage ?? _signInToConnectMessage,
      );
      return;
    }
    if (vpnProtocol == VpnProtocol.amneziaWg) {
      await _retryAfterAmneziaWgIdentityReset(
        operationId,
        activeProfile.userId,
        unreadableIn: replaceCurrentDevice ? token : null,
      );
      return;
    }

    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    if (!await _prepareConnectionThroughApi(
      vpnProtocol,
      operationId: operationId,
    )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
    );
    if (replaceCurrentDevice) {
      await _retireUnreadableDevice(token);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final epoch = _session.epoch;
    try {
      if (openVpn &&
          activeProtocol != null &&
          !await _suspendForOpenVpnRenewal(operationId)) {
        return;
      }
      await _enrollWithNewIdentity(
        operationId,
        token,
        userId: activeProfile.userId,
        sessionEpoch: epoch,
        openVpn: openVpn,
      );
      // A state already settled as blocked keeps its message.
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected &&
          vpnStatus != VpnStatus.blocked) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: _blockedFailureMessage,
        );
      }
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: DiagnosticLog.nativeFailureCode(error.code),
      );
      if (!_acceptConnectionOperation(operationId)) return;
      await _settleFailedIdentityReset(operationId);
    } catch (_) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await _settleFailedIdentityReset(operationId);
    } finally {
      notifyListeners();
    }
  }

  /// Replaces the local VPN identity, then connects with a device enrolled for
  /// the new one.
  Future<void> _enrollWithNewIdentity(
    int operationId,
    String token, {
    required String userId,
    required int sessionEpoch,
    required bool openVpn,
  }) async {
    // Stop, erase and recreate inside one privileged native request. The UI
    // never observes or attempts to use a half-reset identity.
    await _wireguard.recreateIdentityForAccount(userId);
    // The new key belongs to no device yet, even when the user has
    // cancelled meanwhile.
    if (_isCurrentSession(sessionEpoch, userId)) {
      await _forgetCurrentDeviceBinding();
    }
    if (!_acceptConnectionOperation(operationId)) return;
    if (openVpn) {
      // The old certificate goes with the old device, as after the
      // automatic recovery.
      await _safe<void>(_openVpn.deleteProfile());
      await _forgetOpenVpnRenewalRequest();
      _forgetOpenVpnCertificate();
      if (!_acceptConnectionOperation(operationId)) return;
      await _startDeviceConnection(
        identityWasReset: true,
        forcedProtocol: VpnProtocol.openVpn,
        operationId: operationId,
      );
    } else {
      await _enrollAndConnect(
        token,
        identityWasReset: true,
        operationId: operationId,
      );
      await _startOverIfAsked(operationId, identityWasReset: true);
    }
  }

  Future<void> _settleFailedIdentityReset(int operationId) async {
    errorMessage =
        'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
    await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: errorMessage,
    );
  }

  /// Nobody asked for this connection and the account no longer has this PC:
  /// connecting would add it back. The card asks first.
  Future<void> _settleRemovedDevice(int? operationId) async {
    if (!await _restoreRetainedNetworkProtection(operationId: operationId)) {
      if (!_transitionConnection(operationId, VpnStatus.disconnected)) return;
      errorMessage = null;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.deviceRemoved,
      title: 'PC retiré de votre compte',
      message: 'FuzeVPN ne s’est pas connecté seul, car cela ajouterait de nouveau ce PC à votre compte. Ajoutez-le pour utiliser le VPN ici.',
    );
    notifyListeners();
  }

  /// A connection refused before it prepared its own protection ends in a
  /// plain error, while the kill switch of an earlier tunnel may still block
  /// Internet: the state must say so. The reason of the refusal is kept.
  Future<void> _showBlockedTrafficAfterRefusal(int? operationId) async {
    if (!_acceptConnectionOperation(operationId)) return;
    _refusalReason = _blockedFailureMessage;
    if (vpnStatus != VpnStatus.error ||
        activeProtocol != null ||
        _disconnectUnconfirmed ||
        _retainedProtectionProtocol == null) {
      return;
    }
    final owner = await _networkProtectionOwner();
    if (!_acceptConnectionOperation(operationId) ||
        !(_nativeProtectionStates[owner?.nativeOwner]?.blocksTraffic ??
            false)) {
      return;
    }
    await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: _blockedFailureMessage,
    );
  }

  /// Ends a connection refused before it prepared its own protection, for the
  /// reason [message].
  Future<void> _refuseConnection(int? operationId, String message) async {
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = message;
    await _showBlockedTrafficAfterRefusal(operationId);
    notifyListeners();
  }

  /// Refuses a connection whose [protocol] has no usable engine on this PC.
  Future<bool> _refuseMissingEngine(
    int? operationId,
    VpnProtocol protocol,
  ) async {
    final issue = _engineIssue(protocol);
    if (issue == null) return false;
    _transitionConnection(operationId, VpnStatus.error);
    if (protocol == VpnProtocol.openVpn) {
      _setOpenVpnIssue(
        DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
        issue,
      );
    } else {
      errorMessage = issue;
    }
    await _showBlockedTrafficAfterRefusal(operationId);
    notifyListeners();
    return true;
  }

  Future<bool> _refuseUnsupportedStealth(int? operationId) async {
    if (_supportsStealth(_requestedLocation!)) return false;
    await _settleUnavailableStealth(operationId);
    await _showBlockedTrafficAfterRefusal(operationId);
    notifyListeners();
    return true;
  }

  Future<void> _startDeviceConnection({
    required bool identityWasReset,
    bool skipLocationMigrationCheck = false,
    VpnProtocol? forcedProtocol,
    int? operationId,
  }) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    // Only the profile this connection starts with is waited for: the rest
    // of the preparation goes on behind it. OpenVPN has none prepared, and
    // waits for the end of the preparation.
    await _joinPreparation(
      operationId,
      ready: () =>
          _offlineActivation(_requestedLocation, forced: forcedProtocol) !=
          null,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    final stealth =
        _protocolForConnection(forcedProtocol: forcedProtocol) ==
        VpnProtocol.stealth;
    // The policy a lost tunnel left lets through that tunnel alone, not even
    // the requests of this window: nothing is asked of the API, not even a
    // new access, before the connection is prepared.
    final blocked = activeProtocol == null && _retainedProtectionHoldsApi;
    if (stealth && !blocked) {
      await _askForStealth(operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    // A cached activation must work even when token renewal, billing and the
    // entire control plane are unreachable. The broker checks the local key.
    final replay = _offlineActivation(
      _requestedLocation,
      forced: forcedProtocol,
    );
    final start = (
      stealth: stealth,
      replay: replay,
      apiBlocked: replay == null && blocked,
    );
    var token = await _openSession(start, operationId: operationId);
    if (token == null || !_acceptConnectionOperation(operationId)) return;
    token = await _admitConnection(
      token,
      start,
      forcedProtocol: forcedProtocol,
      operationId: operationId,
    );
    if (token == null || !_acceptConnectionOperation(operationId)) return;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final deviceEpoch = _deviceRegistry.mutationEpoch;
    if ((replay == null || _deviceServerUnknown) &&
            !await _checkAccountForConnection(
              token,
              replays: replay != null,
              operationId: operationId,
            ) ||
        !_isCurrentSession(sessionEpoch, userId) ||
        !_acceptConnectionOperation(operationId)) {
      _finishAbandonedSubscriptionPreflight(operationId);
      return;
    }
    if (replay == null && _enrollmentNeedsUser) {
      await _settleRemovedDevice(operationId);
      return;
    }
    await _connectOnRequestedServer(
      token,
      start,
      deviceEpoch: deviceEpoch,
      identityWasReset: identityWasReset,
      skipLocationMigrationCheck: skipLocationMigrationCheck,
      forcedProtocol: forcedProtocol,
      operationId: operationId,
    );
  }

  /// The token of this connection. The stored one is enough while the API is
  /// not asked anything: it is renewed only for a connection that needs it now.
  /// Null once the outcome is settled.
  Future<String?> _openSession(
    _ConnectionStart start, {
    int? operationId,
  }) async {
    final (:token, :unreadable) = await _readSession(
      start.replay == null && !start.apiBlocked
          ? _accessToken()
          : _store.token(),
      operationId: operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    // A location switch may begin by stopping the previous tunnel. Its
    // enrollment/recovery result belongs to the new connection attempt.
    if (_diagnosticOperation != 'renew') _diagnosticOperation = 'connect';
    if ((profile == null && start.replay == null) || token == null) {
      await _refuseConnection(
        operationId,
        unreadable ? _sessionUnreadableMessage : _signInToConnectMessage,
      );
      return null;
    }
    if (start.replay == null && _enrollmentNeedsUser) {
      await _settleRemovedDevice(operationId);
      return null;
    }
    return token;
  }

  /// Refuses what this PC, the chosen server or the settings rule out, before
  /// anything is stopped or prepared, then opens the API under a block. The
  /// token to go on with, or null once the outcome is settled.
  Future<String?> _admitConnection(
    String token,
    _ConnectionStart start, {
    VpnProtocol? forcedProtocol,
    int? operationId,
  }) async {
    if (operationId != null &&
        _requestedLocation == null &&
        (!_locationSelectionUnavailable || _connectionRequestedByUser)) {
      // The catalogue never arrived: the chosen server is only known by its
      // identifier. Or the last one no longer had it, and may be old.
      if (!await _loadChosenLocation(vpnProtocol, operationId: operationId)) {
        return null;
      }
      _connectionTargetLocation = selectedLocation;
    }
    if (_chooseConnectionProtocol(forcedProtocol) case final refusal?) {
      await _refuseConnection(operationId, refusal);
      return null;
    }
    if (start.replay == null && _amneziaWgPaused) {
      await _refusePausedAmneziaWg(operationId);
      return null;
    }
    if (isLocationMigrationActive) {
      await _waitForServerChange(operationId);
      return null;
    }
    // Under the block, the preparation comes before what may allow Stealth.
    final asksForStealth =
        start.stealth &&
        start.apiBlocked &&
        (_stealthOfferRefuses(_requestedLocation) ||
            _stealthRejected ||
            _stealthLacksWireGuard);
    if (start.stealth &&
        !asksForStealth &&
        await _refuseUnsupportedStealth(operationId)) {
      return null;
    }
    if (await _refuseMissingEngine(operationId, vpnProtocol)) return null;
    if (_protocolRefusal(stealth: start.stealth) case final refusal?) {
      await _refuseConnection(operationId, refusal);
      return null;
    }
    // Preparing the connection now opens the API to this window while the
    // protections stay in place. From an unblocked network, it waits until the
    // account is checked: nothing is cut for a refusal.
    if (!start.apiBlocked) return token;
    return _openApiUnderBlock(
      token,
      asksForStealth: asksForStealth,
      operationId: operationId,
    );
  }

  /// Sets the protocol of this connection, or says why there is none.
  String? _chooseConnectionProtocol(VpnProtocol? forcedProtocol) {
    if (_requestedLocation == null) {
      return locations.isEmpty
          ? noCompatibleLocationReason
          : _chooseLocationMessage;
    }
    final resolved = _protocolForConnection(forcedProtocol: forcedProtocol);
    if (resolved == null) return _noProtocolHereMessage;
    vpnProtocol = resolved;
    return null;
  }

  /// The service asked this account to wait before another AmneziaWG profile.
  bool get _amneziaWgPaused {
    final retry = _amneziaWgRetry;
    return vpnProtocol == VpnProtocol.amneziaWg &&
        retry != null &&
        retry.userId == profile?.userId &&
        retry.pause.isActive;
  }

  Future<void> _refusePausedAmneziaWg(int? operationId) async {
    final seconds = _amneziaWgRetry!.pause.remainingSeconds;
    _transitionConnection(operationId, VpnStatus.error);
    deviceEnrollmentIssue = DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.rateLimited,
      title: 'Trop de tentatives',
      message: 'Réessayez dans $seconds secondes.',
      retryAfterSeconds: seconds,
    );
    await _restoreRetainedNetworkProtection(operationId: operationId);
    notifyListeners();
  }

  Future<void> _waitForServerChange(int? operationId) async {
    // This command is the Connect request itself, so its state is already
    // `preparing`: with no tunnel up, the request waits for the migration
    // and connects once the server confirms the destination.
    if (activeProtocol == null) {
      _migration.reconnectProtocol = vpnProtocol;
    }
    errorMessage = locationMigrationMessage ?? _serverChangeInProgressMessage;
    // A migration that nothing follows any more is followed again now.
    if (!_migration.hasScheduledPoll && !isPollingLocationMigration) {
      _scheduleLocationMigrationPoll(1);
    }
    await _leaveToServerChange(operationId, errorMessage);
  }

  /// Why the requested server or the settings rule out [vpnProtocol].
  String? _protocolRefusal({required bool stealth}) {
    if (!stealth &&
        !_requestedLocation!.supportedProtocols.contains(vpnProtocol)) {
      return vpnProtocol == VpnProtocol.openVpn
          ? _openVpnNotHereMessage
          : _protocolNotHereMessage;
    }
    // AmneziaWG has no split tunnel. The setting itself is refused, even
    // with an empty list, so that the refusal does not depend on its content.
    return vpnProtocol == VpnProtocol.amneziaWg && splitTunnel.enabled
        ? _amneziaWgSplitTunnelMessage
        : null;
  }

  /// Prepares the protection of this connection, which lets this window reach
  /// the API, then asks for what the block held back: the access, and what may
  /// allow Stealth. The token to go on with, or null once settled.
  Future<String?> _openApiUnderBlock(
    String token, {
    required bool asksForStealth,
    int? operationId,
  }) async {
    if (!await _prepareConnectionThroughApi(
      vpnProtocol,
      operationId: operationId,
    )) {
      return null;
    }
    final renewed = await _readSession(
      _accessToken(),
      operationId: operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    if (asksForStealth) {
      if (_stealth.reading != null) {
        // Sent before the preparation: the block may have stopped it.
        await _readStealthFor(operationId);
        if (!_acceptConnectionOperation(operationId)) return null;
      }
      await _askForStealth(operationId);
      if (!_acceptConnectionOperation(operationId)) return null;
      if (_enrollmentNeedsUser) {
        await _settleRemovedDevice(operationId);
        return null;
      }
      if (await _refuseUnsupportedStealth(operationId)) return null;
    }
    return renewed.token ?? token;
  }

  /// Only the device list says which server holds this PC: it was forgotten
  /// with an activation, or never read.
  bool get _deviceServerUnknown =>
      vpnProtocol.usesWireGuardActivation &&
      _currentStealthLocation == null &&
      locationLockedByAmneziaWg(_requestedLocation!);

  /// Asks the API what this connection depends on: the subscription, unless it
  /// [replays] an activation, and the devices of the account. False when the
  /// subscription check ended the connection.
  Future<bool> _checkAccountForConnection(
    String token, {
    required bool replays,
    int? operationId,
  }) async {
    if (!replays &&
        !await _checkSubscriptionBeforeConnection(
          token,
          operationId: operationId,
        )) {
      return false;
    }
    if (_deviceServerUnknown ||
        !replays && currentDeviceId != null && !_connectionRequestedByUser) {
      // The device list also says whether the account still holds this PC,
      // which an attempt nobody asked for must know before it enrolls
      // anything.
      await _readFor(operationId, refreshDevices());
    }
    return true;
  }

  /// Settles which server holds this PC, then hands the former tunnel and its
  /// protection over to this connection and starts it.
  Future<void> _connectOnRequestedServer(
    String token,
    _ConnectionStart start, {
    required int deviceEpoch,
    required bool identityWasReset,
    required bool skipLocationMigrationCheck,
    VpnProtocol? forcedProtocol,
    int? operationId,
  }) async {
    // An attempt nobody asked for read the devices in
    // [_checkAccountForConnection]. That list serves the server check too,
    // unless it got no answer or this PC's device changed since.
    bool devicesRead() =>
        !_connectionRequestedByUser &&
        devicesReachable &&
        !isLoadingDevices &&
        _deviceRegistry.mutationEpoch == deviceEpoch;
    if (start.replay == null &&
        _amneziaWgProfileOnAnotherServer &&
        !await _releaseAmneziaWgLock(
          token,
          current: () => _acceptConnectionOperation(operationId),
        )) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _refuseServer(operationId, _locationChangeFailedMessage);
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    // Connecting on the server the profile was given back on means the
    // device stays there: AmneziaWG may be prepared on it again.
    if (_profiles.removedAt == _requestedLocation!.id) {
      _profiles.removedAt = null;
    }
    if (start.replay == null &&
        vpnProtocol == VpnProtocol.amneziaWg &&
        !await _checkAmneziaWgDeviceLocation(
          token,
          operationId,
          // Its profile is read with the list, but may go unanswered alone.
          devicesRead: devicesRead() && _currentAmneziaWgPresence != null,
        )) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: errorMessage,
      );
      return;
    }
    final attachmentDeviceId = _wireGuardAttachmentDeviceId;
    if (attachmentDeviceId != null &&
        locationLockedByAmneziaWg(_requestedLocation!)) {
      final server = _deviceRegistry.current?.location ?? realDeviceLocation;
      await _refuseServer(
        operationId,
        server == null ? _locationUnverifiedMessage : _currentLocationMessage,
      );
      return;
    }
    final previousProtocol = activeProtocol;
    if (previousProtocol != null &&
        previousProtocol != vpnProtocol &&
        (previousProtocol == VpnProtocol.amneziaWg ||
            vpnProtocol == VpnProtocol.amneziaWg) &&
        !await _suspendForLocationChange(
          previousProtocol,
          operationId: operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    if (previousProtocol != null &&
        activeProtocol == null &&
        !_transitionConnection(operationId, VpnStatus.preparing)) {
      return;
    }
    if (!start.apiBlocked &&
        !await _prepareConnectionNetworkProtection(
          vpnProtocol,
          operationId: operationId,
        )) {
      return;
    }
    if (vpnProtocol == VpnProtocol.openVpn &&
        !skipLocationMigrationCheck &&
        await _ensureSelectedLocationMatchesDevice(
          devicesRead: devicesRead(),
          operationId: operationId,
        )) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.connected) {
        notifyListeners();
        return;
      }
      await _leaveToServerChange(
        operationId,
        locationMigrationError ??
            errorMessage ??
            _openVpnPreparationProgressMessage,
      );
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _connectAndSettle(
      token,
      start,
      identityWasReset: identityWasReset,
      attachmentDeviceId: attachmentDeviceId,
      forcedProtocol: forcedProtocol,
      operationId: operationId,
    );
  }

  /// An AmneziaWG profile ties this device to its server. The user asked for
  /// another one: the profile is given back instead of asking them to remove
  /// it. An unknown device location is left to the checks that follow.
  bool get _amneziaWgProfileOnAnotherServer {
    final server = _currentStealthLocation;
    return currentDeviceHasAmneziaWgProfile &&
        activeProtocol != VpnProtocol.amneziaWg &&
        server != null &&
        server.id != _requestedLocation!.id;
  }

  /// The device that the connection adds its WireGuard profile to. Null when
  /// it registers this PC on the requested server instead.
  String? get _wireGuardAttachmentDeviceId =>
      vpnProtocol.usesWireGuardActivation &&
          (currentDeviceHasAmneziaWgProfile ||
              (_supportsPreparedProfiles &&
                  _currentStealthLocation?.id == _requestedLocation!.id))
      ? currentDeviceId
      : null;

  /// Ends a connection that the server of this device rules out. The reason
  /// is shown even when a protection stays in place.
  Future<void> _refuseServer(int? operationId, String message) async {
    _transitionConnection(operationId, VpnStatus.error);
    await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: message,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = message;
    notifyListeners();
  }

  /// A server change goes on without this command: the window shows what still
  /// blocks the traffic, and no connection in progress otherwise.
  Future<void> _leaveToServerChange(int? operationId, String? message) async {
    if (!await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: message,
        ) &&
        (vpnStatus == VpnStatus.preparing ||
            vpnStatus == VpnStatus.disconnecting)) {
      _transitionConnection(operationId, VpnStatus.disconnected);
    }
    notifyListeners();
  }

  /// Starts the tunnel of an admitted connection, whose protection is in
  /// place, and settles what became of it.
  Future<void> _connectAndSettle(
    String token,
    _ConnectionStart start, {
    required bool identityWasReset,
    required String? attachmentDeviceId,
    VpnProtocol? forcedProtocol,
    int? operationId,
  }) async {
    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    final diagnosticArea = vpnProtocol.diagnosticArea;
    await DiagnosticLog.record(
      area: diagnosticArea,
      event: 'connection_started',
    );
    try {
      if (_openVpnEngineMayRun &&
          activeProtocol != VpnProtocol.openVpn &&
          vpnProtocol != VpnProtocol.openVpn) {
        await _stopLostOpenVpnEngine();
        if (!_acceptConnectionOperation(operationId)) return;
      }
      await _runEngine(
        token,
        start,
        identityWasReset: identityWasReset,
        attachmentDeviceId: attachmentDeviceId,
        operationId: operationId,
      );
      if (await _startOverIfAsked(
        operationId,
        identityWasReset: identityWasReset,
        forcedProtocol: forcedProtocol,
      )) {
        return;
      }
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        if (currentDeviceId == null && _enrollmentNeedsUser) {
          // Learned on the way, so nothing was enrolled.
          await _settleRemovedDevice(operationId);
          return;
        }
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message:
              (operationId != null && _profiles.exhaustedBy == operationId) ||
                  (vpnProtocol == VpnProtocol.wireGuard &&
                      attachmentDeviceId != null)
              ? errorMessage
              : _engineFailureNotice(stealth: start.stealth),
        );
      }
    } on PlatformException catch (error) {
      // Stopping the other native tunnel is part of every protocol switch. If
      // that privileged operation fails, never leave the UI in a permanent
      // `connecting` state: the next user attempt must start from a clean,
      // explicit error state.
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: diagnosticArea,
          error: error,
        );
        notifyListeners();
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: diagnosticArea,
        event: 'connection_failed',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage = _engineFailureMessage(error);
      if (vpnProtocol != VpnProtocol.openVpn &&
          error.code == 'key_unavailable') {
        deviceEnrollmentIssue = _localIdentityUnavailableIssue;
      }
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _engineFailureNotice(stealth: start.stealth),
      );
    } catch (_) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: diagnosticArea,
        event: 'connection_failed',
        code: 'unexpected_error',
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage = _unexpectedFailureMessage(vpnProtocol);
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _engineFailureNotice(stealth: start.stealth),
      );
    }
    notifyListeners();
  }

  /// Replays the saved activation when there is one, otherwise enrolls this PC.
  Future<void> _runEngine(
    String token,
    _ConnectionStart start, {
    required bool identityWasReset,
    required String? attachmentDeviceId,
    int? operationId,
  }) async {
    if (vpnProtocol.usesWireGuardActivation) {
      // Stop only a tunnel that is actually active. Calling the inactive
      // OpenVPN bridge here left the next WireGuard connection waiting on
      // an unrelated native teardown after a normal disconnect.
      if (activeProtocol == VpnProtocol.openVpn) {
        await _disconnectProtocol(VpnProtocol.openVpn);
      }
      final activation = start.stealth
          ? _stealthActivation(_requestedLocation)
          : start.replay;
      if (activation != null) {
        await _connectPrepared(activation, token, operationId: operationId);
      } else {
        await _enrollAndConnect(
          token,
          identityWasReset: identityWasReset,
          attachmentDeviceId: attachmentDeviceId,
          operationId: operationId,
        );
      }
    } else if (vpnProtocol == VpnProtocol.amneziaWg) {
      if (start.replay case final replay?) {
        await _connectPrepared(replay, token, operationId: operationId);
      } else {
        await _enrollAndConnectAmneziaWg(
          token,
          identityWasReset: identityWasReset,
          operationId: operationId,
        );
      }
    } else {
      // The active tunnel was already stopped by the Disconnect action.
      // Do not send a second stop request to the other native engine on a
      // later connection attempt.
      if (activeProtocol?.usesWireGuardActivation == true) {
        await _disconnectProtocol(activeProtocol!);
      }
      await _enrollAndConnectOpenVpn(
        token,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
    }
  }

  String _unexpectedFailureMessage(VpnProtocol protocol) => switch (protocol) {
    VpnProtocol.openVpn => _openVpnNotStartedMessage,
    VpnProtocol.stealth => _stealthConnectionFailedMessage,
    VpnProtocol.wireGuard => _wireGuardPlatformErrorMessage('unexpected_error'),
    VpnProtocol.amneziaWg => _amneziaWgConnectionFailedMessage,
  };

  String _engineFailureMessage(PlatformException error) {
    // No protocol works until this is settled.
    if (isNetworkShareRefusal(error.code) ||
        const {
          'runtime_owned_by_another_user',
          'broker_busy',
          ...portableRefusalCodes,
        }.contains(error.code)) {
      return _openVpnPlatformErrorMessage(error.code);
    }
    return switch (vpnProtocol) {
      VpnProtocol.openVpn => _openVpnPlatformErrorMessage(
        error.code,
        error.details,
      ),
      VpnProtocol.wireGuard => _wireGuardPlatformErrorMessage(
        error.code,
        error.details,
      ),
      VpnProtocol.stealth => _stealthConnectionFailedMessage,
      VpnProtocol.amneziaWg => _amneziaWgFailureMessage(error),
    };
  }

  /// What a failed tunnel says over a kill switch that still blocks traffic.
  /// [stealth] when the connection was asked for Stealth, whichever protocol
  /// it ended with.
  String? _engineFailureNotice({required bool stealth}) =>
      stealth || vpnProtocol == VpnProtocol.amneziaWg
      ? errorMessage
      : _blockedFailureMessage;

  /// What the attempt relied on has been read again: the regular start
  /// applies to it, under the protection already in place. False when the
  /// attempt has settled its own outcome.
  Future<bool> _startOverIfAsked(
    int? operationId, {
    required bool identityWasReset,
    VpnProtocol? forcedProtocol,
  }) async {
    if (operationId == null || _profiles.startOverFor != operationId) {
      return false;
    }
    _profiles.startOverFor = null;
    if (_transitionConnection(operationId, VpnStatus.disconnected) &&
        _transitionConnection(operationId, VpnStatus.preparing)) {
      await _startDeviceConnection(
        identityWasReset: identityWasReset,
        forcedProtocol: forcedProtocol,
        operationId: operationId,
      );
    }
    return true;
  }

  Future<void> _enrollAndConnect(
    String token, {
    required bool identityWasReset,
    String? attachmentDeviceId,
    bool allowOpenVpnProfileRelease = true,
    bool allowAmneziaWgRelease = true,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _deviceRegistry.invalidateSnapshots();
    _nativeConnectionFailure = null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final enrolled = await _enrollWireGuard(
        token,
        attachmentDeviceId: attachmentDeviceId,
        operationId: operationId,
      );
      if (enrolled == null || !_acceptConnectionOperation(operationId)) return;
      final (:publicKey, :configuration) = enrolled;
      if (_supportsPreparedProfiles) {
        final activation = await _rememberActivation(publicKey, configuration);
        if (!_acceptConnectionOperation(operationId)) return;
        if (vpnProtocol == VpnProtocol.stealth ||
            protocolPreference == VpnProtocolPreference.automatic) {
          await _connectPrepared(
            activation,
            token,
            operationId: operationId,
            newlyEnrolled: true,
          );
          return;
        }
      } else if (vpnProtocol == VpnProtocol.stealth) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _stealthUnavailableMessage;
        return;
      }
      nativeConnectAttempted = true;
      await _connectEnrolledWireGuard(configuration, operationId: operationId);
    } on ApiException catch (error) {
      await _settleWireGuardRefusal(
        error,
        token,
        identityWasReset: identityWasReset,
        attachmentDeviceId: attachmentDeviceId,
        allowOpenVpnProfileRelease: allowOpenVpnProfileRelease,
        allowAmneziaWgRelease: allowAmneziaWgRelease,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      await _settleNativeConnectFailure(
        error,
        protocol: VpnProtocol.wireGuard,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } catch (error) {
      await _settleUnexpectedConnectFailure(
        error,
        protocol: VpnProtocol.wireGuard,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }

  /// Enrolls this PC's key, or attaches it to the device
  /// [attachmentDeviceId], and saves the binding. Null when the attempt ended
  /// here: settled, or replaced by another command.
  Future<({String publicKey, DeviceConfiguration configuration})?>
  _enrollWireGuard(
    String token, {
    required String? attachmentDeviceId,
    int? operationId,
  }) async {
    // The native bridge creates and retains the private key. Dart receives
    // the public key only, then asks the API for a short, complete tunnel
    // configuration for the selected location.
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'local_identity_ready',
    );
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      attachmentDeviceId: attachmentDeviceId,
      operationId: operationId,
    );
    if (registration == null) return null;
    final configuration = registration.configuration;
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'api_configuration_received',
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    currentDeviceId = configuration.deviceId;
    if (!await _saveDeviceBinding(
      configuration.deviceId,
      protocol: VpnProtocol.wireGuard,
      operationId: operationId,
    )) {
      // A local storage failure is not a WireGuard startup failure.
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    realDeviceLocation = _requestedLocation;
    return (publicKey: publicKey, configuration: configuration);
  }

  Future<void> _connectEnrolledWireGuard(
    DeviceConfiguration configuration, {
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
    notifyListeners();
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'native_connect_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _forgetTunnelLocation(VpnProtocol.wireGuard);
    _rememberTunnelIpv6(VpnProtocol.wireGuard, configuration.supportsIpv6);
    await _watchHandshake(_wireguard.connect(configuration));
    if (!_acceptConnectionOperation(operationId)) return;
    // The native connect call returns success only after Windows reports the
    // WireGuard service running and the requested protections are active.
    // A second SCM query from the unelevated UI can briefly be denied even
    // though that confirmed tunnel is already carrying traffic.
    if (_markNativeConnected(VpnProtocol.wireGuard, operationId: operationId)) {
      _noteUnroutedSplitTunnelRanges(VpnProtocol.wireGuard);
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'native_connect_acknowledged',
    );
  }

  /// Answers a refused enrollment: enrolls once more when what refused it can
  /// be put right, otherwise shows it.
  Future<void> _settleWireGuardRefusal(
    ApiException error,
    String token, {
    required bool identityWasReset,
    required String? attachmentDeviceId,
    required bool allowOpenVpnProfileRelease,
    required bool allowAmneziaWgRelease,
    int? operationId,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    if (attachmentDeviceId == null &&
        allowOpenVpnProfileRelease &&
        _isDeviceLocationLocked(error)) {
      if (await _enrollAfterProfileRelease(
        error,
        token,
        identityWasReset: identityWasReset,
        allowAmneziaWgRelease: allowAmneziaWgRelease,
        operationId: operationId,
      )) {
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await DiagnosticLog.recordFailure(
      area: 'wireguard',
      event: 'api_enrollment_failed',
      error: error,
      stage: 'enrollment',
    );
    if (attachmentDeviceId != null &&
        operationId != null &&
        error.apiStatus == HttpStatus.notFound &&
        !_hasLocalApiCause(error) &&
        _profiles.recoveredBy != operationId) {
      // The account may no longer hold this device: its list says so, and
      // drops the stale binding.
      _profiles.recoveredBy = operationId;
      await _readFor(operationId, refreshDevices());
      if (!_acceptConnectionOperation(operationId)) return;
      if (devicesReachable && currentDeviceId == null) {
        _profiles.startOverFor = operationId;
        return;
      }
    }
    if (error.statusCode == HttpStatus.conflict &&
        error.errorCode == 'device_identity_revoked' &&
        !identityWasReset) {
      if (attachmentDeviceId == null && !_connectionRequestedByUser) {
        await _settleRevokedDevice(operationId);
        return;
      }
      if (await _recreateWireGuardIdentityForRecovery(
        operationId: operationId,
        preserveDeviceBinding: attachmentDeviceId != null,
      )) {
        await _enrollAndConnect(
          token,
          identityWasReset: true,
          attachmentDeviceId: attachmentDeviceId,
          operationId: operationId,
        );
        return;
      }
      if (operationId != null && _connectCancelled(operationId)) return;
    }
    await _handleDeviceEnrollmentError(
      error,
      identityWasReset: identityWasReset,
      attachingWireGuardProfile: attachmentDeviceId != null,
      operationId: operationId,
    );
  }

  /// Gives back the profile that locks this device to another server, then
  /// enrolls once more. True once the attempt is over; false when an OpenVPN
  /// profile could not be given back, and the refusal stands.
  Future<bool> _enrollAfterProfileRelease(
    ApiException error,
    String token, {
    required bool identityWasReset,
    required bool allowAmneziaWgRelease,
    int? operationId,
  }) async {
    if (currentDeviceId == null) {
      await _findLockedDevice(
        token,
        protocol: VpnProtocol.wireGuard,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return true;
    }
    await _readFor(operationId, _refreshCurrentAmneziaWgProfile(token));
    if (!_acceptConnectionOperation(operationId)) return true;
    if (currentDeviceHasAmneziaWgProfile) {
      // The profile was not known when the connection started. Give it back
      // now and enroll once more on the requested server.
      if (allowAmneziaWgRelease &&
          await _releaseAmneziaWgLock(
            token,
            current: () => _acceptConnectionOperation(operationId),
          )) {
        await _enrollAndConnect(
          token,
          identityWasReset: identityWasReset,
          allowAmneziaWgRelease: false,
          operationId: operationId,
        );
        return true;
      }
      if (!_acceptConnectionOperation(operationId)) return true;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _locationChangeFailedMessage;
      return true;
    }
    // OpenVPN still holds this device's location: the expected first step of
    // a protocol switch, so neither a failure nor an incident.
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'openvpn_profile_release_required',
      code: error.diagnosticFailureCode,
      httpStatus: error.diagnosticHttpStatus,
    );
    if (await _releaseOpenVpnProfileForWireGuard(token)) {
      await _enrollAndConnect(
        token,
        identityWasReset: identityWasReset,
        allowOpenVpnProfileRelease: false,
        operationId: operationId,
      );
      return true;
    }
    return false;
  }

  /// Settles an enrollment and its connection ended by a native error.
  /// [attempted] once the tunnel of [protocol] was asked for.
  Future<void> _settleNativeConnectFailure(
    PlatformException error, {
    required VpnProtocol protocol,
    required bool attempted,
    int? operationId,
  }) async {
    if (error.code == connectionCancelledCode) {
      await _settleCancelledConnect(
        operationId,
        area: protocol.diagnosticArea,
        error: error,
      );
      return;
    }
    if (attempted &&
        error.code != 'runtime_owned_by_another_user' &&
        await _recoverFailedConnect(
          protocol,
          code: DiagnosticLog.nativeFailureCode(error.code),
          operationId: operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    final openVpn = protocol == VpnProtocol.openVpn;
    if (openVpn) _rememberOpenVpnCertificateRefusal(error.code);
    _recordNativeConnectionFailure(operationId, error.code);
    final failed = _failedProtocol(protocol);
    await DiagnosticLog.recordFailure(
      area: failed.diagnosticArea,
      event: 'native_connect_failed',
      error: error,
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = switch (failed) {
      VpnProtocol.openVpn => _openVpnPlatformErrorMessage(
        error.code,
        error.details,
      ),
      VpnProtocol.amneziaWg => _amneziaWgFailureMessage(error),
      _ => _wireGuardPlatformErrorMessage(error.code, error.details),
    };
    if (openVpn && !attempted && error.code == _openVpnIdentityUnreadableCode) {
      // Trying again would read the same lost key: the renewal prepares
      // another one beside it.
      _setOpenVpnIssue(
        DeviceEnrollmentIssueKind.openVpnIdentityUnreadable,
        _openVpnPlatformErrorMessage(_openVpnIdentityUnreadableCode),
      );
    }
    // OpenVPN too enrolls this PC with its WireGuard identity.
    if (error.code == 'key_unavailable') {
      deviceEnrollmentIssue = _localIdentityUnavailableIssue;
    }
  }

  /// [_settleNativeConnectFailure] for any other error.
  Future<void> _settleUnexpectedConnectFailure(
    Object error, {
    required VpnProtocol protocol,
    required bool attempted,
    int? operationId,
  }) async {
    if (attempted &&
        await _recoverFailedConnect(
          protocol,
          code: 'unexpected_error',
          operationId: operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    final failed = _failedProtocol(protocol);
    if (!attempted &&
        await _reportEnrollmentTransportFailure(
          error,
          area: failed.diagnosticArea,
          operationId: operationId,
        )) {
      return;
    }
    await DiagnosticLog.record(
      area: failed.diagnosticArea,
      event: 'native_connect_failed',
      code: 'unexpected_error',
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = _unexpectedFailureMessage(failed);
  }

  /// Automatic goes on from a WireGuard enrollment to AmneziaWG: its failure
  /// is named as such.
  VpnProtocol _failedProtocol(VpnProtocol enrolled) =>
      enrolled == VpnProtocol.wireGuard && vpnProtocol == VpnProtocol.amneziaWg
      ? VpnProtocol.amneziaWg
      : enrolled;

  /// True when the tunnel is up although its native call failed with [code].
  Future<bool> _recoverFailedConnect(
    VpnProtocol protocol, {
    required String code,
    int? operationId,
  }) async {
    if (!await _recoverNativeConnection(protocol, operationId: operationId)) {
      return false;
    }
    await DiagnosticLog.record(
      area: protocol.diagnosticArea,
      event: 'native_state_recovered',
      code: code,
    );
    return true;
  }

  /// The refusal is how an automatic attempt learns of the removal: the
  /// device list then records it, for the next launches too.
  Future<void> _settleRevokedDevice(int? operationId) async {
    await _readFor(operationId, refreshDevices());
    if (!_acceptConnectionOperation(operationId)) return;
    await _settleRemovedDevice(operationId);
  }

  /// Ends an enrollment, or the [renewal] of a certificate, whose API request
  /// got no answer: no tunnel was started, so the access to the service is at
  /// fault and not the VPN engine. Returns false for any other error, left to
  /// the caller.
  Future<bool> _reportEnrollmentTransportFailure(
    Object error, {
    required String area,
    bool renewal = false,
    int? operationId,
  }) async {
    final untrusted = error is TlsException;
    if (!untrusted && error is! SocketException && error is! HttpException) {
      return false;
    }
    final stage = renewal ? 'certificate_renewal' : 'enrollment';
    await DiagnosticLog.recordFailure(
      area: area,
      event: renewal ? 'certificate_renewal_failed' : 'api_enrollment_failed',
      error: error,
      stage: stage,
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return true;
    _diagnosticCandidate = DiagnosticError(
      code: untrusted ? 'tls_handshake_failed' : 'network_error',
      domain: 'api',
      operation: _diagnosticOperation,
      stage: stage,
    );
    errorMessage = untrusted
        ? 'La connexion sécurisée au service n’a pas pu être vérifiée.'
        : 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';
    return true;
  }

  Future<bool> _recreateWireGuardIdentityForRecovery({
    int? operationId,
    bool preserveDeviceBinding = false,
  }) async {
    final userId = profile?.userId;
    if (!_acceptConnectionOperation(operationId) || userId == null) {
      return false;
    }
    final epoch = _session.epoch;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
      code: 'automatic_revocation_recovery',
    );
    if (!_isCurrentSession(epoch, userId)) return false;
    try {
      await _wireguard.recreateIdentityForAccount(userId);
      // As above: a cancelled command must not leave the old device bound to
      // a key it does not know.
      if (!preserveDeviceBinding && _isCurrentSession(epoch, userId)) {
        await _forgetCurrentDeviceBinding();
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_completed',
      );
      return true;
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return false;
      }
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'identity_reset_failed',
        error: error,
      );
      return false;
    } catch (_) {
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: 'unexpected_error',
      );
      return false;
    }
  }

  /// The API keeps a logical device count of one, but an old OpenVPN
  /// credential must be revoked before WireGuard can use its fast direct node
  /// update. This never resets or exposes the WireGuard identity and retries
  /// enrollment at most once.
  Future<bool> _releaseOpenVpnProfileForWireGuard(String token) async {
    final deviceId = currentDeviceId;
    if (deviceId == null || deviceId.isEmpty) return false;
    final clock = Stopwatch()..start();
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'openvpn_profile_release_started',
    );
    try {
      await _disconnectProtocol(VpnProtocol.openVpn);
      await _api.revokeOpenVpnProfile(token: token, deviceId: deviceId);
      await _openVpn.deleteProfile();
      // The pending key goes with the profile: nothing remains to replay.
      await _forgetOpenVpnRenewalRequest();
      _forgetOpenVpnCertificate();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'openvpn_profile_release_completed',
        durationMs: clock.elapsedMilliseconds,
      );
      return true;
    } on ApiException catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (error.isUnauthorized) {
        await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      }
      return false;
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      return false;
    }
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerDevice({
    required String token,
    required String publicKey,
    String? attachmentDeviceId,
    int? operationId,
  }) async {
    final epoch = _session.epoch;
    final userId = profile?.userId;
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return null;
    if (attachmentDeviceId != null) {
      void verifyDeviceBinding() {
        if (currentDeviceId != attachmentDeviceId) {
          throw const ApiException(
            statusCode: HttpStatus.notFound,
            errorCode: 'not_found',
          );
        }
      }

      verifyDeviceBinding();
      // The server holds the location and IP families of this device.
      final configuration = await _api.attachWireGuardProfile(
        token: token,
        deviceId: attachmentDeviceId,
        publicKey: publicKey,
      );
      if (!current()) return null;
      verifyDeviceBinding();
      return (configuration: configuration, requestedDualStack: false);
    }
    final target = _requestedLocation!;
    return _registerNewActivation(token, publicKey, target, current);
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerNewActivation(
    String token,
    String publicKey,
    Location target,
    bool Function() current,
  ) async {
    final userId = profile?.userId;
    final requestDualStack =
        (currentDeviceId == null || currentDeviceId!.isEmpty) &&
        target.supportsIpv6;
    final requestedFamilies = requestDualStack ? dualStackIpFamilies : null;
    final name = await _deviceRegistry.name();
    if (!current() || _enrollmentNeedsUser) return null;
    try {
      final configuration = await _api.registerDevice(
        token: token,
        name: name,
        publicKey: publicKey,
        locationId: target.id,
        ipFamilies: requestedFamilies,
      );
      if (!current()) {
        _noteAbandonedDevice(configuration.deviceId, userId);
        return null;
      }
      return (
        configuration: configuration,
        requestedDualStack: requestDualStack,
      );
    } on ApiException catch (error) {
      if (!current()) return null;
      if (!requestDualStack ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'network',
        event: 'ipv6_enrollment_fallback',
        code: 'ipv6_unavailable',
      );
      if (!current() || _enrollmentNeedsUser) return null;
      final configuration = await _api.registerDevice(
        token: token,
        name: name,
        publicKey: publicKey,
        locationId: target.id,
      );
      if (!current()) {
        _noteAbandonedDevice(configuration.deviceId, userId);
        return null;
      }
      return (configuration: configuration, requestedDualStack: false);
    }
  }

  /// The server enrolled this PC for a command cancelled meanwhile: without
  /// a binding, only this note lets the user still remove that device.
  void _noteAbandonedDevice(String deviceId, String? userId) {
    if (currentDeviceId != null || userId == null) return;
    _deviceRegistry.abandoned = (deviceId: deviceId, userId: userId);
  }

  /// The API has already bound [deviceId] to this computer, so memory keeps
  /// the server's value for the next attempt. Fail closed: no tunnel starts
  /// while the protected store cannot persist that binding.
  Future<bool> _saveDeviceBinding(
    String deviceId, {
    required VpnProtocol protocol,
    int? operationId,
  }) async {
    try {
      await _store.saveCurrentDeviceId(deviceId);
      if (_deviceRegistry.unsavedDeviceId == deviceId) {
        _deviceRegistry.unsavedDeviceId = null;
      }
      return true;
    } on PlatformException catch (error) {
      _deviceRegistry.unsavedDeviceId = deviceId;
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: protocol.diagnosticArea,
        event: 'device_binding_failed',
        stage: 'device_binding_storage',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      // The tunnel observer cannot tell this local write from an engine
      // failure; the incident must name the protected store instead.
      final details = error.details;
      final native = details is Map ? details['win32_error'] : null;
      final windowsError = native is int && native >= 0 && native <= 0xffffffff
          ? native
          : null;
      _diagnosticCandidate = DiagnosticError(
        code: 'storage_error',
        domain: 'storage',
        operation: _diagnosticOperation,
        stage: 'storage',
        // SHGetKnownFolderPath and DPAPI failures arrive as HRESULTs.
        nativeDomain: windowsError == null
            ? null
            : windowsError >= 0x80000000
            ? 'hresult'
            : 'win32',
        nativeCode: windowsError,
      );
      _transitionConnection(operationId, VpnStatus.error);
      final message = protocol.nativeOwner == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage('storage_error')
          : _openVpnPlatformErrorMessage('storage_error');
      errorMessage = message;
      // A retained kill switch replaces errorMessage with its own notice. The
      // card keeps naming the store and offers a retry that keeps WFP armed.
      deviceEnrollmentIssue = DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.unknown,
        title: 'Connexion impossible',
        message: message,
      );
      return false;
    }
  }

  Future<({String deviceId, List<IpFamily>? profileIpFamilies})?>
  _ensureLogicalDevice(String token, {int? operationId}) async {
    final existingId = currentDeviceId;
    if (existingId != null && existingId.isNotEmpty) {
      // OpenVPN reuses the device without a new registration, so persist a
      // binding that an earlier attempt could not store before using it.
      if (existingId == _deviceRegistry.unsavedDeviceId &&
          !await _saveDeviceBinding(
            existingId,
            protocol: VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return null;
      }
      return (deviceId: existingId, profileIpFamilies: null);
    }

    // The existing WireGuard registration creates the one logical device.
    // It is deliberately not connected here: OpenVPN will use its profile on
    // this exact device, preserving the global two-device limit.
    _deviceRegistry.invalidateSnapshots();
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      operationId: operationId,
    );
    if (registration == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    final configuration = registration.configuration;
    currentDeviceId = configuration.deviceId;
    if (!await _saveDeviceBinding(
      configuration.deviceId,
      protocol: VpnProtocol.openVpn,
      operationId: operationId,
    )) {
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    realDeviceLocation = _requestedLocation;
    if (_stealth.version != null) {
      await _rememberActivation(publicKey, configuration);
      if (!_acceptConnectionOperation(operationId)) return null;
    }
    return (
      deviceId: configuration.deviceId,
      profileIpFamilies: registration.requestedDualStack
          ? dualStackIpFamilies
          : null,
    );
  }

  Future<void> _enrollAndConnectOpenVpn(
    String token, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _nativeConnectionFailure = null;
    // A manual switch to OpenVPN changes the WFP owner before any OpenVPN
    // control-plane request. The native swap keeps all non-FuzeVPN traffic
    // blocked while this process obtains the replacement activation profile.
    if (_preparesConnectionNetworkProtection &&
        _retainedProtectionProtocol != VpnProtocol.openVpn &&
        !await _prepareConnectionNetworkProtection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'profile_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final logicalDevice = await _ensureLogicalDevice(
        token,
        operationId: operationId,
      );
      if (logicalDevice == null) return;
      final deviceId = logicalDevice.deviceId;
      if (!_acceptConnectionOperation(operationId)) return;
      final prepared = await _openVpnActivationForConnection(
        token: token,
        deviceId: deviceId,
        ipFamilies: logicalDevice.profileIpFamilies,
        operationId: operationId,
      );
      if (prepared == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'api_activation_received',
      );
      nativeConnectAttempted = true;
      await _connectOpenVpnActivation(prepared, operationId: operationId);
    } on ApiException catch (error) {
      await _settleOpenVpnRefusal(
        error,
        token,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      await _settleNativeConnectFailure(
        error,
        protocol: VpnProtocol.openVpn,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } catch (error) {
      await _settleUnexpectedConnectFailure(
        error,
        protocol: VpnProtocol.openVpn,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }

  Future<void> _connectOpenVpnActivation(
    ({OpenVpnActivation activation, bool renewed}) prepared, {
    int? operationId,
  }) async {
    final activation = prepared.activation;
    if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
    notifyListeners();
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'native_connect_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _forgetTunnelLocation(VpnProtocol.openVpn);
    _rememberTunnelIpv6(VpnProtocol.openVpn, activation.supportsIpv6);
    await _replacingAmneziaWgEngine(
      () => _openVpn.importAndConnect(activation),
      operationId: operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    // importAndConnect succeeds only after OpenVPN Core emitted CONNECTED,
    // installed network protection and imported the identity atomically.
    // Do not turn that confirmation into a false GUI error with an immediate
    // second IPC query while the broker is rotating its pipe instance.
    if (_markNativeConnected(VpnProtocol.openVpn, operationId: operationId)) {
      _noteUnroutedSplitTunnelRanges(VpnProtocol.openVpn);
    }
    // A renewed certificate connected: its pending key is the active one.
    // A tunnel started with the current certificate after a failed renewal
    // keeps the pending CSR for the next attempt.
    if (prepared.renewed) await _forgetOpenVpnRenewalRequest();
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'native_connect_acknowledged',
    );
  }

  /// [_settleWireGuardRefusal] for OpenVPN.
  Future<void> _settleOpenVpnRefusal(
    ApiException error,
    String token, {
    required bool identityWasReset,
    int? operationId,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    if (currentDeviceId == null && _isDeviceLocationLocked(error)) {
      if (await _findLockedDevice(
        token,
        protocol: VpnProtocol.openVpn,
        operationId: operationId,
      )) {
        _profiles.startOverFor = operationId;
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await DiagnosticLog.recordFailure(
      area: 'openvpn',
      event: 'api_enrollment_failed',
      error: error,
      stage: 'enrollment',
    );
    if (error.statusCode == HttpStatus.conflict &&
        error.errorCode == 'device_identity_revoked' &&
        !identityWasReset) {
      if (!_connectionRequestedByUser) {
        await _settleRevokedDevice(operationId);
        return;
      }
      if (await _recreateWireGuardIdentityForRecovery(
        operationId: operationId,
      )) {
        // A remote device removal invalidates the shared logical-device
        // identity. Remove the old OpenVPN material before creating the new
        // device and CSR, then retry the same protocol once.
        await _safe<void>(_openVpn.deleteProfile());
        await _forgetOpenVpnRenewalRequest();
        await _enrollAndConnectOpenVpn(
          token,
          identityWasReset: true,
          operationId: operationId,
        );
        return;
      }
      if (operationId != null && _connectCancelled(operationId)) return;
    }
    await _handleOpenVpnError(
      error,
      identityWasReset: identityWasReset,
      operationId: operationId,
    );
  }

  /// Returns the activation this connection imports, and whether it is a
  /// renewed one. A certificate that expires within [_openVpnRenewalWindow],
  /// has expired, was refused by the server or still has a renewal pending is
  /// renewed first, and the tunnel starts with the renewed one. Otherwise
  /// creating the profile with the active key replays the stored certificate
  /// for free, and its date decides. When a renewal that was only due fails
  /// without saying anything against the current certificate (no answer, a
  /// server error, the hourly limit, a node still applying), the tunnel
  /// starts with that certificate while it is still valid; the pending CSR
  /// stays for the next attempt.
  Future<({OpenVpnActivation activation, bool renewed})?>
  _openVpnActivationForConnection({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    String? pendingCsr;
    if (_openVpnRenewalRequestedDeviceId == deviceId) {
      pendingCsr = await _pendingOpenVpnRenewalCsr(deviceId, operationId);
      if (!_acceptConnectionOperation(operationId)) return null;
    }
    var trigger = _openVpnRenewalTrigger(deviceId);
    OpenVpnActivation? current;
    // False once the server refused the active key's creation: its
    // certificate is no longer one to fall back on.
    var currentUsable = true;
    if (trigger == null) {
      try {
        current = await _currentOpenVpnActivation(
          token: token,
          deviceId: deviceId,
          ipFamilies: ipFamilies,
          operationId: operationId,
        );
        if (current == null || !_acceptConnectionOperation(operationId)) {
          return null;
        }
        trigger = _openVpnRenewalTrigger(deviceId);
        if (trigger == null) return (activation: current, renewed: false);
      } on ApiException catch (error) {
        // The server no longer recovers an expired certificate for its own
        // CSR, or keeps the profile for a key this device lost, and refuses
        // the creation: only a renewal replaces that certificate.
        if (error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'openvpn_profile_exists' ||
            !_acceptConnectionOperation(operationId)) {
          rethrow;
        }
        trigger = 'automatic';
        currentUsable = false;
      }
    }
    final operationBefore = _diagnosticOperation;
    try {
      final renewed = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        trigger: trigger,
        csrPem: pendingCsr,
        operationId: operationId,
      );
      return renewed == null ? null : (activation: renewed, renewed: true);
    } catch (error) {
      // Only a renewal that was due, not one of an expired or refused
      // certificate, and only a failure that leaves the current certificate
      // as it was.
      if (trigger != 'automatic' ||
          !currentUsable ||
          !_openVpnRenewalFailureTransient(error) ||
          // Known only while the active key is the one whose certificate was
          // read in this process: a renewal that replaced the local identity
          // forgot it.
          !_openVpnCertificateKnownValid(deviceId) ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      // Without [current], a renewal left pending by an earlier attempt was
      // tried first: creating the profile with the active key replays its
      // certificate for free while the server still holds it. If the server
      // stored the renewal meanwhile, it refuses, and the renewal's failure
      // stands.
      final fallback =
          current ??
          await _safe<OpenVpnActivation?>(
            _currentOpenVpnActivation(
              token: token,
              deviceId: deviceId,
              ipFamilies: ipFamilies,
              operationId: operationId,
            ),
          );
      if (!_acceptConnectionOperation(operationId)) return null;
      if (fallback == null || !fallback.notAfter.isAfter(_now())) rethrow;
      // The renewal's failure is not this connection's outcome: a native
      // failure of the tunnel that follows is reported as itself.
      _diagnosticCandidate = null;
      _diagnosticOperation = operationBefore;
      return (activation: fallback, renewed: false);
    }
  }

  /// The CSR of the pending key. Its marker is forgotten when that key is no
  /// longer the marked one.
  Future<String?> _pendingOpenVpnRenewalCsr(
    String deviceId,
    int? operationId,
  ) async {
    final csrPem = await _openVpn.renewCsr(
      accountId: profile!.userId,
      deviceId: deviceId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final marked = _openVpnRenewalCsrSha256;
    if (marked != null && marked != _csrSha256(csrPem)) {
      // The marked key is gone: a connection this window did not see
      // promoted it, or it was lost. Nothing is left to replay.
      await _forgetOpenVpnRenewalRequest();
    }
    return csrPem;
  }

  /// Creates the profile with the active key, which replays its stored
  /// certificate for free, and records that certificate's date.
  Future<OpenVpnActivation?> _currentOpenVpnActivation({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    final String csrPem;
    try {
      csrPem = await _openVpn.getOrCreateCsr(
        accountId: profile!.userId,
        deviceId: deviceId,
      );
      _openVpnIdentityUnreadable = false;
    } on PlatformException catch (error) {
      _openVpnIdentityUnreadable = error.code == _openVpnIdentityUnreadableCode;
      rethrow;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(area: 'openvpn', event: 'local_identity_ready');
    final created = await _createReadyOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
      operationId: operationId,
    );
    if (created == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    _openVpnCertificate = (deviceId: deviceId, notAfter: created.notAfter);
    return created;
  }

  /// A renewal failure that says nothing against the current certificate:
  /// no answer, a server error, the hourly limit (from the server or still
  /// running here) or a node still applying an earlier change.
  static bool _openVpnRenewalFailureTransient(Object error) {
    if (error is IOException || error is TimeoutException) return true;
    if (error is! ApiException) return false;
    // Only the readiness wait answers a pending renewal with Retry-After,
    // once the server has stored the pending CSR and revoked the current
    // certificate: nothing is left to fall back on.
    if (error.errorCode == 'openvpn_operation_pending' &&
        error.retryAfterSeconds != null) {
      return false;
    }
    final status = error.statusCode;
    return error.apiStatus == null ||
        status >= HttpStatus.internalServerError ||
        status == HttpStatus.tooManyRequests ||
        (status == HttpStatus.conflict &&
            error.errorCode == 'openvpn_operation_pending');
  }

  /// Why [deviceId]'s certificate is renewed before a tunnel uses it, in the
  /// support report's vocabulary, or null when it need not be.
  String? _openVpnRenewalTrigger(String deviceId) {
    final refusal = _openVpnCertificateRefusal;
    if (refusal != null && refusal.deviceId == deviceId) {
      return refusal.trigger;
    }
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    if (notAfter != null && !notAfter.isAfter(_now())) {
      return 'certificate_expired';
    }
    if ((notAfter != null &&
            !notAfter.isAfter(_now().add(_openVpnRenewalWindow))) ||
        _openVpnRenewalRequestedDeviceId == deviceId) {
      return 'automatic';
    }
    return null;
  }

  /// The certificate the broker would replay must be renewed first, which
  /// only the control plane can do.
  bool get _openVpnRenewalDueForReconnect {
    final deviceId = currentDeviceId;
    return profile != null &&
        deviceId != null &&
        _openVpnRenewalTrigger(deviceId) != null;
  }

  DateTime? _knownOpenVpnNotAfter(String? deviceId) {
    final certificate = _openVpnCertificate;
    return certificate != null && certificate.deviceId == deviceId
        ? certificate.notAfter
        : null;
  }

  bool _openVpnCertificateKnownValid(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId)?.isAfter(_now()) ?? false;

  // Whole days of validity left: the only certificate detail ever traced.
  int? _validityDays(DateTime? notAfter) {
    if (notAfter == null) return null;
    final remaining = notAfter.difference(_now());
    return remaining.isNegative ? 0 : remaining.inDays;
  }

  static String _csrSha256(String csrPem) =>
      sha256.convert(utf8.encode(csrPem)).toString();

  /// A server that refused this device's certificate makes the next attempt
  /// renew it instead of using it again.
  void _rememberOpenVpnCertificateRefusal(String code) {
    final trigger = _openVpnCertificateRefusals[code];
    final deviceId = currentDeviceId;
    if (trigger != null && deviceId != null) {
      _openVpnCertificateRefusal = (deviceId: deviceId, trigger: trigger);
    }
  }

  /// The local identity is gone: nothing known of its certificate applies.
  void _forgetOpenVpnCertificate() {
    _openVpnCertificate = null;
    _openVpnCertificateRefusal = null;
  }

  Future<void> _loadOpenVpnRenewalRequest() async {
    final stored = await _safe(_store.openVpnRenewalDeviceId());
    if (_disposed || stored == null) return;
    final deviceId = currentDeviceId;
    if (deviceId != null && deviceId != stored) {
      unawaited(_safe<void>(_store.clearOpenVpnRenewalDeviceId()));
      return;
    }
    final csrSha256 = await _safe(_store.openVpnRenewalCsrSha256());
    if (_disposed ||
        _openVpnRenewalRequestedDeviceId != null ||
        (currentDeviceId != null && currentDeviceId != stored)) {
      return;
    }
    _openVpnRenewalRequestedDeviceId = stored;
    _openVpnRenewalCsrSha256 = csrSha256;
  }

  // A failed write keeps the marker in memory, which still covers this run.
  Future<void> _rememberOpenVpnRenewalRequest(
    String deviceId,
    String csrSha256,
  ) async {
    _openVpnRenewalRequestedDeviceId = deviceId;
    _openVpnRenewalCsrSha256 = csrSha256;
    await _safe<void>(
      _store.saveOpenVpnRenewalDeviceId(deviceId, csrSha256: csrSha256),
    );
  }

  Future<void> _forgetOpenVpnRenewalRequest() async {
    if (_openVpnRenewalRequestedDeviceId == null) return;
    _openVpnRenewalRequestedDeviceId = null;
    _openVpnRenewalCsrSha256 = null;
    await _safe<void>(_store.clearOpenVpnRenewalDeviceId());
  }

  /// Requests a certificate for the pending key ([csrPem] when already read).
  /// The native layer promotes that key only once a tunnel using the
  /// certificate reports CONNECTED; until then a repeated request sends the
  /// same pending CSR, which the server answers for free. The marker is
  /// persisted before the request. When the server answers that the
  /// certificate it issued for that key has expired, the local identity is
  /// replaced and a single renewal with a new key follows. [trigger] is set
  /// for automatic renewals only. Failures are rethrown, with the marker and
  /// the active identity kept for the next attempt.
  Future<OpenVpnActivation?> _requestOpenVpnRenewal({
    required String token,
    required String deviceId,
    String? trigger,
    String? csrPem,
    int? operationId,
  }) async {
    final previousOperation = _diagnosticOperation;
    _diagnosticOperation = 'renew';
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'started',
      code: trigger,
      stage: 'certificate_renewal',
      count: _validityDays(notAfter),
    );
    try {
      for (var attempt = 1; ; attempt++) {
        final pendingCsr =
            csrPem ??
            await _openVpn.renewCsr(
              accountId: profile!.userId,
              deviceId: deviceId,
            );
        csrPem = null;
        if (!_acceptConnectionOperation(operationId)) return null;
        // Recorded before the request: the server may issue the certificate,
        // and revoke the previous one, without its answer ever arriving.
        await _rememberOpenVpnRenewalRequest(deviceId, _csrSha256(pendingCsr));
        if (!_acceptConnectionOperation(operationId)) return null;
        try {
          final renewed = await _openVpnProfileWithPendingRetries(
            token: token,
            deviceId: deviceId,
            csrPem: pendingCsr,
            renew: true,
            operationId: operationId,
          );
          if (renewed == null || !_acceptConnectionOperation(operationId)) {
            return null;
          }
          _openVpnCertificate = (
            deviceId: deviceId,
            notAfter: renewed.notAfter,
          );
          _openVpnCertificateRefusal = null;
          _diagnosticOperation = previousOperation;
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'completed',
            code: trigger,
            stage: 'certificate_renewal',
            count: _validityDays(renewed.notAfter),
          );
          return renewed;
        } on ApiException catch (error) {
          if (attempt > 1 ||
              error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_renewal_expired' ||
              !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          await DiagnosticLog.recordFailure(
            area: 'openvpn',
            event: 'attempt_failed',
            error: error,
            stage: 'certificate_renewal',
            attempt: attempt,
          );
          // The certificate issued for this pending key expired before any
          // tunnel used it, and the server only signs it again: both local
          // keys are discarded so that a new one obtains a certificate.
          await _openVpn.deleteProfile();
          _forgetOpenVpnCertificate();
          await _forgetOpenVpnRenewalRequest();
          if (!_acceptConnectionOperation(operationId)) return null;
        }
      }
    } on ApiException catch (error) {
      if (_acceptConnectionOperation(operationId)) {
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'certificate_renewal_failed',
          error: error,
          stage: 'certificate_renewal',
          count: _validityDays(notAfter),
        );
        _diagnosticCandidate = _apiFailureDiagnostic(
          error,
          operation: 'renew',
          stage: 'certificate_renewal',
        );
        if (error.apiStatus == HttpStatus.notFound) {
          // No profile is left to renew: the next attempt creates one, with
          // a new key when the lost one would stop it again.
          if (_openVpnIdentityUnreadable) {
            await _safe<void>(_openVpn.deleteProfile());
          }
          await _forgetOpenVpnRenewalRequest();
          _forgetOpenVpnCertificate();
        }
      }
      rethrow;
    }
  }

  /// The target OpenVPN agent polls periodically. If the API has committed the
  /// profile but has not received the target acknowledgement yet, retry the
  /// exact same CSR a bounded number of times. This is idempotent and never
  /// regenerates or exposes the native private key.
  Future<OpenVpnActivation?> _createReadyOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    try {
      return await _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        ipFamilies: ipFamilies,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      if (ipFamilies == null ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'ipv6_profile_fallback',
        code: 'ipv6_unavailable',
      );
      return _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        operationId: operationId,
      );
    }
  }

  /// Creates the profile, or with [renew] renews its certificate. A server
  /// that answered 429 with Retry-After is sent neither before that instant:
  /// the attempt fails at once with the same answer.
  Future<OpenVpnActivation?> _openVpnProfileWithPendingRetries({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    bool renew = false,
    int? operationId,
  }) async {
    // The server holds each request for several seconds while it waits for
    // the agent, so the bound is elapsed time rather than an attempt count.
    // The attempt cap still ends the wait if a test's time stands still.
    const pendingBudget = Duration(seconds: 45);
    const maxAttempts = 6;
    final started = _elapsed();
    var progressShown = false;
    try {
      for (var attempt = 1; ; attempt++) {
        if (!_acceptConnectionOperation(operationId)) return null;
        final blocked = _openVpnRequestsBlocked;
        // Creating the profile of a certificate known to be valid replays it,
        // which the server never counts or limits.
        if (blocked != null &&
            blocked.deviceId == deviceId &&
            blocked.pause.isActive &&
            (renew || !_openVpnCertificateKnownValid(deviceId))) {
          throw ApiException(
            statusCode: HttpStatus.tooManyRequests,
            errorCode: 'rate_limited',
            retryAfterSeconds: blocked.pause.remainingSeconds,
          );
        }
        try {
          return await (renew
              ? _api.renewOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                )
              : _api.createOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                  ipFamilies: ipFamilies,
                ));
        } on ApiException catch (error) {
          final retryAfter = error.retryAfterSeconds;
          if (error.apiStatus == HttpStatus.tooManyRequests &&
              retryAfter != null) {
            _openVpnRequestsBlocked = (
              deviceId: deviceId,
              pause: TimedPause(Duration(seconds: retryAfter), _elapsed),
            );
          }
          if (error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_operation_pending' ||
              // A request is pending for free only in the readiness wait,
              // which always sends Retry-After, or (a creation with
              // ip_families) in the IPv6 configuration before the server
              // counts it. Otherwise another operation of this device refused
              // it after the server counted it, and would count it again.
              (retryAfter == null && (renew || ipFamilies == null))) {
            rethrow;
          }
          if (!_acceptConnectionOperation(operationId)) return null;
          final delay = Duration(
            seconds: (error.retryAfterSeconds ?? 3).clamp(0, 10),
          );
          final spent = _elapsed() - started;
          final elapsedMs = spent.inMilliseconds;
          if (attempt >= maxAttempts || spent + delay > pendingBudget) {
            await DiagnosticLog.record(
              area: 'openvpn',
              event: 'profile_pending_exhausted',
              attempt: attempt,
              durationMs: elapsedMs,
            );
            rethrow;
          }
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'profile_pending_wait',
            attempt: attempt,
            // The server's hint itself, absent without Retry-After. The
            // applied delay follows from consecutive wait timestamps.
            count: error.retryAfterSeconds,
            durationMs: elapsedMs,
          );
          if (!progressShown &&
              _acceptConnectionOperation(operationId) &&
              killSwitchEnabled &&
              _retainedProtectionProtocol == VpnProtocol.openVpn) {
            // Traffic is already blocked and the only action left is
            // Disconnect, which cancels this wait: say that the preparation
            // continues instead of appearing stuck.
            progressShown = true;
            errorMessage = _openVpnPreparationProgressMessage;
            notifyListeners();
          }
          await _pauseWhile(
            () => _acceptConnectionOperation(operationId),
            delay,
          );
        }
      }
    } finally {
      // The activation, the failure or the restored kill switch states the
      // outcome. No other command can own this notice while this one runs,
      // and an interruption (an explicit stop, a sign-out, an expiry) must
      // not leave it behind.
      if (progressShown && errorMessage == _openVpnPreparationProgressMessage) {
        errorMessage = null;
      }
    }
  }

  Future<void> renewOpenVpnProfile() {
    final wasConnected = vpnStatus == VpnStatus.connected;
    return _runConnectionCommand(
      _renewOpenVpnProfile,
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _renewOpenVpnProfile(int operationId) async {
    final (:token, :unreadable) = await _readSessionBeforePreparation(
      operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _diagnosticOperation = 'renew';
    final deviceId = currentDeviceId;
    if (token == null || profile == null || deviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = unreadable
          ? _sessionUnreadableMessage
          : 'Connectez-vous avant de renouveler le profil OpenVPN.';
      notifyListeners();
      return;
    }
    var nativeConnectAttempted = false;
    var preparationRefused = false;
    try {
      if (!await _suspendForOpenVpnRenewal(operationId)) {
        // Its cause and what it left retained are already shown.
        preparationRefused = true;
        return;
      }
      final activation = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        operationId: operationId,
      );
      if (activation == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _forgetTunnelLocation(VpnProtocol.openVpn);
      _rememberTunnelIpv6(VpnProtocol.openVpn, activation.supportsIpv6);
      await _openVpn.importAndConnect(activation);
      if (!_acceptConnectionOperation(operationId)) return;
      if (_markNativeConnected(VpnProtocol.openVpn, operationId: operationId)) {
        _noteUnroutedSplitTunnelRanges(VpnProtocol.openVpn);
      }
      await _forgetOpenVpnRenewalRequest();
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleOpenVpnError(error, operationId: operationId);
    } catch (error) {
      await _settleFailedOpenVpnRenewal(
        error,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } finally {
      if (!preparationRefused &&
          _acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: _blockedRenewalMessage,
        );
      }
      notifyListeners();
    }
  }

  /// Settles a renewal ended by anything but an answer of the API.
  /// [attempted] once its tunnel was asked for.
  Future<void> _settleFailedOpenVpnRenewal(
    Object error, {
    required bool attempted,
    required int operationId,
  }) async {
    final native = error is PlatformException ? error : null;
    if (native != null && native.code == connectionCancelledCode) {
      // The renewal then shows a retained kill switch calmly.
      await _settleCancelledConnect(
        operationId,
        area: 'openvpn',
        error: native,
      );
      return;
    }
    if (attempted &&
        native?.code != 'runtime_owned_by_another_user' &&
        await _recoverNativeConnection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return;
    }
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    if (!attempted &&
        await _reportEnrollmentTransportFailure(
          error,
          area: 'openvpn',
          renewal: true,
          operationId: operationId,
        )) {
      return;
    }
    if (native != null) {
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: native,
      );
    } else {
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        code: 'unexpected_error',
      );
    }
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = _openVpnRenewalFailureMessage(native?.code, native?.details);
  }

  static const _openVpnRenewalFailedMessage =
      'Le profil OpenVPN n’a pas pu être renouvelé.';

  /// [_blockedFailureMessage] for a renewal: without a known cause, or with
  /// a card that holds it, the notice says that the renewal failed.
  String get _blockedRenewalMessage {
    final cause = _blockedFailureMessage;
    return cause == null || cause == _openVpnRenewalFailedMessage
        ? 'Le renouvellement OpenVPN a échoué. Le kill switch bloque toujours le trafic réseau.'
        : cause;
  }

  String _openVpnRenewalFailureMessage(String? code, [Object? details]) {
    // The native fallback code names no cause either.
    if (code == null || code == 'openvpn_connection_failed') {
      return _openVpnRenewalFailedMessage;
    }
    final cause = _openVpnPlatformErrorMessage(code, details);
    return cause == openVpnUnidentifiedErrorMessage
        ? _openVpnRenewalFailedMessage
        : cause;
  }

  /// A renewal is another connection attempt: arm the OpenVPN-owned policy
  /// before stopping an existing tunnel or contacting the control plane.
  /// When OpenVPN already owns WFP, suspend its runtime without releasing
  /// the freshly prepared filters. A WireGuard stop cannot release them
  /// after the atomic owner transfer to OpenVPN.
  Future<bool> _suspendForOpenVpnRenewal(int operationId) async {
    final protocolToStop = activeProtocol ?? _retainedProtectionProtocol;
    if (!await _prepareConnectionNetworkProtection(
      VpnProtocol.openVpn,
      operationId: operationId,
    )) {
      return false;
    }
    if (_preparesConnectionNetworkProtection) {
      if (protocolToStop?.nativeOwner == VpnProtocol.wireGuard) {
        await _disconnectProtocol(protocolToStop!);
      } else if (protocolToStop == VpnProtocol.openVpn) {
        await _openVpn.suspendForMigration();
        _openVpnEngineMayRun = false;
      }
    } else {
      await _disconnectActiveTunnel();
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _forgetActiveTunnel();
    return _transitionConnection(operationId, VpnStatus.preparing);
  }

  /// Renewal is offered under the same conditions as a retry, except that a
  /// connected tunnel is acceptable: the renewal suspends it under its kill
  /// switch before connecting with the new certificate.
  bool get canRenewOpenVpnProfile =>
      profile != null &&
      currentDeviceId != null &&
      !isConnectionBusy &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      (_retainedProtectionProtocol == null || _retainedProtectionBlocksTraffic);

  /// Answers a revoked OpenVPN profile, which the server refuses to renew:
  /// the local identity (active and pending keys) is deleted and a new one
  /// enrolls through a normal connection, as after a device identity
  /// revocation.
  Future<void> replaceRevokedOpenVpnProfile() {
    if (!canRenewOpenVpnProfile) return Future<void>.value();
    return _runConnectionCommand(
      _replaceRevokedOpenVpnProfile,
      initialState: vpnStatus == VpnStatus.connected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _replaceRevokedOpenVpnProfile(int operationId) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (profile == null || currentDeviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      notifyListeners();
      return;
    }
    try {
      if (activeProtocol != null &&
          !await _suspendForOpenVpnRenewal(operationId)) {
        return;
      }
      await _openVpn.deleteProfile();
    } catch (error) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
        stage: 'certificate_renewal',
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage = _openVpnRenewalFailureMessage(
        error is PlatformException ? error.code : null,
      );
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _blockedRenewalMessage,
      );
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _forgetOpenVpnRenewalRequest();
    _forgetOpenVpnCertificate();
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    // As after a retry: never leave an idle state over blocked traffic.
    if (_idleOverRetainedProtection(operationId)) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
  }

  bool _markNativeConnected(
    VpnProtocol protocol, {
    int? operationId,
    bool cached = false,
  }) {
    if (!_transitionConnection(operationId, VpnStatus.connected)) return false;
    _runtimeInteractionStarted = true;
    _clearRuntimeVerification();
    _disconnectUnconfirmed = false;
    // A tunnel is up: a runtime holds it.
    _runtimeAbsentObserved = false;
    activeProtocol = protocol;
    _retainedProtectionProtocol = null;
    if (!cached) _serviceCacheOutdated = false;
    if (!cached && _requestedLocation != null) {
      _knownTunnelLocationIds[protocol] = _requestedLocation!.id;
      _cachedLocationId = _requestedLocation!.id;
    }
    tunnelLocationId = _knownTunnelLocationIds[protocol];
    _noteTunnelClock(protocol, fresh: !cached);
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    _tunnelHealthUnconfirmed = false;
    _interruptedOwner = null;
    if (_automaticReconnectIntent != null && !_automaticReconnectInProgress) {
      // Connected by something else than the recovery, such as the end of a
      // server change: an attempt still planned would restart this tunnel.
      _cancelAutomaticReconnect();
    }
    _automaticReconnectLocation = null;
    _connectivityCycleRestarts = 0;
    connectedAt = _now();
    _preferences.recordRecent(
      tunnelLocationId,
      attested: _cachedLocationId == tunnelLocationId,
    );
    _splitTunnelNotice = null;
    _tunnelFound = cached;
    _foundKillSwitch = null;
    _resumedKillSwitch = false;
    _foundUnroutedRanges = null;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    // A refused server change is over once a tunnel is up. One still being
    // followed, or about to be resumed, keeps its notice.
    if (!isLocationMigrationActive &&
        (!_migration.hasScheduledPoll || _migration.unidentified != null)) {
      locationMigrationError = null;
    }
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    return true;
  }

  String _wireGuardPlatformErrorMessage(String code, [Object? details]) =>
      wireGuardPlatformErrorMessage(code, details);

  /// Reads what the service already said of the tunnel [protocol] it was
  /// found running; null for no tunnel.
  void _noteFoundTunnel(VpnProtocol? protocol) {
    _restoreSplitAppsNotice(protocol);
    _tunnelFound = protocol != null;
    _readFoundTunnel(_nativeProtectionStates[protocol?.nativeOwner]);
  }

  void _readFoundTunnel(NetworkProtectionStatus? status) {
    final own =
        status != null &&
        status.phase == 'tunnel' &&
        !status.ownedByAnotherUser;
    _foundKillSwitch = own ? status.killSwitch : null;
    _foundUnroutedRanges = own ? status.unroutedRanges : null;
  }

  void _restoreSplitAppsNotice(VpnProtocol? protocol) {
    final status = _nativeProtectionStates[protocol?.nativeOwner];
    final state = status?.splitAppsState;
    if (protocol == null) {
      _splitTunnelNotice = null;
    } else if (status?.ownedByAnotherUser == false && state != null) {
      _splitTunnelNotice = state == SplitAppsState.applied
          ? null
          : splitTunnelAppsUnavailableMessage;
    }
  }

  static const _splitTunnelRangesUnroutedMessage =
      splitTunnelRangesUnroutedMessage;

  bool get _includesIpv6Ranges =>
      splitTunnel.effectiveMode == 'include' &&
      splitTunnel.includedRanges.any((range) => range.isIpv6);

  /// The connect reply names the ranges without a route. For a tunnel found
  /// already running or whose reply was lost, the state of the service does.
  /// An older service only names them in the reply: the notice is then derived
  /// from what is known of that tunnel, since they stay blocked all the same.
  String? get _unroutedRangesNotice {
    final protocol = activeProtocol;
    if (protocol == null ||
        protocol == VpnProtocol.amneziaWg ||
        runtimeOwnedByAnotherUser) {
      return null;
    }
    if (_foundUnroutedRanges case final ranges?) {
      return ranges.isEmpty ? null : _splitTunnelRangesUnroutedMessage;
    }
    if (!_includesIpv6Ranges) return null;
    return _tunnelCarriesIpv6(protocol) == false
        ? _splitTunnelRangesUnroutedMessage
        : null;
  }

  /// Null when unknown, for example an older IPv4 profile on a location that
  /// now offers IPv6: nothing is claimed then.
  bool? _tunnelCarriesIpv6(VpnProtocol protocol) {
    final known = _tunnelIpv6[protocol.nativeOwner];
    if (known != null) return known;
    final cache = _stealth.cache;
    if (protocol.usesWireGuardActivation &&
        cache != null &&
        cache.configuration.deviceId == currentDeviceId) {
      return cache.configuration.supportsIpv6;
    }
    if (isLocationMigrationActive) return null;
    // A device has one server: without IPv6 there, its tunnel has none.
    final id = tunnelLocationId ?? realDeviceLocation?.id;
    final location = locations.where((item) => item.id == id).firstOrNull;
    return location != null && !location.supportsIpv6 ? false : null;
  }

  void _rememberTunnelIpv6(VpnProtocol protocol, bool carried) =>
      _tunnelIpv6[protocol.nativeOwner] = carried;

  /// A connect succeeded but some included ranges have no route: they
  /// stay blocked outside the tunnel; or the excluded applications could not
  /// be excluded, which matters more. Shown as a notice on the connection.
  /// AmneziaWG has no split tunnel.
  void _noteUnroutedSplitTunnelRanges(VpnProtocol connected) {
    if (vpnStatus != VpnStatus.connected) return;
    final (ranges, appsUnavailable) = connected == VpnProtocol.openVpn
        ? (
            _openVpn.unroutedSplitTunnelRanges,
            _openVpn.splitTunnelAppsUnavailable,
          )
        : (
            _wireguard.unroutedSplitTunnelRanges,
            _wireguard.splitTunnelAppsUnavailable,
          );
    if (activeProtocol case final protocol? when _includesIpv6Ranges) {
      _rememberTunnelIpv6(protocol, ranges.isEmpty);
    }
    _splitTunnelNotice = appsUnavailable
        ? splitTunnelAppsUnavailableMessage
        : ranges.isNotEmpty
        ? _splitTunnelRangesUnroutedMessage
        : null;
  }

  String _openVpnPlatformErrorMessage(String code, [Object? details]) =>
      openVpnPlatformErrorMessage(code, details);

  bool _markNativeDisconnected({int? operationId}) {
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _clearRuntimeVerification();
    _runtimeInteractionStarted = false;
    _profiles.removalEndedVpn = false;
    _splitTunnelNotice = null;
    _tunnelIpv6.clear();
    activeProtocol = null;
    _retainedProtectionProtocol = null;
    // Nothing is retained: whether a runtime exists no longer matters, and
    // the next protection status says it again. A block read before the end
    // of this VPN is over as well: left here, it would still have the next
    // connection prepared, without a kill switch to ask for it. Only another
    // account releases its own.
    _nativeProtectionStates.removeWhere(
      (_, status) => status?.ownedByAnotherUser != true,
    );
    _nativeProtectionPresence.clear();
    _runtimeAbsentObserved = false;
    _disconnectUnconfirmed = false;
    _tunnelHealthUnconfirmed = false;
    _interruptedOwner = null;
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    tunnelLocationId = null;
    connectedAt = null;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    return true;
  }

  /// A privileged tunnel command may complete after its IPC response is lost.
  /// The native broker publishes one non-sensitive status bit per protocol, so
  /// recover that confirmed state instead of displaying a false failure.
  Future<bool> _recoverNativeConnection(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      if (!_acceptConnectionOperation(operationId)) return false;
      try {
        final connected = await _isTunnelStillConnected(protocol);
        if (connected) {
          return _markNativeConnected(
            protocol,
            operationId: operationId,
            cached: true,
          );
        }
      } catch (_) {
        // The broker can be rotating its pipe/status handles. Retry briefly.
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  Future<bool> _recoverNativeDisconnection(VpnProtocol protocol) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      try {
        final connected = protocol.nativeOwner == VpnProtocol.wireGuard
            ? await _wireguard.isConnected()
            : await _openVpn.isConnected();
        final protectionActive = protocol.nativeOwner == VpnProtocol.wireGuard
            ? await _wireguard.isNetworkProtectionActive()
            : await _openVpn.isNetworkProtectionActive();
        if (!connected && !protectionActive) {
          if (_retainedProtectionProtocol?.nativeOwner ==
              protocol.nativeOwner) {
            _retainedProtectionProtocol = null;
          }
          return true;
        }
      } catch (_) {
        // The status event can be recreated while the broker is stopping.
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  Future<void> _handleOpenVpnError(
    ApiException error, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = null;
    switch (error.errorCode) {
      case 'openvpn_profile_exists':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileExists,
          'Un profil OpenVPN existe déjà pour cet appareil.',
        );
        return;
      case 'openvpn_profile_revoked':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileRevoked,
          'Le profil OpenVPN a été révoqué. Renouvelez-le pour continuer.',
        );
        return;
      case 'openvpn_operation_pending':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnOperationPending,
          'La création du profil OpenVPN est en cours. Réessayez dans quelques instants.',
        );
        return;
      case 'openvpn_signer_unavailable':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
          'Le service OpenVPN est momentanément indisponible. Réessayez plus tard.',
        );
        return;
      default:
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: identityWasReset,
          operationId: operationId,
        );
        return;
    }
  }

  void _setOpenVpnIssue(DeviceEnrollmentIssueKind kind, String message) {
    deviceEnrollmentIssue = DeviceEnrollmentIssue(
      kind: kind,
      title: 'OpenVPN indisponible',
      message: message,
    );
  }

  void _setSessionExpiredIssue() {
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.sessionExpired,
      title: 'Session expirée',
      message: 'Votre session a expiré. Connectez-vous de nouveau.',
    );
  }

  void _setSubscriptionRequiredIssue() {
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.subscriptionRequired,
      title: 'Abonnement requis',
      message: 'Le service demande un abonnement pour autoriser cette connexion VPN. Consultez « Mon compte » pour vérifier l’état de votre abonnement.',
    );
  }

  void _clearResolvedSubscriptionIssue(Subscription loaded) {
    if (loaded.status == SubscriptionStatus.unknown ||
        !loaded.hasAccess ||
        deviceEnrollmentIssue?.kind !=
            DeviceEnrollmentIssueKind.subscriptionRequired) {
      return;
    }
    _clearEnrollmentIssue();
    if (_diagnosticCandidate?.code == 'subscription_required') {
      _diagnosticCandidate = null;
    }
  }

  /// The failure that only this issue explained goes with it.
  void _clearEnrollmentIssue() {
    if (deviceEnrollmentIssue == null) return;
    deviceEnrollmentIssue = null;
    _endExplainedFailure();
  }

  /// Nothing explains the failure shown any more: it goes too.
  void _endExplainedFailure() {
    if (vpnStatus == VpnStatus.error &&
        errorMessage == null &&
        deviceEnrollmentIssue == null &&
        canChangeNetworkProtection) {
      _transitionConnection(null, VpnStatus.disconnected);
    }
  }

  Future<void> _handleDeviceEnrollmentError(
    ApiException error, {
    required bool identityWasReset,
    bool attachingWireGuardProfile = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    _diagnosticCandidate = _apiFailureDiagnostic(
      error,
      operation: _diagnosticOperation,
      stage: _diagnosticOperation == 'renew'
          ? 'certificate_renewal'
          : 'enrollment',
    );
    errorMessage = null;
    final localMessage = _localApiFailureMessage(error);
    if (localMessage != null) {
      deviceEnrollmentIssue = null;
      errorMessage = localMessage;
      return;
    }
    if (attachingWireGuardProfile &&
        error.errorCode == 'wireguard_profile_exists') {
      // The device keeps a key this PC no longer has. Retrying repeats the
      // refusal; a new identity replaces that device.
      deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.localIdentityUnavailable,
        title: 'Identité VPN à renouveler',
        message: 'Cet appareil possède déjà un profil WireGuard associé à une autre clé.',
      );
      return;
    }
    if (attachingWireGuardProfile) {
      final message = switch (error.errorCode) {
        'device_location_locked' ||
        'location_migration_pending' => _serverChangePendingMessage,
        'manual_configuration_managed' =>
          'Cet appareil est géré par une configuration manuelle.',
        'device_identity_revoked' => _wireGuardPlatformErrorMessage(
          'key_unavailable',
        ),
        'not_found' || 'device_limit' =>
          'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
        _ when error.apiStatus == HttpStatus.notFound =>
          'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
        _ => null,
      };
      if (message != null) {
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message: message,
        );
        return;
      }
    }
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      deviceEnrollmentIssue = capacityIssue;
      // Renewal addresses the existing device, not a newly selected destination.
      final rejectedLocation = _diagnosticOperation == 'renew'
          ? realDeviceLocation ?? _deviceRegistry.current?.location
          : _requestedLocation;
      _refreshAfterCapacityRejection(capacityIssue, rejectedLocation);
      return;
    }
    if (error.isUnauthorized) {
      await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      _setSessionExpiredIssue();
      return;
    }
    switch (error.errorCode) {
      case 'subscription_required'
          when error.statusCode == HttpStatus.forbidden &&
              error.observedHttpStatus == HttpStatus.forbidden:
        _setSubscriptionRequiredIssue();
        return;
      case 'email_verification_required':
        verificationEmailNotice = null;
        verificationEmailRetryAfterSeconds = null;
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
          title: 'Adresse e-mail à confirmer',
          message: 'Confirmez votre adresse e-mail avant d’ajouter cet appareil VPN.',
        );
        return;
      case 'device_limit':
        await _readFor(operationId, refreshDevices());
        if (!_acceptConnectionOperation(operationId)) return;
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceLimit,
          title: 'Retirez un appareil existant',
          message: 'Retirez un appareil existant avant de relancer la connexion VPN.',
        );
        return;
      case 'device_exists':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceExists,
          title: 'Identité VPN déjà utilisée',
          message: 'L’identité VPN de ce PC est déjà liée à un autre compte.',
        );
        return;
      case 'device_identity_revoked':
        deviceEnrollmentIssue = identityWasReset
            ? const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.unknown,
                title: 'Connexion impossible',
                message: 'La nouvelle identité VPN n’a pas pu être inscrite. Réessayez plus tard.',
              )
            : const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.deviceIdentityRevoked,
                title: 'Identité VPN à renouveler',
                message: 'Cette identité VPN a été retirée. Créez-en une nouvelle pour continuer.',
              );
        return;
      case 'device_location_locked' when currentDeviceId == null:
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message: _currentLocationMessage,
        );
        return;
      case 'node_unavailable':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.nodeUnavailable,
          title: 'Emplacement indisponible',
          message: 'Cet emplacement est momentanément indisponible. Choisissez un autre emplacement ou réessayez plus tard.',
        );
        return;
      case 'rate_limited':
        final retryMessage = error.retryAfterSeconds == null
            ? 'Réessayez dans quelques instants.'
            : 'Réessayez dans ${error.retryAfterSeconds} secondes.';
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.rateLimited,
          title: 'Trop de tentatives',
          message: retryMessage,
          retryAfterSeconds: error.retryAfterSeconds,
        );
        return;
      default:
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message:
              'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.',
        );
        return;
    }
  }

  bool isCurrentDevice(VpnDevice device) => device.deviceId == currentDeviceId;

  /// Removes [device] from the account. Requests are single-flight per
  /// device: a second request for the device being removed joins the first,
  /// and a request for another device runs once the first has ended, with
  /// its own result. A result is never the one of another device.
  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) =>
      _revokeDeviceById(device.deviceId);

  static const _localCleanupWarningMessage =
      'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.';

  /// "Sign out and forget this device": removes this PC from the account on
  /// the server, erases its local VPN identity, then closes the session.
  /// Account sign-out alone keeps both, so that the same account finds the
  /// same device again.
  ///
  /// Nothing changes when the server refuses or cannot be reached: the
  /// session stays open and [DeviceForgetResult.failed] is returned. Without
  /// a known server binding, only the local identity can be erased
  /// ([DeviceForgetResult.forgottenLocallyOnly]); the device then stays
  /// listed on the account until it is removed from another device.
  Future<DeviceForgetResult> signOutAndForgetDevice() =>
      _signOutAndForgetDevice();

  Future<void> signOut() => _signOut();

  /// Reads both engines, then shows the tunnel or the protection they report.
  /// Outside [restoringStartupState], the message left is the one of a
  /// disconnect that failed.
  Future<void> _readAndShowNativeState(
    VpnProtocol? assumedProtocol, {
    int? operationId,
    int? expectedSessionEpoch,
    bool restoringStartupState = false,
  }) async {
    bool superseded() =>
        _disposed ||
        !_acceptConnectionOperation(operationId) ||
        (expectedSessionEpoch != null &&
            expectedSessionEpoch != _session.epoch);
    final states = await Future.wait([
      _readNativeState<bool>(
        _wireguard.isConnected(),
        traceStage: 'recovery_wireguard_connected',
      ),
      _readNativeState<bool>(
        _openVpn.isConnected(),
        traceStage: 'recovery_openvpn_connected',
      ),
      _nativeProtectionActive(
        VpnProtocol.wireGuard,
        tracePrefix: 'recovery_wireguard_protection',
      ),
      _nativeProtectionActive(
        VpnProtocol.openVpn,
        tracePrefix: 'recovery_openvpn_protection',
      ),
    ]);
    for (final (index, owner) in _nativeOwners.indexed) {
      // A tunnel and its protection go together: this one ended in between.
      if (states[index] == true && states[index + 2] == false) {
        states[index] = await _readNativeState(_isRuntimeConnected(owner));
      }
    }
    if (superseded()) return;
    final wireGuardBackend = states[0] == true || states[2] == true
        ? await _wireGuardBackend()
        : null;
    if (superseded()) return;
    final connected = states[0] == true
        ? wireGuardBackend
        : states[1] == true
        ? VpnProtocol.openVpn
        : null;
    final protectionOwner = states[2] == true
        ? wireGuardBackend
        : states[3] == true
        ? VpnProtocol.openVpn
        : null;
    if (connected != null || protectionOwner != null) {
      _runtimeInteractionStarted = true;
    }
    if (states.every((value) => value == false)) {
      _markNativeDisconnected(operationId: operationId);
      return;
    }
    _applyNativeState(
      states,
      connected: connected,
      protectionOwner: protectionOwner,
      assumedProtocol: assumedProtocol,
      restoringStartupState: restoringStartupState,
    );
  }

  /// Shows the state just read: the tunnel [connected], or the protection that
  /// [protectionOwner] holds without one. [states] are the answers it was read
  /// from: the tunnels, then the protections, in the order of [_nativeOwners].
  void _applyNativeState(
    List<bool?> states, {
    required VpnProtocol? connected,
    required VpnProtocol? protectionOwner,
    required VpnProtocol? assumedProtocol,
    required bool restoringStartupState,
  }) {
    // An unanswered read does not prove that a known protection is gone: it
    // stays known for the next read, as in [_networkProtectionOwner].
    final known = _retainedProtectionProtocol;
    final knownUnanswered =
        connected == null &&
        known != null &&
        states[known.nativeOwner == VpnProtocol.wireGuard ? 2 : 3] == null;
    _retainedProtectionProtocol =
        protectionOwner ?? (knownUnanswered ? known : null);
    _runtimeVerificationPending =
        restoringStartupState &&
        !_runtimeInteractionStarted &&
        connected == null &&
        protectionOwner == null;
    if (!_runtimeVerificationPending) _clearRuntimeVerification();
    _disconnectUnconfirmed =
        (states[0] == true && states[1] == true) ||
        (connected == null &&
            protectionOwner == null &&
            !_runtimeVerificationPending);
    if (connected == null && protectionOwner != null) {
      _noteLostTunnel(protectionOwner);
    }
    activeProtocol =
        connected ?? (_disconnectUnconfirmed ? assumedProtocol : null);
    vpnStatus = connected != null
        ? VpnStatus.connected
        : protectionOwner != null && _retainedProtectionBlocksTraffic
        ? VpnStatus.blocked
        : VpnStatus.error;
    _noteFoundTunnel(connected);
    if (connected == null || runtimeOwnedByAnotherUser) {
      tunnelLocationId = null;
      connectedAt = null;
    }
    if (restoringStartupState) _noteFoundInterruption();
    errorMessage = runtimeOwnedByAnotherUser
        ? _otherSessionMessage
        : restoringStartupState
        ? _foundStateMessage(connected, protectionOwner)
        : _failedDisconnectMessage(connected, protectionOwner);
  }

  /// What the window says of the state it finds when it starts.
  String? _foundStateMessage(
    VpnProtocol? connected,
    VpnProtocol? protectionOwner,
  ) => _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : connected != null
      ? null
      : protectionOwner != null
      ? _retainedProtectionBlocksTraffic
            ? _interruptedWhileBlockedMessage
            : _partialProtectionMessage
      : _unknownProtectionMessage;

  String _failedDisconnectMessage(
    VpnProtocol? connected,
    VpnProtocol? protectionOwner,
  ) => connected != null
      ? 'Le tunnel VPN est toujours actif. Réessayez la déconnexion.'
      : protectionOwner != null
      ? _retainedProtectionBlocksTraffic
            ? 'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.'
            : _partialProtectionMessage
      : 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';

  @override
  void dispose() {
    _stealth.timer?.cancel();
    _disposed = true;
    cancelBrowserSignIn();
    _cancelSavedSessionVerificationRetry();
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
    _diagnosticGeneration++;
    _stopDiagnosticObserver();
    diagnostics.removeListener(_onDiagnosticsChanged);
    diagnostics.dispose();
    updates.removeListener(_onUpdateChanged);
    updates.dispose();
    _sessions.close();
    _api.close();
    unawaited(_invalidateConnectionOperation(state: VpnStatus.disconnected));
    _updateCheckTimer?.cancel();
    _tunnelHealthTimer?.cancel();
    _tunnelHealthTimer = null;
    _migration.cancelPolling();
    _cancelAutomaticReconnect();
    if (_windowListenerStarted) {
      _window.stopConnectivityListener();
      _windowListenerStarted = false;
    }
    pressesOutside.dispose();
    super.dispose();
  }
}

extension FirstOrNull<T> on Iterable<T> {
  T? get firstOrNull => isEmpty ? null : first;
}
