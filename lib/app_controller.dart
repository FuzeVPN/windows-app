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

part 'controller/account_flow.dart';
part 'controller/amneziawg_flow.dart';
part 'controller/automatic_flow.dart';
part 'controller/command_flow.dart';
part 'controller/connect_flow.dart';
part 'controller/device_connection_flow.dart';
part 'controller/device_flow.dart';
part 'controller/disconnect_flow.dart';
part 'controller/enrollment_flow.dart';
part 'controller/health_flow.dart';
part 'controller/location_migration_flow.dart';
part 'controller/openvpn_flow.dart';
part 'controller/protection_flow.dart';
part 'controller/reconnect_flow.dart';
part 'controller/session_flow.dart';
part 'controller/startup_flow.dart';
part 'controller/stealth_flow.dart';
part 'controller/tunnel_state_flow.dart';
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
  /// a tunnel found up before the launch ends: see [settledDuringLaunch].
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
  /// just connected or stopped the VPN, or nothing is left of it, or it was
  /// found lost. That can be shown at once, unlike a tunnel found up, which has
  /// no [connectedAt] and which nothing watches yet.
  bool get settledDuringLaunch =>
      !isInitialized &&
      !_vpnStateUnknown &&
      (vpnStatus == VpnStatus.connected
          ? connectedAt != null
          : _connectionStateMachine.generation > 0 ||
                canDisconnectDuringLaunch ||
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

  // A server refuses a handshake dated before the last one it accepted from
  // the same key: a clock set back is then the likely cause of its silence.
  // AmneziaWG has a key of its own.
  final _wireGuardClock = _TunnelClock();
  final _amneziaWgClock = _TunnelClock();
  static const _clockSetBackMessage =
      'L’heure de ce PC a reculé depuis la dernière connexion : le serveur peut refuser le VPN. Vérifiez la date et l’heure de Windows. Si elles sont exactes, choisissez un autre emplacement.';

  /// The notice shown is a connect cancelled while its kill switch is kept:
  /// a calm outcome, which the notification area does not report as a
  /// failed connection.
  bool get connectCancelledWhileBlocked =>
      vpnStatus == VpnStatus.blocked &&
      errorMessage == connectionCancelledBlockedMessage;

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

  static const _unknownProtectionMessage =
      'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';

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

  static const _subscriptionUnavailableMessage =
      'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';

  static bool _isProtectedStorageFailure(Object error) =>
      error is PlatformException &&
      (error.code.startsWith('storage_') ||
          error.code.startsWith('secure_storage_'));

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

  /// Repeats passive observations without stopping a tunnel or releasing
  /// filters. An automatic retry may resume a deferred launch connection only
  /// after confirming that both tunnels and their filters are absent, or that
  /// a kill switch of this account blocks traffic: it then connects under it.
  /// Explicit retries cancel that launch request. Either way, such a kill
  /// switch then starts the automatic reconnection.
  Future<void> retryRuntimeVerification({bool automatic = false}) => automatic
      ? _verifyRuntime(automatic: true)
      : _asked(Asked.connection, () => _verifyRuntime(automatic: false));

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

  static String _csrSha256(String csrPem) =>
      sha256.convert(utf8.encode(csrPem)).toString();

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

  static const _openVpnRenewalFailedMessage =
      'Le profil OpenVPN n’a pas pu être renouvelé.';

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

  static const _splitTunnelRangesUnroutedMessage =
      splitTunnelRangesUnroutedMessage;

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
