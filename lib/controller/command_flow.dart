// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The commands that connect, change or stop the VPN run one at a time: how one
// starts, what it replaces, how it ends without an outcome, and how a late
// answer learns that its command no longer runs.
extension CommandFlow on AppController {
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
    _notify();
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
      errorMessage = AppController._otherSessionMessage;
      _notify();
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
          // The end of the launch, which starts it too, may be far away.
          if (!isInitialized) _startTunnelHealthMonitoring();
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
      if (!_disposed) _notify();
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
    errorMessage = AppController._clockSetBackMessage;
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
      errorMessage = AppController._unknownProtectionMessage;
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
    if (!_disposed) _notify();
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
}
