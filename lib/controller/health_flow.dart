// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The periodic check of a running tunnel, and of what a lost one left: the
// state is read again until the window shows what the service does.
extension HealthFlow on AppController {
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
      vpnStatus == VpnStatus.error &&
      errorMessage == AppController._unknownProtectionMessage;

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
    if (++_interruptedPeriods < AppController._interruptedReadPeriods) return;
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
        if (_showTunnelOfAnotherUser(running)) _notify();
        return;
      }
      if (!_markNativeConnected(running.protocol, cached: true)) return;
      _scheduleStealthRefresh();
      _notify();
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
      for (final protocol in AppController._nativeOwners)
        _readProtection(protocol),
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
    final status = answered[AppController._nativeOwners.indexOf(owner)];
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
      _notify();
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
    _notify();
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
        if (_showTunnelOfAnotherUser(tunnel!)) _notify();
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
      _notify();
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
        _notify();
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
      _notify();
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
      message: AppController._interruptedWhileBlockedMessage,
    );
    if (!_isCurrentConnectionGeneration(generation)) return;
    if (retainedProtection) {
      _notify();
      return;
    }
    if (stopped) {
      _markNativeDisconnected();
      _notify();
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
        _notify();
      }
    }
  }
}
