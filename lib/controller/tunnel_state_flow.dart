// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// What the service says of the tunnels, and what the window shows of it: at the
// start, after each native command, and when an answer is lost.
extension TunnelStateFlow on AppController {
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
      _notify();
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
        runtimeOwnedByAnotherUser ||
        errorMessage == AppController._otherSessionMessage;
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
        if (notify && !_disposed) _notify();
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
      if (notify) _notify();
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
      if (notify && !_disposed) _notify();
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
      errorMessage = AppController._interruptedWhileBlockedMessage;
    } else if (_retainedProtectionProtocol != null) {
      errorMessage = _partialProtectionMessage;
    }
    if (runtimeOwnedByAnotherUser) {
      errorMessage = AppController._otherSessionMessage;
      _leaveVpnToAnotherUser();
    } else if (errorMessage == AppController._otherSessionMessage ||
        errorMessage == AppController._unknownProtectionMessage) {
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
        _ => AppController._runtimeVerificationMessage,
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
        ? AppController._serviceStartupVerificationDelays
        : AppController._runtimeVerificationDelays;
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
    _notify();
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
        _notify();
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
      return ranges.isEmpty
          ? null
          : AppController._splitTunnelRangesUnroutedMessage;
    }
    if (!_includesIpv6Ranges) return null;
    return _tunnelCarriesIpv6(protocol) == false
        ? AppController._splitTunnelRangesUnroutedMessage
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
        ? AppController._splitTunnelRangesUnroutedMessage
        : null;
  }

  String _openVpnPlatformErrorMessage(String code, [Object? details]) =>
      openVpnPlatformErrorMessage(code, details);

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
        ? AppController._otherSessionMessage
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
            ? AppController._interruptedWhileBlockedMessage
            : _partialProtectionMessage
      : AppController._unknownProtectionMessage;
}
