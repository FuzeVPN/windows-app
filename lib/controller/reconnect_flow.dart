// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The automatic reconnection: when an attempt runs, what Windows says of the
// network, which server an attempt goes back to, and what its outcome leaves.
extension ReconnectFlow on AppController {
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
    if (_automaticReconnectAttempts < AppController._reconnectDelays.length) {
      return Duration(
        seconds: AppController._reconnectDelays[_automaticReconnectAttempts],
      );
    }
    final trafficHeld =
        _retainedProtectionProtocol != null &&
        (killSwitchEnabled || _retainedProtectionBlocksTraffic);
    return trafficHeld &&
            !_reconnectConfigurationMissing &&
            !_enrollmentIssueNeedsUser
        ? AppController._slowReconnectDelay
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
            _automaticReconnectAttempts ==
                AppController._reconnectDelays.length &&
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
    } else if (_connectivityCycleRestarts >=
        AppController._connectivityCycleRestartLimit) {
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
        _connectivityCycleRestarts <
            AppController._connectivityCycleRestartLimit) {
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
    _notify();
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
      if (!_disposed) _notify();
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
          message: AppController._interruptedWhileBlockedMessage,
        ) &&
        vpnStatus == VpnStatus.preparing) {
      // Nothing is retained any more: the attempt must still end in a
      // state the next command can begin from.
      if (_transitionConnection(operationId, VpnStatus.error)) {
        if (!requiresExplicitDisconnect) _forgetActiveTunnel();
        errorMessage ??= AppController._reconnectUnfinishedMessage;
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
      errorMessage = AppController._amneziaWgSplitTunnelMessage;
      if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: AppController._amneziaWgSplitTunnelMessage,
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
    if (chosenUnavailable) errorMessage = AppController._removedLocationMessage;
    final noLocation =
        _locationSelectionUnavailable &&
        cause == AppController._chooseLocationMessage;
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
          ? AppController._removedLocationMessage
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
        errorMessage ??= AppController._reconnectUnfinishedMessage;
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
        errorMessage == AppController._otherSessionMessage) {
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
      errorMessage = AppController._otherSessionMessage;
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
          AppController._amneziaWgFailureMessage(error),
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
          ? AppController._unknownProtectionMessage
          : _locationSelectionUnavailable && selectedLocation == null
          // Only the former server could be tried: the way out is another.
          ? AppController._removedLocationMessage
          : blocked
          ? _reconnectFailedWhileBlockedMessage
          : AppController._reconnectUnfinishedMessage;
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
        errorMessage = AppController._unknownProtectionMessage;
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
}
