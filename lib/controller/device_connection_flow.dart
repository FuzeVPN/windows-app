// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The connection of this PC once its server is chosen: what refuses it, what
// hands the former tunnel and its protection over to it, and what became of
// it.
extension DeviceConnectionFlow on AppController {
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
    _notify();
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
    _notify();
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
    _notify();
    return true;
  }

  Future<bool> _refuseUnsupportedStealth(int? operationId) async {
    if (_supportsStealth(_requestedLocation!)) return false;
    await _settleUnavailableStealth(operationId);
    await _showBlockedTrafficAfterRefusal(operationId);
    _notify();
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
        unreadable
            ? AppController._sessionUnreadableMessage
            : AppController._signInToConnectMessage,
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
          : AppController._chooseLocationMessage;
    }
    final resolved = _protocolForConnection(forcedProtocol: forcedProtocol);
    if (resolved == null) return AppController._noProtocolHereMessage;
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
    _notify();
  }

  Future<void> _waitForServerChange(int? operationId) async {
    // This command is the Connect request itself, so its state is already
    // `preparing`: with no tunnel up, the request waits for the migration
    // and connects once the server confirms the destination.
    if (activeProtocol == null) {
      _migration.reconnectProtocol = vpnProtocol;
    }
    errorMessage =
        locationMigrationMessage ??
        AppController._serverChangeInProgressMessage;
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
          ? AppController._openVpnNotHereMessage
          : AppController._protocolNotHereMessage;
    }
    // AmneziaWG has no split tunnel. The setting itself is refused, even
    // with an empty list, so that the refusal does not depend on its content.
    return vpnProtocol == VpnProtocol.amneziaWg && splitTunnel.enabled
        ? AppController._amneziaWgSplitTunnelMessage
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
      await _refuseServer(
        operationId,
        AppController._locationChangeFailedMessage,
      );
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
        server == null
            ? AppController._locationUnverifiedMessage
            : AppController._currentLocationMessage,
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
        _notify();
        return;
      }
      await _leaveToServerChange(
        operationId,
        locationMigrationError ??
            errorMessage ??
            AppController._openVpnPreparationProgressMessage,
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
    _notify();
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
    _notify();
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
    _notify();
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
        _notify();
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
        deviceEnrollmentIssue = AppController._localIdentityUnavailableIssue;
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
    _notify();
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
    VpnProtocol.openVpn => AppController._openVpnNotStartedMessage,
    VpnProtocol.stealth => _stealthConnectionFailedMessage,
    VpnProtocol.wireGuard => _wireGuardPlatformErrorMessage('unexpected_error'),
    VpnProtocol.amneziaWg => AppController._amneziaWgConnectionFailedMessage,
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
      VpnProtocol.amneziaWg => AppController._amneziaWgFailureMessage(error),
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
}
