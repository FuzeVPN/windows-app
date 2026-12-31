// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// What comes before a connection that the user asks for or tries again: its
// server and its protocol, the account, and a new VPN identity when that of
// this PC no longer serves.
extension ConnectFlow on AppController {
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
      _notify();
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
      _notify();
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
      _refuseChosenLocation(
        operationId,
        AppController._incompatibleLocationMessage,
      );
      return;
    }
    if (selectedLocation == null) {
      if (_locationSelectionUnavailable) {
        _refuseChosenLocation(
          operationId,
          AppController._removedLocationMessage,
        );
        return;
      }
      final fallback = _firstCompatibleLocation;
      if (fallback == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = noCompatibleLocationReason;
        _notify();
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
    _notify();
  }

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
      errorMessage = AppController._locationUnverifiedMessage;
      _notify();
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
        _notify();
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
        _notify();
        return true;
      }
      errorMessage = null;
      _notify();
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
      _notify();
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
    _notify();
    return true;
  }

  void _followRunningChange(LocationMigration migration) {
    locationMigrationMessage ??= AppController._serverChangeInProgressMessage;
    _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
    errorMessage = locationMigrationMessage;
  }

  /// The change to [targetId] that this PC noted was asked for before: it is
  /// about to be followed again.
  void _announceStoredChange(String targetId, Location desired) {
    pendingTargetLocation =
        locations.where((item) => item.id == targetId).firstOrNull ?? desired;
    _migration.reconnectProtocol = VpnProtocol.openVpn;
    errorMessage = AppController._serverChangePendingMessage;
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
      if (!_disposed) _notify();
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
            ? AppController._sessionUnreadableMessage
            : activeProfile != null && token != null
            ? AppController._chooseLocationMessage
            : savedSessionVerificationErrorMessage ??
                  AppController._signInToConnectMessage,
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
    _notify();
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
      _notify();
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
}
