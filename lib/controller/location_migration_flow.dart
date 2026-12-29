// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The steps of a server-side location migration: suspending the tunnel,
// following the server's drain and activation, then reconnecting or
// releasing what the migration retained. They run inside connection
// commands and share the connection state machine with every other VPN
// action, which is why they extend [AppController] instead of standing
// apart; the migration's own state lives in [LocationMigrationTracker].
extension LocationMigrationFlow on AppController {
  static const _notStartedMessage =
      'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
  static const _resumesLaterMessage =
      'Le changement de serveur sera repris lorsque la connexion sera disponible.';
  static const _progressUnavailableMessage =
      'La progression du changement de serveur est momentanément indisponible.';
  static const _abandonedMessage =
      'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.';

  Future<void> _confirmPreparedLocationChange(int operationId) async {
    final target = pendingTargetLocation;
    if (target == null) return;
    final sourceProtocol = activeProtocol;
    final targetProtocol = _protocolForLocation(target);
    if (targetProtocol == null) {
      if (sourceProtocol != null) {
        _transitionConnection(operationId, VpnStatus.connected);
      } else if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
      )) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage =
          protocolEngineIssue ?? AppController._incompatibleLocationMessage;
      pendingTargetLocation = null;
      _notify();
      return;
    }
    if (targetProtocol == VpnProtocol.openVpn && sourceProtocol != null) {
      await _startPreparedLocationMigration(
        operationId: operationId,
        reconnectProtocol: sourceProtocol,
        destinationProtocol: targetProtocol,
        // Another protocol than the chosen one is never started again.
        resumeSource: sourceProtocol == targetProtocol,
      );
      return;
    }

    // WireGuard has no asynchronous certificate migration. Stop the active
    // tunnel, select the destination, then reuse the existing registration
    // flow so the same logical device reconnects on the chosen node.
    try {
      if (sourceProtocol != null &&
          !await _suspendForLocationChange(
            sourceProtocol,
            operationId: operationId,
          )) {
        // The state is settled; the destination is no longer pending.
        if (_acceptConnectionOperation(operationId)) {
          pendingTargetLocation = null;
          _noteLocationChangeLostTunnel();
          _notify();
        }
        return;
      }
      if (!await _selectLocation(target, operationId: operationId)) {
        throw StateError('La destination n’a pas pu être enregistrée.');
      }
      pendingTargetLocation = null;
      if (sourceProtocol == null) {
        // No tunnel to replace: an ordinary connection, which keeps a
        // retained kill switch and starts the OpenVPN migration if needed.
        await _retryConnection(operationId);
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        // Let the regular connection path perform its automatic fallback.
        forcedProtocol: protocolPreference == VpnProtocolPreference.automatic
            ? null
            : targetProtocol,
        operationId: operationId,
      );
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _restoreNetworkStateAfterFailedDisconnect(
        sourceProtocol,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage ??= AppController._locationChangeFailedMessage;
      if (sourceProtocol != null) _noteLocationChangeLostTunnel();
      _notify();
    }
  }

  /// A confirmed change is never dropped without a reason: the session, this
  /// PC's device or, with them, the destination was lost while the
  /// confirmation was open.
  void _explainUnstartedLocationChange({
    bool unreadable = false,
    bool signedOut = false,
  }) {
    if (isLocationMigrationActive) return;
    pendingTargetLocation = null;
    locationMigrationMessage = null;
    locationMigrationError = unreadable
        ? AppController._sessionUnreadableMessage
        : signedOut || profile == null
        // A sign-in is refused as long as the VPN runs.
        ? requiresExplicitDisconnect
              ? AppController._disconnectBeforeSignInMessage
              : 'Votre session a expiré. Connectez-vous de nouveau.'
        : currentDeviceId == null
        ? removedDeviceNotice ??
              'Impossible de vérifier cet appareil pour le moment.'
        : _notStartedMessage;
  }

  /// Stops the source tunnel of a location change. Returns true once it is
  /// confirmed down. Every failure (the protection could not be prepared,
  /// the suspension failed, the tunnel is still up) settles the state from
  /// native reads before returning false: a tunnel still up is shown
  /// connected, a stopped one under its protection blocked, never a
  /// leftover `disconnecting` nor a failure over a working tunnel.
  Future<bool> _suspendForLocationChange(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    try {
      if (_preparesConnectionNetworkProtection) {
        // Suspend under the source owner's prepared policy. The destination
        // prepares its own policy before enrollment, transferring it
        // natively. A failed preparation settles the state itself.
        if (!await _prepareConnectionNetworkProtection(
          protocol,
          operationId: operationId,
        )) {
          return false;
        }
        if (protocol.nativeOwner == VpnProtocol.wireGuard) {
          await _wireguard.suspendForMigration();
        } else {
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'migration_tunnel_suspend_started',
          );
          await _openVpn.suspendForMigration();
          _openVpnEngineMayRun = false;
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'migration_tunnel_suspend_succeeded',
          );
        }
      } else {
        await _disconnectActiveTunnel();
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      if (await _isTunnelStillConnected(protocol)) {
        throw StateError('Le tunnel est toujours actif.');
      }
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await _restoreNetworkStateAfterFailedDisconnect(
        protocol,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      if (!runtimeOwnedByAnotherUser) {
        errorMessage = switch (vpnStatus) {
          VpnStatus.blocked => AppController._interruptedWhileBlockedMessage,
          VpnStatus.error when requiresExplicitDisconnect => errorMessage,
          _ => AppController._locationChangeFailedMessage,
        };
      }
      _notify();
      return false;
    }
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _forgetActiveTunnel();
    return true;
  }

  /// [resumeSource] connects the former OpenVPN server again when the change
  /// that stopped its tunnel does not start.
  Future<void> _startPreparedLocationMigration({
    required VpnProtocol reconnectProtocol,
    int? operationId,
    VpnProtocol? destinationProtocol,
    bool resumeSource = false,
  }) async {
    final target = pendingTargetLocation;
    final sessionEpoch = _session.epoch;
    final migrationEpoch = _migration.epoch;
    final (:token, :unreadable) = await _readSession(
      _accessToken(),
      operationId: operationId,
    );
    final activeProfile = profile;
    final deviceId = currentDeviceId;
    if (target == null ||
        token == null ||
        activeProfile == null ||
        deviceId == null ||
        isLocationMigrationActive) {
      if (_acceptConnectionOperation(operationId)) {
        _transitionConnection(
          operationId,
          activeProtocol == null ? VpnStatus.disconnected : VpnStatus.connected,
        );
        _explainUnstartedLocationChange(
          unreadable: unreadable,
          signedOut: token == null,
        );
      }
      return;
    }

    bool sameMove() =>
        _isCurrentSession(sessionEpoch, activeProfile.userId) &&
        currentDeviceId == deviceId &&
        _migration.epoch == migrationEpoch;
    if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
    // Read before the tunnel stops: the lock is told from its server.
    final releaseAmneziaWg = locationLockedByAmneziaWg(target);
    final interrupted = activeProtocol != null;
    var refused = false;
    var requested = false;
    var unidentified = false;
    _migration.resumeMarkerMissing = false;
    _migration.restoredProtocols = const {};
    locationMigrationError = null;
    locationMigrationMessage = 'Changement de serveur…';
    try {
      if (!await _suspendForLocationChange(
        reconnectProtocol,
        operationId: operationId,
      )) {
        // Nothing was sent to the server: no migration started, and the
        // state is already settled from native reads.
        if (locationMigration == null) locationMigrationMessage = null;
        if (_acceptConnectionOperation(operationId)) {
          locationMigrationError = _notStartedMessage;
          _migration.reconnectProtocol = null;
          _noteLocationChangeLostTunnel();
          _notify();
        }
        return;
      }
      if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
      _notify();
      // The server refuses to move a device whose AmneziaWG profile holds
      // its server. Give the profile back first; nobody removes it by hand.
      if (releaseAmneziaWg &&
          !await _releaseAmneziaWgLock(
            token,
            current: () =>
                sameMove() && _acceptConnectionOperation(operationId),
          )) {
        throw StateError('Le profil AmneziaWG n’a pas pu être rendu.');
      }
      if (releaseAmneziaWg &&
          currentDeviceId == null &&
          _acceptConnectionOperation(operationId)) {
        throw StateError('Cet appareil n’est plus dans le compte.');
      }
      if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
      _deviceRegistry.invalidateSnapshots();
      requested = true;
      if (!await _requestLocationMigration(
        token,
        target: target,
        userId: activeProfile.userId,
        deviceId: deviceId,
        reconnectProtocol: destinationProtocol ?? reconnectProtocol,
        operationId: operationId,
        sameMove: sameMove,
      )) {
        return;
      }
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleLocationMigrationError(error);
      refused = true;
      unidentified = _mayHaveStartedMigration(error);
      // The server is already moving this device: neither end is usable yet.
      if (error.errorCode == 'location_migration_pending') resumeSource = false;
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      refused = true;
      unidentified = requested;
      locationMigrationError = _notStartedMessage;
      locationMigrationMessage = null;
      _notify();
    }
    if (_acceptConnectionOperation(operationId) && activeProtocol == null) {
      await _settleStoppedTunnel(
        target,
        refused: refused,
        unidentified: unidentified,
        interrupted: interrupted,
        resumeSource: resumeSource,
        operationId: operationId,
      );
    }
  }

  /// Asks the server for the change, and keeps what follows it across a
  /// restart. Returns false when the account, the device or the change was
  /// replaced meanwhile: nothing is left to settle.
  Future<bool> _requestLocationMigration(
    String token, {
    required Location target,
    required String userId,
    required String deviceId,
    required VpnProtocol reconnectProtocol,
    required int? operationId,
    required bool Function() sameMove,
  }) async {
    final migration = await _api.startLocationMigration(
      token: token,
      deviceId: deviceId,
      locationId: target.id,
    );
    // Stopping the tunnel does not roll back a POST accepted by the
    // server. Keep its marker for this account and device, but never
    // restore the cancelled connection intent.
    if (!sameMove()) return false;
    if (migration.deviceId != deviceId ||
        migration.targetLocationId != target.id) {
      throw const FormatException('Migration d’emplacement invalide.');
    }
    _migration.reconnectProtocol = _acceptConnectionOperation(operationId)
        ? reconnectProtocol
        : null;
    _migration.pollingStartedAt = _elapsed();
    var resumeMarkerSaved = true;
    try {
      await _store.saveLocationMigration(
        StoredLocationMigration(
          migrationId: migration.migrationId,
          deviceId: migration.deviceId,
          targetLocationId: migration.targetLocationId,
          userId: userId,
          targetProtocols: target.supportedProtocols,
        ),
      );
    } catch (_) {
      // The API has already accepted the operation. Keep following it in
      // memory instead of incorrectly claiming that it never started.
      resumeMarkerSaved = false;
    }
    if (!sameMove()) return false;
    _migration.resumeMarkerMissing = !resumeMarkerSaved;
    await _acceptLocationMigration(migration, operationId: operationId);
    return true;
  }

  /// What the window shows, and what keeps protecting the traffic, once the
  /// request of a change left no tunnel. The change either goes on or was
  /// [refused]; the tunnel it [interrupted] is then connected again when
  /// [resumeSource] allows it.
  Future<void> _settleStoppedTunnel(
    Location target, {
    required bool refused,
    required bool unidentified,
    required bool interrupted,
    required bool resumeSource,
    required int? operationId,
  }) async {
    String? failure;
    // Nothing is in progress any more, whatever stopped the request.
    if (refused && !isLocationMigrationActive) {
      locationMigrationMessage = null;
    }
    if (refused && interrupted && !isLocationMigrationActive) {
      if (resumeSource &&
          await _resumeInterruptedConnection(
            target,
            operationId: operationId,
          )) {
        if (!_acceptConnectionOperation(operationId)) return;
        if (vpnStatus == VpnStatus.connected) {
          // The former server is back, but a lost answer may hide a change
          // that is still running.
          if (unidentified && selectedLocation?.id != target.id) {
            _watchUnidentifiedMigration(target);
          }
          _notify();
          return;
        }
        failure = errorMessage;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      failure ??=
          locationMigrationError ?? AppController._locationChangeFailedMessage;
      if (!killSwitchEnabled && errorMessage == null) {
        errorMessage = 'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.';
        _profiles.removalEndedVpn = _removedFromAccount;
      }
    }
    final retained = await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: failure ?? locationMigrationError ?? 'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.',
    );
    if (!retained &&
        (vpnStatus == VpnStatus.preparing ||
            vpnStatus == VpnStatus.disconnecting)) {
      _transitionConnection(operationId, VpnStatus.disconnected);
    }
    if (unidentified) _watchUnidentifiedMigration(target);
    if (_migration.reconnectProtocol == null &&
        locationMigrationError != null) {
      _noteLocationChangeLostTunnel();
    }
    _notify();
  }

  /// Whether the server may be moving this device although its answer gave no
  /// identifier to follow: it says so, or the answer was lost.
  bool _mayHaveStartedMigration(ApiException error) =>
      switch (error.errorCode) {
        'location_migration_pending' => true,
        'target_unavailable' ||
        'openvpn_signer_unavailable' ||
        'location_migration_blocked' ||
        'target_ca_mismatch' => false,
        _ =>
          !_hasLocalApiCause(error) &&
              _locationCapacityIssue(error) == null &&
              (error.isForeign ||
                  error.statusCode == HttpStatus.requestTimeout ||
                  error.statusCode >= 500),
      };

  /// The server a change without identifier may still move this device to,
  /// unless another server or protocol was chosen since.
  Location? get _unidentifiedMigrationTarget {
    final change = _migration.unidentified;
    return change != null &&
            change.deviceId == currentDeviceId &&
            change.selectedId == selectedLocation?.id &&
            change.preference == protocolPreference
        ? change.target
        : null;
  }

  /// Looks for the device on [target] for about ten minutes. Once it is there
  /// the server is selected, so that the next connection does not move the
  /// device back. Nothing is connected, stopped or released, a tunnel to the
  /// former server included: the user already read that the change did not go
  /// through.
  void _watchUnidentifiedMigration(Location target) {
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    final notice = locationMigrationError;
    if (userId == null || deviceId == null || isLocationMigrationActive) return;
    var checksLeft = 24;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == deviceId &&
        !isLocationMigrationActive;
    // Another choice, or a tunnel to [target], decides the server from then
    // on. A tunnel to the former server does not: the change may still finish.
    bool settled() =>
        _unidentifiedMigrationTarget == null || tunnelLocationId == target.id;
    void end(String? message) {
      _migration
        ..pollingStartedAt = null
        ..unidentified = null;
      if (locationMigrationError != notice) return;
      locationMigrationError = message;
      _notify();
    }

    void schedule(Future<void> Function() check) => _migration.schedulePoll(
      checksLeft > 18 ? 10 : LocationMigrationTracker.slowPollSeconds,
      () => unawaited(_safe<void>(check())),
    );
    Future<void> check() async {
      if (!current()) return;
      if (settled()) return end(null);
      if (!isConnectionBusy) {
        checksLeft--;
        final epoch = _migration.epoch;
        await refreshDevices();
        if (!current() || epoch != _migration.epoch) return;
        if (settled()) return end(null);
        if (!isConnectionBusy &&
            devicesReachable &&
            _deviceRegistry.current?.location?.id == target.id &&
            await _selectLocation(target)) {
          if (!current() || epoch != _migration.epoch) return;
          // Another change may be waiting for its confirmation.
          final pending = pendingTargetLocation;
          _migration.clear();
          pendingTargetLocation = pending;
          _noteLocationMigrationEndedWithoutReconnect();
          _prepareProfilesAfterMigration();
          _notify();
          return;
        }
        if (!current() || epoch != _migration.epoch) return;
      }
      if (checksLeft > 0) return schedule(check);
      end(AppController._locationChangeFailedMessage);
    }

    _migration
      ..pollingStartedAt = _elapsed()
      ..unidentified = (
        target: target,
        deviceId: deviceId,
        selectedId: selectedLocation?.id,
        preference: protocolPreference,
      );
    schedule(check);
  }

  /// Connects again after a change that stopped the tunnel and did not start:
  /// the device normally still belongs to its former server, whose certificate
  /// stays valid. The server's list decides, since a lost answer may hide an
  /// accepted change; nothing is connected on a guess. Any protection prepared
  /// for the change stays in place meanwhile.
  ///
  /// Returns false when no connection was attempted.
  Future<bool> _resumeInterruptedConnection(
    Location target, {
    int? operationId,
  }) async {
    final refusal = locationMigrationError;
    final source = _requestedLocation;
    await _readFor(operationId, refreshDevices());
    if (!_acceptConnectionOperation(operationId) || !devicesReachable) {
      return false;
    }
    final location = _deviceRegistry.current?.location;
    if (location == null || source == null) return false;
    final moved = location.id == target.id;
    if (moved) {
      if (!await _selectLocation(target, operationId: operationId)) {
        return false;
      }
      locationMigrationError = null;
    } else if (location.id != source.id) {
      return false;
    }
    if (!_transitionConnection(operationId, VpnStatus.preparing)) return false;
    await _startDeviceConnection(
      identityWasReset: false,
      skipLocationMigrationCheck: true,
      forcedProtocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    // The connection cleared the refusal, which is still news to the user.
    if (_acceptConnectionOperation(operationId) && !moved) {
      locationMigrationError = refusal;
    }
    return true;
  }

  /// Whether the tunnel [protocol] of this window still runs.
  Future<bool> _isTunnelStillConnected(VpnProtocol protocol) async {
    final tunnel = await _tunnelOf(protocol.nativeOwner);
    return tunnel != null &&
        tunnel.anothers == null &&
        tunnel.protocol == protocol;
  }

  Future<void> _resumeStoredLocationMigration({int? operationId}) async {
    final epoch = _migration.epoch;
    final sessionEpoch = _session.epoch;
    final activeProfile = profile;
    final token = await _readFor(operationId, _safe(_accessToken()));
    final marker = await _safe(_store.locationMigration());
    if (activeProfile == null ||
        marker == null ||
        !_isCurrentSession(sessionEpoch, activeProfile.userId) ||
        epoch != _migration.epoch ||
        marker.userId != activeProfile.userId) {
      return;
    }
    if (currentDeviceId == null &&
        devicesReachable &&
        devices.any((device) => device.deviceId == marker.deviceId)) {
      // An expired session took this PC's binding with it, not the change
      // still running for that device: the account that signed in again takes
      // both back. The marker goes with a lost or replaced identity.
      currentDeviceId = marker.deviceId;
      await _safe<void>(_store.saveCurrentDeviceId(marker.deviceId));
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
    }
    if (marker.deviceId != currentDeviceId) return;
    // Starts the clock of the fast polling window before any reschedule,
    // so that a lasting failure slows down instead of polling every 5 s.
    _migration.pollingStartedAt ??= _elapsed();
    if (operationId != null && !_acceptConnectionOperation(operationId)) {
      // Its command gave way: the change is followed without it.
      _scheduleLocationMigrationPoll(2);
      return;
    }
    if (token == null) {
      // The marker says a migration may be running: an unreadable session
      // postpones following it, never abandons it.
      locationMigrationError = _resumesLaterMessage;
      _scheduleLocationMigrationPoll(5);
      _notify();
      return;
    }
    final target = locations
        .where((item) => item.id == marker.targetLocationId)
        .firstOrNull;
    _migration.restoredProtocols = marker.targetProtocols;
    pendingTargetLocation =
        target ??
        (pendingTargetLocation?.id == marker.targetLocationId
            ? pendingTargetLocation
            : null);
    try {
      final migration = await _readFor(
        operationId,
        _api.getLocationMigration(
          token: token,
          deviceId: marker.deviceId,
          migrationId: marker.migrationId,
        ),
      );
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
      if (migration == null) {
        // Its command gave way before the answer: the change is followed
        // without it.
        _scheduleLocationMigrationPoll(2);
        return;
      }
      if (migration.migrationId != marker.migrationId ||
          migration.targetLocationId != marker.targetLocationId ||
          migration.deviceId != marker.deviceId) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      await _acceptLocationMigration(migration, operationId: operationId);
    } on ApiException catch (error) {
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
      await _handleLocationMigrationError(
        error,
        keepResumeMarker: true,
        operationId: operationId,
      );
    } catch (_) {
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
      locationMigrationError = _resumesLaterMessage;
      _scheduleLocationMigrationPoll(2);
      _notify();
    }
  }

  Future<void> _acceptLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    if (_disposed ||
        _session.isSigningOut ||
        migration.deviceId != currentDeviceId) {
      return;
    }
    final cancelled =
        operationId != null && !_acceptConnectionOperation(operationId);
    if (cancelled) _migration.reconnectProtocol = null;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    _deviceRegistry.invalidateSnapshots();
    locationMigration = migration;
    final advertised = locations
        .where((item) => item.id == migration.targetLocationId)
        .firstOrNull;
    if (advertised?.protocolsAdvertised == true ||
        pendingTargetLocation?.id != migration.targetLocationId) {
      pendingTargetLocation = advertised;
    }
    locationMigrationError = null;
    switch (migration.status) {
      case LocationMigrationStatus.draining:
        final source = _locationName(migration.sourceLocationId);
        locationMigrationMessage = source.isEmpty
            ? 'Retrait de l’accès au serveur VPN…'
            : 'Retrait de l’accès à $source…';
        _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
        break;
      case LocationMigrationStatus.activating:
        final destination = _locationName(migration.targetLocationId);
        locationMigrationMessage = destination.isEmpty
            ? 'Activation sur le serveur VPN…'
            : 'Activation sur $destination…';
        _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
        break;
      case LocationMigrationStatus.ready:
        if (cancelled) {
          // A stop waits for its command. Finalize after this command exits.
          _scheduleLocationMigrationPoll(1);
        } else {
          await _finishLocationMigration(migration, operationId: operationId);
        }
        break;
      case LocationMigrationStatus.blocked:
        _migration.cancelScheduledPoll();
        await _reconcileMissingLocationMigration(
          message: 'Le changement de serveur nécessite une intervention. Réessayez plus tard ou contactez l’assistance.',
          operationId: operationId,
        );
        break;
    }
    if (_isCurrentSession(sessionEpoch, userId)) _notify();
  }

  String _locationName(String locationId) =>
      locations
          .where((item) => item.id == locationId)
          .firstOrNull
          ?.displayName
          .trim() ??
      '';

  /// Polls the server's migration until it ends (see
  /// [LocationMigrationTracker.schedulePoll]).
  void _scheduleLocationMigrationPoll(
    int seconds, {
    int longest = LocationMigrationTracker.longestPollSeconds,
  }) => _migration.schedulePoll(
    seconds,
    () => unawaited(
      locationMigration == null
          ? _resumeStoredLocationMigration()
          : _pollLocationMigration(),
    ),
    longest: longest,
  );

  Future<void> _pollLocationMigration() async {
    if (isPollingLocationMigration) return _migration.poll;
    if (locationMigration == null) return;
    final epoch = _migration.epoch;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final ended = Completer<void>();
    _migration.poll = ended.future;
    isPollingLocationMigration = true;
    _notify();
    try {
      final token = await _safe(_accessToken());
      final migration = locationMigration;
      if (migration == null ||
          epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      if (token == null) {
        // An unreadable session is not the end of the migration: it still
        // refuses connections, so it is followed again shortly.
        locationMigrationError = _progressUnavailableMessage;
        _scheduleLocationMigrationPoll(5);
        return;
      }
      if (migration.status == LocationMigrationStatus.ready ||
          migration.status == LocationMigrationStatus.blocked) {
        await _acceptLocationMigration(migration);
        return;
      }
      final update = await _api.getLocationMigration(
        token: token,
        deviceId: migration.deviceId,
        migrationId: migration.migrationId,
      );
      if (epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      if (update.migrationId != migration.migrationId ||
          update.targetLocationId != migration.targetLocationId ||
          update.deviceId != migration.deviceId) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      await _acceptLocationMigration(update);
    } on ApiException catch (error) {
      if (epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      await _handleLocationMigrationError(error, keepResumeMarker: true);
    } catch (_) {
      if (epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      locationMigrationError = _progressUnavailableMessage;
      _scheduleLocationMigrationPoll(2);
    } finally {
      if (epoch == _migration.epoch &&
          _isCurrentSession(sessionEpoch, userId)) {
        isPollingLocationMigration = false;
        _notify();
      }
      ended.complete();
    }
  }

  /// An authenticated device can carry just a location name. Prefer explicit
  /// capabilities to its legacy WireGuard default, never to an explicit
  /// withdrawal. A stored list is usable only for this marker's destination.
  Location? _readyLocation(String targetId) {
    final listed = locations.where((item) => item.id == targetId).firstOrNull;
    final device = _deviceRegistry.current?.location;
    final confirmed = device?.id == targetId ? device : null;
    final pending = pendingTargetLocation?.id == targetId
        ? pendingTargetLocation
        : null;
    if (confirmed != null &&
        confirmed.protocolsAdvertised &&
        !confirmed.supportedProtocols.contains(VpnProtocol.openVpn)) {
      return confirmed;
    }
    if (listed != null && listed.protocolsAdvertised) return listed;
    if (confirmed != null && confirmed.protocolsAdvertised) return confirmed;
    if (pending != null && pending.protocolsAdvertised) return pending;
    final target = confirmed ?? listed ?? pending;
    if (target == null || _migration.restoredProtocols.isEmpty) return target;
    return Location(
      id: target.id,
      city: target.city,
      countryCode: target.countryCode,
      displayName: target.displayName,
      supportedProtocols: _migration.restoredProtocols,
      supportedIpFamilies: target.supportedIpFamilies,
      p2pAllowed: target.p2pAllowed,
    );
  }

  Future<void> _finishLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final epoch = _migration.epoch;
    if (operationId == null) {
      final running = _connectionCommand;
      if (running != null) await _safe<void>(running);
      if (!_isCurrentSession(sessionEpoch, userId) ||
          epoch != _migration.epoch) {
        return;
      }
      if (isConnectionBusy) {
        _scheduleLocationMigrationPoll(2);
        return;
      }
      await _runConnectionCommand(
        (nextOperationId) =>
            _finishLocationMigration(migration, operationId: nextOperationId),
        initialState: vpnStatus,
        keepLaunchConnection: _migration.reconnectProtocol == null,
      );
      // The finalization could not start, or was cancelled before it ended:
      // the ready migration still refuses connections, so it is followed
      // again instead of being left without any poll until the next launch.
      if (_isCurrentSession(sessionEpoch, userId) &&
          epoch == _migration.epoch &&
          locationMigration != null &&
          !_migration.hasScheduledPoll) {
        _scheduleLocationMigrationPoll(2);
      }
      await _startAwaitedLaunchConnection();
      return;
    }
    _migration.cancelScheduledPoll();
    bool stillCurrent() {
      if (_acceptConnectionOperation(operationId) &&
          _isCurrentSession(sessionEpoch, userId) &&
          epoch == _migration.epoch) {
        return true;
      }
      // A cancelled command (an explicit stop) ends this attempt, never the
      // migration: it is finalized again by the next poll, without the
      // reconnection the stop cancelled.
      if (_isCurrentSession(sessionEpoch, userId) &&
          epoch == _migration.epoch &&
          locationMigration != null) {
        _scheduleLocationMigrationPoll(2);
      }
      return false;
    }

    try {
      await _readFor(operationId, refreshDevices());
      if (!stillCurrent()) return;
      // A ready migration belongs to this device even if its destination has
      // since filled up and disappeared from the public discovery catalogue.
      final target = _readyLocation(migration.targetLocationId);
      if (!devicesReachable || target == null) {
        throw StateError('La destination ne peut pas être confirmée.');
      }
      // Commit durable state before clearing the visible pending migration.
      await _saveSelectedLocation(target.id);
      if (!stillCurrent()) return;
      await _store.clearLocationMigration();
      if (!stillCurrent()) return;
      _deviceRegistry.invalidateSnapshots();
      realDeviceLocation = target;
      _chosenLocationId = target.id;
      selectedLocation = target;
      _connectionTargetLocation = target;
    } catch (_) {
      if (!stillCurrent()) return;
      locationMigrationMessage = null;
      locationMigrationError = 'Le serveur est prêt, mais sa confirmation locale a échoué. La reprise sera retentée automatiquement.';
      _scheduleLocationMigrationPoll(2);
      return;
    }
    final reconnectProtocol = _migration.reconnectProtocol;
    _migration.clear();
    locationMigrationMessage =
        'Serveur modifié. Vous pouvez maintenant vous connecter.';
    if (reconnectProtocol != null && profile != null) {
      vpnProtocol = reconnectProtocol;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        skipLocationMigrationCheck: true,
        forcedProtocol: reconnectProtocol,
        operationId: operationId,
      );
      // A recovery that waited for this change goes on after a failure, but
      // not after a refusal that only the user can answer.
      if (_acceptConnectionOperation(operationId) &&
          _enrollmentIssueNeedsUser) {
        _cancelAutomaticReconnect();
      }
    } else {
      _prepareProfilesAfterMigration();
    }
  }

  void _prepareProfilesAfterMigration() {
    if (!_needsProfilePreparation) return;
    final command = _connectionCommand;
    if (command == null) {
      _scheduleProfilePreparation();
      return;
    }
    // The device snapshot was read while the migration was still active.
    // Provision the confirmed node once its command has released the lock.
    final epoch = _session.epoch;
    final userId = profile?.userId;
    unawaited(
      _safe<void>(command).then((_) {
        if (_isCurrentSession(epoch, userId)) _scheduleProfilePreparation();
      }),
    );
  }

  Future<void> _handleLocationMigrationError(
    ApiException error, {
    bool keepResumeMarker = false,
    int? operationId,
  }) async {
    final localMessage = _localApiFailureMessage(error);
    _traceControllerFailure('account', 'location_migration', error);
    if (keepResumeMarker &&
        (error.isForeign ||
            error.statusCode == 408 ||
            error.statusCode == 429 ||
            error.statusCode >= 500)) {
      locationMigrationError = localMessage ?? _progressUnavailableMessage;
      _scheduleLocationMigrationPoll(
        error.retryAfterSeconds ?? 2,
        longest: LocationMigrationTracker.longestServerDelaySeconds,
      );
      _notify();
      return;
    }
    _migration.cancelPolling();
    _emitDiagnosticError(
      _apiFailureDiagnostic(error, operation: 'refresh', stage: 'enrollment'),
    );
    // A migration kept for resumption still refuses connections: it is
    // followed again, slowly, rather than left without any poll until the
    // application restarts.
    void keepFollowing() {
      if (keepResumeMarker && locationMigration != null && profile != null) {
        _scheduleLocationMigrationPoll(
          LocationMigrationTracker.slowPollSeconds,
        );
      }
    }

    if (localMessage != null) {
      locationMigrationError = localMessage;
      keepFollowing();
      _notify();
      return;
    }
    if (keepResumeMarker &&
        error.statusCode == HttpStatus.notFound &&
        error.observedHttpStatus == HttpStatus.notFound &&
        error.errorCode == 'not_found') {
      await _reconcileMissingLocationMigration(operationId: operationId);
      return;
    }
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      locationMigrationError = capacityIssue.message;
      _refreshAfterCapacityRejection(capacityIssue, pendingTargetLocation);
    } else if (error.isUnauthorized) {
      await _expireLocalSession();
      locationMigrationError =
          'Votre session a expiré. Connectez-vous de nouveau.';
    } else {
      locationMigrationError = _migrationRefusalMessage(error.errorCode);
    }
    locationMigrationMessage = null;
    if (keepResumeMarker &&
        capacityIssue == null &&
        !error.isUnauthorized &&
        // Only an answer the server really sent ends the migration; a
        // locally synthesized error proves nothing about it.
        error.observedHttpStatus == error.statusCode &&
        AppController._terminalLocationMigrationErrorCodes.contains(
          error.errorCode,
        )) {
      // The server refuses to carry this migration on: polling it would
      // refuse every connection for good. The device list decides, as for a
      // missing migration, where the device now is; an unreachable list
      // keeps the migration and follows it again.
      await _reconcileMissingLocationMigration(
        message: _migration.error!,
        operationId: operationId,
      );
      return;
    }
    if (!keepResumeMarker) {
      locationMigration = null;
      pendingTargetLocation = null;
    } else {
      keepFollowing();
    }
    _notify();
  }

  static String _migrationRefusalMessage(String? code) => switch (code) {
    'location_migration_pending' => AppController._serverChangePendingMessage,
    'location_migration_blocked' || 'target_ca_mismatch' => 'Le serveur cible ne peut pas être préparé pour le moment. Réessayez plus tard ou contactez l’assistance.',
    'target_unavailable' || 'openvpn_signer_unavailable' => 'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.',
    'invalid_location' ||
    'not_found' ||
    'location_migration_conflict' => _abandonedMessage,
    _ => 'Le changement de serveur est momentanément indisponible. Réessayez plus tard.',
  };

  Future<void> _reconcileMissingLocationMigration({
    String message = _abandonedMessage,
    int? operationId,
  }) async {
    // A delayed terminal response runs outside the connection command that
    // prepared IPv4-only mode. Serialize its cleanup through the same command
    // finalizer. A live tunnel, a kill switch and any new owner keep priority.
    if (_connectionCommand == null &&
        _migration.reconnectProtocol != null &&
        _retainedProtectionProtocol != null &&
        activeProtocol == null &&
        ipv4OnlyEnabled &&
        !killSwitchEnabled) {
      final epoch = _migration.epoch;
      var started = false;
      await _runConnectionCommand((operationId) async {
        started = true;
        await _reconcileMigrationDevice(message, operationId: operationId);
      }, initialState: vpnStatus);
      if (!started && !_disposed && _migration.epoch == epoch) {
        _scheduleLocationMigrationPoll(2);
      }
      return;
    }
    await _reconcileMigrationDevice(message, operationId: operationId);
  }

  Future<void> _reconcileMigrationDevice(
    String message, {
    int? operationId,
  }) async {
    if (_migration.reconnectProtocol != null) _noteLocationChangeLostTunnel();
    _migration.reconnectProtocol = null;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    final migrationEpoch = _migration.epoch;
    final migration = locationMigration;
    final deviceRefreshEpoch = _deviceRegistry.refreshEpoch + 1;
    final deviceMutationEpoch = _deviceRegistry.mutationEpoch;
    bool sameMigration() =>
        _isCurrentSession(sessionEpoch, userId) &&
        migrationEpoch == _migration.epoch &&
        currentDeviceId == deviceId &&
        identical(locationMigration, migration);
    bool current() =>
        sameMigration() &&
        deviceRefreshEpoch == _deviceRegistry.refreshEpoch &&
        deviceMutationEpoch == _deviceRegistry.mutationEpoch;
    locationMigrationMessage = null;
    locationMigrationError = message;
    if (userId == null || deviceId == null) {
      _notify();
      return;
    }
    // Until the server's answer is reconciled, the migration is kept and,
    // since it refuses connections, followed again: never left blocking
    // without any poll. Reconciliation never releases the kill switch or
    // reconnects.
    void retryLater() {
      if (!_isCurrentSession(sessionEpoch, userId) ||
          migrationEpoch != _migration.epoch) {
        return;
      }
      _scheduleLocationMigrationPoll(LocationMigrationTracker.slowPollSeconds);
      _notify();
    }

    // A newer device list or mutation (the Devices page, for example) only
    // supersedes this snapshot: the same migration is reconciled again
    // later instead of being left refusing connections without a poll.
    bool stillCurrent() {
      if (current()) return true;
      if (sameMigration()) retryLater();
      return false;
    }

    await _readFor(operationId, refreshDevices());
    if (operationId != null && !_acceptConnectionOperation(operationId)) {
      // Its command gave way before the answer.
      if (sameMigration()) retryLater();
      return;
    }
    if (!stillCurrent()) return;
    if (!devicesReachable) {
      // The device's location cannot be confirmed yet.
      retryLater();
      return;
    }
    final confirmedLocation = _deviceRegistry.current?.location;
    try {
      if (confirmedLocation != null) {
        await _saveSelectedLocation(confirmedLocation.id);
        if (!stillCurrent()) return;
      }
      // A device the server lists without any location has no migration to
      // resume either: keeping the marker would refuse every connection.
      await _store.clearLocationMigration();
      if (!stillCurrent()) return;
    } catch (_) {
      // Keep the resume state until the durable cleanup is confirmed.
      retryLater();
      return;
    }
    _migration.clear();
    locationMigrationError = message;
    if (confirmedLocation != null) {
      _chosenLocationId = confirmedLocation.id;
      selectedLocation = confirmedLocation;
      realDeviceLocation = confirmedLocation;
      _locationSelectionUnavailable = false;
      _unavailableLocationId = null;
      if (_automaticReconnectLocation != null) {
        // The recovery follows the server shown, not the one just refused.
        _automaticReconnectLocation = confirmedLocation;
      }
      _prepareProfilesAfterMigration();
    }
    _noteLocationMigrationEndedWithoutReconnect();
    if (!_isCurrentSession(sessionEpoch, userId)) return;
    _notify();
    await _startAwaitedLaunchConnection();
  }

  /// A server change found at launch has ended: the launch connection that
  /// waited for it starts. Startup itself decides before it is complete.
  Future<void> _startAwaitedLaunchConnection() async {
    if (isInitialized && !isLocationMigrationActive) {
      await _resumeDeferredStartupAutoConnect();
    }
  }

  /// A server change stopped the tunnel and will not bring it back. One that
  /// could not even stop it leaves it running.
  void _noteLocationChangeLostTunnel() {
    if (activeProtocol == null) _locationChangeLostTunnel = true;
  }

  /// A migration ended without the reconnection it promised. A retained
  /// kill switch keeps blocking; its notice no longer says that the change
  /// continues, and the next Connect or Disconnect is the user's, unless an
  /// automatic recovery waited for the change: it goes on.
  void _noteLocationMigrationEndedWithoutReconnect() {
    _migration.reconnectProtocol = null;
    if (_connectionCommand == null && vpnStatus == VpnStatus.blocked) {
      errorMessage = AppController._interruptedWhileBlockedMessage;
    }
  }
}
