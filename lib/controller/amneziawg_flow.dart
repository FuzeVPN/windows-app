// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

/// The profile the server gave to a connection, and whether that connection
/// created it, or this PC on the account.
typedef _AmneziaEnrollment = ({
  AmneziaWgProfile profile,
  bool isNew,
  bool deviceIsNew,
});

extension AmneziaWgFlow on AppController {
  Future<bool> _checkAmneziaWgDeviceLocation(
    String token,
    int? operationId, {
    required bool devicesRead,
  }) async {
    if (currentDeviceId == null) return true;
    if (!devicesRead) await _readFor(operationId, refreshDevices());
    if (!_acceptConnectionOperation(operationId)) return false;
    bool settled() =>
        devicesReachable &&
        (currentDeviceId == null ||
            _deviceRegistry.current?.location?.id == _requestedLocation?.id);
    if (settled()) return true;
    if (devicesReachable &&
        currentDeviceHasAmneziaWgProfile &&
        activeProtocol != VpnProtocol.amneziaWg &&
        _deviceRegistry.current?.location != null) {
      // This list is the first to tell of the profile that keeps the device
      // there: it is given back as one known from the start.
      await _releaseAmneziaWgLock(
        token,
        current: () => _acceptConnectionOperation(operationId),
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      if (settled()) return true;
    }
    // The API attaches AmneziaWG on the device's own server only. A device
    // that still sits elsewhere, its profile already given back, moves
    // with its WireGuard registration first.
    if (devicesReachable &&
        !currentDeviceHasAmneziaWgProfile &&
        await _moveDeviceToRequestedLocation(token, operationId)) {
      return true;
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (vpnStatus != VpnStatus.error) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = devicesReachable
          ? AppController._locationChangeFailedMessage
          : deviceErrorMessage;
    }
    _notify();
    return false;
  }

  /// Moves this device to the requested server the way a WireGuard
  /// connection does, without starting a tunnel. A failure is reported by
  /// the regular enrollment handler.
  Future<bool> _moveDeviceToRequestedLocation(
    String token,
    int? operationId, {
    bool allowOpenVpnProfileRelease = true,
  }) async {
    final userId = profile?.userId;
    final target = _requestedLocation;
    if (userId == null ||
        target == null ||
        !target.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return false;
    }
    bool current() => _acceptConnectionOperation(operationId);
    try {
      final publicKey = await _wireguard.getOrCreatePublicKey(
        accountId: userId,
      );
      if (!current()) return false;
      _deviceRegistry.invalidateSnapshots();
      final registration = await _registerDevice(
        token: token,
        publicKey: publicKey,
        operationId: operationId,
      );
      if (registration == null || !current()) return false;
      final configuration = registration.configuration;
      currentDeviceId = configuration.deviceId;
      if (!await _saveDeviceBinding(
        configuration.deviceId,
        protocol: VpnProtocol.wireGuard,
        operationId: operationId,
      )) {
        return false;
      }
      if (!current()) return false;
      realDeviceLocation = target;
      if (_supportsPreparedProfiles) {
        await _rememberActivation(publicKey, configuration);
      }
      return current();
    } on ApiException catch (error) {
      if (!current()) return false;
      if (allowOpenVpnProfileRelease && _isDeviceLocationLocked(error)) {
        // As on the WireGuard path, an OpenVPN profile holds the device's
        // server. Giving it back stops that engine, which would release a
        // protection it still owns: hand the protection over first.
        final owner = activeProtocol ?? _retainedProtectionProtocol;
        if (owner == VpnProtocol.openVpn &&
            !await _prepareConnectionNetworkProtection(
              VpnProtocol.amneziaWg,
              operationId: operationId,
            )) {
          return false;
        }
        if (await _releaseOpenVpnProfileForWireGuard(token)) {
          return _moveDeviceToRequestedLocation(
            token,
            operationId,
            allowOpenVpnProfileRelease: false,
          );
        }
        if (!current()) return false;
      }
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: false,
        operationId: operationId,
      );
      return false;
    } on PlatformException catch (error) {
      // Only a new identity then lets this PC change server.
      if (error.code == 'key_unavailable' &&
          _transitionConnection(operationId, VpnStatus.error)) {
        deviceEnrollmentIssue = AppController._localIdentityUnavailableIssue;
        errorMessage = AppController._localIdentityUnavailableMessage;
      }
      return false;
    } catch (_) {
      // A network cut the API client did not translate: the caller says that
      // the server change failed.
      return false;
    }
  }

  Future<void> _refreshCurrentAmneziaWgProfile(
    String token, {
    int? expectedRefreshEpoch,
  }) async {
    final deviceId = currentDeviceId;
    final refreshEpoch = expectedRefreshEpoch ?? _deviceRegistry.refreshEpoch;
    if (deviceId == null || refreshEpoch != _deviceRegistry.refreshEpoch) {
      return;
    }
    final advertised = _deviceRegistry.current?.hasAmneziaWgProfile == true;
    // Keep positive evidence across a read failure. A previous 404, however,
    // cannot attest that the profile is still absent on the next attempt.
    if (advertised) {
      _amneziaWgProfile = (deviceId: deviceId, present: true);
    } else if (_currentAmneziaWgPresence == false) {
      _amneziaWgProfile = null;
    }
    if (!_amneziaWgRuntimeAvailable) return;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final mutationEpoch = _deviceRegistry.mutationEpoch;
    final presenceBeforeRead = _currentAmneziaWgPresence;
    final cached = _stealth.cache?.amneziaWg;
    void replaceSavedProfile(AmneziaWgConfiguration? configuration) {
      final activation = _stealth.cache;
      if (cached == null ||
          cached.deviceId != deviceId ||
          activation == null ||
          !identical(activation.amneziaWg, cached)) {
        return;
      }
      // Only a definitive refusal, an activating peer or another
      // configuration invalidates the snapshot. A temporary outage must
      // preserve offline reconnection.
      unawaited(
        _safe<void>(
          _storeStealthActivation(
            activation.withAmnezia(
              configuration,
              configuration == null ? null : activation.amneziaPublicKey,
            ),
          ),
        ),
      );
      _scheduleStealthRefresh();
    }

    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == deviceId &&
        refreshEpoch == _deviceRegistry.refreshEpoch &&
        _deviceRegistry.mutationEpoch == mutationEpoch;
    try {
      final result = await _api.getAmneziaWgProfile(
        token: token,
        deviceId: deviceId,
      );
      if (!current()) return;
      _amneziaWgProfile = (deviceId: deviceId, present: true);
      _profiles.uncertainAmnezia = null;
      final configuration = result.configuration;
      if (configuration == null ||
          jsonEncode(configuration.toProfileJson()) !=
              jsonEncode(cached?.toProfileJson())) {
        replaceSavedProfile(configuration);
      }
    } on ApiException catch (error) {
      _recordAmneziaWgApiFailure('profile_read_failed', error);
      if (!current()) return;
      if (_sessionRefused(error)) {
        await _expireLocalSession();
        return;
      }
      // Background preparation may have attached a profile while this
      // earlier GET was outstanding. Its 404 predates that attachment.
      if (!advertised &&
          _currentAmneziaWgPresence == presenceBeforeRead &&
          error.apiStatus == HttpStatus.notFound) {
        _amneziaWgProfile = (deviceId: deviceId, present: false);
        _profiles.uncertainAmnezia = null;
        replaceSavedProfile(null);
      }
    } catch (error) {
      // An unreadable profile does not confirm its absence.
      _traceControllerFailure('devices', 'amneziawg_profile_refresh', error);
    }
  }

  /// Only the first manual connection may provision a new logical device.
  /// Preparation always supplies an id and attaches to that exact device.
  Future<({AmneziaWgProfile profile, String publicKey, bool restored})?>
  _requestAmneziaProfile({
    required String token,
    required String userId,
    required String? deviceId,
    required Location location,
    required bool Function() current,
  }) async {
    if (!current()) return null;
    final publicKey = await _wireguard.getOrCreateAmneziaWgPublicKey(userId);
    if (!current()) return null;
    final name = deviceId == null ? await _deviceRegistry.name() : null;
    if (!current() || (deviceId == null && _enrollmentNeedsUser)) return null;
    final accepted = await _sendAmneziaRequest(
      token: token,
      name: name,
      publicKey: publicKey,
      deviceId: deviceId,
      location: location,
      current: current,
    );
    if (accepted == null) return null;
    final (profile: enrolled, :restored) = accepted;
    if (!current()) {
      _noteAbandonedDevice(enrolled.deviceId, userId);
      return null;
    }
    _profiles.uncertainAmnezia = null;
    return (profile: enrolled, publicKey: publicKey, restored: restored);
  }

  /// Repeats the request while the API names a reason to: IPv6 lost or already
  /// held, or a node busy for a moment. Null when the command ended first.
  Future<({AmneziaWgProfile profile, bool restored})?> _sendAmneziaRequest({
    required String token,
    required String? name,
    required String publicKey,
    required String? deviceId,
    required Location location,
    required bool Function() current,
  }) async {
    var restored = false;
    // A location that announces IPv6 for AmneziaWG receives a dual-stack
    // request. With the same key it also adds IPv6 to an IPv4 profile.
    var dualStack = location.amneziaWgDualStack;
    var familiesChanged = false;
    var nodeWaits = 0;
    while (true) {
      try {
        final enrolled = deviceId == null
            ? await _api.createAmneziaWgDevice(
                token: token,
                name: name!,
                publicKey: publicKey,
                locationId: location.id,
                dualStack: dualStack,
              )
            : await _api.attachAmneziaWgProfile(
                token: token,
                deviceId: deviceId,
                publicKey: publicKey,
                locationId: location.id,
                dualStack: dualStack,
              );
        return (profile: enrolled, restored: restored);
      } on ApiException catch (error) {
        if (!current()) return null;
        final status = error.observedHttpStatus;
        if (dualStack &&
            !familiesChanged &&
            status == HttpStatus.serviceUnavailable &&
            error.errorCode == 'ipv6_unavailable') {
          // The node lost its IPv6 exit after the catalogue was read. A
          // device without a dual-stack profile may still take IPv4, and
          // the service then keeps native IPv6 blocked.
          familiesChanged = true;
          dualStack = false;
          unawaited(refreshLocations());
          await DiagnosticLog.record(
            area: 'network',
            event: 'ipv6_enrollment_fallback',
            code: 'ipv6_unavailable',
          );
          if (!current()) return null;
          continue;
        }
        if (!dualStack &&
            status == HttpStatus.conflict &&
            error.errorCode == 'amneziawg_ipv6_profile_locked') {
          // This device already holds a dual-stack profile, which never
          // shrinks to IPv4: read it back and keep both routes protected.
          restored = true;
          if (deviceId != null) {
            final kept = await _readWhile(
              current,
              _api.getAmneziaWgProfile(
                token: token,
                deviceId: deviceId,
                locationId: location.id,
              ),
            );
            return kept == null ? null : (profile: kept, restored: restored);
          }
          // Without a known device, only the same key restores it.
          if (!familiesChanged) {
            familiesChanged = true;
            dualStack = true;
            continue;
          }
        }
        final wait = _shortNodeWait(error);
        if (wait == null ||
            nodeWaits >= AppController._amneziaWgEnrollmentRetries) {
          rethrow;
        }
        nodeWaits++;
        await _pauseWhile(current, wait);
        if (!current()) return null;
      }
    }
  }

  /// The API answers a short lock or allocation wait on the node with
  /// 503 and a brief Retry-After. The same key and device make the
  /// repeated request restore the same profile.
  Duration? _shortNodeWait(ApiException error) {
    final seconds = error.retryAfterSeconds;
    return error.observedHttpStatus == HttpStatus.serviceUnavailable &&
            error.errorCode == 'node_unavailable' &&
            seconds != null &&
            seconds >= 1 &&
            seconds <= 5
        ? Duration(seconds: seconds)
        : null;
  }

  Future<AmneziaWgConfiguration?> _awaitAmneziaActivation(
    AmneziaWgProfile enrolled, {
    required String token,
    required Location location,
    required bool Function() current,
  }) async {
    final activation = Stopwatch()..start();
    final deviceId = enrolled.deviceId;
    const activationBudget = Duration(seconds: 30);
    while (!enrolled.ready && current()) {
      final retry = Duration(seconds: max(1, enrolled.retryAfterSeconds));
      if (activation.elapsed + retry >= activationBudget) break;
      await _pauseWhile(current, retry);
      if (!current()) return null;
      final remaining = activationBudget - activation.elapsed;
      if (remaining <= Duration.zero) return null;
      try {
        final update = await _readWhile(
          current,
          _api
              .getAmneziaWgProfile(
                token: token,
                deviceId: deviceId,
                locationId: location.id,
              )
              .timeout(remaining),
        );
        if (update == null) return null;
        enrolled = update;
      } on TimeoutException {
        return null;
      }
      if (enrolled.deviceId != deviceId || enrolled.locationId != location.id) {
        throw const FormatException('Invalid AmneziaWG profile.');
      }
    }
    if (!current()) return null;
    return enrolled.configuration;
  }

  void _noteAmneziaEnrollmentFailure(String userId, ApiException error) {
    _recordAmneziaWgApiFailure('api_enrollment_failed', error);
    final retryAfter = error.retryAfterSeconds;
    if (error.apiStatus == HttpStatus.tooManyRequests &&
        retryAfter != null &&
        retryAfter > 0) {
      _amneziaWgRetry = (
        userId: userId,
        pause: TimedPause(Duration(seconds: retryAfter), _elapsed),
      );
    }
  }

  /// Preparation never consumes a quota slot or withdraws an inactive profile.
  /// The caller stores the configuration with the matching WireGuard binding.
  Future<({AmneziaWgConfiguration configuration, String publicKey})?>
  _prepareAmneziaForDevice({
    required String token,
    required String userId,
    required String deviceId,
    required Location location,
    required bool Function() current,
    bool identityWasReset = false,
  }) async {
    final retry = _amneziaWgRetry;
    if (retry != null && retry.userId == userId && retry.pause.isActive) {
      return null;
    }
    bool bound() =>
        current() &&
        currentDeviceId == deviceId &&
        profile?.userId == userId &&
        (realDeviceLocation == null || realDeviceLocation!.id == location.id);
    try {
      final result = await _requestAmneziaProfile(
        token: token,
        userId: userId,
        deviceId: deviceId,
        location: location,
        current: bound,
      );
      if (!bound() || result == null) return null;
      final enrolled = result.profile;
      if (enrolled.deviceId != deviceId || enrolled.locationId != location.id) {
        throw const FormatException('Invalid AmneziaWG profile.');
      }
      _amneziaWgProfile = (deviceId: deviceId, present: true);
      final configuration = await _awaitAmneziaActivation(
        enrolled,
        token: token,
        location: location,
        current: bound,
      );
      if (!bound() || configuration == null) return null;
      _profiles.renewedFor = null;
      return (configuration: configuration, publicKey: result.publicKey);
    } on ApiException catch (error) {
      if (!bound()) return null;
      _noteAmneziaEnrollmentFailure(userId, error);
      if (error.observedHttpStatus == HttpStatus.conflict &&
          error.errorCode == 'amneziawg_profile_exists') {
        _amneziaWgProfile = (deviceId: deviceId, present: true);
      }
      if (!identityWasReset &&
          _profiles.renewedFor != deviceId &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          activeProtocol != VpnProtocol.amneziaWg) {
        // The account no longer accepts this AmneziaWG key and no tunnel
        // uses it. Like WireGuard during a connection, the profile gets a
        // new pair instead of staying out of reach, once per device until
        // a profile is attached.
        _profiles.renewedFor = deviceId;
        await _safe<void>(_resetAmneziaWgIdentity(userId));
        if (!bound()) return null;
        return _prepareAmneziaForDevice(
          token: token,
          userId: userId,
          deviceId: deviceId,
          location: location,
          current: current,
          identityWasReset: true,
        );
      }
      rethrow;
    }
  }

  /// Attaches the profile of this connection and saves its device. Null when
  /// the command ended, or when that device could not be saved.
  Future<_AmneziaEnrollment?> _enrollAmneziaWg(
    String token, {
    required String userId,
    required Location location,
    required bool Function() current,
    required int? operationId,
  }) async {
    final deviceId = currentDeviceId;
    // A profile this attempt creates is withdrawn again when its first
    // connection fails. One the server already held is kept.
    final mayCreate = deviceId == null
        ? devicesReachable
        : _currentAmneziaWgPresence == false;
    final result = await _requestAmneziaProfile(
      token: token,
      userId: userId,
      deviceId: deviceId,
      location: location,
      current: current,
    );
    if (!current() || result == null) return null;
    final enrolled = result.profile;
    // Even a POST with no local binding can restore a device by key.
    final profileIsNew =
        mayCreate &&
        !result.restored &&
        enrolled.createdByRequest &&
        (deviceId != null ||
            !devices.any((device) => device.deviceId == enrolled.deviceId));
    // Keep the new binding even if server activation takes longer than
    // this attempt. A later attempt attaches to the same logical device.
    currentDeviceId = enrolled.deviceId;
    _amneziaWgProfile = (deviceId: enrolled.deviceId, present: true);
    // The user explicitly requested this profile again after removing it.
    _profiles.removedAt = null;
    realDeviceLocation = location;
    if (!await _saveDeviceBinding(
      enrolled.deviceId,
      protocol: VpnProtocol.amneziaWg,
      operationId: operationId,
    )) {
      return null;
    }
    return (
      profile: enrolled,
      isNew: profileIsNew,
      deviceIsNew: deviceId == null,
    );
  }

  /// The engine reported [error], which may only be a lost reply. True when
  /// the tunnel did start, or the command ended: nothing is left to report.
  Future<bool> _settleLostAmneziaReply(
    PlatformException error,
    _AmneziaEnrollment enrolled, {
    required String token,
    required String userId,
    required bool Function() current,
    required int? operationId,
  }) async {
    // A lost broker reply does not tell us whether the tunnel started.
    // Neither an ambiguous failure nor a failed status read permits a
    // destructive cleanup. An idle, prepared owner can still report AWG.
    final connected = await _safe(_observeAmneziaWgConnection());
    if (!current()) return true;
    if (connected == true) {
      if (_markNativeConnected(
        VpnProtocol.amneziaWg,
        operationId: operationId,
        cached: true,
      )) {
        _scheduleProfilePreparation();
      }
      return true;
    }
    if (enrolled.isNew &&
        connected == false &&
        const {
          'tunnel_handshake_timeout',
          'tunnel_failure',
          'runtime_unavailable',
          'key_unavailable',
          'storage_failure',
          'permission_denied',
          'invalid_configuration',
          'network_protection_failed',
        }.contains(error.code)) {
      await _withdrawUnusedAmneziaWgProfile(
        token,
        deviceId: enrolled.profile.deviceId,
        userId: userId,
        deviceIsNew: enrolled.deviceIsNew,
        current: current,
      );
    }
    return false;
  }

  Future<void> _enrollAndConnectAmneziaWg(
    String token, {
    required bool identityWasReset,
    bool allowProfileRelease = true,
    int? operationId,
  }) async {
    final userId = profile!.userId;
    final location = _requestedLocation!;
    final sessionEpoch = _session.epoch;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return;
    _deviceRegistry.invalidateSnapshots();
    try {
      final enrolled = await _enrollAmneziaWg(
        token,
        userId: userId,
        location: location,
        current: current,
        operationId: operationId,
      );
      if (enrolled == null) return;
      final configuration = await _awaitAmneziaActivation(
        enrolled.profile,
        token: token,
        location: location,
        current: current,
      );
      if (!current()) return;
      if (configuration == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = 'Le profil AmneziaWG est en cours d’activation. Réessayez dans quelques instants.';
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _forgetTunnelLocation(VpnProtocol.amneziaWg);
      _notify();
      try {
        await _connectAmneziaWgTunnel(
          configuration,
          accountId: userId,
          operationId: operationId,
        );
      } on PlatformException catch (error) {
        if (!current() ||
            error.code == connectionCancelledCode ||
            error.code == 'runtime_owned_by_another_user') {
          rethrow;
        }
        if (!await _settleLostAmneziaReply(
          error,
          enrolled,
          token: token,
          userId: userId,
          current: current,
          operationId: operationId,
        )) {
          rethrow;
        }
        return;
      }
      if (!current()) return;
      if (_markNativeConnected(
        VpnProtocol.amneziaWg,
        operationId: operationId,
      )) {
        _scheduleProfilePreparation();
      }
    } on ApiException catch (error) {
      if (!current()) return;
      _noteAmneziaEnrollmentFailure(userId, error);
      await _settleAmneziaRefusal(
        error,
        token,
        location: location,
        identityWasReset: identityWasReset,
        allowProfileRelease: allowProfileRelease,
        current: current,
        operationId: operationId,
      );
    } on FormatException {
      if (!current()) return;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Le profil AmneziaWG reçu est invalide.';
    } on IOException catch (error) {
      if (!current()) return;
      if (!await _reportEnrollmentTransportFailure(
        error,
        area: 'amneziawg',
        operationId: operationId,
      )) {
        rethrow;
      }
    }
  }

  Future<void> _settleAmneziaRefusal(
    ApiException error,
    String token, {
    required Location location,
    required bool identityWasReset,
    required bool allowProfileRelease,
    required bool Function() current,
    required int? operationId,
  }) async {
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      _transitionConnection(operationId, VpnStatus.error);
      deviceEnrollmentIssue = capacityIssue;
      _refreshAfterCapacityRejection(capacityIssue, location);
      return;
    }
    switch (error.errorCode) {
      case 'amneziawg_profile_exists'
          when error.observedHttpStatus == HttpStatus.conflict:
        if (currentDeviceId case final id?) {
          _amneziaWgProfile = (deviceId: id, present: true);
        }
        // The profile on the server belongs to a key this device no
        // longer has. Give it back, then enroll the current key once.
        if (allowProfileRelease &&
            await _releaseAmneziaWgLock(token, current: current)) {
          await _enrollAndConnectAmneziaWg(
            token,
            identityWasReset: identityWasReset,
            allowProfileRelease: false,
            operationId: operationId,
          );
          return;
        }
        if (!current()) return;
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = AppController._amneziaWgConnectionFailedMessage;
        return;
      // The dual-stack profile of this key waits for the node's IPv6 exit
      // and could not be read back. It is never reduced to IPv4.
      case 'amneziawg_ipv6_profile_locked'
          when error.observedHttpStatus == HttpStatus.conflict:
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = 'Le profil AmneziaWG est en cours d’activation. Réessayez dans quelques instants.';
        return;
      case 'device_location_locked'
          when error.observedHttpStatus == HttpStatus.conflict:
        if (currentDeviceId == null) {
          // Nothing was given back for a device this PC does not know.
          if (await _findLockedDevice(
            token,
            protocol: VpnProtocol.amneziaWg,
            operationId: operationId,
          )) {
            _profiles.startOverFor = operationId;
            return;
          }
          if (!current()) return;
          break;
        }
        // The connection start has already given back a profile that
        // held another server: what locks the device now is a server
        // change that has not finished yet.
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = AppController._serverChangePendingMessage;
        return;
      // The catalogue that offered this location is stale.
      case 'amneziawg_version_unsupported'
          when error.observedHttpStatus == HttpStatus.conflict:
        unawaited(refreshLocations());
      case 'ipv6_unavailable'
          when error.observedHttpStatus == HttpStatus.serviceUnavailable:
        unawaited(refreshLocations());
      case 'invalid_amneziawg_profile':
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = 'Le profil AmneziaWG reçu est invalide.';
        return;
    }
    await _handleDeviceEnrollmentError(
      error,
      identityWasReset: identityWasReset,
      operationId: operationId,
    );
  }

  Future<bool?> _observeAmneziaWgConnection() async {
    final tunnel = await _tunnelOf(VpnProtocol.wireGuard);
    if (tunnel?.anothers != null) return null;
    final connected = tunnel != null;
    final backend = await _wireguard.activeProtocol();
    if (backend == VpnProtocol.amneziaWg) return connected;
    if (backend == null && !connected) return false;
    return null;
  }

  /// Withdraws a profile whose first connection failed. Left in place, it
  /// locks the device to this server and refuses a WireGuard enrollment to a
  /// device that has no other profile. Best effort: a profile the server
  /// keeps is given back by the next server change.
  Future<void> _withdrawUnusedAmneziaWgProfile(
    String token, {
    required String deviceId,
    required String userId,
    required bool deviceIsNew,
    required bool Function() current,
  }) async {
    final epoch = _session.epoch;
    bool held() =>
        _isCurrentSession(epoch, userId) && currentDeviceId == deviceId;
    try {
      await _revokeAmneziaWgProfile(token, deviceId);
    } catch (error) {
      if (error is ApiException) {
        _recordAmneziaWgApiFailure('profile_revocation_failed', error);
        if (current() && _sessionRefused(error)) {
          await _expireLocalSession();
        }
      }
      return;
    }
    // The server has removed it, even for a command cancelled meanwhile.
    if (!held()) return;
    _deviceRegistry.invalidateSnapshots();
    _amneziaWgProfile = (deviceId: deviceId, present: false);
    // The next profile needs a new pair. The failed tunnel has stopped, and
    // the reset leaves its network protection in place.
    await _safe<void>(_resetAmneziaWgIdentity(userId));
    // A device that held this profile alone has given its place back.
    if (deviceIsNew && held()) {
      await _forgetCurrentDeviceBinding();
    }
  }

  /// [unreadableIn]: the session that retires this PC when the key that cannot
  /// be read is that of WireGuard, which moves it to another server.
  Future<void> _retryAfterAmneziaWgIdentityReset(
    int operationId,
    String userId, {
    required String? unreadableIn,
  }) async {
    try {
      if (unreadableIn != null &&
          await _isWireGuardKeyUnreadable(userId) &&
          !await _replaceWireGuardIdentity(userId, unreadableIn, operationId)) {
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await _resetAmneziaWgIdentity(userId);
      if (!_acceptConnectionOperation(operationId)) return;
      await _startDeviceConnection(
        identityWasReset: true,
        forcedProtocol: VpnProtocol.amneziaWg,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'amneziawg',
          error: error,
        );
        _notify();
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await _settleFailedIdentityReset(operationId);
      _notify();
    }
  }

  Future<bool> _isWireGuardKeyUnreadable(String userId) async {
    try {
      await _wireguard.getOrCreatePublicKey(accountId: userId);
      return false;
    } on PlatformException catch (error) {
      // A dismissed Windows prompt says nothing of the key.
      if (error.code == connectionCancelledCode) rethrow;
      return error.code == 'key_unavailable';
    }
  }

  /// This PC becomes a new device, without its former AmneziaWG profile.
  Future<bool> _replaceWireGuardIdentity(
    String userId,
    String token,
    int operationId,
  ) async {
    if (!await _prepareConnectionThroughApi(
      VpnProtocol.amneziaWg,
      operationId: operationId,
    )) {
      return false;
    }
    await _retireUnreadableDevice(token);
    if (!_acceptConnectionOperation(operationId)) return false;
    final epoch = _session.epoch;
    await _wireguard.recreateIdentityForAccount(userId);
    if (_isCurrentSession(epoch, userId)) await _forgetCurrentDeviceBinding();
    return _acceptConnectionOperation(operationId);
  }

  void _recordAmneziaWgApiFailure(String event, ApiException error) {
    final requestId = error.serverRequestId;
    if (requestId == null) return;
    unawaited(
      DiagnosticLog.record(
        area: 'amneziawg',
        event: event,
        httpStatus: error.observedHttpStatus,
        serverRequestId: requestId,
      ),
    );
  }

  /// Asks the server to remove the AmneziaWG profile. True when it no longer
  /// held one.
  Future<bool> _revokeAmneziaWgProfile(String token, String deviceId) async {
    _deviceRegistry.invalidateSnapshots();
    // Until the answer is known, and for as long as it is not.
    _profiles.uncertainAmnezia = deviceId;
    try {
      await _api.revokeAmneziaWgProfile(token: token, deviceId: deviceId);
      _profiles.uncertainAmnezia = null;
      return false;
    } on ApiException catch (error) {
      // The profile is already gone: the answer to an earlier request was
      // lost, or another client removed it or this PC. Only the API's own
      // answer counts, never the 404 of something in between.
      if (error.apiStatus != HttpStatus.notFound || _hasLocalApiCause(error)) {
        rethrow;
      }
      _profiles.uncertainAmnezia = null;
      return true;
    }
  }

  /// Reads a profile whose removal was never confirmed again before it is
  /// used. An API that cannot answer leaves the saved copy in place: it may
  /// be all that still connects this PC.
  Future<void> _verifyAmneziaWgProfile(int? operationId) => _waitWhile(
    () => _acceptConnectionOperation(operationId),
    _safe<void>(refreshDevices().timeout(const Duration(seconds: 5))),
  );

  /// The profile is withdrawn: the next one needs a new pair. The engine of a
  /// lost tunnel can still run, waiting for its server, and the service keeps
  /// the pair until it stops. Neither step lifts the kill switch.
  Future<void> _dropAmneziaWgPair(
    String userId, {
    required bool Function() current,
  }) async {
    try {
      await _resetAmneziaWgIdentity(userId);
    } on PlatformException catch (error) {
      if (error.code != AppController._tunnelActiveCode ||
          activeProtocol != null ||
          !current()) {
        return;
      }
      await _safe<void>(_wireguard.suspendForMigration());
      if (!current()) return;
      await _safe<void>(_resetAmneziaWgIdentity(userId));
    } catch (_) {
      // The server then asks to renew the identity.
    }
  }

  /// Gives back the AmneziaWG profile that ties this device to its server,
  /// so that a server change the user asked for can go ahead. Nobody has to
  /// remove it by hand: the profile is attached again on the destination when
  /// AmneziaWG is next needed. The caller has stopped any AmneziaWG tunnel
  /// that still works.
  Future<bool> _releaseAmneziaWgLock(
    String token, {
    required bool Function() current,
  }) async {
    final deviceId = currentDeviceId;
    final userId = profile?.userId;
    if (deviceId == null || userId == null || !current()) return false;
    final epoch = _session.epoch;
    var alreadyGone = false;
    try {
      alreadyGone = await _revokeAmneziaWgProfile(token, deviceId);
    } catch (error) {
      if (!current()) return false;
      if (error is ApiException) {
        _recordAmneziaWgApiFailure('profile_revocation_failed', error);
        if (_sessionRefused(error)) {
          await _expireLocalSession();
        }
      }
      return false;
    }
    // The server has removed the profile. A command cancelled meanwhile
    // records it too, or its configuration would be tried again later.
    if (!_isCurrentSession(epoch, userId) || currentDeviceId != deviceId) {
      return false;
    }
    _deviceRegistry.invalidateSnapshots();
    _amneziaWgProfile = (deviceId: deviceId, present: false);
    // Remembering the old server keeps the background preparation from
    // attaching the profile there again while the device is moving.
    _forgetPreparedAmnezia(removed: true);
    // The service may still hold the tunnel of this profile: going back to
    // its server now needs a full connection.
    final resumable = _resumableLocationId(VpnProtocol.amneziaWg);
    _knownTunnelLocationIds.remove(VpnProtocol.amneziaWg);
    if (_cachedLocationId == resumable) _doubtCachedLocation();
    if (_automaticReconnectIntent == VpnProtocol.amneziaWg) {
      if (_automaticReconnectInProgress) {
        // This recovery gives the profile back to reach the requested server:
        // a failure from here on must not end it.
        _automaticReconnectLocation ??= _requestedLocation;
      } else {
        _cancelAutomaticReconnect();
      }
    }
    await _dropAmneziaWgPair(userId, current: current);
    if (!current()) return false;
    // A device that held this profile alone is gone from the account: the
    // list says whether this one still has a server to leave. Nobody removed
    // it then, and the change under way enrolls this PC again.
    final intent = _automaticReconnectIntent;
    final intentLocation = _automaticReconnectLocation;
    final attempts = _automaticReconnectAttempts;
    final generation = _reconnectGeneration;
    await _readWhile(current, refreshDevices());
    if (!current()) return false;
    // Unless the account had already removed the profile, or this PC with
    // it: only a connection the user asked for then enrolls it again.
    if (currentDeviceId == null && !alreadyGone) {
      _forgetDeviceRemoval();
      // Learning of that removal ended the recovery. Only that is undone:
      // anything else that ended it meanwhile moved the generation further.
      if (_reconnectGeneration == generation + 1) {
        _reconnectGeneration = generation;
        _automaticReconnectIntent = intent;
        _automaticReconnectLocation = intentLocation;
        _automaticReconnectAttempts = attempts;
      }
    }
    return true;
  }
}
