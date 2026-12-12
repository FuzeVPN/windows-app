// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

extension AmneziaWgFlow on AppController {
  Future<bool> _checkAmneziaWgDeviceLocation(int? operationId) async {
    if (currentDeviceId == null) return true;
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (devicesReachable &&
        (currentDeviceId == null ||
            _deviceRegistry.current?.location?.id == _requestedLocation?.id)) {
      return true;
    }
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = devicesReachable
        ? currentDeviceHasAmneziaWgProfile
              ? AppController._amneziaWgLocationLockedMessage
              : 'Sélectionnez le serveur actuel de cet appareil pour ajouter AmneziaWG.'
        : deviceErrorMessage;
    _notify();
    return false;
  }

  Future<void> _refreshCurrentAmneziaWgProfile(String token) async {
    final deviceId = currentDeviceId;
    if (deviceId == null || !_amneziaWgRuntimeAvailable) return;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final mutationEpoch = _deviceRegistry.mutationEpoch;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == deviceId &&
        _deviceRegistry.mutationEpoch == mutationEpoch;
    try {
      await _api.getAmneziaWgProfile(token: token, deviceId: deviceId);
      if (current()) _amneziaWgProfileDeviceId = deviceId;
    } on ApiException catch (error) {
      _recordAmneziaWgApiFailure('profile_read_failed', error);
      if (error.observedHttpStatus == HttpStatus.notFound && current()) {
        _amneziaWgProfileDeviceId = null;
      }
    } catch (error) {
      // An unreadable profile does not confirm its absence.
      _traceControllerFailure('devices', 'amneziawg_profile_refresh', error);
    }
  }

  Future<void> _enrollAndConnectAmneziaWg(
    String token, {
    required bool identityWasReset,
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
      final deviceId = currentDeviceId;
      // A profile this attempt creates is withdrawn again when its first
      // connection fails. One the server already held is kept.
      var profileIsNew = !currentDeviceHasAmneziaWgProfile;
      final publicKey = await _wireguard.getOrCreateAmneziaWgPublicKey(userId);
      if (!current()) return;
      final name = deviceId == null ? await _deviceRegistry.name() : null;
      if (!current()) return;
      // A location that announces IPv6 for AmneziaWG receives a dual-stack
      // request. With the same key it also adds IPv6 to an IPv4 profile.
      var dualStack = location.amneziaWgDualStack;
      var familiesChanged = false;
      var nodeWaits = 0;
      AmneziaWgProfile enrolled;
      while (true) {
        try {
          enrolled = deviceId == null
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
          break;
        } on ApiException catch (error) {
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
            if (!current()) return;
            continue;
          }
          if (!dualStack &&
              status == HttpStatus.conflict &&
              error.errorCode == 'amneziawg_ipv6_profile_locked') {
            // This device already holds a dual-stack profile, which never
            // shrinks to IPv4: read it back and keep both routes protected.
            profileIsNew = false;
            if (deviceId != null) {
              enrolled = await _api.getAmneziaWgProfile(
                token: token,
                deviceId: deviceId,
                locationId: location.id,
              );
              break;
            }
            // Without a known device, only the same key restores it.
            if (!familiesChanged) {
              familiesChanged = true;
              dualStack = true;
              continue;
            }
          }
          // The API answers a short lock or allocation wait on the node with
          // 503 and a brief Retry-After. The same key and device make the
          // repeated request restore the same profile.
          final retryAfter = error.retryAfterSeconds;
          if (nodeWaits >= AppController._amneziaWgEnrollmentRetries ||
              status != HttpStatus.serviceUnavailable ||
              error.errorCode != 'node_unavailable' ||
              retryAfter == null ||
              retryAfter < 1 ||
              retryAfter > 5) {
            rethrow;
          }
          nodeWaits++;
          await Future<void>.delayed(Duration(seconds: retryAfter));
          if (!current()) return;
        }
      }
      if (!current()) return;
      // Keep the new binding even if server activation takes longer than
      // this attempt. A later attempt attaches to the same logical device.
      currentDeviceId = enrolled.deviceId;
      _amneziaWgProfileDeviceId = enrolled.deviceId;
      realDeviceLocation = location;
      if (!await _saveDeviceBinding(
        enrolled.deviceId,
        protocol: VpnProtocol.amneziaWg,
        operationId: operationId,
      )) {
        return;
      }

      final activation = Stopwatch()..start();
      const activationBudget = Duration(seconds: 30);
      while (!enrolled.ready && current()) {
        final retry = Duration(seconds: max(1, enrolled.retryAfterSeconds));
        if (activation.elapsed + retry >= activationBudget) break;
        await Future<void>.delayed(retry);
        if (!current()) return;
        enrolled = await _api.getAmneziaWgProfile(
          token: token,
          deviceId: enrolled.deviceId,
          locationId: location.id,
        );
      }
      if (!current()) return;
      final configuration = enrolled.configuration;
      if (configuration == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = 'Le profil AmneziaWG est en cours d’activation. Réessayez dans quelques instants.';
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _knownTunnelLocationIds.remove(VpnProtocol.amneziaWg);
      _notify();
      try {
        await _wireguard.connectAmneziaWg(configuration, accountId: userId);
      } on PlatformException catch (error) {
        if (profileIsNew &&
            error.code != connectionCancelledCode &&
            current()) {
          await _withdrawUnusedAmneziaWgProfile(
            token,
            deviceId: enrolled.deviceId,
            userId: userId,
            deviceIsNew: deviceId == null,
            current: current,
          );
        }
        rethrow;
      }
      if (!current()) return;
      _markNativeConnected(VpnProtocol.amneziaWg, operationId: operationId);
    } on ApiException catch (error) {
      if (!current()) return;
      _recordAmneziaWgApiFailure('api_enrollment_failed', error);
      final retryAfter = error.retryAfterSeconds;
      if (error.observedHttpStatus == HttpStatus.tooManyRequests &&
          retryAfter != null &&
          retryAfter > 0) {
        _amneziaWgRetry = (
          userId: userId,
          until: _now().add(Duration(seconds: retryAfter)),
        );
      }
      final capacityIssue = _locationCapacityIssue(error);
      if (capacityIssue != null) {
        _transitionConnection(operationId, VpnStatus.error);
        deviceEnrollmentIssue = capacityIssue;
        unawaited(refreshLocations());
        return;
      }
      switch (error.errorCode) {
        case 'amneziawg_profile_exists'
            when error.observedHttpStatus == HttpStatus.conflict:
          _amneziaWgProfileDeviceId = currentDeviceId;
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = 'Retirez le profil AmneziaWG existant de cet appareil avant de renouveler son identité.';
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
          // Without a profile of its own, the device is locked by a server
          // change that has not finished yet.
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = currentDeviceHasAmneziaWgProfile
              ? AppController._amneziaWgLocationLockedMessage
              : 'Le changement de serveur est en cours. Réessayez dans quelques instants.';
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
    } on FormatException {
      if (!current()) return;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Le profil AmneziaWG reçu est invalide.';
    }
  }

  /// Withdraws a profile whose first connection failed. Left in place, it
  /// locks the device to this server and refuses a WireGuard enrollment to a
  /// device that has no other profile. Best effort: a profile the server
  /// keeps stays removable from Devices.
  Future<void> _withdrawUnusedAmneziaWgProfile(
    String token, {
    required String deviceId,
    required String userId,
    required bool deviceIsNew,
    required bool Function() current,
  }) async {
    try {
      _deviceRegistry.invalidateSnapshots();
      await _api.revokeAmneziaWgProfile(token: token, deviceId: deviceId);
    } catch (error) {
      if (error is ApiException) {
        _recordAmneziaWgApiFailure('profile_revocation_failed', error);
      }
      return;
    }
    if (!current()) return;
    _deviceRegistry.invalidateSnapshots();
    _amneziaWgProfileDeviceId = null;
    // The next profile needs a new pair. The failed tunnel has stopped, and
    // the reset leaves its network protection in place.
    await _safe<void>(_wireguard.resetAmneziaWgIdentity(accountId: userId));
    // A device that held this profile alone has given its place back.
    if (deviceIsNew && current() && currentDeviceId == deviceId) {
      await _forgetCurrentDeviceBinding();
    }
  }

  Future<void> _retryAfterAmneziaWgIdentityReset(int operationId) async {
    final userId = profile?.userId;
    if (userId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      return;
    }
    try {
      await _wireguard.resetAmneziaWgIdentity(accountId: userId);
      if (!_acceptConnectionOperation(operationId)) return;
      await _startDeviceConnection(
        identityWasReset: true,
        forcedProtocol: VpnProtocol.amneziaWg,
        operationId: operationId,
      );
    } on PlatformException {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      errorMessage =
          'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
      await _restoreRetainedNetworkProtection(operationId: operationId);
      _notify();
    }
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

  Future<DeviceRevocationResult> _revokeCurrentAmneziaWgProfile() async {
    final deviceId = currentDeviceId;
    final userId = profile?.userId;
    if (deviceId == null ||
        userId == null ||
        isConnectionBusy ||
        _isRevokingCurrentDevice ||
        isRevokingAmneziaWgProfile ||
        !currentDeviceHasAmneziaWgProfile) {
      return DeviceRevocationResult.failed;
    }
    var result = DeviceRevocationResult.failed;
    final previousStatus = vpnStatus;
    await _runConnectionCommand(
      (operationId) async {
        isRevokingAmneziaWgProfile = true;
        deviceErrorMessage = null;
        _notify();
        try {
          final token = await _safe(_accessToken());
          if (token == null || !_acceptConnectionOperation(operationId)) return;
          _deviceRegistry.invalidateSnapshots();
          await _api.revokeAmneziaWgProfile(token: token, deviceId: deviceId);
          _deviceRegistry.invalidateSnapshots();
          _amneziaWgProfileDeviceId = null;
          try {
            if (activeProtocol == VpnProtocol.amneziaWg ||
                _retainedProtectionProtocol == VpnProtocol.amneziaWg) {
              _cancelAutomaticReconnect();
              await _disconnectProtocol(VpnProtocol.amneziaWg);
            }
            await _wireguard.resetAmneziaWgIdentity(accountId: userId);
            result = DeviceRevocationResult.revoked;
          } catch (_) {
            result = DeviceRevocationResult.revokedWithLocalCleanupWarning;
          }
          await _restoreNetworkStateAfterFailedDisconnect(
            activeProtocol,
            operationId: operationId,
          );
          await refreshDevices();
          if (result == DeviceRevocationResult.revokedWithLocalCleanupWarning) {
            deviceErrorMessage = AppController._localCleanupWarningMessage;
          }
        } catch (error) {
          if (error is ApiException) {
            _recordAmneziaWgApiFailure('profile_revocation_failed', error);
          }
          if (result == DeviceRevocationResult.failed) {
            deviceErrorMessage = 'Impossible de retirer le profil AmneziaWG.';
          }
        } finally {
          if (result == DeviceRevocationResult.failed) {
            _transitionConnection(operationId, previousStatus);
            deviceErrorMessage ??= 'Impossible de retirer le profil AmneziaWG.';
          }
          isRevokingAmneziaWgProfile = false;
          _notify();
        }
      },
      initialState: previousStatus,
      cancellable: false,
    );
    return result;
  }
}
