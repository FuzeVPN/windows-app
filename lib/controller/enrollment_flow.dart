// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// This PC on the account: enrolling its key with the API, keeping which device
// it is, and settling what the API or the engine refused.
extension EnrollmentFlow on AppController {
  Future<void> _enrollAndConnect(
    String token, {
    required bool identityWasReset,
    String? attachmentDeviceId,
    bool allowOpenVpnProfileRelease = true,
    bool allowAmneziaWgRelease = true,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _deviceRegistry.invalidateSnapshots();
    _nativeConnectionFailure = null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final enrolled = await _enrollWireGuard(
        token,
        attachmentDeviceId: attachmentDeviceId,
        operationId: operationId,
      );
      if (enrolled == null || !_acceptConnectionOperation(operationId)) return;
      final (:publicKey, :configuration) = enrolled;
      if (_supportsPreparedProfiles) {
        final activation = await _rememberActivation(publicKey, configuration);
        if (!_acceptConnectionOperation(operationId)) return;
        if (vpnProtocol == VpnProtocol.stealth ||
            protocolPreference == VpnProtocolPreference.automatic) {
          await _connectPrepared(
            activation,
            token,
            operationId: operationId,
            newlyEnrolled: true,
          );
          return;
        }
      } else if (vpnProtocol == VpnProtocol.stealth) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _stealthUnavailableMessage;
        return;
      }
      nativeConnectAttempted = true;
      await _connectEnrolledWireGuard(configuration, operationId: operationId);
    } on ApiException catch (error) {
      await _settleWireGuardRefusal(
        error,
        token,
        identityWasReset: identityWasReset,
        attachmentDeviceId: attachmentDeviceId,
        allowOpenVpnProfileRelease: allowOpenVpnProfileRelease,
        allowAmneziaWgRelease: allowAmneziaWgRelease,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      await _settleNativeConnectFailure(
        error,
        protocol: VpnProtocol.wireGuard,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } catch (error) {
      await _settleUnexpectedConnectFailure(
        error,
        protocol: VpnProtocol.wireGuard,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }

  /// Enrolls this PC's key, or attaches it to the device
  /// [attachmentDeviceId], and saves the binding. Null when the attempt ended
  /// here: settled, or replaced by another command.
  Future<({String publicKey, DeviceConfiguration configuration})?>
  _enrollWireGuard(
    String token, {
    required String? attachmentDeviceId,
    int? operationId,
  }) async {
    // The native bridge creates and retains the private key. Dart receives
    // the public key only, then asks the API for a short, complete tunnel
    // configuration for the selected location.
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'local_identity_ready',
    );
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      attachmentDeviceId: attachmentDeviceId,
      operationId: operationId,
    );
    if (registration == null) return null;
    final configuration = registration.configuration;
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'api_configuration_received',
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    currentDeviceId = configuration.deviceId;
    if (!await _saveDeviceBinding(
      configuration.deviceId,
      protocol: VpnProtocol.wireGuard,
      operationId: operationId,
    )) {
      // A local storage failure is not a WireGuard startup failure.
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    realDeviceLocation = _requestedLocation;
    return (publicKey: publicKey, configuration: configuration);
  }

  Future<void> _connectEnrolledWireGuard(
    DeviceConfiguration configuration, {
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
    _notify();
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'native_connect_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _forgetTunnelLocation(VpnProtocol.wireGuard);
    _rememberTunnelIpv6(VpnProtocol.wireGuard, configuration.supportsIpv6);
    await _watchHandshake(_wireguard.connect(configuration));
    if (!_acceptConnectionOperation(operationId)) return;
    // The native connect call returns success only after Windows reports the
    // WireGuard service running and the requested protections are active.
    // A second SCM query from the unelevated UI can briefly be denied even
    // though that confirmed tunnel is already carrying traffic.
    if (_markNativeConnected(VpnProtocol.wireGuard, operationId: operationId)) {
      _noteUnroutedSplitTunnelRanges(VpnProtocol.wireGuard);
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'native_connect_acknowledged',
    );
  }

  /// Answers a refused enrollment: enrolls once more when what refused it can
  /// be put right, otherwise shows it.
  Future<void> _settleWireGuardRefusal(
    ApiException error,
    String token, {
    required bool identityWasReset,
    required String? attachmentDeviceId,
    required bool allowOpenVpnProfileRelease,
    required bool allowAmneziaWgRelease,
    int? operationId,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    if (attachmentDeviceId == null &&
        allowOpenVpnProfileRelease &&
        _isDeviceLocationLocked(error)) {
      if (await _enrollAfterProfileRelease(
        error,
        token,
        identityWasReset: identityWasReset,
        allowAmneziaWgRelease: allowAmneziaWgRelease,
        operationId: operationId,
      )) {
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await DiagnosticLog.recordFailure(
      area: 'wireguard',
      event: 'api_enrollment_failed',
      error: error,
      stage: 'enrollment',
    );
    if (attachmentDeviceId != null &&
        operationId != null &&
        error.apiStatus == HttpStatus.notFound &&
        !_hasLocalApiCause(error) &&
        _profiles.recoveredBy != operationId) {
      // The account may no longer hold this device: its list says so, and
      // drops the stale binding.
      _profiles.recoveredBy = operationId;
      await _readFor(operationId, refreshDevices());
      if (!_acceptConnectionOperation(operationId)) return;
      if (devicesReachable && currentDeviceId == null) {
        _profiles.startOverFor = operationId;
        return;
      }
    }
    if (error.statusCode == HttpStatus.conflict &&
        error.errorCode == 'device_identity_revoked' &&
        !identityWasReset) {
      if (attachmentDeviceId == null && !_connectionRequestedByUser) {
        await _settleRevokedDevice(operationId);
        return;
      }
      if (await _recreateWireGuardIdentityForRecovery(
        operationId: operationId,
        preserveDeviceBinding: attachmentDeviceId != null,
      )) {
        await _enrollAndConnect(
          token,
          identityWasReset: true,
          attachmentDeviceId: attachmentDeviceId,
          operationId: operationId,
        );
        return;
      }
      if (operationId != null && _connectCancelled(operationId)) return;
    }
    await _handleDeviceEnrollmentError(
      error,
      identityWasReset: identityWasReset,
      attachingWireGuardProfile: attachmentDeviceId != null,
      operationId: operationId,
    );
  }

  /// Gives back the profile that locks this device to another server, then
  /// enrolls once more. True once the attempt is over; false when an OpenVPN
  /// profile could not be given back, and the refusal stands.
  Future<bool> _enrollAfterProfileRelease(
    ApiException error,
    String token, {
    required bool identityWasReset,
    required bool allowAmneziaWgRelease,
    int? operationId,
  }) async {
    if (currentDeviceId == null) {
      await _findLockedDevice(
        token,
        protocol: VpnProtocol.wireGuard,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return true;
    }
    await _readFor(operationId, _refreshCurrentAmneziaWgProfile(token));
    if (!_acceptConnectionOperation(operationId)) return true;
    if (currentDeviceHasAmneziaWgProfile) {
      // The profile was not known when the connection started. Give it back
      // now and enroll once more on the requested server.
      if (allowAmneziaWgRelease &&
          await _releaseAmneziaWgLock(
            token,
            current: () => _acceptConnectionOperation(operationId),
          )) {
        await _enrollAndConnect(
          token,
          identityWasReset: identityWasReset,
          allowAmneziaWgRelease: false,
          operationId: operationId,
        );
        return true;
      }
      if (!_acceptConnectionOperation(operationId)) return true;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = AppController._locationChangeFailedMessage;
      return true;
    }
    // OpenVPN still holds this device's location: the expected first step of
    // a protocol switch, so neither a failure nor an incident.
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'openvpn_profile_release_required',
      code: error.diagnosticFailureCode,
      httpStatus: error.diagnosticHttpStatus,
    );
    if (await _releaseOpenVpnProfileForWireGuard(token)) {
      await _enrollAndConnect(
        token,
        identityWasReset: identityWasReset,
        allowOpenVpnProfileRelease: false,
        operationId: operationId,
      );
      return true;
    }
    return false;
  }

  /// Settles an enrollment and its connection ended by a native error.
  /// [attempted] once the tunnel of [protocol] was asked for.
  Future<void> _settleNativeConnectFailure(
    PlatformException error, {
    required VpnProtocol protocol,
    required bool attempted,
    int? operationId,
  }) async {
    if (error.code == connectionCancelledCode) {
      await _settleCancelledConnect(
        operationId,
        area: protocol.diagnosticArea,
        error: error,
      );
      return;
    }
    if (attempted &&
        error.code != 'runtime_owned_by_another_user' &&
        await _recoverFailedConnect(
          protocol,
          code: DiagnosticLog.nativeFailureCode(error.code),
          operationId: operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    final openVpn = protocol == VpnProtocol.openVpn;
    if (openVpn) _rememberOpenVpnCertificateRefusal(error.code);
    _recordNativeConnectionFailure(operationId, error.code);
    final failed = _failedProtocol(protocol);
    await DiagnosticLog.recordFailure(
      area: failed.diagnosticArea,
      event: 'native_connect_failed',
      error: error,
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = switch (failed) {
      VpnProtocol.openVpn => _openVpnPlatformErrorMessage(
        error.code,
        error.details,
      ),
      VpnProtocol.amneziaWg => AppController._amneziaWgFailureMessage(error),
      _ => _wireGuardPlatformErrorMessage(error.code, error.details),
    };
    if (openVpn &&
        !attempted &&
        error.code == AppController._openVpnIdentityUnreadableCode) {
      // Trying again would read the same lost key: the renewal prepares
      // another one beside it.
      _setOpenVpnIssue(
        DeviceEnrollmentIssueKind.openVpnIdentityUnreadable,
        _openVpnPlatformErrorMessage(
          AppController._openVpnIdentityUnreadableCode,
        ),
      );
    }
    // OpenVPN too enrolls this PC with its WireGuard identity.
    if (error.code == 'key_unavailable') {
      deviceEnrollmentIssue = AppController._localIdentityUnavailableIssue;
    }
  }

  /// [_settleNativeConnectFailure] for any other error.
  Future<void> _settleUnexpectedConnectFailure(
    Object error, {
    required VpnProtocol protocol,
    required bool attempted,
    int? operationId,
  }) async {
    if (attempted &&
        await _recoverFailedConnect(
          protocol,
          code: 'unexpected_error',
          operationId: operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    final failed = _failedProtocol(protocol);
    if (!attempted &&
        await _reportEnrollmentTransportFailure(
          error,
          area: failed.diagnosticArea,
          operationId: operationId,
        )) {
      return;
    }
    await DiagnosticLog.record(
      area: failed.diagnosticArea,
      event: 'native_connect_failed',
      code: 'unexpected_error',
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = _unexpectedFailureMessage(failed);
  }

  /// Automatic goes on from a WireGuard enrollment to AmneziaWG: its failure
  /// is named as such.
  VpnProtocol _failedProtocol(VpnProtocol enrolled) =>
      enrolled == VpnProtocol.wireGuard && vpnProtocol == VpnProtocol.amneziaWg
      ? VpnProtocol.amneziaWg
      : enrolled;

  /// True when the tunnel is up although its native call failed with [code].
  Future<bool> _recoverFailedConnect(
    VpnProtocol protocol, {
    required String code,
    int? operationId,
  }) async {
    if (!await _recoverNativeConnection(protocol, operationId: operationId)) {
      return false;
    }
    await DiagnosticLog.record(
      area: protocol.diagnosticArea,
      event: 'native_state_recovered',
      code: code,
    );
    return true;
  }

  /// The refusal is how an automatic attempt learns of the removal: the
  /// device list then records it, for the next launches too.
  Future<void> _settleRevokedDevice(int? operationId) async {
    await _readFor(operationId, refreshDevices());
    if (!_acceptConnectionOperation(operationId)) return;
    await _settleRemovedDevice(operationId);
  }

  /// Ends an enrollment, or the [renewal] of a certificate, whose API request
  /// got no answer: no tunnel was started, so the access to the service is at
  /// fault and not the VPN engine. Returns false for any other error, left to
  /// the caller.
  Future<bool> _reportEnrollmentTransportFailure(
    Object error, {
    required String area,
    bool renewal = false,
    int? operationId,
  }) async {
    final untrusted = error is TlsException;
    if (!untrusted && error is! SocketException && error is! HttpException) {
      return false;
    }
    final stage = renewal ? 'certificate_renewal' : 'enrollment';
    await DiagnosticLog.recordFailure(
      area: area,
      event: renewal ? 'certificate_renewal_failed' : 'api_enrollment_failed',
      error: error,
      stage: stage,
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return true;
    _diagnosticCandidate = DiagnosticError(
      code: untrusted ? 'tls_handshake_failed' : 'network_error',
      domain: 'api',
      operation: _diagnosticOperation,
      stage: stage,
    );
    errorMessage = untrusted
        ? 'La connexion sécurisée au service n’a pas pu être vérifiée.'
        : 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';
    return true;
  }

  Future<bool> _recreateWireGuardIdentityForRecovery({
    int? operationId,
    bool preserveDeviceBinding = false,
  }) async {
    final userId = profile?.userId;
    if (!_acceptConnectionOperation(operationId) || userId == null) {
      return false;
    }
    final epoch = _session.epoch;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
      code: 'automatic_revocation_recovery',
    );
    if (!_isCurrentSession(epoch, userId)) return false;
    try {
      await _wireguard.recreateIdentityForAccount(userId);
      // As above: a cancelled command must not leave the old device bound to
      // a key it does not know.
      if (!preserveDeviceBinding && _isCurrentSession(epoch, userId)) {
        await _forgetCurrentDeviceBinding();
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_completed',
      );
      return true;
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return false;
      }
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'identity_reset_failed',
        error: error,
      );
      return false;
    } catch (_) {
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: 'unexpected_error',
      );
      return false;
    }
  }

  /// The API keeps a logical device count of one, but an old OpenVPN
  /// credential must be revoked before WireGuard can use its fast direct node
  /// update. This never resets or exposes the WireGuard identity and retries
  /// enrollment at most once.
  Future<bool> _releaseOpenVpnProfileForWireGuard(String token) async {
    final deviceId = currentDeviceId;
    if (deviceId == null || deviceId.isEmpty) return false;
    final clock = Stopwatch()..start();
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'openvpn_profile_release_started',
    );
    try {
      await _disconnectProtocol(VpnProtocol.openVpn);
      await _api.revokeOpenVpnProfile(token: token, deviceId: deviceId);
      await _openVpn.deleteProfile();
      // The pending key goes with the profile: nothing remains to replay.
      await _forgetOpenVpnRenewalRequest();
      _forgetOpenVpnCertificate();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'openvpn_profile_release_completed',
        durationMs: clock.elapsedMilliseconds,
      );
      return true;
    } on ApiException catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (error.isUnauthorized) {
        await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      }
      return false;
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      return false;
    }
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerDevice({
    required String token,
    required String publicKey,
    String? attachmentDeviceId,
    int? operationId,
  }) async {
    final epoch = _session.epoch;
    final userId = profile?.userId;
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return null;
    if (attachmentDeviceId != null) {
      void verifyDeviceBinding() {
        if (currentDeviceId != attachmentDeviceId) {
          throw const ApiException(
            statusCode: HttpStatus.notFound,
            errorCode: 'not_found',
          );
        }
      }

      verifyDeviceBinding();
      final configuration = await _attachWireGuardProfile(
        token: token,
        deviceId: attachmentDeviceId,
        publicKey: publicKey,
        locationId: _requestedLocation!.id,
        current: current,
      );
      if (!current() || configuration == null) return null;
      verifyDeviceBinding();
      return (configuration: configuration, requestedDualStack: false);
    }
    final target = _requestedLocation!;
    return _registerNewActivation(token, publicKey, target, current);
  }

  // The device list can omit the families advertised by the catalogue.
  bool _offersIpv6(String locationId) =>
      locations.any((node) => node.id == locationId && node.supportsIpv6);

  Future<DeviceConfiguration?> _attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    required bool Function() current,
  }) async {
    Future<DeviceConfiguration> attach([List<IpFamily>? families]) =>
        _api.attachWireGuardProfile(
          token: token,
          deviceId: deviceId,
          publicKey: publicKey,
          ipFamilies: families,
        );

    if (!_offersIpv6(locationId)) return attach();
    try {
      return await attach(dualStackIpFamilies);
    } on ApiException catch (error) {
      if (!current()) return null;
      if (error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'network',
        event: 'ipv6_enrollment_fallback',
        code: 'ipv6_unavailable',
      );
      if (!current() || currentDeviceId != deviceId) return null;
      return attach();
    }
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerNewActivation(
    String token,
    String publicKey,
    Location target,
    bool Function() current,
  ) async {
    final userId = profile?.userId;
    final requestDualStack =
        (currentDeviceId == null || currentDeviceId!.isEmpty) &&
        target.supportsIpv6;
    final requestedFamilies = requestDualStack ? dualStackIpFamilies : null;
    final name = await _deviceRegistry.name();
    if (!current() || _enrollmentNeedsUser) return null;
    try {
      final configuration = await _api.registerDevice(
        token: token,
        name: name,
        publicKey: publicKey,
        locationId: target.id,
        ipFamilies: requestedFamilies,
      );
      if (!current()) {
        _noteAbandonedDevice(configuration.deviceId, userId);
        return null;
      }
      return (
        configuration: configuration,
        requestedDualStack: requestDualStack,
      );
    } on ApiException catch (error) {
      if (!current()) return null;
      if (!requestDualStack ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'network',
        event: 'ipv6_enrollment_fallback',
        code: 'ipv6_unavailable',
      );
      if (!current() || _enrollmentNeedsUser) return null;
      final configuration = await _api.registerDevice(
        token: token,
        name: name,
        publicKey: publicKey,
        locationId: target.id,
      );
      if (!current()) {
        _noteAbandonedDevice(configuration.deviceId, userId);
        return null;
      }
      return (configuration: configuration, requestedDualStack: false);
    }
  }

  /// The server enrolled this PC for a command cancelled meanwhile: without
  /// a binding, only this note lets the user still remove that device.
  void _noteAbandonedDevice(String deviceId, String? userId) {
    if (currentDeviceId != null || userId == null) return;
    _deviceRegistry.abandoned = (deviceId: deviceId, userId: userId);
  }

  /// The API has already bound [deviceId] to this computer, so memory keeps
  /// the server's value for the next attempt. Fail closed: no tunnel starts
  /// while the protected store cannot persist that binding.
  Future<bool> _saveDeviceBinding(
    String deviceId, {
    required VpnProtocol protocol,
    int? operationId,
  }) async {
    try {
      await _store.saveCurrentDeviceId(deviceId);
      if (_deviceRegistry.unsavedDeviceId == deviceId) {
        _deviceRegistry.unsavedDeviceId = null;
      }
      return true;
    } on PlatformException catch (error) {
      _deviceRegistry.unsavedDeviceId = deviceId;
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: protocol.diagnosticArea,
        event: 'device_binding_failed',
        stage: 'device_binding_storage',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      // The tunnel observer cannot tell this local write from an engine
      // failure; the incident must name the protected store instead.
      final details = error.details;
      final native = details is Map ? details['win32_error'] : null;
      final windowsError = native is int && native >= 0 && native <= 0xffffffff
          ? native
          : null;
      _diagnosticCandidate = DiagnosticError(
        code: 'storage_error',
        domain: 'storage',
        operation: _diagnosticOperation,
        stage: 'storage',
        // SHGetKnownFolderPath and DPAPI failures arrive as HRESULTs.
        nativeDomain: windowsError == null
            ? null
            : windowsError >= 0x80000000
            ? 'hresult'
            : 'win32',
        nativeCode: windowsError,
      );
      _transitionConnection(operationId, VpnStatus.error);
      final message = protocol.nativeOwner == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage('storage_error')
          : _openVpnPlatformErrorMessage('storage_error');
      errorMessage = message;
      // A retained kill switch replaces errorMessage with its own notice. The
      // card keeps naming the store and offers a retry that keeps WFP armed.
      deviceEnrollmentIssue = DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.unknown,
        title: 'Connexion impossible',
        message: message,
      );
      return false;
    }
  }

  Future<({String deviceId, List<IpFamily>? profileIpFamilies})?>
  _ensureLogicalDevice(String token, {int? operationId}) async {
    final existingId = currentDeviceId;
    if (existingId != null && existingId.isNotEmpty) {
      // OpenVPN reuses the device without a new registration, so persist a
      // binding that an earlier attempt could not store before using it.
      if (existingId == _deviceRegistry.unsavedDeviceId &&
          !await _saveDeviceBinding(
            existingId,
            protocol: VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return null;
      }
      return (deviceId: existingId, profileIpFamilies: null);
    }

    // The existing WireGuard registration creates the one logical device.
    // It is deliberately not connected here: OpenVPN will use its profile on
    // this exact device, preserving the global two-device limit.
    _deviceRegistry.invalidateSnapshots();
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      operationId: operationId,
    );
    if (registration == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    final configuration = registration.configuration;
    currentDeviceId = configuration.deviceId;
    if (!await _saveDeviceBinding(
      configuration.deviceId,
      protocol: VpnProtocol.openVpn,
      operationId: operationId,
    )) {
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    realDeviceLocation = _requestedLocation;
    if (_stealth.version != null) {
      await _rememberActivation(publicKey, configuration);
      if (!_acceptConnectionOperation(operationId)) return null;
    }
    return (
      deviceId: configuration.deviceId,
      profileIpFamilies: registration.requestedDualStack
          ? dualStackIpFamilies
          : null,
    );
  }

  void _setSessionExpiredIssue() {
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.sessionExpired,
      title: 'Session expirée',
      message: 'Votre session a expiré. Connectez-vous de nouveau.',
    );
  }

  void _setSubscriptionRequiredIssue() {
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.subscriptionRequired,
      title: 'Abonnement requis',
      message: 'Le service demande un abonnement pour autoriser cette connexion VPN. Consultez « Mon compte » pour vérifier l’état de votre abonnement.',
    );
  }

  void _clearResolvedSubscriptionIssue(Subscription loaded) {
    if (loaded.status == SubscriptionStatus.unknown ||
        !loaded.hasAccess ||
        deviceEnrollmentIssue?.kind !=
            DeviceEnrollmentIssueKind.subscriptionRequired) {
      return;
    }
    _clearEnrollmentIssue();
    if (_diagnosticCandidate?.code == 'subscription_required') {
      _diagnosticCandidate = null;
    }
  }

  /// The failure that only this issue explained goes with it.
  void _clearEnrollmentIssue() {
    if (deviceEnrollmentIssue == null) return;
    deviceEnrollmentIssue = null;
    _endExplainedFailure();
  }

  /// Nothing explains the failure shown any more: it goes too.
  void _endExplainedFailure() {
    if (vpnStatus == VpnStatus.error &&
        errorMessage == null &&
        deviceEnrollmentIssue == null &&
        canChangeNetworkProtection) {
      _transitionConnection(null, VpnStatus.disconnected);
    }
  }

  Future<void> _handleDeviceEnrollmentError(
    ApiException error, {
    required bool identityWasReset,
    bool attachingWireGuardProfile = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    _diagnosticCandidate = _apiFailureDiagnostic(
      error,
      operation: _diagnosticOperation,
      stage: _diagnosticOperation == 'renew'
          ? 'certificate_renewal'
          : 'enrollment',
    );
    errorMessage = null;
    final localMessage = _localApiFailureMessage(error);
    if (localMessage != null) {
      deviceEnrollmentIssue = null;
      errorMessage = localMessage;
      return;
    }
    if (attachingWireGuardProfile &&
        error.errorCode == 'wireguard_profile_exists') {
      // The device keeps a key this PC no longer has. Retrying repeats the
      // refusal; a new identity replaces that device.
      deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.localIdentityUnavailable,
        title: 'Identité VPN à renouveler',
        message: 'Cet appareil possède déjà un profil WireGuard associé à une autre clé.',
      );
      return;
    }
    if (attachingWireGuardProfile) {
      final message = switch (error.errorCode) {
        'device_location_locked' || 'location_migration_pending' =>
          AppController._serverChangePendingMessage,
        'manual_configuration_managed' =>
          'Cet appareil est géré par une configuration manuelle.',
        'device_identity_revoked' => _wireGuardPlatformErrorMessage(
          'key_unavailable',
        ),
        'not_found' || 'device_limit' =>
          'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
        _ when error.apiStatus == HttpStatus.notFound =>
          'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
        _ => null,
      };
      if (message != null) {
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message: message,
        );
        return;
      }
    }
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      deviceEnrollmentIssue = capacityIssue;
      // Renewal addresses the existing device, not a newly selected destination.
      final rejectedLocation = _diagnosticOperation == 'renew'
          ? realDeviceLocation ?? _deviceRegistry.current?.location
          : _requestedLocation;
      _refreshAfterCapacityRejection(capacityIssue, rejectedLocation);
      return;
    }
    if (error.isUnauthorized) {
      await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      _setSessionExpiredIssue();
      return;
    }
    switch (error.errorCode) {
      case 'subscription_required'
          when error.statusCode == HttpStatus.forbidden &&
              error.observedHttpStatus == HttpStatus.forbidden:
        _setSubscriptionRequiredIssue();
        return;
      case 'email_verification_required':
        verificationEmailNotice = null;
        verificationEmailRetryAfterSeconds = null;
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
          title: 'Adresse e-mail à confirmer',
          message: 'Confirmez votre adresse e-mail avant d’ajouter cet appareil VPN.',
        );
        return;
      case 'device_limit':
        await _readFor(operationId, refreshDevices());
        if (!_acceptConnectionOperation(operationId)) return;
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceLimit,
          title: 'Retirez un appareil existant',
          message: 'Retirez un appareil existant avant de relancer la connexion VPN.',
        );
        return;
      case 'device_exists':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceExists,
          title: 'Identité VPN déjà utilisée',
          message: 'L’identité VPN de ce PC est déjà liée à un autre compte.',
        );
        return;
      case 'device_identity_revoked':
        deviceEnrollmentIssue = identityWasReset
            ? const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.unknown,
                title: 'Connexion impossible',
                message: 'La nouvelle identité VPN n’a pas pu être inscrite. Réessayez plus tard.',
              )
            : const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.deviceIdentityRevoked,
                title: 'Identité VPN à renouveler',
                message: 'Cette identité VPN a été retirée. Créez-en une nouvelle pour continuer.',
              );
        return;
      case 'device_location_locked' when currentDeviceId == null:
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message: AppController._currentLocationMessage,
        );
        return;
      case 'node_unavailable':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.nodeUnavailable,
          title: 'Emplacement indisponible',
          message: 'Cet emplacement est momentanément indisponible. Choisissez un autre emplacement ou réessayez plus tard.',
        );
        return;
      case 'rate_limited':
        final retryMessage = error.retryAfterSeconds == null
            ? 'Réessayez dans quelques instants.'
            : 'Réessayez dans ${error.retryAfterSeconds} secondes.';
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.rateLimited,
          title: 'Trop de tentatives',
          message: retryMessage,
          retryAfterSeconds: error.retryAfterSeconds,
        );
        return;
      default:
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message:
              'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.',
        );
        return;
    }
  }
}
