// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// OpenVPN: the certificate of this PC, its renewal, and the connections that
// use it.
extension OpenVpnFlow on AppController {
  Future<void> _enrollAndConnectOpenVpn(
    String token, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _nativeConnectionFailure = null;
    // A manual switch to OpenVPN changes the WFP owner before any OpenVPN
    // control-plane request. The native swap keeps all non-FuzeVPN traffic
    // blocked while this process obtains the replacement activation profile.
    if (_preparesConnectionNetworkProtection &&
        _retainedProtectionProtocol != VpnProtocol.openVpn &&
        !await _prepareConnectionNetworkProtection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'profile_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final logicalDevice = await _ensureLogicalDevice(
        token,
        operationId: operationId,
      );
      if (logicalDevice == null) return;
      final deviceId = logicalDevice.deviceId;
      if (!_acceptConnectionOperation(operationId)) return;
      final prepared = await _openVpnActivationForConnection(
        token: token,
        deviceId: deviceId,
        ipFamilies: logicalDevice.profileIpFamilies,
        operationId: operationId,
      );
      if (prepared == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'api_activation_received',
      );
      nativeConnectAttempted = true;
      await _connectOpenVpnActivation(prepared, operationId: operationId);
    } on ApiException catch (error) {
      await _settleOpenVpnRefusal(
        error,
        token,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      await _settleNativeConnectFailure(
        error,
        protocol: VpnProtocol.openVpn,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } catch (error) {
      await _settleUnexpectedConnectFailure(
        error,
        protocol: VpnProtocol.openVpn,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }

  Future<void> _connectOpenVpnActivation(
    ({OpenVpnActivation activation, bool renewed}) prepared, {
    int? operationId,
  }) async {
    final activation = prepared.activation;
    if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
    _notify();
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'native_connect_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _forgetTunnelLocation(VpnProtocol.openVpn);
    _rememberTunnelIpv6(VpnProtocol.openVpn, activation.supportsIpv6);
    await _replacingAmneziaWgEngine(
      () => _openVpn.importAndConnect(activation),
      operationId: operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    // importAndConnect succeeds only after OpenVPN Core emitted CONNECTED,
    // installed network protection and imported the identity atomically.
    // Do not turn that confirmation into a false GUI error with an immediate
    // second IPC query while the broker is rotating its pipe instance.
    if (_markNativeConnected(VpnProtocol.openVpn, operationId: operationId)) {
      _noteUnroutedSplitTunnelRanges(VpnProtocol.openVpn);
    }
    // A renewed certificate connected: its pending key is the active one.
    // A tunnel started with the current certificate after a failed renewal
    // keeps the pending CSR for the next attempt.
    if (prepared.renewed) await _forgetOpenVpnRenewalRequest();
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'native_connect_acknowledged',
    );
  }

  /// [_settleWireGuardRefusal] for OpenVPN.
  Future<void> _settleOpenVpnRefusal(
    ApiException error,
    String token, {
    required bool identityWasReset,
    int? operationId,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    if (currentDeviceId == null && _isDeviceLocationLocked(error)) {
      if (await _findLockedDevice(
        token,
        protocol: VpnProtocol.openVpn,
        operationId: operationId,
      )) {
        _profiles.startOverFor = operationId;
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await DiagnosticLog.recordFailure(
      area: 'openvpn',
      event: 'api_enrollment_failed',
      error: error,
      stage: 'enrollment',
    );
    if (error.statusCode == HttpStatus.conflict &&
        error.errorCode == 'device_identity_revoked' &&
        !identityWasReset) {
      if (!_connectionRequestedByUser) {
        await _settleRevokedDevice(operationId);
        return;
      }
      if (await _recreateWireGuardIdentityForRecovery(
        operationId: operationId,
      )) {
        // A remote device removal invalidates the shared logical-device
        // identity. Remove the old OpenVPN material before creating the new
        // device and CSR, then retry the same protocol once.
        await _safe<void>(_openVpn.deleteProfile());
        await _forgetOpenVpnRenewalRequest();
        await _enrollAndConnectOpenVpn(
          token,
          identityWasReset: true,
          operationId: operationId,
        );
        return;
      }
      if (operationId != null && _connectCancelled(operationId)) return;
    }
    await _handleOpenVpnError(
      error,
      identityWasReset: identityWasReset,
      operationId: operationId,
    );
  }

  /// Returns the activation this connection imports, and whether it is a
  /// renewed one. A certificate that expires within [_openVpnRenewalWindow],
  /// has expired, was refused by the server or still has a renewal pending is
  /// renewed first, and the tunnel starts with the renewed one. Otherwise
  /// creating the profile with the active key replays the stored certificate
  /// for free, and its date decides. When a renewal that was only due fails
  /// without saying anything against the current certificate (no answer, a
  /// server error, the hourly limit, a node still applying), the tunnel
  /// starts with that certificate while it is still valid; the pending CSR
  /// stays for the next attempt.
  Future<({OpenVpnActivation activation, bool renewed})?>
  _openVpnActivationForConnection({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    String? pendingCsr;
    if (_openVpnRenewalRequestedDeviceId == deviceId) {
      pendingCsr = await _pendingOpenVpnRenewalCsr(deviceId, operationId);
      if (!_acceptConnectionOperation(operationId)) return null;
    }
    var trigger = _openVpnRenewalTrigger(deviceId);
    OpenVpnActivation? current;
    // False once the server refused the active key's creation: its
    // certificate is no longer one to fall back on.
    var currentUsable = true;
    if (trigger == null) {
      try {
        current = await _currentOpenVpnActivation(
          token: token,
          deviceId: deviceId,
          ipFamilies: ipFamilies,
          operationId: operationId,
        );
        if (current == null || !_acceptConnectionOperation(operationId)) {
          return null;
        }
        trigger = _openVpnRenewalTrigger(deviceId);
        if (trigger == null) return (activation: current, renewed: false);
      } on ApiException catch (error) {
        // The server no longer recovers an expired certificate for its own
        // CSR, or keeps the profile for a key this device lost, and refuses
        // the creation: only a renewal replaces that certificate.
        if (error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'openvpn_profile_exists' ||
            !_acceptConnectionOperation(operationId)) {
          rethrow;
        }
        trigger = 'automatic';
        currentUsable = false;
      }
    }
    final operationBefore = _diagnosticOperation;
    try {
      final renewed = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        trigger: trigger,
        csrPem: pendingCsr,
        operationId: operationId,
      );
      return renewed == null ? null : (activation: renewed, renewed: true);
    } catch (error) {
      // Only a renewal that was due, not one of an expired or refused
      // certificate, and only a failure that leaves the current certificate
      // as it was.
      if (trigger != 'automatic' ||
          !currentUsable ||
          !AppController._openVpnRenewalFailureTransient(error) ||
          // Known only while the active key is the one whose certificate was
          // read in this process: a renewal that replaced the local identity
          // forgot it.
          !_openVpnCertificateKnownValid(deviceId) ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      // Without [current], a renewal left pending by an earlier attempt was
      // tried first: creating the profile with the active key replays its
      // certificate for free while the server still holds it. If the server
      // stored the renewal meanwhile, it refuses, and the renewal's failure
      // stands.
      final fallback =
          current ??
          await _safe<OpenVpnActivation?>(
            _currentOpenVpnActivation(
              token: token,
              deviceId: deviceId,
              ipFamilies: ipFamilies,
              operationId: operationId,
            ),
          );
      if (!_acceptConnectionOperation(operationId)) return null;
      if (fallback == null || !fallback.notAfter.isAfter(_now())) rethrow;
      // The renewal's failure is not this connection's outcome: a native
      // failure of the tunnel that follows is reported as itself.
      _diagnosticCandidate = null;
      _diagnosticOperation = operationBefore;
      return (activation: fallback, renewed: false);
    }
  }

  /// The CSR of the pending key. Its marker is forgotten when that key is no
  /// longer the marked one.
  Future<String?> _pendingOpenVpnRenewalCsr(
    String deviceId,
    int? operationId,
  ) async {
    final csrPem = await _openVpn.renewCsr(
      accountId: profile!.userId,
      deviceId: deviceId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final marked = _openVpnRenewalCsrSha256;
    if (marked != null && marked != AppController._csrSha256(csrPem)) {
      // The marked key is gone: a connection this window did not see
      // promoted it, or it was lost. Nothing is left to replay.
      await _forgetOpenVpnRenewalRequest();
    }
    return csrPem;
  }

  /// Creates the profile with the active key, which replays its stored
  /// certificate for free, and records that certificate's date.
  Future<OpenVpnActivation?> _currentOpenVpnActivation({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    final String csrPem;
    try {
      csrPem = await _openVpn.getOrCreateCsr(
        accountId: profile!.userId,
        deviceId: deviceId,
      );
      _openVpnIdentityUnreadable = false;
    } on PlatformException catch (error) {
      _openVpnIdentityUnreadable =
          error.code == AppController._openVpnIdentityUnreadableCode;
      rethrow;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(area: 'openvpn', event: 'local_identity_ready');
    final created = await _createReadyOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
      operationId: operationId,
    );
    if (created == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    _openVpnCertificate = (deviceId: deviceId, notAfter: created.notAfter);
    return created;
  }

  /// The certificate the broker would replay must be renewed first, which
  /// only the control plane can do.
  bool get _openVpnRenewalDueForReconnect {
    final deviceId = currentDeviceId;
    return profile != null &&
        deviceId != null &&
        _openVpnRenewalTrigger(deviceId) != null;
  }

  DateTime? _knownOpenVpnNotAfter(String? deviceId) {
    final certificate = _openVpnCertificate;
    return certificate != null && certificate.deviceId == deviceId
        ? certificate.notAfter
        : null;
  }

  bool _openVpnCertificateKnownValid(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId)?.isAfter(_now()) ?? false;

  // Whole days of validity left: the only certificate detail ever traced.
  int? _validityDays(DateTime? notAfter) {
    if (notAfter == null) return null;
    final remaining = notAfter.difference(_now());
    return remaining.isNegative ? 0 : remaining.inDays;
  }

  /// A server that refused this device's certificate makes the next attempt
  /// renew it instead of using it again.
  void _rememberOpenVpnCertificateRefusal(String code) {
    final trigger = AppController._openVpnCertificateRefusals[code];
    final deviceId = currentDeviceId;
    if (trigger != null && deviceId != null) {
      _openVpnCertificateRefusal = (deviceId: deviceId, trigger: trigger);
    }
  }

  /// The local identity is gone: nothing known of its certificate applies.
  void _forgetOpenVpnCertificate() {
    _openVpnCertificate = null;
    _openVpnCertificateRefusal = null;
  }

  Future<void> _loadOpenVpnRenewalRequest() async {
    final stored = await _safe(_store.openVpnRenewalDeviceId());
    if (_disposed || stored == null) return;
    final deviceId = currentDeviceId;
    if (deviceId != null && deviceId != stored) {
      unawaited(_safe<void>(_store.clearOpenVpnRenewalDeviceId()));
      return;
    }
    final csrSha256 = await _safe(_store.openVpnRenewalCsrSha256());
    if (_disposed ||
        _openVpnRenewalRequestedDeviceId != null ||
        (currentDeviceId != null && currentDeviceId != stored)) {
      return;
    }
    _openVpnRenewalRequestedDeviceId = stored;
    _openVpnRenewalCsrSha256 = csrSha256;
  }

  // A failed write keeps the marker in memory, which still covers this run.
  Future<void> _rememberOpenVpnRenewalRequest(
    String deviceId,
    String csrSha256,
  ) async {
    _openVpnRenewalRequestedDeviceId = deviceId;
    _openVpnRenewalCsrSha256 = csrSha256;
    await _safe<void>(
      _store.saveOpenVpnRenewalDeviceId(deviceId, csrSha256: csrSha256),
    );
  }

  Future<void> _forgetOpenVpnRenewalRequest() async {
    if (_openVpnRenewalRequestedDeviceId == null) return;
    _openVpnRenewalRequestedDeviceId = null;
    _openVpnRenewalCsrSha256 = null;
    await _safe<void>(_store.clearOpenVpnRenewalDeviceId());
  }

  /// Requests a certificate for the pending key ([csrPem] when already read).
  /// The native layer promotes that key only once a tunnel using the
  /// certificate reports CONNECTED; until then a repeated request sends the
  /// same pending CSR, which the server answers for free. The marker is
  /// persisted before the request. When the server answers that the
  /// certificate it issued for that key has expired, the local identity is
  /// replaced and a single renewal with a new key follows. [trigger] is set
  /// for automatic renewals only. Failures are rethrown, with the marker and
  /// the active identity kept for the next attempt.
  Future<OpenVpnActivation?> _requestOpenVpnRenewal({
    required String token,
    required String deviceId,
    String? trigger,
    String? csrPem,
    int? operationId,
  }) async {
    final previousOperation = _diagnosticOperation;
    _diagnosticOperation = 'renew';
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'started',
      code: trigger,
      stage: 'certificate_renewal',
      count: _validityDays(notAfter),
    );
    try {
      for (var attempt = 1; ; attempt++) {
        final pendingCsr =
            csrPem ??
            await _openVpn.renewCsr(
              accountId: profile!.userId,
              deviceId: deviceId,
            );
        csrPem = null;
        if (!_acceptConnectionOperation(operationId)) return null;
        // Recorded before the request: the server may issue the certificate,
        // and revoke the previous one, without its answer ever arriving.
        await _rememberOpenVpnRenewalRequest(
          deviceId,
          AppController._csrSha256(pendingCsr),
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        try {
          final renewed = await _openVpnProfileWithPendingRetries(
            token: token,
            deviceId: deviceId,
            csrPem: pendingCsr,
            renew: true,
            operationId: operationId,
          );
          if (renewed == null || !_acceptConnectionOperation(operationId)) {
            return null;
          }
          _openVpnCertificate = (
            deviceId: deviceId,
            notAfter: renewed.notAfter,
          );
          _openVpnCertificateRefusal = null;
          _diagnosticOperation = previousOperation;
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'completed',
            code: trigger,
            stage: 'certificate_renewal',
            count: _validityDays(renewed.notAfter),
          );
          return renewed;
        } on ApiException catch (error) {
          if (attempt > 1 ||
              error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_renewal_expired' ||
              !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          await DiagnosticLog.recordFailure(
            area: 'openvpn',
            event: 'attempt_failed',
            error: error,
            stage: 'certificate_renewal',
            attempt: attempt,
          );
          // The certificate issued for this pending key expired before any
          // tunnel used it, and the server only signs it again: both local
          // keys are discarded so that a new one obtains a certificate.
          await _openVpn.deleteProfile();
          _forgetOpenVpnCertificate();
          await _forgetOpenVpnRenewalRequest();
          if (!_acceptConnectionOperation(operationId)) return null;
        }
      }
    } on ApiException catch (error) {
      if (_acceptConnectionOperation(operationId)) {
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'certificate_renewal_failed',
          error: error,
          stage: 'certificate_renewal',
          count: _validityDays(notAfter),
        );
        _diagnosticCandidate = _apiFailureDiagnostic(
          error,
          operation: 'renew',
          stage: 'certificate_renewal',
        );
        if (error.apiStatus == HttpStatus.notFound) {
          // No profile is left to renew: the next attempt creates one, with
          // a new key when the lost one would stop it again.
          if (_openVpnIdentityUnreadable) {
            await _safe<void>(_openVpn.deleteProfile());
          }
          await _forgetOpenVpnRenewalRequest();
          _forgetOpenVpnCertificate();
        }
      }
      rethrow;
    }
  }

  /// The target OpenVPN agent polls periodically. If the API has committed the
  /// profile but has not received the target acknowledgement yet, retry the
  /// exact same CSR a bounded number of times. This is idempotent and never
  /// regenerates or exposes the native private key.
  Future<OpenVpnActivation?> _createReadyOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    try {
      return await _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        ipFamilies: ipFamilies,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      if (ipFamilies == null ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'ipv6_profile_fallback',
        code: 'ipv6_unavailable',
      );
      return _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        operationId: operationId,
      );
    }
  }

  Future<void> _renewOpenVpnProfile(int operationId) async {
    final (:token, :unreadable) = await _readSessionBeforePreparation(
      operationId,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _diagnosticOperation = 'renew';
    final deviceId = currentDeviceId;
    if (token == null || profile == null || deviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = unreadable
          ? AppController._sessionUnreadableMessage
          : 'Connectez-vous avant de renouveler le profil OpenVPN.';
      _notify();
      return;
    }
    var nativeConnectAttempted = false;
    var preparationRefused = false;
    try {
      if (!await _suspendForOpenVpnRenewal(operationId)) {
        // Its cause and what it left retained are already shown.
        preparationRefused = true;
        return;
      }
      final activation = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        operationId: operationId,
      );
      if (activation == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _forgetTunnelLocation(VpnProtocol.openVpn);
      _rememberTunnelIpv6(VpnProtocol.openVpn, activation.supportsIpv6);
      await _openVpn.importAndConnect(activation);
      if (!_acceptConnectionOperation(operationId)) return;
      if (_markNativeConnected(VpnProtocol.openVpn, operationId: operationId)) {
        _noteUnroutedSplitTunnelRanges(VpnProtocol.openVpn);
      }
      await _forgetOpenVpnRenewalRequest();
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleOpenVpnError(error, operationId: operationId);
    } catch (error) {
      await _settleFailedOpenVpnRenewal(
        error,
        attempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } finally {
      if (!preparationRefused &&
          _acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: _blockedRenewalMessage,
        );
      }
      _notify();
    }
  }

  /// Settles a renewal ended by anything but an answer of the API.
  /// [attempted] once its tunnel was asked for.
  Future<void> _settleFailedOpenVpnRenewal(
    Object error, {
    required bool attempted,
    required int operationId,
  }) async {
    final native = error is PlatformException ? error : null;
    if (native != null && native.code == connectionCancelledCode) {
      // The renewal then shows a retained kill switch calmly.
      await _settleCancelledConnect(
        operationId,
        area: 'openvpn',
        error: native,
      );
      return;
    }
    if (attempted &&
        native?.code != 'runtime_owned_by_another_user' &&
        await _recoverNativeConnection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return;
    }
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    if (!attempted &&
        await _reportEnrollmentTransportFailure(
          error,
          area: 'openvpn',
          renewal: true,
          operationId: operationId,
        )) {
      return;
    }
    if (native != null) {
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: native,
      );
    } else {
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        code: 'unexpected_error',
      );
    }
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = _openVpnRenewalFailureMessage(native?.code, native?.details);
  }

  /// [_blockedFailureMessage] for a renewal: without a known cause, or with
  /// a card that holds it, the notice says that the renewal failed.
  String get _blockedRenewalMessage {
    final cause = _blockedFailureMessage;
    return cause == null || cause == AppController._openVpnRenewalFailedMessage
        ? 'Le renouvellement OpenVPN a échoué. Le kill switch bloque toujours le trafic réseau.'
        : cause;
  }

  String _openVpnRenewalFailureMessage(String? code, [Object? details]) {
    // The native fallback code names no cause either.
    if (code == null || code == 'openvpn_connection_failed') {
      return AppController._openVpnRenewalFailedMessage;
    }
    final cause = _openVpnPlatformErrorMessage(code, details);
    return cause == openVpnUnidentifiedErrorMessage
        ? AppController._openVpnRenewalFailedMessage
        : cause;
  }

  /// A renewal is another connection attempt: arm the OpenVPN-owned policy
  /// before stopping an existing tunnel or contacting the control plane.
  /// When OpenVPN already owns WFP, suspend its runtime without releasing
  /// the freshly prepared filters. A WireGuard stop cannot release them
  /// after the atomic owner transfer to OpenVPN.
  Future<bool> _suspendForOpenVpnRenewal(int operationId) async {
    final protocolToStop = activeProtocol ?? _retainedProtectionProtocol;
    if (!await _prepareConnectionNetworkProtection(
      VpnProtocol.openVpn,
      operationId: operationId,
    )) {
      return false;
    }
    if (_preparesConnectionNetworkProtection) {
      if (protocolToStop?.nativeOwner == VpnProtocol.wireGuard) {
        await _disconnectProtocol(protocolToStop!);
      } else if (protocolToStop == VpnProtocol.openVpn) {
        await _openVpn.suspendForMigration();
        _openVpnEngineMayRun = false;
      }
    } else {
      await _disconnectActiveTunnel();
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _forgetActiveTunnel();
    return _transitionConnection(operationId, VpnStatus.preparing);
  }

  Future<void> _replaceRevokedOpenVpnProfile(int operationId) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (profile == null || currentDeviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      _notify();
      return;
    }
    try {
      if (activeProtocol != null &&
          !await _suspendForOpenVpnRenewal(operationId)) {
        return;
      }
      await _openVpn.deleteProfile();
    } catch (error) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
        stage: 'certificate_renewal',
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage = _openVpnRenewalFailureMessage(
        error is PlatformException ? error.code : null,
      );
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _blockedRenewalMessage,
      );
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _forgetOpenVpnRenewalRequest();
    _forgetOpenVpnCertificate();
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    // As after a retry: never leave an idle state over blocked traffic.
    if (_idleOverRetainedProtection(operationId)) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
  }

  Future<void> _handleOpenVpnError(
    ApiException error, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = null;
    switch (error.errorCode) {
      case 'openvpn_profile_exists':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileExists,
          'Un profil OpenVPN existe déjà pour cet appareil.',
        );
        return;
      case 'openvpn_profile_revoked':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileRevoked,
          'Le profil OpenVPN a été révoqué. Renouvelez-le pour continuer.',
        );
        return;
      case 'openvpn_operation_pending':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnOperationPending,
          'La création du profil OpenVPN est en cours. Réessayez dans quelques instants.',
        );
        return;
      case 'openvpn_signer_unavailable':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
          'Le service OpenVPN est momentanément indisponible. Réessayez plus tard.',
        );
        return;
      default:
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: identityWasReset,
          operationId: operationId,
        );
        return;
    }
  }

  void _setOpenVpnIssue(DeviceEnrollmentIssueKind kind, String message) {
    deviceEnrollmentIssue = DeviceEnrollmentIssue(
      kind: kind,
      title: 'OpenVPN indisponible',
      message: message,
    );
  }
}
