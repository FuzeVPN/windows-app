// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// How the engine of a tunnel is stopped, for the user or for the connection
// that replaces it, and what the window shows when it does not stop. The
// explicit stop itself is in [AppController].
extension DisconnectFlow on AppController {
  Future<void> _disconnectActiveTunnel() async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (_disconnectUnconfirmed) {
      Object? failure;
      StackTrace? failureStack;
      for (final protocol in AppController._nativeOwners) {
        try {
          await _disconnectProtocol(protocol);
        } catch (error, stackTrace) {
          failure ??= error;
          failureStack ??= stackTrace;
        }
      }
      if (failure != null) Error.throwWithStackTrace(failure, failureStack!);
      return;
    }
    final requestedProtocol =
        activeProtocol ?? _retainedProtectionProtocol ?? VpnProtocol.wireGuard;
    await _disconnectProtocol(requestedProtocol);

    // A prepared policy can atomically change the native WFP owner before the
    // UI has replaced its last connected protocol. If that operation is then
    // interrupted, stopping the cached protocol succeeds but intentionally
    // cannot remove the other protocol's filters. Resolve the authoritative
    // native owner once more so an explicit Disconnect always releases the
    // remaining FuzeVPN policy instead of requiring an application restart.
    final protectionStates = await Future.wait([
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    final remainingOwner = protectionStates[0] == true
        ? VpnProtocol.wireGuard
        : protectionStates[1] == true
        ? VpnProtocol.openVpn
        : null;
    if (remainingOwner != null) {
      await _disconnectProtocol(remainingOwner);
    } else {
      final otherProtocol =
          requestedProtocol.nativeOwner == VpnProtocol.wireGuard
          ? VpnProtocol.openVpn
          : VpnProtocol.wireGuard;
      final otherState = requestedProtocol.nativeOwner == VpnProtocol.wireGuard
          ? protectionStates[1]
          : protectionStates[0];
      if (otherState == null) {
        // An unavailable status read is not evidence that the other owner's
        // dynamic filters are absent. Its disconnect is idempotent and lets
        // the authenticated broker release a transferred prepared policy.
        await _disconnectProtocol(otherProtocol);
      }
    }
  }

  Future<VpnProtocol?> _protocolRequiringDisconnect() async {
    final states = await Future.wait([
      _safe<bool>(_wireguard.isConnected()),
      _safe<bool>(_openVpn.isConnected()),
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    _disconnectUnconfirmed =
        _disconnectUnconfirmed || states.any((state) => state == null);
    if (activeProtocol case final protocol?) return protocol;
    if (states[0] == true || states[2] == true) {
      return _wireGuardBackend();
    }
    if (states[1] == true || states[3] == true) {
      return VpnProtocol.openVpn;
    }
    if (_retainedProtectionProtocol case final protocol?) return protocol;
    if (_disconnectUnconfirmed) {
      return states[0] == null || states[2] == null
          ? VpnProtocol.wireGuard
          : VpnProtocol.openVpn;
    }
    return null;
  }

  /// Stops the engine of an OpenVPN tunnel lost by itself: it would refuse
  /// or cut the tunnel of another protocol. Under a prepared protection the
  /// stop releases no policy.
  Future<void> _stopLostOpenVpnEngine() async {
    if (_retainedProtectionProtocol == null) {
      await _disconnectProtocol(VpnProtocol.openVpn);
      return;
    }
    await _openVpn.suspendForMigration();
    _openVpnEngineMayRun = false;
  }

  /// The service stops an OpenVPN engine left running before AmneziaWG, which
  /// this window cannot know of when it opened after the loss of that tunnel.
  /// Asked once more here when that engine did not stop in time.
  Future<void> _connectAmneziaWgTunnel(
    AmneziaWgConfiguration configuration, {
    required String accountId,
    int? operationId,
  }) => _replacingEngine(
    () => _watchHandshake(
      _wireguard.connectAmneziaWg(configuration, accountId: accountId),
      amneziaWg: true,
    ),
    stopEngine: _stopLostOpenVpnEngine,
    operationId: operationId,
  );

  /// The service refuses OpenVPN beside an AmneziaWG engine. That of a lost
  /// tunnel still runs behind an attempt that ended before the service replaced
  /// it. Its stop lifts neither the kill switch nor the IPv6 block.
  Future<void> _replacingAmneziaWgEngine(
    Future<void> Function() request, {
    int? operationId,
  }) => _replacingEngine(
    request,
    stopEngine: _wireguard.suspendForMigration,
    operationId: operationId,
  );

  /// Sends [request] once more after [stopEngine] when the service refuses it
  /// because of the other engine.
  Future<void> _replacingEngine(
    Future<void> Function() request, {
    required Future<void> Function() stopEngine,
    required int? operationId,
  }) async {
    try {
      await request();
    } on PlatformException catch (error) {
      if (error.code != AppController._tunnelActiveCode ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      try {
        await stopEngine();
      } catch (_) {
        throw error;
      }
      if (!_acceptConnectionOperation(operationId)) rethrow;
      await request();
    }
  }

  Future<void> _disconnectProtocol(VpnProtocol protocol) async {
    final area = protocol.diagnosticArea;
    await DiagnosticLog.record(area: area, event: 'disconnect_started');
    try {
      switch (protocol) {
        case VpnProtocol.openVpn:
          await _openVpn.disconnect();
          _openVpnEngineMayRun = false;
          break;
        case VpnProtocol.wireGuard:
        case VpnProtocol.stealth:
        case VpnProtocol.amneziaWg:
          await _wireguard.disconnect();
          _lostInterfaceMayRemain = false;
          break;
      }
      if (_retainedProtectionProtocol?.nativeOwner == protocol.nativeOwner) {
        _retainedProtectionProtocol = null;
      }
      if (_interruptedOwner == protocol.nativeOwner) _interruptedOwner = null;
      await DiagnosticLog.record(area: area, event: 'disconnect_acknowledged');
    } on PlatformException catch (error) {
      // The broker publishes its status before writing the IPC response. A
      // lost response must not turn a completed disconnection into a GUI
      // error.
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: DiagnosticLog.nativeFailureCode(error.code),
      );
      rethrow;
    } catch (_) {
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: 'unexpected_error',
      );
      rethrow;
    }
  }

  bool _markNativeDisconnected({int? operationId}) {
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _clearRuntimeVerification();
    _runtimeInteractionStarted = false;
    _profiles.removalEndedVpn = false;
    _splitTunnelNotice = null;
    _tunnelIpv6.clear();
    activeProtocol = null;
    _retainedProtectionProtocol = null;
    // Nothing is retained: whether a runtime exists no longer matters, and
    // the next protection status says it again. A block read before the end
    // of this VPN is over as well: left here, it would still have the next
    // connection prepared, without a kill switch to ask for it. Only another
    // account releases its own.
    _nativeProtectionStates.removeWhere(
      (_, status) => status?.ownedByAnotherUser != true,
    );
    _nativeProtectionPresence.clear();
    _runtimeAbsentObserved = false;
    _disconnectUnconfirmed = false;
    _tunnelHealthUnconfirmed = false;
    _interruptedOwner = null;
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    tunnelLocationId = null;
    connectedAt = null;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    return true;
  }

  Future<bool> _recoverNativeDisconnection(VpnProtocol protocol) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      try {
        final connected = protocol.nativeOwner == VpnProtocol.wireGuard
            ? await _wireguard.isConnected()
            : await _openVpn.isConnected();
        final protectionActive = protocol.nativeOwner == VpnProtocol.wireGuard
            ? await _wireguard.isNetworkProtectionActive()
            : await _openVpn.isNetworkProtectionActive();
        if (!connected && !protectionActive) {
          if (_retainedProtectionProtocol?.nativeOwner ==
              protocol.nativeOwner) {
            _retainedProtectionProtocol = null;
          }
          return true;
        }
      } catch (_) {
        // The status event can be recreated while the broker is stopping.
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  /// Reads both engines, then shows the tunnel or the protection they report.
  /// Outside [restoringStartupState], the message left is the one of a
  /// disconnect that failed.
  Future<void> _readAndShowNativeState(
    VpnProtocol? assumedProtocol, {
    int? operationId,
    int? expectedSessionEpoch,
    bool restoringStartupState = false,
  }) async {
    bool superseded() =>
        _disposed ||
        !_acceptConnectionOperation(operationId) ||
        (expectedSessionEpoch != null &&
            expectedSessionEpoch != _session.epoch);
    final states = await Future.wait([
      _readNativeState<bool>(
        _wireguard.isConnected(),
        traceStage: 'recovery_wireguard_connected',
      ),
      _readNativeState<bool>(
        _openVpn.isConnected(),
        traceStage: 'recovery_openvpn_connected',
      ),
      _nativeProtectionActive(
        VpnProtocol.wireGuard,
        tracePrefix: 'recovery_wireguard_protection',
      ),
      _nativeProtectionActive(
        VpnProtocol.openVpn,
        tracePrefix: 'recovery_openvpn_protection',
      ),
    ]);
    for (final (index, owner) in AppController._nativeOwners.indexed) {
      // A tunnel and its protection go together: this one ended in between.
      if (states[index] == true && states[index + 2] == false) {
        states[index] = await _readNativeState(_isRuntimeConnected(owner));
      }
    }
    if (superseded()) return;
    final wireGuardBackend = states[0] == true || states[2] == true
        ? await _wireGuardBackend()
        : null;
    if (superseded()) return;
    final connected = states[0] == true
        ? wireGuardBackend
        : states[1] == true
        ? VpnProtocol.openVpn
        : null;
    final protectionOwner = states[2] == true
        ? wireGuardBackend
        : states[3] == true
        ? VpnProtocol.openVpn
        : null;
    if (connected != null || protectionOwner != null) {
      _runtimeInteractionStarted = true;
    }
    if (states.every((value) => value == false)) {
      _markNativeDisconnected(operationId: operationId);
      return;
    }
    _applyNativeState(
      states,
      connected: connected,
      protectionOwner: protectionOwner,
      assumedProtocol: assumedProtocol,
      restoringStartupState: restoringStartupState,
    );
  }

  String _failedDisconnectMessage(
    VpnProtocol? connected,
    VpnProtocol? protectionOwner,
  ) => connected != null
      ? 'Le tunnel VPN est toujours actif. Réessayez la déconnexion.'
      : protectionOwner != null
      ? _retainedProtectionBlocksTraffic
            ? 'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.'
            : _partialProtectionMessage
      : 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
}
