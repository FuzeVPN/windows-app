// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The kill switch and the other blocks that the service keeps: whose they are,
// what they still block, what the window says of them, and how a connection
// prepares its own.
extension ProtectionFlow on AppController {
  Future<VpnProtocol?> _networkProtectionOwner({String? tracePrefix}) async {
    final wireGuardActive = await _nativeProtectionActive(
      VpnProtocol.wireGuard,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_wireguard_protection',
    );
    final openVpnActive = await _nativeProtectionActive(
      VpnProtocol.openVpn,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_openvpn_protection',
    );
    if (wireGuardActive == true) return _wireGuardBackend();
    if (openVpnActive == true) return VpnProtocol.openVpn;

    // A transient broker query must not make a known fail-closed state appear
    // unprotected. An explicit false response still clears the remembered
    // owner once the native service confirms the filters are gone.
    if (_retainedProtectionProtocol?.nativeOwner == VpnProtocol.wireGuard &&
        wireGuardActive == null) {
      return _retainedProtectionProtocol;
    }
    if (_retainedProtectionProtocol == VpnProtocol.openVpn &&
        openVpnActive == null) {
      return _retainedProtectionProtocol;
    }
    return null;
  }

  /// Which protocol the WireGuard runtime holds. It is waited for as long as
  /// the state it completes. A lost answer leaves the protocol known before,
  /// or else the chosen one: the next health checks read it again.
  Future<VpnProtocol> _wireGuardBackend() async {
    if (await _safe(_wireguard.activeProtocol()) case final protocol?) {
      return protocol;
    }
    final known = activeProtocol ?? _retainedProtectionProtocol;
    if (known?.nativeOwner == VpnProtocol.wireGuard) return known!;
    return switch (protocolPreference) {
      VpnProtocolPreference.stealth => VpnProtocol.stealth,
      VpnProtocolPreference.amneziaWg => VpnProtocol.amneziaWg,
      _ => VpnProtocol.wireGuard,
    };
  }

  /// The state of the protection of [owner], null without an answer. Every
  /// read goes through here: any of them may tell that an administrator
  /// released the VPN of this account.
  Future<NetworkProtectionStatus?> _readProtection(
    VpnProtocol owner, {
    String? traceStage,
  }) async {
    final generation = _connectionStateMachine.generation;
    final status = await _readNativeState<NetworkProtectionStatus>(
      owner == VpnProtocol.wireGuard
          ? _wireguard.networkProtectionStatus()
          : _openVpn.networkProtectionStatus(),
      traceStage: traceStage,
    );
    // A command began meanwhile: it reads again by itself.
    if (status == null || !_isCurrentConnectionGeneration(generation)) {
      return status;
    }
    if (_learnsAdministratorRelease(status) || _lostItsBlock(owner, status)) {
      _leaveVpnReleased();
    }
    return status;
  }

  /// Whether [status] tells of a release that this window did not know of.
  bool _learnsAdministratorRelease(NetworkProtectionStatus status) {
    final release = status.administratorRelease;
    final known =
        !_administratorReleaseRead ||
        release == null ||
        release == 0 ||
        release == _administratorRelease;
    _administratorReleaseRead = true;
    _administratorRelease = release ?? _administratorRelease;
    return !known;
  }

  /// Whether [status] proves that nothing blocks any more. A kill switch
  /// outlives its tunnel and the service: when this window did not lift it, an
  /// administrator did. Only a service that tells of releases, or that is
  /// stopped, proves it: the first may have restarted since, and forgotten.
  bool _nothingBlocks(NetworkProtectionStatus status) =>
      !status.active &&
      !status.ownedByAnotherUser &&
      (status.runtimeAbsent || status.administratorRelease != null);

  /// Whether the kill switch that blocked for [owner] is gone. That of another
  /// account ends without a loss for this one.
  bool _lostItsBlock(VpnProtocol owner, NetworkProtectionStatus status) =>
      _nothingBlocks(status) &&
      !runtimeOwnedByAnotherUser &&
      _retainedProtectionProtocol?.nativeOwner == owner &&
      _retainedProtectionBlocksTraffic &&
      !_connectionRequestedByUser &&
      !_stopsVpnItself;

  /// The same for a tunnel just lost, whose kill switch was on. One found up,
  /// but whose protection was never seen, was already being released.
  bool _lostItsKillSwitch(VpnProtocol owner) {
    final status = _nativeProtectionStates[owner];
    return status != null &&
        _nothingBlocks(status) &&
        (_tunnelFound
            ? _foundKillSwitch ??
                  (_resumedKillSwitch || (status.administratorRelease ?? 0) > 0)
            : killSwitchEnabled);
  }

  bool get _stopsVpnItself =>
      _stopRequest != null ||
      _session.isSigningOut ||
      _isInstallingUpdate ||
      _isRevokingCurrentDevice ||
      _connectionCommand != null && !_connectionCommandCancellable;

  /// An administrator released the VPN from another account, which may be using
  /// this PC now. As after an explicit stop, only the person connects again:
  /// an attempt already running ends here.
  void _leaveVpnReleased() {
    _cancelStartupAutoConnect();
    _userStoppedVpn = true;
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    _releasedByAdministrator = !_stopsVpnItself;
    if (_connectionCommand == null || _stopsVpnItself) return;
    final attempt = _invalidateConnectionOperation(
      state: VpnStatus.disconnected,
    );
    _nativeProtectionStates.clear();
    _nativeProtectionPresence.clear();
    _markTunnelInterrupted();
    unawaited(_safe<void>(_readWhatAttemptLeft(attempt)));
  }

  /// Nothing reads the state of a disconnected window again: a block left by
  /// [attempt] would have no way out.
  Future<void> _readWhatAttemptLeft(Future<void>? attempt) async {
    final generation = _connectionStateMachine.generation;
    if (attempt != null) await _safe<void>(attempt);
    if (!_isCurrentConnectionGeneration(generation) || isConnectionBusy) return;
    await _followTunnelState(
      observationOnly: true,
      expectedGeneration: generation,
      keepStateIfUnanswered: true,
    );
  }

  /// The person asks for the VPN again: a release from before no longer stands
  /// in the way, neither here nor in the service. Gives the state of the VPN
  /// when another account has it.
  Future<NetworkProtectionStatus?> _acknowledgeAdministratorRelease() async {
    final status = await _readNativeState<NetworkProtectionStatus>(
      _wireguard.networkProtectionStatus(),
    );
    if (status == null) return null;
    _learnsAdministratorRelease(status);
    return status.ownedByAnotherUser ? status : null;
  }

  Future<bool?> _nativeProtectionActive(
    VpnProtocol protocol, {
    String? tracePrefix,
  }) async {
    final generation = _connectionStateMachine.generation;
    final status = await _readProtection(
      protocol,
      traceStage: tracePrefix == null ? null : '${tracePrefix}_snapshot',
    );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    // An older/unavailable status endpoint may still expose filter presence.
    // That bit preserves a stop action, never a claim of full protection.
    final active =
        status?.active ??
        await _readNativeState<bool>(
          protocol == VpnProtocol.wireGuard
              ? _wireguard.isNetworkProtectionActive()
              : _openVpn.isNetworkProtectionActive(),
          traceStage: tracePrefix == null ? null : '${tracePrefix}_fallback',
        );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    // An unanswered read does not prove that another account released the
    // runtime: that owner stays known until a read says otherwise.
    final known = _nativeProtectionStates[protocol];
    _nativeProtectionStates[protocol] =
        status ??
        (active != false && (known?.ownedByAnotherUser ?? false)
            ? known
            : null);
    _nativeProtectionPresence[protocol] = active;
    if (status != null) _runtimeAbsentObserved = status.runtimeAbsent;
    if (active == true) _runtimeInteractionStarted = true;
    return active;
  }

  // These local traces deliberately use a separate area from automatic report
  // hooks. Only fixed stages, tri-state values and platform error codes enter
  // the log; exception messages/details and native payloads never do.
  void _traceNativeState(String stage, bool? value, {int? durationMs}) {
    _traceStateRead(
      '$stage=$value',
      () => DiagnosticLog.record(
        area: 'runtime_state',
        event: stage,
        stage: stage,
        durationMs: durationMs,
        code: value == null
            ? 'unknown'
            : value
            ? 'true'
            : 'false',
      ),
    );
  }

  void _traceNativeStateBegin(String stage) => _traceStateRead(
    null,
    () => _traceControllerPhase('runtime_state', stage, 'begin'),
  );

  /// Writes now, or when the follow-up around it ends (see
  /// [_followTunnelState]). [outcome] tells one state from another.
  void _traceStateRead(String? outcome, void Function() write) {
    final read = Zone.current[_StateRead] as _StateRead?;
    if (outcome != null) read?.outcomes.add(outcome);
    if (read != null && read.deferred) {
      read.pending.add(write);
    } else {
      write();
    }
  }

  void _traceNativeStateFailure(String stage, Object error, {int? durationMs}) {
    if (_collectingStartupState) {
      _runtimeVerificationFailureCode ??= switch (error) {
        PlatformException() => error.code,
        MissingPluginException() => 'missing_plugin',
        FormatException() => 'invalid_response',
        _ => 'unknown_error',
      };
      if (error is PlatformException && error.details is Map) {
        final code = (error.details as Map)['win32_error'];
        if (code is int && code >= 0 && code <= 0xffffffff) {
          _runtimeVerificationWindowsError ??= code;
        }
      }
    }
    _traceStateRead(
      '$stage=${error is PlatformException ? error.code : error.runtimeType}',
      () => DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: '${stage}_failed',
        stage: stage,
        error: error,
        durationMs: durationMs,
      ),
    );
  }

  Future<T?> _readNativeState<T>(Future<T> action, {String? traceStage}) async {
    final clock = Stopwatch()..start();
    if (traceStage != null) _traceNativeStateBegin(traceStage);
    try {
      final value = await action;
      if (traceStage != null) {
        _traceNativeState(traceStage, switch (value) {
          bool() => value,
          NetworkProtectionStatus() => value.active,
          _ => null,
        }, durationMs: clock.elapsedMilliseconds);
      }
      return value;
    } catch (error) {
      if (traceStage != null) {
        _traceNativeStateFailure(
          traceStage,
          error,
          durationMs: clock.elapsedMilliseconds,
        );
        _traceNativeState(traceStage, null);
      }
      return null;
    }
  }

  bool get _protectionPartlyUnread => AppController._nativeOwners.any(
    (protocol) => _nativeProtectionPresence[protocol] == null,
  );

  bool get _retainedProtectionBlocksTraffic =>
      _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner]
          ?.blocksTraffic ??
      false;

  /// A tunnel-phase policy left by a lost tunnel blocks everything outside
  /// it, even without the kill switch: not a partial protection. Without it,
  /// the service releases that policy once the tunnel's interface is gone,
  /// which each read of this status checks first. A silent tunnel of the
  /// WireGuard family keeps its interface, so nothing ends that block by
  /// itself.
  bool get _lostTunnelConfinesTraffic {
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    return status != null &&
        status.phase == 'tunnel' &&
        !status.runtimeAbsent &&
        !status.ownedByAnotherUser;
  }

  /// The engine of a tunnel lost before this window opened may bring it back
  /// by itself, as one whose loss it saw: it is watched the same way.
  void _noteFoundInterruption() {
    if (activeProtocol != null) return;
    final owner = _retainedProtectionProtocol?.nativeOwner;
    // An attempt of a former window can have prepared the protection, and left
    // the silent tunnel behind it.
    if (owner == VpnProtocol.wireGuard) _lostInterfaceMayRemain = true;
    if (_lostTunnelConfinesTraffic) _interruptedOwner = owner;
  }

  /// A command found the tunnel it was about to replace already lost: its
  /// engine may bring it back, as after any other interruption.
  void _noteLostTunnel(VpnProtocol owner) {
    if (activeProtocol?.nativeOwner != owner.nativeOwner) return;
    _interruptedOwner = owner.nativeOwner;
    _interruptedPeriods = 0;
  }

  /// Nothing this window asks reaches the API until the protection is
  /// prepared for a connection.
  bool get _retainedProtectionHoldsApi =>
      _retainedProtectionBlocksTraffic || _lostTunnelConfinesTraffic;

  String get _partialProtectionMessage {
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    if (status == null) {
      return 'L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
    }
    if (!status.killSwitch && _lostTunnelConfinesTraffic) {
      if (_retainedProtectionProtocol?.nativeOwner == VpnProtocol.wireGuard) {
        return 'Le tunnel VPN est interrompu, mais le trafic réseau reste bloqué jusqu’à votre déconnexion.';
      }
      // OpenVPN's interface goes down with its tunnel: a few seconds.
      return 'La connexion VPN s’est interrompue. Sans kill switch, le trafic reste bloqué quelques secondes, puis passe sans protection VPN.';
    }
    return partialProtectionMessage;
  }

  void _forgetActiveTunnel() {
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
  }

  /// Leaves nothing of the tunnel lost before an attempt that failed: once no
  /// Disconnect is offered any more, it would refuse a sign-in. Until then, the
  /// health check needs it to settle its state. When its kill switch is gone,
  /// an administrator released the VPN, and no other attempt follows.
  void _forgetLostTunnel() {
    if (requiresExplicitDisconnect) return;
    final owner = activeProtocol?.nativeOwner;
    _forgetActiveTunnel();
    if (owner != null &&
        !_connectionRequestedByUser &&
        _lostItsKillSwitch(owner)) {
      _leaveVpnReleased();
    }
  }

  /// [another] is the state just read of a VPN that another account has: the
  /// reads made here may stay without an answer.
  Future<bool> _restoreRetainedNetworkProtection({
    int? operationId,
    int? expectedGeneration,
    String? message,
    NetworkProtectionStatus? another,
  }) async {
    final endpointResolutionFailed =
        operationId != null &&
        _nativeConnectionFailure?.operationId == operationId &&
        _nativeConnectionFailure?.code == 'endpoint_resolution_failed';
    bool superseded() =>
        (expectedGeneration != null &&
            !_isCurrentConnectionGeneration(expectedGeneration)) ||
        !_acceptConnectionOperation(operationId);
    // A tunnel that still runs is shown connected: a failed preparation,
    // suspension, renewal or reconnection over a working tunnel is never
    // shown as blocked or failed while traffic flows through it. The service
    // does not say so of a tunnel that a newly prepared block holds.
    final runningTunnel = await _runningTunnel(another);
    if (superseded()) return false;
    if (runningTunnel != null) {
      return runningTunnel.anothers == null
          ? _restoreRunningTunnel(
              runningTunnel.protocol,
              operationId: operationId,
            )
          : _showTunnelOfAnotherUser(runningTunnel, operationId: operationId);
    }
    final owner = await _networkProtectionOwner();
    if (superseded()) return false;
    _retainedProtectionProtocol = owner;
    if (owner == null) {
      if (!_protectionPartlyUnread) return false;
      // An unknown protection is not an absent one: it may still block
      // traffic, so the state keeps its explicit Disconnect.
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      _disconnectUnconfirmed = true;
      _forgetActiveTunnel();
      errorMessage = runtimeOwnedByAnotherUser
          ? AppController._otherSessionMessage
          : AppController._unknownProtectionMessage;
      return true;
    }
    final fullyBlocked = _retainedProtectionBlocksTraffic;
    if (!_transitionConnection(
      operationId,
      fullyBlocked ? VpnStatus.blocked : VpnStatus.error,
    )) {
      return false;
    }
    _noteLostTunnel(owner);
    _forgetActiveTunnel();
    errorMessage = _retainedProtectionMessage(
      owner,
      message,
      fullyBlocked: fullyBlocked,
      operationId: operationId,
      endpointResolutionFailed: endpointResolutionFailed,
    );
    return true;
  }

  /// What the window says over the protection that [owner] left, the most
  /// precise cause first. [message] replaces the general text of a block.
  String? _retainedProtectionMessage(
    VpnProtocol owner,
    String? message, {
    required bool fullyBlocked,
    required int? operationId,
    required bool endpointResolutionFailed,
  }) {
    if (runtimeOwnedByAnotherUser) return AppController._otherSessionMessage;
    final failure = _nativeConnectionFailure;
    final code = failure?.operationId == operationId ? failure?.code : null;
    if (isNetworkShareRefusal(code) ||
        const {
          'installation_required',
          'runtime_owned_by_another_user',
          'openvpn_driver_restart_required',
          'openvpn_cleanup_failed',
          'openvpn_dns_configuration_failed',
          'openvpn_network_configuration_failed',
          ...portableRefusalCodes,
        }.contains(code)) {
      return _openVpnPlatformErrorMessage(code!);
    }
    if (code == 'wireguard_ipv4_unavailable' ||
        splitTunnelResolverErrorCodes.contains(code)) {
      return _wireGuardPlatformErrorMessage(code!);
    }
    // A connect the service cancelled is no failure: its prepared kill
    // switch stays until the explicit Disconnect, and says so calmly.
    if (fullyBlocked && code == connectionCancelledCode) {
      return connectionCancelledBlockedMessage;
    }
    if (endpointResolutionFailed) {
      return fullyBlocked
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. Le kill switch bloque toujours le trafic réseau. Réessayez lorsque le réseau est disponible.'
          : _nativeProtectionStates[owner.nativeOwner] == null
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.'
          : 'Le nom du serveur WireGuard n’a pas pu être résolu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
    }
    if (fullyBlocked) {
      return message ??
          (isTunnelStartCause(errorMessage)
              ? errorMessage
              : 'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.');
    }
    return ipv4OnlyEnabled && !killSwitchEnabled && errorMessage != null
        ? errorMessage
        : _partialProtectionMessage;
  }

  /// What a failed attempt says over a kill switch that still blocks traffic:
  /// its own cause, which nothing else on screen carries. The hero already
  /// states the block. With a card, the card holds the cause and the notice
  /// keeps its general text.
  String? get _blockedFailureMessage =>
      deviceEnrollmentIssue == null ? errorMessage : null;

  /// The tunnel the runtime reports up, read passively. An unanswered read
  /// proves nothing and counts as not running. See [_tunnelOf] for [another].
  Future<_RunningTunnel?> _runningTunnel([
    NetworkProtectionStatus? another,
  ]) async {
    final tunnels = await Future.wait([
      for (final owner in AppController._nativeOwners)
        _readNativeState(_tunnelOf(owner, another)),
    ]);
    return tunnels.nonNulls.firstOrNull;
  }

  Future<bool> _isRuntimeConnected(VpnProtocol protocol) =>
      protocol.nativeOwner == VpnProtocol.wireGuard
      ? _wireguard.isConnected()
      : _openVpn.isConnected();

  /// The tunnel that the runtime of [owner] reports up, null without one. The
  /// service tells it to every account: only the state of the protection says
  /// when it belongs to another one. Without an answer, [another] still says
  /// it when it was just read, and the next health check reads it again.
  Future<_RunningTunnel?> _tunnelOf(
    VpnProtocol owner, [
    NetworkProtectionStatus? another,
  ]) async {
    if (!await _isRuntimeConnected(owner)) return null;
    final status = await _readProtection(owner);
    // A tunnel and its protection go together: this one ended in between.
    if (status?.active == false && !await _isRuntimeConnected(owner)) {
      return null;
    }
    final known = status ?? another;
    return (
      protocol: owner == VpnProtocol.wireGuard
          ? await _wireGuardBackend()
          : VpnProtocol.openVpn,
      anothers: known != null && known.ownedByAnotherUser ? known : null,
    );
  }

  /// Nothing is left to resume, not even once that account releases the VPN.
  void _leaveVpnToAnotherUser() {
    _cancelStartupAutoConnect();
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
  }

  /// Shows [tunnel] as the one of another account: neither its server nor its
  /// beginning is known here, and nothing that this window knew still holds.
  bool _showTunnelOfAnotherUser(_RunningTunnel tunnel, {int? operationId}) {
    if (!_transitionConnection(operationId, VpnStatus.connected)) return false;
    _leaveVpnToAnotherUser();
    final owner = tunnel.protocol.nativeOwner;
    _nativeProtectionStates
      ..clear()
      ..[owner] = tunnel.anothers;
    _nativeProtectionPresence
      ..clear()
      ..[owner] = true;
    _runtimeInteractionStarted = true;
    _runtimeAbsentObserved = false;
    _clearRuntimeVerification();
    _disconnectUnconfirmed = _tunnelHealthUnconfirmed = false;
    _consecutiveDisconnectedChecks = _consecutiveHealthFailures = 0;
    _interruptedOwner = _retainedProtectionProtocol = null;
    activeProtocol = tunnel.protocol;
    tunnelLocationId = null;
    connectedAt = null;
    _noteFoundTunnel(activeProtocol);
    errorMessage = AppController._otherSessionMessage;
    deviceEnrollmentIssue = null;
    return true;
  }

  /// Shows the tunnel [protocol] the runtime still reports up as connected,
  /// keeping the failure notice of the operation that could not replace it.
  bool _restoreRunningTunnel(VpnProtocol protocol, {int? operationId}) {
    final notice = errorMessage;
    final issue = deviceEnrollmentIssue;
    final migrationError = _migration.error;
    final since = activeProtocol == protocol ? connectedAt : null;
    if (!_markNativeConnected(
      protocol,
      operationId: operationId,
      cached: true,
    )) {
      return false;
    }
    if (since != null) connectedAt = since;
    errorMessage = notice;
    deviceEnrollmentIssue = issue;
    _migration.error = migrationError;
    return true;
  }

  Future<bool> _prepareConnectionNetworkProtection(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    if (!_preparesConnectionNetworkProtection) return true;
    final area = protocol.diagnosticArea;
    await DiagnosticLog.record(
      area: area,
      event: 'network_protection_prepare_started',
    );
    try {
      await switch (protocol) {
        VpnProtocol.wireGuard => _wireguard.prepareNetworkProtection(),
        VpnProtocol.stealth => _wireguard.prepareStealthConnection(),
        VpnProtocol.openVpn => _replacingAmneziaWgEngine(
          _openVpn.prepareNetworkProtection,
          operationId: operationId,
        ),
        VpnProtocol.amneziaWg => _wireguard.prepareAmneziaWgConnection(),
      };
      if (!_acceptConnectionOperation(operationId)) return false;
      _retainedProtectionProtocol = protocol;
      await DiagnosticLog.record(
        area: area,
        event: 'network_protection_prepare_succeeded',
      );
      return true;
    } on PlatformException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      // Preparing the kill switch can be the first call to request elevation.
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(operationId, area: area, error: error);
        _notify();
        return false;
      }
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      final failure = protocol.nativeOwner == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage(error.code, error.details)
          : _openVpnPlatformErrorMessage(error.code, error.details);
      await _settleFailedPreparation(operationId, failure);
      return false;
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      final failure = killSwitchEnabled
          ? 'Windows n’a pas pu préparer le kill switch avant la connexion VPN.'
          : protocol.nativeOwner == VpnProtocol.wireGuard
          ? 'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.'
          : 'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.';
      await _settleFailedPreparation(operationId, failure);
      return false;
    }
  }

  Future<void> _settleFailedPreparation(
    int? operationId,
    String failure,
  ) async {
    // Set first: a tunnel still up keeps this notice over its connected
    // state; a retained partial protection replaces it with its own.
    errorMessage = failure;
    final retained = await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: failure,
    );
    if (!retained && _transitionConnection(operationId, VpnStatus.error)) {
      errorMessage = failure;
      _forgetLostTunnel();
    }
    _notify();
  }

  /// Lets this window reach the API again before a connection that needs it.
  /// The tunnel that connection replaces may only be silent: its interface
  /// then still takes the requests of this window, whatever the prepared
  /// policy lets through. It is stopped first, which lifts neither the kill
  /// switch nor the IPv6 block. With neither, its own policy goes with it, as
  /// when the service replaces it.
  Future<bool> _prepareConnectionThroughApi(
    VpnProtocol protocol, {
    required int? operationId,
  }) async {
    if (_lostTunnelConfinesTraffic ||
        (_lostInterfaceMayRemain &&
            _preparesConnectionNetworkProtection &&
            activeProtocol == null &&
            _retainedProtectionProtocol?.nativeOwner ==
                VpnProtocol.wireGuard)) {
      try {
        if (!_preparesConnectionNetworkProtection) {
          await _disconnectActiveTunnel();
        } else if (_retainedProtectionProtocol?.nativeOwner ==
            VpnProtocol.wireGuard) {
          // OpenVPN's interface goes down with its tunnel.
          await _wireguard.suspendForMigration();
          _lostInterfaceMayRemain = false;
        }
      } catch (_) {
        if (!_acceptConnectionOperation(operationId)) return false;
        // Still in place, that tunnel still blocks the traffic: the next
        // attempt stops it again.
        if (await _restoreRetainedNetworkProtection(operationId: operationId)) {
          _notify();
          return false;
        }
      }
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    return _prepareConnectionNetworkProtection(
      protocol,
      operationId: operationId,
    );
  }
}
