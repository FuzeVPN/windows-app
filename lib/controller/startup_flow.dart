// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The start of the application: the saved choices, this PC and the account,
// then the connection that the launch asks for or that the previous run left.
extension StartupFlow on AppController {
  bool get _canAutoConnectOnLaunch =>
      _startupAutoConnectRequested && autoConnectOnLaunch && !_userStoppedVpn;

  void _cancelStartupAutoConnect() {
    _startupAutoConnectRequested = false;
    _deferredStartupAutoConnect = false;
  }

  Future<void> _initialize() async {
    // Asked before any VPN command: Windows may end the session during
    // startup. Not awaited: a lost reply never holds startup.
    unawaited(updates.ensureInstallationMode());
    final savedLocation = await _loadSavedChoices();
    final deviceBindingRead = await _loadDeviceBinding();
    unawaited(_loadTunnelClocks());
    await _loadOpenVpnRenewalRequest();
    final startupSessionEpoch = _session.epoch;
    bool currentStartupSession() =>
        !_disposed &&
        !_session.isSigningOut &&
        startupSessionEpoch == _session.epoch;
    final token = await _readSavedSessionToken();
    if (currentStartupSession()) {
      _session.validationPending = token != null || _session.storageUnavailable;
    }
    // Resolve native protection before making GUI API requests. A retained
    // lock may outlive this window, and only the native cache can resume it.
    final runtimeClock = Stopwatch()..start();
    _traceControllerPhase('startup', 'runtime_observation', 'begin');
    await Future.wait([
      _loadProtocolRuntimes(),
      _loadTunnelState().whenComplete(() {
        _startupStatePending = false;
        if (!_disposed) _notify();
      }),
    ]);
    if (currentStartupSession()) {
      if (token != null && (currentDeviceId != null || !deviceBindingRead)) {
        await _loadStealthCache();
        // No tunnel was ever confirmed: the saved choice may be newer than
        // the activation the service has.
        if (recentLocationIds.isEmpty && !_preferences.lastServerInDoubt) {
          _cachedLocationId = _stealth.cache?.location.id ?? _cachedLocationId;
        }
      } else if (!_session.storageUnavailable) {
        // Nobody is signed in, or this PC holds no device: nothing may be
        // left of an earlier one.
        _forgetStealthActivation();
      }
    }
    if (currentStartupSession()) _settleLaunchRequest(token);
    _traceControllerPhase(
      'startup',
      'runtime_observation',
      'completed',
      code: _runtimeVerificationPending ? 'verification_pending' : 'observed',
      durationMs: runtimeClock.elapsedMilliseconds,
    );
    if (_disposed) return;
    if (currentStartupSession() && token != null) {
      final retainedProtocol = _armRetainedReconnect();
      if (retainedProtocol != null) {
        // With no runtime process, the resume would start one: the intent,
        // and the launch request, wait for the tunnel monitor to observe a
        // runtime instead.
        if (_retainedProtectionRuntimeAbsent) {
          _deferredStartupAutoConnect = _canAutoConnectOnLaunch;
        } else {
          await _reconnectAutomatically(retainedProtocol);
        }
      }
    }
    if (vpnStatus != VpnStatus.blocked &&
        !_disconnectUnconfirmed &&
        !_runtimeVerificationPending) {
      await _loadStartupRemoteData(
        savedLocation,
        token,
        startupSessionEpoch,
        current: currentStartupSession,
      );
    } else {
      _deferStartupRemoteData();
    }
    isInitialized = true;
    _settleUnstartedLaunchRequest();
    _scheduleRuntimeVerificationRetry();
    _scheduleSavedSessionVerificationRetry();
    _startTunnelHealthMonitoring();
    _notify();
    _startUpdateChecks();
    if (currentStartupSession() &&
        _canAutoConnectOnLaunch &&
        ((apiReachable && profile != null) || canResumeOffline) &&
        vpnStatus == VpnStatus.disconnected &&
        !isLocationMigrationActive &&
        !isConnectionBusy) {
      await _startQuickConnect(requestedByUser: false);
    }
  }

  /// Reads the preferences and starts to listen to Windows. Returns the saved
  /// server.
  Future<String?> _loadSavedChoices() async {
    await _preferences.load();
    _startupAutoConnectRequested = autoConnectOnLaunch;
    _traceControllerPhase('startup', 'native_preferences', 'begin');
    _preferences.configureNative(_wireguard, _openVpn);
    _traceControllerPhase('startup', 'native_preferences', 'completed');
    _traceControllerPhase('startup', 'connectivity_listener', 'begin');
    _window.startConnectivityListener(_handleWindowsEvent);
    _windowListenerStarted = true;
    _traceControllerPhase('startup', 'connectivity_listener', 'completed');
    await _preferences.loadLanguage();
    // The theme and the language do not wait for the native services.
    if (!_disposed) _notify();
    final savedLocation = await _preferences.loadSelectedLocation();
    _unavailableLocationId = savedLocation;
    _chosenLocationId = savedLocation;
    // The native caches outlive this window. Every confirmed tunnel puts its
    // server first in the saved recent ones; with none, assume the saved
    // choice, as nothing says otherwise. After an attempt to another server,
    // neither is known to be there.
    _cachedLocationId = _preferences.lastServerInDoubt
        ? ''
        : recentLocationIds.firstOrNull ?? savedLocation;
    return savedLocation;
  }

  /// Returns whether the storage answered: no device is then really none.
  Future<bool> _loadDeviceBinding() async {
    var deviceBindingRead = false;
    currentDeviceId = await _traceOptionalLoad<String?>(
      _store.currentDeviceId().then((value) {
        deviceBindingRead = true;
        return value;
      }),
      stage: 'stored_device_binding',
    );
    final storedDevice = currentDeviceId;
    if (storedDevice == null) {
      _profiles.removedDeviceFor = await _safe<String?>(
        _store.removedDeviceAccount(),
      );
    } else {
      // Not awaited: startup does not depend on it, and an unknown account
      // keeps the cautious reading of a missing device.
      unawaited(
        _safe<String?>(_store.deviceAccount(storedDevice)).then((userId) {
          if (currentDeviceId == storedDevice) {
            _deviceRegistry.currentDeviceAccount ??= userId;
          }
        }),
      );
    }
    return deviceBindingRead;
  }

  /// Preserves only the launch request that was deferred by an unavailable
  /// service. A later preference change or an explicit retry is not a request
  /// to connect automatically.
  /// A connectivity hint received during this startup deferred it too (see
  /// [_handleWindowsConnectivityEvent]).
  void _settleLaunchRequest(String? token) {
    // An unreadable storage does not say that no session exists.
    if (token == null && !_session.storageUnavailable) {
      _cancelStartupAutoConnect();
    }
    _deferredStartupAutoConnect =
        _canAutoConnectOnLaunch &&
        (_deferredStartupAutoConnect ||
            (_runtimeVerificationPending &&
                _runtimeVerificationFailureCode == 'broker_unavailable'));
  }

  Future<void> _loadStartupRemoteData(
    String? savedLocation,
    String? token,
    int sessionEpoch, {
    required bool Function() current,
  }) async {
    if (canResumeOffline) {
      try {
        final change = await _store.locationMigration();
        _noStoredServerChange = current() && change == null;
      } catch (_) {
        // Unreadable: one may be left.
      }
    }
    await Future.wait([
      refreshLocations(savedLocation),
      // Resuming a retained protection may have verified the account already.
      // Another check that got no answer would put it in doubt again, and a
      // refusal that came later would leave it on screen without its session.
      if (profile == null || savedSessionVerificationPending)
        _loadProfile(token, expectedSessionEpoch: sessionEpoch),
    ]);
    if (current() && profile != null) {
      await refreshDevices();
      await _resumeStoredLocationMigration();
    }
  }

  void _deferStartupRemoteData() {
    // Keep the saved token for validation after protection is restored or
    // explicitly released. Do not send requests into a known/unknown lock.
    // What resuming it loaded for a newly chosen server stays.
    if (profile == null) {
      isLoadingLocations = false;
      apiReachable = false;
      devicesReachable = false;
    }
    _traceControllerPhase(
      'startup',
      'initial_remote_data',
      'deferred',
      code: _runtimeVerificationPending
          ? 'runtime_verification_pending'
          : 'retained_protection',
    );
  }

  void _settleUnstartedLaunchRequest() {
    // A hint received after [_settleLaunchRequest] may have deferred a launch
    // connection for a session that does not exist: nothing is left for a
    // later retry to start after a manual sign-in.
    if (profile == null && !savedSessionVerificationPending) {
      _cancelStartupAutoConnect();
    } else if (_canAutoConnectOnLaunch &&
        vpnStatus == VpnStatus.disconnected &&
        (profile == null || !apiReachable || isLocationMigrationActive)) {
      // The network may not be ready yet when Windows starts FuzeVPN: the
      // launch connection waits until the account is verified and the
      // catalogue, from which quickConnect chooses a server, is loaded.
      // It also waits for the end of a server change, which refuses every
      // connection meanwhile.
      _deferredStartupAutoConnect = true;
    }
  }

  /// The kill switch a previous run left blocking traffic is resumed by
  /// itself, except another account's or after an explicit stop. Without the
  /// automatic reconnection, the launch connection alone resumes it, once.
  /// Without a kill switch, the automatic reconnection also replaces a tunnel
  /// lost while no window was open, whose policy still confines traffic.
  /// Returns the protocol to resume, null when there is nothing to do.
  VpnProtocol? _armRetainedReconnect() {
    final retained = _retainedProtectionProtocol;
    final launching = _canAutoConnectOnLaunch;
    if (retained == null ||
        (!automaticReconnectEnabled && !launching) ||
        (vpnStatus != VpnStatus.blocked &&
            !(automaticReconnectEnabled &&
                vpnStatus == VpnStatus.error &&
                _lostTunnelConfinesTraffic)) ||
        runtimeOwnedByAnotherUser ||
        _userStoppedVpn) {
      return null;
    }
    // Chosen over a blocked AmneziaWG, another protocol replaces it.
    final intent = switch (protocolPreference) {
      VpnProtocolPreference.stealth when retained == VpnProtocol.wireGuard =>
        VpnProtocol.stealth,
      VpnProtocolPreference.wireGuard when retained == VpnProtocol.amneziaWg =>
        VpnProtocol.wireGuard,
      VpnProtocolPreference.openVpn when retained == VpnProtocol.amneziaWg =>
        VpnProtocol.openVpn,
      _ => retained,
    };
    _reconnectLoadsAccount = launching;
    if (automaticReconnectEnabled) _automaticReconnectIntent = intent;
    return intent;
  }

  Future<void> _loadProtocolRuntimes() async {
    // Asked once for this window, of this PC alone: a late answer is not an
    // absent engine.
    final stealthRuntime = _safe(_wireguard.stealthEngineVersion());
    final amneziaWgRuntime = _safe(_wireguard.isAmneziaWgAvailable());
    final clock = Stopwatch()..start();
    _traceControllerPhase('runtime_state', 'openvpn_availability', 'begin');
    try {
      openVpnRuntimeAvailable = await _openVpn.isAvailable();
      _traceControllerPhase(
        'runtime_state',
        'openvpn_availability',
        'completed',
        code: openVpnRuntimeAvailable ? 'available' : 'unavailable',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'runtime_state',
        'openvpn_availability',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      openVpnRuntimeAvailable = false;
    }
    _amneziaWgRuntimeAvailable = await amneziaWgRuntime ?? false;
    _stealth.version = await stealthRuntime;
    if (!_disposed) _notify();
  }

  Future<void> _resumeDeferredStartupAutoConnect() async {
    if (!_deferredStartupAutoConnect || _disposed || _session.isSigningOut) {
      return;
    }
    final underBlock =
        vpnStatus == VpnStatus.blocked &&
        _retainedProtectionBlocksTraffic &&
        !_disconnectUnconfirmed;
    if (!_canAutoConnectOnLaunch ||
        runtimeOwnedByAnotherUser ||
        (requiresExplicitDisconnect && !underBlock) ||
        vpnStatus == VpnStatus.connected ||
        (profile == null && !savedSessionVerificationPending)) {
      _cancelStartupAutoConnect();
      return;
    }
    if (underBlock) {
      // One attempt that never lifts the block. With the automatic
      // reconnection, the attempts already scheduled serve this request.
      if (automaticReconnectEnabled ||
          _retainedProtectionRuntimeAbsent ||
          _runtimeVerificationPending ||
          _isInstallingUpdate ||
          isConnectionBusy ||
          isLocationMigrationActive) {
        return;
      }
      final protocol = _armRetainedReconnect();
      if (protocol != null) await _reconnectAutomatically(protocol);
      return;
    }
    if (_runtimeVerificationPending ||
        _isInstallingUpdate ||
        isConnectionBusy ||
        isLocationMigrationActive ||
        vpnStatus != VpnStatus.disconnected ||
        // As at an ordinary launch, a saved activation needs no API.
        (!canResumeOffline &&
            (savedSessionVerificationPending ||
                isLoadingLocations ||
                !apiReachable ||
                profile == null))) {
      return;
    }
    _cancelStartupAutoConnect();
    if (!savedSessionVerificationPending) {
      _cancelSavedSessionVerificationRetry();
    }
    await _startQuickConnect(requestedByUser: false);
  }
}
