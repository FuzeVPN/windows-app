// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

const _stealthConnectionFailedMessage = 'La connexion en mode furtif a échoué.';
const _minimumStealthRefreshPause = Duration(minutes: 5);

class _StealthState {
  String? version;
  StealthAvailability? availability;
  // The answers received about it, to tell a new one from the last.
  int answers = 0;
  Future<void>? reading;
  bool unsupported = false;
  bool engineRejected = false;
  String? rejectedDevice;
  // With [rejectedDevice], refusals of the API that may end by themselves, and
  // when the last one was received: see [StealthFlow._stealthRefusalPause].
  String? missingWireGuard;
  // Why that profile could not be attached again.
  Object? profileRefusal;
  String? unavailableLocation;
  TimedPause? refusal;
  // The service gave the entries that had just failed: see
  // [StealthFlow._mayAskForOtherEntries].
  TimedPause? sameEntries;
  TimedPause? retryAfter;
  TimedPause? nextAutomaticRefresh;
  StealthCache? cache;
  Timer? timer;
  // Why the last entry tried by the current connection did not carry it.
  PlatformException? entryFailure;
  Future<void> writes = Future.value();

  bool get outdated =>
      engineRejected ||
      (availability?.available == true &&
          !availability!.supportsEngine(version ?? ''));
  bool get enabled => version != null && !unsupported && !outdated;
}

extension StealthFlow on AppController {
  /// Names another VPN when it leads to the last entry tried.
  String get _stealthFailureMessage =>
      tunnelStartCauseMessage(_stealth.entryFailure?.details) ==
          otherVpnActiveMessage
      ? otherVpnActiveMessage
      : _stealthConnectionFailedMessage;

  bool get _stealthUnverified =>
      _stealth.enabled && _stealth.availability == null;

  /// The API refused [location] when Stealth was last read, or never answered.
  /// The offer may have changed since: a connection asks again before it
  /// refuses. What keeps Stealth from this device is settled on its own.
  bool _stealthOfferRefuses(Location? location) =>
      _stealth.version != null &&
      !_stealthRejected &&
      !_stealthLacksWireGuard &&
      (location == null ? !stealthAvailable : !_supportsStealth(location));

  /// Stealth is missing for [location] only because its availability was
  /// never read: a read that failed is no refusal.
  bool _stealthUnknownFor(Location? location) =>
      _stealthUnverified &&
      (location == null ? !stealthAvailable : !_supportsStealth(location));

  String get _stealthUnavailableMessage => stealthUpdateRequired
      ? stealthUpdateRequiredMessage
      : _stealthUnverified
      ? 'La disponibilité du mode furtif n’a pas pu être vérifiée. Réessayez dans quelques instants.'
      : 'Le mode furtif est indisponible.';

  bool get _stealthAdmitted => _stealthOffered && !_stealthRejected;

  bool get _stealthOffered =>
      _stealth.enabled &&
      profile != null &&
      _stealth.availability?.available == true;

  bool get _stealthRejected =>
      currentDeviceId != null && currentDeviceId == _stealth.rejectedDevice;

  bool get _stealthLacksWireGuard =>
      currentDeviceId != null && currentDeviceId == _stealth.missingWireGuard;

  bool get _canRequestStealth => _stealthAdmitted && !_stealthLacksWireGuard;

  /// Ends a connection that Stealth cannot make. Without the WireGuard profile
  /// it relies on, the reason is what the service answered when that one was
  /// asked for: Stealth itself may well be available.
  Future<void> _settleUnavailableStealth(int? operationId) async {
    final refusal = _stealthLacksWireGuard ? _stealth.profileRefusal : null;
    if (refusal is ApiException) {
      await _handleDeviceEnrollmentError(
        refusal,
        identityWasReset: false,
        attachingWireGuardProfile: true,
        operationId: operationId,
      );
      return;
    }
    if (refusal != null &&
        await _reportEnrollmentTransportFailure(
          refusal,
          area: 'wireguard',
          operationId: operationId,
        )) {
      return;
    }
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = _stealthUnavailableMessage;
  }

  /// What is left before a refusal that may be over is asked about again.
  Duration get _stealthRefusalPause =>
      _stealth.refusal?.remaining ?? Duration.zero;

  /// What is left before an automatic attempt may ask for entries again,
  /// after a refusal or after the same ones as those that failed.
  Duration get _stealthEntriesPause {
    final refused =
        _stealthRejected ||
        _stealthLacksWireGuard ||
        _stealth.unavailableLocation != null;
    final refusal = refused ? _stealthRefusalPause : Duration.zero;
    final same = _stealth.sameEntries?.remaining ?? Duration.zero;
    return refusal > same ? refusal : same;
  }

  TimedPause _newStealthRefusal() =>
      TimedPause(const Duration(minutes: 5), _elapsed);

  /// A connection the user asks for does not wait to find out.
  bool get _mayAskStealthAgain =>
      _connectionRequestedByUser || _stealthRefusalPause == Duration.zero;

  /// Entries that failed are not asked for again as long as the service gives
  /// the same ones, until it says to refresh them. It may replace them before:
  /// a connection the user asks for finds out, the others after five minutes.
  bool _mayAskForOtherEntries(StealthCache tried) =>
      !tried.suppressEarlyRefresh ||
      !_now().isBefore(tried.grant!.refreshAfter) ||
      _connectionRequestedByUser ||
      !(_stealth.sameEntries?.isActive ?? false);

  bool _stealthRefusedAt(Location location) =>
      _stealth.unavailableLocation == location.id &&
      _stealthRefusalPause > Duration.zero;

  /// Only a refusal that may be over keeps Stealth out of [location].
  bool _mayRetryStealth(Location location) =>
      !_supportsStealth(location) &&
      _stealthOffered &&
      (_stealthRejected ||
          _stealthLacksWireGuard ||
          _stealth.unavailableLocation == location.id) &&
      _mayAskStealthAgain;

  bool get _canOfferStealth =>
      _validStealthCache(_stealth.cache?.location) != null ||
      (_canRequestStealth &&
          (_stealth.availability!.locationIds.isNotEmpty ||
              currentDeviceId != null));

  StealthCache? _stealthActivation(Location? target) {
    if (!_stealth.enabled || currentDeviceId == _stealth.rejectedDevice) {
      return null;
    }
    return _boundActivation(target);
  }

  StealthCache? _boundActivation(Location? target) {
    final cache = _stealth.cache;
    if (cache == null ||
        target?.id != cache.location.id ||
        currentDeviceId != cache.configuration.deviceId ||
        (realDeviceLocation != null &&
            realDeviceLocation!.id != cache.location.id) ||
        (profile == null
            ? !savedSessionVerificationPending
            : profile!.userId != cache.accountId)) {
      return null;
    }
    return cache;
  }

  StealthCache? _validStealthCache(Location? target) {
    final cache = _stealthActivation(target);
    return cache?.grant?.validUntil.isAfter(_now()) == true ? cache : null;
  }

  bool _supportsStealth(Location location) {
    if (_validStealthCache(location) != null) return true;
    if (!_canRequestStealth || _stealthRefusedAt(location)) return false;
    // Admission on a full node can close after this device was enrolled.
    if (currentDeviceId != null && _currentStealthLocation?.id == location.id) {
      return true;
    }
    return location.supportedProtocols.contains(VpnProtocol.wireGuard) &&
        _stealth.availability!.locationIds.contains(location.id);
  }

  Location? get _currentStealthLocation =>
      realDeviceLocation ??
      _deviceRegistry.current?.location ??
      _stealth.cache?.location;

  List<Location> get _stealthLocations {
    final current = _currentStealthLocation;
    return [
      ...locations.where(_supportsStealth),
      if (current != null &&
          !locations.any((item) => item.id == current.id) &&
          _supportsStealth(current))
        current,
    ];
  }

  void _restoreStealthSelection() {
    if (_stealth.cache case final cache? when selectedLocation == null) {
      if ((_unavailableLocationId == null ||
              _unavailableLocationId == cache.location.id) &&
          _offlineActivation(cache.location) != null) {
        selectedLocation = cache.location;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
      }
    }
    if (protocolPreference != VpnProtocolPreference.stealth ||
        selectedLocation != null ||
        !stealthAvailable) {
      return;
    }
    final wanted = _unavailableLocationId;
    final candidates = _stealthLocations;
    selectedLocation = wanted == null
        ? preferredLocation(candidates)
        : candidates.where((item) => item.id == wanted).firstOrNull;
    if (selectedLocation != null) {
      _locationSelectionUnavailable = false;
      _unavailableLocationId = null;
    }
  }

  Future<void> _loadStealthCache() async {
    if (!_supportsPreparedProfiles || currentDeviceId == null) return;
    final epoch = _session.epoch;
    final cache = await _safe(_store.stealthCache());
    if (_disposed || epoch != _session.epoch || cache == null) return;
    if (cache.configuration.deviceId != currentDeviceId) {
      _forgetStealthActivation();
      return;
    }
    _stealth.cache = cache;
    if (cache.amneziaRemoved) _profiles.removedAt = cache.location.id;
    if (cache.amneziaWg != null) {
      _amneziaWgProfile = (
        deviceId: cache.configuration.deviceId,
        present: true,
      );
    }
    // It says nothing of the tunnel of another account.
    if (activeProtocol == VpnProtocol.stealth && !runtimeOwnedByAnotherUser) {
      _knownTunnelLocationIds[VpnProtocol.stealth] = cache.location.id;
      tunnelLocationId = cache.location.id;
    }
    _restoreStealthSelection();
    _scheduleStealthRefresh();
  }

  // Serialise invalidation with writes. A late refresh from a previous
  // account or node cannot recreate its grant after logout or migration.
  Future<void> _storeStealthActivation(StealthCache? cache) {
    _stealth.cache = cache;
    _profiles.signal();
    final write = _stealth.writes.then((_) async {
      if (cache == null) {
        await _store.clearStealthCache();
      } else if (identical(_stealth.cache, cache)) {
        await _store.saveStealthCache(cache);
      }
    });
    _stealth.writes = write.catchError((_) {});
    return write;
  }

  void _forgetStealthActivation() =>
      unawaited(_safe<void>(_eraseStealthActivation()));

  /// The saved record can exist without having been read, for instance while
  /// its engine is missing: it is deleted in every case.
  Future<void> _eraseStealthActivation() {
    _stealth.timer?.cancel();
    _stealth.unavailableLocation = null;
    _stealth.nextAutomaticRefresh = null;
    return _storeStealthActivation(null);
  }

  void _resetStealthAccount() {
    _amneziaWgProfile = null;
    _profiles.removedAt = null;
    _profiles.uncertainAmnezia = null;
    _profiles.preparing = null;
    _forgetStealthActivation();
    _stealth
      ..availability = null
      ..reading = null
      ..unsupported = false
      ..engineRejected = false
      ..retryAfter = null
      ..refusal = null
      ..missingWireGuard = null
      ..rejectedDevice = null;
  }

  /// A command that needs the answer waits for it, unless it is cancelled.
  Future<void> _readStealthFor(int? operationId) => _waitWhile(
    () => _acceptConnectionOperation(operationId),
    refreshStealth(),
  );

  /// What only the API can tell before a Stealth connection: whether Stealth
  /// is available, when its last answer would refuse it, whether the account
  /// still has a device refused before, and the WireGuard profile it relies on,
  /// when that one is missing.
  Future<void> _askForStealth(int? operationId) async {
    if (_stealthOfferRefuses(_requestedLocation)) {
      await _readStealthFor(operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    await _checkRejectedDevice(operationId);
    if (!_acceptConnectionOperation(operationId)) return;
    await _restoreWireGuardProfile(operationId);
  }

  /// The refusal of this device can mean that the account no longer has it.
  /// Only the device list tells: a removed PC is then forgotten. For one that
  /// is still listed, the refusal may be over: its entries are asked for again.
  Future<void> _checkRejectedDevice(int? operationId) async {
    if (!_stealthRejected) return;
    await _readFor(operationId, refreshDevices());
    if (_acceptConnectionOperation(operationId) &&
        devicesReachable &&
        _stealthRejected &&
        _mayAskStealthAgain) {
      _stealth.rejectedDevice = null;
    }
  }

  Future<void> refreshStealth() {
    final userId = profile?.userId;
    if (userId == null ||
        _disposed ||
        _session.isSigningOut ||
        _stealth.version == null) {
      return Future.value();
    }
    final pending = _stealth.reading;
    if (pending != null) return pending;
    final epoch = _session.epoch;
    final read = _readStealthAvailability(epoch, userId).whenComplete(() {
      if (_isCurrentSession(epoch, userId)) _stealth.reading = null;
    });
    return _stealth.reading = read;
  }

  Future<void> _readStealthAvailability(int epoch, String userId) async {
    bool current() => _isCurrentSession(epoch, userId);
    try {
      final token = await _accessToken();
      if (!current() || token == null) return;
      final available = await _api.getStealth(token);
      if (!current()) return;
      _stealth
        ..answers += 1
        ..availability = available
        ..unsupported = false
        ..unavailableLocation = null;
    } on ApiException catch (error) {
      if (!current() || _hasLocalApiCause(error)) return;
      if (error.isUnauthorized) {
        await _expireLocalSession();
        return;
      }
      if (error.apiStatus != HttpStatus.notFound &&
          error.errorCode != 'account_login_required') {
        return;
      }
      _stealth.unsupported = true;
    } catch (_) {
      // A temporary failure changes neither admission nor a valid grant.
      return;
    }
    if (current()) {
      _restoreStealthSelection();
      _scheduleStealthRefresh();
      _notify();
    }
  }

  /// A regular registration also yields the activation a later switch to
  /// Stealth needs. Reuse an existing grant only for an identical binding.
  Future<StealthCache> _rememberActivation(
    String publicKey,
    DeviceConfiguration configuration, {
    Location? target,
  }) async {
    final location = target ?? _requestedLocation!;
    // The device has left the server its AmneziaWG profile was given back
    // on: preparation may attach one again, here or back there.
    if (_profiles.removedAt != location.id) _profiles.removedAt = null;
    final previous = _boundActivation(location);
    final same =
        previous != null &&
        previous.publicKey == publicKey &&
        previous.configuration.endpoint == configuration.endpoint &&
        previous.configuration.serverPublicKey ==
            configuration.serverPublicKey &&
        previous.configuration.address == configuration.address;
    final cache = StealthCache(
      accountId: profile!.userId,
      publicKey: publicKey,
      location: location,
      configuration: configuration,
      amneziaWg: previous?.amneziaWg,
      amneziaPublicKey: previous?.amneziaPublicKey,
      amneziaRemoved: _profiles.removedAt == location.id,
      grant: same ? previous.grant : null,
      suppressEarlyRefresh: same && previous.suppressEarlyRefresh,
    );
    _stealth.timer?.cancel();
    _stealth.unavailableLocation = null;
    _stealth.missingWireGuard = null;
    await _safe<void>(_storeStealthActivation(cache));
    _scheduleStealthRefresh();
    return cache;
  }

  /// The API said that the WireGuard profile Stealth relies on is missing:
  /// attach it again before asking for entries. Null when nothing changed.
  Future<StealthCache?> _restoreWireGuardProfile(int? operationId) async {
    final cache = _boundActivation(_stealth.cache?.location);
    if (cache == null || !_stealthLacksWireGuard || !_mayAskStealthAgain) {
      return null;
    }
    final epoch = _session.epoch;
    bool current() =>
        _isCurrentSession(epoch, cache.accountId) &&
        _acceptConnectionOperation(operationId) &&
        identical(_boundActivation(cache.location), cache);
    _stealth.profileRefusal = null;
    try {
      final token = await _readWhile(current, _accessToken());
      if (!current() || token == null) return null;
      final configuration = await _api.attachWireGuardProfile(
        token: token,
        deviceId: cache.configuration.deviceId,
        publicKey: cache.publicKey,
      );
      if (!current() ||
          configuration.deviceId != cache.configuration.deviceId) {
        return null;
      }
      return await _rememberActivation(
        cache.publicKey,
        configuration,
        target: cache.location,
      );
    } on ApiException catch (error) {
      if (current() && _sessionRefused(error)) {
        await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      } else if (current()) {
        _stealth.profileRefusal = error;
        // The account may no longer hold this device: its list says so, and
        // drops the stale binding.
        if (error.apiStatus == HttpStatus.notFound &&
            !_hasLocalApiCause(error)) {
          await _readFor(operationId, refreshDevices());
        }
      }
    } catch (error) {
      // Stealth stays out of reach; the other protocols do not need this.
      if (current()) _stealth.profileRefusal = error;
    }
    return null;
  }

  /// [cache] as it is stored now, null once its tunnel or its entries are
  /// replaced. A device list read meanwhile may only have brought another
  /// AmneziaWG profile.
  StealthCache? _storedCopy(StealthCache cache) {
    final stored = _stealthActivation(cache.location);
    return stored != null &&
            identical(stored.grant, cache.grant) &&
            stored.publicKey == cache.publicKey &&
            _sameTunnel(stored.configuration, cache.configuration)
        ? stored
        : null;
  }

  bool _currentActivation(StealthCache cache) =>
      !_disposed &&
      _storedCopy(cache) != null &&
      !_session.isSigningOut &&
      !isLocationMigrationActive;

  bool _refusesStealthDevice(ApiException error) =>
      error.apiStatus == HttpStatus.notFound ||
      error.errorCode == 'device_not_wireguard' ||
      error.apiStatus == HttpStatus.badRequest;

  /// Notes what this answer to a request of entries for [cache] says of
  /// Stealth. False when it only says that the request failed.
  bool _noteStealthRefusal(ApiException error, StealthCache cache) {
    final deviceId = cache.configuration.deviceId;
    if (error.errorCode == 'device_not_wireguard') {
      _stealth
        ..missingWireGuard = deviceId
        ..profileRefusal = null
        ..refusal = _newStealthRefusal();
    } else if (_refusesStealthDevice(error)) {
      _stealth
        ..rejectedDevice = deviceId
        ..refusal = _newStealthRefusal();
    } else if (error.errorCode == 'stealth_engine_outdated') {
      _stealth.engineRejected = true;
    } else if (error.errorCode == 'stealth_unavailable') {
      _stealth
        ..unavailableLocation = cache.location.id
        ..refusal = _newStealthRefusal();
    } else if (error.errorCode == 'account_login_required') {
      _stealth.unsupported = true;
    } else {
      if (error.apiStatus == HttpStatus.tooManyRequests) {
        _stealth.retryAfter = TimedPause(
          Duration(seconds: max(1, error.retryAfterSeconds ?? 60)),
          _elapsed,
        );
      }
      return false;
    }
    return true;
  }

  Future<StealthCache?> _issueStealth(
    StealthCache cache,
    String token, {
    bool afterFailure = false,
  }) async {
    if (!_currentActivation(cache) || !_canRequestStealth) return null;
    final pause = _stealth.retryAfter;
    if (pause != null && pause.isActive) {
      throw ApiException(
        statusCode: HttpStatus.tooManyRequests,
        errorCode: 'rate_limited',
        retryAfterSeconds: pause.remainingSeconds,
      );
    }
    final epoch = _session.epoch;
    bool current() =>
        _isCurrentSession(epoch, cache.accountId) &&
        _currentActivation(cache) &&
        _canRequestStealth;
    final deviceId = cache.configuration.deviceId;
    late final StealthGrant grant;
    try {
      grant = await _api.requestStealth(
        token,
        deviceId: deviceId,
        engineVersion: _stealth.version!,
      );
    } on ApiException catch (error) {
      if (!current()) return null;
      if (_hasLocalApiCause(error)) rethrow;
      // Read first: a device noted as refused no longer has any stored copy.
      final stored = _storedCopy(cache) ?? cache;
      if (!_noteStealthRefusal(error, cache)) rethrow;
      if (_refusesStealthDevice(error) && stored.grant != null) {
        await _safe<void>(_storeStealthActivation(stored.withGrant(null)));
        if (!_isCurrentSession(epoch, cache.accountId)) return null;
      }
      _scheduleStealthRefresh();
      _notify();
      return null;
    } catch (_) {
      if (!current()) return null;
      rethrow;
    }

    if (!current() ||
        grant.deviceId != deviceId ||
        !grant.validUntil.isAfter(_now())) {
      return null;
    }
    final unchanged =
        afterFailure && cache.grant?.sameCredentials(grant) == true;
    final replacement = (_storedCopy(cache) ?? cache).withGrant(
      grant,
      suppressEarlyRefresh: unchanged,
    );
    _stealth
      ..unavailableLocation = null
      ..sameEntries = unchanged ? _newStealthRefusal() : null;
    // A successful reply may itself be overdue. Keep a floor across
    // rescheduling (including the end of the connection attempt).
    _stealth.nextAutomaticRefresh = grant.refreshAfter.isAfter(_now())
        ? null
        : TimedPause(_minimumStealthRefreshPause, _elapsed);
    await _safe<void>(_storeStealthActivation(replacement));
    if (!_currentActivation(replacement)) return null;
    _scheduleStealthRefresh();
    return unchanged ? null : replacement;
  }

  void _scheduleStealthRefresh({bool retry = false}) {
    _stealth.timer?.cancel();
    final cache = _stealth.cache;
    if (cache == null || !_currentActivation(cache)) return;
    if (_stealthLacksWireGuard &&
        _stealthAdmitted &&
        activeProtocol != null &&
        vpnStatus == VpnStatus.connected) {
      // That refusal took the entries away. Get others while a tunnel can
      // still reach the API.
      _stealth.timer = Timer(
        _stealthRefusalPause,
        () => _stealthRefusalPause > Duration.zero
            ? _scheduleStealthRefresh()
            : _scheduleProfilePreparation(),
      );
      return;
    }
    final grant = cache.grant;
    if (grant == null) return;
    final now = _now();
    if (!grant.validUntil.isAfter(now)) return;
    final at = _mayRefreshStealth
        ? _nextStealthRefresh(cache.location, grant, now, retry: retry)
        : grant.validUntil;
    _stealth.timer = Timer(
      at.difference(now),
      () => _refreshStealthEntries(cache, grant),
    );
  }

  bool get _mayRefreshStealth =>
      _canRequestStealth &&
      activeProtocol != null &&
      vpnStatus == VpnStatus.connected;

  /// When to ask for other entries than those of [grant], or its end if that
  /// comes first. A [retry] already due also starts a new minimum pause.
  DateTime _nextStealthRefresh(
    Location location,
    StealthGrant grant,
    DateTime now, {
    required bool retry,
  }) {
    var at = grant.refreshAfter;
    for (final pause in [
      _stealth.retryAfter,
      _stealth.nextAutomaticRefresh,
      if (_stealthRefusedAt(location)) _stealth.refusal,
    ]) {
      if (pause == null || !pause.isActive) continue;
      final floor = now.add(pause.remaining);
      if (floor.isAfter(at)) at = floor;
    }
    if (retry && !at.isAfter(now)) {
      at = now.add(_minimumStealthRefreshPause);
      _stealth.nextAutomaticRefresh = TimedPause(
        _minimumStealthRefreshPause,
        _elapsed,
      );
    }
    return at.isAfter(grant.validUntil) ? grant.validUntil : at;
  }

  Future<void> _refreshStealthEntries(
    StealthCache cache,
    StealthGrant grant,
  ) async {
    if (!_currentActivation(cache)) return;
    _notify();
    if (!_mayRefreshStealth) return;
    if (_stealthRefusedAt(cache.location)) {
      _scheduleStealthRefresh();
      return;
    }
    try {
      final current = _now();
      if (isConnectionBusy ||
          !current.isBefore(grant.validUntil) ||
          current.isBefore(grant.refreshAfter)) {
        return;
      }
      final token = await _accessToken();
      if (token != null &&
          !isConnectionBusy &&
          vpnStatus == VpnStatus.connected) {
        await _issueStealth(cache, token);
      }
    } on ApiException catch (error) {
      if (_currentActivation(cache) && _sessionRefused(error)) {
        await _expireLocalSession();
      }
    } catch (_) {
      // Keep the last working activation until its own expiry.
    } finally {
      if (_currentActivation(cache)) _scheduleStealthRefresh(retry: true);
    }
  }

  /// The entries stored, while a connection used [activation], by the answer to
  /// an earlier request: one made before a stop, or a renewal. The answer to
  /// the connection's own request no longer applies to the replaced activation.
  /// Entries already [tried] are not worth another attempt for new dates only.
  StealthCache? _renewedMeanwhile(
    StealthCache activation, {
    bool tried = true,
  }) {
    final cache = _validStealthCache(activation.location);
    return cache == null ||
            identical(cache, activation) ||
            (tried && activation.grant?.sameCredentials(cache.grant!) == true)
        ? null
        : cache;
  }

  Future<bool> _tryStealth(StealthCache cache, int? operationId) async {
    final grant = cache.grant!;
    for (final attempt in grant.attempts) {
      if (!_acceptConnectionOperation(operationId) ||
          !_currentActivation(cache) ||
          !grant.validUntil.isAfter(_now())) {
        return false;
      }
      if (ipv4OnlyEnabled && (attempt['address'] as String).contains(':')) {
        continue;
      }
      _rememberTunnelIpv6(
        VpnProtocol.stealth,
        cache.configuration.supportsIpv6,
      );
      try {
        await _watchHandshake(
          _wireguard.connectStealth(
            cache.configuration,
            accountId: cache.accountId,
            clientPublicKey: cache.publicKey,
            attempt: attempt,
          ),
        );
      } on PlatformException catch (error) {
        if (error.code == 'tunnel_handshake_timeout' ||
            error.code == 'stealth_transport_failed') {
          _stealth.entryFailure = error;
          continue;
        }
        rethrow;
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      if (_markNativeConnected(VpnProtocol.stealth, operationId: operationId)) {
        realDeviceLocation = cache.location;
        _noteUnroutedSplitTunnelRanges(VpnProtocol.stealth);
      }
      return true;
    }
    return false;
  }

  /// The final failure of a connection, as the direct protocols trace it: the
  /// same line also feeds the automatic report. An entry that another one
  /// replaced is never an incident.
  void _traceStealthFailure(Object? error) {
    if (error == null) return;
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: error,
      ),
    );
  }

  /// An API that cannot answer for now, something that answers in its place, or
  /// a local cause: none says that the account refuses Stealth or this device.
  bool _temporaryApiFailure(ApiException error) {
    if (_hasLocalApiCause(error) || error.isForeign) return true;
    final status = error.statusCode;
    return status == HttpStatus.requestTimeout ||
        status == HttpStatus.tooManyRequests ||
        status >= HttpStatus.internalServerError;
  }

  /// The entries to try once all those of [replay] failed: some stored
  /// meanwhile, or others that the service gives now.
  Future<StealthCache?> _otherEntriesThan(
    StealthCache replay,
    int? operationId,
  ) async {
    bool current() => _acceptConnectionOperation(operationId);
    if (_stealth.availability?.available != true) {
      // Stealth may be offered again since it was last read.
      await _readStealthFor(operationId);
      if (!current()) return null;
    }
    final stored = _renewedMeanwhile(replay);
    if (stored != null ||
        !_currentActivation(replay) ||
        !_canRequestStealth ||
        !_mayAskForOtherEntries(replay)) {
      return stored;
    }
    final token = await _readWhile(current, _accessToken());
    if (!current() || token == null) return null;
    return await _readWhile<StealthCache?>(
          current,
          _issueStealth(replay, token, afterFailure: true),
        ) ??
        _renewedMeanwhile(replay);
  }

  /// No entry carried the tunnel. [answers]: how many had been received about
  /// Stealth when the connection began.
  void _settleFailedEntries(
    Location location,
    int? operationId, {
    required int answers,
  }) {
    _traceStealthFailure(
      _stealth.entryFailure ??
          PlatformException(code: 'stealth_transport_failed'),
    );
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    // The saved entries failed because Stealth is closed: this command
    // has just learnt it.
    final closed =
        _stealthRefusedAt(location) ||
        _stealth.answers != answers &&
            _stealth.availability?.available == false;
    errorMessage = closed || !stealthAvailable
        ? _stealthUnavailableMessage
        : _stealthFailureMessage;
  }

  Future<void> _settleStealthEngineFailure(
    PlatformException error,
    int? operationId,
  ) async {
    if (error.code == 'key_unavailable') {
      _forgetStealthActivation();
      deviceEnrollmentIssue = AppController._localIdentityUnavailableIssue;
    }
    if (error.code == 'broker_response_timeout' &&
        await _recoverNativeConnection(
          VpnProtocol.stealth,
          operationId: operationId,
        )) {
      return;
    }
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    _recordNativeConnectionFailure(operationId, error.code);
    _traceStealthFailure(error);
    errorMessage = _wireGuardPlatformErrorMessage(error.code, error.details);
  }

  /// False only with [deferFailure], when no entry is available, none
  /// carried the tunnel or the API could not issue any for now: the state is
  /// then left untouched and the caller owns the next step and the final
  /// error. An engine that does not start is thrown to that caller for the
  /// same reason. Every other outcome, success included, is settled here.
  Future<bool> _connectStealth(
    StealthCache activation,
    String token, {
    int? operationId,
    bool deferFailure = false,
  }) async {
    bool current() => _acceptConnectionOperation(operationId);
    if (!current()) return true;
    _stealth.timer?.cancel();
    _stealth.entryFailure = null;
    _forgetTunnelLocation(VpnProtocol.stealth);
    final replay = _validStealthCache(activation.location);
    final answers = _stealth.answers;
    try {
      // An access enrolls nothing: one that comes after a stop is kept for the
      // next connection.
      final first =
          replay ??
          await _readWhile<StealthCache?>(
            current,
            _issueStealth(activation, token),
          ) ??
          _renewedMeanwhile(activation, tried: false);
      if (!current()) return true;
      if (first == null) {
        if (deferFailure) return false;
        if (await _renewUnansweredActivation(activation, operationId)) {
          return true;
        }
        await _settleUnavailableStealth(operationId);
        return true;
      }
      if (!_transitionConnection(operationId, VpnStatus.connecting)) {
        return true;
      }
      _notify();
      if (await _tryStealth(first, operationId) || !current()) return true;
      if (replay != null) {
        // Only a verified account can be given other entries.
        if (await _verifyAccountAfterFailure(operationId)) return true;
        if (!current()) return true;
        final next = await _otherEntriesThan(replay, operationId);
        if (!current()) return true;
        if (next != null && await _tryStealth(next, operationId)) return true;
      }
      if (!current()) return true;
      if (deferFailure) return false;
      if (await _renewUnansweredActivation(activation, operationId)) {
        return true;
      }
      _settleFailedEntries(activation.location, operationId, answers: answers);
    } on ApiException catch (error) {
      if (!current()) return true;
      if (deferFailure && _temporaryApiFailure(error)) return false;
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: false,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      if (!current()) return true;
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return true;
      }
      if (deferFailure &&
          AutomaticFlow._unavailableEngineCodes.contains(error.code)) {
        rethrow;
      }
      await _settleStealthEngineFailure(error, operationId);
    } catch (error) {
      // Native failures are handled above: this one is an unreachable API.
      if (deferFailure && current()) return false;
      if (_transitionConnection(operationId, VpnStatus.error)) {
        _traceStealthFailure(error);
        errorMessage = _stealthConnectionFailedMessage;
      }
    } finally {
      if (current()) _scheduleStealthRefresh();
    }
    return true;
  }
}
