// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

const _automaticConnectionFailedMessage =
    'Aucun des protocoles essayés n’a pu se connecter. Réessayez, ou changez de serveur ou de réseau.';

/// Whether both describe the same tunnel. The attestation of the server is
/// left out: a newer one does not make it another tunnel.
bool _sameTunnel(DeviceConfiguration first, DeviceConfiguration second) =>
    first.deviceId == second.deviceId &&
    first.endpoint == second.endpoint &&
    first.serverPublicKey == second.serverPublicKey &&
    listEquals(first.effectiveAddresses, second.effectiveAddresses) &&
    listEquals(first.dns, second.dns) &&
    listEquals(first.allowedIps, second.allowedIps);

class _PreparationState {
  Future<void>? preparing;
  String? removedAt;
  // The device whose AmneziaWG pair was already renewed without success.
  String? renewedFor;
  // The account whose device on this PC was removed. Only a connection
  // the user asks for enrolls it again.
  String? removedDeviceFor;
  // The VPN was lost by that removal, not stopped by the user.
  bool removalEndedVpn = false;
  // The command that already read its saved activation, or an unknown
  // device, again: once per command is enough.
  int? recoveredBy;
  // The command that already verified the saved session, or tried to.
  int? verifiedBy;
  // The command that must start over with what that reading returned.
  int? startOverFor;
  // The command whose message already covers every protocol it tried.
  int? exhaustedBy;
  // The device whose saved WireGuard configuration got no answer, until the
  // API has been asked about it.
  String? unansweredDevice;
  // The device whose AmneziaWG profile was asked to be removed without a
  // confirmed answer: the saved copy may describe a profile that is gone.
  String? uncertainAmnezia;

  Completer<void>? _changed;

  /// Completes at the next [signal].
  Future<void> get changed => (_changed ??= Completer<void>()).future;

  /// An activation was stored or a command was cancelled: whatever waits on
  /// the preparation checks again whether it still has to.
  void signal() {
    final completed = _changed;
    _changed = null;
    completed?.complete();
  }
}

extension AutomaticFlow on AppController {
  bool get _supportsPreparedProfiles =>
      _stealth.version != null ||
      (_amneziaWgRuntimeAvailable &&
          protocolPreference == VpnProtocolPreference.automatic);

  bool get _needsProfilePreparation {
    if (profile == null || !_supportsPreparedProfiles) return false;
    final location = _currentStealthLocation;
    final cache = _boundActivation(location);
    if (cache == null || location == null) return true;
    if (_profiles.unansweredDevice == cache.configuration.deviceId) return true;
    if (_stealthAdmitted &&
        _stealthLacksWireGuard &&
        _stealthRefusalPause == Duration.zero) {
      return true;
    }
    return (_validStealthCache(location) == null &&
            _canRequestStealth &&
            !_stealthRefusedAt(location)) ||
        (cache.amneziaWg == null &&
            _amneziaWgRuntimeAvailable &&
            _profiles.removedAt != location.id &&
            location.supportedProtocols.contains(VpnProtocol.amneziaWg));
  }

  StealthCache? _offlineActivation(Location? location, {VpnProtocol? forced}) {
    final cache = _boundActivation(location);
    if (cache == null) return null;
    final protocol =
        forced ??
        (protocolPreference == VpnProtocolPreference.automatic
            ? VpnProtocol.wireGuard
            : vpnProtocol);
    return switch (protocol) {
      VpnProtocol.wireGuard => cache,
      VpnProtocol.amneziaWg =>
        cache.amneziaWg != null &&
                !splitTunnel.enabled &&
                _amneziaWgRuntimeAvailable
            ? cache
            : null,
      VpnProtocol.stealth => _validStealthCache(location),
      VpnProtocol.openVpn => null,
    };
  }

  List<Location> get _locationsWithActivation {
    final location = _stealth.cache?.location;
    if (location == null ||
        _offlineActivation(location) == null ||
        locations.any((item) => item.id == location.id)) {
      return locations;
    }
    return [...locations, location];
  }

  void _forgetPreparedAmnezia({bool removed = false}) {
    final cache = _stealth.cache;
    if (removed) _profiles.removedAt = _currentStealthLocation?.id;
    if (cache != null) {
      unawaited(
        _safe<void>(
          _storeStealthActivation(
            cache.withAmnezia(null, null, removed: removed),
          ),
        ),
      );
      _scheduleStealthRefresh();
    }
  }

  void _scheduleProfilePreparation() {
    if (_supportsPreparedProfiles && !_disposed) {
      unawaited(prepareConnectionProfiles());
    }
  }

  /// Preparation never changes a device's node. Enrollment and both
  /// attachments share one serial operation with the foreground command.
  Future<void> prepareConnectionProfiles() {
    final running = _profiles.preparing;
    if (running != null) return running;
    final userId = profile?.userId;
    if (!_supportsPreparedProfiles ||
        userId == null ||
        _disposed ||
        _session.isSigningOut ||
        runtimeOwnedByAnotherUser ||
        _runtimeVerificationPending ||
        _disconnectUnconfirmed ||
        isLocationMigrationActive ||
        _isRevokingCurrentDevice ||
        _isInstallingUpdate ||
        (requiresExplicitDisconnect && vpnStatus != VpnStatus.connected) ||
        (_connectionCommand != null && vpnStatus != VpnStatus.connected)) {
      return Future.value();
    }
    final epoch = _session.epoch;
    late final Future<void> task;
    task = _prepareProfiles(epoch, userId).whenComplete(() {
      if (identical(task, _profiles.preparing)) _profiles.preparing = null;
      if (_isCurrentSession(epoch, userId)) _notify();
    });
    return _profiles.preparing = task;
  }

  /// Waits for the running preparation, no longer than [ready] requires. A
  /// cancelled command leaves at once; the preparation goes on without it.
  Future<void> _joinPreparation(
    int? operationId, {
    bool Function()? ready,
  }) async {
    final preparing = _profiles.preparing;
    if (preparing == null) return;
    await _waitWhile(
      () => _acceptConnectionOperation(operationId) && ready?.call() != true,
      preparing,
    );
  }

  /// Waits for [work] while [current] holds; [work] itself goes on.
  Future<void> _waitWhile(bool Function() current, Future<void> work) async {
    var running = true;
    unawaited(
      work.whenComplete(() {
        running = false;
        _profiles.signal();
      }),
    );
    while (running && current()) {
      await _profiles.changed;
    }
  }

  /// The answer to [read], which changes nothing on the server, or null once
  /// [current] no longer holds: a stop never waits for it, and what comes
  /// later is left aside. A request that enrolls, moves or removes a device is
  /// always waited for instead.
  Future<T?> _readWhile<T>(bool Function() current, Future<T> read) async {
    T? answer;
    (Object, StackTrace)? failure;
    await _waitWhile(
      current,
      read.then<void>(
        (value) => answer = value,
        onError: (Object error, StackTrace stack) => failure = (error, stack),
      ),
    );
    if (!current()) return null;
    if (failure case (final error, final stack)?) {
      Error.throwWithStackTrace(error, stack);
    }
    return answer;
  }

  /// [read] as the command [operationId] waits for it. Outside any command,
  /// nothing cuts the wait short.
  Future<T?> _readFor<T>(int? operationId, Future<T> read) => _readWhile(
    () => operationId == null || _acceptConnectionOperation(operationId),
    read,
  );

  /// A delay the server asked for, cut short once [current] no longer holds.
  Future<void> _pauseWhile(bool Function() current, Duration delay) async {
    var elapsed = false;
    final timer = Timer(delay, () {
      elapsed = true;
      _profiles.signal();
    });
    while (!elapsed && current()) {
      await _profiles.changed;
    }
    timer.cancel();
  }

  Future<void> _prepareProfiles(int epoch, String userId) async {
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        !_isRevokingCurrentDevice &&
        !isLocationMigrationActive &&
        !_isInstallingUpdate &&
        !runtimeOwnedByAnotherUser;
    try {
      if (!current()) return;
      if (currentDeviceId == null) {
        // An expired session forgets the device, not the server change still
        // running for it. Enrolled on the former server, this PC would go back
        // there while the change is followed.
        final moving = await _safe(_store.locationMigration());
        if (!current()) return;
        if (moving != null &&
            moving.userId == userId &&
            devices.any((device) => device.deviceId == moving.deviceId)) {
          if (!_migration.hasScheduledPoll) _scheduleLocationMigrationPoll(2);
          return;
        }
      }
      final device = currentDeviceId;
      final existing = _currentStealthLocation;
      // Do not guess the location of a previously enrolled device.
      final target = device == null ? selectedLocation : existing;
      if (target == null || !devicesReachable) return;
      final location =
          locations.where((node) => node.id == target.id).firstOrNull ?? target;
      if (!location.supportedProtocols.contains(VpnProtocol.wireGuard)) return;
      final token = await _accessToken();
      if (!current() || token == null || currentDeviceId != device) return;
      var cache = _boundActivation(location);
      if (cache == null ||
          (device != null &&
              (_profiles.unansweredDevice == device ||
                  _stealth.missingWireGuard == device))) {
        cache = await _prepareActivation(
          token,
          userId: userId,
          device: device,
          location: location,
          current: current,
        );
        if (cache == null) return;
      }
      if (!current()) return;
      final reading = _stealth.reading;
      if (reading != null) await reading;
      await _prepareAlternatives(cache, token, location, current);
    } on ApiException catch (error) {
      if (current() && _sessionRefused(error)) {
        await _expireLocalSession();
      }
    } catch (_) {
      // The next explicit connection can report an enrollment or local
      // storage failure. Never discard an unrelated, working configuration.
    }
  }

  /// Enrolls this PC, or asks again for the activation of the [device] it
  /// already is. Null when nothing was prepared.
  Future<StealthCache?> _prepareActivation(
    String token, {
    required String userId,
    required String? device,
    required Location location,
    required bool Function() current,
  }) async {
    final key = await _wireguard.getOrCreatePublicKey(accountId: userId);
    if (!current() || currentDeviceId != device) return null;
    final DeviceConfiguration activation;
    if (device == null) {
      if (selectedLocation?.id != location.id ||
          !apiReachable ||
          _profiles.removedDeviceFor == userId ||
          devices.length >= deviceLimit) {
        return null;
      }
      final registered = await _registerNewActivation(
        token,
        key,
        location,
        current,
      );
      if (registered == null) return null;
      activation = registered.configuration;
    } else {
      try {
        activation = await _api.attachWireGuardProfile(
          token: token,
          deviceId: device,
          publicKey: key,
        );
      } on ApiException catch (error) {
        // Only an answer closes the question. After a cut or an API
        // that is unavailable for now, the next preparation asks again.
        if (error.observedHttpStatus != null && !_temporaryApiFailure(error)) {
          _profiles.unansweredDevice = null;
        }
        rethrow;
      }
      if (activation.deviceId != device) return null;
    }
    if (!current() || currentDeviceId != device) return null;
    currentDeviceId = activation.deviceId;
    realDeviceLocation = location;
    await _store.saveCurrentDeviceId(activation.deviceId);
    if (!current() || currentDeviceId != activation.deviceId) return null;
    _profiles.unansweredDevice = null;
    return _rememberActivation(key, activation, target: location);
  }

  Future<void> _prepareAlternatives(
    StealthCache activation,
    String token,
    Location location,
    bool Function() current,
  ) async {
    bool bound() =>
        current() && identical(_boundActivation(location), activation);
    if (!bound()) return;
    if (_canRequestStealth &&
        _validStealthCache(location) == null &&
        !_stealthRefusedAt(location)) {
      try {
        await _issueStealth(activation, token);
      } on ApiException catch (error) {
        if (error.isUnauthorized) rethrow;
      } catch (_) {
        // A missing grant must not prevent the independent AWG attachment.
      }
    }
    final cache = _boundActivation(location);
    if (!current() ||
        cache == null ||
        cache.configuration.deviceId != activation.configuration.deviceId ||
        cache.publicKey != activation.publicKey ||
        !_amneziaWgRuntimeAvailable ||
        _profiles.removedAt == location.id ||
        !location.supportedProtocols.contains(VpnProtocol.amneziaWg) ||
        (cache.amneziaWg != null &&
            (!location.amneziaWgDualStack || cache.amneziaWg!.dualStack))) {
      return;
    }
    bool sameDevice() =>
        current() &&
        _profiles.removedAt != location.id &&
        identical(_boundActivation(location), cache);
    final ready = await _prepareAmneziaForDevice(
      token: token,
      userId: cache.accountId,
      deviceId: cache.configuration.deviceId,
      location: location,
      current: sameDevice,
    );
    if (!sameDevice() || ready == null) return;
    await _storeStealthActivation(
      cache.withAmnezia(ready.configuration, ready.publicKey),
    );
    _scheduleStealthRefresh();
  }

  static const _unansweredCodes = {
    'tunnel_handshake_timeout',
    'endpoint_resolution_failed',
  };

  // The engine of this protocol did not start on this PC. Each protocol has
  // its own: an adapter or a file missing for one says nothing of the others.
  static const _unavailableEngineCodes = {
    'tunnel_failure',
    'runtime_unavailable',
  };

  /// No server answered a saved activation. The subscription may have ended,
  /// the server may have changed, or the account may no longer hold this
  /// device: when the API answers, read them again, once per command. True
  /// when the account refuses access, which is then the reason shown, or when
  /// the saved copy was out of date; [_startDeviceConnection] then starts over
  /// with the current one. An unchanged configuration or an unreachable API
  /// leaves the failure as is.
  Future<bool> _renewUnansweredActivation(
    StealthCache used,
    int? operationId,
  ) async {
    if (operationId == null || _profiles.recoveredBy == operationId) {
      return false;
    }
    if (await _verifyAccountAfterFailure(operationId)) return true;
    if (!_acceptConnectionOperation(operationId)) return false;
    if (profile?.userId != used.accountId) return false;
    _profiles.recoveredBy = operationId;
    final epoch = _session.epoch;
    bool current() =>
        _isCurrentSession(epoch, used.accountId) &&
        _acceptConnectionOperation(operationId);
    var waiting = true;
    var refused = false;
    Future<bool> readAgain() async {
      // A saved activation starts without asking for access. The device can
      // still be listed when the subscription is over, so ask first.
      final token = await _readWhile(current, _accessToken());
      if (!waiting || !current()) return false;
      if (token != null &&
          !await _checkSubscriptionBeforeConnection(
            token,
            operationId: operationId,
            stillNeeded: () => waiting,
          )) {
        refused = waiting && current();
        return false;
      }
      if (!waiting || !current()) return false;
      return _savedActivationOutdated(used, current);
    }

    // The tunnel has already failed: an API that is as silent as the server
    // must not hold that answer back for its full request budget.
    final outdated = await _safe(
      readAgain().timeout(const Duration(seconds: 10)),
    );
    waiting = false;
    if (refused) return true;
    if (outdated != true || !current()) return false;
    _serviceCacheOutdated = true;
    _profiles.startOverFor = operationId;
    return true;
  }

  /// A saved activation starts before the account is known, and no server
  /// answered it: once per command, the saved session is verified at last,
  /// through the protection this attempt prepared if there is one. True when
  /// the regular start takes over, for a server change found on the way or a
  /// session that the server refused.
  Future<bool> _verifyAccountAfterFailure(int? operationId) async {
    if (operationId == null ||
        _profiles.verifiedBy == operationId ||
        profile != null ||
        !savedSessionVerificationPending) {
      return false;
    }
    _profiles.verifiedBy = operationId;
    // This attempt may have prepared the block itself: read that state for
    // the reasons that depend on it.
    await _networkProtectionOwner();
    if (!_acceptConnectionOperation(operationId) ||
        !_mayVerifyAccountToConnect) {
      return false;
    }
    await _safe(
      _loadAccountForConnection(operationId)
          .timeout(const Duration(seconds: 10)),
    );
    if (!_acceptConnectionOperation(operationId) ||
        (profile == null
            ? savedSessionVerificationPending
            : !isLocationMigrationActive)) {
      return false;
    }
    _profiles.startOverFor = operationId;
    return true;
  }

  /// The service resumed the last configuration it connected, and no server
  /// answered it either: the copy saved on this PC is read again likewise.
  /// Without any, the regular start asks for one. False leaves the failure of
  /// the service to the caller.
  Future<bool> _renewUnansweredResume(
    PlatformException failure,
    VpnProtocol protocol,
    int operationId, {
    required Location? requested,
  }) async {
    if (protocol.nativeOwner != VpnProtocol.wireGuard ||
        !AutomaticFlow._unansweredCodes.contains(failure.code)) {
      return false;
    }
    final location = _stealth.cache?.location;
    final target = requested ?? selectedLocation;
    final saved = target == null || target.id == location?.id
        ? _offlineActivation(location, forced: protocol)
        : null;
    if (saved != null) {
      // Nothing says that the service holds this very copy, which may have
      // been renewed since: the next attempts use it instead.
      _serviceCacheOutdated = true;
      if (!await _renewUnansweredActivation(saved, operationId)) return false;
      _connectionTargetLocation = location;
    } else {
      if (profile == null ||
          target == null ||
          // Found on this PC: another configuration would not repair it.
          tunnelStartCauseMessage(failure.details) != null) {
        return false;
      }
      _connectionTargetLocation = target;
      _profiles.startOverFor = operationId;
    }
    await _startOverIfAsked(
      operationId,
      identityWasReset: false,
      forcedProtocol:
          saved == null && protocolPreference == VpnProtocolPreference.automatic
          ? null
          : protocol,
    );
    return true;
  }

  Future<bool> _savedActivationOutdated(
    StealthCache used,
    bool Function() current,
  ) async {
    final automatic = protocolPreference == VpnProtocolPreference.automatic;
    final usedAmnezia =
        (automatic && !splitTunnel.enabled) ||
        vpnProtocol == VpnProtocol.amneziaWg;
    final usedWireGuard = automatic || vpnProtocol.usesWireGuardActivation;
    await _readWhile(current, refreshDevices());
    if (!current() || !devicesReachable) return false;
    // The account removed this PC: the regular start says so, or enrolls it
    // again when the user asked for this connection.
    if (currentDeviceId == null) return true;
    final cache = _boundActivation(used.location);
    // The device moved, or lost the profile this copy describes.
    if (cache == null) return true;
    final amneziaChanged =
        usedAmnezia && !identical(cache.amneziaWg, used.amneziaWg);
    if (!usedWireGuard) return amneziaChanged;
    final deviceId = used.configuration.deviceId;
    final token = await _readWhile(current, _accessToken());
    if (!current() || token == null) return amneziaChanged;
    final DeviceConfiguration configuration;
    try {
      configuration = await _api.attachWireGuardProfile(
        token: token,
        deviceId: deviceId,
        publicKey: used.publicKey,
      );
    } on ApiException catch (error) {
      if (!current()) return false;
      if (_sessionRefused(error)) {
        await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
        return false;
      }
      if (!const {
        HttpStatus.forbidden,
        HttpStatus.notFound,
        HttpStatus.conflict,
      }.contains(error.apiStatus)) {
        return amneziaChanged;
      }
      // The account refuses this activation. The regular enrollment names
      // the reason, and recovers from those it can.
      _forgetStealthActivation();
      return true;
    }
    if (!current() ||
        configuration.deviceId != deviceId ||
        _boundActivation(used.location) == null) {
      return false;
    }
    _profiles.unansweredDevice = null;
    if (_sameTunnel(configuration, used.configuration)) return amneziaChanged;
    await _rememberActivation(
      used.publicKey,
      configuration,
      target: used.location,
    );
    return true;
  }

  /// Each step receives the same immutable activation. A server that gives no
  /// answer or an engine that does not start advances to the next step.
  /// Cancellation, key and WFP failures stop the entire operation. The step
  /// remembered for this network is tried first; the remaining steps follow
  /// in their usual order.
  Future<void> _connectPrepared(
    StealthCache activation,
    String token, {
    required int? operationId,
    bool newlyEnrolled = false,
  }) async {
    final automatic = protocolPreference == VpnProtocolPreference.automatic;
    final location = _requestedLocation!;
    var cache = activation;
    bool current() {
      final stored = _boundActivation(location);
      return _acceptConnectionOperation(operationId) &&
          stored != null &&
          _sameTunnel(stored.configuration, cache.configuration);
    }

    // The background preparation or a reading of the devices can store the
    // activation again while this command runs. The same tunnel goes on. An
    // activation replaced or dropped meanwhile makes the command start over
    // with what is known now.
    bool proceed() {
      if (current()) return true;
      if (_acceptConnectionOperation(operationId)) {
        _profiles.startOverFor = operationId;
      }
      return false;
    }

    if (!proceed()) return;
    // The API has just returned this configuration: no need to ask again.
    if (newlyEnrolled) _profiles.recoveredBy = operationId;
    if (vpnProtocol == VpnProtocol.stealth && _stealthOfferRefuses(location)) {
      // A new identity is enrolled without asking about Stealth first.
      await _readStealthFor(operationId);
      if (!proceed()) return;
    }
    final refusal = _stealth.refusal;
    final retryStealth = automatic && _mayRetryStealth(location);
    // A WireGuard activation can start while background provisioning is
    // still waiting for the API. Join that work, or prepare what a new
    // device still lacks, only when an alternative is actually needed.
    final pending = _profiles.preparing;
    final candidates = <VpnProtocol>[
      if (automatic || vpnProtocol == VpnProtocol.wireGuard)
        VpnProtocol.wireGuard,
      if ((automatic || vpnProtocol == VpnProtocol.amneziaWg) &&
          _amneziaWgRuntimeAvailable &&
          (cache.amneziaWg != null ||
              ((pending != null || (automatic && profile != null)) &&
                  location.supportedProtocols.contains(
                    VpnProtocol.amneziaWg,
                  ))) &&
          !splitTunnel.enabled)
        VpnProtocol.amneziaWg,
      if ((automatic || vpnProtocol == VpnProtocol.stealth) &&
          (_supportsStealth(location) ||
              (automatic && (pending != null || retryStealth))))
        VpnProtocol.stealth,
    ];
    const order = [
      VpnProtocol.wireGuard,
      VpnProtocol.amneziaWg,
      VpnProtocol.stealth,
    ];
    if (automatic) {
      final hint = await _networkMemory.firstStep(location.id);
      if (!proceed()) return;
      // The remembered step only goes first. The others keep their order
      // behind it: a network that starts blocking the remembered protocol
      // must not lose direct WireGuard until the hint expires. Stealth just
      // refused by the API does not hold them back either.
      if (hint > 0 &&
          !(retryStealth && order[hint] == VpnProtocol.stealth) &&
          candidates.remove(order[hint])) {
        candidates.insert(0, order[hint]);
      }
    }

    final failures = <VpnProtocol, PlatformException>{};
    var stealthExhausted = false;
    var unprepared = newlyEnrolled;
    for (final step in candidates) {
      if (step != VpnProtocol.wireGuard && pending != null) {
        // Automatic waits for all of it, since it may also be reading again
        // the configuration that got no answer. A chosen protocol only waits
        // for its own profile.
        await _joinPreparation(
          operationId,
          ready: automatic
              ? null
              : () => _offlineActivation(location, forced: step) != null,
        );
      }
      if (!proceed()) return;
      cache = _boundActivation(location)!;
      if (step == VpnProtocol.amneziaWg &&
          cache.amneziaWg != null &&
          _profiles.uncertainAmnezia == cache.configuration.deviceId) {
        await _verifyAmneziaWgProfile(operationId);
        if (!_acceptConnectionOperation(operationId)) return;
        final verified = _boundActivation(location);
        if (verified == null || (verified.amneziaWg == null && !automatic)) {
          _profiles.startOverFor = operationId;
          return;
        }
        cache = verified;
      }
      if (step != VpnProtocol.wireGuard &&
          automatic &&
          profile != null &&
          (unprepared ||
              (step == VpnProtocol.amneziaWg &&
                  cache.amneziaWg == null &&
                  devicesReachable))) {
        // No profile was prepared ahead of this attempt, for instance on a
        // device just enrolled or enrolled under a manual choice. Attach it
        // now rather than give up on a network that only blocks direct
        // WireGuard.
        unprepared = false;
        try {
          await _prepareAlternatives(cache, token, location, current);
        } on ApiException catch (error) {
          if (current() && _sessionRefused(error)) {
            await _expireLocalSession();
            return;
          }
        } catch (_) {
          // The failure of the previous step is reported below.
        }
        if (!proceed()) return;
        cache = _boundActivation(location)!;
      }
      if (step == VpnProtocol.stealth &&
          retryStealth &&
          identical(_stealth.refusal, refusal) &&
          !_supportsStealth(location)) {
        // Refused before this connection, and nobody has asked since.
        _stealth.unavailableLocation = null;
        await _checkRejectedDevice(operationId);
        if (!proceed()) return;
        final restored = await _restoreWireGuardProfile(operationId);
        if (restored != null) cache = restored;
        if (!proceed()) return;
      }
      if (step == VpnProtocol.amneziaWg && cache.amneziaWg == null) continue;
      if (step == VpnProtocol.stealth && !_supportsStealth(location)) continue;
      if (step != vpnProtocol) {
        vpnProtocol = step;
        if (!await _prepareConnectionNetworkProtection(
          step,
          operationId: operationId,
        )) {
          return;
        }
      }
      if (!proceed()) return;
      _forgetTunnelLocation(step);
      if (step == VpnProtocol.stealth) {
        // Automatic owns the outcome: other steps may follow, and the last
        // one alone is not the reason of the failure.
        try {
          if (!await _connectStealth(
            cache,
            token,
            operationId: operationId,
            deferFailure: automatic,
          )) {
            if (!proceed()) return;
            stealthExhausted = true;
            if (_stealth.entryFailure case final error?) failures[step] = error;
            continue;
          }
        } on PlatformException catch (error) {
          if (!proceed()) return;
          failures[step] = error;
          continue;
        }
      } else {
        final direct = step == VpnProtocol.wireGuard;
        final local = direct
            ? await _wireguard.getOrCreatePublicKey(accountId: cache.accountId)
            : await _wireguard.getOrCreateAmneziaWgPublicKey(cache.accountId);
        if (!proceed()) return;
        if (local != (direct ? cache.publicKey : cache.amneziaPublicKey)) {
          if (direct) {
            _forgetStealthActivation();
          } else {
            _forgetPreparedAmnezia();
          }
          throw PlatformException(code: 'key_unavailable');
        }
        if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
        _notify();
        try {
          if (direct) {
            _rememberTunnelIpv6(step, cache.configuration.supportsIpv6);
            await _watchHandshake(_wireguard.connect(cache.configuration));
          } else {
            await _connectAmneziaWgTunnel(
              cache.amneziaWg!,
              accountId: cache.accountId,
              operationId: operationId,
            );
          }
          // This tunnel has answered, whatever was stored meanwhile.
          if (!_acceptConnectionOperation(operationId)) return;
          _markNativeConnected(step, operationId: operationId);
          if (current()) realDeviceLocation = location;
          if (direct) _noteUnroutedSplitTunnelRanges(step);
        } on PlatformException catch (error) {
          if (!_acceptConnectionOperation(operationId)) return;
          final unanswered = _unansweredCodes.contains(error.code);
          if (unanswered && !proceed()) return;
          if (automatic &&
              (unanswered || _unavailableEngineCodes.contains(error.code))) {
            if (direct &&
                unanswered &&
                !newlyEnrolled &&
                step != candidates.last) {
              // Should another protocol connect, the preparation that
              // follows checks this configuration in the background.
              _profiles.unansweredDevice = cache.configuration.deviceId;
            }
            failures[step] = error;
            continue;
          }
          if (unanswered) {
            if (await _renewUnansweredActivation(cache, operationId)) return;
            if (!_acceptConnectionOperation(operationId)) return;
          }
          if (error.code != 'broker_response_timeout' ||
              !await _recoverNativeConnection(step, operationId: operationId)) {
            rethrow;
          }
        }
      }
      // A WireGuard engine that did not start says nothing of this network.
      if (automatic &&
          current() &&
          activeProtocol == step &&
          vpnStatus == VpnStatus.connected &&
          !_unavailableEngineCodes.contains(
            failures[VpnProtocol.wireGuard]?.code,
          )) {
        await _networkMemory.remember(location.id, order.indexOf(step));
      }
      return;
    }
    if (stealthExhausted ||
        failures.values.any((error) => _unansweredCodes.contains(error.code))) {
      if (await _renewUnansweredActivation(cache, operationId)) return;
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final tried = {...failures.keys, if (stealthExhausted) VpnProtocol.stealth};
    if (tried.length > 1) {
      await _settleExhaustedAutomatic(failures, operationId);
      return;
    }
    if (failures.isNotEmpty && !stealthExhausted) throw failures.values.single;
    if (!stealthExhausted || !stealthAvailable) {
      if (stealthExhausted) _traceStealthFailure(_stealth.entryFailure);
      await _settleUnavailableStealth(operationId);
    } else if (_transitionConnection(operationId, VpnStatus.error)) {
      _traceStealthFailure(_stealth.entryFailure);
      errorMessage = _stealthFailureMessage;
    }
  }

  /// Every protocol Automatic tried has failed. The person chose none of
  /// them, so none is blamed, unless one names something to wait for or to
  /// repair.
  Future<void> _settleExhaustedAutomatic(
    Map<VpnProtocol, PlatformException> failures,
    int? operationId,
  ) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    final last = failures.entries.last;
    await DiagnosticLog.recordFailure(
      area: last.key.diagnosticArea,
      event: 'native_connect_failed',
      error: last.value,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    _profiles.exhaustedBy = operationId;
    errorMessage =
        failures.values
            .map((error) => tunnelStartCauseMessage(error.details))
            .nonNulls
            .firstOrNull ??
        (failures.values.any((error) => error.code == 'runtime_unavailable')
            ? _wireGuardPlatformErrorMessage('runtime_unavailable')
            : _automaticConnectionFailedMessage);
  }
}
