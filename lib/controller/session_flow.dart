// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The account session's steps: signing in (password or browser), loading
// the profile, validating a session saved by an earlier launch and
// retrying that validation, and expiring a session the server refused.
// Each step must observe the VPN commands it may not overlap and the
// identity changes it causes natively, so they extend [AppController]; the
// session's own state lives in [AccountSession].
extension AccountSessionFlow on AppController {
  Future<void> _loadProfile(String? token, {int? expectedSessionEpoch}) async {
    final sessionEpoch = expectedSessionEpoch ?? _session.epoch;
    final known = profile;
    final ended = _session.endedSessions;
    // A stop leaves this answer behind: another check may have settled the
    // session before it comes.
    bool superseded() =>
        _disposed ||
        _session.isSigningOut ||
        sessionEpoch != _session.epoch ||
        ended != _session.endedSessions ||
        !identical(profile, known);
    if (superseded()) return;
    final clock = Stopwatch()..start();
    if (token == null) {
      _traceControllerPhase(
        'account',
        'session_validation',
        'skipped',
        code: 'no_saved_session',
      );
      return;
    }
    _traceControllerPhase('account', 'session_validation', 'begin');
    try {
      // A pending request is resumed, a classic session converted and a
      // renewable one renewed when due before the saved session is checked.
      final loaded = await _api.me(
        await _sessions.current(token, upgrade: true),
      );
      if (superseded()) {
        _traceControllerPhase(
          'account',
          'session_validation',
          'discarded',
          code: 'superseded',
          durationMs: clock.elapsedMilliseconds,
        );
        return;
      }
      profile = loaded;
      _session.validationPending = false;
      _session.storageUnavailable = false;
      _session.verificationErrorMessage = null;
      _cancelSavedSessionVerificationRetry();
      _traceSavedSessionVerification(
        'saved_session_verification_succeeded',
        durationMs: clock.elapsedMilliseconds,
      );
      _bindDiagnosticSession();
      _notify();
    } on ApiException catch (error) {
      if (superseded()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        _session.endedSessions++;
        _session.validationPending = false;
        _session.storageUnavailable = false;
        _session.verificationErrorMessage = null;
        _cancelSavedSessionVerificationRetry();
        _traceSavedSessionVerification(
          'saved_session_verification_rejected',
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
        await _clearRejectedSavedSessionToken(sessionEpoch);
      } else {
        _session.validationPending = true;
        if ((error.observedHttpStatus ?? 0) >= HttpStatus.badRequest &&
            !SessionRenewal.isTemporary(error)) {
          _session.markRefused();
        }
        _session.verificationErrorMessage =
            _localApiFailureMessage(error) ??
            (error.errorCode == 'api_resolution_unavailable' ||
                    error.errorCode == 'request_timeout'
                ? 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.'
                : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.');
        _traceSavedSessionVerification(
          'saved_session_verification_pending',
          code: error.diagnosticErrorCode,
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
        // The attempt that asked for it may have stopped waiting.
        _notify();
      }
    } catch (error) {
      // An unavailable API does not invalidate the saved session. The profile
      // stays unverified until a later successful authentication check.
      if (!superseded()) {
        _session.validationPending = true;
        // The renewal reads and writes the protected store: its failure on
        // this PC is no outage of the service.
        _session.verificationErrorMessage =
            AppController._isProtectedStorageFailure(error)
            ? 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.'
            : isCertificateDateFailure(error)
            ? windowsDateMessage
            : error is SocketException ||
                error is HttpException ||
                error is HandshakeException ||
                error is TimeoutException
            ? 'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.'
            : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.';
        _traceSavedSessionVerification(
          'saved_session_verification_pending',
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
        _notify();
      }
    }
  }

  Future<void> _clearRejectedSavedSessionToken(int expectedEpoch) async {
    if (_disposed ||
        _session.isSigningOut ||
        _session.isExpiring ||
        expectedEpoch != _session.epoch) {
      return;
    }
    // Keep the rejected credential's cleanup in the same exclusion window as
    // account expiry. A newer login must never be erased by an older deletion.
    _resetStealthAccount();
    _session.isExpiring = true;
    try {
      await _sessions.clear();
    } catch (_) {
      if (!_disposed && expectedEpoch == _session.epoch) {
        errorMessage = AppController._staleSessionKeptMessage;
      }
    } finally {
      _session.isExpiring = false;
    }
  }

  Future<String?> _readSavedSessionToken() async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('storage', 'saved_session_storage', 'begin');
    final epoch = _session.epoch;
    try {
      final token = await _store.token();
      if (_disposed || _session.isSigningOut || epoch != _session.epoch) {
        return null;
      }
      _session.markStorageReadable();
      _traceControllerPhase(
        'storage',
        'saved_session_storage',
        'completed',
        code: token == null ? 'absent' : 'present',
        durationMs: clock.elapsedMilliseconds,
      );
      return token;
    } catch (error) {
      if (!_disposed && !_session.isSigningOut && epoch == _session.epoch) {
        // A failed protected-store read cannot establish that no account was
        // saved. Keep the value on disk and offer passive verification only.
        _session.markStorageUnreadable();
        _traceSavedSessionVerification(
          'saved_session_storage_unavailable',
          error: error,
          stage: 'saved_session_storage',
          durationMs: clock.elapsedMilliseconds,
        );
      }
      return null;
    }
  }

  void _traceSavedSessionVerification(
    String event, {
    String? code,
    Object? error,
    String stage = 'session_validation',
    int? durationMs,
  }) => AccountSession.traceVerification(
    event,
    code: code,
    error: error,
    stage: stage,
    durationMs: durationMs,
  );

  void _cancelSavedSessionVerificationRetry() =>
      _session.cancelVerificationRetry();

  void _scheduleSavedSessionVerificationRetry() {
    final delays = _deferredStartupAutoConnect
        ? AppController._serviceStartupVerificationDelays
        : AccountSession.verificationDelays;
    if (_disposed ||
        _session.isSigningOut ||
        !isInitialized ||
        (!savedSessionVerificationPending &&
            !(_deferredStartupAutoConnect && !apiReachable)) ||
        _session.recoveryInProgress ||
        _runtimeVerificationPending ||
        isConnectionBusy ||
        (requiresExplicitDisconnect && vpnStatus != VpnStatus.connected) ||
        runtimeOwnedByAnotherUser) {
      return;
    }
    _session.scheduleVerificationRetry(
      delays,
      (epoch) => !_disposed && epoch == _session.epoch,
      (epoch) {
        _api.invalidateBootstrapCache();
        unawaited(() async {
          if (savedSessionVerificationPending) {
            await _recoverSavedSession(allowAutoConnect: false);
          } else if (_deferredStartupAutoConnect && !apiReachable) {
            final saved = await _safe(_store.selectedLocation());
            if (!_disposed && epoch == _session.epoch) {
              await refreshLocations(saved);
            }
          }
          if (_disposed || epoch != _session.epoch) return;
          await _resumeDeferredStartupAutoConnect();
          _scheduleSavedSessionVerificationRetry();
        }());
      },
    );
  }

  Future<void> _recoverSavedSession({bool allowAutoConnect = true}) async {
    if (!savedSessionVerificationPending ||
        _session.recoveryInProgress ||
        !isInitialized ||
        _disposed ||
        _session.isSigningOut ||
        _session.signInInProgress ||
        isConnectionBusy ||
        _runtimeVerificationPending ||
        (requiresExplicitDisconnect && vpnStatus != VpnStatus.connected) ||
        runtimeOwnedByAnotherUser) {
      return;
    }
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'saved_session_recovery', 'begin');
    final epoch = _session.epoch;
    _session.recoveryInProgress = true;
    _notify();
    try {
      final token = await _readSavedSessionToken();
      if (_disposed || _session.isSigningOut || epoch != _session.epoch) return;
      if (_session.storageUnavailable) return;
      if (token == null) {
        _session.validationPending = false;
        _cancelSavedSessionVerificationRetry();
        return;
      }
      await _loadProfile(token);
      if (!_isCurrentSession(epoch, profile?.userId) ||
          profile == null ||
          savedSessionVerificationPending) {
        return;
      }
      final savedLocation = await _safe(_store.selectedLocation());
      if (!_isCurrentSession(epoch, profile?.userId)) return;
      await refreshLocations(savedLocation);
      await refreshDevices();
      if (!_isCurrentSession(epoch, profile?.userId)) return;
      // Following a stored server change connects nothing by itself.
      await _resumeStoredLocationMigration();
      // [allowAutoConnect] was decided before the requests above: an
      // explicit stop made meanwhile still wins over the launch connection.
      if (_isCurrentSession(epoch, profile?.userId) &&
          _canAutoConnectOnLaunch &&
          allowAutoConnect &&
          vpnStatus == VpnStatus.disconnected &&
          !isConnectionBusy) {
        // It waits for the end of a server change that is still running.
        _deferredStartupAutoConnect = true;
        await _resumeDeferredStartupAutoConnect();
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'saved_session_recovery',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    } finally {
      _session.recoveryInProgress = false;
      _scheduleSavedSessionVerificationRetry();
      _traceControllerPhase(
        'account',
        'saved_session_recovery',
        'finished',
        code: savedSessionVerificationPending
            ? 'verification_pending'
            : 'settled',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!_disposed) _notify();
    }
  }

  /// The server opened [session], but no sign-in uses it: it is ended there
  /// in the background, and never delays or replaces the reason shown.
  void _endUnusedSession(AuthSession session) =>
      unawaited(_safe<void>(_sessions.abandon(session.accessToken)));

  Future<T> _browserWork<T>(Future<T> work, Completer<void> cancellation) =>
      Future.any([
        work,
        cancellation.future.then<T>((_) => throw BrowserAuthException.canceled),
      ]);

  Future<AuthSession> _authenticateWithBrowser(
    Completer<void> cancellation,
  ) async {
    final clock = Stopwatch()..start();
    Future<T> beforeDeadline<T>(Future<T> work) {
      final remaining = _browserAuth.timeout - clock.elapsed;
      return _browserWork(work, cancellation)
          .timeout(
            remaining > Duration.zero ? remaining : Duration.zero,
            onTimeout: () => throw BrowserAuthException.timeout,
          )
          .then((value) {
            if (clock.elapsed >= _browserAuth.timeout) {
              throw BrowserAuthException.timeout;
            }
            return value;
          });
    }

    browserSignInStatus = BrowserSignInStatus.openingBrowser;
    errorMessage = null;
    _notify();
    _browserAuthStage = 'browser_auth_listener';
    _traceControllerPhase('account', 'browser_auth_listener', 'begin');
    final browserLanguage = language == AppLanguage.system
        ? AppLanguageLocale.fromLocales(
            WidgetsBinding.instance.platformDispatcher.locales,
          )
        : language;
    _browserAuth.pageTexts = AppStrings.forLanguage(browserLanguage)
        .browserAuthPageTexts;
    final creating = _browserAuth.start();
    // Binding can finish after an explicit cancellation. Close that listener
    // as well; it must never become an orphan waiting for browser traffic.
    unawaited(
      creating.then<void>((attempt) {
        if (cancellation.isCompleted) unawaited(attempt.dispose());
      }, onError: (Object _, StackTrace _) {}),
    );
    final attempt = await beforeDeadline(creating);
    _browserAuthAttempt = attempt;
    _traceControllerPhase('account', 'browser_auth_listener', 'completed');
    final url = attempt.authorizationUri(
      BrandConfig.portalWindowsConnect,
      BrandConfig.windowsBrowserClientId,
    );
    _browserAuthorizationUri = url;
    _browserAuthStage = 'browser_auth_open';
    _traceControllerPhase('account', 'browser_auth_open', 'begin');
    bool opened;
    try {
      opened = await beforeDeadline(
        _browserLauncher(url).timeout(const Duration(seconds: 10)),
      );
    } on BrowserAuthException {
      rethrow;
    } catch (_) {
      // Platform messages can contain the complete authorization URL.
      throw BrowserAuthException.launchFailed;
    }
    if (!opened) {
      throw BrowserAuthException.launchFailed;
    }
    _traceControllerPhase('account', 'browser_auth_open', 'completed');
    browserSignInStatus = BrowserSignInStatus.waitingForBrowser;
    _notify();
    _browserAuthStage = 'browser_auth_callback';
    _traceControllerPhase('account', 'browser_auth_callback', 'begin');
    final code = await beforeDeadline(attempt.callback);
    _traceControllerPhase('account', 'browser_auth_callback', 'completed');
    browserSignInStatus = BrowserSignInStatus.completingSignIn;
    _notify();
    _browserAuthStage = 'browser_auth_exchange';
    _traceControllerPhase('account', 'browser_auth_exchange', 'begin');
    // Do not retry this one-use code after a lost response. A fresh explicit
    // browser authorization is required instead.
    final exchange = _api.exchangeWindowsBrowserCode(
      code: code,
      redirectUri: attempt.redirectUri,
      codeVerifier: attempt.codeVerifier,
    );
    try {
      final session = await beforeDeadline(exchange);
      _traceControllerPhase('account', 'browser_auth_exchange', 'completed');
      // Once the token arrives within the authorization deadline, finalize the
      // normal session. Do not interrupt protected storage with that deadline.
      await _browserWork(_window.show(), cancellation);
      return session;
    } catch (_) {
      // Cancelled or too late: the server may still answer with a session.
      unawaited(exchange.then(_endUnusedSession, onError: (Object _) {}));
      rethrow;
    }
  }

  /// Passive read of both tunnels and protections after an identity change
  /// or its refusal. A command that began meanwhile owns the state instead.
  Future<void> _observeNativeStateAfterIdentityChange() async {
    if (_disposed || _connectionCommand != null || _stopRequest != null) {
      return;
    }
    await _loadTunnelState(
      observationOnly: true,
      expectedGeneration: _connectionStateMachine.generation,
    );
    if (!_disposed) _notify();
  }

  /// What stopped the preparation of this PC's identity, when [code] tells.
  String _identityFailureMessage(String code) {
    final message = switch (code) {
      // Windows's elevation prompt was dismissed: no connection was asked for.
      connectionCancelledCode => _wireGuardPlatformErrorMessage(
        'permission_denied',
      ),
      // Its text speaks of a tunnel that did not start.
      'tunnel_failure' => wireGuardUnidentifiedErrorMessage,
      _ => _wireGuardPlatformErrorMessage(code),
    };
    return message == wireGuardUnidentifiedErrorMessage
        ? AppController._identityNotPreparedMessage
        : message;
  }

  /// [replaceIdentity] erases this PC's lost WireGuard identity once the
  /// account is confirmed again and no tunnel or protection remains.
  Future<bool> _performSignIn(
    Future<AuthSession> Function() authenticate, {
    bool browser = false,
    bool replaceIdentity = false,
  }) async {
    if (_session.isSigningOut ||
        _session.isExpiring ||
        _disposed ||
        _session.signInInProgress ||
        browserSignInBusy) {
      return false;
    }
    if (runtimeOwnedByAnotherUser) {
      errorMessage = AppController._otherSessionMessage;
      _notify();
      return false;
    }
    if (_runtimeVerificationPending) {
      errorMessage = _runtimeVerificationFailureMessage;
      _notify();
      return false;
    }
    // Preparing another account's identity stops its tunnel and releases its
    // protection natively: a sign-in never starts while a tunnel, a retained
    // protection or any VPN command exists.
    if (_signInBlockedByVpn) {
      errorMessage = AppController._disconnectBeforeSignInMessage;
      _notify();
      return false;
    }
    _session.signInInProgress = true;
    final awaiting = _session.awaitingIdentity;
    _session.awaitingIdentity = null;
    // Nothing queued for the session being replaced may start a command
    // while the identity changes (see [_runConnectionCommand]), nor after
    // it for the next account: no automatic reconnect, no reconnect after a
    // migration, no deferred launch connection.
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    _cancelStartupAutoConnect();
    final generation = ++_session.signInGeneration;
    // An older saved-session validation must not overwrite this new account.
    final sessionEpoch = ++_session.epoch;
    _cancelSavedSessionVerificationRetry();
    bool current() =>
        !_session.isSigningOut &&
        !_disposed &&
        sessionEpoch == _session.epoch &&
        generation == _session.signInGeneration;
    var credentialsAccepted = false;
    var profileLoaded = false;
    var signInStage = 'account_authentication';
    AuthSession? accepted;
    var sessionSaved = false;
    try {
      final session = await authenticate();
      accepted = session;
      if (!current()) return false;
      credentialsAccepted = true;
      signInStage = 'session_validation';
      final nextProfile = await _api.me(session.accessToken);
      if (!current()) return false;
      profileLoaded = true;
      signInStage = 'local_identity';
      if (replaceIdentity) {
        // The state may be older than this window's last command: only a new
        // passive read confirms that nothing uses the identity any more.
        await _observeNativeStateAfterIdentityChange();
        if (!current()) return false;
        if (_runtimeVerificationPending) {
          errorMessage = _runtimeVerificationFailureMessage;
          _notify();
          return false;
        }
      }

      // A local WireGuard identity belongs to one VPN account only. The
      // native runner compares its protected account binding, removes any
      // older identity, then creates a fresh pair when another account signs
      // in. No key material enters Dart here. Authentication may have taken
      // minutes: nothing may have started a tunnel or a command meanwhile,
      // and no await separates this check from the native request.
      if (_signInBlockedByVpn) {
        errorMessage = AppController._disconnectBeforeSignInMessage;
        _notify();
        return false;
      }
      final identityClock = Stopwatch()..start();
      _traceControllerPhase('account', 'local_identity', 'begin');
      if (replaceIdentity) {
        // Refused natively while a tunnel or a protection remains.
        await _wireguard.resetIdentity();
        unawaited(
          DiagnosticLog.record(
            area: 'wireguard',
            event: 'identity_reset_completed',
          ),
        );
        // The device enrolled with the lost key can never connect again.
        await _retireUnreadableDevice(session.accessToken);
        await _forgetCurrentDeviceBinding();
        if (!current()) return false;
      }
      await _wireguard.prepareIdentityForAccount(nextProfile.userId);
      _traceControllerPhase(
        'account',
        'local_identity',
        'completed',
        durationMs: identityClock.elapsedMilliseconds,
      );
      // Another account's device lost its key with that request: its server
      // change can no longer be followed on this PC.
      final leftover = await _safe(_store.locationMigration());
      if (leftover != null && leftover.userId != nextProfile.userId) {
        await _safe<void>(_store.clearLocationMigration());
      }
      if (!current()) return false;
      // The identity request may have stopped a tunnel or released a
      // protection this window never recorded: the displayed state is the
      // native one, read again, never the one assumed before the request.
      await _observeNativeStateAfterIdentityChange();
      if (!current()) return false;
      if (_signInBlockedByVpn) {
        errorMessage ??= AppController._disconnectBeforeSignInMessage;
        _notify();
        return false;
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      signInStage = 'saved_session_storage';
      final writing = _sessions.save(session.accessToken);
      _session.tokenWrite = writing;
      try {
        await writing;
      } finally {
        if (identical(_session.tokenWrite, writing)) _session.tokenWrite = null;
      }
      sessionSaved = true;
      if (!current()) return false;
      profile = nextProfile;
      _pendingSignIn = null;
      _session.validationPending = false;
      _session.storageUnavailable = false;
      _session.verificationErrorMessage = null;
      _cancelSavedSessionVerificationRetry();
      _bindDiagnosticSession();
      signInStage = 'device_catalogue';
      // A list the server returned forgets a binding it no longer contains
      // (see [refreshDevices]). A list that could not be read proves
      // nothing: the binding is kept, so this PC is never enrolled twice.
      await refreshDevices();
      if (!current()) return false;
      // After the devices: a loaded catalogue may enroll this PC at once.
      await _reloadMissingLocations(current);
      if (!current()) return false;
      // Written when the session expired: this sign-in answers it.
      if (!isLocationMigrationActive) locationMigrationError = null;
      await _resumeStoredLocationMigration();
      if (!current()) return false;
      errorMessage = null;
      deviceEnrollmentIssue = null;
      _notify();
      // The completed sign-in converts its session into a renewable one.
      unawaited(_safe(_sessions.current(session.accessToken, upgrade: true)));
      return true;
    } on BrowserAuthException catch (error) {
      if (!current()) return false;
      _traceControllerFailure('account', _browserAuthStage, error);
      errorMessage = AppController._browserSignInFailureMessage(error.code);
      _notify();
      return false;
    } on ApiException catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      final localMessage = _localApiFailureMessage(error);
      if (localMessage != null) {
        errorMessage = localMessage;
      } else if (browser && error.errorCode == 'desktop_auth_invalid_grant') {
        errorMessage = 'Cette demande de connexion a expiré ou a déjà été utilisée. Recommencez depuis FuzeVPN.';
      } else if (browser && error.errorCode == 'desktop_auth_unavailable') {
        errorMessage = 'La connexion par navigateur est momentanément indisponible. Utilisez votre adresse e-mail et votre mot de passe, ou réessayez plus tard.';
      } else if (browser &&
          !credentialsAccepted &&
          (error.errorCode == 'account_login_required' ||
              error.isUnauthorized)) {
        errorMessage = 'Reconnectez-vous à votre compte dans le navigateur, puis réessayez depuis FuzeVPN.';
      } else if (browser &&
          const {
            'desktop_auth_invalid_request',
            'invalid_json',
            'browser_auth_invalid_response',
          }.contains(error.errorCode)) {
        errorMessage = AppController._browserSignInFailureMessage(
          'browser_auth_invalid_response',
        );
      } else if (!credentialsAccepted &&
          error.statusCode == HttpStatus.unauthorized &&
          error.errorCode == 'invalid_credentials') {
        errorMessage = 'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
      } else if (error.isUnauthorized) {
        errorMessage = 'Votre session a expiré. Connectez-vous de nouveau.';
      } else if (error.statusCode == HttpStatus.tooManyRequests &&
          error.errorCode == 'rate_limited') {
        errorMessage = 'Trop de tentatives de connexion. Réessayez dans quelques instants.';
      } else {
        errorMessage = AppController._signInFailureMessage(
          credentialsAccepted: credentialsAccepted,
          profileLoaded: profileLoaded,
          networkFailure:
              (error.statusCode == HttpStatus.requestTimeout &&
                  error.errorCode == 'request_timeout') ||
              (error.statusCode == HttpStatus.serviceUnavailable &&
                  error.errorCode == 'api_resolution_unavailable'),
        );
      }
      _notify();
      return false;
    } on PlatformException catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      if (error.code == AppController._tunnelActiveCode) {
        // The service refused to replace the identity under a live tunnel
        // or protection: show what it holds, which needs a Disconnect.
        await _observeNativeStateAfterIdentityChange();
        if (!current()) return false;
        // The service also refuses while its state is transitional or
        // unknown (stop pending, unreadable status or protection), which
        // the passive reads may report as absent. The refusal itself proves
        // something remains: the state keeps an explicit Disconnect, which
        // stops both engines and releases both protections.
        if (!requiresExplicitDisconnect &&
            _connectionCommand == null &&
            _stopRequest == null &&
            _transitionConnection(null, VpnStatus.error)) {
          _disconnectUnconfirmed = true;
          activeProtocol = null;
          tunnelLocationId = null;
          connectedAt = null;
        }
      }
      // The stored identity can never be read again, so another attempt would
      // fail the same way: the person may replace it (see
      // [AppController.signInWithNewIdentity]).
      final identityLost =
          signInStage == 'local_identity' && error.code == 'key_unavailable';
      if (identityLost) _session.awaitingIdentity = accepted;
      errorMessage = error.code == AppController._tunnelActiveCode
          ? AppController._disconnectBeforeSignInMessage
          : identityLost
          ? AppController._localIdentityUnavailableMessage
          : AppController._isProtectedStorageFailure(error)
          ? 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.'
          : error.code == 'runtime_owned_by_another_user'
          ? AppController._otherSessionMessage
          : signInStage == 'local_identity'
          ? _identityFailureMessage(error.code)
          : AppController._identityNotPreparedMessage;
      _notify();
      return false;
    } catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      errorMessage = isCertificateDateFailure(error)
          ? windowsDateMessage
          : AppController._signInFailureMessage(
              credentialsAccepted: credentialsAccepted,
              profileLoaded: profileLoaded,
              networkFailure:
                  error is SocketException ||
                  error is HttpException ||
                  error is HandshakeException ||
                  error is TimeoutException,
            );
      _notify();
      return false;
    } finally {
      _session.signInInProgress = false;
      for (final session in {?awaiting, ?accepted}) {
        if (!identical(session, _session.awaitingIdentity) &&
            !(sessionSaved && identical(session, accepted))) {
          _endUnusedSession(session);
        }
      }
      // What ended this sign-in was told while it still seemed to run.
      if (!current()) _notify();
      _scheduleSavedSessionVerificationRetry();
    }
  }

  Future<void> _expireLocalSession({bool resumeConnection = false}) async {
    if (_disposed || _session.isExpiring) return;
    _session.isExpiring = true;
    try {
      _cancelStartupAutoConnect();
      _session.epoch++;
      final expiringEpoch = _session.epoch;
      // A command that only disconnects accepts nothing from the account, and
      // still has to confirm what it releases: a late refusal leaves it alone.
      final runningConnection = _connectionCommandCancellable
          ? _connectionCommand
          : null;
      // Before the listeners hear of anything below. The block that this
      // connection prepared itself may not have been read yet.
      if (runningConnection != null &&
          (_retainedProtectionBlocksTraffic ||
              (killSwitchEnabled && _retainedProtectionProtocol != null))) {
        _expiredConnectionEpoch = expiringEpoch;
      }
      _suspendDiagnostics(purge: false);
      if (runningConnection != null) {
        // An expired account must not accept a configuration or activation still
        // in flight. Native work already sent may finish, so retain uncertainty
        // until a passive observation can confirm the tunnel and filter state.
        _disconnectUnconfirmed = true;
        unawaited(_invalidateConnectionOperation(state: VpnStatus.error));
        unawaited(
          _observeConnectionAfterSessionExpiry(
            runningConnection,
            expiringEpoch,
          ),
        );
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      _session.validationPending = false;
      _session.storageUnavailable = false;
      _session.verificationErrorMessage = null;
      _cancelSavedSessionVerificationRetry();
      _cancelAutomaticReconnect();
      if (_migrationReconnects && runningConnection == null) {
        _noteLocationChangeLostTunnel();
        _locationChangeSessionExpired = true;
        _noteLocationMigrationEndedWithoutReconnect();
      }
      _migration.clear();
      currentDeviceId = null;
      profile = null;
      _forgetStealthActivation();
      devices = const [];
      // The old refresh can no longer clear its spinner after the epoch bump.
      isLoadingDevices = false;
      _amneziaWgProfile = null;
      deviceErrorMessage = null;
      section = AppSection.connection;
      _pendingSignIn = resumeConnection
          ? _SignInPrompt.connect
          : _SignInPrompt.account;
      _notify();
      var cleanupFailed = false;
      try {
        final writing = _session.tokenWrite;
        if (writing != null) await _safe<void>(writing);
        await _sessions.clear();
      } catch (_) {
        cleanupFailed = true;
      }
      try {
        await _store.clearCurrentDeviceId();
      } catch (_) {
        cleanupFailed = true;
      }
      if (cleanupFailed && !_disposed && expiringEpoch == _session.epoch) {
        errorMessage = AppController._staleSessionKeptMessage;
        _notify();
      }
    } finally {
      _session.isExpiring = false;
    }
  }

  Future<void> _observeConnectionAfterSessionExpiry(
    Future<void> running,
    int expectedEpoch,
  ) async {
    try {
      await _safe<void>(running);
      // An explicit stop in progress disconnects and confirms on its own: the
      // observation reads what it leaves, never a state in the middle of it.
      final stopping = _stopRequest;
      if (stopping != null) await _safe<void>(stopping);
      if (_disposed ||
          _session.isSigningOut ||
          expectedEpoch != _session.epoch) {
        return;
      }
      await _loadTunnelState(observationOnly: true);
      if (stopping == null &&
          isSettlingExpiredConnection &&
          vpnStatus == VpnStatus.blocked &&
          !runtimeOwnedByAnotherUser) {
        // Nothing connects any more: as after a server change whose session
        // expired, the user has to be told.
        _noteLocationChangeLostTunnel();
        _locationChangeSessionExpired = true;
      }
    } finally {
      if (_expiredConnectionEpoch == expectedEpoch) {
        _expiredConnectionEpoch = null;
      }
    }
    if (!_disposed && expectedEpoch == _session.epoch) _notify();
  }
}
