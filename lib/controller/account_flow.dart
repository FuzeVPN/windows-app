// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// What the VPN needs from the account: the token of each request, the
// subscription and the ad blocking, and what the window says when the API
// refuses or does not answer. Signing in and verifying a saved session are in
// [AccountSessionFlow].
extension AccountFlow on AppController {
  /// [unreadable] tells a protected store that failed from a missing session:
  /// asking a signed-in user to sign in would not help.
  Future<({String? token, bool unreadable})> _readSession(
    Future<String?> read, {
    int? operationId,
  }) async {
    try {
      return (token: await _readFor(operationId, read), unreadable: false);
    } catch (_) {
      return (token: null, unreadable: true);
    }
  }

  /// For a command that prepares its connection next. The policy a lost tunnel
  /// left would hold the renewal of an expired access until it times out, and
  /// its failure would then refuse the command: the API asks for it instead.
  Future<({String? token, bool unreadable})> _readSessionBeforePreparation(
    int operationId,
  ) => _readSession(
    activeProtocol == null && _retainedProtectionHoldsApi
        ? _store.token()
        : _accessToken(),
    operationId: operationId,
  );

  Future<void> _resendVerificationEmail() async {
    if (isResendingVerificationEmail) return;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    isResendingVerificationEmail = true;
    verificationEmailNotice = null;
    verificationEmailRetryAfterSeconds = null;
    _notify();
    const failed = 'L’e-mail n’a pas pu être envoyé. Réessayez plus tard.';
    String notice;
    int? retryAfter;
    try {
      final (:token, :unreadable) = await _readSession(_accessToken());
      if (token == null) {
        notice = unreadable
            ? AppController._sessionUnreadableMessage
            : AppController._signInToConnectMessage;
      } else {
        await _api.resendVerificationEmail(token);
        notice = 'E-mail envoyé. Ouvrez le lien qu’il contient, puis réessayez de vous connecter.';
      }
    } on ApiException catch (error) {
      if (_sessionRefused(error) && _isCurrentSession(sessionEpoch, userId)) {
        // Asking again would get the same answer: only a sign-in helps.
        await _safe<void>(_expireLocalSession());
        if (_disposed) return;
        isResendingVerificationEmail = false;
        _setSessionExpiredIssue();
        _notify();
        return;
      }
      retryAfter = error.errorCode == 'verification_email_cooldown'
          ? error.retryAfterSeconds
          : null;
      notice = retryAfter == null ? failed : 'Un e-mail vient d’être envoyé. Vous pourrez en demander un autre dans {seconds} s.';
    } catch (_) {
      notice = failed;
    }
    if (_disposed) return;
    isResendingVerificationEmail = false;
    if (_isCurrentSession(sessionEpoch, userId)) {
      verificationEmailNotice = notice;
      verificationEmailRetryAfterSeconds = retryAfter;
    }
    _notify();
  }

  bool _isCurrentSession(int epoch, String? userId) =>
      !_disposed && _session.isCurrent(epoch, userId);

  void _clearSubscriptionState() {
    _subscriptionGeneration++;
    _subscriptionRequest = null;
    subscription = null;
    isLoadingSubscription = false;
    subscriptionErrorMessage = null;
  }

  void _clearDnsFilterState() {
    _dnsFilterGeneration++;
    _dnsFilterRequest = null;
    dnsFilter = null;
    isLoadingDnsFilter = false;
    dnsFilterErrorMessage = null;
    _requestedAdBlocking = null;
    _failedAdBlocking = null;
  }

  Future<void> _startDnsFilterRequest(bool? adBlocking) {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearDnsFilterState();
      _notify();
      return Future.value();
    }
    final running = _dnsFilterRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      dnsFilterErrorMessage = _subscriptionApiBlockedMessage;
      _notify();
      return Future.value();
    }
    final epoch = _session.epoch;
    final userId = profile!.userId;
    final generation = ++_dnsFilterGeneration;
    final completion = Completer<void>();
    // Reserved before notifying, so that a listener joins this request.
    _dnsFilterRequest = completion.future;
    if (adBlocking == null) {
      isLoadingDnsFilter = true;
    } else {
      _requestedAdBlocking = adBlocking;
    }
    _failedAdBlocking = null;
    dnsFilterErrorMessage = null;
    _notify();
    unawaited(
      _exchangeDnsFilter(
        epoch,
        userId,
        generation,
        adBlocking,
      ).whenComplete(completion.complete),
    );
    return completion.future;
  }

  Future<void> _exchangeDnsFilter(
    int epoch,
    String userId,
    int generation,
    bool? adBlocking,
  ) async {
    bool current() =>
        _isCurrentSession(epoch, userId) && generation == _dnsFilterGeneration;
    const notLoaded =
        'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.';
    const notChanged = 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    var failure = adBlocking == null ? notLoaded : notChanged;
    try {
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        dnsFilterErrorMessage = failure;
        return;
      }
      if (adBlocking == null) {
        final value = await _api.dnsFilter(token);
        if (!current()) return;
        dnsFilter = value;
        return;
      }
      try {
        final value = await _api.setAdBlocking(
          token: token,
          enabled: adBlocking,
        );
        if (!current()) return;
        dnsFilter = value;
      } catch (error) {
        if (!current()) return;
        if (!_mayHaveChangedDnsFilter(error)) rethrow;
        // The answer is lost, not necessarily the change: read the value
        // before saying anything about it.
        failure = notLoaded;
        final value = await _api.dnsFilter(token);
        if (!current()) return;
        dnsFilter = value;
        if (value.adBlocking != adBlocking) dnsFilterErrorMessage = notChanged;
      }
    } on ApiException catch (error) {
      if (!current()) return;
      if (_sessionRefused(error)) {
        await _safe<void>(_expireLocalSession());
      } else {
        dnsFilterErrorMessage = _localApiFailureMessage(error) ?? failure;
      }
    } catch (_) {
      if (!current()) return;
      dnsFilterErrorMessage = failure;
    } finally {
      if (current()) {
        isLoadingDnsFilter = false;
        _requestedAdBlocking = null;
        if (dnsFilterErrorMessage != null) _failedAdBlocking = adBlocking;
        _dnsFilterRequest = null;
      }
      if (!_disposed) _notify();
    }
  }

  /// A refusal proves the setting unchanged, and a local failure that nothing
  /// was sent. Any other error may hide a change the server applied.
  bool _mayHaveChangedDnsFilter(Object error) =>
      error is! ApiException ||
      (!_hasLocalApiCause(error) &&
          (error.isForeign ||
              error.statusCode == HttpStatus.requestTimeout ||
              error.statusCode >= HttpStatus.internalServerError));

  bool get _subscriptionApiBlocked =>
      runtimeOwnedByAnotherUser ||
      _runtimeVerificationPending ||
      _disconnectUnconfirmed;

  String get _subscriptionApiBlockedMessage => _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : runtimeOwnedByAnotherUser
      ? AppController._otherSessionMessage
      : AppController._vpnStateUnconfirmedMessage;

  Future<void> _refreshSubscription(
    int epoch,
    String userId,
    int generation,
  ) async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_refresh', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration;
    try {
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'skipped',
          code: 'session_unavailable',
          durationMs: clock.elapsedMilliseconds,
        );
        _clearSubscriptionState();
        _notify();
        return;
      }
      // The native state can change while protected storage is being read.
      if (_subscriptionApiBlocked) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'deferred',
          code: 'runtime_not_ready',
          durationMs: clock.elapsedMilliseconds,
        );
        subscriptionErrorMessage = _subscriptionApiBlockedMessage;
        return;
      }
      final loaded = await _api.subscription(token);
      if (!current()) return;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (_sessionRefused(error)) {
        // The in-memory cache is invalidated before any protected-store work.
        // Storage failures must not escape into the account dialog's callback.
        await _safe<void>(_expireLocalSession());
        if (!_disposed) _notify();
      } else {
        subscriptionErrorMessage =
            _localApiFailureMessage(error) ??
            AppController._subscriptionUnavailableMessage;
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      subscriptionErrorMessage = AppController._subscriptionUnavailableMessage;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        _notify();
      }
    }
  }

  /// Re-read access before preparing WFP. Cached billing cannot decide a new
  /// connection: the user may have subscribed since the previous refusal.
  /// Failed or unrecognized billing responses leave enrollment authoritative.
  /// Once [stillNeeded] says otherwise, a late answer decides nothing.
  Future<bool> _checkSubscriptionBeforeConnection(
    String token, {
    int? operationId,
    bool Function()? stillNeeded,
  }) async {
    final userId = profile?.userId;
    if (userId == null || !_acceptConnectionOperation(operationId)) {
      return false;
    }
    final epoch = _session.epoch;
    final generation = ++_subscriptionGeneration;
    final completion = Completer<void>();
    // Supersede older panel responses and let an account panel opened during
    // this check join it without issuing a competing request.
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_preflight', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration &&
        _acceptConnectionOperation(operationId) &&
        stillNeeded?.call() != false;
    _notify();
    try {
      final loaded = await _readWhile(current, _api.subscription(token));
      if (loaded == null || !current()) return false;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      final denied =
          loaded.status != SubscriptionStatus.unknown && !loaded.hasAccess;
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'completed',
        code: denied
            ? 'access_denied'
            : loaded.status == SubscriptionStatus.unknown
            ? 'access_unknown'
            : 'access_allowed',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!denied) return true;
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      errorMessage = null;
      _setSubscriptionRequiredIssue();
      _diagnosticCandidate = DiagnosticError(
        code: 'subscription_required',
        domain: 'api',
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
      await _showBlockedTrafficAfterRefusal(operationId);
      return false;
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      if (!_hasLocalApiCause(error) &&
          (error.isUnauthorized ||
              (error.statusCode == HttpStatus.forbidden &&
                  error.observedHttpStatus == HttpStatus.forbidden &&
                  error.errorCode == 'subscription_required'))) {
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: false,
          operationId: operationId,
        );
        await _showBlockedTrafficAfterRefusal(operationId);
        return false;
      }
      subscriptionErrorMessage =
          _localApiFailureMessage(error) ??
          AppController._subscriptionUnavailableMessage;
      return true;
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      subscriptionErrorMessage = AppController._subscriptionUnavailableMessage;
      return true;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (_isCurrentSession(epoch, userId) &&
          generation == _subscriptionGeneration) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        _notify();
      }
      completion.complete();
    }
  }

  void _finishAbandonedSubscriptionPreflight(int? operationId) {
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus != VpnStatus.preparing) {
      return;
    }
    if (requiresExplicitDisconnect) {
      _transitionConnection(
        operationId,
        _retainedProtectionBlocksTraffic ? VpnStatus.blocked : VpnStatus.error,
      );
      return;
    }
    _transitionConnection(
      operationId,
      activeProtocol == null &&
              !_runtimeVerificationPending &&
              !runtimeOwnedByAnotherUser
          ? VpnStatus.disconnected
          : VpnStatus.error,
    );
  }

  // ApiException also carries local resolver/bridge failures. A synthesized
  // status (e.g. 503) is not proof that the server replied or caused the error.
  bool _hasLocalApiCause(ApiException error) =>
      error.observedHttpStatus == null && error.localErrorCode != null;

  /// The server itself no longer accepts the session.
  bool _sessionRefused(ApiException error) =>
      error.isUnauthorized && !_hasLocalApiCause(error);

  String? _localApiFailureMessage(ApiException error) {
    if (!_hasLocalApiCause(error)) return null;
    final code = _localDiagnosticCode(error.diagnosticErrorCode)!;
    if (code.startsWith('storage_') || code.startsWith('secure_storage_')) {
      return 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
    }
    return switch (code) {
      'api_bootstrap_unavailable' ||
      'api_resolution_unavailable' ||
      'api_resolver_invalid_response' ||
      'endpoint_resolution_failed' =>
        'FuzeVPN ne peut pas résoudre l’adresse du service de connexion.',
      _ when isNetworkShareRefusal(code) => portableFolderUnsupportedMessage,
      // Shared by every account action and protocol: the texts of the
      // WireGuard channel do not belong here.
      'broker_unavailable' ||
      'service_unavailable' ||
      'broker_write_failed' ||
      'broker_response_timeout' ||
      'broker_protocol_error' ||
      'service_configuration_mismatch' => localServiceUnavailableMessage,
      'runtime_owned_by_another_user' => AppController._otherSessionMessage,
      'runtime_detection_failed' =>
        'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
      'permission_denied' =>
        'Windows n’a pas autorisé cette action. Réessayez.',
      'runtime_unavailable' => installedFileMissingMessage,
      'native_bridge_unavailable' ||
      'native_operation_failed' ||
      'broker_busy' ||
      'runtime_status_unavailable' ||
      'maintenance_in_progress' =>
        'Le composant Windows de FuzeVPN n’est pas disponible. Réessayez.',
      'network_timeout' || 'request_timeout' => 'La tentative de connexion réseau a échoué. Cela ne permet pas de déterminer si le service est indisponible.',
      _ =>
        'La vérification n’a pas abouti. La cause n’est pas encore identifiée.',
    };
  }

  DiagnosticError _apiFailureDiagnostic(
    ApiException error, {
    required String operation,
    required String stage,
  }) {
    final code = error.diagnosticErrorCode;
    final local = _hasLocalApiCause(error);
    final domain = error.observedHttpStatus != null
        ? 'api'
        : local &&
              (code.startsWith('storage_') ||
                  code.startsWith('secure_storage_'))
        ? 'storage'
        : local &&
              const {
                'broker_unavailable',
                'broker_write_failed',
                'broker_response_timeout',
                'broker_protocol_error',
                'broker_busy',
                'runtime_owned_by_another_user',
                'runtime_detection_failed',
                'runtime_status_unavailable',
                'runtime_unavailable',
                'native_bridge_unavailable',
                'native_operation_failed',
                'service_configuration_mismatch',
                'service_unavailable',
                'maintenance_in_progress',
                'permission_denied',
              }.contains(code)
        ? 'system'
        : 'client';
    final native = error.windowsError;
    final windowsError =
        native != null && native >= -0x80000000 && native <= 0xffffffff
        ? native
        : null;
    return DiagnosticError(
      code: code,
      domain: domain,
      operation: operation,
      stage: stage,
      httpStatus: error.observedHttpStatus,
      nativeDomain: windowsError == null ? null : 'win32',
      nativeCode: windowsError,
    );
  }

  /// The token of every authenticated API call: a renewable session is
  /// renewed first when its access expires within five minutes.
  Future<String?> _accessToken() => _sessions.accessToken();
}
