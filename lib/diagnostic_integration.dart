// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

// Detailed update references stay local. Reports keep the versioned API's
// existing categories rather than introducing unsupported error identifiers.
String _updateReportCode(String code) => switch (code) {
  'update_application_signature_invalid' => 'update_unsigned_application',
  'update_application_open_failed' => 'update_storage_failed',
  'update_archive_extract_failed' ||
  'update_portable_target_invalid' => 'update_storage_failed',
  'update_portable_replace_failed' => 'update_install_failed',
  'update_application_architecture_mismatch' => 'update_unsupported',
  'update_download_http_error' ||
  'update_download_redirect_rejected' ||
  'update_download_network_error' ||
  'update_download_timeout' ||
  'update_download_url_invalid' ||
  'update_download_too_large' ||
  'update_download_empty' => 'update_download_failed',
  'update_network_timeout' => 'update_network_failed',
  'update_hash_mismatch' ||
  'update_signature_invalid' ||
  'update_publisher_mismatch' ||
  'update_untrusted_publisher' ||
  'update_version_mismatch' ||
  'update_package_architecture_mismatch' ||
  'update_package_mode_mismatch' ||
  'update_archive_invalid' ||
  'update_archive_unsafe' ||
  'update_archive_too_large' ||
  'update_portable_manifest_invalid' ||
  'update_package_version_mismatch' => 'update_verification_failed',
  'update_prepare_failed' => 'update_request_failed',
  'update_uac_cancelled' => 'update_cancelled',
  _ => code,
};

class DiagnosticCheckView {
  const DiagnosticCheckView(
    this.label,
    this.result, {
    this.id = 'unknown',
    this.code,
    this.windowsError,
    this.httpStatus,
    String? tlsReason,
    this.note,
    // Keep a public named argument while validating its private backing field.
    // ignore: prefer_initializing_formals
  }) : _tlsReason = tlsReason;
  final String id;
  final String label;
  final String result;
  final String? code;
  final int? windowsError;
  final int? httpStatus;
  final String? _tlsReason;

  /// Why a skipped check did not run, as a catalogue key.
  final String? note;
  String? get tlsReason =>
      DiagnosticLog.tlsFailureReasons.contains(_tlsReason) ? _tlsReason : null;
}

// A local error reference is deliberately narrower than arbitrary exception
// text. These additional native references are not part of the API v1 schema.
const _localDiagnosticCodes = {
  ...portableRefusalCodes,
  'api_resolver_invalid_response',
  connectionCancelledCode,
  'maintenance_in_progress',
  'network_unreachable',
  'runtime_detection_failed',
  'runtime_owned_by_another_user',
};

String? _localDiagnosticCode(String? code) => code == null
    ? null
    : diagnosticCodes.contains(code) || _localDiagnosticCodes.contains(code)
    ? code
    : 'unknown_error';

String _diagnosticApiCheckLabel(String? code, int? httpStatus) {
  if (httpStatus != null) return 'Accès aux services FuzeVPN';
  return switch (code) {
    'api_bootstrap_unavailable' ||
    'api_resolution_unavailable' ||
    'api_resolver_invalid_response' ||
    'endpoint_resolution_failed' => 'Résolution réseau',
    'storage_access_denied' ||
    'storage_corrupt' ||
    'storage_decryption_failed' ||
    'storage_error' ||
    'storage_failure' ||
    'storage_io_error' ||
    'storage_unavailable' ||
    'secure_storage_corrupt' ||
    'secure_storage_read_failed' ||
    'secure_storage_write_failed' => 'Stockage protégé',
    'broker_unavailable' ||
    'broker_busy' ||
    'broker_write_failed' ||
    'broker_response_timeout' ||
    'broker_protocol_error' ||
    'runtime_detection_failed' ||
    'runtime_status_unavailable' ||
    'runtime_unavailable' ||
    'runtime_owned_by_another_user' ||
    'service_configuration_mismatch' ||
    'service_unavailable' ||
    'native_bridge_unavailable' ||
    'native_operation_failed' ||
    'maintenance_in_progress' => 'Moteur VPN',
    'permission_denied' => 'Autorisations',
    'network_unreachable' ||
    'network_error' ||
    'network_unavailable' ||
    'network_timeout' ||
    'request_timeout' ||
    'tls_handshake_failed' ||
    'api_transport_unsupported' ||
    'invalid_api_response' ||
    'invalid_response' => 'Connexion de l’application',
    _ => 'Vérification technique',
  };
}

// No incident: someone chose it, or another user or a maintenance holds the
// VPN. The installed copy also keeps what it holds, on purpose.
const _expectedRefusalCodes = {
  'operation_cancelled',
  connectionCancelledCode,
  installedCopyActiveCode,
  'permission_denied',
  'runtime_owned_by_another_user',
  'maintenance_in_progress',
};

/// The step of the versioned report an event of the tunnels belongs to.
String _diagnosticStageOf(String event) => switch (event) {
  _ when event.contains('disconnect') => 'disconnect',
  _ when event.contains('protection') => 'guard_verify',
  _ when event.contains('enrollment') => 'enrollment',
  _ when event.contains('renew') => 'certificate_renewal',
  _ when event.contains('identity') || event.contains('binding') => 'storage',
  _ when event.contains('release') => 'profile_revoke',
  _ when event.contains('profile') => 'profile_create',
  _ => 'tunnel_start',
};

String _diagnosticOutcomeOf(String event) => switch (event) {
  _ when event.endsWith('_failed') => 'error',
  _ when event.endsWith('_started') => 'begin',
  _ when event.contains('cancel') => 'cancelled',
  _ when event.contains('pending') => 'waiting',
  _ => 'end',
};

String _diagnosticCheckLabel(
  DiagnosticCheck check,
  String? code,
  int? httpStatus,
) => switch (check.id) {
  'api_reachability' =>
    check.result == 'passed'
        ? 'Accès aux services FuzeVPN'
        : _diagnosticApiCheckLabel(code, httpStatus),
  'service_availability' => 'Moteur VPN',
  'driver_availability' => 'Pilote VPN',
  'secure_storage' => 'Stockage protégé',
  'tunnel_configuration' => 'Configuration du tunnel',
  'tunnel_connection' => 'État du tunnel',
  'handshake' => 'Échange avec le serveur VPN',
  'routing' => 'Routes du tunnel',
  'dns' => 'Configuration DNS',
  'ipv4' => 'Configuration IPv4',
  'ipv6' => 'Configuration IPv6',
  'kill_switch' => 'Kill switch',
  'webrtc' => 'Protection WebRTC',
  'certificate' => 'Certificat VPN',
  'cleanup' => 'Nettoyage du tunnel',
  'connectivity' => 'Accès Internet',
  'permissions' => 'Autorisations',
  _ => 'Vérification technique',
};

// Native detail is for the local view only. The versioned report retains its
// existing code schema and never includes raw exception text or details.
class _LocalDiagnosticApiFailure {
  const _LocalDiagnosticApiFailure(
    this.code,
    this.windowsError,
    this.httpStatus,
    this.tlsReason,
  );
  final String code;
  final int? windowsError;
  final int? httpStatus;
  final String? tlsReason;
}

/// What [error] says of the service, whose answer had [answeredStatus].
_LocalDiagnosticApiFailure _apiFailureOf(Object error, int? answeredStatus) {
  final code = _localDiagnosticCode(switch (error) {
    final ApiException error => error.diagnosticErrorCode,
    final PlatformException error => error.code,
    TlsException _ => 'tls_handshake_failed',
    SocketException _ => 'network_unreachable',
    TimeoutException _ => 'request_timeout',
    // The peer closed an established exchange, also after the client's
    // retry on another connection: the API did not answer.
    HttpException _ => 'network_error',
    FormatException _ || TypeError _ => 'invalid_api_response',
    _ => 'unexpected_error',
  })!;
  final nativeCode = switch (error) {
    final ApiException error => error.windowsError,
    final SocketException error => error.osError?.errorCode,
    _ => null,
  };
  final windowsError =
      nativeCode != null &&
          nativeCode >= -0x80000000 &&
          nativeCode <= 0xffffffff
      ? nativeCode
      : null;
  final observedStatus =
      answeredStatus ??
      (error is ApiException ? error.observedHttpStatus : null);
  final httpStatus =
      observedStatus != null && observedStatus >= 100 && observedStatus <= 599
      ? observedStatus
      : null;
  // Dart's TLS osError code belongs to the TLS implementation, not Win32.
  // Only a canonical reason from its bounded allowlist reaches the UI.
  final tlsReason = error is TlsException
      ? DiagnosticLog.tlsFailureReason(error)
      : null;
  return _LocalDiagnosticApiFailure(code, windowsError, httpStatus, tlsReason);
}

final _diagnosticApiFailures = Expando<_LocalDiagnosticApiFailure>();
final _diagnosticNativeFailures = Expando<_LocalDiagnosticApiFailure>();

Map<String, Object?> _unavailableCollection(
  String status, {
  int? windowsError,
}) => {
  'status': status,
  'truncated': false,
  'discarded_lines': 0,
  if (windowsError != null && windowsError >= 0 && windowsError <= 0xffffffff)
    'win32_error': windowsError,
};

class DiagnosticDeliveryView {
  const DiagnosticDeliveryView(
    this.id,
    this.status, {
    this.pending = false,
    this.retryable = false,
    this.waiting = false,
  });
  final String id;
  final String status;
  final bool pending;
  final bool retryable;

  /// [status] counts down the seconds left before the next attempt.
  final bool waiting;
}

extension AppDiagnostics on AppController {
  List<DiagnosticDeliveryView> get diagnosticDeliveries => [
    for (final report in diagnostics.pendingReports)
      DiagnosticDeliveryView(
        report.reportId,
        diagnostics.sendingReportId == report.reportId
            ? 'Envoi en cours…'
            : _suspendedDelivery(report) ??
                  (report.terminalCode != null
                      ? 'Envoi arrêté. Consultez l’assistance.'
                      : _delayShown(report)
                      ? 'Réessayez dans ${_waitSeconds(report.reportId)} secondes.'
                      : 'Rapport en attente d’envoi.'),
        pending: true,
        retryable:
            report.terminalCode == null &&
            !report.pausedForAuth &&
            profile != null &&
            !diagnostics.isSending,
        waiting: _delayShown(report),
      ),
    for (final receipt in diagnostics.receipts)
      DiagnosticDeliveryView(receipt.reportId, 'Rapport reçu par le serveur.'),
  ];

  /// What the user must do for a queued report that no longer leaves on its
  /// own, or null.
  String? _suspendedDelivery(QueuedDiagnosticReport report) =>
      diagnostics.sendingReportId == report.reportId
      ? null
      : report.pausedForAuth
      ? 'Envoi suspendu : reconnectez-vous au même compte.'
      : report.terminalCode == null &&
            report.automaticAttempts >= 5 &&
            diagnostics.requestedDelay(report.reportId) == null
      ? 'Envoi suspendu : réessayez manuellement.'
      : null;

  bool _delayShown(QueuedDiagnosticReport report) =>
      diagnostics.sendingReportId != report.reportId &&
      !report.pausedForAuth &&
      report.terminalCode == null &&
      diagnostics.requestedDelay(report.reportId) != null;

  int _waitSeconds(String reportId) =>
      ((diagnostics.requestedDelay(reportId)?.inMilliseconds ?? 0) / 1000)
          .ceil();

  bool get canRunDiagnostic =>
      !_disposed &&
      !diagnosticRunning &&
      !diagnosticRepairRunning &&
      !isConnectionBusy &&
      !_session.isSigningOut &&
      !_automaticReconnectInProgress &&
      !isLocationMigrationActive;

  /// The failed report, unless the collection announced it itself.
  DiagnosticsFailure? get _reportFailure {
    final failure = diagnostics.lastFailure;
    return const {
          'diagnostic_collection_failed',
          'diagnostic_collection_unavailable',
          'diagnostic_cancelled',
        }.contains(failure?.code)
        ? null
        : failure;
  }

  DiagnosticsFailure? get _shownDiagnosticFailure =>
      _reportFailure ?? diagnostics.backgroundFailure;

  String? get diagnosticDeliveryError {
    final failure = _reportFailure;
    if (failure == null) {
      return switch (diagnostics.backgroundFailure?.code) {
        null => null,
        'diagnostic_environment_invalid' =>
          'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
        _ => 'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.',
      };
    }
    return switch (failure.code) {
      'diagnostic_queue_full' => 'Trop de rapports attendent déjà leur envoi. Annulez-en un, puis relancez le diagnostic.',
      'diagnostic_expired' => 'Ce rapport a plus de 24 heures et ne peut plus être envoyé. Relancez le diagnostic.',
      'diagnostic_cancel_failed' => 'Ce choix n’a pas pu être enregistré. Il pourrait être perdu au redémarrage. Réessayez.',
      'diagnostic_preparation_failed' =>
        'Le diagnostic est incomplet. Réessayez.',
      _ => 'Le rapport n’a pas pu être envoyé ou enregistré. Cela ne change pas l’état du VPN.',
    };
  }

  String? get diagnosticDeliveryCode {
    final value = _shownDiagnosticFailure?.code;
    return value == null
        ? null
        : diagnosticCodes.contains(value) ||
              _localDiagnosticCodes.contains(value) ||
              const {
                'invalid_diagnostic',
                'diagnostic_conflict',
                'diagnostic_too_large',
                'diagnostic_quota_exceeded',
                'diagnostics_unavailable',
                'diagnostic_content_unavailable',
                'diagnostic_session_required',
                'diagnostics_storage_failed',
                'diagnostic_delivery_unknown',
                'diagnostic_rate_limited',
                'diagnostic_queue_full',
                'diagnostic_expired',
                'diagnostic_consent_required',
                'diagnostic_not_found',
                'diagnostic_not_ready',
                'diagnostics_busy',
                'diagnostics_stale_session',
                'diagnostic_account_changed',
                'diagnostic_cancel_failed',
                'diagnostic_environment_invalid',
                'diagnostic_preparation_failed',
                'diagnostic_collection_failed',
                'diagnostic_cancelled',
                'broker_unavailable',
                'runtime_detection_failed',
              }.contains(value)
        ? value
        : 'unknown_error';
  }

  int? get diagnosticDeliveryHttpStatus {
    final value = _shownDiagnosticFailure?.httpStatus;
    return value != null && value >= 100 && value <= 599 ? value : null;
  }

  String? get diagnosticPreview => preparedDiagnosticReport == null
      ? null
      : const JsonEncoder.withIndent('  ')
            .convert(preparedDiagnosticReport!.json);

  /// The complete support report merges the persisted and current app trace
  /// with native evidence; this getter remains for internal compatibility.

  String get diagnosticLocalExport =>
      diagnosticPreview ??
      const JsonEncoder.withIndent('  ').convert({
        'status': 'not_collected',
        if (_diagnosticSupport != null) 'support': _diagnosticSupport,
      });

  bool get canRunCompleteDiagnostic =>
      !_disposed &&
      !diagnosticRunning &&
      !diagnosticRepairRunning &&
      !diagnosticExportRunning &&
      !diagnosticSendRunning &&
      !_completeDiagnosticRunning &&
      !_session.isSigningOut;

  /// The current complete diagnostic was collected for the signed-in account
  /// and has not been handed to delivery yet.
  bool get hasUnsentCompleteDiagnostic {
    final report = preparedDiagnosticReport;
    final account = profile?.userId;
    return report != null &&
        account != null &&
        report.reportId == _unsentCompleteDiagnosticId &&
        account == _unsentCompleteDiagnosticAccount &&
        !diagnostics.pendingReports.any((r) => r.reportId == report.reportId) &&
        !diagnostics.receipts.any((r) => r.clientReportId == report.reportId);
  }

  bool get canSendCompleteDiagnostic =>
      hasUnsentCompleteDiagnostic && canRunCompleteDiagnostic;

  Future<String> collectLocalDiagnosticExport() {
    final existing = _diagnosticExport;
    if (existing != null) return existing;
    final future = _collectCompleteDiagnosticExport();
    _diagnosticExport = future;
    return future;
  }

  Future<String> _collectCompleteDiagnosticExport() async {
    diagnosticExportRunning = true;
    _clearDiagnosticPresentation();
    _notifyDiagnosticView();
    try {
      if (canRunDiagnostic) {
        await runUserDiagnostic();
      } else {
        final generation = _diagnosticGeneration;
        final support = await _collectCompleteSupport(report: 'busy');
        if (!_disposed && generation == _diagnosticGeneration) {
          _diagnosticSupport = support;
          preparedDiagnosticReport = diagnostics.prepareManualReport(
            snapshot: {
              'protocol': _diagnosticProtocol,
              'state': _diagnosticState,
              'snapshot': {'kill_switch_requested': killSwitchEnabled},
              'windows': {'support': support},
            },
          );
        }
      }
      return diagnosticLocalExport;
    } finally {
      _diagnosticExport = null;
      diagnosticExportRunning = false;
      _notifyDiagnosticView();
    }
  }

  Future<void> runCompleteDiagnostic() async {
    if (!canRunCompleteDiagnostic) return;
    _completeDiagnosticRunning = true;
    try {
      await _runCompleteDiagnostic();
    } finally {
      _completeDiagnosticRunning = false;
      _notifyDiagnosticView();
    }
  }

  Future<void> _runCompleteDiagnostic() async {
    final account = profile?.userId;
    final sessionEpoch = _session.epoch;
    final canCheck = canRunDiagnostic;
    await collectLocalDiagnosticExport();
    if (_disposed ||
        _session.isSigningOut ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId) {
      return;
    }
    final report = preparedDiagnosticReport;
    if (report != null && account != null) {
      // The complete report (logs, traffic counters) is tagged "manual", the
      // only consent its server contract accepts: it therefore stays on this
      // device until the user explicitly sends it, whatever the automatic
      // setting, which covers only the short error reports.
      _unsentCompleteDiagnosticId = report.reportId;
      _unsentCompleteDiagnosticAccount = account;
    }
    if (report == null || canCheck && diagnosticResults == null) {
      diagnosticMessage = 'Le diagnostic est incomplet. Réessayez.';
    } else if (diagnosticResults == null) {
      diagnosticMessage = 'Les vérifications n’ont pas pu être faites pendant l’opération en cours. Attendez qu’elle se termine, puis relancez le diagnostic.';
    } else if (account == null) {
      // Signing in clears this report: only a later one can be sent.
      diagnosticMessage = 'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier. Pour en envoyer un, connectez-vous à votre compte, puis relancez le diagnostic.';
    } else {
      diagnosticMessage = 'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier ou l’envoyer à l’assistance.';
    }
    _notifyDiagnosticView();
  }

  /// Sends, once, the complete diagnostic just collected: only this explicit
  /// action sends it (tagged manual), whatever the automatic setting. A new
  /// diagnostic run is required to send again.
  Future<void> sendCompleteDiagnostic() =>
      _askedOfReports(_sendCompleteDiagnostic);

  /// The failure of another report stays on screen after a press that
  /// succeeds: it is not its answer.
  Future<void> _askedOfReports(Future<void> Function() action) =>
      _asked(Asked.reports, () async {
        final press = nextMoment();
        await action();
        if (diagnostics.lastFailureAt > press) diagnosticFailureAnswer = press;
      });

  Future<void> _sendCompleteDiagnostic() async {
    if (!canSendCompleteDiagnostic) return;
    final report = preparedDiagnosticReport!;
    final account = profile!.userId;
    final sessionEpoch = _session.epoch;
    _unsentCompleteDiagnosticId = null;
    _unsentCompleteDiagnosticAccount = null;
    diagnosticSendRunning = true;
    _notifyDiagnosticView();
    try {
      await _deliverCompleteDiagnostic(
        report,
        account: account,
        sessionEpoch: sessionEpoch,
      );
    } finally {
      diagnosticSendRunning = false;
      _notifyDiagnosticView();
    }
  }

  Future<void> _deliverCompleteDiagnostic(
    FrozenDiagnosticReport report, {
    required String account,
    required int sessionEpoch,
  }) async {
    final received = await diagnostics.sendPreparedReport(report);
    if (_disposed ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId ||
        !identical(preparedDiagnosticReport, report)) {
      return;
    }
    _pendingCompleteDiagnosticId = report.reportId;
    _refreshDiagnosticDelivery(received: received, initial: true);
  }

  Future<Map<String, Object?>> _collectCompleteSupport({
    required String report,
  }) async {
    // Both are read at the same time.
    final applicationFuture = _collectApplicationLog();
    final nativeFuture = _collectNativeLog();
    final application = await applicationFuture;
    final native = await nativeFuture;
    final observation =
        native['observation'] as Map<String, Object?>? ?? const {};
    final nativeLog =
        observation['native_log'] as Map<String, Object?>? ??
        _unavailableCollection('unavailable');
    final timeline = <Map<String, Object?>>[];
    Map<String, Object?> addLog(String source, Map<String, Object?> value) {
      final metadata = Map.of(value);
      final events = metadata.remove('events') as List? ?? const [];
      var discarded = metadata['discarded_lines'] as int;
      for (final event in events) {
        final safe = source == 'application'
            ? LocalDiagnosticTrace.supportEvent(event as Map)
            : DiagnosticSupport.sanitizeNativeEvent(event);
        if (safe == null) {
          discarded++;
        } else {
          timeline.add({'source': source, ...safe});
        }
      }
      metadata['discarded_lines'] = discarded.clamp(0, 1000000);
      return metadata;
    }

    final applicationMetadata = addLog('application', application);
    final nativeMetadata = addLog('native', nativeLog);
    timeline.sort((a, b) {
      final order = DateTime.parse(a['timestamp'] as String)
          .compareTo(DateTime.parse(b['timestamp'] as String));
      return order != 0 ? order : jsonEncode(a).compareTo(jsonEncode(b));
    });
    return DiagnosticSupport.validate({
      'schema_version': 1,
      'collected_at': _now().toUtc().toIso8601String(),
      'collection': {
        'report': report,
        'application_log': applicationMetadata,
        'native': native['collection'],
        'native_log': nativeMetadata,
      },
      if (observation['environment'] != null)
        'environment': observation['environment'],
      if (observation['service'] != null) 'service': observation['service'],
      if (observation['runtime'] != null) 'runtime': observation['runtime'],
      'timeline': timeline,
    });
  }

  Future<Map<String, Object?>> _collectApplicationLog() async {
    try {
      return await LocalDiagnosticTrace.collect(
        currentLines: DiagnosticLog.recentLines,
      ).timeout(const Duration(seconds: 3));
    } on TimeoutException {
      return {..._unavailableCollection('timeout'), 'events': <Object?>[]};
    } catch (_) {
      return {..._unavailableCollection('read_failed'), 'events': <Object?>[]};
    }
  }

  Future<Map<String, Object?>> _collectNativeLog() async {
    try {
      final value = await _diagnosticsBridge.collectLocalDiagnostics().timeout(
        const Duration(seconds: 5),
      );
      return {
        'observation': value,
        'collection': value['collection'] ?? _unavailableCollection('ok'),
      };
    } on TimeoutException {
      return {'collection': _unavailableCollection('timeout')};
    } on FormatException {
      return {'collection': _unavailableCollection('rejected')};
    } on TypeError {
      return {'collection': _unavailableCollection('rejected')};
    } on PlatformException catch (error) {
      final details = error.details;
      final code = details is Map ? details['win32_error'] : null;
      return {
        'collection': _unavailableCollection(
          'unavailable',
          windowsError: code is int ? code : null,
        ),
      };
    } catch (_) {
      return {'collection': _unavailableCollection('unavailable')};
    }
  }

  Object get _diagnosticVpnState => (
    _connectionStateMachine.generation,
    vpnStatus,
    activeProtocol,
    _retainedProtectionProtocol,
    _retainedProtectionBlocksTraffic,
    runtimeOwnedByAnotherUser,
    killSwitchEnabled,
  );

  /// When the shown checks were made.
  DateTime? get diagnosticCheckedAt =>
      diagnosticResults == null ? null : _diagnosticObservation?.at;

  /// The VPN is no longer in the state the shown checks describe.
  bool get diagnosticOutdated =>
      diagnosticCheckedAt != null &&
      _diagnosticObservation!.vpn != _diagnosticVpnState;

  List<DiagnosticCheckView> get diagnosticChecks {
    final values = diagnosticResults?['checks'];
    if (values is! List) return const [];
    final checks = values
        .whereType<Map>()
        .map(
          (check) => DiagnosticCheck.fromMap(Map<String, Object?>.from(check)),
        )
        .toList(growable: false);
    final runtime = diagnosticResults?['runtime'];
    final snapshot = diagnosticResults?['snapshot'];
    // FuzeVPN's own protection can hold traffic without a live runtime; its
    // skipped checks then prove nothing about the policy Windows enforces.
    final protectionHeld =
        requiresExplicitDisconnect && vpnStatus != VpnStatus.connected;
    // Only a protection read as blocking may be said to block: it can also be
    // partial, or unread after an unconfirmed disconnection.
    final trafficBlocked =
        vpnStatus == VpnStatus.blocked || _retainedProtectionBlocksTraffic;
    final presence = runtime is Map ? runtime['presence'] : null;
    // A skipped tunnel check proves that no tunnel is active, unless the
    // runtime belongs to another Windows user.
    final tunnelSkipped =
        !protectionHeld &&
        (presence == 'present' || presence == 'absent') &&
        !(runtime is Map && runtime['owned_by_another_user'] == true) &&
        checks.any(
          (check) =>
              check.id == 'tunnel_connection' && check.result == 'skipped',
        );
    // Only a present runtime with readable filters proves that nothing else
    // is enforced; an absent one may have left a persisted policy.
    final noTunnel = tunnelSkipped && presence == 'present';
    final killSwitchOff =
        snapshot is Map && snapshot['kill_switch_requested'] == false;
    return checks
        .map((check) {
          final failure = check.id == 'api_reachability'
              ? _diagnosticApiFailures[this]
              : check.id == 'service_availability'
              ? _diagnosticNativeFailures[this]
              : null;
          final code = _localDiagnosticCode(failure?.code ?? check.code);
          return DiagnosticCheckView(
            _diagnosticCheckLabel(check, code, failure?.httpStatus),
            check.result,
            id: check.id,
            code: code,
            windowsError: failure?.windowsError,
            httpStatus: failure?.httpStatus,
            tlsReason: failure?.tlsReason,
            note: check.result != 'skipped'
                ? null
                : switch (check.id) {
                    'tunnel_connection' when tunnelSkipped =>
                      'Aucun tunnel VPN n’est actif.',
                    'kill_switch' || 'connectivity'
                        when protectionHeld && !trafficBlocked =>
                      // This account cannot disconnect another one's VPN.
                      runtimeOwnedByAnotherUser
                          ? AppController._otherSessionMessage
                          : _retainedProtectionProtocol != null
                          ? blockNotice(_partialProtectionMessage)
                          : AppController._unknownProtectionMessage,
                    'kill_switch' || 'connectivity'
                        when protectionHeld && !killSwitchOff =>
                      blockNotice('Trafic bloqué par le kill switch'),
                    'kill_switch' when killSwitchOff && !protectionHeld =>
                      'Désactivé',
                    'kill_switch' ||
                    'driver_availability' ||
                    'service_availability' when noTunnel =>
                      'Nécessite une connexion VPN active.',
                    _ => null,
                  },
          );
        })
        .toList(growable: false);
  }

  bool get canRepairDiagnosticCleanup {
    final runtime = diagnosticResults?['runtime'];
    return !isConnectionBusy &&
        !_session.isSigningOut &&
        !runtimeOwnedByAnotherUser &&
        !diagnosticRepairRunning &&
        runtime is Map &&
        runtime['presence'] == 'present' &&
        runtime['cleanup_eligible'] == true &&
        runtime['owned_by_another_user'] == false;
  }

  void _refreshDiagnosticDelivery({
    bool received = false,
    bool initial = false,
  }) {
    final id = _pendingCompleteDiagnosticId;
    if (id == null || preparedDiagnosticReport?.reportId != id) return;
    final pending = diagnostics.pendingReports
        .where((report) => report.reportId == id)
        .firstOrNull;
    if (received || diagnostics.receipts.any((r) => r.clientReportId == id)) {
      diagnosticMessage = 'Diagnostic complet transmis à l’assistance.';
    } else if (pending != null && pending.terminalCode == null) {
      diagnosticMessage =
          _suspendedDelivery(pending) ??
          'Diagnostic complet conservé, en attente d’envoi.';
      return;
    } else if (diagnostics.isCancelled(id)) {
      // Not a failure: what the cancellation came to is said by itself.
      diagnosticMessage = null;
    } else if (initial || pending != null) {
      diagnosticMessage = 'Le diagnostic complet n’a pas pu être transmis. Consultez le code d’erreur.';
    } else {
      // The report expired or was removed from the queue.
      diagnosticMessage = null;
    }
    _pendingCompleteDiagnosticId = null;
  }

  void _onDiagnosticsChanged() {
    if (_disposed) return;
    _refreshDiagnosticDelivery();
    _notifyDiagnosticView();
  }

  void _clearDiagnosticPresentation() {
    diagnosticResults = null;
    _diagnosticObservation = null;
    preparedDiagnosticReport = null;
    _diagnosticSupport = null;
    diagnosticMessage = null;
    _unsentCompleteDiagnosticId = null;
    _unsentCompleteDiagnosticAccount = null;
    _pendingCompleteDiagnosticId = null;
  }

  void _bindDiagnosticSession() {
    final account = profile?.userId;
    if (account == null || _disposed || _session.isSigningOut) return;
    if (diagnostics.accountId != account) {
      _diagnosticGeneration++;
      _clearDiagnosticPresentation();
    }
    final epoch = _session.epoch;
    unawaited(_loadDiagnosticEnvironment());
    unawaited(
      diagnostics.sessionChanged(
        accountId: account,
        tokenProvider: () async {
          if (_disposed ||
              _session.isSigningOut ||
              epoch != _session.epoch ||
              profile?.userId != account) {
            return null;
          }
          final token = await _accessToken();
          return _disposed ||
                  _session.isSigningOut ||
                  epoch != _session.epoch ||
                  profile?.userId != account
              ? null
              : token;
        },
      ),
    );
  }

  Future<void> _loadDiagnosticEnvironment() async {
    try {
      final env = await const WindowsUpdateBridge().getEnvironment();
      if (_disposed) return;
      _updateDiagnosticEnvironment(env);
    } catch (_) {
      /* The collection remains independent of startup. */
    }
  }

  Map<String, Object?> _updateDiagnosticEnvironment(
    WindowsUpdateEnvironment environment,
  ) {
    final fields = <String, Object?>{
      'architecture': environment.arch,
      'os_family': 'windows',
      'os_major': environment.windowsBuild >= 22000 ? 11 : 10,
      'windows_build': environment.windowsBuild,
      'installation_mode': environment.installationMode.name,
    };
    diagnostics.updateEnvironment(
      appVersion: environment.version.toString(),
      environment: fields,
    );
    return fields;
  }

  void _suspendDiagnostics({required bool purge}) {
    _diagnosticGeneration++;
    _clearDiagnosticPresentation();
    unawaited(diagnostics.suspendSession(purge: purge));
  }

  Future<void> _resumeDiagnostics() async {
    try {
      await diagnostics.resumePending();
    } catch (_) {
      /* Best effort. */
    }
  }

  Future<bool> setDiagnosticAutomaticConsent(bool value) async {
    if (profile == null || _session.isSigningOut || _disposed) return false;
    final saved = await diagnostics.setAutomaticConsent(value);
    if (!_disposed) _notifyDiagnosticView();
    return saved;
  }

  String get _diagnosticProtocol =>
      switch (activeProtocol ?? _retainedProtectionProtocol ?? vpnProtocol) {
        VpnProtocol.openVpn => 'openvpn',
        VpnProtocol.wireGuard || VpnProtocol.stealth => 'wireguard',
        // The v1 vocabulary cannot identify AmneziaWG. Its broker is shared.
        VpnProtocol.amneziaWg => 'unknown',
      };

  String get _diagnosticState => switch (vpnStatus) {
    VpnStatus.preparing || VpnStatus.connecting => 'connecting',
    VpnStatus.blocked => 'degraded',
    _ => vpnStatus.name,
  };

  Future<Map<String, Object?>> _collectDiagnosticSnapshot() async {
    final generation = _diagnosticGeneration;
    var protocol = _diagnosticProtocol;
    final result = <String, Object?>{};
    try {
      final environment = await const WindowsUpdateBridge()
          .getEnvironment()
          .timeout(const Duration(seconds: 3));
      result['environment'] = _updateDiagnosticEnvironment(environment);
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: 'failed',
        stage: 'diagnostic_environment',
        error: error,
      );
      /* Environment remains unknown, never guessed from UI. */
    }
    _requireCurrentDiagnostic(generation);
    await _addNativeSnapshot(result);
    _requireCurrentDiagnostic(generation);
    final runtime = result['runtime'];
    if (protocol != 'unknown' &&
        runtime is Map &&
        const {'openvpn', 'wireguard'}.contains(runtime['protocol'])) {
      protocol = runtime['protocol'] as String;
    }
    final checks = <Object?>[...?result['checks'] as List?];
    var (:check, :connectivity, :connectivityCode) =
        await _measureApiReachability();
    _requireCurrentDiagnostic(generation);
    checks.add(check);
    // While FuzeVPN's filters hold traffic, or may hold it, they decide this
    // request, so it says nothing about the Internet connection itself.
    if (requiresExplicitDisconnect && vpnStatus != VpnStatus.connected) {
      connectivity = 'skipped';
      connectivityCode = null;
    }
    checks.add(
      DiagnosticCheck(
        id: 'connectivity',
        result: connectivity,
        code: connectivityCode,
      ).toJson(),
    );
    final snapshot = <String, Object?>{
      ...?result['snapshot'] as Map<String, Object?>?,
      'kill_switch_requested': killSwitchEnabled,
    };
    result.addAll({
      'checks': checks,
      'snapshot': snapshot,
      'protocol': protocol,
      'state': _diagnosticState,
    });
    return result;
  }

  void _requireCurrentDiagnostic(int generation) {
    if (_disposed || generation != _diagnosticGeneration || isConnectionBusy) {
      throw const DiagnosticsFailure('diagnostic_cancelled');
    }
  }

  /// Adds what the native runner measured, or why it could not be asked.
  Future<void> _addNativeSnapshot(Map<String, Object?> result) async {
    _diagnosticNativeFailures[this] = null;
    try {
      final native = await _diagnosticsBridge.collectSnapshot().timeout(
        DiagnosticsBridge.snapshotTimeout,
      );
      result.addAll(native);
      final runtime = native['runtime'];
      if (runtime is Map && runtime['collection_pending'] == true) {
        // The service answered but its passive reads did not end in time:
        // keep the answer, and say why the other measures are missing.
        await DiagnosticLog.record(
          area: 'runtime_state',
          event: 'failed',
          stage: 'native_snapshot',
          code: 'request_timeout',
        );
        result['checks'] = <Object?>[
          for (final check in native['checks'] as List? ?? const [])
            check is Map && check['result'] == 'unknown'
                ? {'code': 'request_timeout', ...check}
                : check,
        ];
      }
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: 'failed',
        stage: 'native_snapshot',
        error: error,
      );
      final details = error is PlatformException ? error.details : null;
      final nativeCode = details is Map ? details['win32_error'] : null;
      final windowsError =
          nativeCode is int && nativeCode >= 0 && nativeCode <= 0xffffffff
          ? nativeCode
          : null;
      final code = _localDiagnosticCode(
        error is PlatformException
            ? error.code
            : error is TimeoutException
            ? 'request_timeout'
            : 'native_bridge_unavailable',
      )!;
      _diagnosticNativeFailures[this] = _LocalDiagnosticApiFailure(
        code,
        windowsError,
        null,
        null,
      );
      result['runtime'] = <String, Object?>{'presence': 'unknown'};
      result['checks'] = <Object?>[
        {
          'id': 'service_availability',
          'result': 'unknown',
          'code': diagnosticCode(code),
        },
        {'id': 'tunnel_connection', 'result': 'unknown'},
        {'id': 'kill_switch', 'result': 'unknown'},
      ];
    }
  }

  Future<({Object? check, String connectivity, String? connectivityCode})>
  _measureApiReachability() async {
    final clock = Stopwatch()..start();
    _diagnosticApiFailures[this] = null;
    // The same unauthenticated request measures Internet access: any HTTP
    // reply proves it, only a network-level failure disproves it, and a local
    // resolver, broker or storage failure leaves it unmeasured.
    int? locationsStatus;
    try {
      await _api.diagnosticLocations((status) => locationsStatus = status);
      return (
        check: DiagnosticCheck(
          id: 'api_reachability',
          result: 'passed',
          durationMs: clock.elapsedMilliseconds,
          ageMs: 0,
        ).toJson(),
        connectivity: 'passed',
        connectivityCode: null,
      );
    } catch (error) {
      final failure = _apiFailureOf(error, locationsStatus);
      _diagnosticApiFailures[this] = failure;
      final _LocalDiagnosticApiFailure(:code, :httpStatus) = failure;
      final localUnavailable =
          httpStatus == null &&
          (error is PlatformException ||
              error is ApiException && error.localErrorCode != null ||
              const {
                'Moteur VPN',
                'Stockage protégé',
                'Résolution réseau',
                'Autorisations',
                'Vérification technique',
              }.contains(_diagnosticApiCheckLabel(code, null)) ||
              code == 'api_transport_unsupported' ||
              code == 'unknown_error' ||
              code == 'unexpected_error');
      var connectivity = 'skipped';
      String? connectivityCode;
      if (httpStatus != null) {
        connectivity = 'passed';
      } else if (!localUnavailable &&
          // A closed exchange had a connection: it does not disprove access.
          error is! HttpException &&
          const {
            'network_unreachable',
            'network_error',
            'network_unavailable',
            'network_timeout',
            'request_timeout',
          }.contains(code)) {
        connectivity = 'failed';
        connectivityCode = code;
      }
      return (
        check: DiagnosticCheck(
          id: 'api_reachability',
          result: localUnavailable ? 'unknown' : 'failed',
          code: code == 'runtime_detection_failed'
              ? 'runtime_status_unavailable'
              : code,
          durationMs: clock.elapsedMilliseconds,
          ageMs: 0,
        ).toJson(),
        connectivity: connectivity,
        connectivityCode: connectivityCode,
      );
    }
  }

  Future<void> runUserDiagnostic({bool send = false}) async {
    if (!canRunDiagnostic) return;
    final generation = ++_diagnosticGeneration;
    final account = profile?.userId;
    diagnosticRunning = true;
    _clearDiagnosticPresentation();
    _notifyDiagnosticView();
    final vpn = _diagnosticVpnState;
    try {
      final snapshot = await diagnostics.runChecks();
      if (_disposed || generation != _diagnosticGeneration) return;
      _diagnosticObservation = (at: _now(), vpn: vpn);
      final support = await _collectCompleteSupport(
        report: snapshot == null ? 'failed' : 'ok',
      );
      if (_disposed || generation != _diagnosticGeneration) return;
      _diagnosticSupport = support;
      final completeSnapshot = <String, Object?>{
        ...?snapshot,
        if (snapshot == null) 'protocol': _diagnosticProtocol,
        if (snapshot == null) 'state': _diagnosticState,
        'windows': {
          ...?snapshot?['windows'] as Map<String, Object?>?,
          'support': support,
        },
      };
      diagnosticResults = snapshot == null ? null : completeSnapshot;
      preparedDiagnosticReport = diagnostics.prepareManualReport(
        snapshot: completeSnapshot,
      );
      diagnosticMessage = snapshot == null
          ? 'Le diagnostic est incomplet. Réessayez.'
          : 'Diagnostic terminé. Consultez les résultats ci-dessous.';
      diagnosticRunning = false;
      _notifyDiagnosticView();
      if (send &&
          account != null &&
          account == profile?.userId &&
          preparedDiagnosticReport != null) {
        unawaited(diagnostics.sendPreparedReport(preparedDiagnosticReport!));
      }
    } catch (_) {
      if (!_disposed && generation == _diagnosticGeneration) {
        diagnosticMessage = 'Le diagnostic est incomplet. Réessayez.';
      }
    } finally {
      if (!_disposed) {
        diagnosticRunning = false;
        _notifyDiagnosticView();
      }
    }
  }

  Future<void> retryDiagnostic(String id) =>
      _askedOfReports(() => diagnostics.retry(id));
  Future<void> cancelDiagnostic(String id) =>
      _askedOfReports(() => diagnostics.cancel(id));

  Future<void> repairDiagnosticCleanup() async {
    if (!canRepairDiagnosticCleanup || diagnosticRunning) return;
    final sessionEpoch = _session.epoch;
    final account = profile?.userId;
    diagnosticRepairRunning = true;
    final stopwatch = Stopwatch()..start();
    var confirmed = false;
    final protocol =
        activeProtocol ?? _retainedProtectionProtocol ?? vpnProtocol;
    _notifyDiagnosticView();
    try {
      await _runConnectionCommand(
        (operationId) async {
          _transitionConnection(operationId, VpnStatus.disconnecting);
          // "Finish the disconnection" is an explicit stop, like Disconnect:
          // nothing reconnects on its own afterwards, neither the automatic
          // reconnection, a migration's reconnection nor the launch one.
          _userStoppedVpn = true;
          _deferredStartupAutoConnect = false;
          _migration.reconnectProtocol = null;
          _cancelAutomaticReconnect();
          try {
            await _disconnectActiveTunnel();
            final states = await Future.wait([
              _safe<bool>(_wireguard.isConnected()),
              _safe<bool>(_openVpn.isConnected()),
              _safe<NetworkProtectionStatus>(
                _wireguard.networkProtectionStatus(),
              ),
              _safe<NetworkProtectionStatus>(
                _openVpn.networkProtectionStatus(),
              ),
            ]);
            confirmed =
                states[0] == false &&
                states[1] == false &&
                states[2] is NetworkProtectionStatus &&
                states[3] is NetworkProtectionStatus &&
                !(states[2] as NetworkProtectionStatus).active &&
                !(states[3] as NetworkProtectionStatus).active &&
                !(states[2] as NetworkProtectionStatus).ownedByAnotherUser &&
                !(states[3] as NetworkProtectionStatus).ownedByAnotherUser;
            if (!_acceptConnectionOperation(operationId)) {
              confirmed = false;
              return;
            }
            if (confirmed) {
              confirmed = _markNativeDisconnected(operationId: operationId);
            } else {
              await _restoreNetworkStateAfterFailedDisconnect(
                protocol,
                operationId: operationId,
              );
            }
          } catch (_) {
            await _restoreNetworkStateAfterFailedDisconnect(
              protocol,
              operationId: operationId,
            );
          }
        },
        initialState: vpnStatus == VpnStatus.disconnected
            ? VpnStatus.preparing
            : VpnStatus.disconnecting,
        // This cleanup only disconnects: an explicit stop joins it.
        cancellable: false,
      );
    } finally {
      diagnosticRepairRunning = false;
    }
    stopwatch.stop();
    if (_disposed ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId ||
        _session.isSigningOut) {
      return;
    }
    // A competing connection can make the recollection unavailable. Clear the
    // previous result and require this recollection's generation before adding
    // repair evidence, rather than attaching it to a stale snapshot.
    final previousDiagnosticGeneration = _diagnosticGeneration;
    _clearDiagnosticPresentation();
    await runUserDiagnostic();
    if (_disposed ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId ||
        _session.isSigningOut ||
        _diagnosticGeneration != previousDiagnosticGeneration + 1 ||
        diagnosticResults == null) {
      if (!_disposed &&
          sessionEpoch == _session.epoch &&
          account == profile?.userId &&
          !_session.isSigningOut &&
          diagnosticResults == null) {
        diagnosticMessage = 'Le diagnostic est incomplet. Réessayez.';
        _notifyDiagnosticView();
      }
      return;
    }
    diagnosticResults = {
      ...diagnosticResults!,
      'repairs': [
        DiagnosticRepair(
          id: 'cleanup',
          before: 'failed',
          after: confirmed ? 'passed' : 'unknown',
          result: confirmed ? 'passed' : 'failed',
          durationMs: stopwatch.elapsedMilliseconds,
          code: confirmed ? null : 'cleanup_failed',
        ).toJson(),
      ],
    };
    preparedDiagnosticReport = diagnostics.prepareManualReport(
      snapshot: diagnosticResults,
    );
    if (account != null && preparedDiagnosticReport != null) {
      _unsentCompleteDiagnosticId = preparedDiagnosticReport!.reportId;
      _unsentCompleteDiagnosticAccount = account;
    }
    diagnosticMessage = confirmed
        ? 'La déconnexion et le nettoyage sont confirmés.'
        : 'Le nettoyage reste non confirmé.';
    _notifyDiagnosticView();
  }

  void _observeDiagnosticEvent(String area, String event, String? code) {
    if (_disposed ||
        !const {'openvpn', 'wireguard', 'amneziawg'}.contains(area)) {
      return;
    }
    // OpenVPN's generic events are its certificate renewal's steps.
    final renewalStep =
        area == 'openvpn' &&
        const {'started', 'completed', 'attempt_failed'}.contains(event);
    final stage = renewalStep
        ? 'certificate_renewal'
        : _diagnosticStageOf(event);
    final failed = event.endsWith('_failed');
    final cancelled = _expectedRefusalCodes.contains(code);
    final outcome = cancelled
        ? 'cancelled'
        : renewalStep
        ? switch (event) {
            'started' => 'begin',
            'attempt_failed' => 'retry',
            _ => 'end',
          }
        : _diagnosticOutcomeOf(event);
    diagnostics.recordEvent(
      DiagnosticEvent(
        stage: stage,
        event: outcome,
        // A handled step such as openvpn_profile_release_required keeps its
        // code in the local trace only; v1 would report it as unknown_error.
        // Recovered native errors keep their catalogued v1 code. A connect
        // the user cancelled is no error: its local-only code stays out of
        // the report, where v1 would call it unknown_error.
        code: code == connectionCancelledCode
            ? null
            : outcome == 'error' ||
                  outcome == 'cancelled' ||
                  diagnosticCodes.contains(code)
            ? code
            : null,
      ),
    );
    if (failed && !cancelled && code != null && _connectionCommand != null) {
      _diagnosticCandidate = DiagnosticError(
        code: code,
        domain: stage == 'guard_verify' ? 'protection' : 'tunnel',
        operation: _diagnosticOperation,
        stage: stage,
      );
    }
  }

  void _finishDiagnosticOperation(int operationId) {
    if (_disposed ||
        !_acceptConnectionOperation(operationId) ||
        runtimeOwnedByAnotherUser ||
        diagnosticRepairRunning) {
      return;
    }
    // The failure of a Connect is reported even if the recovery goes on.
    if (!_connectionRequestedByUser &&
        _automaticReconnectTimer != null &&
        _automaticReconnectAttempts < AppController._reconnectDelays.length) {
      return;
    }
    // The slow attempts that follow repeat a failure already reported.
    if (_automaticReconnectAttempts > AppController._reconnectDelays.length) {
      return;
    }
    if (vpnStatus != VpnStatus.error &&
        vpnStatus != VpnStatus.blocked &&
        !(_diagnosticOperation == 'disconnect' &&
            _diagnosticCandidate != null)) {
      return;
    }
    final error = _diagnosticCandidate;
    if (error != null) {
      _emitDiagnosticError(error);
    } else if (_automaticReconnectAttempts >=
        AppController._reconnectDelays.length) {
      _emitDiagnosticFailure(
        'tunnel_failure',
        operation: 'restore',
        stage: 'recovery',
      );
    }
  }

  void _emitDiagnosticFailure(
    String code, {
    required String operation,
    required String stage,
    int? httpStatus,
  }) {
    if (const {
      ..._expectedRefusalCodes,
      'update_cancelled',
      'update_busy',
      'update_portable_manual',
      'update_installer_manual',
      'update_changed',
      'update_not_prepared',
    }.contains(code)) {
      return;
    }
    _emitDiagnosticError(
      DiagnosticError(
        code: code,
        operation: operation,
        stage: stage,
        domain: operation == 'update'
            ? 'client'
            : httpStatus != null
            ? 'api'
            : 'tunnel',
        httpStatus: httpStatus,
      ),
    );
  }

  void _emitDiagnosticError(DiagnosticError error) {
    if (_disposed ||
        _session.isSigningOut ||
        profile == null ||
        const {
          'invalid_credentials',
          'unauthorized',
          'session_expired',
          'api_token_expired',
          'rate_limited',
          'device_limit',
          'device_exists',
          'subscription_required',
          'email_verification_required',
          'verification_email_cooldown',
          'invalid_location',
          'openvpn_operation_pending',
          'update_unavailable',
          'update_unsupported',
        }.contains(error.code)) {
      return;
    }
    diagnostics.recordTerminalError(
      error,
      protocol: _diagnosticProtocol,
      state: _diagnosticState,
    );
  }
}
