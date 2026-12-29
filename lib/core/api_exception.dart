// SPDX-License-Identifier: MPL-2.0
part of 'api_client.dart';

/// A deliberately small representation of an API error.
///
/// It keeps only the stable fields the UI is allowed to act upon. Raw
/// responses, credentials and VPN configuration are intentionally discarded.
class ApiException implements Exception, DiagnosticFailureDetails {
  const ApiException({
    required this.statusCode,
    required this.errorCode,
    this.retryAfterSeconds,
    this.serverRequestId,
    this.observedHttpStatus,
    this.localErrorCode,
    this.windowsError,
  });

  final int statusCode;
  final String errorCode;
  final int? retryAfterSeconds;

  /// Bounded support reference returned by an AmneziaWG server failure.
  final String? serverRequestId;

  /// Null for locally synthesized transport failures, not an observed HTTP reply.
  final int? observedHttpStatus;

  /// Allowlisted local failure, never native exception text or credentials.
  final String? localErrorCode;
  final int? windowsError;

  String get diagnosticErrorCode => localErrorCode ?? errorCode;

  @override
  String get diagnosticFailureCode =>
      localErrorCode ??
      (browserAuthTraceCodes.contains(errorCode) ||
              deviceEnrollmentTraceCodes.contains(errorCode)
          ? errorCode
          : diagnosticCode(errorCode));
  @override
  int? get diagnosticWindowsError => windowsError;
  @override
  int? get diagnosticHttpStatus => observedHttpStatus;

  static const _resolverLocalCodes = <String>{
    'api_bootstrap_unavailable',
    'api_resolver_invalid_response',
    'native_bridge_unavailable',
    'native_operation_failed',
    'broker_busy',
    'broker_protocol_error',
    'broker_response_timeout',
    'broker_unavailable',
    'broker_write_failed',
    'maintenance_in_progress',
    'permission_denied',
    'runtime_owned_by_another_user',
    'runtime_detection_failed',
    'runtime_status_unavailable',
    'runtime_unavailable',
    'service_configuration_mismatch',
    'service_unavailable',
  };

  static ApiException _resolverFailure(Object error) {
    String? code;
    int? windowsError;
    if (error is PlatformException &&
        _resolverLocalCodes.contains(error.code)) {
      code = error.code;
      final details = error.details;
      final value = details is Map ? details['win32_error'] : null;
      if (value is int && value >= 0 && value <= 0xffffffff) {
        windowsError = value;
      }
    } else if (error is MissingPluginException) {
      code = 'native_bridge_unavailable';
    } else if (error is FormatException || error is TypeError) {
      code = 'api_resolver_invalid_response';
    } else if (error is TimeoutException) {
      code = 'network_timeout';
    } else {
      code = 'native_operation_failed';
    }
    return ApiException(
      statusCode: 503,
      errorCode: 'api_resolution_unavailable',
      localErrorCode: code,
      windowsError: windowsError,
    );
  }

  /// Something else than the API answered: a filter, a captive portal or a
  /// proxy, with a page of its own and any status. The API names each refusal
  /// with a stable code, and its successes are read before they are believed.
  bool get isForeign =>
      observedHttpStatus != null &&
      (errorCode == _noApiCode || observedHttpStatus != statusCode);

  /// The status of the API itself, null when it did not answer. Whatever lasts
  /// (a record erased, an operation given up, a pause, what is said of a device
  /// or of a protocol) depends on this one, never on [observedHttpStatus].
  int? get apiStatus => isForeign ? null : observedHttpStatus;

  static const _noApiCode = 'api_error';
  static const _longestForeignWaitSeconds = 60;

  /// An intermediary status or an inconsistent body cannot revoke a session.
  bool get isUnauthorized =>
      statusCode == HttpStatus.unauthorized && errorCode == 'unauthorized';

  factory ApiException.fromResponse({
    required int statusCode,
    required String body,
    String? retryAfterHeader,
    bool keepServerRequestId = false,
    DateTime? now,
  }) {
    var errorCode = _noApiCode;
    int? retryAfterSeconds = _retryAfter(retryAfterHeader, now: now);
    String? serverRequestId;
    try {
      final decoded = jsonDecode(body);
      if (decoded is Map<String, dynamic>) {
        final candidate = decoded['error'];
        if (candidate is String && _isStableErrorCode(candidate)) {
          errorCode = candidate;
        }
        retryAfterSeconds ??= _retryAfterValue(decoded['retry_after_seconds']);
        final reference = decoded['request_id'];
        if (keepServerRequestId &&
            statusCode == HttpStatus.internalServerError &&
            reference is String &&
            RegExp(r'^[A-Za-z0-9_-]{1,64}$').stringMatch(reference) ==
                reference) {
          serverRequestId = reference;
        }
      }
    } catch (_) {
      // A malformed error response is still represented without retaining it.
    }
    if (errorCode == _noApiCode && retryAfterSeconds != null) {
      // Otherwise the wait a filter asks for, a day sometimes, would go on once
      // this PC has left its network.
      retryAfterSeconds = retryAfterSeconds < 1
          ? null
          : retryAfterSeconds.clamp(1, _longestForeignWaitSeconds);
    }
    return ApiException(
      statusCode: statusCode,
      errorCode: errorCode,
      retryAfterSeconds: retryAfterSeconds,
      serverRequestId: serverRequestId,
      observedHttpStatus: statusCode,
    );
  }

  static bool _isStableErrorCode(String value) =>
      RegExp(r'^[a-z0-9_]{1,64}$').hasMatch(value);

  static int? _retryAfter(String? value, {DateTime? now}) {
    if (value == null) return null;
    final numeric = _retryAfterValue(value);
    if (numeric != null) return numeric;
    try {
      final clock = (now ?? DateTime.now()).toUtc();
      final text = value.trim();
      var date = HttpDate.parse(text).toUtc();
      final shortYear = RegExp(
        r'^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), '
        r'\d{2}-[A-Za-z]{3}-(\d{2}) \d{2}:\d{2}:\d{2} GMT$',
      ).firstMatch(text);
      if (shortYear != null) {
        // Dart leaves RFC 850's two-digit year unexpanded. RFC 9110 section
        // 5.6.7 maps it to the most recent matching year at most 50 years ahead.
        final latest = DateTime.utc(
          clock.year + 50,
          clock.month,
          clock.day,
          clock.hour,
          clock.minute,
          clock.second,
          clock.millisecond,
          clock.microsecond,
        );
        var year = ((clock.year + 50) ~/ 100) * 100 + date.year;
        DateTime expand() => DateTime.utc(
          year,
          date.month,
          date.day,
          date.hour,
          date.minute,
          date.second,
        );
        var expanded = expand();
        if (expanded.isAfter(latest)) {
          year -= 100;
          expanded = expand();
        }
        date = expanded;
      }
      final difference = date.difference(clock);
      if (difference <= Duration.zero) return 0;
      // Round up so a fractional remaining second cannot resume an upload early.
      // Pending reports expire within 24 hours; a later date suspends them
      // through their entire remaining lifetime without an unbounded timer.
      final seconds = (difference.inMicroseconds + 999999) ~/ 1000000;
      return seconds > 86400 ? 86400 : seconds;
    } on HttpException {
      return null;
    } on FormatException {
      return null;
    }
  }

  static int? _retryAfterValue(Object? value) {
    if (value is String) {
      final text = value.trim();
      if (!RegExp(r'^[0-9]+$').hasMatch(text)) return null;
      final seconds = int.tryParse(text);
      // An overflowing positive delay still suspends reports through their
      // complete lifetime; it must not turn into the short fallback delay.
      return seconds == null || seconds > 86400 ? 86400 : seconds;
    }
    if (value is int) {
      return value < 0 ? null : (value > 86400 ? 86400 : value);
    }
    if (value is! num ||
        !value.isFinite ||
        value < 0 ||
        value != value.truncateToDouble()) {
      return null;
    }
    return value >= 86400 ? 86400 : value.toInt();
  }

  @override
  String toString() => retryAfterSeconds == null
      ? 'ApiException(statusCode: $statusCode, errorCode: $errorCode)'
      : 'ApiException(statusCode: $statusCode, errorCode: $errorCode, retryAfterSeconds: $retryAfterSeconds)';
}
