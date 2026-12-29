// SPDX-License-Identifier: MPL-2.0
part of 'api_client.dart';

/// A cancellable connection attempt. The factory returns its task immediately
/// so HttpClient's own deadline also covers native DNS resolution and TLS.
class _ResolvedApiConnection {
  _ResolvedApiConnection({
    required this.uri,
    required this.resolve,
    required this.context,
    required this.timeout,
    required this.onFailure,
    this.recoverTlsTrust,
  });

  final Uri uri;
  final Future<List<InternetAddress>> Function() resolve;
  final SecurityContext? context;
  final Duration timeout;
  final void Function() onFailure;
  final Future<SecurityContext?> Function(Uint8List)? recoverTlsTrust;
  bool _cancelled = false;
  final _cancellation = Completer<void>();
  ConnectionTask<RawSocket>? _task;
  RawSocket? _transport;
  Socket? _socket;

  // Where the connection stands, for its trace.
  final int? _traceId = Zone.current[_apiTraceZoneKey] as int?;
  final _timer = Stopwatch();
  String _stage = 'resolution';
  int _attempt = 0;
  String? _family;

  void cancel() {
    _cancelled = true;
    if (!_cancellation.isCompleted) _cancellation.complete();
    _task?.cancel();
    _socket?.destroy();
    _closeTransport();
  }

  void _closeTransport() {
    final transport = _transport;
    _transport = null;
    if (transport != null) {
      unawaited(() async {
        try {
          await transport.close();
        } catch (_) {}
      }());
    }
  }

  void _checkCancelled() {
    if (_cancelled) throw const SocketException('API connection cancelled.');
  }

  static const _shortestAttempt = Duration(seconds: 2);

  /// HttpClient leaves [timeout] to the whole connection, resolution included:
  /// a silent address must leave time for the [others]. The last one may use
  /// all that remains.
  Duration _attemptTimeout(Duration elapsed, int others) {
    if (others == 0) return timeout;
    final share = (timeout - elapsed) ~/ (others + 1);
    return share > _shortestAttempt ? share : _shortestAttempt;
  }

  Future<Socket> connect() async {
    _timer.start();
    final opening = Stopwatch()..start();
    var recoveryAttempted = false;
    var activeContext = context;
    _trace('connection_started', connectionId: _traceId);
    try {
      final addresses = await resolve();
      _trace(
        'resolution_completed',
        count: addresses.length,
        durationMs: _timer.elapsedMilliseconds,
      );
      _checkCancelled();
      Object? lastError;
      final targets = addresses.isEmpty ? <Object>[uri.host] : addresses;
      for (final (index, address) in targets.indexed) {
        final others = targets.length - index - 1;
        var retryAddress = false;
        do {
          retryAddress = false;
          _attempt++;
          Uint8List? rejectedCertificate;
          _family = address is InternetAddress
              ? (address.type == InternetAddressType.IPv6 ? 'ipv6' : 'ipv4')
              : 'system';
          _stage = address is InternetAddress
              ? 'tcp_connect'
              : 'system_dns_and_tcp';
          final started = opening.elapsed;
          final limit = _attemptTimeout(started, others);
          _timer.reset();
          _checkCancelled();
          try {
            _trace('tcp_started');
            _task = await RawSocket.startConnect(address, uri.port);
            // Cancelled before it is awaited, its error belongs to no one.
            _task!.socket.ignore();
            _checkCancelled();
            _transport = await _task!.socket.timeout(limit);
            _trace('tcp_completed', durationMs: _timer.elapsedMilliseconds);
            _checkCancelled();
            _stage = 'tls_handshake';
            _timer.reset();
            _trace('tls_started');
            final handshake = _startHandshake(
              _transport!,
              activeContext,
              onRejected: (certificate) => rejectedCertificate ??= certificate,
            );
            final secure = await handshake.timeout(
              others == 0 ? limit : limit - (opening.elapsed - started),
            );
            _trace('tls_completed', durationMs: _timer.elapsedMilliseconds);
            _socket = _ApiSecureSocket(secure);
            _checkCancelled();
            return _socket!;
          } catch (error) {
            _traceFailure('attempt_failed', error);
            lastError = error;
            _abandonAttempt();
            if (!recoveryAttempted &&
                error is TlsException &&
                DiagnosticLog.tlsFailureReason(error) ==
                    'certificate_issuer_missing' &&
                rejectedCertificate != null &&
                recoverTlsTrust != null) {
              recoveryAttempted = true;
              _checkCancelled();
              final refreshed = await _recoveredContext(rejectedCertificate!);
              _checkCancelled();
              if (refreshed != null) {
                activeContext = refreshed;
                retryAddress = true;
                _trace('tls_retry_started');
              }
            }
          }
        } while (retryAddress);
      }
      throw lastError ?? const SocketException('API connection unavailable.');
    } catch (error) {
      _traceFailure('connection_failed', error);
      onFailure();
      rethrow;
    }
  }

  /// Negotiates TLS on [transport] for the original host name. [onRejected]
  /// receives the certificate that was refused, if it can be examined.
  Future<RawSecureSocket> _startHandshake(
    RawSocket transport,
    SecurityContext? activeContext, {
    required void Function(Uint8List certificate) onRejected,
  }) {
    final handshake = RawSecureSocket.secure(
      transport,
      host: uri.host,
      context: activeContext,
      onBadCertificate: recoverTlsTrust == null
          ? null
          : (certificate) {
              final der = certificate.der;
              if (der.isNotEmpty && der.length <= 65536) {
                onRejected(Uint8List.fromList(der));
              }
              // Inspection never accepts the rejected certificate.
              return false;
            },
    );
    // Keep the raw transport while TLS negotiates: Socket.secure would
    // detach its public TCP wrapper, making destroy() a no-op until the
    // handshake finishes. A late success must also be closed explicitly.
    unawaited(
      handshake.then<void>((secure) {
        if (_cancelled || !identical(_transport, transport)) {
          unawaited(() async {
            try {
              await secure.close();
            } catch (_) {}
          }());
        }
      }, onError: (Object _, StackTrace _) {}),
    );
    return handshake;
  }

  void _abandonAttempt() {
    _task?.cancel();
    _socket?.destroy();
    _socket = null;
    _closeTransport();
  }

  /// A context that trusts what Windows trusts for [rejectedCertificate], null
  /// when Windows refuses it too. A cancellation ends the wait.
  Future<SecurityContext?> _recoveredContext(Uint8List rejectedCertificate) =>
      Future.any<SecurityContext?>([
        recoverTlsTrust!(rejectedCertificate).timeout(timeout),
        _cancellation.future.then<SecurityContext?>(
          (_) => throw const SocketException('API connection cancelled.'),
        ),
      ]);

  void _trace(String event, {int? connectionId, int? count, int? durationMs}) =>
      unawaited(
        DiagnosticLog.record(
          area: 'api_transport',
          event: event,
          stage: _stage,
          requestId: _traceId,
          connectionId: connectionId,
          attempt: _attempt == 0 ? null : _attempt,
          family: _family,
          count: count,
          durationMs: durationMs,
        ),
      );

  void _traceFailure(String event, Object error) => unawaited(
    DiagnosticLog.recordFailure(
      area: 'api_transport',
      event: event,
      error: error,
      stage: _stage,
      requestId: _traceId,
      attempt: _attempt == 0 ? null : _attempt,
      family: _family,
      durationMs: _timer.elapsedMilliseconds,
    ),
  );
}

/// Public Socket/IOSink adapter for RawSecureSocket. Retaining the raw TCP
/// transport lets the connection task abort even a silent TLS peer. The
/// adapter observes read pauses and writes only after native write readiness.
class _ApiSecureSocket extends Stream<Uint8List> implements SecureSocket {
  _ApiSecureSocket(this._raw) {
    _incoming = StreamController<Uint8List>(
      sync: true,
      onListen: () => _raw.readEventsEnabled = true,
      onPause: () => _raw.readEventsEnabled = false,
      onResume: () => _raw.readEventsEnabled = true,
      onCancel: destroy,
    );
    _sink = IOSink(_ApiSocketConsumer(this));
    unawaited(
      _sink.done.then<void>(
        (_) {
          if (!_done.isCompleted) _done.complete();
        },
        onError: (Object error, StackTrace stack) {
          if (!_done.isCompleted) _done.completeError(error, stack);
        },
      ),
    );
    unawaited(
      _done.future.then<void>((_) {}, onError: (Object _, StackTrace _) {}),
    );
    _raw.listen(_event, onError: _error, onDone: _remoteClosed);
    _raw.readEventsEnabled = false;
    _raw.writeEventsEnabled = false;
  }

  final RawSecureSocket _raw;
  // A persistent socket can serve later requests. Its creation identifier is
  // a connection reference, never evidence of the currently active request.
  final int? _connectionTraceId = Zone.current[_apiTraceZoneKey] as int?;
  late final StreamController<Uint8List> _incoming;
  late final IOSink _sink;
  final Completer<void> _done = Completer<void>();
  StreamIterator<List<int>>? _outgoing;
  Completer<void>? _writeReady;
  bool _destroyed = false;

  void _event(RawSocketEvent event) {
    if (_destroyed) return;
    if (event == RawSocketEvent.read) {
      while (!_destroyed && !_incoming.isClosed && !_incoming.isPaused) {
        final data = _raw.read();
        if (data == null) break;
        _incoming.add(data);
      }
    } else if (event == RawSocketEvent.write) {
      _raw.writeEventsEnabled = false;
      final ready = _writeReady;
      _writeReady = null;
      ready?.complete();
    } else if (event == RawSocketEvent.readClosed) {
      _remoteClosed();
    } else if (event == RawSocketEvent.closed) {
      destroy();
    }
  }

  void _remoteClosed() {
    if (!_incoming.isClosed) unawaited(_incoming.close());
  }

  void _error(Object error, StackTrace stack) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'api_transport',
        event: 'socket_failed',
        error: error,
        stage: 'socket_read',
        connectionId: _connectionTraceId,
      ),
    );
    if (!_incoming.isClosed) _incoming.addError(error, stack);
    destroy();
  }

  Future<void> _write(Stream<List<int>> stream) async {
    if (_destroyed) throw const SocketException('API socket closed.');
    final iterator = StreamIterator<List<int>>(stream);
    _outgoing = iterator;
    try {
      while (await iterator.moveNext()) {
        final data = iterator.current;
        var offset = 0;
        while (offset < data.length) {
          if (_destroyed) throw const SocketException('API socket closed.');
          offset += _raw.write(data, offset, data.length - offset);
          if (offset < data.length) {
            final ready = Completer<void>();
            _writeReady = ready;
            _raw.writeEventsEnabled = true;
            await ready.future;
          }
        }
      }
      if (_destroyed) throw const SocketException('API socket closed.');
    } catch (error) {
      unawaited(
        DiagnosticLog.recordFailure(
          area: 'api_transport',
          event: 'socket_failed',
          error: error,
          stage: 'socket_write',
          connectionId: _connectionTraceId,
        ),
      );
      rethrow;
    } finally {
      if (identical(_outgoing, iterator)) _outgoing = null;
      await iterator.cancel();
    }
  }

  @override
  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    final ready = _writeReady;
    _writeReady = null;
    ready?.completeError(const SocketException('API socket closed.'));
    final outgoing = _outgoing;
    if (outgoing != null) {
      unawaited(() async {
        try {
          await outgoing.cancel();
        } catch (_) {}
      }());
    }
    if (!_done.isCompleted) _done.complete();
    unawaited(() async {
      try {
        await _raw.close();
      } catch (_) {}
    }());
    _remoteClosed();
  }

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _incoming.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  void add(List<int> data) => _sink.add(data);
  @override
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(stream);
  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      throw UnsupportedError('Socket sinks do not support addError.');
  @override
  void write(Object? object) => _sink.write(object);
  @override
  void writeAll(Iterable<Object?> objects, [String separator = '']) =>
      _sink.writeAll(objects, separator);
  @override
  void writeln([Object? object = '']) => _sink.writeln(object);
  @override
  void writeCharCode(int charCode) => _sink.writeCharCode(charCode);
  @override
  Future<void> flush() => _sink.flush();
  @override
  Future<void> close() {
    unawaited(_sink.close());
    return done;
  }

  @override
  Future<void> get done => _done.future;
  @override
  Encoding get encoding => _sink.encoding;
  @override
  set encoding(Encoding value) => _sink.encoding = value;
  @override
  InternetAddress get address => _raw.address;
  @override
  InternetAddress get remoteAddress => _raw.remoteAddress;
  @override
  int get port => _raw.port;
  @override
  int get remotePort => _raw.remotePort;
  @override
  bool setOption(SocketOption option, bool enabled) =>
      _raw.setOption(option, enabled);
  @override
  Uint8List getRawOption(RawSocketOption option) => _raw.getRawOption(option);
  @override
  void setRawOption(RawSocketOption option) => _raw.setRawOption(option);
  @override
  X509Certificate? get peerCertificate => _raw.peerCertificate;
  @override
  String? get selectedProtocol => _raw.selectedProtocol;
  // SecureSocket documents renegotiate as an unimplemented no-op. Keep that
  // contract without invoking the deprecated RawSecureSocket stub.
  @override
  @Deprecated('Not implemented')
  void renegotiate({
    bool useSessionCache = true,
    bool requestClientCertificate = false,
    bool requireClientCertificate = false,
  }) {}

  // Socket has a dart:io-private upgrade hook. This is already a secure,
  // direct connection: proxy upgrades are rejected by the factory above.
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _ApiSocketConsumer implements StreamConsumer<List<int>> {
  _ApiSocketConsumer(this.socket);
  final _ApiSecureSocket socket;
  @override
  Future<void> addStream(Stream<List<int>> stream) => socket._write(stream);
  @override
  Future<void> close() async {
    if (!socket._destroyed) socket._raw.shutdown(SocketDirection.send);
  }
}
