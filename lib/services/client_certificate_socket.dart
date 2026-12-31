import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:socket_io_client/socket_io_client.dart' as io;

import 'client_certificate.dart';

class CertificateSocketAdapter implements io.HttpClientAdapter {
  CertificateSocketAdapter(this.certificate);
  _Socket? _active;
  bool _disposed = false;

  // Engine.IO may release the transport before awaiting connect() completes.
  void dispose() {
    _disposed = true;
    unawaited(_active?.close());
    _active = null;
  }

  final ClientCertificate certificate;

  @override
  Future<WebSocket> connect(String uri, {Map<String, dynamic>? headers}) async {
    final target = Uri.parse(uri);
    if (target.scheme != 'wss' ||
        target.authority.contains('@') ||
        target.hasFragment) {
      throw StateError('A secure WebSocket URL is required.');
    }
    final url = target.replace(scheme: 'https');
    if (!certificate.matches(url)) {
      throw StateError('The socket is outside the client certificate origin.');
    }
    if (_disposed) throw StateError('Socket adapter is disposed');
    unawaited(_active?.close());
    return _active = _Socket(certificate, url, headers);
  }
}

/// Engine.IO owns framing, heartbeats and reconnects. Return the stream before
/// the upgrade finishes so a disconnect can cancel KeyChain lookup or the dial.
class _Socket extends Stream<dynamic> implements WebSocket {
  _Socket(
    ClientCertificate certificate,
    Uri url,
    Map<String, dynamic>? headers,
  ) {
    _frames.onCancel = close;
    unawaited(_read(certificate, url, headers));
  }

  static const _channel = MethodChannel('absorb/mtls');
  final _id = newClientCertificateRequestId();
  final _frames = StreamController<dynamic>();

  Future<void> _read(
    ClientCertificate certificate,
    Uri url,
    Map<String, dynamic>? headers,
  ) async {
    try {
      await certificate.openSocket(_id, url, headers);
      while (!_frames.isClosed) {
        final frame = await _channel.invokeMethod<Object>('socketRead', {
          'id': _id,
        });
        if (_frames.isClosed) return;
        if (frame == null) {
          if (readyState == WebSocket.connecting)
            throw const WebSocketException();
          break;
        }
        readyState = WebSocket.open;
        _frames.add(frame);
      }
    } catch (_) {
      if (!_frames.isClosed)
        _frames.addError(const WebSocketException('Protected socket failed'));
    } finally {
      await close();
    }
  }

  @override
  StreamSubscription<dynamic> listen(
    void Function(dynamic)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _frames.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  void add(dynamic data) {
    if (readyState != WebSocket.open) throw StateError('Socket is closed');
    final frame = data is List<int> ? Uint8List.fromList(data) : data as String;
    unawaited(
      _channel
          .invokeMethod<void>('socketSend', {'id': _id, 'frame': frame})
          .catchError((Object _) => close()),
    );
  }

  @override
  Future<void> close([int? code, String? reason]) async {
    if (_frames.isClosed) return;
    readyState = WebSocket.closed;
    unawaited(_frames.close());
    try {
      await _channel.invokeMethod<void>('socketClose', {'id': _id});
    } on PlatformException {
      // The native engine also cancels its socket on detach.
    }
  }

  @override
  int readyState = WebSocket.connecting;
  @override
  Future<void> get done => _frames.done;
  @override
  void addUtf8Text(List<int> bytes) => add(utf8.decode(bytes));
  @override
  Future<void> addStream(Stream stream) => stream.forEach(add);
  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      throw UnsupportedError('WebSockets cannot send errors.');
  @override
  Duration? pingInterval;
  @override
  String get extensions => '';
  @override
  String? get protocol => null;
  @override
  int? get closeCode => null;
  @override
  String? get closeReason => null;
}
