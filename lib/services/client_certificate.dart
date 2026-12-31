import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import '../utils/server_url.dart';

const _channel = MethodChannel('absorb/mtls');
final _random = Random.secure();
String newClientCertificateRequestId() => List.generate(
  16,
  (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0'),
).join();

/// An Android KeyChain identity restricted to a saved account or a login
/// screen's temporary selection and to one HTTPS origin.
class ClientCertificate {
  ClientCertificate._(this.origin, this._key);

  static bool get supported =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

  static String? originFor(String serverUrl) {
    final normalized = normalizeServerUrl(serverUrl);
    final authority = RegExp(
      r'^https://([^/?#]*)',
      caseSensitive: false,
    ).firstMatch(normalized)?[1];
    if (authority?.contains('@') ?? false) return null;
    final uri = Uri.tryParse(normalized);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.authority.contains('@') ||
        uri.port < 1 ||
        uri.port > 65535) {
      return null;
    }
    return uri.origin;
  }

  static ClientCertificate? forAccount(String serverUrl, String? username) {
    if (!supported || username == null || username.isEmpty) return null;
    final origin = originFor(serverUrl);
    if (origin == null) return null;
    final key = jsonEncode([normalizeServerUrl(serverUrl), username]);
    return ClientCertificate._(origin, {'account': key});
  }

  static Future<ClientCertificate?> select(String serverUrl) async {
    final origin = originFor(serverUrl);
    if (!supported || origin == null) return null;
    final selection = await _channel.invokeMethod<String>('select', {
      'origin': origin,
    });
    return selection == null
        ? null
        : ClientCertificate._(origin, {'selection': selection});
  }

  static final _bindingRevisions = <String, int>{};

  int get bindingRevision => _bindingRevisions[cacheScope] ?? 0;

  void _bindingChanged() {
    if (cacheScope case final String scope) {
      _bindingRevisions[scope] = bindingRevision + 1;
    }
  }

  final String origin;
  final Map<String, String> _key;
  /// Opaque account partition for protected cached resources.
  String? get cacheScope {
    final account = _key['account'];
    return account == null ? null : sha256.convert(utf8.encode(account)).toString();
  }

  Map<String, String> get _arguments => {'origin': origin, ..._key};

  bool matches(Uri url) =>
      url.scheme == 'https' &&
      url.host.isNotEmpty &&
      !url.authority.contains('@') &&
      url.origin == origin;

  Future<bool> isConfigured() async =>
      _key.containsKey('selection') ||
      (await _channel.invokeMethod<bool>('hasBinding', _arguments) ?? false);

  Future<void> saveFor(String serverUrl, String username) async {
    final account = forAccount(serverUrl, username);
    if (account == null || account.origin != origin) {
      throw StateError('The client certificate does not match this account.');
    }
    final selection = _key['selection'];
    if (selection == null) {
      if (!await isConfigured()) return;
      if (_key['account'] != account._key['account']) {
        throw StateError(
          'Sign in using the account associated with the client certificate.',
        );
      }
      return;
    }
    await _channel.invokeMethod<void>('save', {
      ...account._arguments,
      'selection': selection,
    });
    account._bindingChanged();
  }

  Future<void> discard() async {
    if (_key.containsKey('selection')) {
      await _channel.invokeMethod<void>('discard', _arguments);
    }
  }

  Future<void> remove() async {
    await _channel.invokeMethod<void>('remove', _arguments);
    _bindingChanged();
  }

  Future<String> registerHls(
    String server,
    String playlist,
    Map<String, String> headers,
  ) async => (await _channel.invokeMethod<String>('registerHls', {
    ..._arguments,
    'server': server,
    'playlist': playlist,
    'headers': headers,
  }))!;

  static Future<void> revokeHls(String id) =>
      _channel.invokeMethod<void>('revokeHls', {'id': id});

  /// The WebSocket upgrade runs over HTTPS using a saved account binding.
  Future<void> openSocket(
    String id,
    Uri url,
    Map<String, dynamic>? headers,
  ) async {
    if (!_key.containsKey('account') || !matches(url)) {
      throw StateError('The socket does not match the saved account origin.');
    }
    await _channel.invokeMethod<void>('socketOpen', {
      ..._arguments,
      'id': id,
      'url': url.toString(),
      'headers': headers,
    });
  }

  /// Hands an Audiobookshelf episode's permanent, token-free media links
  /// to Android's durable worker. The worker resolves the current session.
  Future<void> enqueuePodcastDownload(
    String jobId,
    List<String> urls, {
    required bool wifiOnly,
  }) => _channel.invokeMethod<void>('enqueuePodcast', {
    ..._arguments,
    'jobId': jobId,
    'urls': urls,
    'wifiOnly': wifiOnly,
  });

  static Future<({String state, double progress, List<String> paths})>
      podcastDownloadStatus(String jobId) async {
    final result = await _channel.invokeMapMethod<String, Object?>(
      'getPodcast', {'jobId': jobId},
    );
    return (
      state: result?['state'] as String? ?? 'missing',
      progress: (result?['progress'] as num?)?.toDouble() ?? 0,
      paths: (result?['paths'] as List<Object?>?)?.cast<String>() ?? const [],
    );
  }

  static Future<void> cancelPodcastDownload(String jobId) =>
      _channel.invokeMethod<void>('cancelPodcast', {'jobId': jobId});

  /// Creates an authenticated request whose body is pulled in bounded chunks.
  /// The caller must consume [ClientCertificateResponse.body] or close it.
  Future<ClientCertificateResponse> open(
    Uri url, {
    required String method,
    Map<String, String> headers = const {},
    Uint8List? body,
    String? id,
  }) async {
    if (!matches(url)) {
      throw StateError('The request is outside the client certificate origin.');
    }
    final response = (await _channel.invokeMapMethod<String, Object?>('open', {
      ..._arguments,
      'url': url.toString(),
      'method': method,
      if (id != null) 'id': id,
      'headers': headers,
      if (body != null) 'body': body,
    }))!;
    final rawHeaders = response['headers'] as Map;
    return ClientCertificateResponse._(
      response['id'] as String,
      response['status'] as int,
      response['reason'] as String,
      {
        for (final entry in rawHeaders.entries)
          (entry.key as String).toLowerCase(): (entry.value as List)
              .cast<String>()
              .join(', '),
      },
    );
  }
}

class ClientCertificateResponse {
  ClientCertificateResponse._(this._id, this.status, this.reason, this.headers);

  final String _id;
  final int status;
  final String reason;
  final Map<String, String> headers;
  bool _closed = false;

  StreamController<List<int>>? _body;

  Stream<List<int>> get body {
    if (_body != null) return _body!.stream;
    late final StreamController<List<int>> controller;
    var reading = false;
    void readNext() {
      if (_closed || reading || controller.isPaused) return;
      reading = true;
      _channel
          .invokeMethod<Uint8List>('read', {'id': _id})
          .then(
            (bytes) {
              reading = false;
              if (_closed) return;
              if (bytes == null || bytes.isEmpty) {
                close().ignore();
              } else {
                controller.add(bytes);
                readNext();
              }
            },
            onError: (Object error, StackTrace stack) {
              if (_closed) return;
              controller.addError(error, stack);
              close().ignore();
            },
          );
    }

    controller = StreamController<List<int>>(
      sync: true,
      onListen: readNext,
      onResume: readNext,
      onCancel: close,
    );
    _body = controller;
    if (_closed) controller.close().ignore();
    return controller.stream;
  }

  static Future<void> cancel(String id) =>
      _channel.invokeMethod<void>('close', {'id': id});

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _body?.close().ignore();
    await cancel(_id);
  }
}

/// Uses the ordinary HTTP client for unconfigured accounts. Requests for a
/// configured account go through KeyChain, including refreshes and retries.
class ClientCertificateHttp extends http.BaseClient {
  ClientCertificateHttp(this.certificate);

  final ClientCertificate certificate;
  http.Client? _plain;
  bool _closed = false;
  final _active = <String>{};

  Future<void> _cancel(String id) async {
    try {
      await ClientCertificateResponse.cancel(id);
    } finally {
      _active.remove(id);
    }
  }

  Stream<List<int>> _consume(ClientCertificateResponse response) async* {
    try {
      yield* response.body;
    } finally {
      _active.remove(response._id);
    }
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final useCertificate = await certificate.isConfigured();
    if (_closed)
      throw http.ClientException('HTTP client is closed', request.url);
    if (!useCertificate) {
      return (_plain ??= http.Client()).send(request);
    }

    if (!certificate.matches(request.url)) {
      throw http.ClientException('Request is outside the client certificate origin');
    }
    final body = await request.finalize().toBytes();
    if (_closed)
      throw http.ClientException('HTTP client is closed', request.url);
    final id = newClientCertificateRequestId();
    _active.add(id);
    final ClientCertificateResponse response;
    try {
      response = await certificate.open(
        request.url,
        method: request.method,
        headers: request.headers,
        body: body.isEmpty ? null : body,
        id: id,
      );
    } catch (_) {
      _active.remove(id);
      rethrow;
    }
    if (_closed) {
      await response.close();
      _active.remove(id);
      throw http.ClientException('HTTP client is closed', request.url);
    }
    return http.StreamedResponse(
      _consume(response),
      response.status,
      request: request,
      reasonPhrase: response.reason,
      headers: response.headers,
      contentLength: int.tryParse(response.headers['content-length'] ?? ''),
    );
  }

  @override
  void close() {
    _closed = true;
    _plain?.close();
    for (final id in _active.toList()) {
      _cancel(id).ignore();
    }
  }
}
