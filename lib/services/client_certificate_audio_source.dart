// Absorb vendors the just_audio implementation of this byte-range API.
// ignore_for_file: experimental_member_use

import 'package:just_audio/just_audio.dart';

import 'client_certificate.dart';

/// Streams a progressive track through the account's Android KeyChain
/// connection while keeping the player's ordinary byte-range interface.
class ClientCertificateAudioSource extends StreamAudioSource {
  ClientCertificateAudioSource(
    this.certificate,
    this.uri, {
    required this.headers,
    required this.isCurrent,
    super.options,
  });

  final ClientCertificate certificate;
  final Uri uri;
  final Map<String, String> headers;
  final bool Function() isCurrent;
  final _requests = <String, ClientCertificateResponse?>{};
  bool _revoked = false;

  void revoke() {
    _revoked = true;
    releaseProxy();
    for (final request in _requests.entries) {
      final response = request.value;
      if (response == null) {
        ClientCertificateResponse.cancel(request.key).ignore();
      } else {
        response.close().ignore();
      }
    }
    _requests.clear();
  }

  Stream<List<int>> _consume(
    String id,
    ClientCertificateResponse response,
  ) async* {
    try {
      yield* response.body;
    } finally {
      _requests.remove(id);
    }
  }

  static final _contentRange = RegExp(r'^bytes (\d+)-(\d+)/(\d+)$');

  @override
  Future<StreamAudioResponse> request([int? start, int? end]) async {
    if (_revoked || !isCurrent())
      throw StateError('This audio source is no longer active.');
    final ranged = start != null;
    final requestHeaders = {
      for (final entry in headers.entries)
        if (!{'range', 'accept-encoding'}.contains(entry.key.toLowerCase()))
          entry.key: entry.value,
      'Accept-Encoding': 'identity',
      if (ranged) 'Range': 'bytes=$start-${end == null ? '' : end - 1}',
    };
    final id = newClientCertificateRequestId();
    _requests[id] = null;
    ClientCertificateResponse? opened;
    try {
      final response = opened = await certificate.open(
        uri,
        id: id,
        method: 'GET',
        headers: requestHeaders,
      );
      if (_revoked || !isCurrent()) {
        throw StateError('This audio source is no longer active.');
      }
      _requests[id] = response;
      final contentType =
          response.headers['content-type'] ?? 'application/octet-stream';
      final encoding = response.headers['content-encoding'];
      if (encoding != null && encoding.toLowerCase() != 'identity') {
        throw StateError('The audio server returned an encoded byte range.');
      }
      if (contentType.toLowerCase().contains('mpegurl')) {
        throw StateError('Client certificates require direct playback.');
      }
      if (!ranged && response.status == 200) {
        return StreamAudioResponse(
          sourceLength: null,
          contentLength: int.tryParse(response.headers['content-length'] ?? ''),
          offset: null,
          contentType: contentType,
          stream: _consume(id, response),
        );
      }
      if (ranged && response.status == 206) {
        final range = _contentRange.firstMatch(
          response.headers['content-range'] ?? '',
        );
        if (range != null) {
          final first = int.parse(range[1]!);
          final last = int.parse(range[2]!);
          final total = int.parse(range[3]!);
          final length = last - first + 1;
          final contentLength = response.headers['content-length'];
          if (first == start &&
              last >= first &&
              last < total &&
              (end == null || last < end) &&
              (contentLength == null ||
                  int.tryParse(contentLength) == length)) {
            return StreamAudioResponse(
              sourceLength: total,
              contentLength: length,
              offset: first,
              contentType: contentType,
              stream: _consume(id, response),
            );
          }
        }
      }
      throw StateError(
        'The audio server returned an invalid response (HTTP ${response.status}).',
      );
    } catch (_) {
      _requests.remove(id);
      await opened?.close();
      rethrow;
    }
  }
}
