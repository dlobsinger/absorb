import 'dart:async';
import 'dart:io';

import 'client_certificate.dart';

/// A single raw media GET over the account's KeyChain connection. A cancellation
/// also interrupts the native open/read, and partial bytes stay in the caller's
/// staging file until the caller decides to publish them.
class ClientCertificateTransfer {
  ClientCertificateTransfer(this.identity, this.checkActive);

  final ClientCertificate identity;
  final void Function() checkActive;
  final _id = newClientCertificateRequestId();
  bool _cancelled = false;

  void cancel() {
    _cancelled = true;
    ClientCertificateResponse.cancel(_id).ignore();
  }

  void _check() {
    if (_cancelled) throw StateError('Download canceled');
    checkActive();
  }

  Future<void> write(
    Uri url,
    File destination, {
    required Map<String, String> headers,
    required bool image,
    int? maxBytes,
    void Function(double)? onProgress,
  }) async {
    ClientCertificateResponse? response;
    IOSink? output;
    try {
      _check();
      response = await identity
          .open(
            url,
            method: 'GET',
            id: _id,
            headers: {...headers, 'Accept-Encoding': 'identity'},
          )
          .timeout(const Duration(seconds: 20));
      _check();
      if (response.status != 200) {
        throw HttpException('Unexpected HTTP status ${response.status}');
      }
      final type = response.headers['content-type']
          ?.split(';')
          .first
          .trim()
          .toLowerCase();
      final encoding = response.headers['content-encoding']
          ?.trim()
          .toLowerCase();
      final rawLength = response.headers['content-length'];
      final length = int.tryParse(rawLength ?? '');
      if ((encoding != null && encoding != 'identity') ||
          (rawLength != null && (length == null || length <= 0)) ||
          (maxBytes != null && length != null && length > maxBytes) ||
          (image
              ? type?.startsWith('image/') != true
              : type == null ||
                    !type.startsWith('audio/') &&
                        !const {
                          'application/octet-stream',
                          'application/ogg',
                          'video/mp4',
                          'video/webm',
                        }.contains(type))) {
        throw const HttpException('Unexpected media response');
      }

      output = destination.openWrite();
      // IOSink reports failed writes through both flush and done.
      output.done.ignore();
      var received = 0;
      var unflushed = 0;
      await for (final bytes in response.body.timeout(
        const Duration(seconds: 30),
      )) {
        _check();
        received += bytes.length;
        unflushed += bytes.length;
        if ((length != null && received > length) ||
            (maxBytes != null && received > maxBytes)) {
          throw const HttpException('Media response exceeded its size limit');
        }
        output.add(bytes);
        if (unflushed >= 256 * 1024) {
          await output.flush();
          unflushed = 0;
        }
        if (length != null) onProgress?.call(received / length);
      }
      _check();
      if (received == 0 || (length != null && received != length)) {
        throw const HttpException('Incomplete media response');
      }
      await output.flush();
      _check();
    } finally {
      try {
        if (response != null) {
          await response.close();
        } else {
          cancel();
        }
      } finally {
        await output?.close();
      }
    }
  }
}
