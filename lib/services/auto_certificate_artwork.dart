import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:path_provider/path_provider.dart';

import 'api_service.dart';
import 'client_certificate_transfer.dart';
import 'cover_artwork_cache.dart';

/// Prepares local artwork for the Android media browser. Only this app-side
/// code contacts the server. The content provider can read completed files.
class AutoCertificateArtwork {
  static final instance = AutoCertificateArtwork();
  static const _maxImageBytes = 8 * 1024 * 1024;
  final _requests = <String, Future<bool>>{};
  Future<void> _tail = Future.value();

  /// Resolves to a readable, account-scoped content URI, or null on failure.
  Future<Uri?> prepare(
    ApiService api,
    String itemId, {
    int? updatedAt,
    String? localPath,
    required Future<ApiService?> Function() activeApi,
  }) async {
    final file = await prepareFile(
      api,
      itemId,
      width: 256,
      updatedAt: updatedAt,
      localPath: localPath,
      activeApi: activeApi,
    );
    if (file == null) return null;
    return Uri(
      scheme: 'content',
      host: '${ApiService.packageName}.covers',
      pathSegments: [
        'keychain',
        api.clientCertificate!.cacheScope!,
        file.uri.pathSegments.last,
      ],
    );
  }

  /// Android widgets read files directly and need a larger image than Auto.
  /// Always derive the URL from the session, never from player metadata.
  Future<File?> prepareFile(
    ApiService api,
    String itemId, {
    required int width,
    int? updatedAt,
    String? localPath,
    required Future<ApiService?> Function() activeApi,
  }) async {
    final identity = api.clientCertificate;
    final scope = identity?.cacheScope;
    if (identity == null || scope == null) return null;
    final revision = identity.bindingRevision;
    final url = Uri.parse(
      api.getCoverUrl(itemId, width: width, updatedAt: updatedAt),
    );
    if (!CoverArtworkCache.isAccountCover(api, url)) return null;
    // Keep existing Android Auto keys stable across upgrades.
    final keyParts = [
      scope,
      itemId,
      updatedAt,
      localPath,
      if (width != 256) width,
    ];
    final key = sha256.convert(utf8.encode(jsonEncode(keyParts))).toString();
    final cache = await getTemporaryDirectory();
    final destination = File('${cache.path}/auto_keychain/$scope/$key');

    Future<bool> isCurrent() async {
      final current = await activeApi();
      return current?.clientCertificate?.cacheScope == scope &&
          identity.bindingRevision == revision;
    }

    if (await destination.exists()) return destination;
    final pending = _requests[key];
    if (pending != null) return await pending ? destination : null;
    if (_requests.length >= 24) return null;
    final request = _tail.then((_) async {
      if (!await isCurrent()) return false;
      final stage = File('${destination.path}.part');
      ClientCertificateTransfer? transfer;
      try {
        await destination.parent.create(recursive: true);
        if (localPath != null && await File(localPath).exists()) {
          final file = File(localPath);
          if (await file.length() > _maxImageBytes) return false;
          await file.copy(stage.path);
        } else {
          transfer = ClientCertificateTransfer(identity, () {
            if (identity.bindingRevision != revision) {
              throw StateError('The artwork certificate changed');
            }
          });
          final write = transfer.write(
            url,
            stage,
            headers: api.mediaHeaders,
            image: true,
            maxBytes: _maxImageBytes,
          );
          try {
            await write.timeout(const Duration(seconds: 5));
          } on TimeoutException {
            transfer.cancel();
            try {
              await write;
            } catch (_) {}
            return false;
          }
        }
        if (!await isCurrent() || await stage.length() == 0) return false;
        await stage.rename(destination.path);
        return true;
      } catch (_) {
        return false;
      } finally {
        try {
          if (await stage.exists()) await stage.delete();
        } on FileSystemException catch (_) {}
      }
    });
    _requests[key] = request;
    _tail = request.then<void>((_) {}, onError: (Object _, StackTrace __) {});
    try {
      return await request ? destination : null;
    } finally {
      _requests.remove(key);
    }
  }
}
