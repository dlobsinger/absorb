import 'dart:async';
import 'dart:convert';

import 'package:cached_network_image/cached_network_image.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_cache_manager/flutter_cache_manager.dart';
import 'package:http/http.dart' as http;

import 'api_service.dart';
import 'client_certificate.dart';

/// Opts authenticated Audiobookshelf artwork into the account's Android
/// client certificate. Public images and explicitly supplied caches use their
/// existing providers.
class CoverArtworkCache {
  CoverArtworkCache(this._activeApi);

  static const _scopeHeader = 'x-absorb-cover-cache-scope';
  final ApiService? Function() _activeApi;
  late final _CoverCacheManager _cache = _CoverCacheManager(
    Config('absorb-keychain-covers-v1', fileService: _CoverFileService(this)),
  );
  final _checks = <String, Future<bool>>{};

  static void install(ApiService? Function() activeApi) {
    if (!ClientCertificate.supported) return;
    final cache = CoverArtworkCache(activeApi);
    CachedNetworkImageProvider.resolveDefaultRoute = cache.resolve;
  }

  /// Requires a URL belonging to the active session and to the Audiobookshelf
  /// cover endpoint. The token check is separate from the origin check because
  /// multiple accounts can share an origin.
  static bool isAccountCover(ApiService api, Uri url) {
    final identity = api.clientCertificate;
    if (identity == null || !identity.matches(url) || url.hasFragment)
      return false;
    final token = url.queryParametersAll['token'];
    if (token == null || token.length != 1 || token.single != api.token)
      return false;
    final base = Uri.tryParse(api.cleanBaseUrl);
    if (base == null) return false;
    final prefix = base.pathSegments;
    final parts = url.pathSegments;
    if (parts.length != prefix.length + 4) return false;
    for (var i = 0; i < prefix.length; i++) {
      if (parts[i] != prefix[i]) return false;
    }
    final item = parts[prefix.length + 2];
    return parts[prefix.length] == 'api' &&
        parts[prefix.length + 1] == 'items' &&
        item.isNotEmpty &&
        item != '.' &&
        item != '..' &&
        !item.contains('/') &&
        !item.contains('\\') &&
        parts.last == 'cover';
  }

  static Uri _withToken(Uri url, String token) =>
      url.replace(queryParameters: {...url.queryParameters, 'token': token});

  FutureOr<ImageCacheRoute?> resolve(String url, String? key) {
    final api = _activeApi();
    final uri = Uri.tryParse(url);
    final identity = api?.clientCertificate;
    final scope = identity?.cacheScope;
    if (api == null ||
        uri == null ||
        identity == null ||
        scope == null ||
        !isAccountCover(api, uri)) {
      return null;
    }
    return _resolveScoped(uri, key, identity, scope);
  }

  Future<ImageCacheRoute?> _resolveScoped(
    Uri uri,
    String? key,
    ClientCertificate identity,
    String scope,
  ) async {
    final configured = await (_checks[scope] ??= identity
        .isConfigured()
        .whenComplete(() {
          _checks.remove(scope);
        }));
    final current = _activeApi();
    if (current == null ||
        current.clientCertificate?.cacheScope != scope ||
        !isAccountCover(current, _withToken(uri, current.token))) {
      throw StateError(
        'The cover request no longer belongs to the active account.',
      );
    }
    if (!configured) return null;
    final query = Map<String, String>.of(uri.queryParameters)..remove('token');
    final tokenless = uri.replace(queryParameters: query).toString();
    // Keep arbitrary caller keys out of the cache database as well.
    final cacheKey = key == null || key == uri.toString() ? tokenless : key;
    return (
      manager: _cache,
      url: tokenless,
      key: sha256.convert(utf8.encode('$scope\n$cacheKey')).toString(),
      headers: {_scopeHeader: scope},
    );
  }
}

class _CoverCacheManager extends CacheManager with ImageCacheManager {
  _CoverCacheManager(super.config);
}

class _CoverFileService extends FileService {
  _CoverFileService(this.cache) {
    concurrentFetches = 2;
  }

  final CoverArtworkCache cache;

  @override
  Future<FileServiceResponse> get(
    String url, {
    Map<String, String>? headers,
  }) async {
    final uri = Uri.parse(url);
    final api = cache._activeApi();
    final identity = api?.clientCertificate;
    final scope = headers?[CoverArtworkCache._scopeHeader];
    if (scope == null ||
        api == null ||
        identity?.cacheScope != scope ||
        uri.queryParameters.containsKey('token')) {
      throw StateError(
        'The cover request no longer belongs to the active account.',
      );
    }

    final requestUrl = CoverArtworkCache._withToken(uri, api.token);
    if (!CoverArtworkCache.isAccountCover(api, requestUrl)) {
      throw StateError('The request is outside the account’s cover endpoint.');
    }
    final id = newClientCertificateRequestId();
    final ClientCertificateResponse response;
    try {
      response = await identity!
          .open(
            requestUrl,
            method: 'GET',
            id: id,
            headers: {
              ...api.mediaHeaders,
              if (headers?['if-none-match'] case final String etag)
                'if-none-match': etag,
            },
          )
          .timeout(const Duration(seconds: 15));
    } catch (_) {
      ClientCertificateResponse.cancel(id).ignore();
      rethrow;
    }

    // The cache manager discards error and 304 bodies without consuming them.
    final hasImage = response.status == 200 || response.status == 202;
    if (!hasImage) await response.close();
    try {
      final result = HttpGetResponse(
        http.StreamedResponse(
          hasImage ? response.body : const Stream.empty(),
          response.status,
          headers: response.headers,
          contentLength: hasImage
              ? int.tryParse(response.headers['content-length'] ?? '')
              : 0,
        ),
      );
      if (hasImage) {
        // Validate metadata before the cache manager starts consuming the body.
        result.fileExtension;
        result.validTill;
      }
      return result;
    } catch (_) {
      await response.close();
      rethrow;
    }
  }
}
