import 'package:socket_io_client/socket_io_client.dart' as io;

import 'client_certificate.dart';

class CertificateSocketAdapter implements io.HttpClientAdapter {
  CertificateSocketAdapter(ClientCertificate certificate) {
    throw UnsupportedError('Client certificates require Android KeyChain.');
  }

  void dispose() {}

  @override
  Future<dynamic> connect(String uri, {Map<String, dynamic>? headers}) =>
      throw UnsupportedError('Client certificates require Android KeyChain.');
}
