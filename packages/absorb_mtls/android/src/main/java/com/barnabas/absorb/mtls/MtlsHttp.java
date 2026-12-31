package com.barnabas.absorb.mtls;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.ConnectionPool;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;

/** Builds an HTTPS client for one request and one selected certificate. */
final class MtlsHttp {
    private MtlsHttp() {}

    static HttpUrl httpsUrl(String input) {
        URI raw = URI.create(input);
        if (!"https".equalsIgnoreCase(raw.getScheme())
                || raw.getRawAuthority() == null
                || raw.getRawAuthority().contains("@")
                || raw.getRawFragment() != null
                || raw.getRawAuthority().endsWith(":")) {
            throw new IllegalArgumentException("Expected an HTTPS URL without credentials or fragment");
        }
        return HttpUrl.get(input);
    }

    static HttpUrl origin(String input) {
        HttpUrl url = httpsUrl(input);
        if (!url.encodedPath().equals("/") || url.query() != null) {
            throw new IllegalArgumentException("Expected an HTTPS origin");
        }
        URI raw = URI.create(input);
        if (!raw.getRawPath().isEmpty() && !raw.getRawPath().equals("/")) {
            throw new IllegalArgumentException("Expected an HTTPS origin");
        }
        return url;
    }

    static boolean sameOrigin(HttpUrl origin, HttpUrl url) {
        return url.isHttps()
                && origin.host().equals(url.host())
                && origin.port() == url.port()
                && url.encodedUsername().isEmpty()
                && url.encodedPassword().isEmpty();
    }

    static X509TrustManager defaultTrustManager() throws GeneralSecurityException {
        TrustManagerFactory factory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        for (TrustManager manager : factory.getTrustManagers()) {
            if (manager instanceof X509TrustManager) return (X509TrustManager) manager;
        }
        throw new GeneralSecurityException("No system X.509 trust manager");
    }

    static OkHttpClient newClient(
            HttpUrl origin, PrivateKey key, X509Certificate[] chain, X509TrustManager trustManager)
            throws GeneralSecurityException {
        if (!(trustManager instanceof X509ExtendedTrustManager)) {
            throw new GeneralSecurityException("A hostname-aware server trust manager is required");
        }
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(
                new KeyManager[]{new IdentityKeyManager(key, chain)},
                new TrustManager[]{trustManager},
                null);
        return new OkHttpClient.Builder()
                .sslSocketFactory(new OriginSocketFactory(origin, tls.getSocketFactory()), trustManager)
                .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS))
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .writeTimeout(30, TimeUnit.SECONDS)
                .followRedirects(false)
                .followSslRedirects(false)
                .retryOnConnectionFailure(false)
                .addInterceptor(call -> {
                    if (!sameOrigin(origin, call.request().url())
                            || call.request().header("Host") != null) {
                        throw new SSLException("Request outside the client certificate's origin");
                    }
                    return call.proceed(call.request());
                })
                .build();
    }

    private static final class IdentityKeyManager extends X509ExtendedKeyManager {
        private static final String IDENTITY = "client";
        private final PrivateKey key;
        private final X509Certificate[] chain;

        IdentityKeyManager(PrivateKey key, X509Certificate[] chain) {
            this.key = key;
            this.chain = chain.clone();
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            if (keyType == null) return null;
            String[] algorithms = keyType.split("_", 2);
            if (!algorithms[0].equalsIgnoreCase(key.getAlgorithm())) return null;
            List<Principal> requested = issuers == null ? Collections.emptyList() : Arrays.asList(issuers);
            if (!requested.isEmpty()) {
                boolean accepted = false;
                for (X509Certificate certificate : chain) {
                    if (requested.contains(certificate.getIssuerX500Principal())) {
                        accepted = true;
                        break;
                    }
                }
                if (!accepted) return null;
            }
            return new String[]{IDENTITY};
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            return chooseClientAlias(keyTypes, issuers);
        }

        @Override
        public String chooseEngineClientAlias(
                String[] keyTypes, Principal[] issuers, SSLEngine engine) {
            return chooseClientAlias(keyTypes, issuers);
        }

        private String chooseClientAlias(String[] keyTypes, Principal[] issuers) {
            if (keyTypes == null) return null;
            for (String keyType : keyTypes) {
                if (getClientAliases(keyType, issuers) != null) return IDENTITY;
            }
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return IDENTITY.equals(alias) ? key : null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return IDENTITY.equals(alias) ? chain.clone() : null;
        }
    }

    /** Applies the expected HTTPS endpoint identity before the TLS handshake. */
    private static final class OriginSocketFactory extends SSLSocketFactory {
        private final HttpUrl origin;
        private final SSLSocketFactory delegate;

        OriginSocketFactory(HttpUrl origin, SSLSocketFactory delegate) {
            this.origin = origin;
            this.delegate = delegate;
        }

        private void checkDestination(String host, int port) throws SSLException {
            if (!origin.host().equals(host) || origin.port() != port) {
                throw new SSLException("TLS destination is outside the client certificate's origin");
            }
        }

        private Socket configure(Socket socket) throws IOException {
            SSLSocket tls = (SSLSocket) socket;
            try {
                SSLParameters parameters = tls.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(parameters);
                if (!"HTTPS".equals(tls.getSSLParameters().getEndpointIdentificationAlgorithm())) {
                    throw new SSLException("HTTPS endpoint identification is unavailable");
                }
                return tls;
            } catch (IOException | RuntimeException e) {
                socket.close();
                throw e;
            }
        }

        @Override
        public Socket createSocket(Socket raw, String host, int port, boolean autoClose)
                throws IOException {
            checkDestination(host, port);
            return configure(delegate.createSocket(raw, host, port, autoClose));
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            checkDestination(host, port);
            return configure(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress local, int localPort)
                throws IOException {
            checkDestination(host, port);
            return configure(delegate.createSocket(host, port, local, localPort));
        }

        @Override
        public Socket createSocket() throws IOException {
            throw new SSLException("TLS destination must be supplied");
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            throw new SSLException("TLS destination must be supplied as a hostname");
        }

        @Override
        public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort)
                throws IOException {
            throw new SSLException("TLS destination must be supplied as a hostname");
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }
    }
}
