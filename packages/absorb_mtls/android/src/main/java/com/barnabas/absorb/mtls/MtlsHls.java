package com.barnabas.absorb.mtls;

import android.content.Context;
import android.net.Uri;
import androidx.media3.common.C;
import androidx.media3.datasource.BaseDataSource;
import androidx.media3.datasource.DataSource;
import androidx.media3.datasource.DataSpec;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import okhttp3.Call;
import okhttp3.Request;
import okhttp3.Response;
import org.json.JSONArray;
import org.json.JSONException;

/** One revocable handle per HLS source. All state and call registration use the class lock. */
public final class MtlsHls {
    private static final Map<String, MtlsHls> sources = new HashMap<>();
    private final Set<Call> calls = new HashSet<>();
    private final Object owner;
    private final String account;
    private final String slot;
    private final HlsScope scope;

    private MtlsHls(Object owner, String account, HlsScope scope) {
        this.owner = owner;
        this.account = account;
        this.scope = scope;
        slot = MtlsBindings.slot(account, scope.origin);
    }

    static synchronized String register(Object owner, String account, String server,
                                        String playlist, Map<String, String> headers) {
        try {
            if (!server.equals(new JSONArray(account).getString(0)) || headers == null) {
                throw new IllegalArgumentException("Invalid HLS account");
            }
        } catch (JSONException e) {
            throw new IllegalArgumentException("Invalid HLS account");
        }
        String id = UUID.randomUUID().toString();
        sources.put(id, new MtlsHls(owner, account, new HlsScope(server, playlist, headers)));
        return id;
    }

    static synchronized void revoke(Object owner, String id) {
        MtlsHls source = sources.get(id);
        if (source != null && (owner == null || source.owner == owner)) {
            sources.remove(id);
            for (Call call : source.calls) call.cancel();
        }
    }

    static synchronized void cancelMatching(Object owner, String slot) {
        for (String id : new HashSet<>(sources.keySet())) {
            if (slot == null || slot.equals(sources.get(id).slot)) revoke(owner, id);
        }
    }

    public static DataSource.Factory factory(Context context, String id) {
        Context app = context.getApplicationContext();
        return () -> new Source(app, id);
    }

    /** Each playlist, segment, key and initialization request rechecks the current account and key. */
    private static final class Source extends BaseDataSource {
        private final Context context;
        private final String id;
        private MtlsHls source;
        private Call call;
        private Response response;
        private InputStream input;
        private Uri uri;
        private long remaining;

        Source(Context context, String id) {
            super(true);
            this.context = context;
            this.id = id;
        }

        @Override public long open(DataSpec spec) throws IOException {
            transferInitializing(spec);
            try {
                synchronized (MtlsHls.class) {
                    source = sources.get(id);
                }
                if (source == null || spec.httpMethod != DataSpec.HTTP_METHOD_GET
                        || !source.account.equals(MtlsBindings.activeAccount(context))) {
                    throw new IOException("Protected HLS session unavailable");
                }
                Request request = source.scope.request(spec.uri.toString(), spec.position, spec.length);
                MtlsBindings.Binding binding = MtlsBindings.get(context, source.slot);
                if (binding == null) throw new IOException("Missing client certificate");
                MtlsBindings.Identity identity = MtlsBindings.identity(context, binding.alias);
                if (!identity.binding.fingerprint.equals(binding.fingerprint)) {
                    throw new IOException("Client certificate changed");
                }
                call = MtlsHttp.newClient(source.scope.origin, identity.key, identity.chain,
                        MtlsHttp.defaultTrustManager()).newCall(request);
                synchronized (MtlsHls.class) {
                    if (sources.get(id) != source || !source.account.equals(MtlsBindings.activeAccount(context))) {
                        throw new IOException("Protected HLS session revoked");
                    }
                    source.calls.add(call);
                }
                response = call.execute();
                remaining = HlsScope.responseLength(response.code(), response.header("Content-Range"),
                        response.body().contentLength(), spec.position, spec.length);
                input = response.body().byteStream();
                uri = spec.uri;
                transferStarted(spec);
                return remaining;
            } catch (Exception e) {
                close();
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                // Avoid putting signed URLs and credentials in player errors.
                throw new IOException("Protected HLS request failed");
            }
        }

        @Override public int read(byte[] buffer, int offset, int length) throws IOException {
            if (length == 0) return 0;
            if (call.isCanceled()) throw new IOException("Protected HLS session revoked");
            if (remaining == 0) return C.RESULT_END_OF_INPUT;
            if (remaining != C.LENGTH_UNSET) length = (int) Math.min(remaining, length);
            int count = input.read(buffer, offset, length);
            if (count == -1) {
                if (remaining > 0) throw new EOFException();
                return C.RESULT_END_OF_INPUT;
            }
            if (remaining != C.LENGTH_UNSET) remaining -= count;
            bytesTransferred(count);
            return count;
        }

        @Override public Uri getUri() {
            return uri;
        }

        @Override public Map<String, List<String>> getResponseHeaders() {
            return response == null ? Collections.emptyMap() : response.headers().toMultimap();
        }

        @Override public void close() {
            if (response != null) response.close();
            response = null;
            input = null;
            synchronized (MtlsHls.class) {
                if (source != null) source.calls.remove(call);
                source = null;
                call = null;
            }
            if (uri != null) {
                uri = null;
                transferEnded();
            }
        }
    }
}
