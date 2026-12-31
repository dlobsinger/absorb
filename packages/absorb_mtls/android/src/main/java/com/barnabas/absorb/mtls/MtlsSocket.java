package com.barnabas.absorb.mtls;

import android.content.Context;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;
import org.json.JSONArray;
import org.json.JSONException;

/** One live ABS connection per engine. All mutable state is guarded by ACTIVE. */
final class MtlsSocket extends WebSocketListener {
    private static final Map<Object, MtlsSocket> ACTIVE = new IdentityHashMap<>();
    private final Object owner;
    private final String slot;
    private final String id;
    private final ArrayDeque<Object> frames = new ArrayDeque<>();
    private int buffered;
    private MethodChannel.Result reader;
    private WebSocket socket;

    private MtlsSocket(Object owner, String slot, String id) {
        this.owner = owner;
        this.slot = slot;
        this.id = id;
    }

    static void handle(Object owner, Context context, Executor control, Executor network,
            MethodCall call, MethodChannel.Result result) {
        String id = call.argument("id");
        if (id == null || id.isEmpty()) throw new IllegalArgumentException();
        synchronized (ACTIVE) {
            MtlsSocket current = ACTIVE.get(owner);
            if ("socketOpen".equals(call.method)) {
                HttpUrl origin = MtlsHttp.origin(call.argument("origin"));
                String account = call.argument("account");
                if (account == null || !account.equals(MtlsBindings.activeAccount(context))) {
                    throw new IllegalArgumentException("Inactive socket account");
                }
                String slot = MtlsBindings.slot(account, origin);
                Request request = upgrade(call, origin, account);
                if (current != null) current.stop();
                MtlsSocket next = new MtlsSocket(owner, slot, id);
                ACTIVE.put(owner, next);
                try {
                    control.execute(() -> next.lookup(context, network, origin, request));
                } catch (RejectedExecutionException e) {
                    next.stop();
                }
            } else if (current != null && current.id.equals(id)) {
                if ("socketRead".equals(call.method)) {
                    if (current.reader != null) throw new IllegalArgumentException();
                    Object frame = current.frames.poll();
                    if (frame == null) {
                        current.reader = result;
                    } else {
                        current.buffered -= size(frame);
                        result.success(frame);
                    }
                    return;
                }
                if ("socketClose".equals(call.method) || !current.send(call.argument("frame"))) {
                    current.stop();
                }
            }
            result.success(null);
        }
    }

    private static Request upgrade(MethodCall call, HttpUrl origin, String account) {
        HttpUrl url = MtlsHttp.httpsUrl(call.argument("url"));
        HttpUrl server;
        try {
            server = MtlsHttp.httpsUrl(new JSONArray(account).getString(0));
        } catch (JSONException e) {
            throw new IllegalArgumentException("Invalid socket account", e);
        }
        String path = server.encodedPath().replaceAll("/+$", "") + "/socket.io/";
        if (!MtlsHttp.sameOrigin(origin, url) || !MtlsHttp.sameOrigin(origin, server)
                || !path.equals(url.encodedPath())
                || !"websocket".equals(url.queryParameter("transport"))) {
            throw new IllegalArgumentException("Invalid socket endpoint");
        }
        Request.Builder builder = new Request.Builder().url(url);
        Map<String, String> headers = call.argument("headers");
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                String name = entry.getKey();
                if ("Host".equalsIgnoreCase(name) || "Content-Length".equalsIgnoreCase(name)
                        || "Transfer-Encoding".equalsIgnoreCase(name)) {
                    throw new IllegalArgumentException("Invalid socket header");
                }
                builder.header(name, entry.getValue());
            }
        }
        return builder.build();
    }

    private void lookup(Context context, Executor network, HttpUrl origin, Request request) {
        try {
            MtlsBindings.Binding binding = MtlsBindings.get(context, slot);
            if (binding == null) {
                stop();
                return;
            }
            network.execute(() -> connect(context, origin, request, binding));
        } catch (Exception e) {
            stop();
        }
    }

    private void connect(Context context, HttpUrl origin, Request request, MtlsBindings.Binding binding) {
        try {
            synchronized (ACTIVE) {
                if (ACTIVE.get(owner) != this) return;
            }
            MtlsBindings.Identity identity = MtlsBindings.identity(context, binding.alias);
            if (!binding.fingerprint.equals(identity.binding.fingerprint)) {
                stop();
                return;
            }
            OkHttpClient client = MtlsHttp.newClient(origin, identity.key, identity.chain,
                    MtlsHttp.defaultTrustManager());
            synchronized (ACTIVE) {
                if (ACTIVE.get(owner) == this) socket = client.newWebSocket(request, this);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stop();
        } catch (Exception e) {
            stop();
        }
    }

    private boolean send(Object frame) {
        if (socket == null) return false;
        if (frame instanceof String) return socket.send((String) frame);
        return frame instanceof byte[] && socket.send(ByteString.of((byte[]) frame));
    }

    private static int size(Object frame) {
        return frame instanceof String ? ((String) frame).length() * 2 : ((byte[]) frame).length;
    }

    private void receive(Object frame) {
        synchronized (ACTIVE) {
            if (ACTIVE.get(owner) != this) return;
            if (size(frame) > 8 * 1024 * 1024) {
                stop();
                return;
            }
            if (reader != null) {
                reader.success(frame);
                reader = null;
            } else if (frames.size() >= 64 || size(frame) > 8 * 1024 * 1024 - buffered) {
                // Reconnect and resync rather than dropping individual updates.
                stop();
            } else {
                frames.add(frame);
                buffered += size(frame);
            }
        }
    }

    static void cancelMatching(Object owner, String slot) {
        synchronized (ACTIVE) {
            for (MtlsSocket socket : new ArrayList<>(ACTIVE.values())) {
                if ((owner == null || owner == socket.owner)
                        && (slot == null || slot.equals(socket.slot))) socket.stop();
            }
        }
    }

    private void stop() {
        synchronized (ACTIVE) {
            if (!ACTIVE.remove(owner, this)) return;
            if (socket != null) socket.cancel();
            if (reader != null) reader.success(null);
            reader = null;
            frames.clear();
        }
    }

    @Override public void onMessage(WebSocket ws, String text) { receive(text); }
    @Override public void onMessage(WebSocket ws, ByteString bytes) { receive(bytes.toByteArray()); }
    @Override public void onClosing(WebSocket ws, int code, String reason) { stop(); }
    @Override public void onClosed(WebSocket ws, int code, String reason) { stop(); }
    @Override public void onFailure(WebSocket ws, Throwable error, Response response) { stop(); }
}
