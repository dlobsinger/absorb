package com.barnabas.absorb.mtls;

import android.app.Activity;
import android.content.Context;
import android.net.Uri;
import android.security.KeyChain;
import android.security.KeyChainException;
import io.flutter.embedding.engine.plugins.FlutterPlugin;
import io.flutter.embedding.engine.plugins.activity.ActivityAware;
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.json.JSONException;

/** Gives each Flutter engine access to the Android KeyChain and scoped HTTPS transport. */
public final class AbsorbMtlsPlugin implements FlutterPlugin, ActivityAware {
    private static final int MAX_REQUESTS = 5;
    private static final int MAX_WAITING = 24;
    private static final int CHUNK_BYTES = 64 * 1024;
    private static final ThreadPoolExecutor CONTROL = executor(1, "Absorb mTLS control");
    private static final ThreadPoolExecutor NETWORK = executor(MAX_REQUESTS, "Absorb mTLS I/O");
    private static final ScheduledThreadPoolExecutor DEADLINES =
            new ScheduledThreadPoolExecutor(1, task -> daemon(task, "Absorb mTLS deadline"));
    private static final Map<String, Transfer> REQUESTS = new HashMap<>();
    // These fields are guarded by REQUESTS. A slot is reserved until the body closes.
    private static final ArrayDeque<Transfer> WAITING = new ArrayDeque<>();
    private static int activeRequests;

    static {
        DEADLINES.setRemoveOnCancelPolicy(true);
    }

    private MethodChannel channel;
    private Engine engine;
    private Activity activity;

    @Override
    public void onAttachedToEngine(FlutterPluginBinding binding) {
        engine = new Engine(binding.getApplicationContext());
        channel = new MethodChannel(binding.getBinaryMessenger(), "absorb/mtls");
        channel.setMethodCallHandler(this::onMethodCall);
    }

    @Override
    public void onDetachedFromEngine(FlutterPluginBinding binding) {
        channel.setMethodCallHandler(null);
        Engine detached = engine;
        engine = null;
        detached.attached = false;
        cancelMatching(detached, null);
        try {
            CONTROL.execute(() -> MtlsBindings.discardAll(detached));
        } catch (RejectedExecutionException ignored) {
            // Detached selections are unusable and the store expires them.
        }
    }

    @Override
    public void onAttachedToActivity(ActivityPluginBinding binding) {
        activity = binding.getActivity();
    }

    @Override
    public void onDetachedFromActivityForConfigChanges() {
        activity = null;
    }

    @Override
    public void onReattachedToActivityForConfigChanges(ActivityPluginBinding binding) {
        activity = binding.getActivity();
    }

    @Override
    public void onDetachedFromActivity() {
        activity = null;
    }

    private void onMethodCall(MethodCall call, MethodChannel.Result result) {
        Engine owner = engine;
        if (owner == null) {
            error(result, "cancelled", "The Flutter engine was detached");
            return;
        }
        try {
            switch (call.method) {
                case "select":
                    select(owner, origin(call), result);
                    break;
                case "discard":
                    String selection = required(call, "selection");
                    submit(CONTROL, result, () -> {
                        cancelMatching(owner, selection);
                        MtlsBindings.discard(owner, selection);
                        result.success(null);
                    });
                    break;
                case "hasBinding":
                case "save":
                case "remove":
                    changeBinding(owner, call, result);
                    break;
                case "enqueuePodcast":
                case "getPodcast":
                case "cancelPodcast":
                    submit(CONTROL, result, () -> {
                        try {
                            if (!owner.attached) throw new IllegalStateException();
                            result.success(PodcastWorker.handle(owner.context, call));
                        } catch (PodcastWorker.Duplicate e) {
                            error(result, "podcast_duplicate", "The episode is already downloading");
                        } catch (Exception e) {
                            error(result, "podcast_failed", "Could not manage the protected download");
                        }
                    });
                    break;
                case "socketOpen":
                case "socketRead":
                case "socketSend":
                case "socketClose":
                    MtlsSocket.handle(owner, owner.context, CONTROL, NETWORK, call, result);
                    break;
                case "registerHls":
                    submit(CONTROL, result, () -> {
                        if (!owner.attached) {
                            error(result, "cancelled", "The Flutter engine was detached");
                            return;
                        }
                        try {
                            String id = MtlsHls.register(
                                    owner, required(call, "account"), required(call, "server"),
                                    required(call, "playlist"), call.argument("headers"));
                            if (owner.attached) result.success(id);
                            else {
                                MtlsHls.revoke(owner, id);
                                error(result, "cancelled", "The Flutter engine was detached");
                            }
                        } catch (RuntimeException e) {
                            error(result, "invalid_request", "Invalid protected HLS route");
                        }
                    });
                    break;
                case "revokeHls":
                    MtlsHls.revoke(owner, required(call, "id"));
                    result.success(null);
                    break;
                case "open":
                    open(owner, call, result);
                    break;
                case "read":
                    read(owner, required(call, "id"), result);
                    break;
                case "close":
                    Transfer transfer = find(owner, required(call, "id"));
                    if (transfer != null) finish(transfer);
                    result.success(null);
                    break;
                default:
                    result.notImplemented();
            }
        } catch (IllegalArgumentException | ClassCastException e) {
            error(result, "invalid_request", "Invalid client certificate request");
        }
    }

    private void select(Engine owner, HttpUrl origin, MethodChannel.Result result) {
        if (activity == null) {
            error(result, "needs_selection", "Open Absorb to select a client certificate");
            return;
        }
        if (!owner.choosing.compareAndSet(false, true)) {
            error(result, "busy", "A client certificate chooser is already open");
            return;
        }
        try {
            KeyChain.choosePrivateKeyAlias(activity, alias -> {
                owner.choosing.set(false);
                if (alias == null || KeyChain.KEY_ALIAS_SELECTION_DENIED.equals(alias)) {
                    result.success(null);
                    return;
                }
                submit(NETWORK, result, () -> {
                    MtlsBindings.Identity identity = resolve(owner, alias, result);
                    if (identity == null) return;
                    submit(CONTROL, result, () -> {
                        if (!owner.attached) {
                            error(result, "cancelled", "The Flutter engine was detached");
                            return;
                        }
                        result.success(MtlsBindings.addSelection(owner, origin, identity.binding));
                    });
                });
            }, null, null, Uri.parse(origin.toString()), null);
        } catch (RuntimeException e) {
            owner.choosing.set(false);
            error(result, "needs_selection", "Android could not open the client certificate chooser");
        }
    }

    private static void changeBinding(Engine owner, MethodCall call, MethodChannel.Result result) {
        HttpUrl origin = origin(call);
        String slot = MtlsBindings.slot(required(call, "account"), origin);
        String selection = "save".equals(call.method) ? required(call, "selection") : null;
        submit(CONTROL, result, () -> {
            if (!owner.attached) {
                error(result, "cancelled", "The Flutter engine was detached");
                return;
            }
            try {
                switch (call.method) {
                    case "hasBinding":
                        result.success(MtlsBindings.exists(owner.context, slot));
                        return;
                    case "save":
                        MtlsBindings.Binding binding = MtlsBindings.getSelection(owner, selection, origin);
                        if (binding == null) {
                            error(result, "needs_selection", "Select the client certificate again");
                            return;
                        }
                        cancelMatching(null, slot);
                        PodcastWorker.cancelSlot(owner.context, slot);
                        MtlsBindings.save(owner.context, slot, binding);
                        break;
                    case "remove":
                        cancelMatching(null, slot);
                        PodcastWorker.cancelSlot(owner.context, slot);
                        MtlsBindings.remove(owner.context, slot);
                        break;
                    default:
                        throw new AssertionError(call.method);
                }
                result.success(null);
            } catch (IOException | JSONException | SecurityException e) {
                error(result, "storage_failed", "Could not update client certificate settings");
            }
        });
    }

    private static void open(Engine owner, MethodCall call, MethodChannel.Result result) {
        HttpUrl origin = origin(call);
        HttpUrl url = MtlsHttp.httpsUrl(required(call, "url"));
        if (!MtlsHttp.sameOrigin(origin, url)) {
            error(result, "invalid_request", "The URL does not match the client certificate's origin");
            return;
        }
        String account = call.argument("account");
        String selection = call.argument("selection");
        if ((account == null) == (selection == null)) {
            throw new IllegalArgumentException("Expected either account or selection");
        }
        String slot = selection != null ? selection : MtlsBindings.slot(account, origin);
        String requestedId = call.argument("id");
        String id = requestedId == null ? UUID.randomUUID().toString() : requestedId;
        if (id.isEmpty() || id.length() > 128) throw new IllegalArgumentException("Invalid request ID");
        Request request = request(call, url);
        Transfer transfer = new Transfer(owner, slot, id);
        synchronized (REQUESTS) {
            if (WAITING.size() >= MAX_WAITING || REQUESTS.containsKey(id)) {
                error(result, "busy", "Too many client certificate requests are open");
                return;
            }
            REQUESTS.put(id, transfer);
            transfer.start = () -> begin(transfer, origin, selection, request, result);
            transfer.openResult = result;
            WAITING.addLast(transfer);
            transfer.queueDeadline = DEADLINES.schedule(() -> finish(transfer, true),
                    15, TimeUnit.SECONDS);
            startWaiting();
        }
    }

    // Called with REQUESTS locked so each request starts or leaves the queue once.
    private static void startWaiting() {
        while (activeRequests < MAX_REQUESTS && !WAITING.isEmpty()) {
            Transfer next = WAITING.removeFirst();
            next.queueDeadline.cancel(false);
            next.started = true;
            activeRequests++;
            Runnable start = next.start;
            next.start = null;
            MethodChannel.Result result = next.openResult;
            next.openResult = null;
            if (!submit(CONTROL, result, start)) removeTransfer(next, false);
        }
    }

    private static Request request(MethodCall call, HttpUrl url) {
        Request.Builder request = new Request.Builder().url(url);
        Map<String, String> headers = call.argument("headers");
        if (headers != null) {
            for (Map.Entry<String, String> header : headers.entrySet()) {
                if ("Host".equalsIgnoreCase(header.getKey())) {
                    throw new IllegalArgumentException("Host header overrides are unavailable with mTLS");
                }
                request.header(header.getKey(), header.getValue());
            }
        }
        byte[] body = call.argument("body");
        String method = required(call, "method");
        RequestBody payload = null;
        switch (method) {
            case "GET":
            case "HEAD":
                if (body != null && body.length != 0) {
                    throw new IllegalArgumentException("Unexpected request body");
                }
                break;
            case "POST":
            case "PUT":
            case "PATCH":
            case "PROPPATCH":
            case "REPORT":
                payload = RequestBody.create(body == null ? new byte[0] : body, null);
                break;
            default:
                if (body != null && body.length != 0) payload = RequestBody.create(body, null);
        }
        return request.method(method, payload).build();
    }

    private static void begin(
            Transfer transfer, HttpUrl origin, String selection, Request request,
            MethodChannel.Result result) {
        if (transfer.closed()) {
            error(result, "cancelled", "The client certificate request was cancelled");
            return;
        }
        MtlsBindings.Binding binding;
        try {
            binding = selection == null
                    ? MtlsBindings.get(transfer.owner.context, transfer.slot)
                    : MtlsBindings.getSelection(transfer.owner, selection, origin);
        } catch (IOException | JSONException | SecurityException e) {
            finish(transfer);
            error(result, "storage_failed", "Could not read client certificate settings");
            return;
        }
        if (binding == null) {
            finish(transfer);
            error(result, "needs_selection", "Select a client certificate for this account");
            return;
        }
        if (!submit(NETWORK, result, () -> execute(transfer, origin, binding, request, result))) {
            finish(transfer);
        }
    }

    private static void execute(
            Transfer transfer, HttpUrl origin, MtlsBindings.Binding binding, Request request,
            MethodChannel.Result result) {
        if (transfer.closed()) {
            error(result, "cancelled", "The client certificate request was cancelled");
            return;
        }
        MtlsBindings.Identity identity = resolve(transfer.owner, binding.alias, result);
        if (identity == null) {
            finish(transfer);
            return;
        }
        if (!binding.fingerprint.equals(identity.binding.fingerprint)) {
            finish(transfer);
            error(result, "identity_unavailable", "The selected client certificate changed. Select it again.");
            return;
        }
        try {
            Call call = MtlsHttp.newClient(origin, identity.key, identity.chain,
                    MtlsHttp.defaultTrustManager()).newCall(request);
            if (!transfer.setCall(call)) {
                error(result, "cancelled", "The client certificate request was cancelled");
                return;
            }
            Response response = call.execute();
            if (!transfer.setResponse(response)) {
                response.close();
                error(result, "cancelled", "The client certificate request was cancelled");
                return;
            }
            Map<String, Object> message = new HashMap<>();
            message.put("id", transfer.id);
            message.put("status", response.code());
            message.put("reason", response.message());
            message.put("headers", response.headers().toMultimap());
            result.success(message);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            boolean cancelled = transfer.closed();
            finish(transfer);
            if (cancelled) {
                error(result, "cancelled", "The client certificate request was cancelled");
            } else {
                error(result, "transport_failed", "The client-authenticated HTTPS request failed");
            }
        }
    }

    private static MtlsBindings.Identity resolve(
            Engine owner, String alias, MethodChannel.Result result) {
        try {
            return MtlsBindings.identity(owner.context, alias);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            error(result, "cancelled", "Client certificate lookup was interrupted");
        } catch (KeyChainException | GeneralSecurityException | RuntimeException e) {
            error(result, "identity_unavailable",
                    "The selected client certificate is unavailable or expired. Select it again.");
        }
        return null;
    }

    private static void read(Engine owner, String id, MethodChannel.Result result) {
        Transfer transfer = find(owner, id);
        if (transfer == null) {
            error(result, "cancelled", "The client certificate response is closed");
            return;
        }
        ResponseBody body = transfer.beginRead();
        if (body == null) {
            error(result, "cancelled", "The client certificate response cannot be read");
            return;
        }
        if (!submit(NETWORK, result, () -> readChunk(transfer, body, result))) {
            finish(transfer);
            transfer.endRead();
        }
    }

    private static void readChunk(Transfer transfer, ResponseBody body, MethodChannel.Result result) {
        byte[] buffer = new byte[CHUNK_BYTES];
        int count;
        try {
            count = body.byteStream().read(buffer);
        } catch (IOException | RuntimeException e) {
            boolean cancelled = transfer.closed();
            finish(transfer);
            transfer.endRead();
            error(result, cancelled ? "cancelled" : "transport_failed",
                    "Could not read the client-authenticated HTTPS response");
            return;
        }
        if (transfer.closed()) {
            transfer.endRead();
            error(result, "cancelled", "The client certificate response is closed");
            return;
        }
        if (count < 0) {
            finish(transfer);
            transfer.endRead();
            result.success(null);
            return;
        }
        transfer.endRead();
        result.success(count == buffer.length ? buffer : Arrays.copyOf(buffer, count));
    }

    private static Transfer find(Engine owner, String id) {
        synchronized (REQUESTS) {
            Transfer transfer = REQUESTS.get(id);
            return transfer != null && transfer.owner == owner ? transfer : null;
        }
    }

    private static void cancelMatching(Engine owner, String slot) {
        MtlsSocket.cancelMatching(owner, slot);
        MtlsHls.cancelMatching(owner, slot);
        synchronized (REQUESTS) {
            List<Transfer> cancelled = new ArrayList<>();
            for (Transfer transfer : REQUESTS.values()) {
                if ((owner == null || owner == transfer.owner)
                        && (slot == null || slot.equals(transfer.slot))) {
                    cancelled.add(transfer);
                }
            }
            for (Transfer transfer : cancelled) removeTransfer(transfer, false);
            startWaiting();
        }
    }

    private static void finish(Transfer transfer) {
        finish(transfer, false);
    }

    private static void finish(Transfer transfer, boolean onlyIfWaiting) {
        synchronized (REQUESTS) {
            if (onlyIfWaiting && transfer.started) return;
            removeTransfer(transfer, onlyIfWaiting);
            startWaiting();
        }
    }

    private static void removeTransfer(Transfer transfer, boolean timedOut) {
        if (!REQUESTS.remove(transfer.id, transfer)) return;
        transfer.cancel();
        if (transfer.started) {
            activeRequests--;
        } else {
            WAITING.remove(transfer);
            transfer.queueDeadline.cancel(false);
            error(transfer.openResult, timedOut ? "busy" : "cancelled",
                    timedOut ? "Timed out waiting for a client certificate connection"
                            : "The client certificate request was cancelled");
            transfer.openResult = null;
            transfer.start = null;
        }
    }

    private static boolean submit(
            ThreadPoolExecutor executor, MethodChannel.Result result, Runnable task) {
        try {
            executor.execute(task);
            return true;
        } catch (RejectedExecutionException e) {
            error(result, "busy", "The client certificate service is busy");
            return false;
        }
    }

    private static void error(MethodChannel.Result result, String code, String message) {
        result.error(code, message, null);
    }

    private static HttpUrl origin(MethodCall call) {
        return MtlsHttp.origin(required(call, "origin"));
    }

    private static String required(MethodCall call, String key) {
        String value = call.argument(key);
        if (value == null || value.isEmpty()) throw new IllegalArgumentException("Missing " + key);
        return value;
    }

    private static ThreadPoolExecutor executor(int threads, String name) {
        ThreadPoolExecutor executor = new ThreadPoolExecutor(
                threads, threads, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(32),
                task -> daemon(task, name));
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    private static Thread daemon(Runnable task, String name) {
        Thread thread = new Thread(task, name);
        thread.setDaemon(true);
        return thread;
    }

    private static final class Engine {
        final Context context;
        final AtomicBoolean choosing = new AtomicBoolean();
        volatile boolean attached = true;

        Engine(Context context) {
            this.context = context;
        }
    }

    /** Owns one socket and permits at most one body read at a time. */
    private static final class Transfer {
        final Engine owner;
        final String slot;
        final String id;
        // The queue fields are guarded by REQUESTS. Socket state is guarded by this transfer.
        Runnable start;
        MethodChannel.Result openResult;
        ScheduledFuture<?> queueDeadline;
        boolean started;
        private Call call;
        private Response response;
        private ScheduledFuture<?> idleDeadline;
        private boolean closed;
        private boolean reading;

        Transfer(Engine owner, String slot, String id) {
            this.owner = owner;
            this.slot = slot;
            this.id = id;
        }

        synchronized boolean closed() {
            return closed || !owner.attached;
        }

        synchronized boolean setCall(Call next) {
            if (closed()) return false;
            call = next;
            return true;
        }

        synchronized boolean setResponse(Response next) {
            if (closed()) return false;
            response = next;
            resetDeadline();
            return true;
        }

        synchronized ResponseBody beginRead() {
            if (closed() || reading || response == null) return null;
            reading = true;
            stopDeadline();
            return response.body();
        }

        synchronized void endRead() {
            reading = false;
            if (closed()) {
                closeResponse();
            } else {
                resetDeadline();
            }
        }

        synchronized void cancel() {
            if (closed) return;
            closed = true;
            stopDeadline();
            if (call != null) call.cancel();
            if (!reading) closeResponse();
        }

        private void resetDeadline() {
            stopDeadline();
            idleDeadline = DEADLINES.schedule(() -> finish(this), 60, TimeUnit.SECONDS);
        }

        private void stopDeadline() {
            if (idleDeadline != null) {
                idleDeadline.cancel(false);
                idleDeadline = null;
            }
        }

        private void closeResponse() {
            if (response != null) {
                response.close();
                response = null;
            }
        }
    }
}
