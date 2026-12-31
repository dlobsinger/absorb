package com.barnabas.absorb.mtls;

import static com.barnabas.absorb.mtls.PodcastSession.require;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.SystemClock;
import android.util.AtomicFile;
import androidx.work.BackoffPolicy;
import androidx.work.Constraints;
import androidx.work.NetworkType;
import androidx.work.OneTimeWorkRequest;
import androidx.work.WorkInfo;
import androidx.work.WorkManager;
import androidx.work.Worker;
import androidx.work.WorkerParameters;
import io.flutter.plugin.common.MethodCall;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLException;
import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Engine-independent fetch. Dart publishes completed files and acknowledges them via cancelPodcast. */
public final class PodcastWorker extends Worker {
    // Serialize metadata changes and registration of calls with explicit cancellation.
    private static final Map<UUID, PodcastWorker> ACTIVE = new HashMap<>();
    // Completed downloads no longer have a worker to bound a wait for credential rotation.
    private static final Map<File, Long> ROTATIONS = new HashMap<>();
    private final Context context;
    private final File dir;
    private volatile Call call;
    private volatile boolean cancelled;
    private long deadline;

    public PodcastWorker(Context context, WorkerParameters params) {
        super(context, params);
        this.context = context.getApplicationContext();
        dir = new File(root(context), getId().toString());
    }

    private static File root(Context context) {
        return new File(context.getNoBackupFilesDir(), "absorb_podcasts");
    }

    private static JSONObject read(File dir) throws IOException, JSONException {
        AtomicFile file = new AtomicFile(new File(dir, "job"));
        return new JSONObject(new String(file.readFully(), StandardCharsets.UTF_8));
    }

    private static void write(File dir, JSONObject job) throws IOException {
        AtomicFile file = new AtomicFile(new File(dir, "job"));
        byte[] bytes = job.toString().getBytes(StandardCharsets.UTF_8);
        FileOutputStream stream = file.startWrite();
        try {
            stream.write(bytes);
            file.finishWrite(stream);
        } catch (IOException | RuntimeException e) {
            file.failWrite(stream);
            throw e;
        }
        if (!java.util.Arrays.equals(bytes, file.readFully())) throw new IOException("Staging failed");
    }

    static Object handle(Context context, MethodCall message) throws Exception {
        String raw = message.argument("jobId");
        if (raw.matches("[a-f0-9]{32}")) {
            raw = raw.replaceFirst("(.{8})(.{4})(.{4})(.{4})(.{12})", "$1-$2-$3-$4-$5");
        }
        UUID id = UUID.fromString(raw);
        require(id.toString().equals(raw));
        File dir = new File(root(context), raw);
        if ("cancelPodcast".equals(message.method)) {
            cancel(context, dir);
            return null;
        }
        WorkManager manager = WorkManager.getInstance(context);
        if ("getPodcast".equals(message.method)) {
            WorkInfo info = manager.getWorkInfoById(id).get(3, TimeUnit.SECONDS);
            synchronized (ACTIVE) {
                return status(context, dir, info);
            }
        }
        HttpUrl origin = MtlsHttp.origin(message.argument("origin"));
        String account = message.argument("account");
        String slot = MtlsBindings.slot(account, origin);
        MtlsBindings.Binding binding = MtlsBindings.get(context, slot);
        require(binding != null);
        boolean wifi = message.argument("wifiOnly");
        JSONObject job = new JSONObject().put("account", account).put("origin", origin.toString())
                .put("slot", slot).put("fingerprint", binding.fingerprint).put("wifi", wifi);
        PodcastSession session = new PodcastSession(context, job, true);
        List<String> urls = message.argument("urls");
        require(!urls.isEmpty() && urls.size() <= 100);
        JSONArray tracks = new JSONArray();
        for (String url : urls) {
            tracks.put(new JSONObject().put("url", session.mediaUrl(url).toString()));
        }
        job.put("tracks", tracks);
        Constraints.Builder constraints = new Constraints.Builder();
        if (wifi) {
            // WorkManager falls back to UNMETERED before API 28. Also check the
            // default network actually used by OkHttp, including during reads.
            constraints.setRequiredNetworkRequest(new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build(), NetworkType.UNMETERED);
        } else {
            constraints.setRequiredNetworkType(NetworkType.CONNECTED);
        }
        OneTimeWorkRequest work = new OneTimeWorkRequest.Builder(PodcastWorker.class)
                .setId(id)
                .setConstraints(constraints.build())
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
                .build();
        // All engines enqueue on the same control executor. The old owner
        // retains its UUID, including while Dart is publishing a finished job.
        checkDuplicate(context, manager, slot, tracks);
        require(dir.mkdirs());
        try {
            write(dir, job);
            manager.enqueue(work).getResult().get(5, TimeUnit.SECONDS);
        } catch (Exception e) {
            cancel(context, dir);
            throw e;
        }
        return null;
    }

    static final class Duplicate extends Exception {}

    private static void checkDuplicate(Context context, WorkManager manager, String slot,
                                       JSONArray tracks) throws Exception {
        File[] jobs = root(context).listFiles();
        if (jobs == null) return;
        for (File dir : jobs) {
            synchronized (ACTIVE) {
                try {
                    JSONObject previous = read(dir);
                    if (!slot.equals(previous.getString("slot"))) continue;
                    JSONArray saved = previous.getJSONArray("tracks");
                    if (saved.length() != tracks.length()) continue;
                    int i = 0;
                    while (i < tracks.length() && saved.getJSONObject(i).getString("url")
                            .equals(tracks.getJSONObject(i).getString("url"))) i++;
                    if (i < tracks.length()) continue;
                } catch (JSONException | IOException ignored) {
                    continue; // No usable metadata for this job.
                }
            }
            WorkInfo info = manager.getWorkInfoById(UUID.fromString(dir.getName())).get(3, TimeUnit.SECONDS);
            synchronized (ACTIVE) {
                if (!"failed".equals(status(context, dir, info).get("state"))) throw new Duplicate();
            }
        }
    }

    private static Map<String, Object> status(Context context, File dir, WorkInfo info) {
        Map<String, Object> result = new HashMap<>();
        if (!dir.exists()) {
            result.put("state", "missing");
            return result;
        }
        result.put("state", "failed");
        try {
            JSONObject job = read(dir);
            new PodcastSession(context, job);
            ROTATIONS.remove(dir);
            JSONArray tracks = job.getJSONArray("tracks");
            List<String> paths = new ArrayList<>();
            double progress = 0;
            for (int i = 0; i < tracks.length(); i++) {
                File media = new File(dir, i + ".media");
                long length = tracks.getJSONObject(i).optLong("length", 0);
                if (media.exists()) {
                    require(length > 0 && media.length() == length);
                    paths.add(media.getAbsolutePath());
                    progress++;
                } else if (length > 0) {
                    progress += Math.min(1.0, (double) new File(dir, i + ".part").length() / length);
                }
            }
            if (paths.size() == tracks.length()) {
                result.put("state", "complete");
                result.put("paths", paths);
            } else if (info != null && !info.getState().isFinished()) {
                result.put("state", "pending");
            }
            result.put("progress", progress / tracks.length());
        } catch (PodcastSession.Rotating e) {
            if (info != null && !info.getState().isFinished()) {
                result.put("state", "pending");
            } else if (info == null || info.getState() == WorkInfo.State.SUCCEEDED) {
                long now = SystemClock.elapsedRealtime();
                long started = ROTATIONS.computeIfAbsent(dir, unused -> now);
                if (now - started < TimeUnit.MINUTES.toMillis(1)) result.put("state", "pending");
            }
        } catch (IOException | JSONException | RuntimeException ignored) {
            // Fail closed on stale account or corrupt metadata.
        }
        return result;
    }

    static void cancelSlot(Context context, String slot) throws IOException {
        File root = root(context);
        if (!root.exists()) return;
        File[] dirs = root.listFiles();
        if (dirs == null) throw new IOException("Download storage unavailable");
        for (File dir : dirs) {
            synchronized (ACTIVE) {
                try {
                    if (!slot.equals(read(dir).getString("slot"))) continue;
                } catch (IOException | JSONException ignored) {
                    // An unreadable job cannot safely be resumed.
                }
                cancel(context, dir);
            }
        }
    }

    private static void cancel(Context context, File dir) throws IOException {
        synchronized (ACTIVE) {
            ROTATIONS.remove(dir);
            if (!dir.exists()) return;
            UUID id = UUID.fromString(dir.getName());
            PodcastWorker worker = ACTIVE.get(id);
            if (worker != null) {
                worker.cancelled = true;
                worker.stopCall();
            }
            WorkManager.getInstance(context).cancelWorkById(id);
            new AtomicFile(new File(dir, "job")).delete();
            File[] files = dir.listFiles();
            if (files != null) for (File file : files) file.delete();
            if (!dir.delete() && dir.exists()) throw new IOException("Download cleanup failed");
        }
    }

    private void stopCall() {
        Call current = call;
        if (current != null) current.cancel();
    }

    @Override
    public void onStopped() {
        stopCall(); // WorkManager may restart this job. Keep its staging files.
    }

    private void checkRunning() throws IOException {
        if (cancelled || isStopped() || SystemClock.elapsedRealtime() >= deadline) {
            throw new IOException("Stopped download");
        }
    }

    private void checkNetwork(boolean wifi) throws IOException {
        if (!wifi) return;
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            throw new IOException("Waiting for Wi-Fi");
        }
    }

    @Override
    public Result doWork() {
        if (getRunAttemptCount() >= 6) return Result.failure();
        deadline = SystemClock.elapsedRealtime() + TimeUnit.MINUTES.toMillis(8);
        try {
            JSONObject job;
            synchronized (ACTIVE) {
                if (ACTIVE.containsKey(getId())) return Result.retry();
                ACTIVE.put(getId(), this);
                job = read(dir);
            }
            PodcastSession session = new PodcastSession(context, job);
            MtlsBindings.Identity identity = MtlsBindings.identity(context, session.binding.alias);
            require(session.binding.fingerprint.equals(identity.binding.fingerprint));
            OkHttpClient client = MtlsHttp.newClient(session.origin, identity.key, identity.chain,
                    MtlsHttp.defaultTrustManager());
            JSONArray tracks = job.getJSONArray("tracks");
            for (int i = 0; i < tracks.length(); i++) {
                if (!new File(dir, i + ".media").exists()) fetch(client, job, i);
            }
            return Result.success();
        } catch (SSLException e) {
            return Result.failure();
        } catch (IOException e) {
            return getRunAttemptCount() < 5 ? Result.retry() : Result.failure();
        } catch (Exception e) {
            return Result.failure();
        } finally {
            synchronized (ACTIVE) {
                ACTIVE.remove(getId(), this);
            }
        }
    }

    private void fetch(OkHttpClient client, JSONObject job, int index) throws Exception {
        JSONObject track = job.getJSONArray("tracks").getJSONObject(index);
        File partial = new File(dir, index + ".part");
        boolean wifi = job.getBoolean("wifi");
        long length = track.optLong("length", 0);
        String etag = track.optString("etag", "");
        long offset = partial.length();
        if (offset >= length || etag.isEmpty()) offset = 0;
        PodcastSession session = new PodcastSession(context, job);
        Request.Builder request = session.request(track.getString("url"));
        if (offset > 0) {
            request.header("Range", "bytes=" + offset + "-").header("If-Range", etag);
        }
        checkNetwork(wifi);
        synchronized (ACTIVE) {
            checkRunning();
            call = client.newCall(request.build());
            call.timeout().timeout(Math.max(1, deadline - SystemClock.elapsedRealtime()), TimeUnit.MILLISECONDS);
        }
        try (Response response = call.execute()) {
            int code = response.code();
            // Only the app rotates credentials. A 401 can recover if the app
            // persists fresh tokens before the remaining attempts run out.
            if (code == 401 || code == 429 || code == 408 || code >= 500) {
                throw new IOException("Temporary HTTP error");
            }
            String validator = response.header("ETag", "");
            long count = response.body().contentLength();
            if (offset > 0 && (code == 206 || code == 416)) {
                String expected = "bytes " + offset + "-" + (length - 1) + "/" + length;
                if (code != 206 || !validator.equals(etag) || count != length - offset
                        || !expected.equals(response.header("Content-Range"))) {
                    if (!partial.delete()) throw new IOException("Could not reset download");
                    throw new IOException("Restart download from byte zero");
                }
            } else {
                require(code == 200 && response.header("Content-Range") == null);
                offset = 0;
                length = count;
            }
            String type = response.header("Content-Type", "").split(";", 2)[0]
                    .trim().toLowerCase(Locale.ROOT);
            require(count > 0 && "identity".equalsIgnoreCase(response.header("Content-Encoding", "identity"))
                    && (type.startsWith("audio/") || type.equals("application/octet-stream")
                        || type.equals("application/ogg") || type.equals("video/mp4")
                        || type.equals("video/webm")));
            FileOutputStream stream;
            synchronized (ACTIVE) {
                checkRunning();
                // Truncate before replacing the validator, including when Range was ignored.
                stream = new FileOutputStream(partial, offset > 0);
            }
            try (FileOutputStream out = stream; InputStream in = response.body().byteStream()) {
                if (offset == 0) {
                    track.put("length", length);
                    track.put("etag", validator.matches("\"[!#-~]*\"") ? validator : "");
                    synchronized (ACTIVE) {
                        checkRunning();
                        write(dir, job);
                    }
                }
                byte[] buffer = new byte[64 * 1024];
                long nextCheck = 0;
                int n;
                while ((n = in.read(buffer)) != -1) {
                    checkRunning();
                    if (SystemClock.elapsedRealtime() >= nextCheck) {
                        checkNetwork(wifi);
                        new PodcastSession(context, job);
                        nextCheck = SystemClock.elapsedRealtime() + 1000;
                    }
                    require(n <= length - offset);
                    out.write(buffer, 0, n);
                    offset += n;
                }
                if (offset != length) throw new IOException("Incomplete download");
                out.getFD().sync();
            }
            synchronized (ACTIVE) {
                checkRunning();
                new PodcastSession(context, job);
                require(partial.length() == length && partial.renameTo(new File(dir, index + ".media")));
            }
        } finally {
            call = null;
        }
    }
}
