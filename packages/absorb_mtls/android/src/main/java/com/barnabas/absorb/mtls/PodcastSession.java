package com.barnabas.absorb.mtls;

import android.content.Context;
import java.io.IOException;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import okhttp3.HttpUrl;
import okhttp3.Request;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** One coherent snapshot of the signed-in ABS account. Never serialize its headers. */
final class PodcastSession {
    final HttpUrl origin;
    final MtlsBindings.Binding binding;
    private final HttpUrl base;
    private final String token;
    private final JSONObject headers;

    private static String normalize(String url) {
        return url.trim().replaceAll("\\s+", "").replaceAll("/+$", "");
    }

    static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("Invalid protected download");
    }

    /** The session and saved account are written separately during token rotation. */
    static final class Rotating extends IOException {}

    PodcastSession(Context context, JSONObject job) throws JSONException, IOException {
        this(context, job, false);
    }

    /** Enqueue can validate URLs during rotation, but cannot use any credentials. */
    PodcastSession(Context context, JSONObject job, boolean enqueue) throws JSONException, IOException {
        String account = job.getString("account");
        JSONArray key = new JSONArray(account);
        String server = key.getString(0);
        String user = key.getString(1);
        base = MtlsHttp.httpsUrl(server);
        origin = MtlsHttp.origin(job.getString("origin"));
        require(MtlsHttp.sameOrigin(origin, base) && base.query() == null && !user.isEmpty());
        String slot = MtlsBindings.slot(account, origin);
        require(slot.equals(job.getString("slot")));
        binding = MtlsBindings.get(context, slot);
        require(binding != null && binding.fingerprint.equals(job.getString("fingerprint")));

        Map<String, ?> prefs = context.getSharedPreferences("FlutterSharedPreferences",
                Context.MODE_PRIVATE).getAll();
        String scope = server.replaceFirst("^https?://", "") + "_" + user;
        token = (String) prefs.get("flutter.token");
        require(token != null && !token.isEmpty() && user.equals(prefs.get("flutter.username"))
                && server.equals(normalize((String) prefs.get("flutter.server_url")))
                && scope.equals(prefs.get("flutter.active_account_scope"))
                && (prefs.get("flutter.server_backend") == null
                    || "abs".equals(prefs.get("flutter.server_backend"))));
        JSONArray saved = new JSONArray((String) prefs.get("flutter.saved_accounts"));
        for (int i = 0; i < saved.length(); i++) {
            JSONObject row = saved.getJSONObject(i);
            if (server.equals(normalize(row.getString("serverUrl")))
                    && user.equals(row.getString("username"))
                    && "abs".equals(row.optString("backend", "abs"))) {
                if (!token.equals(row.getString("token"))
                        || !Objects.equals(row.optString("refreshToken", null), prefs.get("flutter.refresh_token"))) {
                    if (!enqueue) throw new Rotating();
                    headers = null;
                    return;
                }
                headers = row.has("customHeaders") ? row.getJSONObject("customHeaders") : new JSONObject();
                return;
            }
        }
        throw new IllegalStateException("No active download account");
    }

    HttpUrl mediaUrl(String input) {
        HttpUrl url = MtlsHttp.httpsUrl(input);
        String prefix = base.encodedPath().replaceAll("/+$", "") + "/api/items/";
        require(MtlsHttp.sameOrigin(origin, url) && url.query() == null
                && url.encodedPath().startsWith(prefix)
                && url.encodedPath().substring(prefix.length())
                        .matches("[A-Za-z0-9_-]+/file/[A-Za-z0-9_-]+"));
        return url;
    }

    Request.Builder request(String input) throws JSONException {
        require(headers != null);
        Request.Builder builder = new Request.Builder().url(mediaUrl(input));
        for (Iterator<String> it = headers.keys(); it.hasNext();) {
            String name = it.next();
            require(!name.equalsIgnoreCase("Host") && !name.equalsIgnoreCase("Range")
                    && !name.equalsIgnoreCase("If-Range") && !name.equalsIgnoreCase("Content-Length")
                    && !name.equalsIgnoreCase("Transfer-Encoding"));
            builder.header(name, headers.getString(name));
        }
        return builder.header("Authorization", "Bearer " + token).header("Accept-Encoding", "identity");
    }
}
