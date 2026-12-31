package com.barnabas.absorb.mtls;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.KeyChain;
import android.security.KeyChainException;
import android.util.AtomicFile;
import android.util.Base64;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import okhttp3.HttpUrl;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** KeyChain references only. The private key never leaves Android's credential store. */
public final class MtlsBindings {
    private static final Map<String, Selection> selections = new HashMap<>();
    private static final long SELECTION_NANOS = TimeUnit.MINUTES.toNanos(30);

    private MtlsBindings() {}

    static String slot(String account, HttpUrl origin) {
        if (account.isEmpty() || account.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid account key");
        }
        return digest((account + "\0" + origin).getBytes(StandardCharsets.UTF_8));
    }

    static String activeAccount(Context context) {
        SharedPreferences prefs = context.getSharedPreferences("FlutterSharedPreferences", Context.MODE_PRIVATE);
        String server = prefs.getString("flutter.server_url", "");
        String username = prefs.getString("flutter.username", "");
        String token = prefs.getString("flutter.token", "");
        if (server.isEmpty() || username.isEmpty() || token.isEmpty()
                || "bookorbit".equals(prefs.getString("flutter.server_backend", ""))) return null;
        server = server.trim().replaceAll("\\s+", "").replaceAll("/+$", "");
        String accountScope = server.replaceFirst("^https?://", "") + "_" + username;
        if (!accountScope.equals(prefs.getString("flutter.active_account_scope", ""))) return null;
        try {
            HttpUrl origin = MtlsHttp.httpsUrl(server).newBuilder()
                    .encodedPath("/").query(null).build();
            String account = new JSONArray().put(server).put(username).toString()
                    .replace("\\/", "/");
            if (!exists(context, slot(account, origin))) return null;
            return account;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Account partition used by the local-only artwork provider. */
    public static String activeArtworkScope(Context context) {
        String account = activeAccount(context);
        if (account == null) return null;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(account.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) hex.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
            return hex.toString();
        } catch (IllegalArgumentException | NoSuchAlgorithmException e) {
            return null;
        }
    }

    // Selections are confined to the control executor. Workers also read disk metadata.
    static String addSelection(Object owner, HttpUrl origin, Binding binding) {
        expireSelections();
        String id = UUID.randomUUID().toString();
        selections.put(id, new Selection(owner, origin, binding));
        return id;
    }

    static Binding getSelection(Object owner, String id, HttpUrl origin) {
        expireSelections();
        Selection selected = selections.get(id);
        if (selected == null || selected.owner != owner || !selected.origin.equals(origin)) {
            return null;
        }
        return selected.binding;
    }

    static void discard(Object owner, String id) {
        Selection selection = selections.get(id);
        if (selection != null && selection.owner == owner) selections.remove(id);
    }

    static void discardAll(Object owner) {
        selections.values().removeIf(selection -> selection.owner == owner);
    }

    private static void expireSelections() {
        long now = System.nanoTime();
        selections.values().removeIf(selection -> now - selection.created > SELECTION_NANOS);
    }

    static boolean exists(Context context, String slot) {
        File base = file(context, slot).getBaseFile();
        return base.exists() || new File(base.getPath() + ".bak").exists();
    }

    static synchronized Binding get(Context context, String slot) throws IOException, JSONException {
        try {
            String content = new String(file(context, slot).readFully(), StandardCharsets.UTF_8);
            JSONObject json = new JSONObject(content);
            return new Binding(json.getString("alias"), json.getString("fingerprint"));
        } catch (FileNotFoundException e) {
            if (exists(context, slot)) throw e;
            return null;
        }
    }

    static synchronized void save(Context context, String slot, Binding binding) throws IOException, JSONException {
        AtomicFile atomic = file(context, slot);
        File dir = atomic.getBaseFile().getParentFile();
        if (dir == null || (!dir.isDirectory() && !dir.mkdirs())) {
            throw new IOException("Could not create client certificate settings directory");
        }
        JSONObject json = new JSONObject()
                .put("alias", binding.alias)
                .put("fingerprint", binding.fingerprint);
        byte[] bytes = json.toString().getBytes(StandardCharsets.UTF_8);
        FileOutputStream stream = atomic.startWrite();
        try {
            stream.write(bytes);
            atomic.finishWrite(stream);
        } catch (IOException | RuntimeException e) {
            atomic.failWrite(stream);
            throw e;
        }
        Binding saved = get(context, slot);
        if (saved == null || !saved.alias.equals(binding.alias)
                || !saved.fingerprint.equals(binding.fingerprint)) {
            throw new IOException("Could not save client certificate settings");
        }
    }

    static synchronized void remove(Context context, String slot) throws IOException {
        file(context, slot).delete();
        if (exists(context, slot)) throw new IOException("Could not remove client certificate settings");
    }

    private static AtomicFile file(Context context, String slot) {
        return new AtomicFile(new File(new File(context.getNoBackupFilesDir(), "absorb_mtls"), slot));
    }

    static Identity identity(Context context, String alias)
            throws KeyChainException, InterruptedException, GeneralSecurityException {
        PrivateKey key = KeyChain.getPrivateKey(context, alias);
        X509Certificate[] chain = KeyChain.getCertificateChain(context, alias);
        if (key == null || chain == null || chain.length == 0) {
            throw new GeneralSecurityException("Client identity is unavailable");
        }
        chain[0].checkValidity();
        return new Identity(new Binding(alias, digest(chain[0].getEncoded())), key, chain);
    }

    private static String digest(byte[] input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
            return Base64.encodeToString(digest, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    static final class Binding {
        final String alias;
        final String fingerprint;

        Binding(String alias, String fingerprint) {
            this.alias = alias;
            this.fingerprint = fingerprint;
        }
    }

    static final class Identity {
        final Binding binding;
        final PrivateKey key;
        final X509Certificate[] chain;

        Identity(Binding binding, PrivateKey key, X509Certificate[] chain) {
            this.binding = binding;
            this.key = key;
            this.chain = chain;
        }
    }

    private static final class Selection {
        final Object owner;
        final HttpUrl origin;
        final Binding binding;
        final long created = System.nanoTime();

        Selection(Object owner, HttpUrl origin, Binding binding) {
            this.owner = owner;
            this.origin = origin;
            this.binding = binding;
        }
    }
}
