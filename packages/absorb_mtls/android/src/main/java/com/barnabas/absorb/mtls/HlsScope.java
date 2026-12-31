package com.barnabas.absorb.mtls;

import java.io.IOException;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import okhttp3.HttpUrl;
import okhttp3.Request;

/** Only the issuing ABS HLS session directory may receive this source's credentials. */
final class HlsScope {
    private static final Pattern CONTENT_RANGE = Pattern.compile("bytes ([0-9]+)-([0-9]+)/([0-9]+|\\*)");
    final HttpUrl origin;
    private final String directory;
    private final Request template;

    HlsScope(String server, String playlist, Map<String, String> headers) {
        HttpUrl base = MtlsHttp.httpsUrl(server);
        origin = base.newBuilder().encodedPath("/").query(null).build();
        HttpUrl initial = MtlsHttp.httpsUrl(playlist);
        String prefix = base.encodedPath().replaceAll("/+$", "") + "/hls/";
        String path = initial.encodedPath();
        if (base.query() != null || !path.startsWith(prefix)
                || !path.substring(prefix.length()).matches("[A-Za-z0-9_-]+/[A-Za-z0-9_-]+\\.m3u8")) {
            throw new IllegalArgumentException("Expected an ABS HLS session playlist");
        }
        directory = path.substring(0, path.lastIndexOf('/') + 1);
        Request.Builder builder = new Request.Builder().url(checkedUrl(playlist));
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String key = entry.getKey();
            if ("Host".equalsIgnoreCase(key) || "Range".equalsIgnoreCase(key)
                    || "If-Range".equalsIgnoreCase(key) || "Transfer-Encoding".equalsIgnoreCase(key)
                    || "Content-Length".equalsIgnoreCase(key)) {
                throw new IllegalArgumentException("Invalid protected stream header");
            }
            builder.header(key, entry.getValue());
        }
        template = builder.header("Accept-Encoding", "identity").build();
    }

    private HttpUrl checkedUrl(String input) {
        HttpUrl url = MtlsHttp.httpsUrl(input);
        String path = url.encodedPath();
        // ABS generates simple filenames. Exclude ambiguous escapes and path
        // parameters that a reverse proxy might normalize a second time.
        if (!MtlsHttp.sameOrigin(origin, url) || !path.startsWith(directory)
                || path.contains("//") || !path.substring(directory.length()).matches("[A-Za-z0-9._~/-]+")) {
            throw new IllegalArgumentException("Outside the protected HLS session");
        }
        return url;
    }

    Request request(String input, long start, long length) {
        Request.Builder builder = template.newBuilder().url(checkedUrl(input));
        if (start != 0 || length != -1) {
            String end = length == -1 ? "" : Long.toString(Math.addExact(start, length - 1));
            builder.header("Range", "bytes=" + start + "-" + end);
        }
        return builder.build();
    }

    /** Refuse ignored ranges so a seek never plays the wrong part of a segment. */
    static long responseLength(int status, String range, long size, long start, long length)
            throws IOException {
        if (status == 200 && start == 0 && length == -1) return size;
        if (status == 206 && (start != 0 || length != -1) && range != null) {
            Matcher match = CONTENT_RANGE.matcher(range);
            if (match.matches()) {
                try {
                    long first = Long.parseLong(match.group(1));
                    long last = Long.parseLong(match.group(2));
                    long count = last - first + 1;
                    String total = match.group(3);
                    if (!"*".equals(total)) {
                        long sizeOfResource = Long.parseLong(total);
                        if (last >= sizeOfResource || (length == -1 && last != sizeOfResource - 1)) {
                            throw new IOException("Inconsistent protected HLS range");
                        }
                    }
                    if (first == start && count > 0 && (size == -1 || count == size)
                            && (length == -1 || count == length)) return count;
                } catch (NumberFormatException ignored) {
                    // Treat overlong offsets as malformed responses.
                }
            }
        }
        throw new IOException("Invalid protected HLS response (HTTP " + status + ")");
    }
}
