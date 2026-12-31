package com.barnabas.absorb.mtls;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.IOException;
import java.util.Collections;
import java.util.Map;
import okhttp3.Request;
import org.junit.Test;

public class HlsScopeTest {
    private static final String BASE = "https://example.org/abs";
    private static final String DIR = BASE + "/hls/play_42/";
    private static final Map<String, String> HEADERS = Collections.singletonMap("X-Proxy", "test");
    private final HlsScope scope = new HlsScope(BASE, DIR + "output.m3u8", HEADERS);

    @Test public void protectsAllResourceTypesAndRanges() {
        for (String file : new String[]{"output.m3u8", "nested/audio.m3u8", "output-1.ts?x=2",
                "init.mp4", "audio.m4s", "key.bin"}) {
            Request request = scope.request(DIR + file, 10, 5);
            assertEquals(DIR + file, request.url().toString());
            assertEquals("test", request.header("X-Proxy"));
            assertEquals("bytes=10-14", request.header("Range"));
        }
        assertEquals("bytes=4-", scope.request(DIR + "audio.ts", 4, -1).header("Range"));
    }

    @Test public void refusesForeignOrAmbiguousResources() {
        for (String url : new String[]{"http://example.org/abs/hls/play_42/a",
                "https://example.org:444/abs/hls/play_42/a", "https://user@example.org/abs/hls/play_42/a",
                "https://foreign.example/abs/hls/play_42/a", "file:///abs/hls/play_42/a",
                BASE + "/hls/play_421/a", DIR + "../other/secret", DIR + "%2e%2e/a",
                DIR + "..%2fa", DIR + "%252e%252e/a", DIR + "a#fragment"}) {
            assertThrows(url, IllegalArgumentException.class, () -> scope.request(url, 0, -1));
        }
        assertThrows(IllegalArgumentException.class,
                () -> new HlsScope(BASE, "https://example.org/hls/play_42/output.m3u8", HEADERS));
        assertThrows(IllegalArgumentException.class, () -> new HlsScope(BASE, DIR + "output.m3u8",
                Collections.singletonMap("hOsT", "example.org")));
    }

    @Test public void rejectsRedirectsAndInconsistentRanges() throws Exception {
        assertEquals(-1, HlsScope.responseLength(200, null, -1, 0, -1));
        assertEquals(5, HlsScope.responseLength(206, "bytes 10-14/50", 5, 10, 5));
        assertEquals(40, HlsScope.responseLength(206, "bytes 10-49/50", 40, 10, -1));
        assertThrows(IOException.class, () -> HlsScope.responseLength(206, "bytes 10-14/14", 5, 10, 5));
        assertThrows(IOException.class, () -> HlsScope.responseLength(206, "bytes 10-14/50", 5, 10, -1));
        assertThrows(IOException.class, () -> HlsScope.responseLength(302, null, 0, 0, -1));
        assertThrows(IOException.class, () -> HlsScope.responseLength(200, null, 50, 10, 5));
        assertThrows(IOException.class, () -> HlsScope.responseLength(206, "bytes 0-4/50", 5, 10, 5));
        assertThrows(IOException.class, () -> HlsScope.responseLength(206, "bytes 10-14/50", 4, 10, 5));
    }
}
