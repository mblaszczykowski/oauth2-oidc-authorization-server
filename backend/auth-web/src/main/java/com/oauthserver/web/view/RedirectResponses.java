package com.oauthserver.web.view;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The only place that builds a redirect back to the OAuth client. There used to be three copies
 * of this logic at three different levels of correctness, which by itself produced two bugs:
 * <ul>
 *   <li>the success path in /consent didn't encode at all — a {@code state} containing a space
 *       or a quote (both allowed by RFC 6749 §A.5: {@code VSCHAR = %x20-7E}) blew up
 *       {@code URI.create()} with a 500, and that was AFTER the code had already been saved and
 *       the session deleted, so the user couldn't even retry;</li>
 *   <li>the error paths called {@code .encode()} on the whole URI, which double-encoded a
 *       registered redirect_uri that already contained percent signs ({@code %20} → {@code %2520}).</li>
 * </ul>
 * The correct shape is: encode each <em>value</em> individually, and leave the base URI
 * untouched ({@code build(true)} = "components are already encoded").
 */
public final class RedirectResponses {

    private RedirectResponses() {
    }

    public static ResponseEntity<Void> found(String baseUri, Map<String, String> params) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(baseUri);
        params.forEach((name, value) -> {
            if (value != null) {
                builder.queryParam(name, UriUtils.encode(value, StandardCharsets.UTF_8));
            }
        });
        URI location = builder.build(true).toUri();
        return ResponseEntity.status(HttpStatus.FOUND).location(location).build();
    }

    /** Convenience variant that preserves parameter order (code/error before state). */
    public static ResponseEntity<Void> found(String baseUri, String name1, String value1,
                                              String name2, String value2) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put(name1, value1);
        params.put(name2, value2);
        return found(baseUri, params);
    }
}
