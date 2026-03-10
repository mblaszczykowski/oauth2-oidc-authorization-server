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
 * <p>
 * Every authorization response also carries {@code iss} (RFC 9207). A client registered with
 * more than one authorization server cannot otherwise tell which of them a redirect came from,
 * which is what makes the mix-up attack work: the attacker gets the user to authorize at an
 * honest AS, then replays the response to the client as if it came from the attacker's own AS.
 * Since {@code iss} belongs on the success redirect AND on every redirected error, it is added
 * here rather than at each call site — the same reasoning that put encoding here.
 */
public final class RedirectResponses {

    private RedirectResponses() {
    }

    /** An authorization response back to the client — always stamped with {@code iss}. */
    public static ResponseEntity<Void> authorizationResponse(String issuer, String baseUri, Map<String, String> params) {
        Map<String, String> stamped = new LinkedHashMap<>(params);
        stamped.put("iss", issuer);
        return found(baseUri, stamped);
    }

    /** Convenience variant that preserves parameter order (code/error before state before iss). */
    public static ResponseEntity<Void> authorizationResponse(String issuer, String baseUri, String name1, String value1,
                                                              String name2, String value2) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put(name1, value1);
        params.put(name2, value2);
        return authorizationResponse(issuer, baseUri, params);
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

}
