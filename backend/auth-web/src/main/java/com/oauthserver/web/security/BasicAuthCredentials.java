package com.oauthserver.web.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** RFC 6749 §2.3.1 (client_secret_basic). Zwraca {@code null} gdy nagłówek nieobecny/niepoprawny —
 *  wołający wtedy próbuje client_secret_post albo traktuje klienta jako public (PKCE-only). */
public record BasicAuthCredentials(String clientId, String clientSecret) {

    public static BasicAuthCredentials parse(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Basic ", 0, 6)) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(authorizationHeader.substring(6).trim());
            String decodedStr = new String(decoded, StandardCharsets.UTF_8);
            int separator = decodedStr.indexOf(':');
            if (separator < 0) {
                return null;
            }
            return new BasicAuthCredentials(decodedStr.substring(0, separator), decodedStr.substring(separator + 1));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
