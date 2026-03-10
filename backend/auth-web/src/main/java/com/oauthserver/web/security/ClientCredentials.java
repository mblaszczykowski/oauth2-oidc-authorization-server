package com.oauthserver.web.security;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Resolves client credentials from a request to /token, /token/introspect and /token/revoke —
 * RFC 6749 §2.3.1 (client_secret_basic) with a fallback to client_secret_post.
 * <p>
 * This same block (parse Basic + ternary over form parameters) used to be copy-pasted across
 * three controllers, so every fix — form-decoding below, and also binding the token to the
 * caller — required editing three places, and in practice only ever got made in one.
 */
public record ClientCredentials(String clientId, String clientSecret) {

    public static ClientCredentials resolve(String authorizationHeader, String clientIdParam, String clientSecretParam) {
        ClientCredentials basic = parseBasic(authorizationHeader);
        return basic != null ? basic : new ClientCredentials(clientIdParam, clientSecretParam);
    }

    /** @return {@code null} when the header is absent or malformed. */
    public static ClientCredentials parseBasic(String authorizationHeader) {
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
            // RFC 6749 §2.3.1: both halves are encoded with application/x-www-form-urlencoded
            // BEFORE base64, so they must be decoded accordingly. Without this, a client whose
            // secret contains '+', '%' or a space authenticates fine against a compliant
            // server, but gets invalid_client here.
            return new ClientCredentials(
                    formDecode(decodedStr.substring(0, separator)),
                    formDecode(decodedStr.substring(separator + 1)));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String formDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
