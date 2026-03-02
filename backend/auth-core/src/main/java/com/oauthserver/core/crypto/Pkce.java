package com.oauthserver.core.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * RFC 7636 §4.6: code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier))).
 * Tylko S256 jest tu obsługiwane — "plain" jest odrzucane wcześniej w pipeline walidacji
 * /authorize (patrz auth-pipeline PkceValidationHandler i ADR-0004).
 */
public final class Pkce {

    private Pkce() {
    }

    public static boolean verify(String codeVerifier, String expectedCodeChallenge) {
        if (codeVerifier == null || codeVerifier.length() < 43 || codeVerifier.length() > 128) {
            return false; // długość code_verifier narzucona przez RFC 7636 §4.1
        }
        String computed = challengeFromVerifier(codeVerifier);
        return MessageDigest.isEqual(
                computed.getBytes(StandardCharsets.UTF_8),
                expectedCodeChallenge.getBytes(StandardCharsets.UTF_8));
    }

    public static String challengeFromVerifier(String codeVerifier) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 nie jest dostępne w tym środowisku", e);
        }
    }
}
