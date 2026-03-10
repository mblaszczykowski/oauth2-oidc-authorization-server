package com.oauthserver.core.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * RFC 7636 §4.6: code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier))).
 * Only S256 is supported here — "plain" is rejected earlier in the /authorize validation
 * pipeline (see auth-pipeline's PkceValidationHandler and ADR-0004).
 */
public final class Pkce {

    private Pkce() {
    }

    public static boolean verify(String codeVerifier, String expectedCodeChallenge) {
        if (codeVerifier == null || codeVerifier.length() < 43 || codeVerifier.length() > 128) {
            return false; // code_verifier length mandated by RFC 7636 §4.1
        }
        if (expectedCodeChallenge == null) {
            return false; // nothing to compare against — fail closed instead of NPEing below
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
            throw new IllegalStateException("SHA-256 is not available in this environment", e);
        }
    }
}
