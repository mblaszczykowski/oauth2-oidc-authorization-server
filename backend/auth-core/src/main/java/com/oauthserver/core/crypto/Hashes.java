package com.oauthserver.core.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Hashing of authorization codes / refresh tokens before they're stored — same principle as
 * passwords: a database leak doesn't expose usable values (ADR-0005). Plain
 * SHA-256 / HMAC-SHA256 from java.security — not for user passwords (Argon2id handles those,
 * see the auth-web module / Spring Security).
 */
public final class Hashes {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private Hashes() {
    }

    public static String sha256Hex(String raw) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available in this environment", e);
        }
    }

    public static String hmacSha256Hex(String secret, String raw) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] hash = mac.doFinal(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is not available in this environment", e);
        }
    }

    /** Random opaque token (authorization code, refresh token, session id) — 256 bits of entropy. */
    public static String randomToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
