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
 * Hashowanie authorization code / refresh tokenów przed zapisem do bazy — analogicznie do
 * haseł, wyciek bazy nie ujawnia użytecznych wartości (plan.md §6.3, §6.4). To zwykłe
 * SHA-256 / HMAC-SHA256 z java.security — nie hasła użytkowników (do tego Argon2id, patrz
 * moduł auth-web / Spring Security).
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
            throw new IllegalStateException("SHA-256 nie jest dostępne w tym środowisku", e);
        }
    }

    public static String hmacSha256Hex(String secret, String raw) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] hash = mac.doFinal(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 nie jest dostępne w tym środowisku", e);
        }
    }

    /** Losowy opaque token (authorization code, refresh token, session id) — 256 bitów entropii. */
    public static String randomToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
