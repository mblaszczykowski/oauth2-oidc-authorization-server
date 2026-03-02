package com.oauthserver.core.port;

/**
 * Port do hashowania/weryfikacji client_secret i haseł użytkowników. Implementacja (Argon2id
 * przez Spring Security) żyje w auth-web — auth-flows i auth-pipeline zostają framework-free
 * i testowalne bez kontenera Spring (ADR-0001).
 */
public interface SecretVerifier {
    boolean matches(String rawSecret, String encodedHash);

    String encode(String rawSecret);
}
