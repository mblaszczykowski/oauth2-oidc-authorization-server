package com.oauthserver.core.port;

/**
 * Port for hashing/verifying client_secret values and user passwords. The implementation
 * (Argon2id via Spring Security) lives in auth-web — auth-flows stays framework-free and
 * testable without a Spring container (ADR-0001).
 */
public interface SecretVerifier {
    boolean matches(String rawSecret, String encodedHash);

    String encode(String rawSecret);
}
