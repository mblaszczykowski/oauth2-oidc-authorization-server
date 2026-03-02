package com.oauthserver.web.security;

import com.oauthserver.core.port.SecretVerifier;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Jedyne miejsce w systemie, gdzie Spring Security robi coś więcej niż sesję/CSRF — hashowanie
 * haseł/client_secret Argon2id (zwycięzca Password Hashing Competition, plan.md §1). Client
 * i User w auth-core znają wynikowy hash, nigdy sam encoder.
 */
@Component
public class Argon2SecretVerifier implements SecretVerifier {

    private final Argon2PasswordEncoder encoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();

    @Override
    public boolean matches(String rawSecret, String encodedHash) {
        return rawSecret != null && encodedHash != null && encoder.matches(rawSecret, encodedHash);
    }

    @Override
    public String encode(String rawSecret) {
        return encoder.encode(rawSecret);
    }
}
