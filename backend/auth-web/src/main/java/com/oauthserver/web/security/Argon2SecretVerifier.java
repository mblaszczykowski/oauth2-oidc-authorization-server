package com.oauthserver.web.security;

import com.oauthserver.core.port.SecretVerifier;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * The only place in the system where Spring Security does more than session/CSRF — Argon2id
 * password/client_secret hashing (winner of the Password Hashing Competition, see README §1).
 * Client and User in auth-core only ever know the resulting hash, never the encoder itself.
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
