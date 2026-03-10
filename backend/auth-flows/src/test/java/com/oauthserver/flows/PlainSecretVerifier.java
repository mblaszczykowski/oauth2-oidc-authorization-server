package com.oauthserver.flows;

import com.oauthserver.core.port.SecretVerifier;

/** Test stand-in for Argon2id — a 1:1 comparison, sufficient for testing flow logic. */
final class PlainSecretVerifier implements SecretVerifier {
    @Override
    public boolean matches(String rawSecret, String encodedHash) {
        return rawSecret != null && rawSecret.equals(encodedHash);
    }

    @Override
    public String encode(String rawSecret) {
        return rawSecret;
    }
}
