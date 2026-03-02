package com.oauthserver.flows;

import com.oauthserver.core.port.SecretVerifier;

/** Testowy zamiennik Argon2id — porównanie 1:1, wystarczające do testów logiki flow. */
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
