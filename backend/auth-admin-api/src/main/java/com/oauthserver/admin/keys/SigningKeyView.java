package com.oauthserver.admin.keys;

import com.oauthserver.core.model.SigningKey;

import java.time.Instant;

/**
 * Signing key view for the console. Deliberately WITHOUT {@code privateKeyEncrypted} or
 * {@code publicKeyJwk} — the console needs the lifecycle timeline, not the key material;
 * the public part is available under {@code /.well-known/jwks.json} anyway.
 */
public record SigningKeyView(
        String kid,
        String algorithm,
        String status,
        Instant activeFrom,
        Instant activeUntil,
        Instant createdAt,
        boolean usableForSigning,
        boolean usableForVerification
) {

    static SigningKeyView from(SigningKey key) {
        return new SigningKeyView(
                key.kid(),
                key.algorithm().name(),
                key.status().name(),
                key.activeFrom(),
                key.activeUntil(),
                key.createdAt(),
                key.isValidForSigning(),
                key.isValidForVerification());
    }
}
