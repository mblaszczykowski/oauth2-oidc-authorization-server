package com.oauthserver.admin.keys;

import com.oauthserver.core.model.SigningKey;

import java.time.Instant;

/**
 * Widok klucza podpisującego dla konsoli. Celowo BEZ {@code privateKeyEncrypted} i bez
 * {@code publicKeyJwk} — konsola potrzebuje osi czasu cyklu życia, a nie materiału klucza;
 * część publiczna i tak jest dostępna pod {@code /.well-known/jwks.json}.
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
