package com.oauthserver.core.model;

import java.time.Instant;

/**
 * {@code publicKeyJwk} and {@code privateKeyEncrypted} are deliberately String/byte[] (opaque) —
 * auth-core doesn't know about Nimbus JOSE+JWT or the encryption format, that's an auth-jwt
 * detail. This entity exists only to define the repository contract without leaking that
 * dependency.
 */
// Note: privateKeyEncrypted is a byte[], so the generated equals/hashCode compare array
// REFERENCE, not content. We deliberately do NOT override them: these objects never end up
// in Sets/Maps and are never compared (confirmed by grep), and a hand-written equals over
// key material would invite data-dependent-timing comparisons. A key's identity is its `kid`.
public record SigningKey(
        String kid,
        SigningAlgorithm algorithm,
        String publicKeyJwk,
        byte[] privateKeyEncrypted,
        SigningKeyStatus status,
        Instant activeFrom,
        Instant activeUntil,
        Instant createdAt
) {

    public boolean isValidForVerification() {
        return status == SigningKeyStatus.ACTIVE || status == SigningKeyStatus.RETIRING;
    }

    public boolean isValidForSigning() {
        return status == SigningKeyStatus.ACTIVE;
    }
}
