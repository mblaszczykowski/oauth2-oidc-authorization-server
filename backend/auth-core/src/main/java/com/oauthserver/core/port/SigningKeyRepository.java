package com.oauthserver.core.port;

import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface SigningKeyRepository {
    SigningKey save(SigningKey key);

    Optional<SigningKey> findByKid(String kid);

    Optional<SigningKey> findActiveSigningKey();

    /** ACTIVE + RETIRING — wszystko, co może jeszcze weryfikować podpis (JWKS, plan.md §6.6). */
    List<SigningKey> findAllValidForVerification();

    /** {@code activeUntil} może być {@code null} (np. przy statusie ACTIVE). */
    void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil);
}
