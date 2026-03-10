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

    /** ACTIVE + RETIRING — everything that can still verify a signature (JWKS, zero-downtime key rotation). */
    List<SigningKey> findAllValidForVerification();

    /** {@code activeUntil} may be {@code null} (e.g. for status ACTIVE). */
    void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil);

    /**
     * ATOMICALLY: demotes the current ACTIVE key to RETIRING and inserts the new one as ACTIVE.
     * <p>
     * As two separate writes this was unsafe: a failure between them (or a second instance
     * doing the same thing) could permanently leave two ACTIVE keys, since rotation demotes
     * exactly one — the ACTIVE population would never shrink and rotation would stop
     * achieving anything. The database additionally enforces the invariant with a partial
     * unique index, so the loser of a race gets an error instead of silently creating a duplicate.
     *
     * @return the newly saved active key
     */
    SigningKey rotateTo(SigningKey newActiveKey, Instant retiringUntil);
}
