package com.oauthserver.jwt;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.port.SigningKeyRepository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Zero-downtime rotation (zero-downtime key rotation):
 * 1) generates a new ACTIVE key,
 * 2) the previous ACTIVE -> RETIRING with {@code activeUntil = now + overlapWindow},
 * 3) separately (see {@link #retireExpiredKeys()}) RETIRING -> RETIRED once the window has elapsed.
 * The caller (the scheduler in auth-app) decides WHEN to call this — this class knows nothing about Spring.
 */
public final class KeyRotationService {

    private final SigningKeyRepository repository;
    private final SigningKeyFactory factory;
    private final AuthEventPublisher eventPublisher;
    private final Clock clock;
    private final Duration overlapWindow;

    public KeyRotationService(SigningKeyRepository repository, SigningKeyFactory factory,
                               AuthEventPublisher eventPublisher, Clock clock, Duration overlapWindow) {
        this.repository = repository;
        this.factory = factory;
        this.eventPublisher = eventPublisher;
        this.clock = clock;
        this.overlapWindow = overlapWindow;
    }

    public SigningKey rotate(SigningAlgorithm algorithm) {
        Instant now = clock.instant();
        Optional<SigningKey> previousActive = repository.findActiveSigningKey();

        // A single atomic call instead of save() + updateStatus() as two transactions —
        // see the rotateTo() javadoc and ADR-0005.
        SigningKey newKey = repository.rotateTo(factory.generate(algorithm), now.plus(overlapWindow));

        eventPublisher.publish(new AuthEvent.KeyRotated(
                newKey.kid(), previousActive.map(SigningKey::kid).orElse(null), now));

        return newKey;
    }

    /** Called periodically (e.g. hourly) — removes from the JWKS keys whose overlap window has elapsed. */
    public void retireExpiredKeys() {
        Instant now = clock.instant();
        for (SigningKey key : repository.findAllValidForVerification()) {
            if (key.status() == SigningKeyStatus.RETIRING
                    && key.activeUntil() != null
                    && now.isAfter(key.activeUntil())) {
                repository.updateStatus(key.kid(), SigningKeyStatus.RETIRED, key.activeUntil());
                // Without this, JwksService/SigningKeyResolver's caches only get invalidated on
                // the next KeyRotated (up to a month away) — until then JWKS keeps advertising a
                // key the server itself no longer considers valid.
                eventPublisher.publish(new AuthEvent.KeyRetired(key.kid(), now));
            }
        }
    }

    public void ensureActiveKeyExists(SigningAlgorithm defaultAlgorithm) {
        if (repository.findActiveSigningKey().isEmpty()) {
            rotate(defaultAlgorithm);
        }
    }
}
