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
 * Rotacja bez przestoju (rotacja kluczy bez przestoju):
 * 1) generuje nowy klucz ACTIVE,
 * 2) poprzedni ACTIVE -> RETIRING z {@code activeUntil = now + overlapWindow},
 * 3) osobno (patrz {@link #retireExpiredKeys()}) RETIRING -> RETIRED po minięciu okna.
 * Wywołujący (scheduler w auth-app) decyduje KIEDY to wołać — ta klasa nie zna Springa.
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

        // Jedno atomowe wywołanie zamiast save() + updateStatus() jako dwóch transakcji —
        // patrz javadoc rotateTo() i ADR-0005.
        SigningKey newKey = repository.rotateTo(factory.generate(algorithm), now.plus(overlapWindow));

        eventPublisher.publish(new AuthEvent.KeyRotated(
                newKey.kid(), previousActive.map(SigningKey::kid).orElse(null), now));

        return newKey;
    }

    /** Wołane okresowo (np. co godzinę) — usuwa z JWKS klucze, których okno overlapu minęło. */
    public void retireExpiredKeys() {
        Instant now = clock.instant();
        for (SigningKey key : repository.findAllValidForVerification()) {
            if (key.status() == SigningKeyStatus.RETIRING
                    && key.activeUntil() != null
                    && now.isAfter(key.activeUntil())) {
                repository.updateStatus(key.kid(), SigningKeyStatus.RETIRED, key.activeUntil());
            }
        }
    }

    public void ensureActiveKeyExists(SigningAlgorithm defaultAlgorithm) {
        if (repository.findActiveSigningKey().isEmpty()) {
            rotate(defaultAlgorithm);
        }
    }
}
