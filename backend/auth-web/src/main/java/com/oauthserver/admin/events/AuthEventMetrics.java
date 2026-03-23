package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import io.micrometer.core.instrument.Counter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Fourth listener — metrics. Same Observer pattern, another consumer unaware of the others;
 * that's exactly what this seam exists for.
 * <p>
 * Counters are named so an alert can be built from them: a sudden spike in
 * {@code oauth.reuse.detected} or {@code oauth.login.failed} is a signal of an attack, not noise.
 */
@Component
public class AuthEventMetrics {

    private static final Logger log = LoggerFactory.getLogger(AuthEventMetrics.class);

    private final MeterRegistry registry;

    public AuthEventMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    /** Isolated for the same reason as {@link AuditPersistenceListener}: a metrics backend
     *  must never be able to fail a token issuance. */
    @EventListener
    public void onEvent(AuthEvent event) {
        try {
            record(event);
        } catch (RuntimeException e) {
            log.warn("Failed to record metrics for event type={}", event.type(), e);
        }
    }

    private void record(AuthEvent event) {
        switch (event) {
            case AuthEvent.TokenIssued e -> Counter.builder("oauth.tokens.issued")
                    .tag("grant_type", e.grantType())
                    .description("Access tokens issued, by grant type")
                    .register(registry).increment();
            case AuthEvent.TokenRevoked e -> Counter.builder("oauth.tokens.revoked")
                    .tag("token_type", e.tokenType())
                    .register(registry).increment();
            case AuthEvent.ReuseDetected ignored -> Counter.builder("oauth.reuse.detected")
                    .description("Detected refresh token reuse — signal of a leak")
                    .register(registry).increment();
            case AuthEvent.LoginFailed ignored -> registry.counter("oauth.login.failed").increment();
            case AuthEvent.LoginSucceeded ignored -> registry.counter("oauth.login.succeeded").increment();
            case AuthEvent.ConsentGranted ignored -> registry.counter("oauth.consent.granted").increment();
            case AuthEvent.KeyRotated ignored -> registry.counter("oauth.keys.rotated").increment();
            case AuthEvent.KeyRetired ignored -> registry.counter("oauth.keys.retired").increment();
        }
    }
}
