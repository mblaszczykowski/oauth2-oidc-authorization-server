package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import io.micrometer.core.instrument.Counter;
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

    private final MeterRegistry registry;

    public AuthEventMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    @EventListener
    public void onEvent(AuthEvent event) {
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
