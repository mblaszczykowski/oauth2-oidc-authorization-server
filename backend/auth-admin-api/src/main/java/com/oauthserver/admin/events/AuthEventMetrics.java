package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Czwarty słuchacz — metryki. Ten sam wzorzec Observer, kolejny konsument nieświadomy
 * pozostałych; dokładnie po to ten seam istnieje.
 * <p>
 * Liczniki są nazwane tak, żeby dało się z nich zbudować alert: nagły wzrost
 * {@code oauth.reuse.detected} albo {@code oauth.login.failed} to sygnał ataku, a nie szum.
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
                    .description("Wydane access tokeny wg grant type")
                    .register(registry).increment();
            case AuthEvent.TokenRevoked e -> Counter.builder("oauth.tokens.revoked")
                    .tag("token_type", e.tokenType())
                    .register(registry).increment();
            case AuthEvent.ReuseDetected ignored -> Counter.builder("oauth.reuse.detected")
                    .description("Wykryte ponowne użycie refresh tokena — sygnał wycieku")
                    .register(registry).increment();
            case AuthEvent.LoginFailed ignored -> registry.counter("oauth.login.failed").increment();
            case AuthEvent.LoginSucceeded ignored -> registry.counter("oauth.login.succeeded").increment();
            case AuthEvent.ConsentGranted ignored -> registry.counter("oauth.consent.granted").increment();
            case AuthEvent.KeyRotated ignored -> registry.counter("oauth.keys.rotated").increment();
        }
    }
}
