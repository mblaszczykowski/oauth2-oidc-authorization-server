package com.oauthserver.app.seed;

import com.oauthserver.app.config.OAuthProperties;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Demo data, so the whole flow can be walked through right after `docker compose up`, without
 * manually registering a client (ADR-0001). Idempotent — checks
 * existence before saving, safe across container restarts.
 */
@Component
// Double gate: profile AND the flag. The flag alone defaulting to true meant fail-open —
// an unconfigured deployment would create the demo/demo1234 account and a client with a known
// secret, and log both at INFO.
@Profile("demo")
public class DemoDataSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoDataSeeder.class);

    private final ClientRepository clientRepository;
    private final UserRepository userRepository;
    private final SecretVerifier secretVerifier;
    private final OAuthProperties properties;
    private final Clock clock;

    public DemoDataSeeder(ClientRepository clientRepository, UserRepository userRepository,
                           SecretVerifier secretVerifier, OAuthProperties properties, Clock clock) {
        this.clientRepository = clientRepository;
        this.userRepository = userRepository;
        this.secretVerifier = secretVerifier;
        this.properties = properties;
        this.clock = clock;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!properties.demoDataEnabled()) {
            return;
        }

        Instant now = clock.instant();

        if (clientRepository.findByClientId("demo-client").isEmpty()) {
            clientRepository.save(new Client("demo-client", null, "Demo SPA (public client + PKCE)", false,
                    Set.of("http://localhost:5174/callback"),
                    Set.of(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
                    Set.of("openid", "profile", "email"), TokenEndpointAuthMethod.NONE, now, now));
            log.info("Seeded demo-client (public, PKCE, redirect_uri=http://localhost:5174/callback)");
        }

        if (clientRepository.findByClientId("service-client").isEmpty()) {
            clientRepository.save(new Client("service-client", secretVerifier.encode("service-secret"),
                    "Demo service client (client_credentials)", true, Set.of(),
                    Set.of(GrantType.CLIENT_CREDENTIALS), Set.of("reports:read"),
                    TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, now, now));
            log.info("Seeded service-client — secret is logged at DEBUG only, see the demo profile");
            log.debug("service-client client_secret={}", "service-secret");
        }

        if (userRepository.findByUsername("demo").isEmpty()) {
            userRepository.save(new User(UUID.randomUUID(), "demo", "demo@example.com",
                    secretVerifier.encode("demo1234"), true, now));
            log.info("Seeded demo user — password is logged at DEBUG only");
            log.debug("demo user password={}", "demo1234");
        }
    }
}
