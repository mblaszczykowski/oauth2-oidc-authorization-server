package com.oauthserver.persistence;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.TokenRevocationStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration tests for the Valkey (Redis-compatible) adapters — /authorize session, jti
 * blacklist, login lockout. Generic container + @DynamicPropertySource instead of
 * @ServiceConnection, to avoid depending on a specific Testcontainers-Redis module.
 */
@Testcontainers
@SpringBootTest(classes = TestApplication.class)
class RedisAdaptersIT {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

    @Container
    static GenericContainer<?> valkey = new GenericContainer<>(DockerImageName.parse("valkey/valkey:8-alpine"))
            .withExposedPorts(6379);

    @org.springframework.test.context.DynamicPropertySource
    static void redisProperties(org.springframework.test.context.DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", valkey::getHost);
        registry.add("spring.data.redis.port", () -> valkey.getMappedPort(6379));
    }

    @Autowired
    private AuthorizationSessionStore sessionStore;
    @Autowired
    private TokenRevocationStore revocationStore;
    @Autowired
    private LoginAttemptStore loginAttemptStore;

    @Test
    void authorizationSessionRoundTripsAndExpires() throws InterruptedException {
        String sessionId = UUID.randomUUID().toString();
        AuthorizationSession session = new AuthorizationSession(sessionId, "demo-client",
                "https://app.example.com/callback", Set.of("openid", "profile"), "state-xyz",
                "challenge-abc", CodeChallengeMethod.S256, "nonce-1", null, null,
                Instant.now(), Instant.now().plusSeconds(600));

        sessionStore.save(session, Duration.ofMillis(500));

        Optional<AuthorizationSession> found = sessionStore.findById(sessionId);
        assertThat(found).isPresent();
        assertThat(found.get().clientId()).isEqualTo("demo-client");
        assertThat(found.get().requestedScope()).containsExactlyInAnyOrder("openid", "profile");
        assertThat(found.get().codeChallengeMethod()).isEqualTo(CodeChallengeMethod.S256);
        assertThat(found.get().userId()).isNull();

        Thread.sleep(700);
        assertThat(sessionStore.findById(sessionId)).isEmpty();
    }

    @Test
    void authorizationSessionCanBeAuthenticatedAndDeleted() {
        String sessionId = UUID.randomUUID().toString();
        UUID userId = UUID.randomUUID();
        AuthorizationSession session = new AuthorizationSession(sessionId, "demo-client",
                "https://app.example.com/callback", Set.of("openid"), null,
                "challenge", CodeChallengeMethod.S256, null, null, null,
                Instant.now(), Instant.now().plusSeconds(600));

        sessionStore.save(session, Duration.ofMinutes(10));
        Instant authenticatedAt = Instant.now();
        sessionStore.save(session.withAuthenticatedUser(userId, authenticatedAt), Duration.ofMinutes(10));

        assertThat(sessionStore.findById(sessionId)).get().satisfies(reloaded -> {
            assertThat(reloaded.userId()).isEqualTo(userId);
            // auth_time must survive the round-trip: it's the source of the auth_time claim in the ID Token.
            assertThat(reloaded.authenticatedAt()).isNotNull();
            // Save MUST have replace semantics — fields from the original session must not be lost.
            assertThat(reloaded.codeChallenge()).isEqualTo("challenge");
        });

        sessionStore.deleteById(sessionId);
        assertThat(sessionStore.findById(sessionId)).isEmpty();
    }

    @Test
    void revokedJtiIsReportedAsRevokedUntilTtlExpires() throws InterruptedException {
        String jti = UUID.randomUUID().toString();
        assertThat(revocationStore.isRevoked(jti)).isFalse();

        revocationStore.revoke(jti, Duration.ofMillis(500));
        assertThat(revocationStore.isRevoked(jti)).isTrue();

        Thread.sleep(700);
        assertThat(revocationStore.isRevoked(jti)).isFalse();
    }

    @Test
    void loginLockoutTriggersAfterFiveFailuresAndResetClearsIt() {
        String username = "bob-" + UUID.randomUUID();
        for (int i = 0; i < 4; i++) {
            loginAttemptStore.recordFailure(username);
            assertThat(loginAttemptStore.isLocked(username)).isFalse();
        }
        loginAttemptStore.recordFailure(username); // 5th failure
        assertThat(loginAttemptStore.isLocked(username)).isTrue();

        loginAttemptStore.reset(username);
        assertThat(loginAttemptStore.isLocked(username)).isFalse();
    }
}
