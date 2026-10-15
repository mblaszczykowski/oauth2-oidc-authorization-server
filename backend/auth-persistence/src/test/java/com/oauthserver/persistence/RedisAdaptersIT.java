package com.oauthserver.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.TokenRevocationStore;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@Testcontainers
@SpringBootTest(classes = TestApplication.class)
class RedisAdaptersIT {

  @Container @ServiceConnection
  static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

  @Container
  static GenericContainer<?> valkey =
      new GenericContainer<>(DockerImageName.parse("valkey/valkey:8-alpine"))
          .withExposedPorts(6379);

  @org.springframework.test.context.DynamicPropertySource
  static void redisProperties(org.springframework.test.context.DynamicPropertyRegistry registry) {
    registry.add("spring.data.redis.host", valkey::getHost);
    registry.add("spring.data.redis.port", () -> valkey.getMappedPort(6379));
  }

  @Autowired private AuthorizationSessionStore sessionStore;
  @Autowired private TokenRevocationStore revocationStore;
  @Autowired private LoginAttemptStore loginAttemptStore;
  @Autowired private DeviceAuthorizationStore deviceStore;

  @Test
  void authorizationSessionBindingAndConsentPolicySurviveSingleUseConsumption() {
    Instant now = Instant.now();
    String id = UUID.randomUUID().toString();
    var session =
        new AuthorizationSession(
            id,
            "client",
            "https://app.example/callback",
            Set.of("openid"),
            "state",
            "challenge",
            CodeChallengeMethod.S256,
            "nonce",
            UUID.randomUUID(),
            now,
            now,
            now.plusSeconds(60),
            "binding-hash",
            true);
    sessionStore.save(session, Duration.ofMinutes(1));
    assertThat(sessionStore.findById(id)).contains(session);
    assertThat(sessionStore.consumeById(id)).contains(session);
    assertThat(sessionStore.consumeById(id)).isEmpty();
    assertThat(sessionStore.findById(id)).isEmpty();
  }

  @Test
  void deviceDecisionsCannotOverwriteAnotherDecisionOrRecreateConsumedState() {
    var pending = deviceAuthorization(Duration.ofSeconds(5));
    assertThat(deviceStore.create(pending, Duration.ofMinutes(1))).isTrue();
    var bound = pending.withAuthenticatedUser(UUID.randomUUID(), Instant.now(), "handle");
    assertThat(deviceStore.compareAndSet(pending, bound, Duration.ofMinutes(1))).isTrue();
    var approved = bound.withStatus(DeviceAuthorizationStatus.APPROVED);
    assertThat(deviceStore.compareAndSet(bound, approved, Duration.ofMinutes(1))).isTrue();
    assertThat(
            deviceStore.compareAndSet(
                bound, bound.withStatus(DeviceAuthorizationStatus.DENIED), Duration.ofMinutes(1)))
        .isFalse();
    assertThat(deviceStore.consume(pending.deviceCodeHash())).contains(approved);
    assertThat(deviceStore.compareAndSet(bound, approved, Duration.ofMinutes(1))).isFalse();
    assertThat(deviceStore.consume(pending.deviceCodeHash())).isEmpty();
  }

  @Test
  void slowDownExtendsTheNextAllowedPollAndLoginPreservesPollingState() {
    var pending = deviceAuthorization(Duration.ofSeconds(1));
    deviceStore.create(pending, Duration.ofMinutes(1));
    Instant now = pending.createdAt();
    assertThat(deviceStore.registerPoll(pending, now).tooSoon()).isFalse();
    var early = deviceStore.registerPoll(pending, now.plusMillis(100));
    assertThat(early.tooSoon()).isTrue();
    assertThat(early.interval()).isEqualTo(Duration.ofSeconds(6));
    var bound = pending.withAuthenticatedUser(UUID.randomUUID(), now, "new-handle");
    assertThat(deviceStore.compareAndSet(pending, bound, Duration.ofMinutes(1))).isTrue();
    var current = deviceStore.findByDeviceCodeHash(pending.deviceCodeHash()).orElseThrow();
    assertThat(current.interval()).isEqualTo(Duration.ofSeconds(6));
    assertThat(deviceStore.registerPoll(current, now.plusMillis(1100)).tooSoon()).isTrue();
    current = deviceStore.findByDeviceCodeHash(pending.deviceCodeHash()).orElseThrow();
    assertThat(deviceStore.registerPoll(current, now.plusSeconds(13)).tooSoon()).isFalse();
  }

  @Test
  void latePollDoesNotRecreateConsumedHash() {
    var pending = deviceAuthorization(Duration.ofSeconds(5));
    deviceStore.create(pending, Duration.ofMinutes(1));
    deviceStore.consume(pending.deviceCodeHash());
    deviceStore.registerPoll(pending, Instant.now());
    assertThat(deviceStore.findByDeviceCodeHash(pending.deviceCodeHash())).isEmpty();
  }

  private DeviceAuthorization deviceAuthorization(Duration interval) {
    Instant now = Instant.now();
    return new DeviceAuthorization(
        UUID.randomUUID().toString(),
        UUID.randomUUID().toString(),
        "device-client",
        Set.of("openid"),
        DeviceAuthorizationStatus.PENDING,
        null,
        null,
        null,
        interval,
        null,
        now,
        now.plusSeconds(60));
  }

  @Test
  void authorizationSessionRoundTripsAndExpires() throws InterruptedException {
    String sessionId = UUID.randomUUID().toString();
    AuthorizationSession session =
        new AuthorizationSession(
            sessionId,
            "demo-client",
            "https://app.example.com/callback",
            Set.of("openid", "profile"),
            "state-xyz",
            "challenge-abc",
            CodeChallengeMethod.S256,
            "nonce-1",
            null,
            null,
            Instant.now(),
            Instant.now().plusSeconds(600));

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
    AuthorizationSession session =
        new AuthorizationSession(
            sessionId,
            "demo-client",
            "https://app.example.com/callback",
            Set.of("openid"),
            null,
            "challenge",
            CodeChallengeMethod.S256,
            null,
            null,
            null,
            Instant.now(),
            Instant.now().plusSeconds(600));

    sessionStore.save(session, Duration.ofMinutes(10));
    Instant authenticatedAt = Instant.now();
    sessionStore.save(
        session.withAuthenticatedUser(userId, authenticatedAt), Duration.ofMinutes(10));

    assertThat(sessionStore.findById(sessionId))
        .get()
        .satisfies(
            reloaded -> {
              assertThat(reloaded.userId()).isEqualTo(userId);

              assertThat(reloaded.authenticatedAt()).isNotNull();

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
    loginAttemptStore.recordFailure(username);
    assertThat(loginAttemptStore.isLocked(username)).isTrue();

    loginAttemptStore.reset(username);
    assertThat(loginAttemptStore.isLocked(username)).isFalse();
  }
}
