package com.oauthserver.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.UserRepository;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@SpringBootTest(classes = TestApplication.class)
class AuthorizationAndRefreshTokenPersistenceIT {

  @Container @ServiceConnection
  static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

  @Autowired private ClientRepository clientRepository;
  @Autowired private UserRepository userRepository;
  @Autowired private AuthorizationCodeRepository codeRepository;
  @Autowired private RefreshTokenRepository refreshTokenRepository;

  @Autowired private JdbcTemplate jdbcTemplate;
  @Autowired private PlatformTransactionManager transactionManager;

  @Test
  void familyRevocationIncludesChildCreatedByConcurrentRotation() throws Exception {
    Client client = seedClient("family-concurrency-client");
    User user = seedUser("family-concurrency-user");
    UUID family = UUID.randomUUID();
    Instant now = Instant.now();
    var current =
        refreshTokenRepository.save(
            new RefreshToken(
                UUID.randomUUID(),
                Hashes.sha256Hex("family-current"),
                family,
                null,
                client.clientId(),
                user.id(),
                Set.of("openid"),
                now,
                now,
                now,
                now.plusSeconds(600),
                false,
                null));
    var child =
        new RefreshToken(
            UUID.randomUUID(),
            Hashes.sha256Hex("family-child"),
            family,
            current.id(),
            client.clientId(),
            user.id(),
            Set.of("openid"),
            now,
            now,
            now,
            now.plusSeconds(600),
            false,
            null);
    var locked = new CountDownLatch(1);
    var finishRotation = new CountDownLatch(1);
    try (var executor = Executors.newFixedThreadPool(2)) {
      Future<?> rotation =
          executor.submit(
              () ->
                  new TransactionTemplate(transactionManager)
                      .executeWithoutResult(
                          status -> {
                            refreshTokenRepository
                                .findByTokenHashForUpdate(current.tokenHash())
                                .orElseThrow();
                            refreshTokenRepository.markRevoked(
                                current.id(), RevocationReason.ROTATED);
                            refreshTokenRepository.save(child);
                            locked.countDown();
                            await(finishRotation);
                          }));
      assertThat(locked.await(5, TimeUnit.SECONDS)).isTrue();
      var revoking = new CountDownLatch(1);
      Future<Integer> revocation =
          executor.submit(
              () -> {
                revoking.countDown();
                return refreshTokenRepository.revokeFamily(family, RevocationReason.REUSE_DETECTED);
              });
      assertThat(revoking.await(5, TimeUnit.SECONDS)).isTrue();
      org.awaitility.Awaitility.await()
          .atMost(java.time.Duration.ofSeconds(3))
          .until(
              () ->
                  jdbcTemplate.queryForObject(
                          """
              SELECT count(*) FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'
                AND (query LIKE '%pg_advisory_xact_lock%' OR query LIKE 'update refresh_tokens%')
              """,
                          Integer.class)
                      > 0);
      finishRotation.countDown();
      rotation.get(10, TimeUnit.SECONDS);
      assertThat(revocation.get(10, TimeUnit.SECONDS)).isEqualTo(1);
      assertThat(refreshTokenRepository.findByTokenHash(child.tokenHash()))
          .get()
          .satisfies(
              token -> {
                assertThat(token.revoked()).isTrue();
                assertThat(token.revokedReason()).isEqualTo(RevocationReason.REUSE_DETECTED);
              });
    } finally {
      finishRotation.countDown();
    }
  }

  private static void await(CountDownLatch latch) {
    try {
      if (!latch.await(5, TimeUnit.SECONDS))
        throw new IllegalStateException("Timed out waiting for rotation");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private Client seedClient(String clientId) {
    return clientRepository.save(
        new Client(
            clientId,
            "secret-hash",
            "Test client",
            true,
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
            Set.of("openid", "profile"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            Instant.now(),
            Instant.now()));
  }

  private User seedUser(String username) {
    return userRepository.save(
        new User(
            UUID.randomUUID(),
            username,
            username + "@example.com",
            "hash",
            true,
            Instant.now(),
            Set.of()));
  }

  @Test
  void concurrentConsumptionOfSameCodeSucceedsExactlyOnce() throws Exception {
    Client client = seedClient("race-client");
    User user = seedUser("race-user");

    String rawCode = "race-condition-code";
    String codeHash = Hashes.sha256Hex(rawCode);
    codeRepository.save(
        new AuthorizationCode(
            UUID.randomUUID(),
            codeHash,
            client.clientId(),
            user.id(),
            "https://app.example.com/callback",
            Set.of("openid"),
            "challenge",
            CodeChallengeMethod.S256,
            null,
            Instant.now(),
            false,
            Instant.now().plusSeconds(60),
            Instant.now()));

    int concurrency = 20;
    ExecutorService executor = Executors.newFixedThreadPool(concurrency);
    List<Callable<Boolean>> attempts =
        IntStream.range(0, concurrency)
            .<Callable<Boolean>>mapToObj(
                i -> () -> codeRepository.consumeByCodeHash(codeHash).isPresent())
            .collect(Collectors.toList());

    List<Future<Boolean>> results = executor.invokeAll(attempts);
    executor.shutdown();
    assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();

    long successCount =
        results.stream().map(this::getUnchecked).filter(Boolean::booleanValue).count();
    assertThat(successCount)
        .as("exactly one of %d concurrent calls should consume the code", concurrency)
        .isEqualTo(1);

    assertThat(codeRepository.consumeByCodeHash(codeHash)).isEmpty();
  }

  @Test
  void multiValueScopeRoundTripsThroughRealPostgresArrayBinding() {
    Client client = seedClient("multi-scope-client");
    User user = seedUser("multi-scope-user");
    String codeHash = Hashes.sha256Hex("multi-scope-code");
    Set<String> scope = Set.of("openid", "profile", "email");

    codeRepository.save(
        new AuthorizationCode(
            UUID.randomUUID(),
            codeHash,
            client.clientId(),
            user.id(),
            "https://app.example.com/callback",
            scope,
            "challenge",
            CodeChallengeMethod.S256,
            null,
            Instant.now(),
            false,
            Instant.now().plusSeconds(60),
            Instant.now()));

    AuthorizationCode consumed = codeRepository.consumeByCodeHash(codeHash).orElseThrow();
    assertThat(consumed.scope()).containsExactlyInAnyOrder("openid", "profile", "email");
  }

  @Test
  void expiredCodeCannotBeConsumedEvenIfUnused() {
    Client client = seedClient("expired-client");
    User user = seedUser("expired-user");
    String codeHash = Hashes.sha256Hex("already-expired-code");

    codeRepository.save(
        new AuthorizationCode(
            UUID.randomUUID(),
            codeHash,
            client.clientId(),
            user.id(),
            "https://app.example.com/callback",
            Set.of("openid"),
            "challenge",
            CodeChallengeMethod.S256,
            null,
            Instant.now(),
            false,
            Instant.now().minusSeconds(5),
            Instant.now().minusSeconds(65)));

    assertThat(codeRepository.consumeByCodeHash(codeHash)).isEmpty();
  }

  @Test
  void refreshTokenRotationAndFamilyRevocationWorkOnRealDatabase() {
    Client client = seedClient("refresh-client");
    User user = seedUser("refresh-user");
    UUID familyId = UUID.randomUUID();
    Instant now = Instant.now();

    RefreshToken root =
        refreshTokenRepository.save(
            new RefreshToken(
                UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", "root-token"),
                familyId,
                null,
                client.clientId(),
                user.id(),
                Set.of("openid"),
                now,
                now,
                now,
                now.plusSeconds(3600),
                false,
                null));

    RefreshToken child =
        refreshTokenRepository.save(
            new RefreshToken(
                UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", "child-token"),
                familyId,
                root.id(),
                client.clientId(),
                user.id(),
                Set.of("openid"),
                now,
                now,
                now,
                now.plusSeconds(3600),
                false,
                null));

    refreshTokenRepository.markRevoked(root.id(), RevocationReason.ROTATED);

    Optional<RefreshToken> reloadedRoot = refreshTokenRepository.findByTokenHash(root.tokenHash());
    assertThat(reloadedRoot).isPresent();
    assertThat(reloadedRoot.get().revoked()).isTrue();
    assertThat(reloadedRoot.get().revokedReason()).isEqualTo(RevocationReason.ROTATED);

    int revokedCount =
        refreshTokenRepository.revokeFamily(familyId, RevocationReason.REUSE_DETECTED);
    assertThat(revokedCount).isEqualTo(1);

    assertThat(refreshTokenRepository.findByTokenHash(child.tokenHash()))
        .get()
        .satisfies(
            t -> {
              assertThat(t.revoked()).isTrue();
              assertThat(t.revokedReason()).isEqualTo(RevocationReason.REUSE_DETECTED);
            });
  }

  private boolean getUnchecked(Future<Boolean> future) {
    try {
      return future.get();
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  @Test
  void refreshTokenAuthTimeAndExpiryLandInTheColumnsTheyName() {
    Client client = seedClient("column-order-client");
    User user = seedUser("column-order-user");
    Instant authenticatedAt = Instant.parse("2026-08-01T09:00:00Z");
    Instant expiresAt = Instant.parse("2026-08-31T09:00:00Z");
    String tokenHash = Hashes.hmacSha256Hex("pepper", "column-order-token");

    refreshTokenRepository.save(
        new RefreshToken(
            UUID.randomUUID(),
            tokenHash,
            UUID.randomUUID(),
            null,
            client.clientId(),
            user.id(),
            Set.of("openid"),
            authenticatedAt,
            authenticatedAt,
            authenticatedAt,
            expiresAt,
            false,
            null));

    Map<String, Object> row =
        jdbcTemplate.queryForMap(
            "SELECT auth_time, expires_at FROM refresh_tokens WHERE token_hash = ?", tokenHash);

    assertThat(((Timestamp) row.get("auth_time")).toInstant())
        .as("auth_time must hold the moment the user authenticated")
        .isEqualTo(authenticatedAt);
    assertThat(((Timestamp) row.get("expires_at")).toInstant())
        .as("expires_at must hold the moment the token stops being valid")
        .isEqualTo(expiresAt);
  }
}
