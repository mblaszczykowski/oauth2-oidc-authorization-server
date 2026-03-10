package com.oauthserver.persistence;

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
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration tests against a REAL Postgres (Testcontainers) — verify exactly what a unit
 * test with a mock/stub cannot: real SQL atomicity under concurrency (security edge cases).
 */
@Testcontainers
@SpringBootTest(classes = TestApplication.class)
class AuthorizationAndRefreshTokenPersistenceIT {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

    @Autowired
    private ClientRepository clientRepository;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private AuthorizationCodeRepository codeRepository;
    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private Client seedClient(String clientId) {
        return clientRepository.save(new Client(clientId, "secret-hash", "Test client", true,
                Set.of("https://app.example.com/callback"), Set.of(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
                Set.of("openid", "profile"), TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, Instant.now(), Instant.now()));
    }

    private User seedUser(String username) {
        return userRepository.save(new User(UUID.randomUUID(), username, username + "@example.com",
                "hash", true, Instant.now(), Set.of()));
    }

    @Test
    void concurrentConsumptionOfSameCodeSucceedsExactlyOnce() throws Exception {
        Client client = seedClient("race-client");
        User user = seedUser("race-user");

        String rawCode = "race-condition-code";
        String codeHash = Hashes.sha256Hex(rawCode);
        codeRepository.save(new AuthorizationCode(UUID.randomUUID(), codeHash, client.clientId(), user.id(),
                "https://app.example.com/callback", Set.of("openid"), "challenge", CodeChallengeMethod.S256,
                null, Instant.now(), false, Instant.now().plusSeconds(60), Instant.now()));

        int concurrency = 20;
        ExecutorService executor = Executors.newFixedThreadPool(concurrency);
        List<Callable<Boolean>> attempts = IntStream.range(0, concurrency)
                .<Callable<Boolean>>mapToObj(i -> () -> codeRepository.consumeByCodeHash(codeHash).isPresent())
                .collect(Collectors.toList());

        List<Future<Boolean>> results = executor.invokeAll(attempts);
        executor.shutdown();
        assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();

        long successCount = results.stream().map(this::getUnchecked).filter(Boolean::booleanValue).count();
        assertThat(successCount).as("exactly one of %d concurrent calls should consume the code", concurrency).isEqualTo(1);

        // The code stays "consumed" and cannot be exchanged again.
        assertThat(codeRepository.consumeByCodeHash(codeHash)).isEmpty();
    }

    @Test
    // authorization_codes.scope is a Postgres TEXT[] bound via Connection.createArrayOf and
    // read back via ResultSet.getArray — every other test in this file only ever uses a
    // single-element scope, which wouldn't catch a binding/ordering bug specific to multiple
    // elements. This is the one place that actually exercises more than one.
    void multiValueScopeRoundTripsThroughRealPostgresArrayBinding() {
        Client client = seedClient("multi-scope-client");
        User user = seedUser("multi-scope-user");
        String codeHash = Hashes.sha256Hex("multi-scope-code");
        Set<String> scope = Set.of("openid", "profile", "email");

        codeRepository.save(new AuthorizationCode(UUID.randomUUID(), codeHash, client.clientId(), user.id(),
                "https://app.example.com/callback", scope, "challenge", CodeChallengeMethod.S256,
                null, Instant.now(), false, Instant.now().plusSeconds(60), Instant.now()));

        AuthorizationCode consumed = codeRepository.consumeByCodeHash(codeHash).orElseThrow();
        assertThat(consumed.scope()).containsExactlyInAnyOrder("openid", "profile", "email");
    }

    @Test
    void expiredCodeCannotBeConsumedEvenIfUnused() {
        Client client = seedClient("expired-client");
        User user = seedUser("expired-user");
        String codeHash = Hashes.sha256Hex("already-expired-code");

        codeRepository.save(new AuthorizationCode(UUID.randomUUID(), codeHash, client.clientId(), user.id(),
                "https://app.example.com/callback", Set.of("openid"), "challenge", CodeChallengeMethod.S256,
                null, Instant.now(), false, Instant.now().minusSeconds(5), Instant.now().minusSeconds(65)));

        assertThat(codeRepository.consumeByCodeHash(codeHash)).isEmpty();
    }

    @Test
    // Deliberately WITHOUT @Transactional on the test method: every repository call below
    // manages its own transaction (save() from SimpleJpaRepository, findByTokenHashForUpdate
    // and revokeFamily explicitly @Transactional at the repository level) — exactly like in
    // production, where these operations happen in separate requests/transactions, not one
    // big one. Wrapping the test in a single @Transactional would hide child/root from
    // revokeFamily's REQUIRES_NEW transaction (READ COMMITTED doesn't see uncommitted rows).
    void refreshTokenRotationAndFamilyRevocationWorkOnRealDatabase() {
        Client client = seedClient("refresh-client");
        User user = seedUser("refresh-user");
        UUID familyId = UUID.randomUUID();
        Instant now = Instant.now();

        RefreshToken root = refreshTokenRepository.save(new RefreshToken(UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", "root-token"), familyId, null, client.clientId(), user.id(),
                Set.of("openid"), now, now, now, now.plusSeconds(3600), false, null, null));

        RefreshToken child = refreshTokenRepository.save(new RefreshToken(UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", "child-token"), familyId, root.id(), client.clientId(), user.id(),
                Set.of("openid"), now, now, now, now.plusSeconds(3600), false, null, null));

        refreshTokenRepository.markRevoked(root.id(), RevocationReason.ROTATED);

        // findByTokenHash (no lock) — we're only reading state here. Locking has its own test
        // (pessimisticLockIsActuallyHeldForTheCallersTransaction), because findByTokenHashForUpdate
        // is now MANDATORY and throws outside a transaction.
        Optional<RefreshToken> reloadedRoot = refreshTokenRepository.findByTokenHash(root.tokenHash());
        assertThat(reloadedRoot).isPresent();
        assertThat(reloadedRoot.get().revoked()).isTrue();
        assertThat(reloadedRoot.get().revokedReason()).isEqualTo(RevocationReason.ROTATED);

        int revokedCount = refreshTokenRepository.revokeFamily(familyId, RevocationReason.REUSE_DETECTED);
        assertThat(revokedCount).isEqualTo(1); // only "child" wasn't revoked yet

        assertThat(refreshTokenRepository.findByTokenHash(child.tokenHash()))
                .get()
                .satisfies(t -> {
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

        refreshTokenRepository.save(new RefreshToken(UUID.randomUUID(), tokenHash, UUID.randomUUID(), null,
                client.clientId(), user.id(), Set.of("openid"),
                authenticatedAt, authenticatedAt, authenticatedAt, expiresAt, false, null, null));

        // Reads the raw columns rather than the mapped record on purpose. The adapter maps in
        // both directions, so a mix-up applied consistently on write and read round-trips
        // cleanly and stays invisible — while the stored rows are wrong. Retention deletes on
        // expires_at, idx_refresh_expires indexes it, and an operator querying either column
        // gets the other one's meaning.
        Map<String, Object> row = jdbcTemplate.queryForMap(
                "SELECT auth_time, expires_at FROM refresh_tokens WHERE token_hash = ?", tokenHash);

        assertThat(((Timestamp) row.get("auth_time")).toInstant())
                .as("auth_time must hold the moment the user authenticated")
                .isEqualTo(authenticatedAt);
        assertThat(((Timestamp) row.get("expires_at")).toInstant())
                .as("expires_at must hold the moment the token stops being valid")
                .isEqualTo(expiresAt);
    }
}
