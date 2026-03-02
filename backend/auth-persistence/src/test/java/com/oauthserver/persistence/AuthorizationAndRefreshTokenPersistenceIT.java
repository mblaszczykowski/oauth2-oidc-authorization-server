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
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.List;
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
 * Testy integracyjne na PRAWDZIWYM Postgresie (Testcontainers) — weryfikują dokładnie to, czego
 * test jednostkowy z mockiem/atrapą nie może: rzeczywistą atomowość SQL-a pod współbieżnością
 * (plan.md §9, "Race condition: dwa równoległe wątki wymieniają ten sam kod").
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

    private Client seedClient(String clientId) {
        return clientRepository.save(new Client(clientId, "secret-hash", "Test client", true,
                Set.of("https://app.example.com/callback"), Set.of(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
                Set.of("openid", "profile"), TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, Instant.now(), Instant.now()));
    }

    private User seedUser(String username) {
        return userRepository.save(new User(UUID.randomUUID(), username, username + "@example.com",
                "hash", true, Instant.now()));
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
        assertThat(successCount).as("dokładnie jedno z %d równoległych wywołań powinno zużyć kod", concurrency).isEqualTo(1);

        // Kod pozostaje "zużyty" i nie da się go wymienić ponownie.
        assertThat(codeRepository.consumeByCodeHash(codeHash)).isEmpty();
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
    // Celowo BEZ @Transactional na metodzie testowej: każde wywołanie repozytorium poniżej
    // samo zarządza swoją transakcją (save() z SimpleJpaRepository, findByTokenHashForUpdate
    // i revokeFamily jawnie @Transactional na poziomie repozytorium) — dokładnie tak, jak w
    // produkcji te operacje dzieją się w osobnych requestach/transakcjach, nie w jednej wielkiej.
    // Owinięcie testu w jedną @Transactional ukrywałoby child/root przed REQUIRES_NEW
    // transakcją revokeFamily (READ COMMITTED nie widzi niezacommitowanych wierszy).
    void refreshTokenRotationAndFamilyRevocationWorkOnRealDatabase() {
        Client client = seedClient("refresh-client");
        User user = seedUser("refresh-user");
        UUID familyId = UUID.randomUUID();
        Instant now = Instant.now();

        RefreshToken root = refreshTokenRepository.save(new RefreshToken(UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", "root-token"), familyId, null, client.clientId(), user.id(),
                Set.of("openid"), now, now, now, now.plusSeconds(3600), false, null));

        RefreshToken child = refreshTokenRepository.save(new RefreshToken(UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", "child-token"), familyId, root.id(), client.clientId(), user.id(),
                Set.of("openid"), now, now, now, now.plusSeconds(3600), false, null));

        refreshTokenRepository.markRevoked(root.id(), RevocationReason.ROTATED);

        // findByTokenHash (bez blokady) — tu tylko odczytujemy stan. Blokada ma własny test
        // (pessimisticLockIsActuallyHeldForTheCallersTransaction), bo findByTokenHashForUpdate
        // jest teraz MANDATORY i poza transakcją rzuca.
        Optional<RefreshToken> reloadedRoot = refreshTokenRepository.findByTokenHash(root.tokenHash());
        assertThat(reloadedRoot).isPresent();
        assertThat(reloadedRoot.get().revoked()).isTrue();
        assertThat(reloadedRoot.get().revokedReason()).isEqualTo(RevocationReason.ROTATED);

        int revokedCount = refreshTokenRepository.revokeFamily(familyId, RevocationReason.REUSE_DETECTED);
        assertThat(revokedCount).isEqualTo(1); // tylko "child" nie był jeszcze revoked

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
}
