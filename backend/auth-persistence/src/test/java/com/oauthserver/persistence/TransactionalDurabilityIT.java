package com.oauthserver.persistence;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuditEventRepository;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Testy dla ADR-0005: które zapisy MUSZĄ przeżyć rollback wołającego, a które nie.
 * <p>
 * Każdy z tych testów odtwarza kształt transakcji z PRODUKCJI — czyli wywołanie repozytorium
 * wewnątrz szerszej transakcji, która następnie robi rollback. Poprzednia wersja testów wołała
 * repozytoria bez otaczającej transakcji (autocommit), więc certyfikowała ścieżkę, którą
 * produkcja nigdy nie chodzi, i wszystkie błędy z tej rodziny przez nią przeszły.
 */
@Testcontainers
@SpringBootTest(classes = TestApplication.class)
class TransactionalDurabilityIT {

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
    private AuditEventRepository auditEventRepository;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private static final class Rejected extends RuntimeException {
    }

    /** Odtwarza produkcyjny kształt: praca wewnątrz transakcji, która potem zostaje odrzucona. */
    private void inRolledBackTransaction(Runnable work) {
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        try {
            tx.executeWithoutResult(status -> {
                work.run();
                throw new Rejected();
            });
        } catch (Rejected expected) {
            // rollback nastąpił — o to chodzi
        }
    }

    @Test
    void consumedAuthorizationCodeStaysConsumedWhenTheExchangeIsRejected() {
        Client client = seedClient("code-durability-client");
        User user = seedUser("code-durability-user");
        String rawCode = Hashes.randomToken();
        String codeHash = Hashes.sha256Hex(rawCode);
        seedCode(codeHash, client, user);

        // Produkcja: AuthorizationCodeFlow zużywa kod, a POTEM odrzuca żądanie (zły PKCE,
        // niezgodny redirect_uri, inny client_id). Zużycie musi być trwałe mimo rollbacku.
        inRolledBackTransaction(() -> assertThat(codeRepository.consumeByCodeHash(codeHash)).isPresent());

        assertThat(codeRepository.consumeByCodeHash(codeHash))
                .as("kod zużyty w odrzuconej wymianie NIE MOŻE dać się użyć ponownie")
                .isEmpty();
    }

    @Test
    void reuseDetectionAuditEventSurvivesTheExceptionThatTriggersIt() {
        long before = auditRowCount();

        // Produkcja: handleReuse() publikuje ReuseDetected i natychmiast rzuca OAuthException.
        inRolledBackTransaction(() -> auditEventRepository.save(
                new AuthEvent.ReuseDetected("audit-client", UUID.randomUUID().toString(),
                        UUID.randomUUID(), Instant.now())));

        assertThat(auditRowCount())
                .as("ślad po wykrytej kradzieży tokena musi przeżyć odrzucenie żądania")
                .isEqualTo(before + 1);
    }

    @Test
    void familyRevocationSurvivesTheRejectionThatTriggersIt() {
        Client client = seedClient("family-durability-client");
        User user = seedUser("family-durability-user");
        UUID familyId = UUID.randomUUID();
        RefreshToken live = seedToken(client, user, familyId, "live-token", false);

        inRolledBackTransaction(() ->
                assertThat(refreshTokenRepository.revokeFamily(familyId, RevocationReason.REUSE_DETECTED)).isEqualTo(1));

        assertThat(refreshTokenRepository.findByTokenHash(live.tokenHash()))
                .get()
                .satisfies(t -> assertThat(t.revoked()).isTrue());
    }

    @Test
    void independentRevocationSurvivesTheRejectionThatTriggersIt() {
        Client client = seedClient("absolute-ttl-client");
        User user = seedUser("absolute-ttl-user");
        RefreshToken token = seedToken(client, user, UUID.randomUUID(), "beyond-absolute-ttl", false);

        // Produkcja: RefreshTokenFlow oznacza token jako EXPIRED i zaraz rzuca "Sesja wygasła".
        inRolledBackTransaction(() ->
                assertThat(refreshTokenRepository.revokeIndependently(token.id(), RevocationReason.EXPIRED)).isEqualTo(1));

        assertThat(refreshTokenRepository.findByTokenHash(token.tokenHash()))
                .get()
                .satisfies(t -> {
                    assertThat(t.revoked()).isTrue();
                    assertThat(t.revokedReason()).isEqualTo(RevocationReason.EXPIRED);
                });
    }

    @Test
    void rotationRevocationIsCorrectlyUndoneWhenRotationFails() {
        Client client = seedClient("rotation-rollback-client");
        User user = seedUser("rotation-rollback-user");
        RefreshToken token = seedToken(client, user, UUID.randomUUID(), "rotation-rollback", false);

        // Odwrotny kontrakt: markRevoked DOŁĄCZA do transakcji wołającego, bo nieudana rotacja
        // nie powinna unieważnić starego, wciąż ważnego tokena.
        inRolledBackTransaction(() -> refreshTokenRepository.markRevoked(token.id(), RevocationReason.ROTATED));

        assertThat(refreshTokenRepository.findByTokenHash(token.tokenHash()))
                .get()
                .satisfies(t -> assertThat(t.revoked())
                        .as("nieudana rotacja nie może unieważnić starego tokena")
                        .isFalse());
    }

    @Test
    void pessimisticLockIsActuallyHeldForTheCallersTransaction() throws Exception {
        Client client = seedClient("lock-client");
        User user = seedUser("lock-user");
        RefreshToken token = seedToken(client, user, UUID.randomUUID(), "locked-token", false);

        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        CompletableFuture<Boolean> competingWriteBlocked = new CompletableFuture<>();

        tx.executeWithoutResult(status -> {
            refreshTokenRepository.findByTokenHashForUpdate(token.tokenHash());

            // Konkurencyjny UPDATE na TYM SAMYM wierszu musi się zablokować, dopóki trzymamy lock.
            CompletableFuture.supplyAsync(() -> {
                try {
                    jdbcTemplate.update("SET lock_timeout = '1s'");
                    jdbcTemplate.update("UPDATE refresh_tokens SET revoked = true WHERE id = ?", token.id());
                    return false; // przeszedł => blokady NIE było
                } catch (Exception e) {
                    return true;  // odbił się o lock_timeout => blokada trzymana
                }
            }).thenAccept(competingWriteBlocked::complete);

            assertThat(awaitQuietly(competingWriteBlocked))
                    .as("findByTokenHashForUpdate musi trzymać blokadę wiersza do końca transakcji wołającego")
                    .isTrue();
        });
    }

    @Test
    void lockingFinderRefusesToRunWithoutAnAmbientTransaction() {
        // MANDATORY: bez otaczającej transakcji blokada zostałaby zwolniona natychmiast po
        // powrocie z metody. Lepszy głośny błąd niż ciche naruszenie kontraktu.
        assertThatThrownBy(() -> refreshTokenRepository.findByTokenHashForUpdate("whatever"))
                .isInstanceOf(IllegalTransactionStateException.class);
    }

    @Test
    void clientWithoutChildRowsCanActuallyBeDeleted() {
        Client client = seedClient("deletable-client");

        clientRepository.deleteByClientId(client.clientId());

        assertThat(clientRepository.findByClientId(client.clientId())).isEmpty();
    }

    // --- helpers -------------------------------------------------------------

    private long auditRowCount() {
        Long count = jdbcTemplate.queryForObject("SELECT count(*) FROM audit_events", Long.class);
        return count == null ? 0L : count;
    }

    private static boolean awaitQuietly(CompletableFuture<Boolean> future) {
        try {
            return future.get(10, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new IllegalStateException("konkurencyjny UPDATE nie zakończył się w oczekiwanym czasie", e);
        }
    }

    private Client seedClient(String clientId) {
        return clientRepository.save(new Client(clientId, "secret-hash", "Test client", true,
                Set.of("https://app.example.com/callback"),
                Set.of(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
                Set.of("openid", "profile"), TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
                Instant.now(), Instant.now()));
    }

    private User seedUser(String username) {
        return userRepository.save(new User(UUID.randomUUID(), username, username + "@example.com",
                "hash", true, Instant.now()));
    }

    private void seedCode(String codeHash, Client client, User user) {
        codeRepository.save(new AuthorizationCode(UUID.randomUUID(), codeHash, client.clientId(), user.id(),
                "https://app.example.com/callback", Set.of("openid"), "challenge",
                CodeChallengeMethod.S256, null, Instant.now(), false,
                Instant.now().plusSeconds(60), Instant.now()));
    }

    private RefreshToken seedToken(Client client, User user, UUID familyId, String raw, boolean revoked) {
        Instant now = Instant.now();
        return refreshTokenRepository.save(new RefreshToken(UUID.randomUUID(),
                Hashes.hmacSha256Hex("pepper", raw), familyId, null, client.clientId(), user.id(),
                Set.of("openid"), now, now, now, now.plusSeconds(3600), revoked,
                revoked ? RevocationReason.ROTATED : null));
    }
}
