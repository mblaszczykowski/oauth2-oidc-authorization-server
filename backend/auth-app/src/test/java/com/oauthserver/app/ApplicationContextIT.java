package com.oauthserver.app;

import com.oauthserver.core.port.SigningKeyRepository;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.jwt.JwksService;
import com.oauthserver.jwt.SigningKeyResolver;
import com.oauthserver.oidc.DiscoveryDocumentService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test dymny całego kontekstu aplikacji.
 * <p>
 * Do tej pory NIC nie sprawdzało, że graf beanów w ogóle się składa: pięć klas
 * konfiguracyjnych ręcznie okablowanych, jawny component-scan, {@code @EntityScan} — i żadnego
 * testu, który by to uruchomił. {@code mvn verify} przechodził na aplikacji, w której
 * {@code DELETE /admin/clients} nie działał wcale.
 * <p>
 * Ten jeden test pokrywa: wystartowanie kontekstu, migracje Flyway (V1–V4), autokonfigurację
 * datasource'a i Redisa, oraz — najważniejsze — że po starcie ISTNIEJE klucz podpisujący,
 * bo bootstrap odpala się przed otwarciem portu HTTP.
 */
@Testcontainers
@ActiveProfiles("demo")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApplicationContextIT {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

    @Container
    @ServiceConnection(name = "redis")
    static GenericContainer<?> valkey = new GenericContainer<>("valkey/valkey:8-alpine").withExposedPorts(6379);

    @Autowired
    private TokenGrantStrategyFactory tokenGrantStrategyFactory;
    @Autowired
    private AuthorizationRequestService authorizationRequestService;
    @Autowired
    private SigningKeyRepository signingKeyRepository;
    @Autowired
    private SigningKeyResolver signingKeyResolver;
    @Autowired
    private JwksService jwksService;
    @Autowired
    private DiscoveryDocumentService discoveryDocumentService;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void contextLoadsWithEveryHandWiredBeanResolved() {
        assertThat(tokenGrantStrategyFactory).isNotNull();
        assertThat(authorizationRequestService).isNotNull();
        assertThat(jwksService).isNotNull();
        assertThat(discoveryDocumentService).isNotNull();
    }

    @Test
    void allThreeGrantTypesAreRegistered() {
        assertThat(tokenGrantStrategyFactory.resolve("authorization_code")).isNotNull();
        assertThat(tokenGrantStrategyFactory.resolve("client_credentials")).isNotNull();
        assertThat(tokenGrantStrategyFactory.resolve("refresh_token")).isNotNull();
    }

    @Test
    void startupProducesExactlyOneActiveSigningKey() {
        assertThat(signingKeyRepository.findActiveSigningKey())
                .as("bootstrap musi zdążyć przed otwarciem portu HTTP")
                .isPresent();
        assertThat(signingKeyResolver.resolveActiveSigningKey()).isNotNull();

        Integer activeCount = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM signing_keys WHERE status = 'ACTIVE'", Integer.class);
        assertThat(activeCount).isEqualTo(1);
    }

    @Test
    void jwksPublishesTheActiveKeyWithoutPrivateMaterial() {
        Map<String, Object> jwks = jwksService.currentJwkSet();

        assertThat(jwks).containsKey("keys");
        assertThat(jwks.toString()).doesNotContain("privateKey").doesNotContain("PRIVATE");
    }

    @Test
    void allMigrationsApplied() {
        Integer applied = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM flyway_schema_history WHERE success = true", Integer.class);
        assertThat(applied).isGreaterThanOrEqualTo(4);
    }

    @Test
    void retentionFunctionIsCallable() {
        assertThat(jdbcTemplate.queryForMap("SELECT * FROM purge_expired_authorization_data()"))
                .containsKeys("codes_deleted", "tokens_deleted", "consents_deleted", "audit_deleted");
    }
}
