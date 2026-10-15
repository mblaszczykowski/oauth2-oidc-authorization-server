package com.oauthserver.app;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.oauthserver.app.config.OAuthProperties;
import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.*;
import com.oauthserver.core.port.*;
import com.oauthserver.flows.*;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.oidc.IdTokenService;
import com.oauthserver.web.token.TokenEndpointService;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@ActiveProfiles("demo")
@SpringBootTest(properties = "management.server.port=0")
class TokenEndpointTransactionIT {
  @Container @ServiceConnection
  static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

  @Container
  @ServiceConnection(name = "redis")
  static GenericContainer<?> redis =
      new GenericContainer<>("valkey/valkey:8-alpine").withExposedPorts(6379);

  @Autowired TokenEndpointService endpoint;
  @Autowired ClientRepository clients;
  @Autowired UserRepository users;
  @Autowired RefreshTokenRepository tokens;
  @Autowired OAuthProperties properties;
  @Autowired JdbcTemplate jdbc;
  @MockitoBean IdTokenService idTokens;

  @Test
  void idTokenFailureRollsBackRotationAndReplayStillCommitsDefensiveRevocation() {
    Instant now = Instant.now();
    UUID userId = UUID.randomUUID();
    String clientId = "transaction-client";
    users.save(
        new User(userId, "transaction-user", "user@example.test", "hash", true, now, Set.of()));
    clients.save(
        new Client(
            clientId,
            null,
            "transaction",
            false,
            Set.of(),
            Set.of(GrantType.REFRESH_TOKEN),
            Set.of("openid"),
            TokenEndpointAuthMethod.NONE,
            now,
            now));
    String raw = Hashes.randomToken();
    String hash = Hashes.hmacSha256Hex(properties.refreshTokenPepper(), raw);
    UUID family = UUID.randomUUID();
    tokens.save(
        new RefreshToken(
            UUID.randomUUID(),
            hash,
            family,
            null,
            clientId,
            userId,
            Set.of("openid"),
            now,
            now,
            now,
            now.plusSeconds(3600),
            false,
            null));
    TokenRequest request =
        new TokenRequest(
            "refresh_token",
            clientId,
            null,
            null,
            null,
            null,
            raw,
            null,
            null,
            TokenEndpointAuthMethod.NONE);
    when(idTokens.issue(any(), any(), any(), any(), any()))
        .thenThrow(new IllegalStateException("signing unavailable"));
    assertThatThrownBy(() -> endpoint.issue(request)).isInstanceOf(IllegalStateException.class);
    assertThat(tokens.findByTokenHash(hash).orElseThrow().revoked()).isFalse();
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE family_id=?", Long.class, family))
        .isEqualTo(1);
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM audit_events WHERE event_type='TOKEN_ISSUED' AND client_id=?",
                Long.class,
                clientId))
        .isZero();
    doReturn(new SignedJwt("signed-id-token", "id-jti", now, now.plusSeconds(600)))
        .when(idTokens)
        .issue(any(), any(), any(), any(), any());
    Map<String, Object> response = endpoint.issue(request);
    String successorHash =
        Hashes.hmacSha256Hex(
            properties.refreshTokenPepper(), (String) response.get("refresh_token"));
    assertThat(tokens.findByTokenHash(successorHash).orElseThrow().revoked()).isFalse();
    assertThatThrownBy(() -> endpoint.issue(request))
        .isInstanceOf(RefreshTokenReuseException.class);
    assertThat(tokens.findByTokenHash(successorHash).orElseThrow().revokedReason())
        .isEqualTo(RevocationReason.REUSE_DETECTED);
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM audit_events WHERE event_type='REUSE_DETECTED' AND client_id=?",
                Long.class,
                clientId))
        .isEqualTo(1);
  }
}
