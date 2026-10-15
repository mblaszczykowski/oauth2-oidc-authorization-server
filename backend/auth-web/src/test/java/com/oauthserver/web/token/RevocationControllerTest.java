package com.oauthserver.web.token;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerifier;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class RevocationControllerTest {

  private static final String PEPPER = "pepper";
  private static final Instant NOW = Instant.parse("2026-08-23T12:00:00Z");

  private ClientAuthenticator clientAuthenticator;
  private RefreshTokenRepository refreshTokenRepository;
  private TokenRevocationStore revocationStore;
  private JwtVerifier jwtVerifier;
  private RevocationController controller;

  @BeforeEach
  void setUp() {
    clientAuthenticator = mock(ClientAuthenticator.class);
    refreshTokenRepository = mock(RefreshTokenRepository.class);
    revocationStore = mock(TokenRevocationStore.class);
    jwtVerifier = mock(JwtVerifier.class);
    controller =
        new RevocationController(
            clientAuthenticator,
            refreshTokenRepository,
            revocationStore,
            jwtVerifier,
            mock(AuthEventPublisher.class),
            PEPPER,
            "https://auth.test",
            Clock.fixed(NOW, ZoneOffset.UTC));
  }

  private Client confidentialClient(String clientId) {
    return new Client(
        clientId,
        "hash",
        "Test",
        true,
        Set.of("https://app.example.com/cb"),
        Set.of(GrantType.REFRESH_TOKEN),
        Set.of("openid"),
        TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
        NOW,
        NOW);
  }

  private RefreshToken tokenOwnedBy(String clientId, String raw) {
    return new RefreshToken(
        UUID.randomUUID(),
        Hashes.hmacSha256Hex(PEPPER, raw),
        UUID.randomUUID(),
        null,
        clientId,
        UUID.randomUUID(),
        Set.of("openid"),
        NOW,
        NOW,
        NOW,
        NOW.plusSeconds(3600),
        false,
        null);
  }

  @Test
  void revokesTheWholeFamilyForTheOwningClient() {
    Client caller = confidentialClient("owner-client");
    when(clientAuthenticator.authenticate(any(), any(), any())).thenReturn(caller);
    RefreshToken token = tokenOwnedBy("owner-client", "raw-token");
    when(refreshTokenRepository.findByTokenHash(token.tokenHash())).thenReturn(Optional.of(token));

    controller.revoke("raw-token", "owner-client", "secret", null);

    verify(refreshTokenRepository).revokeFamily(token.familyId(), RevocationReason.ADMIN);
  }

  @Test
  void refusesToRevokeARefreshTokenBelongingToAnotherClient() {

    when(clientAuthenticator.authenticate(any(), any(), any()))
        .thenReturn(confidentialClient("other-client"));
    RefreshToken victim = tokenOwnedBy("owner-client", "raw-token");
    when(refreshTokenRepository.findByTokenHash(victim.tokenHash()))
        .thenReturn(Optional.of(victim));

    controller.revoke("raw-token", "other-client", "secret", null);

    verify(refreshTokenRepository, never()).revokeFamily(any(), any());
  }

  @Test
  void blacklistsAnAccessTokenOwnedByTheCaller() throws Exception {
    when(clientAuthenticator.authenticate(any(), any(), any()))
        .thenReturn(confidentialClient("owner-client"));
    when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
    when(jwtVerifier.verify(eq("jwt"), any(), any(), eq(JwtType.ACCESS_TOKEN)))
        .thenReturn(
            new JWTClaimsSet.Builder()
                .jwtID("jti-1")
                .claim("client_id", "owner-client")
                .expirationTime(Date.from(NOW.plusSeconds(300)))
                .build());

    controller.revoke("jwt", "owner-client", "secret", null);

    verify(revocationStore).revoke(eq("jti-1"), eq(java.time.Duration.ofSeconds(330)));
  }

  @Test
  void refusesToBlacklistAnAccessTokenBelongingToAnotherClient() throws Exception {
    when(clientAuthenticator.authenticate(any(), any(), any()))
        .thenReturn(confidentialClient("other-client"));
    when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
    when(jwtVerifier.verify(eq("jwt"), any(), any(), eq(JwtType.ACCESS_TOKEN)))
        .thenReturn(
            new JWTClaimsSet.Builder()
                .jwtID("jti-1")
                .claim("client_id", "owner-client")
                .expirationTime(Date.from(NOW.plusSeconds(300)))
                .build());

    controller.revoke("jwt", "other-client", "secret", null);

    verify(revocationStore, never()).revoke(any(), any());
  }

  @Test
  void returnsSuccessfullyForAnUnknownToken() {

    when(clientAuthenticator.authenticate(any(), any(), any()))
        .thenReturn(confidentialClient("owner-client"));
    when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
    when(jwtVerifier.verify(any(), any(), any(), any()))
        .thenThrow(new com.oauthserver.jwt.JwtVerificationException("unreadable"));

    controller.revoke("garbage", "owner-client", "secret", null);

    verify(revocationStore, never()).revoke(any(), any());
  }

  @Test
  void publicClientCanRevokeItsOwnTokenWithoutASecret() {
    var clients = mock(com.oauthserver.core.port.ClientRepository.class);
    var caller =
        new Client(
            "public-client",
            null,
            "Public",
            false,
            Set.of(),
            Set.of(GrantType.REFRESH_TOKEN),
            Set.of("openid"),
            TokenEndpointAuthMethod.NONE,
            NOW,
            NOW);
    when(clients.findByClientId("public-client")).thenReturn(Optional.of(caller));
    var authenticator =
        new ClientAuthenticator(clients, mock(com.oauthserver.core.port.SecretVerifier.class));
    var endpoint =
        new RevocationController(
            authenticator,
            refreshTokenRepository,
            revocationStore,
            jwtVerifier,
            mock(AuthEventPublisher.class),
            PEPPER,
            "https://auth.test",
            Clock.fixed(NOW, ZoneOffset.UTC));
    var token = tokenOwnedBy("public-client", "public-refresh");
    when(refreshTokenRepository.findByTokenHash(token.tokenHash())).thenReturn(Optional.of(token));
    endpoint.revoke("public-refresh", "public-client", null, null);
    verify(refreshTokenRepository).revokeFamily(token.familyId(), RevocationReason.ADMIN);
  }

  @Test
  void revocationRemainsEffectiveDuringAcceptedClockSkewWindow() {
    when(clientAuthenticator.authenticate(any(), any(), any()))
        .thenReturn(confidentialClient("owner-client"));
    when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
    when(jwtVerifier.verify(eq("jwt-skew"), any(), any(), eq(JwtType.ACCESS_TOKEN)))
        .thenReturn(
            new JWTClaimsSet.Builder()
                .jwtID("jti-skew")
                .claim("client_id", "owner-client")
                .expirationTime(Date.from(NOW.minusSeconds(5)))
                .build());
    controller.revoke("jwt-skew", "owner-client", "secret", null);
    verify(revocationStore).revoke("jti-skew", java.time.Duration.ofSeconds(25));
  }
}
