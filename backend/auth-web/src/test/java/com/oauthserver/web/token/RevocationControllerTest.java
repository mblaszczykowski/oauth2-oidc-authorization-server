package com.oauthserver.web.token;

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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** RFC 7009. This endpoint had NO test at all, despite the README marking RFC 7009 as ✅. */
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
        controller = new RevocationController(clientAuthenticator, refreshTokenRepository, revocationStore,
                jwtVerifier, mock(AuthEventPublisher.class), PEPPER, "https://auth.test",
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private Client confidentialClient(String clientId) {
        return new Client(clientId, "hash", "Test", true, Set.of("https://app.example.com/cb"),
                Set.of(GrantType.REFRESH_TOKEN), Set.of("openid"),
                TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, NOW, NOW);
    }

    private RefreshToken tokenOwnedBy(String clientId, String raw) {
        return new RefreshToken(UUID.randomUUID(), Hashes.hmacSha256Hex(PEPPER, raw), UUID.randomUUID(),
                null, clientId, UUID.randomUUID(), Set.of("openid"), NOW, NOW, NOW,
                NOW.plusSeconds(3600), false, null, null);
    }

    @Test
    void revokesTheWholeFamilyForTheOwningClient() {
        Client caller = confidentialClient("owner-client");
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(caller);
        RefreshToken token = tokenOwnedBy("owner-client", "raw-token");
        when(refreshTokenRepository.findByTokenHash(token.tokenHash())).thenReturn(Optional.of(token));

        controller.revoke("raw-token", "owner-client", "secret", null);

        verify(refreshTokenRepository).revokeFamily(token.familyId(), RevocationReason.ADMIN);
    }

    @Test
    void refusesToRevokeARefreshTokenBelongingToAnotherClient() {
        // RFC 7009 §2.1: the server MUST verify the token was issued to THIS client. Without
        // this, any registered client could destroy another user's token family — cross-client DoS.
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(confidentialClient("other-client"));
        RefreshToken victim = tokenOwnedBy("owner-client", "raw-token");
        when(refreshTokenRepository.findByTokenHash(victim.tokenHash())).thenReturn(Optional.of(victim));

        controller.revoke("raw-token", "other-client", "secret", null);

        verify(refreshTokenRepository, never()).revokeFamily(any(), any());
    }

    @Test
    void blacklistsAnAccessTokenOwnedByTheCaller() throws Exception {
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(confidentialClient("owner-client"));
        when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
        when(jwtVerifier.verify(eq("jwt"), any(), any(), eq(JwtType.ACCESS_TOKEN)))
                .thenReturn(new JWTClaimsSet.Builder()
                        .jwtID("jti-1").claim("client_id", "owner-client")
                        .expirationTime(Date.from(NOW.plusSeconds(300))).build());

        controller.revoke("jwt", "owner-client", "secret", null);

        verify(revocationStore).revoke(eq("jti-1"), any());
    }

    @Test
    void refusesToBlacklistAnAccessTokenBelongingToAnotherClient() throws Exception {
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(confidentialClient("other-client"));
        when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
        when(jwtVerifier.verify(eq("jwt"), any(), any(), eq(JwtType.ACCESS_TOKEN)))
                .thenReturn(new JWTClaimsSet.Builder()
                        .jwtID("jti-1").claim("client_id", "owner-client")
                        .expirationTime(Date.from(NOW.plusSeconds(300))).build());

        controller.revoke("jwt", "other-client", "secret", null);

        verify(revocationStore, never()).revoke(any(), any());
    }

    @Test
    void returnsSuccessfullyForAnUnknownToken() {
        // RFC 7009 §2.2: an unknown token is still a 200 — otherwise the endpoint would reveal
        // whether tokens exist.
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(confidentialClient("owner-client"));
        when(refreshTokenRepository.findByTokenHash(any())).thenReturn(Optional.empty());
        when(jwtVerifier.verify(any(), any(), any(), any()))
                .thenThrow(new com.oauthserver.jwt.JwtVerificationException("unreadable"));

        controller.revoke("garbage", "owner-client", "secret", null);

        verify(revocationStore, never()).revoke(any(), any());
    }
}
