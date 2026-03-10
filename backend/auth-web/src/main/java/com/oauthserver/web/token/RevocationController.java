package com.oauthserver.web.token;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.web.security.ClientCredentials;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;

/**
 * RFC 7009 — always 200, even for an unknown token (we don't reveal its existence). Refresh
 * token: revokes the whole family (consistent with §6.4). Access token (JWT): the jti goes onto
 * a Valkey blacklist with a TTL equal to its remaining lifetime (ADR-0002).
 */
@RestController
public class RevocationController {

    private final ClientAuthenticator clientAuthenticator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenRevocationStore revocationStore;
    private final JwtVerifier jwtVerifier;
    private final AuthEventPublisher eventPublisher;
    private final String tokenPepper;
    private final String issuer;
    private final Clock clock;

    public RevocationController(ClientAuthenticator clientAuthenticator, RefreshTokenRepository refreshTokenRepository,
                                 TokenRevocationStore revocationStore, JwtVerifier jwtVerifier,
                                 AuthEventPublisher eventPublisher,
                                 @Value("${oauth.refresh-token-pepper}") String tokenPepper,
                                 @Value("${oauth.issuer}") String issuer, Clock clock) {
        this.clientAuthenticator = clientAuthenticator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.revocationStore = revocationStore;
        this.jwtVerifier = jwtVerifier;
        this.eventPublisher = eventPublisher;
        this.tokenPepper = tokenPepper;
        this.issuer = issuer;
        this.clock = clock;
    }

    @PostMapping(value = "/token/revoke", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public void revoke(@RequestParam("token") String token,
                        @RequestParam(value = "client_id", required = false) String clientIdParam,
                        @RequestParam(value = "client_secret", required = false) String clientSecretParam,
                        @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
        ClientCredentials credentials = ClientCredentials.resolve(authorizationHeader, clientIdParam, clientSecretParam);
        Client caller = clientAuthenticator.authenticateConfidential(credentials.clientId(), credentials.clientSecret());

        // Deliberately findByTokenHash (WITHOUT FOR UPDATE) — revokeFamily() below runs in its
        // own transaction (REQUIRES_NEW); holding a lock here on the same row would deadlock
        // (this method used to call findByTokenHashForUpdate and the request would hang
        // forever — see ADR-0005).
        Optional<RefreshToken> asRefreshToken = refreshTokenRepository
                .findByTokenHash(Hashes.hmacSha256Hex(tokenPepper, token));
        if (asRefreshToken.isPresent()) {
            RefreshToken refreshToken = asRefreshToken.get();
            // RFC 7009 §2.1: the server MUST verify the token was issued to THIS client.
            // Without this, any registered client could destroy another user's entire refresh
            // token family — a cross-client DoS. Silently 200, so as not to reveal its existence.
            if (!refreshToken.clientId().equals(caller.clientId())) {
                return;
            }
            refreshTokenRepository.revokeFamily(refreshToken.familyId(), RevocationReason.ADMIN);
            eventPublisher.publish(new AuthEvent.TokenRevoked(caller.clientId(),
                    refreshToken.userId().toString(), "refresh_token", RevocationReason.ADMIN.name(), clock.instant()));
            return;
        }

        try {
            JWTClaimsSet claims = jwtVerifier.verify(token, issuer, null, JwtType.ACCESS_TOKEN);
            if (!caller.clientId().equals(claims.getStringClaim("client_id"))) {
                return;
            }
            Duration remaining = Duration.between(clock.instant(), claims.getExpirationTime().toInstant());
            revocationStore.revoke(claims.getJWTID(), remaining);
            eventPublisher.publish(new AuthEvent.TokenRevoked(caller.clientId(), claims.getSubject(),
                    "access_token", RevocationReason.ADMIN.name(), clock.instant()));
        } catch (JwtVerificationException | ParseException ignored) {
            // Unknown/malformed token -> still 200, RFC 7009 §2.2.
        }
    }
}
