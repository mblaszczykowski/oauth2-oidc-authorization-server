package com.oauthserver.web.token;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.web.security.BasicAuthCredentials;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Duration;
import java.util.Optional;

/**
 * RFC 7009 — zawsze 200, nawet dla nieznanego tokena (nie zdradzamy jego istnienia). Refresh
 * token: unieważnia całą rodzinę (spójne z §6.4 — jeśli user/atakujący jawnie odwołuje token,
 * cała rodzina i tak przestaje być zaufana). Access token (JWT): jti trafia na blacklistę
 * w Valkey z TTL = pozostały czas życia (plan.md §6.5).
 */
@RestController
public class RevocationController {

    private final ClientAuthenticator clientAuthenticator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenRevocationStore revocationStore;
    private final JwtVerifier jwtVerifier;
    private final String tokenPepper;
    private final String issuer;
    private final Clock clock;

    public RevocationController(ClientAuthenticator clientAuthenticator, RefreshTokenRepository refreshTokenRepository,
                                 TokenRevocationStore revocationStore, JwtVerifier jwtVerifier,
                                 @Value("${oauth.refresh-token-pepper}") String tokenPepper,
                                 @Value("${oauth.issuer}") String issuer, Clock clock) {
        this.clientAuthenticator = clientAuthenticator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.revocationStore = revocationStore;
        this.jwtVerifier = jwtVerifier;
        this.tokenPepper = tokenPepper;
        this.issuer = issuer;
        this.clock = clock;
    }

    @PostMapping(value = "/token/revoke", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public void revoke(@RequestParam("token") String token,
                        @RequestParam(value = "client_id", required = false) String clientIdParam,
                        @RequestParam(value = "client_secret", required = false) String clientSecretParam,
                        @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
        BasicAuthCredentials basicAuth = BasicAuthCredentials.parse(authorizationHeader);
        clientAuthenticator.authenticate(
                basicAuth != null ? basicAuth.clientId() : clientIdParam,
                basicAuth != null ? basicAuth.clientSecret() : clientSecretParam);

        // Świadomie findByTokenHash (BEZ FOR UPDATE) — revokeFamily() poniżej działa w swojej
        // własnej transakcji (REQUIRES_NEW); trzymanie tu locka na tym samym wierszu
        // spowodowałoby zakleszczenie (ta metoda wcześniej używała findByTokenHashForUpdate
        // i request wisiał w nieskończoność — znalezione i naprawione przy audycie).
        Optional<RefreshToken> asRefreshToken = refreshTokenRepository
                .findByTokenHash(Hashes.hmacSha256Hex(tokenPepper, token));
        if (asRefreshToken.isPresent()) {
            refreshTokenRepository.revokeFamily(asRefreshToken.get().familyId(), RevocationReason.ADMIN);
            return;
        }

        try {
            JWTClaimsSet claims = jwtVerifier.verify(token, issuer, null);
            Duration remaining = Duration.between(clock.instant(), claims.getExpirationTime().toInstant());
            revocationStore.revoke(claims.getJWTID(), remaining);
        } catch (JwtVerificationException ignored) {
            // Nieznany/niepoprawny token -> mimo to 200, RFC 7009 §2.2.
        }
    }
}
