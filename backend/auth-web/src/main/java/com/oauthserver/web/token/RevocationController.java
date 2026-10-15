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
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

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

  public RevocationController(
      ClientAuthenticator clientAuthenticator,
      RefreshTokenRepository refreshTokenRepository,
      TokenRevocationStore revocationStore,
      JwtVerifier jwtVerifier,
      AuthEventPublisher eventPublisher,
      @Value("${oauth.refresh-token-pepper}") String tokenPepper,
      @org.springframework.beans.factory.annotation.Qualifier("oauthIssuer") String issuer,
      Clock clock) {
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
  public void revoke(
      @RequestParam("token") String token,
      @RequestParam(value = "client_id", required = false) String clientIdParam,
      @RequestParam(value = "client_secret", required = false) String clientSecretParam,
      @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
    ClientCredentials credentials =
        ClientCredentials.resolve(authorizationHeader, clientIdParam, clientSecretParam);
    Client caller =
        clientAuthenticator.authenticate(
            credentials.clientId(), credentials.clientSecret(), credentials.authMethod());

    Optional<RefreshToken> asRefreshToken =
        refreshTokenRepository.findByTokenHash(Hashes.hmacSha256Hex(tokenPepper, token));
    if (asRefreshToken.isPresent()) {
      RefreshToken refreshToken = asRefreshToken.get();

      if (!refreshToken.clientId().equals(caller.clientId())) {
        return;
      }
      refreshTokenRepository.revokeFamily(refreshToken.familyId(), RevocationReason.ADMIN);
      eventPublisher.publish(
          new AuthEvent.TokenRevoked(
              caller.clientId(),
              refreshToken.userId().toString(),
              "refresh_token",
              RevocationReason.ADMIN.name(),
              clock.instant()));
      return;
    }

    try {
      JWTClaimsSet claims = jwtVerifier.verify(token, issuer, null, JwtType.ACCESS_TOKEN);
      if (!caller.clientId().equals(claims.getStringClaim("client_id"))) {
        return;
      }
      Duration remaining =
          Duration.between(clock.instant(), JwtVerifier.acceptanceDeadline(claims));
      revocationStore.revoke(claims.getJWTID(), remaining);
      eventPublisher.publish(
          new AuthEvent.TokenRevoked(
              caller.clientId(),
              claims.getSubject(),
              "access_token",
              RevocationReason.ADMIN.name(),
              clock.instant()));
    } catch (JwtVerificationException | ParseException ignored) {

    }
  }
}
