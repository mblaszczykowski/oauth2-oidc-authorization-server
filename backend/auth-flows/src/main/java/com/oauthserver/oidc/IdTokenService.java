package com.oauthserver.oidc;

import com.oauthserver.core.model.User;
import com.oauthserver.jwt.JwtBuilder;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.jwt.SigningKeyResolver;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;

public final class IdTokenService {

  private final SigningKeyResolver signingKeyResolver;
  private final String issuer;
  private final Duration ttl;
  private final Clock clock;

  public IdTokenService(
      SigningKeyResolver signingKeyResolver, String issuer, Duration ttl, Clock clock) {
    this.signingKeyResolver = signingKeyResolver;
    this.issuer = issuer;
    this.ttl = ttl;
    this.clock = clock;
  }

  public SignedJwt issue(
      User user, String audience, String nonce, Instant authTime, Set<String> scope) {
    JwtBuilder builder =
        JwtBuilder.create()
            .issuer(issuer)
            .subject(user.id().toString())
            .audience(audience)
            .claim("auth_time", authTime.getEpochSecond())
            .type(JwtType.ID_TOKEN)
            .expiresIn(ttl)
            .clock(clock)
            .signWith(signingKeyResolver.resolveActiveSigningKey());

    if (nonce != null) {
      builder.claim("nonce", nonce);
    }
    if (scope.contains("email")) {
      builder.claim("email", user.email());
      builder.claim("email_verified", user.emailVerified());
    }
    if (scope.contains("profile")) {
      builder.claim("preferred_username", user.username());
    }
    return builder.build();
  }
}
