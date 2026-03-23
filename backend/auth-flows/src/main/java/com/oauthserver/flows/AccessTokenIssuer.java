package com.oauthserver.flows;

import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.JwtBuilder;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.jwt.SigningKeyResolver;
import java.time.Clock;
import java.time.Duration;
import java.util.Set;

public final class AccessTokenIssuer {

  private final SigningKeyResolver signingKeyResolver;
  private final String issuer;
  private final Duration accessTokenTtl;
  private final Clock clock;

  public AccessTokenIssuer(
      SigningKeyResolver signingKeyResolver, String issuer, Duration accessTokenTtl, Clock clock) {
    this.signingKeyResolver = signingKeyResolver;
    this.issuer = issuer;
    this.accessTokenTtl = accessTokenTtl;
    this.clock = clock;
  }

  SignedJwt issue(String subject, String audience, Set<String> scope) {
    JwtBuilder builder =
        JwtBuilder.create()
            .issuer(issuer)
            .subject(subject)
            .audience(audience)
            .claim("scope", Scopes.serialize(scope))
            .claim("client_id", audience)
            .type(JwtType.ACCESS_TOKEN)
            .expiresIn(accessTokenTtl)
            .clock(clock);

    return builder.signWith(signingKeyResolver.resolveActiveSigningKey()).build();
  }
}
