package com.oauthserver.flows;

import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.JwtBuilder;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.jwt.SigningKeyResolver;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

/**
 * Wspólna budowa access tokenów (JWT) dla wszystkich trzech flow — unika duplikacji wywołań
 * JwtBuilder w każdej strategii z osobna. Publiczna (nie package-private), bo auth-app musi
 * ją skonstruować przy wiązaniu beanów — cały moduł auth-flows pozostaje mimo to wolny od
 * adnotacji Springa (poza @Transactional, patrz {@link AbstractTokenFlow}).
 */
public final class AccessTokenIssuer {

    private final SigningKeyResolver signingKeyResolver;
    private final String issuer;
    private final Duration accessTokenTtl;
    private final Clock clock;

    public AccessTokenIssuer(SigningKeyResolver signingKeyResolver, String issuer, Duration accessTokenTtl, Clock clock) {
        this.signingKeyResolver = signingKeyResolver;
        this.issuer = issuer;
        this.accessTokenTtl = accessTokenTtl;
        this.clock = clock;
    }

    SignedJwt issue(String subject, String audience, Set<String> scope, Map<String, Object> extraClaims) {
        JwtBuilder builder = JwtBuilder.create()
                .issuer(issuer)
                .subject(subject)
                .audience(audience)
                .claim("scope", Scopes.serialize(scope))
                .expiresIn(accessTokenTtl)
                .clock(clock)
                .signWith(signingKeyResolver.resolveActiveSigningKey());
        extraClaims.forEach(builder::claim);
        return builder.build();
    }
}
