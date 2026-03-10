package com.oauthserver.flows;

import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.JwtBuilder;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.jwt.SigningKeyResolver;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

/**
 * Shared access-token (JWT) construction for all three flows — avoids duplicating JwtBuilder
 * calls in each strategy separately. Public (not package-private) because auth-app has to
 * construct it when wiring beans — the auth-flows module still stays free of Spring
 * annotations otherwise (aside from @Transactional, see {@link AbstractTokenFlow}).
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

    /** {@code client_id} used to be appended identically by each of the three flows, always
     *  with the same value as {@code audience} — it belongs to the issuer, not to the strategy. */
    SignedJwt issue(String subject, String audience, Set<String> scope) {
        return issue(subject, audience, scope, null);
    }

    /**
     * @param dpopKeyThumbprint when non-null, the token is sender-constrained: {@code cnf.jkt}
     *                          records the RFC 7638 thumbprint of the key the client proved it
     *                          holds (RFC 9449 §6), and a resource endpoint will refuse the token
     *                          unless the caller can prove possession of that same key. This is
     *                          what turns a stolen access token from usable into worthless.
     */
    SignedJwt issue(String subject, String audience, Set<String> scope, String dpopKeyThumbprint) {
        JwtBuilder builder = JwtBuilder.create()
                .issuer(issuer)
                .subject(subject)
                .audience(audience)
                .claim("scope", Scopes.serialize(scope))
                .claim("client_id", audience)
                .type(JwtType.ACCESS_TOKEN)
                .expiresIn(accessTokenTtl)
                .clock(clock);

        if (dpopKeyThumbprint != null) {
            builder.claim("cnf", Map.of("jkt", dpopKeyThumbprint));
        }
        return builder.signWith(signingKeyResolver.resolveActiveSigningKey()).build();
    }
}
