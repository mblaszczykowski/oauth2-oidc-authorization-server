package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Builder pattern (plan.md §4): {@code JwtBuilder.create().issuer(...).claim(...).signWith(...).build()}.
 * Używany zarówno do access tokenów jak i ID tokenów (auth-oidc) — różnica jest wyłącznie
 * w tym, jakie claimy dokłada wołający.
 */
public final class JwtBuilder {

    private String issuer;
    private String subject;
    private final Set<String> audience = new LinkedHashSet<>();
    private String jwtId;
    private Instant issuedAt;
    private Duration ttl = Duration.ofMinutes(10);
    private final Map<String, Object> claims = new LinkedHashMap<>();
    private SigningKeyMaterial signingKey;
    private JwtType type = JwtType.ID_TOKEN;
    private Clock clock = Clock.systemUTC();

    private JwtBuilder() {
    }

    public static JwtBuilder create() {
        return new JwtBuilder();
    }

    public JwtBuilder issuer(String issuer) {
        this.issuer = issuer;
        return this;
    }

    public JwtBuilder subject(String subject) {
        this.subject = subject;
        return this;
    }

    public JwtBuilder audience(String audience) {
        this.audience.add(audience);
        return this;
    }

    public JwtBuilder jwtId(String jwtId) {
        this.jwtId = jwtId;
        return this;
    }

    public JwtBuilder claim(String name, Object value) {
        this.claims.put(name, value);
        return this;
    }

    public JwtBuilder expiresIn(Duration ttl) {
        this.ttl = ttl;
        return this;
    }

    public JwtBuilder issuedAt(Instant issuedAt) {
        this.issuedAt = issuedAt;
        return this;
    }

    public JwtBuilder clock(Clock clock) {
        this.clock = clock;
        return this;
    }

    /** Ustawia nagłówek {@code typ} — patrz {@link JwtType}. */
    public JwtBuilder type(JwtType type) {
        this.type = type;
        return this;
    }

    public JwtBuilder signWith(SigningKeyMaterial signingKey) {
        this.signingKey = signingKey;
        return this;
    }

    public SignedJwt build() {
        Objects.requireNonNull(signingKey, "signWith(...) jest wymagane przed build()");
        Objects.requireNonNull(issuer, "issuer(...) jest wymagane przed build()");
        Objects.requireNonNull(subject, "subject(...) jest wymagane przed build()");
        if (audience.isEmpty()) {
            throw new IllegalStateException("audience(...) jest wymagane przed build()");
        }
        Instant issued = issuedAt != null ? issuedAt : clock.instant();
        Instant expiry = issued.plus(ttl);
        String jti = jwtId != null ? jwtId : UUID.randomUUID().toString();

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(subject)
                .audience(List.copyOf(audience))
                .jwtID(jti)
                .issueTime(Date.from(issued))
                .expirationTime(Date.from(expiry));
        claims.forEach(claimsBuilder::claim);

        JWSHeader header = new JWSHeader.Builder(signingKey.jwsAlgorithm())
                .keyID(signingKey.kid())
                .type(type.headerType())
                .build();

        SignedJWT jwt = new SignedJWT(header, claimsBuilder.build());
        try {
            jwt.sign(signingKey.signer());
        } catch (JOSEException e) {
            throw new IllegalStateException("Nie udało się podpisać JWT kluczem " + signingKey.kid(), e);
        }
        return new SignedJwt(jwt.serialize(), jti, issued, expiry);
    }
}
