package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.oauthserver.core.port.SigningKeyRepository;

import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/** Backs {@code GET /.well-known/jwks.json}. Returns ALL ACTIVE+RETIRING keys —
 *  this is the mechanism that lets an old token keep verifying during the rotation window. */
public final class JwksService {

    /** Safety net for the same cluster case as {@link SigningKeyResolver}: an instance that
     *  missed the rotation broadcast must not advertise a stale JWKS indefinitely, or resource
     *  servers polling it would never learn about the new key. */
    private static final Duration MAX_STALENESS = Duration.ofSeconds(30);

    private final SigningKeyRepository repository;
    private final Clock clock;

    /** JWKS is queried by every resource server on every verification, yet it only changes
     *  once a month. Caching the built document in memory takes the DB read and JWK parsing
     *  off the hot path; invalidated by the rotation event. */
    private volatile Map<String, Object> cached;
    private volatile Instant cacheValidUntil = Instant.MIN;

    public JwksService(SigningKeyRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    public Map<String, Object> currentJwkSet() {
        Instant now = clock.instant();
        Map<String, Object> snapshot = cached;
        if (snapshot == null || !now.isBefore(cacheValidUntil)) {
            List<JWK> jwks = repository.findAllValidForVerification().stream()
                    .map(key -> parsePublicJwk(key.publicKeyJwk()))
                    .toList();
            snapshot = new JWKSet(jwks).toJSONObject();
            cached = snapshot;
            cacheValidUntil = now.plus(MAX_STALENESS);
        }
        return snapshot;
    }

    public void invalidate() {
        cached = null;
        cacheValidUntil = Instant.MIN;
    }

    private JWK parsePublicJwk(String json) {
        try {
            return JWK.parse(json);
        } catch (ParseException e) {
            // No JWK content in the message — this ends up in logs and in the 500 response body.
            throw new IllegalStateException("Corrupt JWK in the signing key store", e);
        }
    }
}
