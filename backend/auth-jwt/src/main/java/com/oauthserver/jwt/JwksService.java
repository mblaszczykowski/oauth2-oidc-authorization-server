package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.oauthserver.core.port.SigningKeyRepository;

import java.text.ParseException;
import java.util.List;
import java.util.Map;

/** Backs {@code GET /.well-known/jwks.json}. Returns ALL ACTIVE+RETIRING keys —
 *  this is the mechanism that lets an old token keep verifying during the rotation window. */
public final class JwksService {

    private final SigningKeyRepository repository;

    /** JWKS is queried by every resource server on every verification, yet it only changes
     *  once a month. Caching the built document in memory takes the DB read and JWK parsing
     *  off the hot path; invalidated by the rotation event. */
    private volatile Map<String, Object> cached;

    public JwksService(SigningKeyRepository repository) {
        this.repository = repository;
    }

    public Map<String, Object> currentJwkSet() {
        Map<String, Object> snapshot = cached;
        if (snapshot == null) {
            List<JWK> jwks = repository.findAllValidForVerification().stream()
                    .map(key -> parsePublicJwk(key.publicKeyJwk()))
                    .toList();
            snapshot = new JWKSet(jwks).toJSONObject();
            cached = snapshot;
        }
        return snapshot;
    }

    public void invalidate() {
        cached = null;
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
