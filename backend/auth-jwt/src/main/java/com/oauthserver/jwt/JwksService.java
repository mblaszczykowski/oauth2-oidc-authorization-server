package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.oauthserver.core.port.SigningKeyRepository;

import java.text.ParseException;
import java.util.List;
import java.util.Map;

/** Zasila {@code GET /.well-known/jwks.json}. Zwraca WSZYSTKIE klucze ACTIVE+RETIRING —
 *  to jest mechanizm, dzięki któremu stary token nadal weryfikuje się w oknie rotacji. */
public final class JwksService {

    private final SigningKeyRepository repository;

    public JwksService(SigningKeyRepository repository) {
        this.repository = repository;
    }

    public Map<String, Object> currentJwkSet() {
        List<JWK> jwks = repository.findAllValidForVerification().stream()
                .map(key -> parsePublicJwk(key.publicKeyJwk()))
                .toList();
        return new JWKSet(jwks).toJSONObject();
    }

    private JWK parsePublicJwk(String json) {
        try {
            return JWK.parse(json);
        } catch (ParseException e) {
            throw new IllegalStateException("Uszkodzony JWK w bazie: " + json, e);
        }
    }
}
