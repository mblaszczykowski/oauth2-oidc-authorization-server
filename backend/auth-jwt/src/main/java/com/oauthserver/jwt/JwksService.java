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

    /** JWKS jest odpytywane przez każdy resource server przy każdej weryfikacji, a zmienia się
     *  raz na miesiąc. Trzymanie zbudowanego dokumentu w pamięci zdejmuje odczyt z bazy i
     *  parsowanie JWK z gorącej ścieżki; unieważniane zdarzeniem rotacji. */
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
            // Bez treści JWK w komunikacie — trafia do logów i do ciała 500.
            throw new IllegalStateException("Uszkodzony JWK w bazie kluczy podpisujących", e);
        }
    }
}
