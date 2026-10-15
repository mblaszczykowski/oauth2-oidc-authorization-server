package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.JWK;
import com.oauthserver.core.port.SigningKeyRepository;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class JwksService {

  private final SigningKeyRepository repository;
  private final Clock clock;

  public JwksService(SigningKeyRepository repository, Clock clock) {
    this.repository = repository;
    this.clock = clock;
  }

  public Map<String, Object> currentJwkSet() {
    Instant now = clock.instant();
    List<JWK> jwks =
        repository.findAllValidForVerification().stream()
            .filter(key -> key.isValidForVerification(now))
            .map(key -> parsePublicJwk(key.publicKeyJwk()))
            .toList();
    return Map.of("keys", jwks.stream().map(jwk -> Map.copyOf(jwk.toJSONObject())).toList());
  }

  /** JWKS is read afresh on every request, including unknown-kid refreshes on other instances. */
  public void invalidate() {}

  private JWK parsePublicJwk(String json) {
    try {
      return JWK.parse(json).toPublicJWK();
    } catch (ParseException e) {

      throw new IllegalStateException("Corrupt JWK in the signing key store", e);
    }
  }
}
