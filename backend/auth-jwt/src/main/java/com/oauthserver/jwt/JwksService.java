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

public final class JwksService {

  private static final Duration MAX_STALENESS = Duration.ofSeconds(30);

  private final SigningKeyRepository repository;
  private final Clock clock;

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
      List<JWK> jwks =
          repository.findAllValidForVerification().stream()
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

      throw new IllegalStateException("Corrupt JWK in the signing key store", e);
    }
  }
}
