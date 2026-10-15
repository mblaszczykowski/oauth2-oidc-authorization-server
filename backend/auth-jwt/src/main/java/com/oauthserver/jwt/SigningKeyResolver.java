package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.port.SigningKeyRepository;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class SigningKeyResolver {

  public static final Duration ACTIVE_KEY_CACHE_TTL = Duration.ofSeconds(5);

  private final SigningKeyRepository repository;
  private final KeyEncryptionService encryptionService;
  private final Clock clock;

  private final Map<String, SigningKeyMaterial> materialByKid = new ConcurrentHashMap<>();

  private String activeKid;
  private Instant cacheValidUntil = Instant.MIN;

  public SigningKeyResolver(
      SigningKeyRepository repository, KeyEncryptionService encryptionService) {
    this(repository, encryptionService, Clock.systemUTC());
  }

  public SigningKeyResolver(
      SigningKeyRepository repository, KeyEncryptionService encryptionService, Clock clock) {
    this.repository = repository;
    this.encryptionService = encryptionService;
    this.clock = clock;
  }

  public synchronized SigningKeyMaterial resolveActiveSigningKey() {
    Instant now = clock.instant();
    String cachedKid = activeKid;
    if (cachedKid != null && now.isBefore(cacheValidUntil)) {
      SigningKeyMaterial cached = materialByKid.get(cachedKid);
      if (cached != null) {
        return cached;
      }
    }
    SigningKey key =
        repository
            .findActiveSigningKey()
            .filter(candidate -> candidate.isValidForSigning(now))
            .orElseThrow(
                () ->
                    new IllegalStateException(
                        "No active signing key — run the initial key rotation"));
    if (!key.kid().equals(activeKid)) {
      materialByKid.clear();
    }
    SigningKeyMaterial material =
        materialByKid.computeIfAbsent(key.kid(), ignored -> toMaterial(key));
    activeKid = key.kid();
    cacheValidUntil = now.plus(ACTIVE_KEY_CACHE_TTL);
    if (key.activeUntil() != null && key.activeUntil().isBefore(cacheValidUntil)) {
      cacheValidUntil = key.activeUntil();
    }
    return material;
  }

  public synchronized void invalidate() {
    activeKid = null;
    cacheValidUntil = Instant.MIN;
    materialByKid.clear();
  }

  private SigningKeyMaterial toMaterial(SigningKey key) {
    try {
      JWK publicJwk = JWK.parse(key.publicKeyJwk());
      byte[] pkcs8 = encryptionService.decrypt(key.privateKeyEncrypted());
      PrivateKey privateKey =
          KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
      JWK fullJwk =
          new RSAKey.Builder((RSAKey) publicJwk)
              .privateKey((RSAPrivateKey) privateKey)
              .keyID(key.kid())
              .build();
      return new SigningKeyMaterial(key.kid(), key.algorithm(), fullJwk);
    } catch (ParseException | java.security.GeneralSecurityException | ClassCastException e) {
      throw new IllegalStateException("Failed to reconstruct the signing key " + key.kid(), e);
    }
  }
}
