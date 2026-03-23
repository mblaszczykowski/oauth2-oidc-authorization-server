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
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class SigningKeyResolver {

  private final SigningKeyRepository repository;
  private final KeyEncryptionService encryptionService;

  private final Map<String, SigningKeyMaterial> materialByKid = new ConcurrentHashMap<>();

  private volatile String activeKid;

  public SigningKeyResolver(
      SigningKeyRepository repository, KeyEncryptionService encryptionService) {
    this.repository = repository;
    this.encryptionService = encryptionService;
  }

  public SigningKeyMaterial resolveActiveSigningKey() {
    String cachedKid = activeKid;
    if (cachedKid != null) {
      SigningKeyMaterial cached = materialByKid.get(cachedKid);
      if (cached != null) {
        return cached;
      }
    }
    SigningKey key =
        repository
            .findActiveSigningKey()
            .orElseThrow(
                () ->
                    new IllegalStateException(
                        "No active signing key — run the initial key rotation"));
    SigningKeyMaterial material =
        materialByKid.computeIfAbsent(key.kid(), ignored -> toMaterial(key));
    activeKid = key.kid();
    return material;
  }

  public void invalidate() {
    activeKid = null;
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
