package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.port.SigningKeyRepository;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.ParseException;

/** Odtwarza pełny (z materiałem prywatnym) {@link SigningKeyMaterial} z zaszyfrowanego
 *  {@link SigningKey} z bazy — jedyne miejsce w systemie, gdzie prywatny klucz istnieje
 *  w pamięci jako obiekt gotowy do podpisywania. */
public final class SigningKeyResolver {

    private final SigningKeyRepository repository;
    private final KeyEncryptionService encryptionService;

    public SigningKeyResolver(SigningKeyRepository repository, KeyEncryptionService encryptionService) {
        this.repository = repository;
        this.encryptionService = encryptionService;
    }

    public SigningKeyMaterial resolveActiveSigningKey() {
        SigningKey key = repository.findActiveSigningKey()
                .orElseThrow(() -> new IllegalStateException("Brak aktywnego klucza podpisującego — uruchom inicjalną rotację kluczy"));
        return toMaterial(key);
    }

    public SigningKeyMaterial resolveByKid(String kid) {
        SigningKey key = repository.findByKid(kid)
                .filter(SigningKey::isValidForVerification)
                .orElseThrow(() -> new IllegalStateException("Nieznany lub wygasły kid: " + kid));
        return toMaterial(key);
    }

    private SigningKeyMaterial toMaterial(SigningKey key) {
        try {
            JWK publicJwk = JWK.parse(key.publicKeyJwk());
            byte[] pkcs8 = encryptionService.decrypt(key.privateKeyEncrypted());
            PrivateKey privateKey = KeyFactory
                    .getInstance(key.algorithm() == com.oauthserver.core.model.SigningAlgorithm.RS256 ? "RSA" : "EC")
                    .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));

            JWK fullJwk = switch (key.algorithm()) {
                case RS256 -> new RSAKey.Builder((RSAKey) publicJwk)
                        .privateKey((RSAPrivateKey) privateKey)
                        .keyID(key.kid())
                        .build();
                case ES256 -> new ECKey.Builder((ECKey) publicJwk)
                        .privateKey((ECPrivateKey) privateKey)
                        .keyID(key.kid())
                        .build();
            };
            return new SigningKeyMaterial(key.kid(), key.algorithm(), fullJwk);
        } catch (ParseException | java.security.GeneralSecurityException e) {
            throw new IllegalStateException("Nie udało się odtworzyć klucza podpisującego " + key.kid(), e);
        }
    }
}
