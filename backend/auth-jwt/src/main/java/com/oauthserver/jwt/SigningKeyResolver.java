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
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Odtwarza pełny (z materiałem prywatnym) {@link SigningKeyMaterial} z zaszyfrowanego
 *  {@link SigningKey} z bazy — jedyne miejsce w systemie, gdzie prywatny klucz istnieje
 *  w pamięci jako obiekt gotowy do podpisywania. */
public final class SigningKeyResolver {

    private final SigningKeyRepository repository;
    private final KeyEncryptionService encryptionService;

    /**
     * Cache po {@code kid}. Bez niego KAŻDE wydanie tokena robiło round-trip do bazy,
     * odszyfrowanie AES-GCM i {@code KeyFactory.generatePrivate()} (parsowanie PKCS#8 z
     * parametrami CRT) — najdroższa ścieżka w całym module, wykonywana na każdy token.
     * <p>
     * Efekt uboczny równie ważny: surowy klucz prywatny materializował się na stercie przy
     * każdym żądaniu, więc w danym momencie leżało tam wiele jego kopii w różnych generacjach
     * GC. Teraz istnieje dokładnie jedna instancja na kid.
     */
    private final Map<String, SigningKeyMaterial> materialByKid = new ConcurrentHashMap<>();

    /** Kid aktualnie aktywnego klucza; unieważniany zdarzeniem rotacji. */
    private volatile String activeKid;

    public SigningKeyResolver(SigningKeyRepository repository, KeyEncryptionService encryptionService) {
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
        SigningKey key = repository.findActiveSigningKey()
                .orElseThrow(() -> new IllegalStateException("Brak aktywnego klucza podpisującego — uruchom inicjalną rotację kluczy"));
        SigningKeyMaterial material = materialByKid.computeIfAbsent(key.kid(), ignored -> toMaterial(key));
        activeKid = key.kid();
        return material;
    }

    public SigningKeyMaterial resolveByKid(String kid) {
        SigningKeyMaterial cached = materialByKid.get(kid);
        if (cached != null) {
            return cached;
        }
        SigningKey key = repository.findByKid(kid)
                .filter(SigningKey::isValidForVerification)
                .orElseThrow(() -> new IllegalStateException("Nieznany lub wygasły klucz podpisujący"));
        return materialByKid.computeIfAbsent(kid, ignored -> toMaterial(key));
    }

    /** Wołane po rotacji — patrz {@code KeyCacheInvalidator} w auth-app. */
    public void invalidate() {
        activeKid = null;
        materialByKid.clear();
    }

    private SigningKeyMaterial toMaterial(SigningKey key) {
        byte[] pkcs8 = null;
        try {
            JWK publicJwk = JWK.parse(key.publicKeyJwk());
            pkcs8 = encryptionService.decrypt(key.privateKeyEncrypted());
            PrivateKey privateKey = KeyFactory
                    .getInstance(switch (key.algorithm()) {
                        case RS256 -> "RSA";
                        case ES256 -> "EC";
                    })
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
        } catch (ParseException | java.security.GeneralSecurityException | ClassCastException e) {
            throw new IllegalStateException("Nie udało się odtworzyć klucza podpisującego " + key.kid(), e);
        } finally {
            // Zerowanie odszyfrowanego PKCS#8: kopia w JWK i tak zostaje, ale nie ma powodu
            // zostawiać dodatkowej surowej tablicy do zebrania przez GC.
            if (pkcs8 != null) {
                java.util.Arrays.fill(pkcs8, (byte) 0);
            }
        }
    }
}
