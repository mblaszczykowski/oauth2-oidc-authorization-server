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

/** Reconstructs a full (with private key material) {@link SigningKeyMaterial} from an
 *  encrypted {@link SigningKey} from the store — the only place in the system where a private
 *  key exists in memory as an object ready for signing. */
public final class SigningKeyResolver {

    private final SigningKeyRepository repository;
    private final KeyEncryptionService encryptionService;

    /**
     * Cache keyed by {@code kid}. Without it, EVERY token issuance did a round trip to the
     * store, an AES-GCM decryption, and {@code KeyFactory.generatePrivate()} (parsing PKCS#8
     * with CRT parameters) — the most expensive path in the whole module, run on every single
     * token.
     * <p>
     * An equally important side effect: the raw private key materialized on the heap on every
     * request, so at any given moment there were multiple copies of it sitting across
     * different GC generations. Now there's exactly one instance per kid.
     */
    private final Map<String, SigningKeyMaterial> materialByKid = new ConcurrentHashMap<>();

    /** Kid of the currently active key; invalidated by the rotation event. */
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
                .orElseThrow(() -> new IllegalStateException("No active signing key — run the initial key rotation"));
        SigningKeyMaterial material = materialByKid.computeIfAbsent(key.kid(), ignored -> toMaterial(key));
        activeKid = key.kid();
        return material;
    }

    /** Called after rotation — see {@code SigningKeyCacheInvalidator} in auth-app. */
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
            throw new IllegalStateException("Failed to reconstruct the signing key " + key.kid(), e);
        } finally {
            // Zeroing the decrypted PKCS#8 bytes: the copy inside the JWK still remains, but
            // there's no reason to leave an extra raw array around for the GC to collect.
            if (pkcs8 != null) {
                java.util.Arrays.fill(pkcs8, (byte) 0);
            }
        }
    }
}
