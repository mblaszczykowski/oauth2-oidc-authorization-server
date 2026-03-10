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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Reconstructs a full (with private key material) {@link SigningKeyMaterial} from an
 *  encrypted {@link SigningKey} from the store — the only place in the system where a private
 *  key exists in memory as an object ready for signing. */
public final class SigningKeyResolver {

    /**
     * How long the resolver will trust its idea of WHICH key is active without re-asking the
     * database.
     * <p>
     * The cache used to be invalidated purely by the {@code KeyRotated} event, on the reasoning
     * that we know exactly when it goes stale. That holds on one instance. It does not hold in a
     * cluster: rotation runs under an advisory lock so only ONE instance rotates and publishes
     * the event, and with no expiry the others kept signing with the demoted key until they were
     * restarted — producing tokens that became permanently unverifiable the moment that key
     * reached RETIRED.
     * <p>
     * The cluster event bus now delivers that invalidation to every instance, so this window is
     * a safety net rather than the primary mechanism: it bounds the damage if the bus is
     * unavailable. It only costs one indexed SELECT per window — the expensive part (AES-GCM
     * decryption and PKCS#8 parsing) stays cached by {@code kid} across the re-check.
     */
    private static final Duration MAX_ACTIVE_KID_STALENESS = Duration.ofSeconds(30);

    private final SigningKeyRepository repository;
    private final KeyEncryptionService encryptionService;
    private final Clock clock;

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

    /** Kid of the currently active key; invalidated by the rotation event, and re-checked at
     *  least every {@link #MAX_ACTIVE_KID_STALENESS}. */
    private volatile String activeKid;
    private volatile Instant activeKidValidUntil = Instant.MIN;

    public SigningKeyResolver(SigningKeyRepository repository, KeyEncryptionService encryptionService, Clock clock) {
        this.repository = repository;
        this.encryptionService = encryptionService;
        this.clock = clock;
    }

    public SigningKeyMaterial resolveActiveSigningKey() {
        Instant now = clock.instant();
        String cachedKid = activeKid;
        if (cachedKid != null && now.isBefore(activeKidValidUntil)) {
            SigningKeyMaterial cached = materialByKid.get(cachedKid);
            if (cached != null) {
                return cached;
            }
        }
        SigningKey key = repository.findActiveSigningKey()
                .orElseThrow(() -> new IllegalStateException("No active signing key — run the initial key rotation"));
        SigningKeyMaterial material = materialByKid.computeIfAbsent(key.kid(), ignored -> toMaterial(key));
        activeKid = key.kid();
        activeKidValidUntil = now.plus(MAX_ACTIVE_KID_STALENESS);
        return material;
    }

    /** Called after rotation — see {@code SigningKeyCacheInvalidator} in auth-app. */
    public void invalidate() {
        activeKid = null;
        activeKidValidUntil = Instant.MIN;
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
