package com.oauthserver.jwt;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;

/** Generates a new key pair (RSA 2048 for RS256, P-256 for ES256) and packages it into a
 *  domain {@link SigningKey} with status ACTIVE — ready to be saved via SigningKeyRepository. */
public final class SigningKeyFactory {

    private static final DateTimeFormatter KID_DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final KeyEncryptionService encryptionService;
    private final Clock clock;

    public SigningKeyFactory(KeyEncryptionService encryptionService, Clock clock) {
        this.encryptionService = encryptionService;
        this.clock = clock;
    }

    public SigningKey generate(SigningAlgorithm algorithm) {
        Instant now = clock.instant();
        String kid = generateKid(now);
        try {
            return switch (algorithm) {
                case RS256 -> generateRsa(kid, now);
                case ES256 -> generateEc(kid, now);
            };
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Algorithm " + algorithm + " unavailable in this JDK", e);
        }
    }

    private SigningKey generateRsa(String kid, Instant now) throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();

        RSAKey publicJwk = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                .keyID(kid)
                // use=sig: some RP libraries filter keys by this field and without it find
                // ZERO usable keys in the JWKS.
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
                .build()
                .toPublicJWK();

        byte[] encryptedPrivateKey = encryptionService.encrypt(pair.getPrivate().getEncoded());

        return new SigningKey(kid, SigningAlgorithm.RS256,
                publicJwk.toJSONString(), encryptedPrivateKey, SigningKeyStatus.ACTIVE, now, null, now);
    }

    private SigningKey generateEc(String kid, Instant now) throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        try {
            generator.initialize(new ECGenParameterSpec("secp256r1"));
        } catch (java.security.InvalidAlgorithmParameterException e) {
            throw new IllegalStateException("Curve secp256r1 (P-256) unavailable in this JDK", e);
        }
        KeyPair pair = generator.generateKeyPair();

        ECKey publicJwk = new ECKey.Builder(Curve.P_256, (ECPublicKey) pair.getPublic())
                .keyID(kid)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(com.nimbusds.jose.JWSAlgorithm.ES256)
                .build()
                .toPublicJWK();

        byte[] encryptedPrivateKey = encryptionService.encrypt(pair.getPrivate().getEncoded());

        return new SigningKey(kid, SigningAlgorithm.ES256,
                publicJwk.toJSONString(), encryptedPrivateKey, SigningKeyStatus.ACTIVE, now, null, now);
    }

    private static String generateKid(Instant now) {
        byte[] suffix = new byte[4];
        SECURE_RANDOM.nextBytes(suffix);
        return KID_DATE_FORMAT.withZone(java.time.ZoneOffset.UTC).format(now) + "-" + HexFormat.of().formatHex(suffix);
    }
}
