package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.oauthserver.core.model.SigningAlgorithm;

/** A signing key "ready to use" — {@code jwk} contains private key material (decrypted by
 *  {@link SigningKeyResolver}), so this class should never leave auth-jwt. */
public record SigningKeyMaterial(String kid, SigningAlgorithm algorithm, JWK jwk) {

    public JWSSigner signer() {
        try {
            return switch (algorithm) {
                case RS256 -> new RSASSASigner((RSAKey) jwk);
                case ES256 -> new ECDSASigner((ECKey) jwk);
            };
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to build a JWSSigner for kid=" + kid, e);
        }
    }

    public JWSAlgorithm jwsAlgorithm() {
        return jwsAlgorithmFor(algorithm);
    }

    /** switch, not ternary: adding a third algorithm should be a compile error, not silently
     *  signing an EdDSA key as ES256. */
    public static JWSAlgorithm jwsAlgorithmFor(SigningAlgorithm algorithm) {
        return switch (algorithm) {
            case RS256 -> JWSAlgorithm.RS256;
            case ES256 -> JWSAlgorithm.ES256;
        };
    }
}
