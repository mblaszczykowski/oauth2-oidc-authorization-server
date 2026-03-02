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

/** Klucz podpisujący "gotowy do użycia" — {@code jwk} zawiera materiał prywatny (odszyfrowany
 *  przez {@link SigningKeyResolver}), więc ta klasa nigdy nie powinna trafić poza auth-jwt. */
public record SigningKeyMaterial(String kid, SigningAlgorithm algorithm, JWK jwk) {

    public JWSSigner signer() {
        try {
            return switch (algorithm) {
                case RS256 -> new RSASSASigner((RSAKey) jwk);
                case ES256 -> new ECDSASigner((ECKey) jwk);
            };
        } catch (JOSEException e) {
            throw new IllegalStateException("Nie udało się zbudować JWSSigner dla kid=" + kid, e);
        }
    }

    public JWSAlgorithm jwsAlgorithm() {
        return jwsAlgorithmFor(algorithm);
    }

    /** switch, nie ternary: dodanie trzeciego algorytmu ma być błędem kompilacji, a nie
     *  cichym podpisaniem klucza EdDSA jako ES256. */
    public static JWSAlgorithm jwsAlgorithmFor(SigningAlgorithm algorithm) {
        return switch (algorithm) {
            case RS256 -> JWSAlgorithm.RS256;
            case ES256 -> JWSAlgorithm.ES256;
        };
    }
}
