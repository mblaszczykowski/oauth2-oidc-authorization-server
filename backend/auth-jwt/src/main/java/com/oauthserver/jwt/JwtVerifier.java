package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.port.SigningKeyRepository;

import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;

/** Weryfikacja podpisu + standardowych claimów (exp/iss/aud). Klucz wybierany po {@code kid}
 *  z nagłówka JWT — działa poprawnie także w oknie overlapu rotacji (plan.md §6.6), bo
 *  RETIRING klucze są nadal {@code isValidForVerification()}. */
public final class JwtVerifier {

    private final SigningKeyRepository repository;
    private final Clock clock;

    public JwtVerifier(SigningKeyRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    public JWTClaimsSet verify(String compactJwt, String expectedIssuer, String expectedAudience) {
        SignedJWT jwt = parse(compactJwt);
        String kid = jwt.getHeader().getKeyID();
        if (kid == null) {
            throw new JwtVerificationException("JWT nie ma nagłówka kid");
        }

        SigningKey key = repository.findByKid(kid)
                .filter(SigningKey::isValidForVerification)
                .orElseThrow(() -> new JwtVerificationException("Nieznany lub wygasły kid: " + kid));

        verifySignature(jwt, key);

        JWTClaimsSet claims = extractClaims(jwt);
        Instant now = clock.instant();

        if (claims.getExpirationTime() == null || claims.getExpirationTime().toInstant().isBefore(now)) {
            throw new JwtVerificationException("Token wygasł");
        }
        if (expectedIssuer != null && !expectedIssuer.equals(claims.getIssuer())) {
            throw new JwtVerificationException("Nieoczekiwany issuer");
        }
        if (expectedAudience != null && !claims.getAudience().contains(expectedAudience)) {
            throw new JwtVerificationException("Nieoczekiwany audience");
        }
        return claims;
    }

    private SignedJWT parse(String compactJwt) {
        try {
            return SignedJWT.parse(compactJwt);
        } catch (ParseException e) {
            throw new JwtVerificationException("Niepoprawny format JWT", e);
        }
    }

    private void verifySignature(SignedJWT jwt, SigningKey key) {
        try {
            JWK publicJwk = JWK.parse(key.publicKeyJwk());
            JWSVerifier verifier = switch (key.algorithm()) {
                case RS256 -> new RSASSAVerifier((RSAKey) publicJwk);
                case ES256 -> new ECDSAVerifier((ECKey) publicJwk);
            };
            if (!jwt.verify(verifier)) {
                throw new JwtVerificationException("Niepoprawny podpis JWT");
            }
        } catch (ParseException | JOSEException e) {
            throw new JwtVerificationException("Weryfikacja podpisu JWT nie powiodła się", e);
        }
    }

    private JWTClaimsSet extractClaims(SignedJWT jwt) {
        try {
            return jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new JwtVerificationException("Niepoprawne claimy JWT", e);
        }
    }
}
