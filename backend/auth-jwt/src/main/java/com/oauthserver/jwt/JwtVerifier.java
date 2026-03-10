package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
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
import java.time.Duration;
import java.time.Instant;

/** Verifies the signature plus standard claims (exp/iss/aud). The key is selected by the
 *  {@code kid} from the JWT header — this also works correctly during the rotation overlap
 *  window (zero-downtime key rotation), since RETIRING keys are still isValidForVerification(). */
public final class JwtVerifier {

    /** Tolerance for clock drift between instances — without it, a token issued by instance A
     *  can be rejected by instance B microseconds before it actually expires. */
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

    private final SigningKeyRepository repository;
    private final Clock clock;

    public JwtVerifier(SigningKeyRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    /** @param expectedType the required {@code typ} header; {@code null} = don't check
     *                      (backward-compatible behavior for callers outside resource endpoints) */
    public JWTClaimsSet verify(String compactJwt, String expectedIssuer, String expectedAudience, JwtType expectedType) {
        SignedJWT jwt = parse(compactJwt);

        if (expectedType != null && !expectedType.headerType().equals(jwt.getHeader().getType())) {
            // RFC 9068: without this, an ID token would pass as an access token at /userinfo
            // and /token/introspect — same iss, aud, and signing key.
            throw new JwtVerificationException("Unexpected token type");
        }

        String kid = jwt.getHeader().getKeyID();
        if (kid == null) {
            throw new JwtVerificationException("JWT has no kid header");
        }

        SigningKey key = repository.findByKid(kid)
                .filter(SigningKey::isValidForVerification)
                // Message deliberately omits the kid: this text goes straight into
                // error_description, and echoing attacker input back in the response is
                // unnecessary attack surface.
                .orElseThrow(() -> new JwtVerificationException("Unknown or expired signing key"));

        verifySignature(jwt, key);

        JWTClaimsSet claims = extractClaims(jwt);
        Instant now = clock.instant();

        if (claims.getExpirationTime() == null
                || claims.getExpirationTime().toInstant().plus(CLOCK_SKEW).isBefore(now)) {
            throw new JwtVerificationException("Token has expired");
        }
        if (claims.getNotBeforeTime() != null
                && now.plus(CLOCK_SKEW).isBefore(claims.getNotBeforeTime().toInstant())) {
            throw new JwtVerificationException("Token not yet active");
        }
        if (expectedIssuer != null && !expectedIssuer.equals(claims.getIssuer())) {
            throw new JwtVerificationException("Unexpected issuer");
        }
        if (expectedAudience != null && !claims.getAudience().contains(expectedAudience)) {
            throw new JwtVerificationException("Unexpected audience");
        }
        return claims;
    }

    private SignedJWT parse(String compactJwt) {
        try {
            return SignedJWT.parse(compactJwt);
        } catch (ParseException e) {
            throw new JwtVerificationException("Malformed JWT", e);
        }
    }

    private void verifySignature(SignedJWT jwt, SigningKey key) {
        try {
            JWK publicJwk = JWK.parse(key.publicKeyJwk());
            JWSAlgorithm expectedAlg = SigningKeyMaterial.jwsAlgorithmFor(key.algorithm());
            if (!expectedAlg.equals(jwt.getHeader().getAlgorithm())) {
                // The verifier is already selected by the key from the store, not by the
                // header, so this isn't a vulnerability — but pinning alg closes off a whole
                // class of future regressions.
                throw new JwtVerificationException("Header algorithm does not match the key");
            }
            JWSVerifier verifier = switch (key.algorithm()) {
                case RS256 -> new RSASSAVerifier((RSAKey) publicJwk);
                case ES256 -> new ECDSAVerifier((ECKey) publicJwk);
            };
            if (!jwt.verify(verifier)) {
                throw new JwtVerificationException("Invalid JWT signature");
            }
        } catch (ParseException | JOSEException | ClassCastException e) {
            throw new JwtVerificationException("JWT signature verification failed", e);
        }
    }

    private JWTClaimsSet extractClaims(SignedJWT jwt) {
        try {
            return jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new JwtVerificationException("Malformed JWT claims", e);
        }
    }
}
