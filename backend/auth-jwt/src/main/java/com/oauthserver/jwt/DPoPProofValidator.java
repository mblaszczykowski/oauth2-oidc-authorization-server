package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Set;

/**
 * RFC 9449 — Demonstrating Proof of Possession.
 * <p>
 * A bearer token is exactly what its name says: whoever holds it may use it. Every other defence
 * in this server — rotation, reuse detection, short lifetimes, the {@code jti} blacklist — is an
 * attempt to shrink the window in which a stolen access token is useful, because none of them can
 * make it useless. DPoP can: the client proves, per request, that it holds a private key, and the
 * access token records that key's thumbprint in {@code cnf.jkt}. A token copied off the wire or
 * out of {@code sessionStorage} is then worth nothing without the key, which never leaves the
 * client.
 * <p>
 * The proof is a JWT signed by the client and carrying its own PUBLIC key in the header, so the
 * server needs no prior registration of that key — it binds whatever key the client demonstrably
 * holds at token-issuance time, and requires the same one afterwards.
 */
public final class DPoPProofValidator {

    /** RFC 9449 §4.2 — the proof is typed, so it can never be confused with any other JWT. */
    private static final JOSEObjectType DPOP_TYPE = new JOSEObjectType("dpop+jwt");

    /**
     * Asymmetric only, and enumerated rather than "anything but none". A proof is verified with a
     * key the CLIENT supplies in the header, so accepting a symmetric algorithm would let an
     * attacker present an HMAC key and sign a valid-looking proof with it.
     */
    private static final Set<JWSAlgorithm> SUPPORTED_ALGORITHMS =
            Set.of(JWSAlgorithm.RS256, JWSAlgorithm.PS256, JWSAlgorithm.ES256);

    /**
     * How far from now a proof's {@code iat} may sit. RFC 9449 §11.1 leaves this to the server;
     * it trades replay window against tolerance for client clock drift. The {@code jti} replay
     * check is what actually prevents reuse — this bound is what keeps that store small.
     */
    private static final Duration MAX_PROOF_AGE = Duration.ofMinutes(1);

    private final Clock clock;

    public DPoPProofValidator(Clock clock) {
        this.clock = clock;
    }

    /**
     * @param proofJwt      the raw {@code DPoP} header value
     * @param httpMethod    the method this request actually used, matched against {@code htm}
     * @param httpUri       this endpoint's URI with no query or fragment, matched against {@code htu}
     * @param accessToken   the access token presented alongside the proof, or {@code null} at the
     *                      token endpoint where none exists yet. When present, the proof must
     *                      carry {@code ath} — otherwise a proof captured from a call to one
     *                      resource could be replayed with a DIFFERENT stolen token.
     */
    public DPoPProof validate(String proofJwt, String httpMethod, String httpUri, String accessToken) {
        SignedJWT proof = parse(proofJwt);

        if (!DPOP_TYPE.equals(proof.getHeader().getType())) {
            throw new DPoPValidationException("DPoP proof must have typ \"dpop+jwt\"");
        }
        if (!SUPPORTED_ALGORITHMS.contains(proof.getHeader().getAlgorithm())) {
            throw new DPoPValidationException("Unsupported DPoP proof algorithm");
        }

        // No isPrivate() check here on purpose: Nimbus refuses a header whose jwk carries
        // private members while PARSING ("Non-public key in jwk header parameter"), so such a
        // proof never reaches this point — it fails as malformed above. A guard here would be
        // unreachable, and unreachable security checks are worse than none: they read as
        // protection while proving nothing. Verified against the Nimbus version this builds on;
        // DPoPProofValidatorTest pins the behaviour so an upgrade that relaxed it would fail.
        JWK publicKey = proof.getHeader().getJWK();
        if (publicKey == null) {
            throw new DPoPValidationException("DPoP proof header must carry the public jwk");
        }
        verifySignature(proof, publicKey);

        JWTClaimsSet claims = claimsOf(proof);
        requireEquals(httpMethod, stringClaim(claims, "htm"), "htm does not match the request method");
        requireEquals(httpUri, stringClaim(claims, "htu"), "htu does not match the request URI");

        Instant issuedAt = issuedAt(claims);
        Instant now = clock.instant();
        if (issuedAt.isBefore(now.minus(MAX_PROOF_AGE)) || issuedAt.isAfter(now.plus(MAX_PROOF_AGE))) {
            throw new DPoPValidationException("DPoP proof iat is outside the acceptable window");
        }

        String jwtId = stringClaim(claims, "jti");
        if (jwtId == null || jwtId.isBlank()) {
            throw new DPoPValidationException("DPoP proof must carry a jti");
        }

        if (accessToken != null) {
            requireEquals(accessTokenHash(accessToken), stringClaim(claims, "ath"),
                    "ath does not match the presented access token");
        }

        return new DPoPProof(thumbprintOf(publicKey), jwtId);
    }

    /** RFC 9449 §4.2 — {@code ath} is the base64url-encoded SHA-256 of the access token. */
    public static String accessTokenHash(String accessToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(accessToken.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available in this environment", e);
        }
    }

    private static String thumbprintOf(JWK publicKey) {
        try {
            // RFC 7638 canonical thumbprint: the same key expressed with different member order
            // or extra members must produce the same jkt, or a token would stop matching its own
            // key depending on how the client happened to serialize it.
            return publicKey.computeThumbprint().toString();
        } catch (JOSEException e) {
            throw new DPoPValidationException("Could not compute the DPoP key thumbprint");
        }
    }

    private static void verifySignature(SignedJWT proof, JWK publicKey) {
        try {
            JWSVerifier verifier = switch (publicKey) {
                case RSAKey rsa -> new RSASSAVerifier(rsa);
                case ECKey ec -> new ECDSAVerifier(ec);
                default -> throw new DPoPValidationException("Unsupported DPoP key type");
            };
            if (!proof.verify(verifier)) {
                throw new DPoPValidationException("DPoP proof signature does not verify");
            }
        } catch (DPoPValidationException e) {
            throw e;
        } catch (Exception e) {
            throw new DPoPValidationException("DPoP proof signature could not be verified");
        }
    }

    private static SignedJWT parse(String proofJwt) {
        if (proofJwt == null || proofJwt.isBlank()) {
            throw new DPoPValidationException("DPoP proof is missing");
        }
        try {
            return SignedJWT.parse(proofJwt);
        } catch (ParseException e) {
            throw new DPoPValidationException("DPoP proof is not a well-formed JWT");
        }
    }

    private static JWTClaimsSet claimsOf(SignedJWT proof) {
        try {
            return proof.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new DPoPValidationException("DPoP proof claims are not readable");
        }
    }

    private static Instant issuedAt(JWTClaimsSet claims) {
        Date issuedAt = claims.getIssueTime();
        if (issuedAt == null) {
            throw new DPoPValidationException("DPoP proof must carry an iat");
        }
        return issuedAt.toInstant();
    }

    private static String stringClaim(JWTClaimsSet claims, String name) {
        try {
            return claims.getStringClaim(name);
        } catch (ParseException e) {
            throw new DPoPValidationException("DPoP proof claim " + name + " is not a string");
        }
    }

    private static void requireEquals(String expected, String actual, String message) {
        if (actual == null || !actual.equals(expected)) {
            throw new DPoPValidationException(message);
        }
    }
}
