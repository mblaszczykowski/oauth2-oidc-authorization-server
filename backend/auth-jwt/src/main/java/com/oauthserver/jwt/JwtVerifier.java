package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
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

public final class JwtVerifier {

  public static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

  public static Instant acceptanceEndsAt(Instant expiration) {
    return expiration.plus(CLOCK_SKEW);
  }

  public static Instant acceptanceDeadline(JWTClaimsSet claims) {
    return acceptanceEndsAt(claims.getExpirationTime().toInstant());
  }

  private final SigningKeyRepository repository;
  private final Clock clock;

  public JwtVerifier(SigningKeyRepository repository, Clock clock) {
    this.repository = repository;
    this.clock = clock;
  }

  public JWTClaimsSet verify(
      String compactJwt, String expectedIssuer, String expectedAudience, JwtType expectedType) {
    SignedJWT jwt = parse(compactJwt);

    if (expectedType != null && !expectedType.headerType().equals(jwt.getHeader().getType())) {

      throw new JwtVerificationException("Unexpected token type");
    }

    String kid = jwt.getHeader().getKeyID();
    if (kid == null) {
      throw new JwtVerificationException("JWT has no kid header");
    }

    SigningKey key =
        repository
            .findByKid(kid)
            .filter(candidate -> candidate.isValidForVerification(clock.instant()))
            .orElseThrow(() -> new JwtVerificationException("Unknown or expired signing key"));

    verifySignature(jwt, key);

    JWTClaimsSet claims = extractClaims(jwt);
    Instant now = clock.instant();

    if (claims.getSubject() == null
        || claims.getSubject().isBlank()
        || claims.getIssueTime() == null) {
      throw new JwtVerificationException("Required JWT claims are missing");
    }
    if (JwtType.ACCESS_TOKEN.headerType().equals(jwt.getHeader().getType())
        && (claims.getJWTID() == null || claims.getJWTID().isBlank())) {
      throw new JwtVerificationException("Access token has no jti");
    }
    if (claims.getIssueTime().toInstant().isAfter(now.plus(CLOCK_SKEW))) {
      throw new JwtVerificationException("Token issued in the future");
    }

    if (claims.getExpirationTime() == null
        || !now.isBefore(acceptanceEndsAt(claims.getExpirationTime().toInstant()))) {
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

        throw new JwtVerificationException("Header algorithm does not match the key");
      }
      JWSVerifier verifier = new RSASSAVerifier((RSAKey) publicJwk);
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
