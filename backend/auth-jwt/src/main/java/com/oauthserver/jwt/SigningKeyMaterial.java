package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.oauthserver.core.model.SigningAlgorithm;

public record SigningKeyMaterial(String kid, SigningAlgorithm algorithm, JWK jwk) {

  public JWSSigner signer() {
    try {
      return new RSASSASigner((RSAKey) jwk);
    } catch (JOSEException e) {
      throw new IllegalStateException("Failed to build a JWSSigner for kid=" + kid, e);
    }
  }

  public JWSAlgorithm jwsAlgorithm() {
    return jwsAlgorithmFor(algorithm);
  }

  public static JWSAlgorithm jwsAlgorithmFor(SigningAlgorithm algorithm) {
    return JWSAlgorithm.RS256;
  }
}
