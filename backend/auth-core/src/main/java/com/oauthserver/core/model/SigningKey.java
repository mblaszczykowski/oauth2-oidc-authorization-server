package com.oauthserver.core.model;

import java.time.Instant;

public record SigningKey(
    String kid,
    SigningAlgorithm algorithm,
    String publicKeyJwk,
    byte[] privateKeyEncrypted,
    SigningKeyStatus status,
    Instant activeFrom,
    Instant activeUntil,
    Instant createdAt) {

  public boolean isValidForVerification() {
    return status == SigningKeyStatus.ACTIVE || status == SigningKeyStatus.RETIRING;
  }

  public boolean isValidForSigning() {
    return status == SigningKeyStatus.ACTIVE;
  }
}
