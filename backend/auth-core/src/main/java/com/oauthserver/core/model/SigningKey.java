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

  public SigningKey {
    privateKeyEncrypted = privateKeyEncrypted.clone();
  }

  @Override
  public byte[] privateKeyEncrypted() {
    return privateKeyEncrypted.clone();
  }

  public boolean isValidForVerification() {
    return status == SigningKeyStatus.ACTIVE || status == SigningKeyStatus.RETIRING;
  }

  public boolean isValidForVerification(Instant now) {
    return isValidForVerification()
        && !now.isBefore(activeFrom)
        && (activeUntil == null || now.isBefore(activeUntil));
  }

  public boolean isValidForSigning() {
    return status == SigningKeyStatus.ACTIVE;
  }

  public boolean isValidForSigning(Instant now) {
    return isValidForSigning() && isValidForVerification(now);
  }
}
