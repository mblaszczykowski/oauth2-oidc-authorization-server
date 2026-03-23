package com.oauthserver.jwt;

import java.time.Duration;
import java.time.Instant;

public record SignedJwt(String compact, String jwtId, Instant issuedAt, Instant expiresAt) {

  public long expiresInSeconds() {
    return Duration.between(issuedAt, expiresAt).toSeconds();
  }
}
