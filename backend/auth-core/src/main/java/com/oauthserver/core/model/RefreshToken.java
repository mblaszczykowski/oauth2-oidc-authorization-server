package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record RefreshToken(
    UUID id,
    String tokenHash,
    UUID familyId,
    UUID parentTokenId,
    String clientId,
    UUID userId,
    Set<String> scope,
    Instant issuedAt,
    Instant familyIssuedAt,
    Instant authTime,
    Instant expiresAt,
    boolean revoked,
    RevocationReason revokedReason) {

  public RefreshToken {
    scope = Set.copyOf(scope);
  }

  public boolean isExpired(Instant now) {
    return !now.isBefore(expiresAt);
  }
}
