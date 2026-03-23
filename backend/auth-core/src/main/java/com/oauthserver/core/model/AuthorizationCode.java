package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record AuthorizationCode(
    UUID id,
    String codeHash,
    String clientId,
    UUID userId,
    String redirectUri,
    Set<String> scope,
    String codeChallenge,
    CodeChallengeMethod codeChallengeMethod,
    String nonce,
    Instant authTime,
    boolean used,
    Instant expiresAt,
    Instant createdAt) {

  public AuthorizationCode {
    scope = Set.copyOf(scope);
  }
}
