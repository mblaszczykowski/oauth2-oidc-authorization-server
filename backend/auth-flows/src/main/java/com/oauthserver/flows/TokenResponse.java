package com.oauthserver.flows;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record TokenResponse(
    String accessToken,
    long expiresInSeconds,
    String refreshToken,
    Set<String> scope,
    UUID userId,
    String clientId,
    String nonce,
    Instant authTime) {}
