package com.oauthserver.jwt;

import java.time.Instant;

public record SignedJwt(String compact, String jwtId, Instant issuedAt, Instant expiresAt) {
}
