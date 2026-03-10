package com.oauthserver.jwt;

import java.time.Duration;
import java.time.Instant;

public record SignedJwt(String compact, String jwtId, Instant issuedAt, Instant expiresAt) {

    /** Value for the {@code expires_in} field from RFC 6749 §4.2.2 — previously computed
     *  identically in each of the three flows. */
    public long expiresInSeconds() {
        return Duration.between(issuedAt, expiresAt).toSeconds();
    }
}
