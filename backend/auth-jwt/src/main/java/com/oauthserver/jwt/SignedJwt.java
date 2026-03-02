package com.oauthserver.jwt;

import java.time.Duration;
import java.time.Instant;

public record SignedJwt(String compact, String jwtId, Instant issuedAt, Instant expiresAt) {

    /** Wartość dla pola {@code expires_in} z RFC 6749 §4.2.2 — wcześniej liczona identycznie
     *  w każdym z trzech flow. */
    public long expiresInSeconds() {
        return Duration.between(issuedAt, expiresAt).toSeconds();
    }
}
