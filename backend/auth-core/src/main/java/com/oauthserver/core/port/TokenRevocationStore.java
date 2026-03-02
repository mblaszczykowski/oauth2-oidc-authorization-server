package com.oauthserver.core.port;

import java.time.Duration;

/**
 * Blacklista {@code jti} w Valkey do wczesnej rewokacji access tokenów mimo że to JWT
 * (plan.md §6.5). TTL wpisu = pozostały czas życia tokena, żeby klucz sam zniknął po
 * naturalnym wygaśnięciu zamiast rosnąć w nieskończoność.
 */
public interface TokenRevocationStore {
    void revoke(String jti, Duration ttl);

    boolean isRevoked(String jti);
}
