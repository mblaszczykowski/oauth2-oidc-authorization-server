package com.oauthserver.core.port;

import java.time.Duration;

/**
 * A {@code jti} blacklist in Valkey for early revocation of access tokens despite them
 * being JWTs (ADR-0002). Entry TTL = the token's remaining lifetime, so the key disappears
 * on its own at natural expiry instead of growing without bound.
 */
public interface TokenRevocationStore {
    void revoke(String jti, Duration ttl);

    boolean isRevoked(String jti);
}
