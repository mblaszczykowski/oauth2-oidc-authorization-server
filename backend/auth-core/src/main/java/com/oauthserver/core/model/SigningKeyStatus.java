package com.oauthserver.core.model;

/**
 * The signing key lifecycle (zero-downtime key rotation):
 * ACTIVE (signs new tokens + visible in JWKS) -> RETIRING (no longer signs, but still
 * in JWKS so old tokens can still be verified) -> RETIRED (disappears from JWKS).
 */
public enum SigningKeyStatus {
    ACTIVE,
    RETIRING,
    RETIRED
}
