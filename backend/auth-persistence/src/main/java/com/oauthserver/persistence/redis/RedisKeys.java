package com.oauthserver.persistence.redis;

/**
 * Shared namespace prefix for every key in Valkey.
 * <p>
 * Without it, keys would simply be named {@code authz_session:*}, {@code revoked_jti:*} and
 * {@code login_attempts:*}, and a single Valkey instance shared between environments (or with
 * another application) would silently mix sessions AND the token blacklist — data for which a
 * cross-environment mix-up is a security incident, not an inconvenience.
 */
final class RedisKeys {

    private RedisKeys() {
    }

    static String prefix(String namespace) {
        return "oauth:" + namespace + ":";
    }
}
