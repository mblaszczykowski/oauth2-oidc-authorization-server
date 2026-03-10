package com.oauthserver.persistence.redis;

import com.oauthserver.core.port.LoginAttemptStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * 5 failed attempts / 15 min -> lockout (brute-force protection). Deliberately keyed by
 * username, not IP: simpler, and protects against password brute-forcing, at the cost that
 * anyone who knows someone else's username can deliberately lock that account (DoS on a
 * single user) by sending wrong passwords. An acceptable trade-off at this scale — in
 * production: a username+IP combination, or a CAPTCHA after a few failed attempts instead
 * of a hard lockout.
 */
@Component
public class RedisLoginAttemptStoreAdapter implements LoginAttemptStore {

    private static final String KEY_PREFIX = RedisKeys.prefix("login_attempts");
    private static final int MAX_ATTEMPTS = 5;
    private static final Duration LOCKOUT_WINDOW = Duration.ofMinutes(15);

    private final StringRedisTemplate redisTemplate;

    public RedisLoginAttemptStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    /**
     * INCR and PEXPIRE MUST be atomic. As two round-trips: if the process dies, the
     * connection drops, or Valkey fails over BETWEEN them, the key ends up with NO TTL.
     * isLocked() is checked before the password attempt, and reset() is only called after a
     * SUCCESSFUL login — which the user can no longer reach. The account stays locked out
     * forever, with no unlock path anywhere in the system.
     */
    private static final RedisScript<Long> INCREMENT_WITH_TTL = RedisScript.of("""
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
            return count""", Long.class);

    @Override
    public void recordFailure(String username) {
        redisTemplate.execute(INCREMENT_WITH_TTL, List.of(KEY_PREFIX + username),
                String.valueOf(LOCKOUT_WINDOW.toMillis()));
    }

    @Override
    public boolean isLocked(String username) {
        String value = redisTemplate.opsForValue().get(KEY_PREFIX + username);
        return value != null && Integer.parseInt(value) >= MAX_ATTEMPTS;
    }

    @Override
    public void reset(String username) {
        redisTemplate.delete(KEY_PREFIX + username);
    }
}
