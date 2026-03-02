package com.oauthserver.persistence.redis;

import com.oauthserver.core.port.LoginAttemptStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * 5 nieudanych prób / 15 min -> lockout (plan.md §6.8). Świadomie kluczowane po username, nie
 * po IP: prostsze i chroni przed brute-force na hasło, kosztem tego, że ktoś znający cudzy
 * username może celowo zablokować to konto (DoS na pojedynczego usera) wysyłając złe hasła.
 * Akceptowalny trade-off na tę skalę — w produkcji: kombinacja username+IP albo CAPTCHA po
 * kilku nieudanych próbach zamiast twardego lockoutu.
 */
@Component
public class RedisLoginAttemptStoreAdapter implements LoginAttemptStore {

    private static final String KEY_PREFIX = "login_attempts:";
    private static final int MAX_ATTEMPTS = 5;
    private static final Duration LOCKOUT_WINDOW = Duration.ofMinutes(15);

    private final StringRedisTemplate redisTemplate;

    public RedisLoginAttemptStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void recordFailure(String username) {
        String key = KEY_PREFIX + username;
        Long count = redisTemplate.opsForValue().increment(key);
        if (count != null && count == 1L) {
            redisTemplate.expire(key, LOCKOUT_WINDOW);
        }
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
