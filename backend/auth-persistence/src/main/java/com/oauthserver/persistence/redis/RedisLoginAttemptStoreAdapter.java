package com.oauthserver.persistence.redis;

import com.oauthserver.core.port.LoginAttemptStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * 5 nieudanych prób / 15 min -> lockout (ochrona przed brute-force). Świadomie kluczowane po username, nie
 * po IP: prostsze i chroni przed brute-force na hasło, kosztem tego, że ktoś znający cudzy
 * username może celowo zablokować to konto (DoS na pojedynczego usera) wysyłając złe hasła.
 * Akceptowalny trade-off na tę skalę — w produkcji: kombinacja username+IP albo CAPTCHA po
 * kilku nieudanych próbach zamiast twardego lockoutu.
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
     * INCR i PEXPIRE muszą być ATOMOWE. Jako dwa round-tripy: gdy proces padnie, połączenie
     * zerwie się albo Valkey zrobi failover POMIĘDZY nimi, klucz zostaje BEZ TTL. isLocked()
     * jest sprawdzane przed próbą hasła, a reset() woła się tylko po UDANYM logowaniu —
     * do którego użytkownik nie może już dojść. Konto zostaje zablokowane na zawsze i nie ma
     * w systemie żadnej ścieżki odblokowania.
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
