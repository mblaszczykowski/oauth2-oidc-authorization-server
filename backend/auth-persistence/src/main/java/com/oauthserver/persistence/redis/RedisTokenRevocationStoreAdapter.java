package com.oauthserver.persistence.redis;

import com.oauthserver.core.port.TokenRevocationStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Component
public class RedisTokenRevocationStoreAdapter implements TokenRevocationStore {

    private static final String KEY_PREFIX = RedisKeys.prefix("revoked_jti");

    private final StringRedisTemplate redisTemplate;

    public RedisTokenRevocationStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void revoke(String jti, Duration ttl) {
        if (ttl.isNegative() || ttl.isZero()) {
            return; // token i tak już wygasł naturalnie — nic do zablokowania
        }
        redisTemplate.opsForValue().set(KEY_PREFIX + jti, "1", ttl);
    }

    @Override
    public boolean isRevoked(String jti) {
        return Boolean.TRUE.equals(redisTemplate.hasKey(KEY_PREFIX + jti));
    }
}
