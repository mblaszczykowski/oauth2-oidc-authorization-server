package com.oauthserver.persistence.redis;

import com.oauthserver.core.port.DPoPProofReplayStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * DPoP proof replay guard on Valkey, so the guarantee holds across instances — a proof accepted
 * by one node must not be accepted again by another, which is exactly the case a load balancer
 * makes easy to hit.
 */
@Component
public class RedisDPoPProofReplayStoreAdapter implements DPoPProofReplayStore {

    private static final String KEY_PREFIX = RedisKeys.prefix("dpop_jti");

    private final StringRedisTemplate redisTemplate;

    public RedisDPoPProofReplayStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public boolean registerIfUnseen(String jwtId, Duration ttl) {
        // SET ... NX EX is a single atomic operation: it sets the key only if absent and returns
        // whether it did. A separate hasKey() + set() would let two concurrent replays of the
        // same proof both read "absent" and both proceed.
        return Boolean.TRUE.equals(
                redisTemplate.opsForValue().setIfAbsent(KEY_PREFIX + jwtId, "1", ttl));
    }
}
