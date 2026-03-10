package com.oauthserver.persistence.redis;

import com.oauthserver.core.model.PushedAuthorizationRequest;
import com.oauthserver.core.port.PushedAuthorizationRequestStore;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * RFC 9126 pushed authorization requests as a Redis Hash — the same shape and reasoning as
 * {@link RedisAuthorizationSessionStoreAdapter}: flat fields, so HSET/HGETALL beats dragging
 * Jackson in for one small record.
 */
@Component
public class RedisPushedAuthorizationRequestStoreAdapter implements PushedAuthorizationRequestStore {

    private static final String KEY_PREFIX = RedisKeys.prefix("par");

    private final StringRedisTemplate redisTemplate;

    public RedisPushedAuthorizationRequestStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void save(PushedAuthorizationRequest request, Duration ttl) {
        String key = KEY_PREFIX + request.requestUri();
        Map<String, String> fields = new HashMap<>();
        fields.put("clientId", request.clientId());
        putIfNotNull(fields, "redirectUri", request.redirectUri());
        putIfNotNull(fields, "responseType", request.responseType());
        putIfNotNull(fields, "scope", request.scope());
        putIfNotNull(fields, "state", request.state());
        putIfNotNull(fields, "codeChallenge", request.codeChallenge());
        putIfNotNull(fields, "codeChallengeMethod", request.codeChallengeMethod());
        putIfNotNull(fields, "nonce", request.nonce());
        fields.put("expiresAt", request.expiresAt().toString());

        // HSET + EXPIRE in one transaction: as two round-trips, a connection failure between
        // them would leave a pushed request with no TTL at all — an immortal key holding a
        // replayable authorization request.
        redisTemplate.execute(new SessionCallback<Void>() {
            @Override
            @SuppressWarnings("unchecked")
            public <K, V> Void execute(RedisOperations<K, V> operations) {
                RedisOperations<String, String> ops = (RedisOperations<String, String>) operations;
                ops.multi();
                ops.opsForHash().putAll(key, fields);
                ops.expire(key, ttl);
                ops.exec();
                return null;
            }
        });
    }

    @Override
    public Optional<PushedAuthorizationRequest> consume(String requestUri) {
        String key = KEY_PREFIX + requestUri;

        // HGETALL + DEL inside MULTI/EXEC. Redis runs a transaction as a single unit, so two
        // concurrent /authorize calls presenting the same request_uri cannot both come back
        // with the hash — exactly one sees a non-empty result. RFC 9126 §4 requires that.
        List<Object> results = redisTemplate.execute(new SessionCallback<List<Object>>() {
            @Override
            @SuppressWarnings("unchecked")
            public <K, V> List<Object> execute(RedisOperations<K, V> operations) {
                RedisOperations<String, String> ops = (RedisOperations<String, String>) operations;
                ops.multi();
                ops.opsForHash().entries(key);
                ops.delete(key);
                return ops.exec();
            }
        });

        if (results == null || results.isEmpty() || !(results.get(0) instanceof Map<?, ?> hash) || hash.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(toDomain(requestUri, hash));
    }

    private static PushedAuthorizationRequest toDomain(String requestUri, Map<?, ?> hash) {
        return new PushedAuthorizationRequest(
                requestUri,
                value(hash, "clientId"),
                value(hash, "redirectUri"),
                value(hash, "responseType"),
                value(hash, "scope"),
                value(hash, "state"),
                value(hash, "codeChallenge"),
                value(hash, "codeChallengeMethod"),
                value(hash, "nonce"),
                Instant.parse(value(hash, "expiresAt")));
    }

    private static String value(Map<?, ?> hash, String field) {
        Object raw = hash.get(field);
        return raw == null ? null : raw.toString();
    }

    private static void putIfNotNull(Map<String, String> fields, String name, String value) {
        if (value != null) {
            fields.put(name, value);
        }
    }
}
