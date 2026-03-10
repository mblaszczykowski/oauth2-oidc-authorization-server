package com.oauthserver.persistence.redis;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.util.Scopes;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * {@code /authorize -> /login -> /consent} state stored as a Redis Hash (not a JSON blob) —
 * the fields are flat, so HSET/HGETALL is more natural than pulling in Jackson for just this
 * one simple record.
 */
@Component
public class RedisAuthorizationSessionStoreAdapter implements AuthorizationSessionStore {

    private static final String KEY_PREFIX = RedisKeys.prefix("authz_session");

    private final StringRedisTemplate redisTemplate;

    public RedisAuthorizationSessionStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void save(AuthorizationSession session, Duration ttl) {
        String key = KEY_PREFIX + session.id();
        Map<String, String> fields = new HashMap<>();
        fields.put("clientId", session.clientId());
        fields.put("redirectUri", session.redirectUri());
        fields.put("requestedScope", Scopes.serialize(session.requestedScope()));
        putIfNotNull(fields, "state", session.state());
        fields.put("codeChallenge", session.codeChallenge());
        fields.put("codeChallengeMethod", session.codeChallengeMethod().name());
        putIfNotNull(fields, "nonce", session.nonce());
        putIfNotNull(fields, "userId", session.userId() != null ? session.userId().toString() : null);
        putIfNotNull(fields, "authenticatedAt",
                session.authenticatedAt() != null ? session.authenticatedAt().toString() : null);
        fields.put("createdAt", session.createdAt().toString());
        fields.put("expiresAt", session.expiresAt().toString());

        // DELETE + HSET + EXPIRE in one Redis transaction. putAll on its own MERGES, so a
        // field transitioning from a value to null kept its old value despite the "save this
        // state" semantics; and putAll + expire as two round-trips left the key with NO TTL
        // if the connection died between them — i.e. an immortal session.
        redisTemplate.executePipelined(new SessionCallback<Object>() {
            @Override
            @SuppressWarnings("unchecked")
            public <K, V> Object execute(RedisOperations<K, V> operations) {
                RedisOperations<String, String> ops = (RedisOperations<String, String>) operations;
                ops.multi();
                ops.delete(key);
                ops.opsForHash().putAll(key, fields);
                ops.expire(key, ttl);
                ops.exec();
                return null;
            }
        });
    }

    @Override
    @SuppressWarnings("unchecked")
    public Optional<AuthorizationSession> findById(String id) {
        Map<Object, Object> raw = redisTemplate.opsForHash().entries(KEY_PREFIX + id);
        if (raw.isEmpty()) {
            return Optional.empty();
        }
        Map<String, String> fields = (Map<String, String>) (Map<?, ?>) raw;
        String userId = fields.get("userId");
        String authenticatedAt = fields.get("authenticatedAt");
        return Optional.of(new AuthorizationSession(
                id,
                fields.get("clientId"),
                fields.get("redirectUri"),
                Scopes.parse(fields.get("requestedScope")),
                fields.get("state"),
                fields.get("codeChallenge"),
                CodeChallengeMethod.valueOf(fields.get("codeChallengeMethod")),
                fields.get("nonce"),
                userId != null ? UUID.fromString(userId) : null,
                authenticatedAt != null ? Instant.parse(authenticatedAt) : null,
                Instant.parse(fields.get("createdAt")),
                Instant.parse(fields.get("expiresAt"))));
    }

    @Override
    public void deleteById(String id) {
        redisTemplate.delete(KEY_PREFIX + id);
    }

    private static void putIfNotNull(Map<String, String> map, String key, String value) {
        if (value != null) {
            map.put(key, value);
        }
    }
}
