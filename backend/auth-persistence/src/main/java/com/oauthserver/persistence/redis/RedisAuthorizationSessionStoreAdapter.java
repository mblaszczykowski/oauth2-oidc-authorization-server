package com.oauthserver.persistence.redis;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.util.Scopes;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Stan {@code /authorize -> /login -> /consent} jako Redis Hash (nie JSON blob) — pola są
 * płaskie, więc HSET/HGETALL jest naturalniejsze niż dociąganie Jacksona tylko dla tego
 * jednego, prostego rekordu (plan.md §3, klucz {@code authz_session:{id}}).
 */
@Component
public class RedisAuthorizationSessionStoreAdapter implements AuthorizationSessionStore {

    private static final String KEY_PREFIX = "authz_session:";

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
        fields.put("createdAt", session.createdAt().toString());
        fields.put("expiresAt", session.expiresAt().toString());

        redisTemplate.opsForHash().putAll(key, fields);
        redisTemplate.expire(key, ttl);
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
