package com.oauthserver.persistence.redis;

import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.model.DevicePollDecision;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.util.Scopes;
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
import java.util.UUID;
import java.util.function.Consumer;

/**
 * RFC 8628 device authorizations as a Redis Hash — same shape and reasoning as
 * {@link RedisAuthorizationSessionStoreAdapter}: flat fields, so HSET/HGETALL beats dragging
 * Jackson in for one small record.
 * <p>
 * Three keys per authorization, and each one exists for a reason:
 * <ul>
 *   <li>{@code device_auth:{hash}} — the record itself, keyed by the device code's SHA-256, so
 *       the polling client's secret is never a key name in a store an operator can list;</li>
 *   <li>{@code device_user_code:{code}} — the index the verification page resolves. The user
 *       types the short code, and only the device knows the long one;</li>
 *   <li>{@code device_poll:{hash}} — the poll gate, described on {@link #registerPoll}.</li>
 * </ul>
 */
@Component
public class RedisDeviceAuthorizationStoreAdapter implements DeviceAuthorizationStore {

    private static final String KEY_PREFIX = RedisKeys.prefix("device_auth");
    private static final String USER_CODE_PREFIX = RedisKeys.prefix("device_user_code");
    private static final String POLL_GATE_PREFIX = RedisKeys.prefix("device_poll");

    /** RFC 8628 §3.5: "the interval MUST be increased by 5 seconds for this interaction". */
    private static final long SLOW_DOWN_INCREMENT_SECONDS = 5;

    private final StringRedisTemplate redisTemplate;

    public RedisDeviceAuthorizationStoreAdapter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public boolean create(DeviceAuthorization authorization, Duration ttl) {
        String userCodeKey = USER_CODE_PREFIX + authorization.userCode();

        // SET NX is the whole collision check: it succeeds for exactly one caller, so two
        // concurrent /device_authorization calls that happened to draw the same user code
        // cannot both end up resolvable from the verification page. A GET-then-SET here would
        // have a window in which they both saw "free".
        Boolean claimed = redisTemplate.opsForValue()
                .setIfAbsent(userCodeKey, authorization.deviceCodeHash(), ttl);
        if (!Boolean.TRUE.equals(claimed)
                && !authorization.deviceCodeHash().equals(redisTemplate.opsForValue().get(userCodeKey))) {
            return false;
        }

        writeHash(authorization, ttl, userCodeKey);
        return true;
    }

    @Override
    public void update(DeviceAuthorization authorization, Duration ttl) {
        writeHash(authorization, ttl, USER_CODE_PREFIX + authorization.userCode());
    }

    private void writeHash(DeviceAuthorization authorization, Duration ttl, String userCodeKey) {
        String key = KEY_PREFIX + authorization.deviceCodeHash();
        Map<String, String> fields = new HashMap<>();
        fields.put("userCode", authorization.userCode());
        fields.put("clientId", authorization.clientId());
        fields.put("requestedScope", Scopes.serialize(authorization.requestedScope()));
        fields.put("status", authorization.status().name());
        putIfNotNull(fields, "userId", authorization.userId() != null ? authorization.userId().toString() : null);
        putIfNotNull(fields, "authenticatedAt",
                authorization.authenticatedAt() != null ? authorization.authenticatedAt().toString() : null);
        putIfNotNull(fields, "verificationHandle", authorization.verificationHandle());
        fields.put("intervalSeconds", String.valueOf(authorization.interval().toSeconds()));
        putIfNotNull(fields, "lastPolledAt",
                authorization.lastPolledAt() != null ? authorization.lastPolledAt().toString() : null);
        fields.put("createdAt", authorization.createdAt().toString());
        fields.put("expiresAt", authorization.expiresAt().toString());

        Duration effectiveTtl = atLeastOneSecond(ttl);

        // DELETE + HSET + EXPIRE (and the index's EXPIRE) in one Redis transaction, for the two
        // reasons spelled out on RedisAuthorizationSessionStoreAdapter.save: putAll on its own
        // MERGES, so a field going back to null would keep its old value despite the "save this
        // state" semantics — a denial that left a stale verificationHandle behind would be an
        // approve button that still worked. And putAll + expire as two round-trips leaves the
        // key with NO TTL if the connection dies between them, i.e. a device code that never
        // expires and a user code that is never freed.
        redisTemplate.execute(new SessionCallback<Void>() {
            @Override
            @SuppressWarnings("unchecked")
            public <K, V> Void execute(RedisOperations<K, V> operations) {
                RedisOperations<String, String> ops = (RedisOperations<String, String>) operations;
                ops.multi();
                ops.delete(key);
                ops.opsForHash().putAll(key, fields);
                ops.expire(key, effectiveTtl);
                ops.expire(userCodeKey, effectiveTtl);
                ops.exec();
                return null;
            }
        });
    }

    @Override
    public Optional<DeviceAuthorization> findByDeviceCodeHash(String deviceCodeHash) {
        Map<Object, Object> raw = redisTemplate.opsForHash().entries(KEY_PREFIX + deviceCodeHash);
        return toDomain(deviceCodeHash, raw);
    }

    @Override
    public Optional<DeviceAuthorization> findByUserCode(String userCode) {
        String deviceCodeHash = redisTemplate.opsForValue().get(USER_CODE_PREFIX + userCode);
        return deviceCodeHash == null ? Optional.empty() : findByDeviceCodeHash(deviceCodeHash);
    }

    @Override
    public Optional<DeviceAuthorization> consume(String deviceCodeHash) {
        String key = KEY_PREFIX + deviceCodeHash;

        // HGETALL + DEL inside MULTI/EXEC — verbatim the RFC 9126 pattern from
        // RedisPushedAuthorizationRequestStoreAdapter.consume. Redis runs a transaction as a
        // single unit, so two polls racing on the same approved device code cannot both come
        // back with the hash: exactly one sees a non-empty result and mints tokens, the other
        // gets nothing and is answered invalid_grant.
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

        if (results == null || results.isEmpty() || !(results.get(0) instanceof Map<?, ?> hash)) {
            return Optional.empty();
        }
        // The user-code index is left to its own TTL rather than deleted here: it now points at
        // a hash that no longer exists, so findByUserCode already answers "unknown code", and
        // deleting it would cost a round-trip plus a second HGETALL just to learn the code.
        return toDomain(deviceCodeHash, hash);
    }

    @Override
    public DevicePollDecision registerPoll(DeviceAuthorization authorization, Instant now) {
        String key = KEY_PREFIX + authorization.deviceCodeHash();
        String gateKey = POLL_GATE_PREFIX + authorization.deviceCodeHash();
        Duration interval = authorization.interval();
        Duration remainingTtl = atLeastOneSecond(Duration.between(now, authorization.expiresAt()));

        // The gate is a single SET NX PX whose TTL *is* the interval: while it exists, the
        // previous poll is still inside its window. One command, so two simultaneous polls
        // cannot both be let through the way a read-compare-write on lastPolledAt would.
        // lastPolledAt itself is still written below — it is the readable record of the same
        // fact (HGETALL shows it, the gate key does not), but the gate is what enforces it.
        Boolean acquired = redisTemplate.opsForValue().setIfAbsent(gateKey, now.toString(), interval);
        if (Boolean.TRUE.equals(acquired)) {
            transact(ops -> {
                ops.opsForHash().put(key, "lastPolledAt", now.toString());
                ops.expire(key, remainingTtl);
            });
            return new DevicePollDecision(false, interval);
        }

        // Too fast. The EXPIRE is not decoration: HINCRBY on a missing key CREATES it, so
        // without it a device code that expired a moment ago would be resurrected as an
        // immortal one-field hash by the very poll that should have been told it was gone.
        List<Object> results = transact(ops -> {
            ops.opsForHash().increment(key, "intervalSeconds", SLOW_DOWN_INCREMENT_SECONDS);
            ops.expire(key, remainingTtl);
        });
        long increased = (results != null && !results.isEmpty() && results.get(0) instanceof Number bumped)
                ? bumped.longValue()
                : interval.toSeconds() + SLOW_DOWN_INCREMENT_SECONDS;
        return new DevicePollDecision(true, Duration.ofSeconds(increased));
    }

    /** MULTI/EXEC around a couple of commands that must not be able to land apart. */
    private List<Object> transact(Consumer<RedisOperations<String, String>> commands) {
        return redisTemplate.execute(new SessionCallback<List<Object>>() {
            @Override
            @SuppressWarnings("unchecked")
            public <K, V> List<Object> execute(RedisOperations<K, V> operations) {
                RedisOperations<String, String> ops = (RedisOperations<String, String>) operations;
                ops.multi();
                commands.accept(ops);
                return ops.exec();
            }
        });
    }

    private static Optional<DeviceAuthorization> toDomain(String deviceCodeHash, Map<?, ?> hash) {
        // clientId, not isEmpty(): registerPoll's HINCRBY can leave behind a hash holding
        // nothing but intervalSeconds if the record expired between the read and the bump.
        // Treating that skeleton as a real authorization would hand tokens to a device whose
        // code had already died.
        String clientId = value(hash, "clientId");
        if (clientId == null) {
            return Optional.empty();
        }
        String userId = value(hash, "userId");
        String authenticatedAt = value(hash, "authenticatedAt");
        String lastPolledAt = value(hash, "lastPolledAt");
        return Optional.of(new DeviceAuthorization(
                deviceCodeHash,
                value(hash, "userCode"),
                clientId,
                Scopes.parse(value(hash, "requestedScope")),
                DeviceAuthorizationStatus.valueOf(value(hash, "status")),
                userId != null ? UUID.fromString(userId) : null,
                authenticatedAt != null ? Instant.parse(authenticatedAt) : null,
                value(hash, "verificationHandle"),
                Duration.ofSeconds(Long.parseLong(value(hash, "intervalSeconds"))),
                lastPolledAt != null ? Instant.parse(lastPolledAt) : null,
                Instant.parse(value(hash, "createdAt")),
                Instant.parse(value(hash, "expiresAt"))));
    }

    /** Valkey rejects a non-positive EXPIRE by deleting the key outright — which for an
     *  already-expiring record is the right outcome, but it must not happen a whole second
     *  early just because {@code Duration.between} rounded down to zero. */
    private static Duration atLeastOneSecond(Duration ttl) {
        return ttl.toMillis() < 1000 ? Duration.ofSeconds(1) : ttl;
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
