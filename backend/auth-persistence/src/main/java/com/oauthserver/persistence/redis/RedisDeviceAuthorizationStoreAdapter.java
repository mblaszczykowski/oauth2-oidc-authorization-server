package com.oauthserver.persistence.redis;

import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.model.DevicePollDecision;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.util.Scopes;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

@Component
public class RedisDeviceAuthorizationStoreAdapter implements DeviceAuthorizationStore {

  private static final String KEY_PREFIX = RedisKeys.prefix("device_auth");
  private static final String USER_CODE_PREFIX = RedisKeys.prefix("device_user_code");
  private static final String POLL_GATE_PREFIX = RedisKeys.prefix("device_poll");

  private static final long SLOW_DOWN_INCREMENT_SECONDS = 5;

  private final StringRedisTemplate redisTemplate;

  public RedisDeviceAuthorizationStoreAdapter(StringRedisTemplate redisTemplate) {
    this.redisTemplate = redisTemplate;
  }

  @Override
  public boolean create(DeviceAuthorization authorization, Duration ttl) {
    String userCodeKey = USER_CODE_PREFIX + authorization.userCode();

    Boolean claimed =
        redisTemplate.opsForValue().setIfAbsent(userCodeKey, authorization.deviceCodeHash(), ttl);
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
    putIfNotNull(
        fields,
        "userId",
        authorization.userId() != null ? authorization.userId().toString() : null);
    putIfNotNull(
        fields,
        "authenticatedAt",
        authorization.authenticatedAt() != null
            ? authorization.authenticatedAt().toString()
            : null);
    putIfNotNull(fields, "verificationHandle", authorization.verificationHandle());
    fields.put("intervalSeconds", String.valueOf(authorization.interval().toSeconds()));
    putIfNotNull(
        fields,
        "lastPolledAt",
        authorization.lastPolledAt() != null ? authorization.lastPolledAt().toString() : null);
    fields.put("createdAt", authorization.createdAt().toString());
    fields.put("expiresAt", authorization.expiresAt().toString());

    Duration effectiveTtl = atLeastOneSecond(ttl);

    redisTemplate.execute(
        new SessionCallback<Void>() {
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

    List<Object> results =
        redisTemplate.execute(
            new SessionCallback<List<Object>>() {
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

    return toDomain(deviceCodeHash, hash);
  }

  @Override
  public DevicePollDecision registerPoll(DeviceAuthorization authorization, Instant now) {
    String key = KEY_PREFIX + authorization.deviceCodeHash();
    String gateKey = POLL_GATE_PREFIX + authorization.deviceCodeHash();
    Duration interval = authorization.interval();
    Duration remainingTtl = atLeastOneSecond(Duration.between(now, authorization.expiresAt()));

    Boolean acquired = redisTemplate.opsForValue().setIfAbsent(gateKey, now.toString(), interval);
    if (Boolean.TRUE.equals(acquired)) {
      transact(
          ops -> {
            ops.opsForHash().put(key, "lastPolledAt", now.toString());
            ops.expire(key, remainingTtl);
          });
      return new DevicePollDecision(false, interval);
    }

    List<Object> results =
        transact(
            ops -> {
              ops.opsForHash().increment(key, "intervalSeconds", SLOW_DOWN_INCREMENT_SECONDS);
              ops.expire(key, remainingTtl);
            });
    long increased =
        (results != null && !results.isEmpty() && results.get(0) instanceof Number bumped)
            ? bumped.longValue()
            : interval.toSeconds() + SLOW_DOWN_INCREMENT_SECONDS;
    return new DevicePollDecision(true, Duration.ofSeconds(increased));
  }

  private List<Object> transact(Consumer<RedisOperations<String, String>> commands) {
    return redisTemplate.execute(
        new SessionCallback<List<Object>>() {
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

    String clientId = value(hash, "clientId");
    if (clientId == null) {
      return Optional.empty();
    }
    String userId = value(hash, "userId");
    String authenticatedAt = value(hash, "authenticatedAt");
    String lastPolledAt = value(hash, "lastPolledAt");
    return Optional.of(
        new DeviceAuthorization(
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
