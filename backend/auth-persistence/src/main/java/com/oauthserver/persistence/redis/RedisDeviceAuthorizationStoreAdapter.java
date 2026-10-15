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
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

@Component
public class RedisDeviceAuthorizationStoreAdapter implements DeviceAuthorizationStore {

  private static final String KEY_PREFIX = RedisKeys.prefix("device_auth");
  private static final String USER_CODE_PREFIX = RedisKeys.prefix("device_user_code");
  private static final String POLL_GATE_PREFIX = RedisKeys.prefix("device_poll");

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
    DeviceAuthorization previous =
        findByDeviceCodeHash(authorization.deviceCodeHash())
            .orElseThrow(
                () -> new IllegalStateException("Device authorization is no longer pending"));
    if (!compareAndSet(previous, authorization, ttl)) {
      throw new IllegalStateException("Device authorization has changed");
    }
  }

  private static final RedisScript<Long> COMPARE_AND_SET =
      RedisScript.of(
          """
      if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
      if redis.call('HGET', KEYS[1], 'status') ~= 'PENDING' then return 0 end
      if (redis.call('HGET', KEYS[1], 'userId') or '') ~= ARGV[1] then return 0 end
      if (redis.call('HGET', KEYS[1], 'verificationHandle') or '') ~= ARGV[2] then return 0 end
      redis.call('HSET', KEYS[1], 'status', ARGV[3])
      local names = {'userId', 'authenticatedAt', 'verificationHandle'}
      for i, name in ipairs(names) do
        if ARGV[3+i] == '' then redis.call('HDEL', KEYS[1], name)
        else redis.call('HSET', KEYS[1], name, ARGV[3+i]) end
      end
      redis.call('PEXPIRE', KEYS[1], ARGV[7])
      redis.call('PEXPIRE', KEYS[2], ARGV[7])
      return 1
      """,
          Long.class);

  @Override
  public boolean compareAndSet(
      DeviceAuthorization expected, DeviceAuthorization updated, Duration ttl) {
    if (!expected.deviceCodeHash().equals(updated.deviceCodeHash())
        || expected.status() != DeviceAuthorizationStatus.PENDING
        || ttl.isZero()
        || ttl.isNegative()) return false;
    Long changed =
        redisTemplate.execute(
            COMPARE_AND_SET,
            List.of(KEY_PREFIX + expected.deviceCodeHash(), USER_CODE_PREFIX + expected.userCode()),
            stringOrEmpty(expected.userId()),
            stringOrEmpty(expected.verificationHandle()),
            updated.status().name(),
            stringOrEmpty(updated.userId()),
            stringOrEmpty(updated.authenticatedAt()),
            stringOrEmpty(updated.verificationHandle()),
            Long.toString(Math.max(1, ttl.toMillis())));
    return Long.valueOf(1).equals(changed);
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

  @SuppressWarnings("rawtypes")
  private static final RedisScript<List> REGISTER_POLL =
      RedisScript.of(
          """
      if redis.call('EXISTS', KEYS[1]) == 0 then return {1, 1} end
      if redis.call('HGET', KEYS[1], 'status') ~= 'PENDING' then return {1, 1} end
      local interval = tonumber(redis.call('HGET', KEYS[1], 'intervalSeconds'))
      local now = tonumber(ARGV[1])
      local nextPoll = tonumber(redis.call('GET', KEYS[2]) or '0')
      local tooSoon = 0
      if now < nextPoll then
        interval = redis.call('HINCRBY', KEYS[1], 'intervalSeconds', 5)
        tooSoon = 1
      end
      redis.call('PSETEX', KEYS[2], ARGV[3], tostring(now + interval * 1000))
      redis.call('HSET', KEYS[1], 'lastPolledAt', ARGV[2])
      return {tooSoon, interval}
      """,
          List.class);

  @Override
  public DevicePollDecision registerPoll(DeviceAuthorization authorization, Instant now) {
    Duration remaining = Duration.between(now, authorization.expiresAt());
    if (!remaining.isPositive()) return new DevicePollDecision(true, authorization.interval());
    List<?> result =
        redisTemplate.execute(
            REGISTER_POLL,
            List.of(
                KEY_PREFIX + authorization.deviceCodeHash(),
                POLL_GATE_PREFIX + authorization.deviceCodeHash()),
            Long.toString(now.toEpochMilli()),
            now.toString(),
            Long.toString(Math.max(1, remaining.toMillis())));
    if (result == null || result.size() < 2)
      throw new IllegalStateException("Device polling state unavailable");
    return new DevicePollDecision(
        ((Number) result.get(0)).longValue() != 0,
        Duration.ofSeconds(((Number) result.get(1)).longValue()));
  }

  private static String stringOrEmpty(Object value) {
    return value == null ? "" : value.toString();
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
