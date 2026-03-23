package com.oauthserver.persistence.redis;

import com.oauthserver.core.port.LoginAttemptStore;
import java.time.Duration;
import java.util.List;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

@Component
public class RedisLoginAttemptStoreAdapter implements LoginAttemptStore {

  private static final String KEY_PREFIX = RedisKeys.prefix("login_attempts");
  private static final int MAX_ATTEMPTS = 5;
  private static final Duration LOCKOUT_WINDOW = Duration.ofMinutes(15);

  private final StringRedisTemplate redisTemplate;

  public RedisLoginAttemptStoreAdapter(StringRedisTemplate redisTemplate) {
    this.redisTemplate = redisTemplate;
  }

  private static final RedisScript<Long> INCREMENT_WITH_TTL =
      RedisScript.of(
          """
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
            return count""",
          Long.class);

  @Override
  public void recordFailure(String username) {
    redisTemplate.execute(
        INCREMENT_WITH_TTL,
        List.of(KEY_PREFIX + username),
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
