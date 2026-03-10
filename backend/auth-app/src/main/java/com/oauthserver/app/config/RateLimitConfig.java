package com.oauthserver.app.config;

import io.github.bucket4j.distributed.proxy.ClientSideConfig;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import io.github.bucket4j.redis.lettuce.cas.LettuceBasedProxyManager;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import com.oauthserver.web.ratelimit.BucketStore;
import com.oauthserver.web.ratelimit.InMemoryBucketStore;
import com.oauthserver.web.ratelimit.ValkeyBucketStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.data.redis.autoconfigure.DataRedisProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;

import java.time.Duration;

/**
 * Choice of rate-limit bucket store.
 * <p>
 * Distributed (Valkey) by default, because an in-memory limit across N replicas gives N times
 * the limit — and this is brute-force protection, so the difference is qualitative, not just
 * quantitative. In-memory mode remains available as a deliberate choice for a single instance
 * and for tests.
 */
@Configuration
public class RateLimitConfig {

    @Bean
    @ConditionalOnProperty(name = "oauth.rate-limit.distributed", havingValue = "false")
    public BucketStore inMemoryBucketStore() {
        return new InMemoryBucketStore();
    }

    /**
     * Builds its own {@link RedisClient} from Spring Boot's autoconfigured
     * {@link DataRedisProperties} — bucket4j's Lettuce integration
     * ({@link LettuceBasedProxyManager}) needs a raw Lettuce {@code RedisClient}, so it can't
     * just reuse the autoconfigured {@code RedisConnectionFactory} the rest of the app uses.
     * <p>
     * It used to build that {@code RedisClient} from bare {@code @Value("${spring.data.redis.host}")}
     * / {@code .port} lookups, which silently ignored {@code spring.data.redis.password},
     * {@code .username}, {@code .ssl} and {@code .database}. Setting a Valkey password for
     * defense-in-depth would then leave this one bean the only thing in the app still connecting
     * unauthenticated. Reading {@link DataRedisProperties} instead — the same properties object
     * the autoconfigured connection factory itself is built from — keeps this bean honest about
     * every credential the rest of the app already requires.
     */
    @Bean
    @ConditionalOnProperty(name = "oauth.rate-limit.distributed", havingValue = "true", matchIfMissing = true)
    public BucketStore valkeyBucketStore(DataRedisProperties redisProperties) {
        RedisURI.Builder uriBuilder = RedisURI.Builder.redis(redisProperties.getHost(), redisProperties.getPort())
                .withDatabase(redisProperties.getDatabase())
                .withSsl(redisProperties.getSsl().isEnabled());
        if (StringUtils.hasText(redisProperties.getPassword())) {
            if (StringUtils.hasText(redisProperties.getUsername())) {
                uriBuilder.withAuthentication(redisProperties.getUsername(), redisProperties.getPassword().toCharArray());
            } else {
                uriBuilder.withPassword(redisProperties.getPassword().toCharArray());
            }
        }
        RedisClient client = RedisClient.create(uriBuilder.build());
        ProxyManager<byte[]> proxyManager = LettuceBasedProxyManager.builderFor(client)
                .withClientSideConfig(ClientSideConfig.getDefault()
                        .withExpirationAfterWriteStrategy(
                                io.github.bucket4j.distributed.ExpirationAfterWriteStrategy
                                        .basedOnTimeForRefillingBucketUpToMax(Duration.ofMinutes(5))))
                .build();
        // Local fallback: a Valkey outage degrades the limit, but does NOT take down authentication.
        return new ValkeyBucketStore(proxyManager, new InMemoryBucketStore());
    }
}
