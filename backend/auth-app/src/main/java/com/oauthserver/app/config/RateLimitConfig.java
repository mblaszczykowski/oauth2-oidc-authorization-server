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
import org.springframework.boot.data.redis.autoconfigure.DataRedisConnectionDetails;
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
     * Builds its own {@link RedisClient} — bucket4j's Lettuce integration
     * ({@link LettuceBasedProxyManager}) needs a raw Lettuce {@code RedisClient}, so it cannot
     * reuse the autoconfigured {@code RedisConnectionFactory} the rest of the app shares.
     * <p>
     * The connection parameters come from {@link DataRedisConnectionDetails}, NOT from the
     * {@code spring.data.redis.*} properties. Two reasons, and the second is the one that bites:
     * <ul>
     *   <li>reading the properties by hand silently ignored {@code password}, {@code username},
     *       {@code ssl} and {@code database}, so setting a Valkey password for defence in depth
     *       would have left this the only bean in the app still connecting unauthenticated;</li>
     *   <li>connection details are the abstraction Spring Boot resolves connections through, and
     *       anything that supplies them WITHOUT setting properties — a Testcontainers
     *       {@code @ServiceConnection}, a cloud binding — is invisible to a properties lookup.
     *       This bean would then quietly point at {@code localhost:6379} while every other
     *       component talked to the real server.</li>
     * </ul>
     */
    @Bean
    @ConditionalOnProperty(name = "oauth.rate-limit.distributed", havingValue = "true", matchIfMissing = true)
    public BucketStore valkeyBucketStore(DataRedisConnectionDetails connectionDetails) {
        DataRedisConnectionDetails.Standalone standalone = connectionDetails.getStandalone();
        RedisURI.Builder uriBuilder = RedisURI.Builder.redis(standalone.getHost(), standalone.getPort())
                .withDatabase(standalone.getDatabase())
                .withSsl(connectionDetails.getSslBundle() != null);
        if (StringUtils.hasText(connectionDetails.getPassword())) {
            if (StringUtils.hasText(connectionDetails.getUsername())) {
                uriBuilder.withAuthentication(connectionDetails.getUsername(),
                        connectionDetails.getPassword().toCharArray());
            } else {
                uriBuilder.withPassword(connectionDetails.getPassword().toCharArray());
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
