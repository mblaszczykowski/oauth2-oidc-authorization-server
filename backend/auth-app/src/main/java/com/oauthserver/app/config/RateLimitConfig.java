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
import org.springframework.context.annotation.Bean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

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

    @Bean
    @ConditionalOnProperty(name = "oauth.rate-limit.distributed", havingValue = "true", matchIfMissing = true)
    public BucketStore valkeyBucketStore(@Value("${spring.data.redis.host}") String host,
                                          @Value("${spring.data.redis.port}") int port) {
        RedisClient client = RedisClient.create(RedisURI.builder().withHost(host).withPort(port).build());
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
