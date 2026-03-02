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
 * Wybór magazynu kubełków rate limitu.
 * <p>
 * Domyślnie rozproszony (Valkey), bo limit in-memory przy N replikach daje N-krotność
 * limitu — a to jest ochrona przed brute-force, więc różnica jest jakościowa. Tryb in-memory
 * zostaje jako świadomy wybór dla pojedynczej instancji i dla testów.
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
        // Fallback lokalny: awaria Valkey degraduje limit, ale NIE wywraca uwierzytelniania.
        return new ValkeyBucketStore(proxyManager, new InMemoryBucketStore());
    }
}
