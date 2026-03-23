package com.oauthserver.app.config;

import com.oauthserver.web.ratelimit.BucketStore;
import com.oauthserver.web.ratelimit.InMemoryBucketStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Rate-limit bucket storage — in-memory (Caffeine), scoped to this single instance. */
@Configuration
public class RateLimitConfig {

    @Bean
    public BucketStore bucketStore() {
        return new InMemoryBucketStore();
    }
}
