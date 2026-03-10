package com.oauthserver.web.ratelimit;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;

import java.time.Duration;

/**
 * Caffeine, NOT a bare ConcurrentHashMap: the bucket key for /token comes from the
 * {@code client_id} parameter, which the caller fully controls and which at this point is
 * NOT authenticated. Without expiry, an attacker spamming random client_id values would grow
 * this map without bound (OOM).
 */
public final class InMemoryBucketStore implements BucketStore {

    private final Cache<String, Bucket> buckets = Caffeine.newBuilder()
            .expireAfterAccess(Duration.ofMinutes(5))
            .maximumSize(100_000)
            .build();

    @Override
    public ConsumptionProbe tryConsume(String key, BucketConfiguration configuration) {
        Bucket bucket = buckets.get(key, ignored -> Bucket.builder()
                .addLimit(configuration.getBandwidths()[0])
                .build());
        return bucket.tryConsumeAndReturnRemaining(1);
    }
}
