package com.oauthserver.web.ratelimit;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;

import java.time.Duration;

/**
 * Caffeine, NIE goły ConcurrentHashMap: klucz kubełka dla /token pochodzi z parametru
 * {@code client_id}, który wołający w pełni kontroluje i który na tym etapie NIE jest
 * uwierzytelniony. Bez wygasania atakujący spamujący losowym client_id rósłby tę mapę
 * bez ograniczeń (OOM).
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
