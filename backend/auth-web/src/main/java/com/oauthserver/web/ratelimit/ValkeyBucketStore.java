package com.oauthserver.web.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.distributed.proxy.ProxyManager;

import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

/**
 * Buckets shared by every instance via Valkey. Without this, a limit of 30 requests/min across
 * three replicas is effectively 90 requests/min — for brute-force protection that's a
 * qualitative difference, not a cosmetic one.
 * <p>
 * A Valkey outage MUST NOT take down authentication: on error we degrade to the local limit
 * instead of rejecting traffic. A deliberate choice — a broken rate limiter is less dangerous
 * than a broken authorization server, and account lockout (in Valkey, but with its own error
 * path) remains a second layer regardless.
 */
public final class ValkeyBucketStore implements BucketStore {

    private final ProxyManager<byte[]> proxyManager;
    private final BucketStore localFallback;

    public ValkeyBucketStore(ProxyManager<byte[]> proxyManager, BucketStore localFallback) {
        this.proxyManager = proxyManager;
        this.localFallback = localFallback;
    }

    @Override
    public ConsumptionProbe tryConsume(String key, BucketConfiguration configuration) {
        Supplier<BucketConfiguration> config = () -> configuration;
        try {
            return proxyManager.builder()
                    .build(key.getBytes(StandardCharsets.UTF_8), config)
                    .tryConsumeAndReturnRemaining(1);
        } catch (RuntimeException e) {
            return localFallback.tryConsume(key, configuration);
        }
    }
}
