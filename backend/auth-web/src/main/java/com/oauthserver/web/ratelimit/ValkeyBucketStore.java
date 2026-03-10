package com.oauthserver.web.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicLong;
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

    private static final Logger log = LoggerFactory.getLogger(ValkeyBucketStore.class);

    // The fallback itself must not flood the logs: an extended outage would otherwise log once
    // per request on top of already degrading the rate limit. Log the first failure immediately,
    // then at most once per this interval for as long as the outage continues.
    private static final long LOG_INTERVAL_MILLIS = 60_000;

    private final ProxyManager<byte[]> proxyManager;
    private final BucketStore localFallback;
    private final AtomicLong nextFallbackLogAtMillis = new AtomicLong(0);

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
            // Fail-open, deliberately: a broken rate limiter is less dangerous than a broken
            // authorization server (see class javadoc). But it must not fail SILENTLY — a Valkey
            // outage otherwise weakens brute-force protection by roughly the replica count with
            // nothing to show for it in metrics or logs.
            logFallback(e);
            return localFallback.tryConsume(key, configuration);
        }
    }

    private void logFallback(RuntimeException cause) {
        long now = System.currentTimeMillis();
        long nextAllowed = nextFallbackLogAtMillis.get();
        if (now >= nextAllowed && nextFallbackLogAtMillis.compareAndSet(nextAllowed, now + LOG_INTERVAL_MILLIS)) {
            log.warn("Valkey rate-limit store unavailable, falling back to local in-memory buckets. "
                    + "Brute-force protection is degraded by roughly the replica count until this "
                    + "recovers. Further occurrences are suppressed for {} seconds.",
                    LOG_INTERVAL_MILLIS / 1000, cause);
        }
    }
}
