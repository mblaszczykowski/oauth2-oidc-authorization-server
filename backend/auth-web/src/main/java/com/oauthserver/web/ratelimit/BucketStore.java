package com.oauthserver.web.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;

/**
 * Where token buckets come from. Two implementations: in-memory (single instance) and
 * Valkey-backed (multiple instances).
 * <p>
 * This seam exists because an in-memory limit across N replicas gives N times the limit —
 * which for brute-force protection is a qualitative difference, not a cosmetic one.
 */
public interface BucketStore {

    ConsumptionProbe tryConsume(String key, BucketConfiguration configuration);
}
