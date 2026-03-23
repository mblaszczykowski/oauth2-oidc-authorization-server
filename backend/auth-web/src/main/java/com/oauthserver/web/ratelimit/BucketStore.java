package com.oauthserver.web.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;

public interface BucketStore {

  ConsumptionProbe tryConsume(String key, BucketConfiguration configuration);
}
