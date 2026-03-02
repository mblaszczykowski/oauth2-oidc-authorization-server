package com.oauthserver.web.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;

/**
 * Skąd biorą się kubełki tokenów. Dwie implementacje: in-memory (jedna instancja) i
 * oparta o Valkey (wiele instancji).
 * <p>
 * Seam istnieje, bo limit in-memory przy N replikach daje N-krotność limitu — co dla
 * ochrony przed brute-force jest różnicą jakościową, nie kosmetyczną.
 */
public interface BucketStore {

    ConsumptionProbe tryConsume(String key, BucketConfiguration configuration);
}
