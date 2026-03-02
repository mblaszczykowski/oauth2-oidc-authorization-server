package com.oauthserver.web.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.distributed.proxy.ProxyManager;

import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

/**
 * Kubełki współdzielone przez wszystkie instancje przez Valkey. Bez tego limit 30 żądań/min
 * przy trzech replikach oznacza w praktyce 90 żądań/min — dla ochrony przed brute-force to
 * różnica jakościowa, nie kosmetyczna.
 * <p>
 * Awaria Valkey NIE może wywrócić uwierzytelniania: przy błędzie degradujemy do limitu
 * lokalnego zamiast odrzucać ruch. Świadomy wybór — niedziałający rate limiter jest mniej
 * groźny niż niedziałający serwer autoryzacji, a lockout kont (w Valkey, ale z własną
 * ścieżką błędu) i tak pozostaje drugą warstwą.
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
