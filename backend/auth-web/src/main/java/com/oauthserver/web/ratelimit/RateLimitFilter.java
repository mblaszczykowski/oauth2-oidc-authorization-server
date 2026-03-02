package com.oauthserver.web.ratelimit;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.oauthserver.web.security.BasicAuthCredentials;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.function.Function;

/**
 * Token-bucket per client_id/IP na /token i /authorize (plan.md §6.8). Świadomie in-memory
 * (Caffeine) — poprawne dla jednej instancji; przejście na Redis/Valkey-backed bucket4j
 * (dystrybucja między instancjami) to opisany, ale nie zaimplementowany, next step.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private record Rule(String pathPrefix, int capacity, Duration window, Function<HttpServletRequest, String> keyOf) {
    }

    private final List<Rule> rules = List.of(
            new Rule("/token", 30, Duration.ofMinutes(1), RateLimitFilter::clientOrIp),
            new Rule("/authorize", 60, Duration.ofMinutes(1), RateLimitFilter::clientIp));

    /**
     * Caffeine z wygasaniem, NIE goły ConcurrentHashMap — klucz "/token" pochodzi z parametru
     * {@code client_id}, który wołający w pełni kontroluje (nie jest jeszcze uwierzytelniony na
     * tym etapie). Bez wygasania atakujący spamujący losowym client_id przy każdym requeście
     * mógłby rosnąć tę mapę bez ograniczeń (OOM/DoS) — znalezione przy audycie bezpieczeństwa.
     */
    private final Cache<String, Bucket> buckets = Caffeine.newBuilder()
            .expireAfterAccess(Duration.ofMinutes(5))
            .maximumSize(100_000)
            .build();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        for (Rule rule : rules) {
            if (request.getRequestURI().startsWith(rule.pathPrefix())) {
                Bucket bucket = buckets.get(rule.pathPrefix() + ":" + rule.keyOf().apply(request),
                        key -> newBucket(rule.capacity(), rule.window()));
                if (!bucket.tryConsume(1)) {
                    response.setStatus(429);
                    response.setHeader("Retry-After", String.valueOf(rule.window().toSeconds()));
                    return;
                }
                break;
            }
        }
        chain.doFilter(request, response);
    }

    private static Bucket newBucket(int capacity, Duration window) {
        return Bucket.builder().addLimit(Bandwidth.builder().capacity(capacity).refillIntervally(capacity, window).build()).build();
    }

    private static String clientOrIp(HttpServletRequest request) {
        BasicAuthCredentials basicAuth = BasicAuthCredentials.parse(request.getHeader("Authorization"));
        if (basicAuth != null) {
            return "client:" + basicAuth.clientId();
        }
        String clientIdParam = request.getParameter("client_id");
        return clientIdParam != null ? "client:" + clientIdParam : "ip:" + clientIp(request);
    }

    /**
     * Wyłącznie {@code request.getRemoteAddr()} — CELOWO bez X-Forwarded-For. Ten nagłówek
     * ustawia klient requestu, więc bez wdrożenia za zaufanym reverse proxy (który by go
     * nadpisywał) każdy wołający mógłby sobie ustawić dowolną wartość, omijając rate limit
     * i jednocześnie napędzając wzrost cache'a kluczami-widmo (błąd znaleziony przy audycie —
     * poprzednia wersja ufała temu nagłówkowi bezwarunkowo). Wdrożenie za load balancerem
     * wymaga jawnej konfiguracji zaufanych proxy (np. Spring ForwardedHeaderFilter), nie
     * bezwarunkowego zaufania.
     */
    private static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
