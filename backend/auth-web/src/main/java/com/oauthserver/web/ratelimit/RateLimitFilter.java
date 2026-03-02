package com.oauthserver.web.ratelimit;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.oauthserver.web.security.ClientCredentials;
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

/**
 * Token-bucket per client_id/IP na /token i /authorize (ochrona przed brute-force). Świadomie in-memory
 * (Caffeine) — poprawne dla jednej instancji; przejście na Redis/Valkey-backed bucket4j
 * (dystrybucja między instancjami) to opisany, ale nie zaimplementowany, next step.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private record Rule(String path, int capacity, Duration window) {
    }

    private static final List<Rule> RULES = List.of(
            new Rule("/token", 30, Duration.ofMinutes(1)),
            new Rule("/token/introspect", 60, Duration.ofMinutes(1)),
            new Rule("/token/revoke", 60, Duration.ofMinutes(1)),
            new Rule("/authorize", 60, Duration.ofMinutes(1)),
            // /login nie było limitowane wcale: lockout jest per-username, więc jedno hasło
            // rozsiewane po tysiącach loginów przechodziło bez żadnego dławienia, a każda próba
            // zakładała klucz w Valkey dla dowolnego ciągu znaków.
            new Rule("/login", 20, Duration.ofMinutes(1)));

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
        // Dopasowanie DOKŁADNE, nie prefiksowe: wcześniej /token/introspect i /token/revoke
        // wpadały do kubełka /token i dzieliły z nim budżet (a /tokenfoo też pasowało).
        Rule rule = RULES.stream()
                .filter(r -> r.path().equals(request.getRequestURI()))
                .findFirst()
                .orElse(null);
        if (rule == null) {
            chain.doFilter(request, response);
            return;
        }

        // Oba wymiary, nie "albo-albo": client_id jest w tym momencie NIEUWIERZYTELNIONY i w
        // pełni kontrolowany przez wołającego, więc losowy client_id per request dawał świeży
        // kubełek za każdym razem — limit na /token był w praktyce nieograniczony. Kubełek per
        // IP jest zawsze pobierany; kubełek per client tylko dodatkowo zawęża.
        if (!consume(rule, "ip:" + clientIp(request))) {
            tooManyRequests(response, rule);
            return;
        }
        String clientId = clientIdOf(request);
        if (clientId != null && !consume(rule, "client:" + clientId)) {
            tooManyRequests(response, rule);
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean consume(Rule rule, String key) {
        Bucket bucket = buckets.get(rule.path() + ":" + key, ignored -> newBucket(rule.capacity(), rule.window()));
        return bucket.tryConsume(1);
    }

    private static void tooManyRequests(HttpServletResponse response, Rule rule) throws IOException {
        response.setStatus(429);
        response.setHeader("Retry-After", String.valueOf(rule.window().toSeconds()));
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("""
                {"error":"temporarily_unavailable","error_description":"Przekroczono limit żądań"}""");
    }

    private static Bucket newBucket(int capacity, Duration window) {
        return Bucket.builder().addLimit(Bandwidth.builder().capacity(capacity).refillIntervally(capacity, window).build()).build();
    }

    private static String clientIdOf(HttpServletRequest request) {
        ClientCredentials basic = ClientCredentials.parseBasic(request.getHeader("Authorization"));
        return basic != null ? basic.clientId() : request.getParameter("client_id");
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
