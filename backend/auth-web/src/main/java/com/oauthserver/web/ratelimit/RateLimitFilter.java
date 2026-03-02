package com.oauthserver.web.ratelimit;

import com.oauthserver.web.security.ClientCredentials;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.List;

/** Token-bucket na endpointach uwierzytelniających (ochrona przed brute-force). */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private record Rule(String path, int capacity, Duration window) {

        BucketConfiguration configuration() {
            return BucketConfiguration.builder()
                    .addLimit(Bandwidth.builder().capacity(capacity).refillIntervally(capacity, window).build())
                    .build();
        }
    }

    // Dopasowanie DOKŁADNE, nie prefiksowe: przy startsWith("/token") endpointy
    // /token/introspect i /token/revoke wpadały do kubełka /token i dzieliły z nim budżet
    // (a /tokenfoo też pasowało).
    private static final List<Rule> RULES = List.of(
            new Rule("/token", 30, Duration.ofMinutes(1)),
            new Rule("/token/introspect", 60, Duration.ofMinutes(1)),
            new Rule("/token/revoke", 60, Duration.ofMinutes(1)),
            new Rule("/authorize", 60, Duration.ofMinutes(1)),
            // /login nie było limitowane wcale: lockout jest per-username, więc jedno hasło
            // rozsiewane po tysiącach loginów przechodziło bez żadnego dławienia.
            new Rule("/login", 20, Duration.ofMinutes(1)));

    private final BucketStore bucketStore;

    public RateLimitFilter(BucketStore bucketStore) {
        this.bucketStore = bucketStore;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Rule rule = RULES.stream()
                .filter(r -> r.path().equals(request.getRequestURI()))
                .findFirst()
                .orElse(null);
        if (rule == null) {
            chain.doFilter(request, response);
            return;
        }

        // Oba wymiary, nie "albo-albo": client_id jest w tym momencie NIEUWIERZYTELNIONY
        // i w pełni kontrolowany przez wołającego, więc losowy client_id per żądanie dawał
        // świeży kubełek za każdym razem — limit na /token był w praktyce nieograniczony.
        // Kubełek per IP pobierany jest ZAWSZE; kubełek per client tylko dodatkowo zawęża.
        ConsumptionProbe byIp = bucketStore.tryConsume(key(rule, "ip", clientIp(request)), rule.configuration());
        if (!byIp.isConsumed()) {
            tooManyRequests(response, byIp);
            return;
        }
        String clientId = clientIdOf(request);
        if (clientId != null) {
            ConsumptionProbe byClient = bucketStore.tryConsume(key(rule, "client", clientId), rule.configuration());
            if (!byClient.isConsumed()) {
                tooManyRequests(response, byClient);
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private static String key(Rule rule, String dimension, String value) {
        return "ratelimit:" + rule.path() + ":" + dimension + ":" + value;
    }

    private static void tooManyRequests(HttpServletResponse response, ConsumptionProbe probe) throws IOException {
        response.setStatus(429);
        // Rzeczywisty czas do uzupełnienia kubełka, nie całe okno — klient ponawiający
        // po Retry-After ma trafić w moment, w którym faktycznie ma szansę przejść.
        response.setHeader("Retry-After",
                String.valueOf(Math.max(1, Duration.ofNanos(probe.getNanosToWaitForRefill()).toSeconds())));
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("""
                {"error":"temporarily_unavailable","error_description":"Przekroczono limit żądań"}""");
    }

    private static String clientIdOf(HttpServletRequest request) {
        ClientCredentials basic = ClientCredentials.parseBasic(request.getHeader("Authorization"));
        return basic != null ? basic.clientId() : request.getParameter("client_id");
    }

    /**
     * Wyłącznie {@code request.getRemoteAddr()} — CELOWO bez X-Forwarded-For. Ten nagłówek
     * ustawia klient żądania, więc bez wdrożenia za zaufanym reverse proxy (które by go
     * nadpisywało) każdy wołający mógłby ustawić dowolną wartość, omijając rate limit
     * i jednocześnie napędzając wzrost cache'a kluczami-widmo. Wdrożenie za load balancerem
     * wymaga jawnej konfiguracji zaufanych proxy (`server.forward-headers-strategy`), nie
     * bezwarunkowego zaufania.
     */
    private static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
