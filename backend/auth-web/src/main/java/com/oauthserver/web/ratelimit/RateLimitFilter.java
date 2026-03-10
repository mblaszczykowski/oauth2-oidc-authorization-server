package com.oauthserver.web.ratelimit;

import com.oauthserver.web.http.RequestPaths;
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

/** Token-bucket rate limiting on the authentication-facing endpoints (brute-force protection). */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private record Rule(String path, int capacity, Duration window) {

        BucketConfiguration configuration() {
            return BucketConfiguration.builder()
                    .addLimit(Bandwidth.builder().capacity(capacity).refillIntervally(capacity, window).build())
                    .build();
        }
    }

    // EXACT match, not prefix: with startsWith("/token"), /token/introspect and /token/revoke
    // used to fall into the /token bucket and share its budget (and so would /tokenfoo).
    private static final List<Rule> RULES = List.of(
            new Rule("/token", 30, Duration.ofMinutes(1)),
            new Rule("/token/introspect", 60, Duration.ofMinutes(1)),
            new Rule("/token/revoke", 60, Duration.ofMinutes(1)),
            new Rule("/authorize", 60, Duration.ofMinutes(1)),
            new Rule("/par", 60, Duration.ofMinutes(1)),
            new Rule("/device_authorization", 30, Duration.ofMinutes(1)),
            // /device is where a user types an 8-character code. That is a guessable secret in a
            // way none of the other endpoints' inputs are, so it gets the tightest budget here:
            // without one, the whole user-code space is walkable from a single host.
            new Rule("/device", 20, Duration.ofMinutes(1)),
            // /login wasn't rate-limited at all: lockout is per-username, so one password
            // sprayed across thousands of logins sailed through with zero throttling.
            new Rule("/login", 20, Duration.ofMinutes(1)));

    private final BucketStore bucketStore;

    public RateLimitFilter(BucketStore bucketStore) {
        this.bucketStore = bucketStore;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = RequestPaths.of(request);
        Rule rule = RULES.stream()
                .filter(r -> r.path().equals(path))
                .findFirst()
                .orElse(null);
        if (rule == null) {
            chain.doFilter(request, response);
            return;
        }

        // Both dimensions, not either/or: client_id is UNAUTHENTICATED at this point and fully
        // controlled by the caller, so a random client_id per request produced a fresh bucket
        // every time — the limit on /token was effectively unbounded. The per-IP bucket is
        // ALWAYS consulted; the per-client bucket only narrows it further.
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
        // The actual time until refill, not the whole window — a client retrying after
        // Retry-After should land on a moment where it actually has a chance to get through.
        response.setHeader("Retry-After",
                String.valueOf(Math.max(1, Duration.ofNanos(probe.getNanosToWaitForRefill()).toSeconds())));
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("""
                {"error":"temporarily_unavailable","error_description":"Rate limit exceeded"}""");
    }

    private static String clientIdOf(HttpServletRequest request) {
        ClientCredentials basic = ClientCredentials.parseBasic(request.getHeader("Authorization"));
        return basic != null ? basic.clientId() : request.getParameter("client_id");
    }

    /**
     * Exclusively {@code request.getRemoteAddr()} — DELIBERATELY without X-Forwarded-For. That
     * header is set by the calling client, so without deploying behind a trusted reverse proxy
     * (which would overwrite it) any caller could set an arbitrary value, bypassing the rate
     * limit while also growing the cache with phantom keys. Deploying behind a load balancer
     * requires explicit trusted-proxy configuration (`server.forward-headers-strategy`), not
     * unconditional trust.
     */
    private static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
