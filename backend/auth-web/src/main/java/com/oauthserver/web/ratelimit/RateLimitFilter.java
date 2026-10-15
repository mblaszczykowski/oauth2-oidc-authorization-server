package com.oauthserver.web.ratelimit;

import com.oauthserver.web.http.RequestPaths;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class RateLimitFilter extends OncePerRequestFilter {

  private record Rule(String path, int capacity, Duration window) {

    BucketConfiguration configuration() {
      return BucketConfiguration.builder()
          .addLimit(
              Bandwidth.builder().capacity(capacity).refillIntervally(capacity, window).build())
          .build();
    }
  }

  private static final List<Rule> RULES =
      List.of(
          new Rule("/token", 30, Duration.ofMinutes(1)),
          new Rule("/token/introspect", 60, Duration.ofMinutes(1)),
          new Rule("/token/revoke", 60, Duration.ofMinutes(1)),
          new Rule("/authorize", 60, Duration.ofMinutes(1)),
          new Rule("/device_authorization", 30, Duration.ofMinutes(1)),
          new Rule("/device", 20, Duration.ofMinutes(1)),
          new Rule("/login", 20, Duration.ofMinutes(1)));

  private final BucketStore bucketStore;
  private final int capacityMultiplier;

  public RateLimitFilter(BucketStore bucketStore) {
    this(bucketStore, 1);
  }

  @org.springframework.beans.factory.annotation.Autowired
  public RateLimitFilter(
      BucketStore bucketStore,
      @org.springframework.beans.factory.annotation.Value(
              "${oauth.rate-limit.capacity-multiplier:1}")
          int multiplier) {
    if (multiplier < 1 || multiplier > 10000)
      throw new IllegalArgumentException("Invalid rate limit capacity multiplier");
    this.bucketStore = bucketStore;
    this.capacityMultiplier = multiplier;
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String path = RequestPaths.of(request);
    if ("OPTIONS".equals(request.getMethod())) {
      chain.doFilter(request, response);
      return;
    }
    Rule rule = RULES.stream().filter(r -> r.path().equals(path)).findFirst().orElse(null);
    if (rule == null) {
      chain.doFilter(request, response);
      return;
    }

    if ("/token".equals(path)
        && "urn:ietf:params:oauth:grant-type:device_code"
            .equals(request.getParameter("grant_type"))) {
      rule = new Rule("/token/device", 600, Duration.ofMinutes(1));
    }
    rule =
        new Rule(
            rule.path(), Math.multiplyExact(rule.capacity(), capacityMultiplier), rule.window());
    ConsumptionProbe byIp =
        bucketStore.tryConsume(key(rule, "ip", clientIp(request)), rule.configuration());
    if (!byIp.isConsumed()) {
      tooManyRequests(response, byIp);
      return;
    }
    String clientId = clientIdOf(request);
    if (clientId != null) {
      ConsumptionProbe byClient =
          bucketStore.tryConsume(
              key(rule, "client-ip", clientIp(request) + ":" + clientId), rule.configuration());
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

  private static void tooManyRequests(HttpServletResponse response, ConsumptionProbe probe)
      throws IOException {
    response.setStatus(429);

    response.setHeader(
        "Retry-After",
        String.valueOf(Math.max(1, Duration.ofNanos(probe.getNanosToWaitForRefill()).toSeconds())));
    response.setContentType("application/json;charset=UTF-8");
    response
        .getWriter()
        .write(
            """
                {"error":"temporarily_unavailable","error_description":"Rate limit exceeded"}""");
  }

  private static String clientIdOf(HttpServletRequest request) {
    return request.getParameter("client_id");
  }

  private static String clientIp(HttpServletRequest request) {
    return request.getRemoteAddr();
  }
}
