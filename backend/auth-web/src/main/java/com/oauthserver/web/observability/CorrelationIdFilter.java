package com.oauthserver.web.observability;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * Nadaje każdemu żądaniu identyfikator korelacji i wystawia go w MDC oraz w nagłówku
 * odpowiedzi. Bez tego log z jednego flow OAuth (/authorize → /login → /consent → /token)
 * był nie do posklejania, bo to cztery osobne żądania z czterech różnych źródeł.
 * <p>
 * Nagłówek przychodzący jest akceptowany, ale sanityzowany — trafia do logów, więc nie może
 * nieść znaków sterujących (log injection / forging).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class CorrelationIdFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Correlation-Id";
    private static final String MDC_KEY = "correlationId";
    private static final int MAX_LENGTH = 64;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String correlationId = sanitize(request.getHeader(HEADER));
        MDC.put(MDC_KEY, correlationId);
        response.setHeader(HEADER, correlationId);
        try {
            chain.doFilter(request, response);
        } finally {
            MDC.remove(MDC_KEY);
        }
    }

    private static String sanitize(String incoming) {
        if (incoming == null || incoming.isBlank()) {
            return UUID.randomUUID().toString();
        }
        String cleaned = incoming.replaceAll("[^A-Za-z0-9._-]", "");
        return cleaned.isEmpty() ? UUID.randomUUID().toString()
                : cleaned.substring(0, Math.min(cleaned.length(), MAX_LENGTH));
    }
}
