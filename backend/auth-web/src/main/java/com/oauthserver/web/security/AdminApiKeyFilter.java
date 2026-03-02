package com.oauthserver.web.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Uwierzytelnienie {@code /admin/**} współdzielonym sekretem.
 * <p>
 * Panel admina był wcześniej całkowicie otwarty, co dawało więcej niż "ktoś zobaczy dashboard":
 * <ul>
 *   <li>{@code GET /admin/audit} wystawiał nazwy użytkowników, UUID-y i identyfikatory tokenów;</li>
 *   <li>{@code POST /admin/clients} pozwalał zarejestrować klienta z DOWOLNYM redirect_uri —
 *       a lista dozwolonych originów CORS była wyprowadzana właśnie z redirect_uri wszystkich
 *       klientów, więc rejestracja klienta wskazującego na {@code https://evil.example}
 *       dopisywała ten origin do allow-listy CAŁEGO API;</li>
 *   <li>{@code DELETE /admin/clients/{id}} kasował klientów.</li>
 * </ul>
 * Współdzielony klucz, nie pełny model ról: to instancja demonstracyjna, a jeden nagłówek
 * zamyka całą powyższą listę. Rozbudowa do roli admina jest opisana w README.
 */
@Component
public class AdminApiKeyFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Admin-Api-Key";

    private final byte[] expectedKey;

    public AdminApiKeyFilter(@Value("${oauth.admin-api-key:}") String adminApiKey) {
        this.expectedKey = adminApiKey == null ? new byte[0] : adminApiKey.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Preflight nie niesie nagłówków własnych — musi przejść do obsługi CORS.
        return !request.getRequestURI().startsWith("/admin/")
                || HttpMethod.OPTIONS.matches(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // EventSource nie potrafi wysłać własnego nagłówka, więc strumień SSE dopuszcza
        // klucz w query stringu. Zawężone WYŁĄCZNIE do /admin/events, żeby klucz nie trafiał
        // do logów dostępowych przy zwykłych wywołaniach API.
        String presented = request.getHeader(HEADER);
        if (presented == null && "/admin/events".equals(request.getRequestURI())) {
            presented = request.getParameter("api_key");
        }
        if (!isAuthorized(presented)) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "ApiKey realm=\"admin\"");
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("""
                    {"error":"invalid_client","error_description":"Brak lub niepoprawny klucz API administratora"}""");
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean isAuthorized(String presented) {
        // Nieustawiony klucz = zamknięte. Fail-closed jest tu jedyną bezpieczną domyślną
        // wartością: pusty sekret nie może oznaczać "wpuszczaj wszystkich".
        if (expectedKey.length == 0 || presented == null) {
            return false;
        }
        return MessageDigest.isEqual(expectedKey, presented.getBytes(StandardCharsets.UTF_8));
    }
}
