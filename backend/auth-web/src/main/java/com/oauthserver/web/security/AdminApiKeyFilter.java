package com.oauthserver.web.security;

import com.oauthserver.web.http.RequestPaths;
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
 * Authenticates {@code /admin/**} with a shared secret.
 * <p>
 * The admin panel used to be completely open, which was more than "someone sees the dashboard":
 * <ul>
 *   <li>{@code GET /admin/audit} exposed usernames, UUIDs and token identifiers;</li>
 *   <li>{@code POST /admin/clients} allowed registering a client with ANY redirect_uri — and the
 *       CORS allow-list was derived from exactly that: every client's redirect_uris. So
 *       registering a client pointing at {@code https://evil.example} appended that origin to
 *       the allow-list of the ENTIRE API;</li>
 *   <li>{@code DELETE /admin/clients/{id}} deleted clients.</li>
 * </ul>
 * A shared secret, not a full role model: this is a demo instance, and one header closes the
 * whole list above. Extending this to an admin role is described in the README.
 */
@Component
public class AdminApiKeyFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Admin-Api-Key";

    private static final String ADMIN_PREFIX = "/admin";
    private static final String EVENTS_PATH = "/admin/events";

    private final byte[] expectedKey;

    public AdminApiKeyFilter(@Value("${oauth.admin-api-key:}") String adminApiKey) {
        this.expectedKey = adminApiKey == null ? new byte[0] : adminApiKey.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // A preflight carries none of our custom headers — it must pass through to CORS handling.
        return !RequestPaths.isUnder(request, ADMIN_PREFIX)
                || HttpMethod.OPTIONS.matches(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // EventSource can't send a custom header, so the SSE stream also accepts the key via
        // the query string. Scoped EXCLUSIVELY to /admin/events, so the key doesn't end up in
        // access logs for ordinary API calls.
        String presented = request.getHeader(HEADER);
        if (presented == null && EVENTS_PATH.equals(RequestPaths.of(request))) {
            presented = request.getParameter("api_key");
        }
        if (!isAuthorized(presented)) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "ApiKey realm=\"admin\"");
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("""
                    {"error":"invalid_client","error_description":"Missing or invalid admin API key"}""");
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean isAuthorized(String presented) {
        // Unset key = closed. Fail-closed is the only safe default here: an empty secret must
        // never mean "let everyone in".
        if (expectedKey.length == 0 || presented == null) {
            return false;
        }
        return MessageDigest.isEqual(expectedKey, presented.getBytes(StandardCharsets.UTF_8));
    }
}
