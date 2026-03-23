package com.oauthserver.web.security;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.web.http.RequestPaths;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * CORS scoped per client's registered redirect_uri origin — not {@code "*"}. A public client
 * (SPA) exchanges the code for a token and calls /userinfo directly from the browser, so those
 * endpoints must be reachable cross-origin, but only for origins the client itself registered
 * as a redirect_uri (if something can redirect there, it could already intercept the code
 * anyway — that trust in the origin already exists in the threat model).
 * <p>
 * The admin console is NOT an OAuth client, so its origin comes from configuration rather than
 * the client registry — and it applies ONLY to {@code /admin/**}.
 */
@Component
public class ClientRedirectUriCorsConfigurationSource implements CorsConfigurationSource {

    /** Endpoints a public client actually calls from the browser. */
    private static final Set<String> CLIENT_FACING_PATHS =
            Set.of("/token", "/token/introspect", "/token/revoke", "/userinfo");

    /**
     * Without this cache, the origin list would be rebuilt with a {@code findAll()} query on
     * EVERY request — before the Origin header is even checked, since CorsFilter asks the
     * source unconditionally. That's a full table scan of the clients table on every call to
     * /token, /userinfo, jwks.json, even /actuator/health, and it would couple every endpoint's
     * availability to Postgres being reachable.
     */
    private static final Duration CACHE_TTL = Duration.ofMinutes(1);

    private final ClientRepository clientRepository;
    private final String consoleOrigin;

    private volatile List<String> cachedOrigins = List.of();
    private volatile Instant cacheExpiresAt = Instant.EPOCH;

    public ClientRedirectUriCorsConfigurationSource(ClientRepository clientRepository,
                                                      @Value("${oauth.console-origin}") String consoleOrigin) {
        this.clientRepository = clientRepository;
        this.consoleOrigin = consoleOrigin;
    }

    @Override
    public CorsConfiguration getCorsConfiguration(HttpServletRequest request) {
        String path = RequestPaths.of(request);

        if (RequestPaths.isUnder(request, "/admin")) {
            return configuration(List.of(consoleOrigin), List.of("GET", "POST", "DELETE", "OPTIONS"));
        }
        if (CLIENT_FACING_PATHS.contains(path)) {
            return configuration(clientOrigins(), List.of("GET", "POST", "OPTIONS"));
        }
        // null = no CORS. /authorize, /login and /consent are browser navigations, not XHR;
        // this same configuration used to apply to ALL paths, so any registered client's origin
        // could also script /admin/**.
        return null;
    }

    private CorsConfiguration configuration(List<String> origins, List<String> methods) {
        CorsConfiguration config = new CorsConfiguration();
        // setAllowedOrigins, not setAllowedOriginPatterns: these are EXACT origins, and the
        // "Patterns" variant interprets '*', so a misconfigured CONSOLE_ORIGIN or redirect_uri
        // containing an asterisk would silently turn an exact match into a wildcard.
        config.setAllowedOrigins(origins);
        config.setAllowedMethods(methods);
        config.setAllowedHeaders(List.of("Content-Type", "Authorization", "X-XSRF-TOKEN"));
        config.setAllowCredentials(false);
        config.setMaxAge(300L);
        return config;
    }

    private List<String> clientOrigins() {
        Instant now = Instant.now();
        if (now.isBefore(cacheExpiresAt)) {
            return cachedOrigins;
        }
        List<String> origins = clientRepository.findAll().stream()
                .map(Client::redirectUris)
                .flatMap(Set::stream)
                .map(ClientRedirectUriCorsConfigurationSource::originOf)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
        cachedOrigins = origins;
        cacheExpiresAt = now.plus(CACHE_TTL);
        return origins;
    }

    private static String originOf(String redirectUri) {
        try {
            URI uri = URI.create(redirectUri);
            // Custom schemes (myapp://callback) have no authority — without this guard, the
            // literal string "myapp://null" would end up in the allow-list.
            if (uri.getScheme() == null || uri.getAuthority() == null) {
                return null;
            }
            return uri.getScheme() + "://" + uri.getAuthority();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
