package com.oauthserver.web.security;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;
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
 * CORS per zarejestrowany redirect_uri origin klienta (CORS per zarejestrowany origin) — nie {@code "*"}.
 * Public client (SPA) wymienia code na token i woła /userinfo bezpośrednio z przeglądarki,
 * więc te endpointy muszą być dostępne cross-origin, ale tylko dla originów, które klient sam
 * zarejestrował jako redirect_uri (jeśli ktoś może tam przekierować, i tak może przechwycić
 * kod — zaufanie do tego originu już istnieje w modelu zagrożeń).
 * <p>
 * Konsola admina NIE jest klientem OAuth, więc jej origin pochodzi z konfiguracji, a nie
 * z rejestru klientów — i obowiązuje WYŁĄCZNIE na {@code /admin/**}.
 */
@Component
public class ClientRedirectUriCorsConfigurationSource implements CorsConfigurationSource {

    /** Endpointy, które public client faktycznie woła z przeglądarki. */
    private static final Set<String> CLIENT_FACING_PATHS =
            Set.of("/token", "/token/introspect", "/token/revoke", "/userinfo");

    /**
     * Lista originów była wcześniej budowana zapytaniem {@code findAll()} NA KAŻDE ŻĄDANIE —
     * i to przed sprawdzeniem nagłówka Origin, bo CorsFilter pyta źródło bezwarunkowo. Czyli
     * pełny skan tabeli klientów przy każdym wywołaniu /token, /userinfo, jwks.json, a nawet
     * /actuator/health; przy niedostępnym Postgresie 500 dostawał KAŻDY endpoint.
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
        String path = request.getRequestURI();

        if (path.startsWith("/admin/")) {
            return configuration(List.of(consoleOrigin), List.of("GET", "POST", "DELETE", "OPTIONS"));
        }
        if (CLIENT_FACING_PATHS.contains(path)) {
            return configuration(clientOrigins(), List.of("GET", "POST", "OPTIONS"));
        }
        // null = brak CORS. /authorize, /login i /consent to nawigacje przeglądarki, nie XHR;
        // wcześniej ta sama konfiguracja obowiązywała na WSZYSTKICH ścieżkach, więc origin
        // dowolnego zarejestrowanego klienta mógł skryptować także /admin/**.
        return null;
    }

    private CorsConfiguration configuration(List<String> origins, List<String> methods) {
        CorsConfiguration config = new CorsConfiguration();
        // setAllowedOrigins, nie setAllowedOriginPatterns: to są DOKŁADNE originy, a warianty
        // "Patterns" interpretują '*', więc źle skonfigurowany CONSOLE_ORIGIN albo redirect_uri
        // z gwiazdką po cichu zamieniał exact match w wildcard.
        config.setAllowedOrigins(origins);
        config.setAllowedMethods(methods);
        config.setAllowedHeaders(List.of("Content-Type", "Authorization", AdminApiKeyFilter.HEADER, "X-XSRF-TOKEN"));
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
            // Schematy niestandardowe (myapp://callback) nie mają authority — bez tego guardu
            // do allow-listy trafiał literalny ciąg "myapp://null".
            if (uri.getScheme() == null || uri.getAuthority() == null) {
                return null;
            }
            return uri.getScheme() + "://" + uri.getAuthority();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
