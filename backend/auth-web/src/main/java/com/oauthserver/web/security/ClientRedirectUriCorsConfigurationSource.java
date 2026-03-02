package com.oauthserver.web.security;

import com.oauthserver.core.port.ClientRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/**
 * CORS per zarejestrowany redirect_uri origin klienta (plan.md §6.9) — nie {@code "*"}.
 * Public client (SPA) wymienia code na token i woła /userinfo bezpośrednio z przeglądarki,
 * więc te dwa endpointy muszą być dostępne cross-origin, ale tylko dla originów, które klient
 * sam zarejestrował jako swój redirect_uri (jeśli ktoś może tam przekierować, i tak może
 * przechwycić kod — więc zaufanie do tego originu już i tak istnieje w modelu zagrożeń).
 * <p>
 * Konsola admina ({@code apps/console}) NIE jest klientem OAuth (nigdy nie przechodzi przez
 * /authorize) — to zaufana aplikacja pierwszej strony wołająca /admin/** i /.well-known/**,
 * więc jej origin jest dodawany osobno, z konfiguracji, a nie z rejestru klientów.
 */
@Component
public class ClientRedirectUriCorsConfigurationSource implements CorsConfigurationSource {

    private final ClientRepository clientRepository;
    private final String consoleOrigin;

    public ClientRedirectUriCorsConfigurationSource(ClientRepository clientRepository,
                                                      @Value("${oauth.console-origin}") String consoleOrigin) {
        this.clientRepository = clientRepository;
        this.consoleOrigin = consoleOrigin;
    }

    @Override
    public CorsConfiguration getCorsConfiguration(HttpServletRequest request) {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOriginPatterns(allowedOrigins());
        config.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
        config.setAllowedHeaders(List.of("Content-Type", "Authorization"));
        config.setAllowCredentials(false);
        config.setMaxAge(3600L);
        return config;
    }

    private List<String> allowedOrigins() {
        List<String> origins = new ArrayList<>(clientRepository.findAll().stream()
                .flatMap(client -> client.redirectUris().stream())
                .map(this::originOf)
                .filter(java.util.Objects::nonNull)
                .distinct()
                .toList());
        origins.add(consoleOrigin);
        return origins;
    }

    private String originOf(String redirectUri) {
        try {
            URI uri = URI.create(redirectUri);
            return uri.getScheme() + "://" + uri.getAuthority();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
