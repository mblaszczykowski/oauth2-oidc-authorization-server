package com.oauthserver.web.security;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.web.http.RequestPaths;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;

@Component
public class ClientRedirectUriCorsConfigurationSource implements CorsConfigurationSource {

  private static final Set<String> CLIENT_FACING_PATHS =
      Set.of("/token", "/token/introspect", "/token/revoke", "/userinfo", "/device_authorization");

  private static final Duration CACHE_TTL = Duration.ofMinutes(1);

  private final ClientRepository clientRepository;
  private final String consoleOrigin;

  private volatile List<String> cachedOrigins = List.of();
  private volatile Instant cacheExpiresAt = Instant.EPOCH;

  public ClientRedirectUriCorsConfigurationSource(
      ClientRepository clientRepository, @Value("${oauth.console-origin}") String consoleOrigin) {
    this.clientRepository = clientRepository;
    this.consoleOrigin = consoleOrigin;
  }

  @Override
  public CorsConfiguration getCorsConfiguration(HttpServletRequest request) {
    String path = RequestPaths.of(request);

    if (Set.of(
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/.well-known/jwks.json")
        .contains(path)) {
      return configuration(List.of("*"), List.of("GET", "OPTIONS"));
    }
    if (RequestPaths.isUnder(request, "/admin")) {
      return configuration(List.of(consoleOrigin), List.of("GET", "POST", "DELETE", "OPTIONS"));
    }
    if (CLIENT_FACING_PATHS.contains(path)) {
      return configuration(clientOrigins(), List.of("GET", "POST", "OPTIONS"));
    }

    return null;
  }

  private CorsConfiguration configuration(List<String> origins, List<String> methods) {
    CorsConfiguration config = new CorsConfiguration();

    config.setAllowedOrigins(origins);
    config.setAllowedMethods(methods);
    config.setAllowedHeaders(List.of("Content-Type", "Authorization", "X-XSRF-TOKEN"));
    config.setExposedHeaders(List.of("X-Correlation-Id", "Retry-After", "WWW-Authenticate"));
    config.setAllowCredentials(false);
    config.setMaxAge(300L);
    return config;
  }

  private List<String> clientOrigins() {
    Instant now = Instant.now();
    if (now.isBefore(cacheExpiresAt)) {
      return cachedOrigins;
    }
    List<String> origins =
        clientRepository.findAll().stream()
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

      if (uri.getScheme() == null || uri.getAuthority() == null) {
        return null;
      }
      return uri.getScheme() + "://" + uri.getAuthority();
    } catch (IllegalArgumentException e) {
      return null;
    }
  }
}
