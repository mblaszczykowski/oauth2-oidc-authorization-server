package com.oauthserver.app.config;

import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Odmawia startu, jeśli deployment poza profilem {@code demo} nadal używa sekretów
 * zaszytych w repozytorium.
 * <p>
 * application.yml podaje działające wartości domyślne, żeby {@code docker compose up}
 * działało bez konfiguracji, i komentarz mówi, że MUSZĄ zostać nadpisane — ale nic tego nie
 * egzekwowało. Deployment, który zapomni jednej zmiennej środowiskowej, szyfrowałby wszystkie
 * klucze prywatne KEK-iem opublikowanym w repo, i wystartowałby bez jednego ostrzeżenia.
 * Zawężenie „udokumentowane” do „wymuszone” to tutaj około ośmiu linii.
 */
@Component
class SecretsGuard implements InitializingBean {

    /** Wartości domyślne z application.yml — publiczne z definicji. */
    private static final Set<String> REPOSITORY_DEFAULTS = Set.of(
            "n3KxuG5OS6i1DFVpPfb9mK8hgTcb14T7Mbz/B1gLwzM=",
            "cumGlGWc4qVnLew0QxNoTuvJ0oKMfCln4+YhOkv90Ec=");

    private final OAuthProperties properties;
    private final Environment environment;

    SecretsGuard(OAuthProperties properties, Environment environment) {
        this.properties = properties;
        this.environment = environment;
    }

    @Override
    public void afterPropertiesSet() {
        if (environment.matchesProfiles("demo", "test")) {
            return;
        }
        requireOverridden("REFRESH_TOKEN_PEPPER", properties.refreshTokenPepper());
        requireOverridden("SIGNING_KEY_ENCRYPTION_SECRET", properties.signingKeyEncryptionSecret());
    }

    private void requireOverridden(String envVar, String value) {
        if (REPOSITORY_DEFAULTS.contains(value)) {
            throw new IllegalStateException(
                    envVar + " nadal ma wartość domyślną z repozytorium. Ustaw ją, albo uruchom "
                            + "z profilem `demo`, jeśli to instancja demonstracyjna.");
        }
    }
}
