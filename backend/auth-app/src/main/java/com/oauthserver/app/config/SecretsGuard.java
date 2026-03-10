package com.oauthserver.app.config;

import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Refuses to start if a deployment outside the {@code demo} profile is still using the
 * secrets baked into the repository.
 * <p>
 * application.yml ships working default values so {@code docker compose up} works without
 * any configuration, and a comment says they MUST be overridden — but nothing enforced that.
 * A deployment that forgot a single environment variable would encrypt every private key with
 * a KEK published in the repo, and start up without a single warning. Closing the gap between
 * "documented" and "enforced" is about eight lines here.
 */
@Component
class SecretsGuard implements InitializingBean {

    /** Default values from application.yml — public by definition. */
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
                    envVar + " still has its default value from the repository. Set it, or run "
                            + "with the `demo` profile if this is a demo instance.");
        }
    }
}
