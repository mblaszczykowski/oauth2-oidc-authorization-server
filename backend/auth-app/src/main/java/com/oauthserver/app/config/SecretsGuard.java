package com.oauthserver.app.config;

import java.util.Set;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
class SecretsGuard implements InitializingBean {

  private static final Set<String> REPOSITORY_DEFAULTS =
      Set.of(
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
    if (environment.matchesProfiles("demo")) {
      return;
    }
    requireOverridden("REFRESH_TOKEN_PEPPER", properties.refreshTokenPepper());
    requireOverridden("SIGNING_KEY_ENCRYPTION_SECRET", properties.signingKeyEncryptionSecret());
  }

  private void requireOverridden(String envVar, String value) {
    if (REPOSITORY_DEFAULTS.contains(value)) {
      throw new IllegalStateException(
          envVar
              + " still has its default value from the repository. Set it, or run "
              + "with the `demo` profile if this is a demo instance.");
    }
  }
}
