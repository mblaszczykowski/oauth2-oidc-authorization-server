package com.oauthserver.app.config;

import java.util.Base64;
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
    requireKey("REFRESH_TOKEN_PEPPER", properties.refreshTokenPepper());
    requireKey("SIGNING_KEY_ENCRYPTION_SECRET", properties.signingKeyEncryptionSecret());
    if (properties.refreshTokenPepper().equals(properties.signingKeyEncryptionSecret())) {
      throw new IllegalStateException(
          "Refresh-token pepper and signing-key encryption key must be different");
    }
  }

  private void requireKey(String name, String value) {
    try {
      if (Base64.getDecoder().decode(value).length != 32) {
        throw new IllegalArgumentException("Expected 32 bytes");
      }
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException(name + " must encode 32 random bytes using Base64", e);
    }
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
