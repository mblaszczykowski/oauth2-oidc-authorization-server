package com.oauthserver.app.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.core.env.Environment;

class SecretsGuardTest {

  private static final String DEFAULT_PEPPER = "n3KxuG5OS6i1DFVpPfb9mK8hgTcb14T7Mbz/B1gLwzM=";
  private static final String DEFAULT_KEK = "cumGlGWc4qVnLew0QxNoTuvJ0oKMfCln4+YhOkv90Ec=";

  @Test
  void throwsWhenDefaultSecretIsUsedOutsideDemoProfile() {
    Environment environment = mock(Environment.class);
    when(environment.matchesProfiles("demo")).thenReturn(false);
    SecretsGuard guard = new SecretsGuard(properties(DEFAULT_PEPPER, DEFAULT_KEK), environment);

    assertThatThrownBy(guard::afterPropertiesSet)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("REFRESH_TOKEN_PEPPER");
  }

  @Test
  void doesNotThrowWhenSecretIsOverriddenOutsideDemoProfile() {
    Environment environment = mock(Environment.class);
    when(environment.matchesProfiles("demo")).thenReturn(false);
    SecretsGuard guard =
        new SecretsGuard(
            properties(
                "dGVzdC1wZXBwZXItMzItYnl0ZXMtbG9uZy0wMTIzNDU=",
                "dGVzdC1rZWstdGhpcnR5LXR3by1ieXRlcy0wMTIzNDU="),
            environment);

    assertThatCode(guard::afterPropertiesSet).doesNotThrowAnyException();
  }

  @Test
  void doesNotThrowWhenDefaultSecretIsUsedInDemoProfile() {
    Environment environment = mock(Environment.class);
    when(environment.matchesProfiles("demo")).thenReturn(true);
    SecretsGuard guard = new SecretsGuard(properties(DEFAULT_PEPPER, DEFAULT_KEK), environment);

    assertThatCode(guard::afterPropertiesSet).doesNotThrowAnyException();
  }

  @Test
  void rejectsShortOrSharedKeysOutsideDemo() {
    Environment environment = mock(Environment.class);
    when(environment.matchesProfiles("demo")).thenReturn(false);
    assertThatThrownBy(
            () ->
                new SecretsGuard(properties("short", DEFAULT_KEK), environment)
                    .afterPropertiesSet())
        .isInstanceOf(IllegalStateException.class);
    String key = "dGVzdC1wZXBwZXItMzItYnl0ZXMtbG9uZy0wMTIzNDU=";
    assertThatThrownBy(
            () -> new SecretsGuard(properties(key, key), environment).afterPropertiesSet())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("must be different");
  }

  private static OAuthProperties properties(
      String refreshTokenPepper, String signingKeyEncryptionSecret) {
    return new OAuthProperties(
        "https://issuer.example",
        Duration.ofMinutes(10),
        Duration.ofMinutes(10),
        Duration.ofDays(14),
        Duration.ofDays(30),
        refreshTokenPepper,
        signingKeyEncryptionSecret,
        Duration.ofDays(1),
        Duration.ofMinutes(10),
        Duration.ofSeconds(60),
        Duration.ofDays(90),
        Duration.ofMinutes(10),
        Duration.ofSeconds(5),
        false);
  }
}
