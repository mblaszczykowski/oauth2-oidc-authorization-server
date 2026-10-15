package com.oauthserver.app.config;

import static org.assertj.core.api.Assertions.*;

import java.time.Duration;
import org.junit.jupiter.api.Test;

class OAuthPropertiesTest {
  private OAuthProperties properties(
      String issuer, Duration idle, Duration absolute, Duration overlap, Duration interval) {
    return new OAuthProperties(
        issuer,
        Duration.ofMinutes(10),
        Duration.ofMinutes(10),
        idle,
        absolute,
        "pepper",
        "key",
        overlap,
        Duration.ofMinutes(10),
        Duration.ofSeconds(60),
        Duration.ofDays(90),
        Duration.ofMinutes(10),
        interval,
        false);
  }

  private OAuthProperties defaults(String issuer) {
    return properties(
        issuer,
        Duration.ofDays(14),
        Duration.ofDays(30),
        Duration.ofDays(1),
        Duration.ofSeconds(5));
  }

  @Test
  void canonicalIssuerIsSharedWithWebAndSupportsLoopbackDevelopment() {
    var properties = defaults("https://issuer.example/path/");
    assertThat(properties.issuer()).isEqualTo("https://issuer.example/path");
    assertThat(new CoreBeansConfig().oauthIssuer(properties)).isEqualTo(properties.issuer());
    assertThatCode(() -> defaults("http://localhost:8080")).doesNotThrowAnyException();
  }

  @Test
  void rejectsUnsafeOrAmbiguousIssuerUrls() {
    for (String issuer :
        new String[] {
          "relative",
          "http://remote.example",
          "https://issuer.example?query=x",
          "https://issuer.example#fragment",
          "https://user@issuer.example"
        })
      assertThatThrownBy(() -> defaults(issuer))
          .as(issuer)
          .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void rejectsInvalidLifetimeRelationshipsAndFractionalPolling() {
    assertThatThrownBy(
            () ->
                properties(
                    "https://issuer.test",
                    Duration.ofDays(31),
                    Duration.ofDays(30),
                    Duration.ofDays(1),
                    Duration.ofSeconds(5)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                properties(
                    "https://issuer.test",
                    Duration.ofDays(14),
                    Duration.ofDays(30),
                    Duration.ofSeconds(634),
                    Duration.ofSeconds(5)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                properties(
                    "https://issuer.test",
                    Duration.ofDays(14),
                    Duration.ofDays(30),
                    Duration.ofDays(1),
                    Duration.ofMillis(500)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                properties(
                    "https://issuer.test",
                    Duration.ofDays(14),
                    Duration.ofDays(30),
                    Duration.ofDays(1),
                    Duration.ofMillis(1500)))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
