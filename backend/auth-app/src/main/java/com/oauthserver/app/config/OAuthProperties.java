package com.oauthserver.app.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.net.URI;
import java.time.Duration;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "oauth")
public record OAuthProperties(
    @NotBlank String issuer,
    @NotNull Duration accessTokenTtl,
    @NotNull Duration idTokenTtl,
    @NotNull Duration refreshTokenIdleTtl,
    @NotNull Duration refreshTokenAbsoluteTtl,
    @NotBlank String refreshTokenPepper,
    @NotBlank String signingKeyEncryptionSecret,
    @NotNull Duration keyRotationOverlapWindow,
    @NotNull Duration authorizationSessionTtl,
    @NotNull Duration authorizationCodeTtl,
    @NotNull Duration consentTtl,
    @NotNull Duration deviceCodeTtl,
    @NotNull Duration devicePollingInterval,
    boolean demoDataEnabled) {

  public OAuthProperties {
    if (issuer != null && issuer.endsWith("/")) {
      issuer = issuer.substring(0, issuer.length() - 1);
    }
    if (issuer != null) {
      URI uri = URI.create(issuer);
      boolean localHttp =
          "http".equalsIgnoreCase(uri.getScheme())
              && Set.of("localhost", "127.0.0.1", "[::1]", "::1")
                  .contains(
                      uri.getHost() == null
                          ? ""
                          : uri.getHost().toLowerCase(java.util.Locale.ROOT));
      if (uri.getHost() == null
          || uri.getRawUserInfo() != null
          || uri.getRawQuery() != null
          || uri.getRawFragment() != null
          || !("https".equalsIgnoreCase(uri.getScheme()) || localHttp)) {
        throw new IllegalArgumentException(
            "oauth.issuer must be an HTTPS URL without query, fragment or user info (HTTP is allowed for loopback only)");
      }
    }
    requirePositive("access-token-ttl", accessTokenTtl);
    requirePositive("id-token-ttl", idTokenTtl);
    requirePositive("refresh-token-idle-ttl", refreshTokenIdleTtl);
    requirePositive("refresh-token-absolute-ttl", refreshTokenAbsoluteTtl);
    requirePositive("key-rotation-overlap-window", keyRotationOverlapWindow);
    requirePositive("authorization-session-ttl", authorizationSessionTtl);
    requirePositive("authorization-code-ttl", authorizationCodeTtl);
    requirePositive("consent-ttl", consentTtl);
    requirePositive("device-code-ttl", deviceCodeTtl);
    requirePositive("device-polling-interval", devicePollingInterval);
    if (refreshTokenIdleTtl != null
        && refreshTokenAbsoluteTtl != null
        && refreshTokenIdleTtl.compareTo(refreshTokenAbsoluteTtl) > 0) {
      throw new IllegalArgumentException(
          "refresh-token-idle-ttl cannot exceed refresh-token-absolute-ttl");
    }
    if (devicePollingInterval != null
        && (devicePollingInterval.toSeconds() < 1 || devicePollingInterval.getNano() != 0)) {
      throw new IllegalArgumentException(
          "device-polling-interval must be a whole positive number of seconds");
    }
    if (accessTokenTtl != null
        && idTokenTtl != null
        && keyRotationOverlapWindow != null
        && keyRotationOverlapWindow.compareTo(
                (accessTokenTtl.compareTo(idTokenTtl) > 0 ? accessTokenTtl : idTokenTtl)
                    .plusSeconds(35))
            < 0) {
      throw new IllegalArgumentException(
          "key-rotation-overlap-window must cover token TTL and 35 seconds clock skew/cache propagation");
    }
  }

  private static void requirePositive(String property, Duration value) {
    if (value != null && !value.isPositive()) {
      throw new IllegalArgumentException("oauth." + property + " must be positive, was " + value);
    }
  }
}
