package com.oauthserver.app.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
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
  }

  private static void requirePositive(String property, Duration value) {
    if (value != null && !value.isPositive()) {
      throw new IllegalArgumentException("oauth." + property + " must be positive, was " + value);
    }
  }
}
