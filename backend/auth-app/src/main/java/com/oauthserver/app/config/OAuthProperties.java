package com.oauthserver.app.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/** Wszystkie parametry protokołu w jednym miejscu. Wiązane z prefiksu {@code oauth.*}
 *  w application.yml — record binding (Spring Boot 3+).
 *  <p>
 *  TTL-e sesji/kodu/zgody były wcześniej stałymi w kontrolerach web, więc czas życia
 *  authorization code — wartość istotna dla bezpieczeństwa — był niewidoczny dla operatora. */
@ConfigurationProperties(prefix = "oauth")
public record OAuthProperties(
        String issuer,
        Duration accessTokenTtl,
        Duration idTokenTtl,
        Duration refreshTokenIdleTtl,
        Duration refreshTokenAbsoluteTtl,
        String refreshTokenPepper,
        String signingKeyEncryptionSecret,
        Duration keyRotationOverlapWindow,
        Duration keyRotationInterval,
        Duration authorizationSessionTtl,
        Duration authorizationCodeTtl,
        Duration consentTtl,
        boolean demoDataEnabled,
        String consoleOrigin,
        String adminApiKey
) {
}
