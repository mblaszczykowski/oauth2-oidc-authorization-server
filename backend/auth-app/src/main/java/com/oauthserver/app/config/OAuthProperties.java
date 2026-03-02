package com.oauthserver.app.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/** Wszystkie parametry protokołu w jednym miejscu (plan.md: TTL-e z §6). Wiązane z prefiksu
 *  {@code oauth.*} w application.yml — record binding (Spring Boot 3+). */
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
        boolean demoDataEnabled
) {
}
