package com.oauthserver.app.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/** All protocol parameters in one place. Bound from the {@code oauth.*} prefix in
 *  application.yml — record binding (Spring Boot 3+).
 *  <p>
 *  Session/code/consent TTLs used to be constants scattered across the web controllers, so
 *  the authorization code lifetime — a security-relevant value — was invisible to the operator. */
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
        Duration authorizationSessionTtl,
        Duration authorizationCodeTtl,
        Duration consentTtl,
        boolean demoDataEnabled,
        String consoleOrigin,
        String adminApiKey
) {

    /** Strips a trailing slash from the issuer, if present: {@code DiscoveryDocumentService},
     *  {@code IdTokenService} and {@code AccessTokenIssuer} all concatenate paths onto this
     *  value directly, so an operator-supplied {@code OAUTH_ISSUER} ending in "/" would
     *  otherwise produce double-slashed discovery URLs and a trailing-slash {@code iss} claim. */
    public OAuthProperties {
        if (issuer != null && issuer.endsWith("/")) {
            issuer = issuer.substring(0, issuer.length() - 1);
        }
    }
}
