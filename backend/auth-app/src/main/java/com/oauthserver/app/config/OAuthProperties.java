package com.oauthserver.app.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/** All protocol parameters in one place. Bound from the {@code oauth.*} prefix in
 *  application.yml — record binding (Spring Boot 3+).
 *  <p>
 *  Session/code/consent TTLs used to be constants scattered across the web controllers, so
 *  the authorization code lifetime — a security-relevant value — was invisible to the operator.
 *  <p>
 *  Two keys under {@code oauth.*} are deliberately NOT bound here: {@code console-origin} and
 *  {@code admin-api-key}. Their real consumers,
 *  {@code ClientRedirectUriCorsConfigurationSource} and {@code AdminApiKeyFilter}, live in
 *  {@code auth-web} — a module that cannot depend on {@code auth-app} (this record's module) to
 *  receive them through it — so they read the same two yml keys directly via {@code @Value}.
 *  Binding them here as well would just be a second, unused copy of the same configuration. */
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
        @NotNull Duration parRequestTtl,
        /** RFC 8628 §3.2 {@code expires_in} — how long the device code AND the user code live.
         *  Longer than an authorization code by two orders of magnitude, because the clock is
         *  measuring a human walking to another device and typing eight characters. */
        @NotNull Duration deviceCodeTtl,
        /** RFC 8628 §3.2 {@code interval} — the STARTING minimum gap between polls of /token.
         *  Per-device-code state from there on: §3.5 permanently adds 5 seconds every time a
         *  client polls faster than it was told to. */
        @NotNull Duration devicePollingInterval,
        boolean demoDataEnabled
) {

    /** Strips a trailing slash from the issuer, if present: {@code DiscoveryDocumentService},
     *  {@code IdTokenService} and {@code AccessTokenIssuer} all concatenate paths onto this
     *  value directly, so an operator-supplied {@code OAUTH_ISSUER} ending in "/" would
     *  otherwise produce double-slashed discovery URLs and a trailing-slash {@code iss} claim.
     *  <p>
     *  Also rejects a non-positive TTL outright: Bean Validation has no standard constraint for
     *  {@link Duration} ({@code @Positive} only applies to numeric types, and {@code @DurationMin}
     *  isn't a JSR-380 standard annotation either), and a zero or negative TTL would otherwise
     *  fail in a confusing place deep inside token issuance instead of at startup. */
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
        requirePositive("par-request-ttl", parRequestTtl);
        requirePositive("device-code-ttl", deviceCodeTtl);
        requirePositive("device-polling-interval", devicePollingInterval);
    }

    // Null is left to @NotNull (validated separately, with a clearer message) rather than
    // rejected here too.
    private static void requirePositive(String property, Duration value) {
        if (value != null && !value.isPositive()) {
            throw new IllegalArgumentException("oauth." + property + " must be positive, was " + value);
        }
    }
}
