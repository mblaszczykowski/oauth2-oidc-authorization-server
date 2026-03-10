package com.oauthserver.app.keys;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.jwt.JwksService;
import com.oauthserver.jwt.SigningKeyResolver;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Ties the key cache to rotation. The cache on the auth-jwt side is deliberately "dumb" (no
 * TTL), because it's known exactly when it goes stale: on rotation. The same Observer seam as
 * audit, SSE and metrics.
 */
@Component
class SigningKeyCacheInvalidator {

    private final SigningKeyResolver signingKeyResolver;
    private final JwksService jwksService;

    SigningKeyCacheInvalidator(SigningKeyResolver signingKeyResolver, JwksService jwksService) {
        this.signingKeyResolver = signingKeyResolver;
        this.jwksService = jwksService;
    }

    @EventListener
    void onKeyRotated(AuthEvent.KeyRotated event) {
        invalidate();
    }

    @EventListener
    void onKeyRetired(AuthEvent.KeyRetired event) {
        invalidate();
    }

    private void invalidate() {
        signingKeyResolver.invalidate();
        jwksService.invalidate();
    }
}
