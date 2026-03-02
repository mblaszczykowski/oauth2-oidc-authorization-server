package com.oauthserver.app.keys;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.jwt.JwksService;
import com.oauthserver.jwt.SigningKeyResolver;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Spina cache kluczy z rotacją. Cache po stronie auth-jwt jest świadomie "głupi" (bez TTL),
 * bo dokładnie wiadomo, kiedy staje się nieaktualny: przy rotacji. Ten sam seam Observer, co
 * audyt, SSE i metryki.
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
        signingKeyResolver.invalidate();
        jwksService.invalidate();
    }
}
