package com.oauthserver.app.keys;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.RemoteAuthEvent;
import com.oauthserver.jwt.JwksService;
import com.oauthserver.jwt.SigningKeyResolver;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Ties the key cache to rotation — the same Observer seam as audit, SSE and metrics.
 * <p>
 * Rotation runs under a Postgres advisory lock, so exactly ONE instance performs it and
 * publishes {@code KeyRotated}. Spring's publisher is process-local, so that used to be the end
 * of the story: every other instance kept its cached view of which key was active and carried on
 * signing with the demoted one. Nothing surfaced until the retirement job flipped that key to
 * RETIRED, at which point every token those instances had minted stopped verifying — visible
 * only as {@code invalid_token} responses that depended on which instance the load balancer
 * picked.
 * <p>
 * Hence the second listener below: {@link RemoteAuthEvent} carries the same rotation from the
 * instance that performed it to all the others. The caches also carry a bounded TTL, so a
 * cluster-bus outage delays convergence rather than breaking it.
 */
@Component
class SigningKeyCacheInvalidator {

    private static final String KEY_ROTATED = "KEY_ROTATED";
    private static final String KEY_RETIRED = "KEY_RETIRED";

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

    /**
     * The same rotation, performed on another instance. Compared by wire type rather than by
     * class because a relayed event crosses the process boundary as its serialized form —
     * see {@link AuthEvent#type()}.
     */
    @EventListener
    void onRemoteEvent(RemoteAuthEvent event) {
        if (KEY_ROTATED.equals(event.type()) || KEY_RETIRED.equals(event.type())) {
            invalidate();
        }
    }

    private void invalidate() {
        signingKeyResolver.invalidate();
        jwksService.invalidate();
    }
}
