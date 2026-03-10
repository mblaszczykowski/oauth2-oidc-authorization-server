package com.oauthserver.flows;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;

/**
 * Template Method (ADR-0006): a fixed skeleton of {@code validate -> authenticate -> authorize
 * -> buildTokens}, with per-grant_type differences living in the concrete steps. Generics
 * {@code <C, P>} (flow context, principal) instead of one shared "bag" of fields — each flow
 * has a different data shape (authorization_code and refresh_token end up with a User,
 * client_credentials with just a Client).
 * <p>
 * The whole method is {@code @Transactional}, because some steps (e.g. atomically consuming
 * an authorization code, rotating a refresh token with {@code SELECT ... FOR UPDATE}) must
 * close within a single DB transaction — otherwise the row lock is released before the new
 * token is written.
 */
public abstract class AbstractTokenFlow<C, P> implements TokenGrantStrategy {

    // eventPublisher/clock and publishTokenIssued() live here because all three concrete flows
    // published TokenIssued identically: after building the token(s), right before returning
    // the TokenResponse. Verified that ordering is the same in all three before extracting it.
    protected final AuthEventPublisher eventPublisher;
    protected final Clock clock;

    protected AbstractTokenFlow(AuthEventPublisher eventPublisher, Clock clock) {
        this.eventPublisher = eventPublisher;
        this.clock = clock;
    }

    // Deliberately NOT "final": Spring needs to generate a CGLIB subclass for @Transactional
    // to work at all (a final method can't be intercepted by a proxy) — see the subclasses in
    // this package, also deliberately non-final for the same reason.
    @Transactional
    @Override
    public TokenResponse issueTokens(TokenRequest request) {
        C context = resolveGrant(request);
        P principal = authenticate(context);
        authorize(principal, context);
        return buildTokens(principal, context);
    }

    protected final void publishTokenIssued(String clientId, String userId, String jti, String grantType) {
        eventPublisher.publish(new AuthEvent.TokenIssued(clientId, userId, jti, grantType, clock.instant()));
    }

    /**
     * Formal validation, client authentication, and FETCHING/CONSUMING the resource (the
     * code, the refresh token). The name says "resolve", not "validate", because this step
     * has SIDE EFFECTS: it burns a one-time authorization code and takes out a row lock held
     * until the end of the transaction. The previous name implied a side-effect-free method —
     * and that exact assumption caused the bug where rejecting the request undid the code's
     * consumption (ADR-0005).
     */
    protected abstract C resolveGrant(TokenRequest request);

    /** Determines the identity we're issuing a token for (User for auth_code/refresh, Client for client_credentials). */
    protected abstract P authenticate(C context);

    /** Additional authorization beyond what validate() already checked (a place for future business rules). */
    protected abstract void authorize(P principal, C context);

    protected abstract TokenResponse buildTokens(P principal, C context);
}
