package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;
import java.time.Instant;
import java.util.Set;

/**
 * RFC 6749 §6 + RFC 9700 (BCP 240). This is the reuse-detection implementation from ADR-0002:
 * a refresh token that already has a successor (revoked=true, reason ROTATED) and is
 * nonetheless used again causes the ENTIRE family to be revoked — a signal that the token
 * leaked and is being used concurrently by an attacker and the legitimate user.
 */
// Not "final" — see the comment in AuthorizationCodeFlow (CGLIB proxy for @Transactional).
public class RefreshTokenFlow extends AbstractTokenFlow<RefreshTokenFlowContext, User> {

    private final ClientAuthenticator clientAuthenticator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final AccessTokenIssuer accessTokenIssuer;
    private final RefreshTokenIssuer refreshTokenIssuer;
    private final String tokenPepper;

    public RefreshTokenFlow(ClientAuthenticator clientAuthenticator, RefreshTokenRepository refreshTokenRepository,
                             UserRepository userRepository, AccessTokenIssuer accessTokenIssuer,
                             RefreshTokenIssuer refreshTokenIssuer, AuthEventPublisher eventPublisher,
                             String tokenPepper, Clock clock) {
        super(eventPublisher, clock);
        this.clientAuthenticator = clientAuthenticator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.accessTokenIssuer = accessTokenIssuer;
        this.refreshTokenIssuer = refreshTokenIssuer;
        this.tokenPepper = tokenPepper;
    }

    @Override
    public GrantType grantType() {
        return GrantType.REFRESH_TOKEN;
    }

    @Override
    protected RefreshTokenFlowContext resolveGrant(TokenRequest request) {
        if (isBlank(request.refreshToken())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "refresh_token is required");
        }
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.supportsGrantType(GrantType.REFRESH_TOKEN)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the refresh_token grant");
        }

        String tokenHash = Hashes.hmacSha256Hex(tokenPepper, request.refreshToken());
        // SELECT ... FOR UPDATE (ADR-0002) — the lock is held until the end of the transaction from @Transactional on issueTokens().
        RefreshToken stored = refreshTokenRepository.findByTokenHashForUpdate(tokenHash)
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_GRANT, "Unknown refresh_token"));

        if (!stored.clientId().equals(client.clientId())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Token was issued for a different client");
        }

        // RFC 9449 §5: a bound refresh token may only be exchanged by the holder of the key it
        // was bound to. Without this the binding is escapable in one step — steal the refresh
        // token, exchange it with no proof, receive a fresh UNBOUND access token.
        if (stored.dpopKeyThumbprint() != null
                && !stored.dpopKeyThumbprint().equals(request.dpopKeyThumbprint())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT,
                    "refresh_token is bound to a different DPoP key");
        }

        Instant now = clock.instant();
        if (stored.revoked()) {
            // Reuse detection ONLY for a token that had a successor. A token revoked via
            // logout or by an admin is normal client behavior (a stale tab retries the
            // request), not theft — previously every such case emitted a false ReuseDetected
            // alarm and overwrote the honest revoked_reason.
            if (stored.revokedReason() == null || stored.revokedReason() == RevocationReason.ROTATED) {
                handleReuse(client, stored, now);
            }
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Unknown refresh_token");
        }
        if (stored.isExpired(now)) {
            // Deliberately NOT marked via revokeIndependently(EXPIRED) here, despite
            // docs/adr/0005 listing this as a fixed durability gap and RefreshTokenRepository's
            // javadoc naming this exact call site as the intended caller: this method already
            // holds a SELECT ... FOR UPDATE lock on THIS row (findByTokenHashForUpdate, above),
            // and revokeIndependently runs REQUIRES_NEW. Calling it here would mean a brand
            // new transaction trying to UPDATE the very row our own still-open outer
            // transaction has locked and NOT yet marked revoked — the exact self-block ADR-0005
            // documents for revokeFamily (whose "revoked = false" predicate is what makes THAT
            // call safe: it never touches the locked row). Here the locked row genuinely has
            // revoked = false, so revokeIndependently's identical predicate would try to lock
            // it too, and the request would hang until lock_timeout instead of failing cleanly.
            // The token is rejected regardless (isExpired() doesn't consult `revoked`), and
            // RetentionScheduler purges it 31 days after expiresAt either way (V4__retention.sql),
            // so the only cost of leaving this unwired is that the row's audit trail shows
            // revoked=false instead of revoked=true/EXPIRED for tokens that simply timed out.
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "refresh_token has expired");
        }
        Set<String> requestedScope = (request.scope() == null || request.scope().isBlank())
                ? stored.scope()
                : Scopes.parse(request.scope());
        if (!stored.scope().containsAll(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Cannot widen scope when refreshing a token");
        }

        return new RefreshTokenFlowContext(client, stored, requestedScope, request.dpopKeyThumbprint());
    }

    /** Always ends in an exception — this method exists separately purely for readability. */
    private void handleReuse(Client client, RefreshToken stored, Instant now) {
        refreshTokenRepository.revokeFamily(stored.familyId(), RevocationReason.REUSE_DETECTED);
        eventPublisher.publish(new AuthEvent.ReuseDetected(client.clientId(),
                stored.userId() != null ? stored.userId().toString() : null, stored.familyId(), now));
        // Same response as for "unknown token" — we don't tip off the attacker that we detected reuse.
        throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Unknown refresh_token");
    }

    @Override
    protected User authenticate(RefreshTokenFlowContext context) {
        return userRepository.findById(context.currentToken().userId())
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.SERVER_ERROR, "User referenced by the refresh token no longer exists"));
    }

    @Override
    protected void authorize(User user, RefreshTokenFlowContext context) {
        // scope already validated in resolveGrant() against the originally granted scope
    }

    @Override
    protected TokenResponse buildTokens(User user, RefreshTokenFlowContext context) {
        SignedJwt accessToken = accessTokenIssuer.issue(user.id().toString(), context.client().clientId(),
                context.scope(), context.dpopKeyThumbprint());
        // Rotate using the STORED scope, not the narrowed one from the request: RFC 6749 §6
        // only forbids widening. Narrowing the refresh token itself meant a single request
        // for a smaller scope permanently clipped the grant for the rest of the family's
        // 30-day life.
        IssuedRefreshToken rotated = refreshTokenIssuer.rotate(context.currentToken(),
                context.currentToken().scope());

        publishTokenIssued(context.client().clientId(), user.id().toString(), accessToken.jwtId(), "refresh_token");

        return new TokenResponse(accessToken.compact(),
                accessToken.expiresInSeconds(),
                rotated.rawValue(), context.scope(), user.id(), context.client().clientId(),
                null, context.currentToken().authTime());
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
