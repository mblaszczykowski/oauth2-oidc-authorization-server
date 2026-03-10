package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DevicePollDecision;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.device.DeviceGrantException;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;
import java.time.Instant;

/**
 * RFC 8628 §3.4–3.5 — {@code grant_type=urn:ietf:params:oauth:grant-type:device_code}.
 * <p>
 * The device has been polling since {@code POST /device_authorization} handed it a device code;
 * this is the poll. Almost every call ends in an error on purpose — the error IS the protocol,
 * because a device with no browser has no other channel to learn what the user did. §3.5's four
 * codes are produced below, in the one order that makes each of them mean what it says.
 *
 * <h2>PKCE does not apply here, and that is not an oversight</h2>
 * ADR-0004 makes PKCE mandatory for every client, public and confidential alike. It is enforced
 * in exactly two places, both of which belong to the authorization code grant:
 * {@code PkceValidationHandler}, which is a link in the {@code /authorize} chain, and
 * {@code AuthorizationCodeFlow.resolveGrant}, which verifies the {@code code_verifier} against
 * the challenge stored with the code. This flow goes through neither, so it is not accidentally
 * subject to PKCE — and it must not be, because PKCE has nothing to bind to here. What PKCE
 * defends is the front channel: the authorization code comes back through a browser redirect to
 * a {@code redirect_uri}, where another application on the same device can intercept it, and the
 * verifier proves the redemption comes from whoever started the request. RFC 8628 has no
 * redirect and no front channel at all — the device code never leaves the back channel, and
 * travels only over the same TLS connection that carried the client's authentication. Requiring
 * a {@code code_challenge} at {@code /device_authorization} would add a value with nothing to
 * protect and would make every conformant device client fail. The property PKCE would have
 * given us is provided instead by the device code being unguessable, single-use, short-lived,
 * and bound to the client that requested it (checked below).
 *
 * <h2>Which writes must survive the rejection (ADR-0005)</h2>
 * {@code issueTokens} is {@code @Transactional} and this flow throws on nearly every call, so
 * the ADR's question — "does this write still make sense if the request gets rejected?" — has to
 * be asked of each one. Both are Valkey writes: recording the poll and consuming the device
 * code. Both answers are yes, and both get it for free, because Valkey is not enrolled in the
 * JDBC transaction. That is worth stating rather than assuming: a rolled-back poll record would
 * make {@code slow_down} unenforceable (every rejection would erase the evidence of the poll
 * that caused it), and a rolled-back consumption would make the device code reusable after a
 * failed exchange — the same bug ADR-0005 records against {@code consumeByCodeHash}, which is
 * why that one is {@code REQUIRES_NEW}.
 */
// Not "final" — see the comment in AuthorizationCodeFlow (CGLIB proxy for @Transactional).
public class DeviceCodeFlow extends AbstractTokenFlow<DeviceCodeFlowContext, User> {

    private final ClientAuthenticator clientAuthenticator;
    private final DeviceAuthorizationStore deviceAuthorizationStore;
    private final UserRepository userRepository;
    private final AccessTokenIssuer accessTokenIssuer;
    private final RefreshTokenIssuer refreshTokenIssuer;

    public DeviceCodeFlow(ClientAuthenticator clientAuthenticator, DeviceAuthorizationStore deviceAuthorizationStore,
                           UserRepository userRepository, AccessTokenIssuer accessTokenIssuer,
                           RefreshTokenIssuer refreshTokenIssuer, AuthEventPublisher eventPublisher,
                           Clock clock) {
        super(eventPublisher, clock);
        this.clientAuthenticator = clientAuthenticator;
        this.deviceAuthorizationStore = deviceAuthorizationStore;
        this.userRepository = userRepository;
        this.accessTokenIssuer = accessTokenIssuer;
        this.refreshTokenIssuer = refreshTokenIssuer;
    }

    @Override
    public GrantType grantType() {
        return GrantType.DEVICE_CODE;
    }

    @Override
    protected DeviceCodeFlowContext resolveGrant(TokenRequest request) {
        // RFC 8628 §3.4 names this parameter `device_code`. TokenRequest has no such component
        // and neither it nor TokenController may be edited from here, so the value arrives in
        // the `code` slot instead. The one-line change that lets a conformant device client
        // send the spec's parameter name is reported alongside this feature.
        String deviceCode = request.code();
        if (deviceCode == null || deviceCode.isBlank()) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "device_code is required");
        }
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.supportsGrantType(GrantType.DEVICE_CODE)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the device_code grant");
        }

        DeviceAuthorization authorization = deviceAuthorizationStore
                .findByDeviceCodeHash(Hashes.sha256Hex(deviceCode))
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_GRANT,
                        "Device code unknown, expired, or already used"));

        // Before anything is disclosed about the authorization's state: without this, any
        // registered device client could poll another client's device code and watch it turn
        // from authorization_pending into approved.
        if (!authorization.clientId().equals(client.clientId())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Device code was issued for a different client");
        }

        Instant now = clock.instant();
        if (authorization.isExpired(now)) {
            throw new DeviceGrantException(DeviceGrantException.Error.EXPIRED_TOKEN,
                    "The device_code has expired — start a new device authorization");
        }

        return switch (authorization.status()) {
            case DENIED -> throw new DeviceGrantException(DeviceGrantException.Error.ACCESS_DENIED,
                    "The user denied the request");
            case PENDING -> throw stillWaiting(authorization, now);
            // Atomic fetch-and-remove (see DeviceAuthorizationStore.consume): under a race, only
            // one of two simultaneous polls gets a result here, so a device code cannot mint two
            // token families.
            case APPROVED -> new DeviceCodeFlowContext(client,
                    deviceAuthorizationStore.consume(authorization.deviceCodeHash())
                            .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_GRANT,
                                    "Device code unknown, expired, or already used")));
        };
    }

    /**
     * The poll gate is consulted ONLY while the authorization is pending, and §3.5 is what puts
     * it there: {@code slow_down} is defined as "a variant of {@code authorization_pending}",
     * i.e. an answer to a client that is waiting. Checking the interval ahead of the status
     * instead would mean a device that polled a little early during the seconds the user was
     * clicking "Allow" got {@code slow_down} rather than its tokens — punished for one fast poll
     * at the only moment in the flow where it had actually succeeded. Polling an approved code
     * needs no throttle anyway: the code is single-use, so there is exactly one such poll.
     */
    private DeviceGrantException stillWaiting(DeviceAuthorization authorization, Instant now) {
        DevicePollDecision decision = deviceAuthorizationStore.registerPoll(authorization, now);
        if (decision.tooSoon()) {
            return new DeviceGrantException(DeviceGrantException.Error.SLOW_DOWN,
                    "Polling faster than the interval — wait at least "
                            + decision.interval().toSeconds() + " seconds");
        }
        return new DeviceGrantException(DeviceGrantException.Error.AUTHORIZATION_PENDING,
                "The user has not yet completed authorization");
    }

    @Override
    protected User authenticate(DeviceCodeFlowContext context) {
        return userRepository.findById(context.authorization().userId())
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.SERVER_ERROR,
                        "User referenced by the device authorization no longer exists"));
    }

    @Override
    protected void authorize(User user, DeviceCodeFlowContext context) {
        if (!context.client().allowsAllScopes(context.authorization().requestedScope())) {
            // Defense in depth: the client's permissions may have changed between
            // /device_authorization and the poll that finally succeeded — a window measured in
            // minutes here, rather than the seconds an authorization code lives.
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE,
                    "Scope from the device authorization exceeds the client's current permissions");
        }
    }

    @Override
    protected TokenResponse buildTokens(User user, DeviceCodeFlowContext context) {
        DeviceAuthorization authorization = context.authorization();
        SignedJwt accessToken = accessTokenIssuer.issue(user.id().toString(), context.client().clientId(),
                authorization.requestedScope());

        // Only when the client actually holds the grant. A device that cannot refresh has to
        // walk its user back to the verification page every time the access token expires, so
        // this is the grant that most wants a refresh token — but handing one to a client
        // registered without refresh_token would create a credential it is not allowed to
        // redeem, which is worse than not having one.
        // null binding: DPoP (RFC 9449) is not wired into this grant. The device polls the token
        // endpoint from a machine that may have no key material set up, and RFC 8628 has no way
        // to carry a proof through the user-facing half of the flow, so binding here would be
        // half a guarantee. The other three grants bind normally.
        String refreshToken = context.client().supportsGrantType(GrantType.REFRESH_TOKEN)
                ? refreshTokenIssuer.issueNew(context.client().clientId(), user.id(),
                        authorization.requestedScope(), authorization.authenticatedAt(), null).rawValue()
                : null;

        publishTokenIssued(context.client().clientId(), user.id().toString(), accessToken.jwtId(),
                GrantType.DEVICE_CODE.wireValue());

        return new TokenResponse(accessToken.compact(),
                accessToken.expiresInSeconds(),
                refreshToken, authorization.requestedScope(), user.id(), context.client().clientId(),
                // No nonce: that is an OIDC front-channel parameter, and this grant has no
                // front channel to replay it through.
                null, authorization.authenticatedAt());
    }
}
