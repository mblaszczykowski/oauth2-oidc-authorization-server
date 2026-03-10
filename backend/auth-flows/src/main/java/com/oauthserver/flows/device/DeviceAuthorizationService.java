package com.oauthserver.flows.device;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.flows.ClientAuthenticator;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;

/**
 * RFC 8628 §3.1–3.2 — {@code POST /device_authorization}.
 * <p>
 * The device-side half of the grant, and the reason the grant exists at all: a television, a
 * CLI or a printer has no browser to redirect and no keyboard worth typing a password on. It
 * asks the authorization server for a pair of codes over an authenticated back channel, shows
 * the short one to the user, and polls {@code /token} with the long one until the user has
 * dealt with it somewhere else entirely.
 * <p>
 * Two codes rather than one because they have opposite requirements: the device code is a
 * credential and must be unguessable, and the user code has to be readable off a screen and
 * retyped without a mistake. Neither could be both. The device code is stored as its SHA-256
 * only — the same treatment {@code AuthorizationCodeIssuer} gives authorization codes, and for
 * the same reason. It is SHA-256 rather than the peppered HMAC refresh tokens get, because
 * that pepper defends a value that sits in Postgres for 30 days; this one lives ten minutes in
 * Valkey and is gone.
 * <p>
 * The {@code /authorize}-side counterpart is {@link com.oauthserver.flows.authorize.AuthorizationRequestService},
 * and the back-channel-push counterpart is
 * {@link com.oauthserver.flows.authorize.PushedAuthorizationRequestService} (ADR-0006).
 */
public final class DeviceAuthorizationService {

    /**
     * A user code collision means two devices answer to one code, so the loser gets whatever
     * the winner was authorized for. With ~34 bits and a ten-minute window a single retry is
     * already overwhelming; the loop is bounded anyway, because "retry until it works" against
     * a store that is refusing every write is an infinite loop inside an HTTP request.
     */
    private static final int USER_CODE_ATTEMPTS = 5;

    private final ClientAuthenticator clientAuthenticator;
    private final DeviceAuthorizationStore store;
    private final String issuer;
    private final Duration ttl;
    private final Duration pollingInterval;
    private final Clock clock;

    public DeviceAuthorizationService(ClientAuthenticator clientAuthenticator, DeviceAuthorizationStore store,
                                       String issuer, Duration ttl, Duration pollingInterval, Clock clock) {
        this.clientAuthenticator = clientAuthenticator;
        this.store = store;
        this.issuer = issuer;
        this.ttl = ttl;
        this.pollingInterval = pollingInterval;
        this.clock = clock;
    }

    /**
     * Authenticates the client and starts a device authorization.
     * <p>
     * Client authentication is the same {@link ClientAuthenticator} the token endpoint uses,
     * per §3.1, and NOT the confidential-only variant: the typical device client is a public
     * one shipped inside firmware, which has no secret it could keep. What stops an arbitrary
     * caller from starting authorizations is the same thing that stops it at {@code /authorize} —
     * it has to name a registered client that is allowed this grant, and the user still has to
     * approve the request while looking at that client's name.
     */
    public DeviceAuthorizationResponse authorize(String clientId, String clientSecret, String rawScope) {
        Client client = clientAuthenticator.authenticate(clientId, clientSecret);
        if (!client.supportsGrantType(GrantType.DEVICE_CODE)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT,
                    "Client does not have the device_code grant", false);
        }

        Set<String> requestedScope = (rawScope == null || rawScope.isBlank())
                ? client.allowedScopes()
                : Scopes.parse(rawScope);
        if (!client.allowsAllScopes(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE,
                    "Requested scope exceeds the client's permissions", false);
        }

        String deviceCode = Hashes.randomToken();
        Instant now = clock.instant();

        for (int attempt = 0; attempt < USER_CODE_ATTEMPTS; attempt++) {
            String userCode = DeviceUserCodes.generate();
            DeviceAuthorization authorization = new DeviceAuthorization(
                    Hashes.sha256Hex(deviceCode), userCode, client.clientId(), requestedScope,
                    DeviceAuthorizationStatus.PENDING, null, null, null,
                    pollingInterval, null, now, now.plus(ttl));

            if (store.create(authorization, ttl)) {
                return new DeviceAuthorizationResponse(deviceCode, DeviceUserCodes.format(userCode),
                        verificationUri(), verificationUriComplete(userCode),
                        ttl.toSeconds(), pollingInterval.toSeconds());
            }
        }
        throw new OAuthException(OAuthErrorCode.SERVER_ERROR,
                "Could not allocate a unique user_code", false);
    }

    private String verificationUri() {
        return issuer + "/device";
    }

    /**
     * §3.3.1 — the same page with the code already filled in, which is what a device puts in a
     * QR code. Encoded rather than concatenated: the user code's alphabet happens to be
     * URL-safe today, and a query parameter built by string concatenation is how that stops
     * being true the moment the alphabet changes.
     */
    private String verificationUriComplete(String userCode) {
        return verificationUri() + "?user_code="
                + URLEncoder.encode(DeviceUserCodes.format(userCode), StandardCharsets.UTF_8);
    }
}
