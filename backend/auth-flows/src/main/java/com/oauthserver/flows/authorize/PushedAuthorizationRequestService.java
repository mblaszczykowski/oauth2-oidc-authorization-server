package com.oauthserver.flows.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.PushedAuthorizationRequest;
import com.oauthserver.core.port.PushedAuthorizationRequestStore;
import com.oauthserver.flows.ClientAuthenticator;

import java.time.Clock;
import java.time.Duration;

/**
 * RFC 9126 — Pushed Authorization Requests.
 * <p>
 * The client sends the authorization request to the server directly, over an authenticated
 * back channel, and receives a short-lived {@code request_uri} to put in the browser's URL
 * instead. Three things improve at once:
 * <ul>
 *   <li>the request parameters never travel through the user agent, so they cannot be read from
 *       browser history, a {@code Referer} header, or a proxy log, and cannot be tampered with
 *       on the way to {@code /authorize};</li>
 *   <li>the client is AUTHENTICATED before the authorization request is even created, which the
 *       front channel cannot do;</li>
 *   <li>a request that would have been rejected at {@code /authorize} — and therefore only after
 *       the user had already been sent to the browser — is rejected immediately, as JSON.</li>
 * </ul>
 * The pushed parameters are stored verbatim and replayed into the normal {@code /authorize}
 * validation chain, so PAR does not create a second, subtly different notion of what a valid
 * authorization request is.
 */
public final class PushedAuthorizationRequestService {

    /** RFC 9126 §2.2 — the returned URI must be in the {@code urn:ietf:params:oauth:request_uri} space. */
    private static final String REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";

    private final ClientAuthenticator clientAuthenticator;
    private final PushedAuthorizationRequestStore store;
    private final Clock clock;
    private final Duration ttl;

    public PushedAuthorizationRequestService(ClientAuthenticator clientAuthenticator,
                                              PushedAuthorizationRequestStore store,
                                              Clock clock, Duration ttl) {
        this.clientAuthenticator = clientAuthenticator;
        this.store = store;
        this.clock = clock;
        this.ttl = ttl;
    }

    public Duration ttl() {
        return ttl;
    }

    /**
     * Authenticates the client and stores its authorization request.
     *
     * @param requestUriParam whatever the caller sent as {@code request_uri}; RFC 9126 §2.1
     *                        forbids it here, since a pushed request may not itself be a
     *                        reference to another pushed request
     */
    public PushedAuthorizationRequest push(String clientId, String clientSecret, String requestUriParam,
                                            String redirectUri, String responseType, String scope, String state,
                                            String codeChallenge, String codeChallengeMethod, String nonce) {
        if (requestUriParam != null) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "request_uri is not allowed in a pushed authorization request");
        }
        Client client = clientAuthenticator.authenticate(clientId, clientSecret);

        PushedAuthorizationRequest pushed = new PushedAuthorizationRequest(
                REQUEST_URI_PREFIX + Hashes.randomToken(),
                client.clientId(),
                redirectUri, responseType, scope, state,
                codeChallenge, codeChallengeMethod, nonce,
                clock.instant().plus(ttl));

        store.save(pushed, ttl);
        return pushed;
    }

    /**
     * Redeems a {@code request_uri} at {@code /authorize}. Single-use, and only by the client
     * that pushed it.
     *
     * @param clientId the {@code client_id} on the {@code /authorize} request. RFC 9126 §2.2
     *                 requires it to match: without the check, any client could quote another
     *                 client's {@code request_uri} and have the resulting code issued against
     *                 its own registration.
     */
    public PushedAuthorizationRequest consume(String requestUri, String clientId) {
        PushedAuthorizationRequest pushed = store.consume(requestUri)
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                        "request_uri is unknown, expired, or already used"));

        // Belt and braces alongside the Valkey TTL: an expired entry that Valkey has not yet
        // evicted must not be usable.
        if (!pushed.expiresAt().isAfter(clock.instant())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "request_uri has expired");
        }
        if (clientId != null && !pushed.clientId().equals(clientId)) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "request_uri was pushed by a different client");
        }
        return pushed;
    }
}
