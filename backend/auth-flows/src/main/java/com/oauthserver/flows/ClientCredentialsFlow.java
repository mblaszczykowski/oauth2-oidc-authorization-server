package com.oauthserver.flows;

import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;
import java.util.Set;

/** RFC 6749 §4.4 — service-to-service, no user involved. Doesn't issue a refresh token: for
 *  service-to-service it's simpler and safer to just request a new access token. */
// Not "final" — see the comment in AuthorizationCodeFlow (CGLIB proxy for @Transactional).
public class ClientCredentialsFlow extends AbstractTokenFlow<ClientCredentialsFlowContext, Client> {

    private final ClientAuthenticator clientAuthenticator;
    private final AccessTokenIssuer accessTokenIssuer;

    public ClientCredentialsFlow(ClientAuthenticator clientAuthenticator, AccessTokenIssuer accessTokenIssuer,
                                  AuthEventPublisher eventPublisher, Clock clock) {
        super(eventPublisher, clock);
        this.clientAuthenticator = clientAuthenticator;
        this.accessTokenIssuer = accessTokenIssuer;
    }

    @Override
    public GrantType grantType() {
        return GrantType.CLIENT_CREDENTIALS;
    }

    @Override
    protected ClientCredentialsFlowContext resolveGrant(TokenRequest request) {
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.confidential()) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT,
                    "client_credentials requires a confidential client (a public client has no secret to authenticate with)");
        }
        if (!client.supportsGrantType(GrantType.CLIENT_CREDENTIALS)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the client_credentials grant");
        }
        Set<String> requestedScope = (request.scope() == null || request.scope().isBlank())
                ? client.allowedScopes()
                : Scopes.parse(request.scope());
        if (!client.allowsAllScopes(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Requested scope exceeds the client's permissions");
        }
        return new ClientCredentialsFlowContext(client, requestedScope, request.dpopKeyThumbprint());
    }

    @Override
    protected Client authenticate(ClientCredentialsFlowContext context) {
        return context.client(); // the principal is the client itself — there is no end user
    }

    @Override
    protected void authorize(Client principal, ClientCredentialsFlowContext context) {
        // scope already validated in resolveGrant(); no additional authorization needed without an end user
    }

    @Override
    protected TokenResponse buildTokens(Client client, ClientCredentialsFlowContext context) {
        SignedJwt accessToken = accessTokenIssuer.issue(client.clientId(), client.clientId(), context.scope(),
                context.dpopKeyThumbprint());

        publishTokenIssued(client.clientId(), null, accessToken.jwtId(), "client_credentials");

        return new TokenResponse(accessToken.compact(),
                accessToken.expiresInSeconds(),
                null, context.scope(), null, client.clientId(), null, null);
    }
}
