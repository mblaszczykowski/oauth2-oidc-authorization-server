package com.oauthserver.flows;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

/** RFC 6749 §4.4 — service-to-service, bez użytkownika. Nie wydaje refresh tokena: przy
 *  service-to-service prościej i bezpieczniej po prostu poprosić o nowy access token. */
// Nie "final" — patrz komentarz w AuthorizationCodeFlow (CGLIB proxy dla @Transactional).
public class ClientCredentialsFlow extends AbstractTokenFlow<ClientCredentialsFlowContext, Client> {

    private final ClientAuthenticator clientAuthenticator;
    private final AccessTokenIssuer accessTokenIssuer;
    private final AuthEventPublisher eventPublisher;
    private final Clock clock;

    public ClientCredentialsFlow(ClientAuthenticator clientAuthenticator, AccessTokenIssuer accessTokenIssuer,
                                  AuthEventPublisher eventPublisher, Clock clock) {
        this.clientAuthenticator = clientAuthenticator;
        this.accessTokenIssuer = accessTokenIssuer;
        this.eventPublisher = eventPublisher;
        this.clock = clock;
    }

    @Override
    public GrantType grantType() {
        return GrantType.CLIENT_CREDENTIALS;
    }

    @Override
    protected ClientCredentialsFlowContext validate(TokenRequest request) {
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.confidential()) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT,
                    "client_credentials wymaga confidential clienta (public client nie ma sekretu do uwierzytelnienia)");
        }
        if (!client.supportsGrantType(GrantType.CLIENT_CREDENTIALS)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Klient nie ma client_credentials grant");
        }
        Set<String> requestedScope = (request.scope() == null || request.scope().isBlank())
                ? client.allowedScopes()
                : Scopes.parse(request.scope());
        if (!client.allowsAllScopes(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Żądany scope wykracza poza uprawnienia klienta");
        }
        return new ClientCredentialsFlowContext(client, requestedScope);
    }

    @Override
    protected Client authenticate(ClientCredentialsFlowContext context) {
        return context.client(); // principal to sam klient — nie ma end-usera
    }

    @Override
    protected void authorize(Client principal, ClientCredentialsFlowContext context) {
        // scope zwalidowany już w validate(); brak dodatkowej autoryzacji bez end-usera
    }

    @Override
    protected TokenResponse buildTokens(Client client, ClientCredentialsFlowContext context) {
        SignedJwt accessToken = accessTokenIssuer.issue(client.clientId(), client.clientId(), context.scope(),
                Map.of("client_id", client.clientId()));

        eventPublisher.publish(new AuthEvent.TokenIssued(client.clientId(), null,
                accessToken.jwtId(), "client_credentials", clock.instant()));

        return new TokenResponse(accessToken.compact(),
                Duration.between(accessToken.issuedAt(), accessToken.expiresAt()).toSeconds(),
                null, context.scope(), null, client.clientId(), null);
    }
}
