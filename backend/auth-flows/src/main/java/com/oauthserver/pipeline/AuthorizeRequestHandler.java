package com.oauthserver.pipeline;

import com.oauthserver.core.port.ClientRepository;

/** Chain of Responsibility (ADR-0006): each handler can break the chain by throwing
 *  {@link com.oauthserver.core.exception.OAuthException}, or pass the request further along. */
public interface AuthorizeRequestHandler {
    void handle(AuthorizeRequestContext context);

    /** Assembles the chain in a fixed order: Client -> RedirectUri -> ResponseType -> Scope ->
     *  Pkce. Order matters — RedirectUri must run before any handler could return an error via
     *  redirect. */
    static AuthorizeRequestHandler chain(ClientRepository clientRepository) {
        AbstractAuthorizeRequestHandler client = new ClientValidationHandler(clientRepository);
        AbstractAuthorizeRequestHandler redirectUri = new RedirectUriValidationHandler();
        AbstractAuthorizeRequestHandler responseType = new ResponseTypeValidationHandler();
        AbstractAuthorizeRequestHandler scope = new ScopeValidationHandler();
        AbstractAuthorizeRequestHandler pkce = new PkceValidationHandler();

        client.linkWith(redirectUri).linkWith(responseType).linkWith(scope).linkWith(pkce);
        return client;
    }
}
