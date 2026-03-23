package com.oauthserver.pipeline;

import com.oauthserver.core.port.ClientRepository;

/** Assembles the chain in a fixed order (ADR-0006): Client -> RedirectUri -> ResponseType
 *  -> Scope -> Pkce. Order matters — RedirectUri must run before any handler could return
 *  an error via redirect. */
public final class AuthorizePipelineFactory {

    private final ClientRepository clientRepository;

    public AuthorizePipelineFactory(ClientRepository clientRepository) {
        this.clientRepository = clientRepository;
    }

    public AuthorizeRequestHandler build() {
        AbstractAuthorizeRequestHandler client = new ClientValidationHandler(clientRepository);
        AbstractAuthorizeRequestHandler redirectUri = new RedirectUriValidationHandler();
        AbstractAuthorizeRequestHandler responseType = new ResponseTypeValidationHandler();
        AbstractAuthorizeRequestHandler scope = new ScopeValidationHandler();
        AbstractAuthorizeRequestHandler pkce = new PkceValidationHandler();

        client.linkWith(redirectUri).linkWith(responseType).linkWith(scope).linkWith(pkce);
        return client;
    }
}
