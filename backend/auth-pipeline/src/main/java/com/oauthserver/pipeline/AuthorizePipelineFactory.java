package com.oauthserver.pipeline;

import com.oauthserver.core.port.ClientRepository;

/** Składa łańcuch w ustalonej kolejności (plan.md §4): Client -> RedirectUri -> ResponseType
 *  -> Scope -> Pkce. Kolejność ma znaczenie — RedirectUri musi wykonać się zanim jakikolwiek
 *  handler mógłby zwrócić błąd przez redirect. */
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
