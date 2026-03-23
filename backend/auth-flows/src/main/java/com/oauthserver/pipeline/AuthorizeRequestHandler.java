package com.oauthserver.pipeline;

import com.oauthserver.core.port.ClientRepository;

public interface AuthorizeRequestHandler {
  void handle(AuthorizeRequestContext context);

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
