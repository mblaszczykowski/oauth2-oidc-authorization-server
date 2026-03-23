package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;

public final class ClientValidationHandler extends AbstractAuthorizeRequestHandler {

  private final ClientRepository clientRepository;

  public ClientValidationHandler(ClientRepository clientRepository) {
    this.clientRepository = clientRepository;
  }

  @Override
  protected void doHandle(AuthorizeRequestContext context) {
    Client client =
        clientRepository
            .findByClientId(context.clientId())
            .orElseThrow(
                () ->
                    new OAuthException(OAuthErrorCode.INVALID_REQUEST, "Unknown client_id", false));
    context.setResolvedClient(client);
  }
}
