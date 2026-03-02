package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;

/**
 * Pierwszy handler w łańcuchu. Błąd tutaj (nieznany client_id) NIE MOŻE zostać zwrócony przez
 * redirect — nie mamy jeszcze zaufanego redirect_uri (obrona przed open redirect, ADR-0004) — dlatego
 * {@code redirectable=false}.
 */
public final class ClientValidationHandler extends AbstractAuthorizeRequestHandler {

    private final ClientRepository clientRepository;

    public ClientValidationHandler(ClientRepository clientRepository) {
        this.clientRepository = clientRepository;
    }

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        Client client = clientRepository.findByClientId(context.clientId())
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                        "Nieznany client_id", false));
        context.setResolvedClient(client);
    }
}
