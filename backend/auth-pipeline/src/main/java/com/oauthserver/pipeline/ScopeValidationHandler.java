package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.util.Scopes;

import java.util.Set;

/**
 * RFC 6749 §3.3 wymaga, żeby serwer albo zastosował udokumentowany scope domyślny, albo
 * odrzucił żądanie — ciche przyznanie PUSTEGO zakresu nie jest żadną z tych opcji, a dokładnie
 * to działo się wcześniej: klient dostawał token, który nie autoryzuje niczego, bez żadnego
 * błędu wyjaśniającego dlaczego.
 */
public final class ScopeValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        Set<String> requestedScope = Scopes.parse(context.rawScope());
        if (requestedScope.isEmpty()) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "scope jest wymagane");
        }
        if (!context.resolvedClient().allowsAllScopes(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE,
                    "Żądany scope wykracza poza dozwolony dla tego klienta");
        }
        context.setRequestedScope(requestedScope);
    }
}
