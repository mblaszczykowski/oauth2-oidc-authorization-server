package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.util.Scopes;

import java.util.Set;

public final class ScopeValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        Set<String> requestedScope = Scopes.parse(context.rawScope());
        if (!context.resolvedClient().allowsAllScopes(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE,
                    "Żądany scope wykracza poza dozwolony dla tego klienta");
        }
        context.setRequestedScope(requestedScope);
    }
}
