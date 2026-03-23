package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.util.Scopes;

import java.util.Set;

/**
 * RFC 6749 §3.3 requires the server to either apply a documented default scope or reject the
 * request — silently granting an EMPTY scope is neither of those, and that's exactly what used
 * to happen: the client got a token that authorized nothing, with no error explaining why.
 */
public final class ScopeValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        Set<String> requestedScope = Scopes.parse(context.rawScope());
        if (requestedScope.isEmpty()) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "scope is required");
        }
        if (!context.resolvedClient().allowsAllScopes(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE,
                    "Requested scope exceeds what is allowed for this client");
        }
        context.setRequestedScope(requestedScope);
    }
}
