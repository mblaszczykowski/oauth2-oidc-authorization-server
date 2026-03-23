package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.util.Scopes;
import java.util.Set;

public final class ScopeValidationHandler extends AbstractAuthorizeRequestHandler {

  @Override
  protected void doHandle(AuthorizeRequestContext context) {
    Set<String> requestedScope = Scopes.parse(context.rawScope());
    if (requestedScope.isEmpty()) {
      throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "scope is required");
    }
    if (!context.resolvedClient().allowsAllScopes(requestedScope)) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_SCOPE, "Requested scope exceeds what is allowed for this client");
    }
    context.setRequestedScope(requestedScope);
  }
}
