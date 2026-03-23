package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

public final class RedirectUriValidationHandler extends AbstractAuthorizeRequestHandler {

  @Override
  protected void doHandle(AuthorizeRequestContext context) {

    if (context.redirectUri() == null
        || context.redirectUri().isBlank()
        || !context.resolvedClient().hasExactRedirectUri(context.redirectUri())) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_REQUEST,
          "redirect_uri does not exactly match the registered value",
          false);
    }
  }
}
