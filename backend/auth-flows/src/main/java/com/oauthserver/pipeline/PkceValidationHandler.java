package com.oauthserver.pipeline;

import com.oauthserver.core.crypto.Pkce;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.CodeChallengeMethod;

public final class PkceValidationHandler extends AbstractAuthorizeRequestHandler {

  @Override
  protected void doHandle(AuthorizeRequestContext context) {
    if (context.codeChallenge() == null || context.codeChallenge().isBlank()) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_REQUEST,
          "code_challenge is required (PKCE is mandatory for all clients)");
    }
    if (context.rawCodeChallengeMethod() == null) {
      throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "code_challenge_method is required");
    }

    CodeChallengeMethod method;
    try {
      method = CodeChallengeMethod.fromWireValue(context.rawCodeChallengeMethod());
    } catch (IllegalArgumentException e) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_REQUEST,
          "Unknown code_challenge_method: " + context.rawCodeChallengeMethod());
    }
    if (method == CodeChallengeMethod.PLAIN) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_REQUEST,
          "code_challenge_method=plain is not supported — S256 is required");
    }
    context.setCodeChallengeMethod(method);
    if (!Pkce.isValidS256Challenge(context.codeChallenge())) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_REQUEST, "code_challenge must be a valid S256 challenge");
    }
  }
}
