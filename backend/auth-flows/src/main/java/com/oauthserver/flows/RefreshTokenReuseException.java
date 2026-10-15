package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

/** A rejected refresh whose defensive family revocation must be committed. */
public final class RefreshTokenReuseException extends OAuthException {
  public RefreshTokenReuseException() {
    super(OAuthErrorCode.INVALID_GRANT, "Unknown refresh_token");
  }
}
