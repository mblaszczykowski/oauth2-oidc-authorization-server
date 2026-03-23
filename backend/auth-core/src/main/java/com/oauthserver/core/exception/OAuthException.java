package com.oauthserver.core.exception;

public class OAuthException extends RuntimeException {

  private final OAuthErrorCode errorCode;
  private final boolean redirectable;

  public OAuthException(OAuthErrorCode errorCode, String message) {
    this(errorCode, message, true);
  }

  public OAuthException(OAuthErrorCode errorCode, String message, boolean redirectable) {
    super(message);
    this.errorCode = errorCode;
    this.redirectable = redirectable;
  }

  public OAuthErrorCode errorCode() {
    return errorCode;
  }

  public boolean isRedirectable() {
    return redirectable;
  }
}
