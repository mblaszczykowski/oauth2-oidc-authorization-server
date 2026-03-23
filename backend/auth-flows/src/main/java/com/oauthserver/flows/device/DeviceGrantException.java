package com.oauthserver.flows.device;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

public class DeviceGrantException extends OAuthException {

  public enum Error {
    AUTHORIZATION_PENDING("authorization_pending", OAuthErrorCode.INVALID_GRANT),

    SLOW_DOWN("slow_down", OAuthErrorCode.INVALID_GRANT),

    EXPIRED_TOKEN("expired_token", OAuthErrorCode.INVALID_GRANT),

    ACCESS_DENIED("access_denied", OAuthErrorCode.ACCESS_DENIED);

    private final String wireValue;
    private final OAuthErrorCode fallback;

    Error(String wireValue, OAuthErrorCode fallback) {
      this.wireValue = wireValue;
      this.fallback = fallback;
    }

    public String wireValue() {
      return wireValue;
    }
  }

  private final Error error;

  public DeviceGrantException(Error error, String message) {

    super(error.fallback, message, false);
    this.error = error;
  }

  public Error error() {
    return error;
  }
}
