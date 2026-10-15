package com.oauthserver.flows;

import com.oauthserver.core.model.TokenEndpointAuthMethod;

public record TokenRequest(
    String grantType,
    String clientId,
    String clientSecret,
    String code,
    String redirectUri,
    String codeVerifier,
    String refreshToken,
    String deviceCode,
    String scope,
    TokenEndpointAuthMethod authMethod) {
  public TokenRequest(
      String grantType,
      String clientId,
      String clientSecret,
      String code,
      String redirectUri,
      String codeVerifier,
      String refreshToken,
      String deviceCode,
      String scope) {
    this(
        grantType,
        clientId,
        clientSecret,
        code,
        redirectUri,
        codeVerifier,
        refreshToken,
        deviceCode,
        scope,
        null);
  }
}
