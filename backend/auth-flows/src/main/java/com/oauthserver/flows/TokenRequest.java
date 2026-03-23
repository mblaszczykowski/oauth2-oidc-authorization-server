package com.oauthserver.flows;

public record TokenRequest(
    String grantType,
    String clientId,
    String clientSecret,
    String code,
    String redirectUri,
    String codeVerifier,
    String refreshToken,
    String deviceCode,
    String scope) {}
