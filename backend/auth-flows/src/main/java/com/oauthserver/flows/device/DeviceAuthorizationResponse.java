package com.oauthserver.flows.device;

public record DeviceAuthorizationResponse(
    String deviceCode,
    String userCode,
    String verificationUri,
    String verificationUriComplete,
    long expiresInSeconds,
    long intervalSeconds) {}
