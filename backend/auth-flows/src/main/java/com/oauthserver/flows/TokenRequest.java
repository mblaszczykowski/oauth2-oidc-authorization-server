package com.oauthserver.flows;

/** Raw data from POST /token — fields unused by a given grant_type stay {@code null}. */
public record TokenRequest(
        String grantType,
        String clientId,
        String clientSecret,
        String code,
        String redirectUri,
        String codeVerifier,
        String refreshToken,
        /** RFC 8628 §3.4 names this parameter {@code device_code}, NOT {@code code}. Reusing
         *  {@code code} would have worked for our own client and rejected every conformant
         *  device with invalid_request. */
        String deviceCode,
        String scope
) {
}
