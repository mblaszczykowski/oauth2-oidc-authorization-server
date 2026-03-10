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
        String scope
) {
}
