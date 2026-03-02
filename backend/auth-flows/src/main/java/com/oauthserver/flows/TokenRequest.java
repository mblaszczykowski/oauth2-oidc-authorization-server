package com.oauthserver.flows;

/** Surowe dane z POST /token — pola nieużywane przez dany grant_type zostają {@code null}. */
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
