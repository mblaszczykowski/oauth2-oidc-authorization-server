package com.oauthserver.core.exception;

/** Kody błędów z RFC 6749 §4.1.2.1 (/authorize) i §5.2 (/token), plus rozszerzenia OIDC. */
public enum OAuthErrorCode {
    INVALID_REQUEST("invalid_request", 400),
    INVALID_CLIENT("invalid_client", 401),
    INVALID_GRANT("invalid_grant", 400),
    INVALID_SCOPE("invalid_scope", 400),
    UNAUTHORIZED_CLIENT("unauthorized_client", 400),
    UNSUPPORTED_GRANT_TYPE("unsupported_grant_type", 400),
    UNSUPPORTED_RESPONSE_TYPE("unsupported_response_type", 400),
    ACCESS_DENIED("access_denied", 400),
    SERVER_ERROR("server_error", 500),
    TEMPORARILY_UNAVAILABLE("temporarily_unavailable", 503),
    /** RFC 6750 §3.1 (Bearer Token Usage) — token brakujący/niepoprawny/wygasły/odwołany na /userinfo. */
    INVALID_TOKEN("invalid_token", 401);

    private final String wireValue;
    private final int defaultHttpStatus;

    OAuthErrorCode(String wireValue, int defaultHttpStatus) {
        this.wireValue = wireValue;
        this.defaultHttpStatus = defaultHttpStatus;
    }

    public String wireValue() {
        return wireValue;
    }

    public int defaultHttpStatus() {
        return defaultHttpStatus;
    }
}
