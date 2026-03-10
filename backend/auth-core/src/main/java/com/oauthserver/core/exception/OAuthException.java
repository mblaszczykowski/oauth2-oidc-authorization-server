package com.oauthserver.core.exception;

/**
 * Domain exception carrying an OAuth error. {@code redirectable=false} means the error
 * MUST NOT be communicated via a redirect to the client's redirect_uri (e.g. an unknown
 * client_id, or a redirect_uri that doesn't match the registration) — this is the open
 * redirect defense from ADR-0004. The controller in auth-web must honor this distinction:
 * when redirectable=false, it renders the error directly, never as a 302.
 */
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
