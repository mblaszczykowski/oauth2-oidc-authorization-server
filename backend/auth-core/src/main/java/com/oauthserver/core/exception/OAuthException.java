package com.oauthserver.core.exception;

/**
 * Wyjątek domenowy nośny dla błędu OAuth. {@code redirectable=false} oznacza, że błąd
 * NIE MOŻE zostać zakomunikowany przez redirect do redirect_uri klienta (np. nieznany
 * client_id albo redirect_uri niedopasowany do rejestracji) — to jest obrona przed open
 * redirect z plan.md §6.2. Kontroler w auth-web musi to rozróżnienie uszanować: gdy
 * redirectable=false, renderuje błąd bezpośrednio, nigdy jako 302.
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
