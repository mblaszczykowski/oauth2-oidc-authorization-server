package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

/**
 * Dokładne (exact-match) porównanie redirect_uri z listą zarejestrowaną dla klienta — bez
 * normalizacji, bez prefix/wildcard matching (obrona przed open redirect, ADR-0004). To jest ostatni handler, którego
 * błąd NIE MOŻE zostać zakomunikowany przez redirect: dopiero PO nim ufamy redirect_uri.
 */
public final class RedirectUriValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        // Guard na null MUSI być przed hasExactRedirectUri: Client.redirectUris to Set.copyOf(...),
        // a niemutowalne kolekcje JDK rzucają NPE na contains(null) (zweryfikowane empirycznie).
        // Bez tego najczęstsza pomyłka klienta — pominięty redirect_uri — dawała 500 z whitelabel
        // error page zamiast invalid_request, omijając cały OAuthExceptionHandler.
        if (context.redirectUri() == null || context.redirectUri().isBlank()
                || !context.resolvedClient().hasExactRedirectUri(context.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "redirect_uri nie pasuje dokładnie do zarejestrowanej wartości", false);
        }
    }
}
