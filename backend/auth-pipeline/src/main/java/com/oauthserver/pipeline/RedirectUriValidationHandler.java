package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

/**
 * Dokładne (exact-match) porównanie redirect_uri z listą zarejestrowaną dla klienta — bez
 * normalizacji, bez prefix/wildcard matching (plan.md §6.2). To jest ostatni handler, którego
 * błąd NIE MOŻE zostać zakomunikowany przez redirect: dopiero PO nim ufamy redirect_uri.
 */
public final class RedirectUriValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        if (!context.resolvedClient().hasExactRedirectUri(context.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "redirect_uri nie pasuje dokładnie do zarejestrowanej wartości", false);
        }
    }
}
