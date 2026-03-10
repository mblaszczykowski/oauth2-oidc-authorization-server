package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

/**
 * Exact-match comparison of redirect_uri against the client's registered list — no
 * normalization, no prefix/wildcard matching (defense against open redirect, ADR-0004). This
 * is the last handler whose error MUST NOT be communicated via redirect: only AFTER it do we
 * trust redirect_uri.
 */
public final class RedirectUriValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        // The null guard MUST come before hasExactRedirectUri: Client.redirectUris is
        // Set.copyOf(...), and JDK immutable collections throw NPE on contains(null)
        // (verified empirically). Without this, the most common client mistake — an omitted
        // redirect_uri — produced a 500 with the whitelabel error page instead of
        // invalid_request, bypassing OAuthExceptionHandler entirely.
        if (context.redirectUri() == null || context.redirectUri().isBlank()
                || !context.resolvedClient().hasExactRedirectUri(context.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "redirect_uri does not exactly match the registered value", false);
        }
    }
}
