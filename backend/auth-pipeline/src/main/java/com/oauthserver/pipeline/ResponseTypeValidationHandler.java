package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.GrantType;

/**
 * OAuth 2.1 doesn't know response_type=token (implicit) — the only value allowed is "code".
 * Also checks that the client is actually permitted to use the authorization_code grant.
 * From this handler onward, errors MAY be returned via redirect — redirect_uri is now trusted.
 */
public final class ResponseTypeValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        if (!"code".equals(context.responseType())) {
            throw new OAuthException(OAuthErrorCode.UNSUPPORTED_RESPONSE_TYPE,
                    "Only response_type=code is supported (OAuth 2.1 removes the implicit grant)");
        }
        if (!context.resolvedClient().supportsGrantType(GrantType.AUTHORIZATION_CODE)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT,
                    "Client is not granted the authorization_code grant");
        }
    }
}
