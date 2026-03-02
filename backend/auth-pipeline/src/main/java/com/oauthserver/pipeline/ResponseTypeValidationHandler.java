package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.GrantType;

/**
 * OAuth 2.1 nie zna response_type=token (implicit) — jedyna dopuszczalna wartość to "code".
 * Sprawdza też, że klient w ogóle ma prawo używać authorization_code grant. Od tego handlera
 * w dół błędy MOGĄ wracać przez redirect — redirect_uri jest już zaufany.
 */
public final class ResponseTypeValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        if (!"code".equals(context.responseType())) {
            throw new OAuthException(OAuthErrorCode.UNSUPPORTED_RESPONSE_TYPE,
                    "Obsługiwane jest wyłącznie response_type=code (OAuth 2.1 usuwa implicit grant)");
        }
        if (!context.resolvedClient().supportsGrantType(GrantType.AUTHORIZATION_CODE)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT,
                    "Klient nie ma przyznanego authorization_code grant");
        }
    }
}
