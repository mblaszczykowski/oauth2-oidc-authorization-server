package com.oauthserver.pipeline;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.CodeChallengeMethod;

/**
 * PKCE jest tu OBOWIĄZKOWE dla WSZYSTKICH klientów (nie tylko public) i WYŁĄCZNIE z
 * code_challenge_method=S256 — "plain" jest świadomie odrzucane. Uzasadnienie: ADR-0004 /
 * plan.md §6.1 (obrona w głębi także dla confidential clients, zgodność z duchem OAuth 2.1).
 */
public final class PkceValidationHandler extends AbstractAuthorizeRequestHandler {

    @Override
    protected void doHandle(AuthorizeRequestContext context) {
        if (context.codeChallenge() == null || context.codeChallenge().isBlank()) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "code_challenge jest wymagane (PKCE obowiązkowe dla wszystkich klientów)");
        }
        if (context.rawCodeChallengeMethod() == null) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "code_challenge_method jest wymagane");
        }

        CodeChallengeMethod method;
        try {
            method = CodeChallengeMethod.fromWireValue(context.rawCodeChallengeMethod());
        } catch (IllegalArgumentException e) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "Nieznane code_challenge_method: " + context.rawCodeChallengeMethod());
        }
        if (method == CodeChallengeMethod.PLAIN) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST,
                    "code_challenge_method=plain nie jest obsługiwane — wymagane S256 (patrz ADR-0004)");
        }
        context.setCodeChallengeMethod(method);
    }
}
