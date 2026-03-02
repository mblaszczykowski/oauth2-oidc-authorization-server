package com.oauthserver.flows;

import com.oauthserver.core.model.GrantType;

/** Strategy pattern (plan.md §4) — jeden interfejs, po jednej implementacji na grant_type. */
public interface TokenGrantStrategy {
    GrantType grantType();

    TokenResponse issueTokens(TokenRequest request);
}
