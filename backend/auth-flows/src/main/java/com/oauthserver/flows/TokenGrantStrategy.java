package com.oauthserver.flows;

import com.oauthserver.core.model.GrantType;

/** Strategy pattern (ADR-0006) — jeden interfejs, po jednej implementacji na grant_type. */
public interface TokenGrantStrategy {
    GrantType grantType();

    TokenResponse issueTokens(TokenRequest request);
}
