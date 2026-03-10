package com.oauthserver.flows;

public interface TokenGrantStrategyFactory {
    /** @throws com.oauthserver.core.exception.OAuthException(UNSUPPORTED_GRANT_TYPE) when unknown/unsupported. */
    TokenGrantStrategy resolve(String rawGrantType);
}
