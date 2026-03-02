package com.oauthserver.flows;

public interface TokenGrantStrategyFactory {
    /** @throws com.oauthserver.core.exception.OAuthException(UNSUPPORTED_GRANT_TYPE) gdy nieznany/nieobsługiwany. */
    TokenGrantStrategy resolve(String rawGrantType);
}
