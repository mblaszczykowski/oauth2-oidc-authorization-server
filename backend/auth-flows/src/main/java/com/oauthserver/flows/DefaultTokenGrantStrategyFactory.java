package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.GrantType;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Factory pattern (plan.md §4): wybiera {@link TokenGrantStrategy} na podstawie grant_type. */
public final class DefaultTokenGrantStrategyFactory implements TokenGrantStrategyFactory {

    private final Map<GrantType, TokenGrantStrategy> strategies;

    public DefaultTokenGrantStrategyFactory(List<TokenGrantStrategy> strategies) {
        this.strategies = strategies.stream()
                .collect(Collectors.toMap(TokenGrantStrategy::grantType, Function.identity()));
    }

    @Override
    public TokenGrantStrategy resolve(String rawGrantType) {
        GrantType grantType;
        try {
            grantType = GrantType.fromWireValue(rawGrantType);
        } catch (IllegalArgumentException e) {
            throw new OAuthException(OAuthErrorCode.UNSUPPORTED_GRANT_TYPE, "Nieznany grant_type: " + rawGrantType);
        }
        TokenGrantStrategy strategy = strategies.get(grantType);
        if (strategy == null) {
            throw new OAuthException(OAuthErrorCode.UNSUPPORTED_GRANT_TYPE, "grant_type nieobsługiwany: " + rawGrantType);
        }
        return strategy;
    }
}
