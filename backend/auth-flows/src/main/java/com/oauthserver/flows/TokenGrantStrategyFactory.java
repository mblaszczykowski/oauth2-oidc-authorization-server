package com.oauthserver.flows;

public interface TokenGrantStrategyFactory {

  TokenGrantStrategy resolve(String rawGrantType);
}
