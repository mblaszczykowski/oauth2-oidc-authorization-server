package com.oauthserver.flows;

import com.oauthserver.core.model.GrantType;

public interface TokenGrantStrategy {
  GrantType grantType();

  TokenResponse issueTokens(TokenRequest request);
}
