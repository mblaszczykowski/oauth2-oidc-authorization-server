package com.oauthserver.web.token;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.flows.RefreshTokenReuseException;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.TokenRequest;
import com.oauthserver.oidc.IdTokenService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TokenEndpointService {
  private final TokenGrantStrategyFactory factory;
  private final IdTokenService idTokens;
  private final UserRepository users;

  public TokenEndpointService(
      TokenGrantStrategyFactory factory, IdTokenService idTokens, UserRepository users) {
    this.factory = factory;
    this.idTokens = idTokens;
    this.users = users;
  }

  @Transactional(noRollbackFor = RefreshTokenReuseException.class)
  public Map<String, Object> issue(TokenRequest request) {
    var result = factory.resolve(request.grantType()).issueTokens(request);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("access_token", result.accessToken());
    body.put("token_type", "Bearer");
    body.put("expires_in", result.expiresInSeconds());
    if (result.refreshToken() != null) body.put("refresh_token", result.refreshToken());
    body.put("scope", Scopes.serialize(result.scope()));
    if (result.scope().contains("openid") && result.userId() != null) {
      var user =
          users
              .findById(result.userId())
              .orElseThrow(
                  () -> new OAuthException(OAuthErrorCode.SERVER_ERROR, "User does not exist"));
      var token =
          idTokens.issue(
              user, result.clientId(), result.nonce(), result.authTime(), result.scope());
      body.put("id_token", token.compact());
    }
    return body;
  }
}
