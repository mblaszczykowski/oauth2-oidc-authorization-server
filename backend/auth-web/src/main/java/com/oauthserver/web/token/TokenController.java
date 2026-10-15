package com.oauthserver.web.token;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.TokenRequest;
import com.oauthserver.oidc.IdTokenService;
import com.oauthserver.web.security.ClientCredentials;
import java.time.Clock;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TokenController {

  private final TokenEndpointService endpoint;

  @org.springframework.beans.factory.annotation.Autowired
  public TokenController(TokenEndpointService endpoint) {
    this.endpoint = endpoint;
  }

  public TokenController(
      TokenGrantStrategyFactory factory,
      IdTokenService idTokens,
      UserRepository users,
      Clock clock) {
    this(new TokenEndpointService(factory, idTokens, users));
  }

  @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  public Map<String, Object> token(
      @RequestParam Map<String, String> form,
      @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
    ClientCredentials credentials =
        ClientCredentials.resolve(
            authorizationHeader, form.get("client_id"), form.get("client_secret"));

    if (form.get("grant_type") == null) {
      throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "grant_type is required");
    }

    TokenRequest request =
        new TokenRequest(
            form.get("grant_type"),
            credentials.clientId(),
            credentials.clientSecret(),
            form.get("code"),
            form.get("redirect_uri"),
            form.get("code_verifier"),
            form.get("refresh_token"),
            form.get("device_code"),
            form.get("scope"),
            credentials.authMethod());

    return endpoint.issue(request);
  }
}
