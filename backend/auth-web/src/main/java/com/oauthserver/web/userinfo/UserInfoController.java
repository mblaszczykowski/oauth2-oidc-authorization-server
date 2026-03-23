package com.oauthserver.web.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.oidc.UserInfoService;
import com.oauthserver.web.security.AccessTokenAuthenticator;
import java.text.ParseException;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserInfoController {

  private final UserInfoService userInfoService;
  private final UserRepository userRepository;
  private final AccessTokenAuthenticator accessTokenAuthenticator;

  public UserInfoController(
      AccessTokenAuthenticator accessTokenAuthenticator,
      UserInfoService userInfoService,
      UserRepository userRepository) {
    this.accessTokenAuthenticator = accessTokenAuthenticator;
    this.userInfoService = userInfoService;
    this.userRepository = userRepository;
  }

  @RequestMapping(
      value = "/userinfo",
      method = {RequestMethod.GET, RequestMethod.POST})
  public Map<String, Object> userinfo(
      @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
    JWTClaimsSet claims = accessTokenAuthenticator.authenticate(authorizationHeader);

    try {
      Set<String> scope = Scopes.parse(claims.getStringClaim("scope"));

      if (!scope.contains("openid")) {
        throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token is missing the openid scope");
      }
      UUID userId = UUID.fromString(claims.getSubject());
      User user =
          userRepository
              .findById(userId)
              .orElseThrow(
                  () -> new OAuthException(OAuthErrorCode.INVALID_TOKEN, "User does not exist"));
      return userInfoService.claims(user, scope);
    } catch (ParseException | IllegalArgumentException e) {

      throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token does not represent a user");
    }
  }
}
