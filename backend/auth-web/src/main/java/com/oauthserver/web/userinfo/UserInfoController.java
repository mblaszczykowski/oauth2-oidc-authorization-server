package com.oauthserver.web.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.HttpServletRequest;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.web.security.AccessTokenAuthenticator;
import com.oauthserver.oidc.UserInfoService;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.text.ParseException;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** OIDC Core 1.0 §5.3 — GET /userinfo. Authorized via Bearer JWT, no session/cookie. */
@RestController
public class UserInfoController {

    private final UserInfoService userInfoService;
    private final UserRepository userRepository;
    private final AccessTokenAuthenticator accessTokenAuthenticator;

    public UserInfoController(AccessTokenAuthenticator accessTokenAuthenticator,
                               UserInfoService userInfoService, UserRepository userRepository) {
        this.accessTokenAuthenticator = accessTokenAuthenticator;
        this.userInfoService = userInfoService;
        this.userRepository = userRepository;
    }

    // OIDC Core 1.0 §5.3.1: the endpoint MUST support both GET and POST.
    @RequestMapping(value = "/userinfo", method = {RequestMethod.GET, RequestMethod.POST})
    public Map<String, Object> userinfo(HttpServletRequest request,
                                         @RequestHeader(value = "Authorization", required = false) String authorizationHeader,
                                         @RequestHeader(value = "DPoP", required = false) String dpopProof) {
        JWTClaimsSet claims = accessTokenAuthenticator.authenticate(request, authorizationHeader, dpopProof, "/userinfo");

        try {
            Set<String> scope = Scopes.parse(claims.getStringClaim("scope"));
            // OIDC Core §5.3.1: /userinfo is an OpenID Connect resource, so a token without
            // `openid` is not entitled to it — a token with only `profile` used to get claims
            // here regardless.
            if (!scope.contains("openid")) {
                throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token is missing the openid scope");
            }
            UUID userId = UUID.fromString(claims.getSubject());
            User user = userRepository.findById(userId)
                    .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_TOKEN, "User does not exist"));
            return userInfoService.claims(user, scope);
        } catch (ParseException | IllegalArgumentException e) {
            // IllegalArgumentException: "sub" isn't a user UUID — a client_credentials token
            // reached /userinfo despite having no end-user; treated as an invalid token.
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token does not represent a user");
        }
    }
}
