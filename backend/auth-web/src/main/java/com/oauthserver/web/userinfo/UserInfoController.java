package com.oauthserver.web.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.oidc.UserInfoService;
import org.springframework.beans.factory.annotation.Value;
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

    private final JwtVerifier jwtVerifier;
    private final TokenRevocationStore revocationStore;
    private final UserInfoService userInfoService;
    private final UserRepository userRepository;
    private final String issuer;

    public UserInfoController(JwtVerifier jwtVerifier, TokenRevocationStore revocationStore,
                               UserInfoService userInfoService, UserRepository userRepository,
                               @Value("${oauth.issuer}") String issuer) {
        this.jwtVerifier = jwtVerifier;
        this.revocationStore = revocationStore;
        this.userInfoService = userInfoService;
        this.userRepository = userRepository;
        this.issuer = issuer;
    }

    // OIDC Core 1.0 §5.3.1: the endpoint MUST support both GET and POST.
    @RequestMapping(value = "/userinfo", method = {RequestMethod.GET, RequestMethod.POST})
    public Map<String, Object> userinfo(@RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Missing Authorization: Bearer <token> header");
        }
        String token = authorizationHeader.substring(7).trim();

        JWTClaimsSet claims;
        try {
            // JwtType.ACCESS_TOKEN: without pinning the type, an ID token used to pass through
            // here as a Bearer token (same iss, aud and signing key) — RFC 9068.
            claims = jwtVerifier.verify(token, issuer, null, JwtType.ACCESS_TOKEN);
        } catch (JwtVerificationException e) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, e.getMessage());
        }

        String jti = claims.getJWTID();
        if (jti != null && revocationStore.isRevoked(jti)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token has been revoked");
        }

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
