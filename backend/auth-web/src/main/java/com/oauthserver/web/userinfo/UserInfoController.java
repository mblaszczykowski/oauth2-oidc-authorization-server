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

/** OIDC Core 1.0 §5.3 — GET /userinfo. Autoryzacja przez Bearer JWT, bez sesji/cookie. */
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

    // OIDC Core 1.0 §5.3.1: endpoint MUSI obsługiwać GET oraz POST.
    @RequestMapping(value = "/userinfo", method = {RequestMethod.GET, RequestMethod.POST})
    public Map<String, Object> userinfo(@RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Brak nagłówka Authorization: Bearer <token>");
        }
        String token = authorizationHeader.substring(7).trim();

        JWTClaimsSet claims;
        try {
            // JwtType.ACCESS_TOKEN: bez przypięcia typu ID token przechodził tędy jako Bearer
            // (ten sam iss, aud i klucz podpisujący) — RFC 9068.
            claims = jwtVerifier.verify(token, issuer, null, JwtType.ACCESS_TOKEN);
        } catch (JwtVerificationException e) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, e.getMessage());
        }

        String jti = claims.getJWTID();
        if (jti != null && revocationStore.isRevoked(jti)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token odwołany");
        }

        try {
            Set<String> scope = Scopes.parse(claims.getStringClaim("scope"));
            // OIDC Core §5.3.1: /userinfo jest zasobem OpenID Connect, więc token bez `openid`
            // nie jest uprawniony — wcześniej token z samym `profile` dostawał tu claimy.
            if (!scope.contains("openid")) {
                throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token bez scope openid");
            }
            UUID userId = UUID.fromString(claims.getSubject());
            User user = userRepository.findById(userId)
                    .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Użytkownik nie istnieje"));
            return userInfoService.claims(user, scope);
        } catch (ParseException | IllegalArgumentException e) {
            // IllegalArgumentException: "sub" nie jest UUID-em usera — token client_credentials
            // trafił na /userinfo mimo braku end-usera; traktujemy jak niepoprawny token.
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token nie reprezentuje użytkownika");
        }
    }
}
