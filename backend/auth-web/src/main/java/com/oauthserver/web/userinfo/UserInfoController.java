package com.oauthserver.web.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.HttpServletRequest;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.web.security.DPoPVerifier;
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
    private final DPoPVerifier dpopVerifier;
    private final String issuer;

    public UserInfoController(JwtVerifier jwtVerifier, TokenRevocationStore revocationStore,
                               UserInfoService userInfoService, UserRepository userRepository,
                               DPoPVerifier dpopVerifier, @Value("${oauth.issuer}") String issuer) {
        this.jwtVerifier = jwtVerifier;
        this.revocationStore = revocationStore;
        this.userInfoService = userInfoService;
        this.userRepository = userRepository;
        this.dpopVerifier = dpopVerifier;
        this.issuer = issuer;
    }

    // OIDC Core 1.0 §5.3.1: the endpoint MUST support both GET and POST.
    @RequestMapping(value = "/userinfo", method = {RequestMethod.GET, RequestMethod.POST})
    public Map<String, Object> userinfo(HttpServletRequest request,
                                         @RequestHeader(value = "Authorization", required = false) String authorizationHeader,
                                         @RequestHeader(value = "DPoP", required = false) String dpopProof) {
        boolean dpopScheme = authorizationHeader != null && authorizationHeader.regionMatches(true, 0, "DPoP ", 0, 5);
        boolean bearerScheme = authorizationHeader != null && authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7);
        if (!dpopScheme && !bearerScheme) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN,
                    "Missing Authorization: Bearer <token> or DPoP <token> header");
        }
        String token = authorizationHeader.substring(dpopScheme ? 5 : 7).trim();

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

        requireProofOfPossession(claims, request, dpopProof, token, dpopScheme);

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

    /**
     * RFC 9449 §7.1 — a token carrying {@code cnf.jkt} is only valid from the holder of that key.
     * <p>
     * The check is driven by the TOKEN, not by how the caller framed the request: if the token is
     * bound, a proof is mandatory no matter which scheme the Authorization header used. Letting
     * {@code Bearer <bound-token>} through would make the binding opt-out at the attacker's
     * discretion, which is no binding at all.
     */
    private void requireProofOfPossession(JWTClaimsSet claims, HttpServletRequest request,
                                           String dpopProof, String token, boolean dpopScheme) {
        String boundThumbprint = boundKeyThumbprint(claims);
        if (boundThumbprint == null) {
            return; // an ordinary bearer token
        }
        if (!dpopScheme) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN,
                    "This token is DPoP-bound and must be presented with the DPoP scheme");
        }
        String presented = dpopVerifier.verifyForResource(dpopProof, request.getMethod(), "/userinfo", token);
        if (!boundThumbprint.equals(presented)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN,
                    "DPoP proof was made with a different key than the token is bound to");
        }
    }

    private static String boundKeyThumbprint(JWTClaimsSet claims) {
        Object confirmation = claims.getClaim("cnf");
        if (confirmation instanceof Map<?, ?> cnf && cnf.get("jkt") instanceof String jkt) {
            return jkt;
        }
        return null;
    }
}
