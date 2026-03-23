package com.oauthserver.web.security;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.jwt.JwtVerificationException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Turns an {@code Authorization} header into verified access-token claims.
 * <p>
 * Everything an endpoint must check before believing a token lives here, in one order, once:
 * the scheme, the signature, the RFC 9068 type, and revocation. There are two callers today
 * ({@code /userinfo} and the {@code /admin/**} filter) and they used to be one; the moment there
 * were two, the checks needed a single home, because the failure mode of a second copy is not a
 * compile error but an endpoint that quietly enforces less than the other one.
 */
@Component
public class AccessTokenAuthenticator {

    private static final String BEARER = "Bearer ";

    private final JwtVerifier jwtVerifier;
    private final TokenRevocationStore revocationStore;
    private final String issuer;

    public AccessTokenAuthenticator(JwtVerifier jwtVerifier, TokenRevocationStore revocationStore,
                                     @Value("${oauth.issuer}") String issuer) {
        this.jwtVerifier = jwtVerifier;
        this.revocationStore = revocationStore;
        this.issuer = issuer;
    }

    /**
     * @throws OAuthException with {@link OAuthErrorCode#INVALID_TOKEN} for anything unusable
     */
    public JWTClaimsSet authenticate(String authorizationHeader) {
        if (!startsWithIgnoringCase(authorizationHeader, BEARER)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN,
                    "Missing Authorization: Bearer <token> header");
        }
        String token = authorizationHeader.substring(BEARER.length()).trim();

        JWTClaimsSet claims;
        try {
            // JwtType.ACCESS_TOKEN: without pinning the type, an ID token passes as an access
            // token — same iss, same aud, same signing key (RFC 9068).
            claims = jwtVerifier.verify(token, issuer, null, JwtType.ACCESS_TOKEN);
        } catch (JwtVerificationException e) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, e.getMessage());
        }

        String jwtId = claims.getJWTID();
        if (jwtId != null && revocationStore.isRevoked(jwtId)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token has been revoked");
        }

        return claims;
    }

    private static boolean startsWithIgnoringCase(String header, String scheme) {
        return header != null && header.regionMatches(true, 0, scheme, 0, scheme.length());
    }
}
