package com.oauthserver.web.security;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.jwt.JwtVerificationException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Turns an {@code Authorization} header into verified access-token claims.
 * <p>
 * Everything an endpoint must check before believing a token lives here, in one order, once:
 * the scheme, the signature, the RFC 9068 type, revocation, and — when the token is
 * sender-constrained — the DPoP binding. There are two callers today ({@code /userinfo} and the
 * {@code /admin/**} filter) and they used to be one; the moment there were two, the checks
 * needed a single home, because the failure mode of a second copy is not a compile error but an
 * endpoint that quietly enforces less than the other one.
 */
@Component
public class AccessTokenAuthenticator {

    private static final String BEARER = "Bearer ";
    private static final String DPOP = "DPoP ";

    private final JwtVerifier jwtVerifier;
    private final TokenRevocationStore revocationStore;
    private final DPoPVerifier dpopVerifier;
    private final String issuer;

    public AccessTokenAuthenticator(JwtVerifier jwtVerifier, TokenRevocationStore revocationStore,
                                     DPoPVerifier dpopVerifier, @Value("${oauth.issuer}") String issuer) {
        this.jwtVerifier = jwtVerifier;
        this.revocationStore = revocationStore;
        this.dpopVerifier = dpopVerifier;
        this.issuer = issuer;
    }

    /**
     * @param path the endpoint's path, used to rebuild the {@code htu} a DPoP proof is checked
     *             against — see {@link DPoPVerifier} for why it is not taken from the request
     * @throws OAuthException with {@link OAuthErrorCode#INVALID_TOKEN} for anything unusable
     */
    public JWTClaimsSet authenticate(HttpServletRequest request, String authorizationHeader,
                                      String dpopProof, String path) {
        boolean dpopScheme = startsWithIgnoringCase(authorizationHeader, DPOP);
        boolean bearerScheme = startsWithIgnoringCase(authorizationHeader, BEARER);
        if (!dpopScheme && !bearerScheme) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN,
                    "Missing Authorization: Bearer <token> or DPoP <token> header");
        }
        String token = authorizationHeader.substring(dpopScheme ? DPOP.length() : BEARER.length()).trim();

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

        requireProofOfPossession(claims, request, dpopProof, token, dpopScheme, path);
        return claims;
    }

    /**
     * RFC 9449 §7.1 — a token carrying {@code cnf.jkt} is only valid from the holder of that key.
     * <p>
     * Driven by the TOKEN, not by how the caller framed the request: if the token is bound, a
     * proof is mandatory whichever scheme the header used. Letting {@code Bearer <bound-token>}
     * through would make the binding opt-out at the attacker's discretion, which is no binding.
     */
    private void requireProofOfPossession(JWTClaimsSet claims, HttpServletRequest request, String dpopProof,
                                           String token, boolean dpopScheme, String path) {
        String boundThumbprint = boundKeyThumbprint(claims);
        if (boundThumbprint == null) {
            return; // an ordinary bearer token
        }
        if (!dpopScheme) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN,
                    "This token is DPoP-bound and must be presented with the DPoP scheme");
        }
        String presented = dpopVerifier.verifyForResource(dpopProof, request.getMethod(), path, token);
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

    private static boolean startsWithIgnoringCase(String header, String scheme) {
        return header != null && header.regionMatches(true, 0, scheme, 0, scheme.length());
    }
}
