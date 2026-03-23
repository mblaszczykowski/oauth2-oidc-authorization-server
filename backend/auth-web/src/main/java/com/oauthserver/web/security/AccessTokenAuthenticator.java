package com.oauthserver.web.security;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class AccessTokenAuthenticator {

  private static final String BEARER = "Bearer ";

  private final JwtVerifier jwtVerifier;
  private final TokenRevocationStore revocationStore;
  private final String issuer;

  public AccessTokenAuthenticator(
      JwtVerifier jwtVerifier,
      TokenRevocationStore revocationStore,
      @Value("${oauth.issuer}") String issuer) {
    this.jwtVerifier = jwtVerifier;
    this.revocationStore = revocationStore;
    this.issuer = issuer;
  }

  public JWTClaimsSet authenticate(String authorizationHeader) {
    if (!startsWithIgnoringCase(authorizationHeader, BEARER)) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_TOKEN, "Missing Authorization: Bearer <token> header");
    }
    String token = authorizationHeader.substring(BEARER.length()).trim();

    JWTClaimsSet claims;
    try {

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
