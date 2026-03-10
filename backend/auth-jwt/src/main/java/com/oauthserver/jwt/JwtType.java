package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEObjectType;

/**
 * Distinguishes token type via the {@code typ} header — RFC 9068 §2.1 for access tokens.
 * <p>
 * Without this, access tokens and ID tokens were INDISTINGUISHABLE: same {@code iss}, same
 * {@code aud} (= client_id), same signing key, same {@code typ: JWT}. So an ID token would
 * pass as a Bearer token at /userinfo and be reported as {@code active: true} by
 * /token/introspect. Resource endpoints now pin the expected type.
 */
public enum JwtType {

    /** RFC 9068 — access token issued by /token. */
    ACCESS_TOKEN(new JOSEObjectType("at+jwt")),

    /** OIDC Core — ID token; typ stays the generic "JWT", since that's what RP libraries expect. */
    ID_TOKEN(JOSEObjectType.JWT);

    private final JOSEObjectType headerType;

    JwtType(JOSEObjectType headerType) {
        this.headerType = headerType;
    }

    public JOSEObjectType headerType() {
        return headerType;
    }
}
