package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEObjectType;

/**
 * Rozróżnienie typu tokenu w nagłówku {@code typ} — RFC 9068 §2.1 dla access tokenów.
 * <p>
 * Bez tego access token i ID token były NIEODRÓŻNIALNE: ten sam {@code iss}, to samo
 * {@code aud} (= client_id), ten sam klucz podpisujący, ten sam {@code typ: JWT}. ID token
 * przechodził więc jako Bearer na /userinfo i był raportowany jako {@code active: true}
 * przez /token/introspect. Endpointy zasobowe pinują teraz oczekiwany typ.
 */
public enum JwtType {

    /** RFC 9068 — access token wydany przez /token. */
    ACCESS_TOKEN(new JOSEObjectType("at+jwt")),

    /** OIDC Core — ID token; typ pozostaje generyczny "JWT", bo tego oczekują biblioteki RP. */
    ID_TOKEN(JOSEObjectType.JWT);

    private final JOSEObjectType headerType;

    JwtType(JOSEObjectType headerType) {
        this.headerType = headerType;
    }

    public JOSEObjectType headerType() {
        return headerType;
    }
}
