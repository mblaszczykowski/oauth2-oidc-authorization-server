package com.oauthserver.core.model;

/** Grant types obsługiwane przez /token. Implicit i Resource Owner Password Credentials
 *  celowo nie istnieją — OAuth 2.1 je usuwa jako źródło większości podatności OAuth 2.0. */
public enum GrantType {
    AUTHORIZATION_CODE("authorization_code"),
    CLIENT_CREDENTIALS("client_credentials"),
    REFRESH_TOKEN("refresh_token");

    private final String wireValue;

    GrantType(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static GrantType fromWireValue(String value) {
        for (GrantType type : values()) {
            if (type.wireValue.equals(value)) {
                return type;
            }
        }
        throw new IllegalArgumentException("Unknown grant_type: " + value);
    }
}
