package com.oauthserver.core.model;

/** Grant types supported by /token. Implicit and Resource Owner Password Credentials are
 *  deliberately absent — OAuth 2.1 removes them as the source of most OAuth 2.0 vulnerabilities. */
public enum GrantType {
    AUTHORIZATION_CODE("authorization_code"),
    CLIENT_CREDENTIALS("client_credentials"),
    REFRESH_TOKEN("refresh_token");

    private final String wireValue;

    GrantType(String wireValue) {
        this.wireValue = wireValue;
    }

    /** {@code @JsonValue} would require a Jackson import, and auth-core is meant to stay
     *  framework-free — so serialization is configured in auth-app ({@code JacksonConfig})
     *  instead of via an annotation here. */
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
