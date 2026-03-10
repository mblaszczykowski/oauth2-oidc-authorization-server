package com.oauthserver.core.model;

/** Grant types supported by /token. Implicit and Resource Owner Password Credentials are
 *  deliberately absent — OAuth 2.1 removes them as the source of most OAuth 2.0 vulnerabilities. */
public enum GrantType {
    AUTHORIZATION_CODE("authorization_code"),
    CLIENT_CREDENTIALS("client_credentials"),
    REFRESH_TOKEN("refresh_token"),
    /** RFC 8628 §3.4. The wire value is a URN, not a bare word like the other three, because
     *  RFC 6749 §4.5 requires every grant type defined outside RFC 6749 itself to be an
     *  absolute URI — the registry only holds the four original names. Anything that compares
     *  grant types as strings (the {@code allowed_grant_types} text[] column, discovery's
     *  {@code grant_types_supported}) therefore has to carry the whole URN verbatim. */
    DEVICE_CODE("urn:ietf:params:oauth:grant-type:device_code");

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
