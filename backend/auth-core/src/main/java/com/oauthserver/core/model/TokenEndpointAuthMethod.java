package com.oauthserver.core.model;

public enum TokenEndpointAuthMethod {
    CLIENT_SECRET_BASIC("client_secret_basic"),
    CLIENT_SECRET_POST("client_secret_post"),
    NONE("none");

    private final String wireValue;

    TokenEndpointAuthMethod(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static TokenEndpointAuthMethod fromWireValue(String value) {
        for (TokenEndpointAuthMethod method : values()) {
            if (method.wireValue.equals(value)) {
                return method;
            }
        }
        throw new IllegalArgumentException("Unknown token_endpoint_auth_method: " + value);
    }
}
