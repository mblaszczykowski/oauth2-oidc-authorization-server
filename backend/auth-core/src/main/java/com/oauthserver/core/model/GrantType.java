package com.oauthserver.core.model;

public enum GrantType {
  AUTHORIZATION_CODE("authorization_code"),
  CLIENT_CREDENTIALS("client_credentials"),
  REFRESH_TOKEN("refresh_token"),

  DEVICE_CODE("urn:ietf:params:oauth:grant-type:device_code");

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
