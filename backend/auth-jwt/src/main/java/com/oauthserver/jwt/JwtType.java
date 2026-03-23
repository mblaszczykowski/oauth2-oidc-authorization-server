package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEObjectType;

public enum JwtType {
  ACCESS_TOKEN(new JOSEObjectType("at+jwt")),

  ID_TOKEN(JOSEObjectType.JWT);

  private final JOSEObjectType headerType;

  JwtType(JOSEObjectType headerType) {
    this.headerType = headerType;
  }

  public JOSEObjectType headerType() {
    return headerType;
  }
}
