package com.oauthserver.core.model;

public enum CodeChallengeMethod {
  S256,
  PLAIN;

  public static CodeChallengeMethod fromWireValue(String value) {
    return switch (value) {
      case "S256" -> S256;
      case "plain" -> PLAIN;
      default -> throw new IllegalArgumentException("Unknown code_challenge_method: " + value);
    };
  }
}
