package com.oauthserver.core.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

public final class Pkce {

  private Pkce() {}

  public static boolean verify(String codeVerifier, String expectedCodeChallenge) {
    if (codeVerifier == null || !codeVerifier.matches("[A-Za-z0-9._~-]{43,128}")) {
      return false;
    }
    if (!isValidS256Challenge(expectedCodeChallenge)) {
      return false;
    }
    String computed = challengeFromVerifier(codeVerifier);
    return MessageDigest.isEqual(
        computed.getBytes(StandardCharsets.UTF_8),
        expectedCodeChallenge.getBytes(StandardCharsets.UTF_8));
  }

  public static boolean isValidS256Challenge(String challenge) {
    if (challenge == null || !challenge.matches("[A-Za-z0-9_-]{43}")) {
      return false;
    }
    byte[] decoded = Base64.getUrlDecoder().decode(challenge);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(challenge);
  }

  public static String challengeFromVerifier(String codeVerifier) {
    try {
      byte[] hash =
          MessageDigest.getInstance("SHA-256")
              .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is not available in this environment", e);
    }
  }
}
