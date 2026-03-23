package com.oauthserver.core.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

public final class Pkce {

  private Pkce() {}

  public static boolean verify(String codeVerifier, String expectedCodeChallenge) {
    if (codeVerifier == null || codeVerifier.length() < 43 || codeVerifier.length() > 128) {
      return false;
    }
    if (expectedCodeChallenge == null) {
      return false;
    }
    String computed = challengeFromVerifier(codeVerifier);
    return MessageDigest.isEqual(
        computed.getBytes(StandardCharsets.UTF_8),
        expectedCodeChallenge.getBytes(StandardCharsets.UTF_8));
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
