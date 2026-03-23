package com.oauthserver.flows.device;

import java.security.SecureRandom;
import java.util.Locale;

public final class DeviceUserCodes {

  private static final String ALPHABET = "ABCDEFGHJKMNPQRTVWXY";
  private static final int LENGTH = 8;
  private static final int GROUP_SIZE = 4;
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  private DeviceUserCodes() {}

  public static String generate() {
    StringBuilder code = new StringBuilder(LENGTH);
    for (int i = 0; i < LENGTH; i++) {

      code.append(ALPHABET.charAt(SECURE_RANDOM.nextInt(ALPHABET.length())));
    }
    return code.toString();
  }

  public static String format(String normalized) {
    if (normalized == null || normalized.length() != LENGTH) {
      return normalized;
    }
    return normalized.substring(0, GROUP_SIZE) + "-" + normalized.substring(GROUP_SIZE);
  }

  public static String normalize(String raw) {
    if (raw == null) {
      return null;
    }
    StringBuilder normalized = new StringBuilder(LENGTH);
    for (char c : raw.toUpperCase(Locale.ROOT).toCharArray()) {
      if (Character.isLetterOrDigit(c)) {
        normalized.append(c);
      }
    }
    if (normalized.length() != LENGTH) {
      return null;
    }
    for (int i = 0; i < normalized.length(); i++) {
      if (ALPHABET.indexOf(normalized.charAt(i)) < 0) {
        return null;
      }
    }
    return normalized.toString();
  }
}
