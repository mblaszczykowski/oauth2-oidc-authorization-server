package com.oauthserver.core.util;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

public final class Scopes {

  private Scopes() {}

  public static Set<String> parse(String rawScope) {
    if (rawScope == null || rawScope.isBlank()) {
      return Set.of();
    }
    if (!rawScope.matches("[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]*")) {
      throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Scope contains invalid characters");
    }
    return new LinkedHashSet<>(Arrays.asList(rawScope.trim().split("\\s+")));
  }

  public static String serialize(Set<String> scope) {
    if (scope.stream().anyMatch(value -> !isValidToken(value))) {
      throw new IllegalArgumentException("Invalid scope token");
    }
    return String.join(" ", scope);
  }

  public static boolean isValidToken(String scope) {
    return scope != null && scope.matches("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");
  }
}
