package com.oauthserver.web.security;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public record ClientCredentials(String clientId, String clientSecret) {

  public static ClientCredentials resolve(
      String authorizationHeader, String clientIdParam, String clientSecretParam) {
    ClientCredentials basic = parseBasic(authorizationHeader);
    return basic != null ? basic : new ClientCredentials(clientIdParam, clientSecretParam);
  }

  public static ClientCredentials parseBasic(String authorizationHeader) {
    if (authorizationHeader == null
        || !authorizationHeader.regionMatches(true, 0, "Basic ", 0, 6)) {
      return null;
    }
    try {
      byte[] decoded = Base64.getDecoder().decode(authorizationHeader.substring(6).trim());
      String decodedStr = new String(decoded, StandardCharsets.UTF_8);
      int separator = decodedStr.indexOf(':');
      if (separator < 0) {
        return null;
      }

      return new ClientCredentials(
          formDecode(decodedStr.substring(0, separator)),
          formDecode(decodedStr.substring(separator + 1)));
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static String formDecode(String value) {
    return URLDecoder.decode(value, StandardCharsets.UTF_8);
  }
}
