package com.oauthserver.web.security;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public record ClientCredentials(
    String clientId, String clientSecret, TokenEndpointAuthMethod authMethod) {
  public ClientCredentials(String clientId, String clientSecret) {
    this(
        clientId,
        clientSecret,
        clientSecret == null
            ? TokenEndpointAuthMethod.NONE
            : TokenEndpointAuthMethod.CLIENT_SECRET_POST);
  }

  public static ClientCredentials resolve(
      String authorizationHeader, String clientIdParam, String clientSecretParam) {
    if (authorizationHeader != null) {
      ClientCredentials basic = parseBasic(authorizationHeader);
      if (basic == null) throw invalid("Unsupported client authentication scheme");
      if (clientSecretParam != null
          || (clientIdParam != null && !clientIdParam.equals(basic.clientId()))) {
        throw invalid("Multiple client authentication methods or conflicting client identifiers");
      }
      return basic;
    }
    return new ClientCredentials(clientIdParam, clientSecretParam);
  }

  public static ClientCredentials parseBasic(String authorizationHeader) {
    if (authorizationHeader == null) return null;
    if (!authorizationHeader.regionMatches(true, 0, "Basic ", 0, 6)) return null;
    try {
      String decoded =
          new String(
              Base64.getDecoder().decode(authorizationHeader.substring(6).trim()),
              StandardCharsets.UTF_8);
      int separator = decoded.indexOf(':');
      if (separator < 1) throw new IllegalArgumentException();
      return new ClientCredentials(
          formDecode(decoded.substring(0, separator)),
          formDecode(decoded.substring(separator + 1)),
          TokenEndpointAuthMethod.CLIENT_SECRET_BASIC);
    } catch (IllegalArgumentException e) {
      throw invalid("Malformed Basic client authentication");
    }
  }

  private static OAuthException invalid(String message) {
    return new OAuthException(OAuthErrorCode.INVALID_REQUEST, message);
  }

  private static String formDecode(String value) {
    return URLDecoder.decode(value, StandardCharsets.UTF_8);
  }
}
