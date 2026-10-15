package com.oauthserver.web.security;

import com.oauthserver.core.model.AuthorizationSession;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * Allows a form navigation's redirect only to this validated authorization transaction's client.
 */
public final class AuthorizationFormPolicy {
  private static final String ATTRIBUTE = AuthorizationFormPolicy.class.getName() + ".callback";

  private AuthorizationFormPolicy() {}

  public static void allowCallback(HttpServletRequest request, AuthorizationSession session) {
    String source = callbackSource(session.redirectUri());
    if (source != null) request.setAttribute(ATTRIBUTE, source);
  }

  public static String directive(HttpServletRequest request) {
    Object source = request.getAttribute(ATTRIBUTE);
    return "form-action 'self'" + (source instanceof String ? " " + source : "") + ";";
  }

  private static String callbackSource(String callback) {
    try {
      URI uri = URI.create(callback);
      if (!uri.isAbsolute() || uri.getRawUserInfo() != null || uri.getRawFragment() != null)
        return null;
      String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
      if ("https".equals(scheme) || "http".equals(scheme)) {
        if (uri.getHost() == null) return null;
        return new URI(scheme, null, uri.getHost(), uri.getPort(), null, null, null)
            .toASCIIString();
      }
      // Native app callbacks have a publisher-specific scheme instead of a network origin.
      return scheme.contains(".") && !uri.isOpaque() ? scheme + ":" : null;
    } catch (IllegalArgumentException | URISyntaxException e) {
      return null;
    }
  }
}
