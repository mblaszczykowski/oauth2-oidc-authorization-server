package com.oauthserver.web.security;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.AuthorizationSession;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import org.springframework.http.ResponseCookie;

public final class AuthorizationBrowserBinding {
  private AuthorizationBrowserBinding() {}

  private static String name(String id) {
    return "__Host-oauth-authz-" + id;
  }

  public static String secret(HttpServletRequest request, String id) {
    if (request.getCookies() == null) return null;
    for (Cookie cookie : request.getCookies()) {
      if (name(id).equals(cookie.getName())) return cookie.getValue();
    }
    return null;
  }

  public static boolean matches(HttpServletRequest request, AuthorizationSession session) {
    String secret = secret(request, session.id());
    return secret != null
        && session.browserBindingHash() != null
        && MessageDigest.isEqual(
            Hashes.sha256Hex(secret).getBytes(StandardCharsets.US_ASCII),
            session.browserBindingHash().getBytes(StandardCharsets.US_ASCII));
  }

  public static String cookie(String id, String secret, Duration ttl) {
    return ResponseCookie.from(name(id), secret)
        .path("/")
        .httpOnly(true)
        .secure(true)
        .sameSite("Lax")
        .maxAge(ttl)
        .build()
        .toString();
  }

  public static String clear(String id) {
    return cookie(id, "", Duration.ZERO);
  }
}
