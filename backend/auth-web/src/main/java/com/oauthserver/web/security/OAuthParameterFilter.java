package com.oauthserver.web.security;

import com.oauthserver.web.http.RequestPaths;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class OAuthParameterFilter extends OncePerRequestFilter {
  private static final Set<String> PATHS =
      Set.of(
          "/authorize",
          "/token",
          "/token/revoke",
          "/token/introspect",
          "/device_authorization",
          "/login",
          "/consent",
          "/device");

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    if (PATHS.contains(RequestPaths.of(request))
        && request.getParameterMap().values().stream().anyMatch(values -> values.length != 1)) {
      response.setStatus(400);
      response.setContentType("application/json;charset=UTF-8");
      response
          .getWriter()
          .write(
              "{\"error\":\"invalid_request\",\"error_description\":\"Duplicate request parameter\"}");
      return;
    }
    chain.doFilter(request, response);
  }
}
