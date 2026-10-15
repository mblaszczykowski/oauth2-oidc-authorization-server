package com.oauthserver.web.security;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Role;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.web.http.RequestPaths;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class AdminAccessFilter extends OncePerRequestFilter {

  private static final Logger log = LoggerFactory.getLogger(AdminAccessFilter.class);

  private static final String ADMIN_PREFIX = "/admin";
  private static final String ADMIN_SCOPE = "admin";

  public static final String ADMIN_USER_ATTRIBUTE = "com.oauthserver.adminUser";

  private final AccessTokenAuthenticator accessTokenAuthenticator;
  private final UserRepository userRepository;

  public AdminAccessFilter(
      AccessTokenAuthenticator accessTokenAuthenticator, UserRepository userRepository) {
    this.accessTokenAuthenticator = accessTokenAuthenticator;
    this.userRepository = userRepository;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {

    return !RequestPaths.isUnder(request, ADMIN_PREFIX)
        || HttpMethod.OPTIONS.matches(request.getMethod());
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    try {
      AdminIdentity identity = authenticate(request.getHeader(HttpHeaders.AUTHORIZATION));
      request.setAttribute(ADMIN_USER_ATTRIBUTE, identity.user());
    } catch (OAuthException e) {
      unauthorized(response, e.getMessage());
      return;
    }
    chain.doFilter(request, response);
  }

  public AdminIdentity authenticate(String authorizationHeader) {
    JWTClaimsSet claims = accessTokenAuthenticator.authenticate(authorizationHeader);
    requireAdminScope(claims);
    return new AdminIdentity(claims, requireAdminUser(claims));
  }

  public record AdminIdentity(JWTClaimsSet claims, User user) {}

  private static void requireAdminScope(JWTClaimsSet claims) {
    Set<String> scope;
    try {
      scope = Scopes.parse(claims.getStringClaim("scope"));
    } catch (ParseException e) {
      throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token scope is unreadable");
    }
    if (!scope.contains(ADMIN_SCOPE)) {
      throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token is missing the admin scope");
    }
  }

  private User requireAdminUser(JWTClaimsSet claims) {
    UUID userId;
    try {
      userId = UUID.fromString(claims.getSubject());
    } catch (IllegalArgumentException | NullPointerException e) {

      throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token does not represent a user");
    }
    User user =
        userRepository
            .findById(userId)
            .orElseThrow(
                () -> new OAuthException(OAuthErrorCode.INVALID_TOKEN, "User does not exist"));
    if (!user.hasRole(Role.ADMIN)) {
      log.warn(
          "Rejected an admin request for user={} — token had the admin scope but the "
              + "user does not hold the ADMIN role",
          user.username());
      throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "User is not an administrator");
    }
    return user;
  }

  private static void unauthorized(HttpServletResponse response, String description)
      throws IOException {
    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
    response.setHeader(
        HttpHeaders.WWW_AUTHENTICATE,
        "Bearer realm=\"admin\", error=\"invalid_token\", error_description=\""
            + description
                .replaceAll("[\\x00-\\x1f\\x7f]", " ")
                .replace("\\", " ")
                .replace("\"", " ")
            + "\"");
    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
    response.setCharacterEncoding(StandardCharsets.UTF_8.name());
    response
        .getWriter()
        .write(
            "{\"error\":\"invalid_token\",\"error_description\":\""
                + description
                    .replaceAll("[\\x00-\\x1f\\x7f]", " ")
                    .replace("\\", " ")
                    .replace("\"", " ")
                + "\"}");
  }
}
