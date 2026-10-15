package com.oauthserver.web.security;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.*;
import com.oauthserver.flows.authorize.*;
import com.oauthserver.web.login.LoginController;
import jakarta.servlet.http.Cookie;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.csrf.DefaultCsrfToken;

class AuthorizationBrowserBindingTest {
  private AuthorizationSession session(String id, String secret) {
    return new AuthorizationSession(
        id,
        "client",
        "https://app/cb",
        Set.of("openid"),
        "state",
        "challenge",
        CodeChallengeMethod.S256,
        null,
        null,
        null,
        Instant.now(),
        Instant.now().plusSeconds(600),
        Hashes.sha256Hex(secret),
        false);
  }

  private MockHttpServletRequest request(String id, String secret) {
    var request = new MockHttpServletRequest();
    request.setCookies(new Cookie("__Host-oauth-authz-" + id, secret));
    return request;
  }

  @Test
  void separateSessionsRequireTheirOwnSecret() {
    var one = session("one", "secret-one");
    var two = session("two", "secret-two");
    assertThat(AuthorizationBrowserBinding.matches(request("one", "secret-one"), one)).isTrue();
    assertThat(AuthorizationBrowserBinding.matches(request("one", "secret-one"), two)).isFalse();
    assertThat(AuthorizationBrowserBinding.matches(request("one", "wrong"), one)).isFalse();
    assertThat(AuthorizationBrowserBinding.matches(new MockHttpServletRequest(), one)).isFalse();
    assertThat(AuthorizationBrowserBinding.cookie("one", "secret", Duration.ofMinutes(10)))
        .contains("Secure", "HttpOnly", "SameSite=Lax", "Path=/");
  }

  @Test
  void loginRejectsUnboundContextAndRotatesCookieOnSuccess() {
    var service = mock(AuthorizationRequestService.class);
    var original = session("before", "secret");
    when(service.findSession("before")).thenReturn(Optional.of(original));
    var controller = new LoginController(service);
    var csrf = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "csrf");
    assertThat(
            controller
                .login("before", "user", "password", csrf, new MockHttpServletRequest())
                .getStatusCode()
                .value())
        .isEqualTo(400);
    verify(service, never()).authenticate(any(), any(), any());
    var authenticated =
        original.withAuthenticatedUser(UUID.randomUUID(), Instant.now()).withId("after");
    when(service.authenticate(original, "user", "password"))
        .thenReturn(new LoginOutcome.Success(authenticated));
    var response =
        controller.login("before", "user", "password", csrf, request("before", "secret"));
    assertThat(response.getHeaders().getLocation()).hasToString("/consent?session=after");
    assertThat(response.getHeaders().get("Set-Cookie"))
        .anyMatch(c -> c.startsWith("__Host-oauth-authz-before=") && c.contains("Max-Age=0"))
        .anyMatch(c -> c.startsWith("__Host-oauth-authz-after=secret"));
  }
}
