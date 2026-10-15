package com.oauthserver.web.security;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.oauthserver.core.port.ClientRepository;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;

class CorsAndParameterValidationTest {
  @Test
  void permitsPublicMetadataAndIncludesAuthorizationForAdminStreams() {
    var repository = mock(ClientRepository.class);
    when(repository.findAll()).thenReturn(List.of());
    var cors = new ClientRedirectUriCorsConfigurationSource(repository, "https://console.test");
    for (String path :
        List.of(
            "/.well-known/jwks.json",
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server")) {
      var config = cors.getCorsConfiguration(new MockHttpServletRequest("GET", path));
      assertThat(config.checkOrigin("https://oidc-client.example")).isEqualTo("*");
    }
    var admin = cors.getCorsConfiguration(new MockHttpServletRequest("GET", "/admin/events"));
    assertThat(admin.getAllowedHeaders()).contains("Authorization");
    assertThat(admin.checkOrigin("https://other.test")).isNull();
  }

  @Test
  void rejectsDuplicateOAuthParametersBeforeControllerBinding() throws Exception {
    var request = new MockHttpServletRequest("POST", "/token");
    request.addParameter("client_id", "one", "two");
    var response = new MockHttpServletResponse();
    var invoked = new java.util.concurrent.atomic.AtomicBoolean();
    new OAuthParameterFilter().doFilter(request, response, (req, res) -> invoked.set(true));
    assertThat(response.getStatus()).isEqualTo(400);
    assertThat(invoked).isFalse();
  }

  @Test
  void queryTokenDoesNotAuthenticateAdministrativeStream() throws Exception {
    var access = mock(AccessTokenAuthenticator.class);
    when(access.authenticate(null))
        .thenThrow(
            new com.oauthserver.core.exception.OAuthException(
                com.oauthserver.core.exception.OAuthErrorCode.INVALID_TOKEN,
                "Missing bearer token"));
    var request = new MockHttpServletRequest("GET", "/admin/events");
    request.addParameter("access_token", "query-secret");
    var response = new MockHttpServletResponse();
    new AdminAccessFilter(access, mock(com.oauthserver.core.port.UserRepository.class))
        .doFilter(
            request,
            response,
            (req, res) -> {
              throw new AssertionError("unauthorized");
            });
    assertThat(response.getStatus()).isEqualTo(401);
    verify(access).authenticate(null);
  }
}
