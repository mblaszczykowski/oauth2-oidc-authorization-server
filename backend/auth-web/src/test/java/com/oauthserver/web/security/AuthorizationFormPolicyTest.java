package com.oauthserver.web.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.*;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.web.consent.ConsentController;
import com.oauthserver.web.login.LoginController;
import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

class AuthorizationFormPolicyTest {
  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class TestConfiguration {
    @Bean
    AuthorizationRequestService service() {
      return mock(AuthorizationRequestService.class);
    }

    @Bean
    LoginController login(AuthorizationRequestService service) {
      return new LoginController(service);
    }

    @Bean
    ConsentController consent(AuthorizationRequestService service) {
      return new ConsentController(service, "https://issuer.test");
    }

    @Bean
    ClientRedirectUriCorsConfigurationSource cors() {
      return new ClientRedirectUriCorsConfigurationSource(
          mock(ClientRepository.class), "https://console.test");
    }
  }

  @Test
  void boundLoginAndConsentFormsAllowOnlyTheirValidatedCallbackOrigin() throws Exception {
    try (var context = new AnnotationConfigWebApplicationContext()) {
      context.setServletContext(new MockServletContext());
      context.register(TestConfiguration.class, WebSecurityConfig.class);
      context.refresh();
      var mvc =
          MockMvcBuilders.webAppContextSetup(context)
              .addFilters(context.getBean(FilterChainProxy.class))
              .build();
      var service = context.getBean(AuthorizationRequestService.class);
      Instant now = Instant.now();
      var session =
          new AuthorizationSession(
              "bound-session",
              "client",
              "https://client.example:8443/callback?fixed=value",
              Set.of("openid"),
              null,
              "challenge",
              CodeChallengeMethod.S256,
              null,
              UUID.randomUUID(),
              now,
              now,
              now.plusSeconds(600),
              Hashes.sha256Hex("browser-secret"),
              false);
      var client =
          new Client(
              "client",
              null,
              "App",
              false,
              Set.of(session.redirectUri()),
              Set.of(GrantType.AUTHORIZATION_CODE),
              Set.of("openid"),
              TokenEndpointAuthMethod.NONE,
              now,
              now);
      when(service.findSession(session.id())).thenReturn(Optional.of(session));
      when(service.findClient(session)).thenReturn(Optional.of(client));
      for (String path : new String[] {"/login", "/consent"}) {
        var response =
            mvc.perform(
                    get(path)
                        .param("session", session.id())
                        .param("redirect_uri", "https://untrusted.example/callback")
                        .cookie(new Cookie("__Host-oauth-authz-" + session.id(), "browser-secret")))
                .andReturn()
                .getResponse();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeader("Content-Security-Policy"))
            .contains(
                "default-src 'none'",
                "frame-ancestors 'none'",
                "form-action 'self' https://client.example:8443;")
            .doesNotContain("untrusted.example", "script-src", "fixed=value");
      }
      var unbound =
          mvc.perform(
                  get("/login")
                      .param("session", session.id())
                      .param("redirect_uri", "https://untrusted.example/callback"))
              .andReturn()
              .getResponse();
      assertThat(unbound.getStatus()).isEqualTo(400);
      assertThat(unbound.getHeader("Content-Security-Policy"))
          .contains("form-action 'self';")
          .doesNotContain("client.example", "untrusted.example");
    }
  }
}
