package com.oauthserver.web.authorize;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.pipeline.AuthorizeRequestHandler;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

class AuthorizeControllerTest {

  private static final String ISSUER = "https://auth.test";

  private static final String REDIRECT_URI = "https://app.example.com/callback";
  private static final String CODE_CHALLENGE =
      com.oauthserver.core.crypto.Pkce.challengeFromVerifier(
          "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

  private ClientRepository clientRepository;
  private AuthorizationRequestService authorizationRequestService;
  private AuthorizeController controller;

  @BeforeEach
  void setUp() {
    clientRepository = mock(ClientRepository.class);
    authorizationRequestService = mock(AuthorizationRequestService.class);
    controller =
        new AuthorizeController(
            AuthorizeRequestHandler.chain(clientRepository), authorizationRequestService, ISSUER);

    Client client =
        new Client(
            "demo-client",
            "secret",
            "Demo",
            true,
            Set.of(REDIRECT_URI),
            Set.of(GrantType.AUTHORIZATION_CODE),
            Set.of("openid"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            Instant.now(),
            Instant.now());
    when(clientRepository.findByClientId("demo-client")).thenReturn(Optional.of(client));
    when(authorizationRequestService.startSession(
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            org.mockito.ArgumentMatchers.anyBoolean()))
        .thenReturn("session-123");
  }

  private ResponseEntity<?> authorize(
      String clientId, String redirectUri, String responseType, String state) {
    return controller.authorize(
        clientId, redirectUri, responseType, "openid", state, CODE_CHALLENGE, "S256", null, null);
  }

  @Test
  void validRequestStartsSessionAndRedirectsToLogin() {
    ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "code", "xyz");

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FOUND);
    assertThat(response.getHeaders().getLocation()).hasToString("/login?session=session-123");
    verify(authorizationRequestService)
        .startSession(
            eq("demo-client"),
            eq(REDIRECT_URI),
            eq(Set.of("openid")),
            eq("xyz"),
            eq(CODE_CHALLENGE),
            any(),
            eq(null),
            any(),
            eq(false));
  }

  @Test
  void unknownClientRendersAnErrorPageAndNeverRedirects() {
    ResponseEntity<?> response = authorize("ghost", REDIRECT_URI, "code", "xyz");

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    assertThat(response.getHeaders().getLocation()).isNull();
    assertThat(response.getBody()).asString().contains("Cannot continue sign-in");
    verify(authorizationRequestService, never())
        .startSession(
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            org.mockito.ArgumentMatchers.anyBoolean());
  }

  @Test
  void unknownClientReturnsJsonWhenTheCallerAsksForIt() {
    ResponseEntity<?> response =
        controller.authorize(
            "ghost",
            REDIRECT_URI,
            "code",
            "openid",
            "xyz",
            CODE_CHALLENGE,
            "S256",
            null,
            MediaType.APPLICATION_JSON_VALUE);

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    assertThat(response.getBody())
        .asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.MAP)
        .containsEntry("error", "invalid_request");
  }

  @Test
  void missingRedirectUriIsRejectedAsInvalidRequestNotAsAServerError() {

    ResponseEntity<?> response = authorize("demo-client", null, "code", "xyz");

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    assertThat(response.getHeaders().getLocation())
        .as("no trusted redirect_uri => must NEVER redirect")
        .isNull();
    verify(authorizationRequestService, never())
        .startSession(
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            org.mockito.ArgumentMatchers.anyBoolean());
  }

  @Test
  void mismatchedRedirectUriIsRejectedAndNeverRedirects() {
    ResponseEntity<?> response =
        authorize("demo-client", "https://evil.example.com/cb", "code", "xyz");

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    assertThat(response.getHeaders().getLocation()).isNull();
  }

  @Test
  void unsupportedResponseTypeRedirectsBackToClientWithError() {
    ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "token", "xyz");

    assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FOUND);
    String location = response.getHeaders().getLocation().toString();
    assertThat(location).startsWith(REDIRECT_URI);
    assertThat(location).contains("error=unsupported_response_type");
    assertThat(location).contains("state=xyz");
    assertThat(location).as("an error must never carry a code").doesNotContain("code=");
  }

  @Test
  void everyRedirectedErrorCarriesTheIssuerSoTheClientCanDetectAMixUp() {

    ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "token", "xyz");

    assertThat(response.getHeaders().getLocation().toString())
        .contains("iss=" + ISSUER.replace(":", "%3A").replace("/", "%2F"));
  }

  @Test
  void anAbsentStateIsOmittedRatherThanEchoedBackEmpty() {

    ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "token", null);

    assertThat(response.getHeaders().getLocation().toString()).doesNotContain("state=");
  }

  @Test
  void stateContainingReservedCharactersIsPercentEncodedInTheErrorRedirect() {

    ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "token", "a b\"c&d=e");

    String location = response.getHeaders().getLocation().toString();
    assertThat(location).contains("state=a%20b%22c%26d%3De");
  }

  @Test
  void promptNoneReturnsLoginRequiredWithoutStartingAnInteractiveSession() {
    var response =
        controller.authorize(
            "demo-client",
            REDIRECT_URI,
            "code",
            "openid",
            null,
            CODE_CHALLENGE,
            "S256",
            null,
            null,
            "none",
            "query");
    assertThat(response.getHeaders().getLocation().toString())
        .contains("error=login_required")
        .doesNotContain("state=");
    assertThat(response.getHeaders().get("Set-Cookie")).isNull();
    verify(authorizationRequestService, never())
        .startSession(
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            any(),
            org.mockito.ArgumentMatchers.anyBoolean());
  }

  @Test
  void validatesPromptAndResponseModeAndPersistsForcedConsent() {
    for (String[] values :
        new String[][] {{"none login", "query"}, {"unknown", "query"}, {"login", "fragment"}}) {
      var response =
          controller.authorize(
              "demo-client",
              REDIRECT_URI,
              "code",
              "openid",
              "s",
              CODE_CHALLENGE,
              "S256",
              null,
              null,
              values[0],
              values[1]);
      assertThat(response.getHeaders().getLocation().toString()).contains("error=invalid_request");
    }
    var response =
        controller.authorize(
            "demo-client",
            REDIRECT_URI,
            "code",
            "openid",
            "s",
            CODE_CHALLENGE,
            "S256",
            null,
            null,
            "consent",
            "query");
    assertThat(response.getHeaders().get("Set-Cookie"))
        .singleElement()
        .asString()
        .contains("HttpOnly", "Secure", "SameSite=Lax");
    verify(authorizationRequestService)
        .startSession(any(), any(), any(), any(), any(), any(), any(), any(), eq(true));
  }

  @Test
  void acceptsFormPostForOidcInitiation() throws Exception {
    var mvc =
        org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(controller)
            .build();
    var response =
        mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(
                        "/authorize")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("client_id", "demo-client")
                    .param("redirect_uri", REDIRECT_URI)
                    .param("response_type", "code")
                    .param("scope", "openid")
                    .param("code_challenge", CODE_CHALLENGE)
                    .param("code_challenge_method", "S256"))
            .andReturn()
            .getResponse();
    assertThat(response.getStatus()).isEqualTo(302);
    assertThat(response.getHeaders("Set-Cookie")).isNotEmpty();
  }
}
