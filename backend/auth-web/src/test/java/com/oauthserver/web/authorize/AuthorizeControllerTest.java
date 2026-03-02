package com.oauthserver.web.authorize;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.pipeline.AuthorizePipelineFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthorizeControllerTest {

    private static final String REDIRECT_URI = "https://app.example.com/callback";
    private static final String CODE_CHALLENGE = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM123";

    private ClientRepository clientRepository;
    private AuthorizationRequestService authorizationRequestService;
    private AuthorizeController controller;

    @BeforeEach
    void setUp() {
        clientRepository = mock(ClientRepository.class);
        authorizationRequestService = mock(AuthorizationRequestService.class);
        controller = new AuthorizeController(new AuthorizePipelineFactory(clientRepository), authorizationRequestService);

        Client client = new Client("demo-client", "secret", "Demo", true, Set.of(REDIRECT_URI),
                Set.of(GrantType.AUTHORIZATION_CODE), Set.of("openid"),
                TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, Instant.now(), Instant.now());
        when(clientRepository.findByClientId("demo-client")).thenReturn(Optional.of(client));
        when(authorizationRequestService.startSession(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn("session-123");
    }

    private ResponseEntity<?> authorize(String clientId, String redirectUri, String responseType, String state) {
        return controller.authorize(clientId, redirectUri, responseType, "openid", state,
                CODE_CHALLENGE, "S256", null, null);
    }

    @Test
    void validRequestStartsSessionAndRedirectsToLogin() {
        ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "code", "xyz");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FOUND);
        assertThat(response.getHeaders().getLocation()).hasToString("/login?session=session-123");
        verify(authorizationRequestService).startSession(eq("demo-client"), eq(REDIRECT_URI),
                eq(Set.of("openid")), eq("xyz"), eq(CODE_CHALLENGE), any(), eq(null));
    }

    @Test
    void unknownClientRendersAnErrorPageAndNeverRedirects() {
        ResponseEntity<?> response = authorize("ghost", REDIRECT_URI, "code", "xyz");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getHeaders().getLocation()).isNull();
        assertThat(response.getBody()).asString().contains("Nie można kontynuować logowania");
        verify(authorizationRequestService, never()).startSession(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void unknownClientReturnsJsonWhenTheCallerAsksForIt() {
        ResponseEntity<?> response = controller.authorize("ghost", REDIRECT_URI, "code", "openid", "xyz",
                CODE_CHALLENGE, "S256", null, MediaType.APPLICATION_JSON_VALUE);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody()).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.MAP)
                .containsEntry("error", "invalid_request");
    }

    @Test
    void missingRedirectUriIsRejectedAsInvalidRequestNotAsAServerError() {
        // Regresja: Client.redirectUris to Set.copyOf(...), a contains(null) rzuca NPE na
        // niemutowalnych kolekcjach JDK — najczęstsza pomyłka klienta dawała 500 zamiast
        // invalid_request, omijając OAuthExceptionHandler.
        ResponseEntity<?> response = authorize("demo-client", null, "code", "xyz");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getHeaders().getLocation())
                .as("brak zaufanego redirect_uri => NIGDY nie wolno przekierować")
                .isNull();
        verify(authorizationRequestService, never()).startSession(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void mismatchedRedirectUriIsRejectedAndNeverRedirects() {
        ResponseEntity<?> response = authorize("demo-client", "https://evil.example.com/cb", "code", "xyz");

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
        assertThat(location).as("błąd nigdy nie niesie kodu").doesNotContain("code=");
    }

    @Test
    void stateContainingReservedCharactersIsPercentEncodedInTheErrorRedirect() {
        // RFC 6749 §A.5: state = 1*VSCHAR (%x20-7E), więc spacja i cudzysłów są legalne.
        ResponseEntity<?> response = authorize("demo-client", REDIRECT_URI, "token", "a b\"c&d=e");

        String location = response.getHeaders().getLocation().toString();
        assertThat(location).contains("state=a%20b%22c%26d%3De");
    }
}
