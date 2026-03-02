package com.oauthserver.web.authorize;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.pipeline.AuthorizePipelineFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthorizeControllerTest {

    private static final String REDIRECT_URI = "https://app.example.com/callback";

    private ClientRepository clientRepository;
    private AuthorizationSessionStore sessionStore;
    private AuthorizeController controller;

    @BeforeEach
    void setUp() {
        clientRepository = mock(ClientRepository.class);
        sessionStore = mock(AuthorizationSessionStore.class);
        Clock clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);
        controller = new AuthorizeController(new AuthorizePipelineFactory(clientRepository), sessionStore, clock);

        Client client = new Client("demo-client", "secret", "Demo", true, Set.of(REDIRECT_URI),
                Set.of(GrantType.AUTHORIZATION_CODE), Set.of("openid"),
                TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, Instant.now(), Instant.now());
        when(clientRepository.findByClientId("demo-client")).thenReturn(Optional.of(client));
    }

    private Map<String, String> validParams() {
        Map<String, String> params = new HashMap<>();
        params.put("client_id", "demo-client");
        params.put("redirect_uri", REDIRECT_URI);
        params.put("response_type", "code");
        params.put("scope", "openid");
        params.put("state", "xyz");
        params.put("code_challenge", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM123");
        params.put("code_challenge_method", "S256");
        return params;
    }

    @Test
    void validRequestRedirectsToLoginAndPersistsSession() {
        ResponseEntity<?> response = controller.authorize(validParams());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FOUND);
        assertThat(response.getHeaders().getLocation().toString()).startsWith("/login?session=");
        org.mockito.Mockito.verify(sessionStore).save(org.mockito.ArgumentMatchers.any(AuthorizationSession.class),
                org.mockito.ArgumentMatchers.eq(Duration.ofMinutes(10)));
    }

    @Test
    void unknownClientReturnsErrorBodyWithoutRedirect() {
        Map<String, String> params = validParams();
        params.put("client_id", "ghost");

        ResponseEntity<?> response = controller.authorize(params);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody()).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.MAP)
                .containsEntry("error", "invalid_request");
    }

    @Test
    void unsupportedResponseTypeRedirectsBackToClientWithError() {
        Map<String, String> params = validParams();
        params.put("response_type", "token");

        ResponseEntity<?> response = controller.authorize(params);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FOUND);
        String location = response.getHeaders().getLocation().toString();
        assertThat(location).startsWith(REDIRECT_URI);
        assertThat(location).contains("error=unsupported_response_type");
        assertThat(location).contains("state=xyz");
    }
}
