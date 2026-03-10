package com.oauthserver.web.token;

import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.TokenGrantStrategy;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.TokenRequest;
import com.oauthserver.flows.TokenResponse;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.oidc.IdTokenService;
import com.oauthserver.jwt.DPoPProofValidator;
import com.oauthserver.web.security.DPoPVerifier;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TokenControllerTest {

    private static final Instant AUTH_TIME = Instant.parse("2026-08-23T11:00:00Z");

    private final Clock clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);

    @Test
    void attachesIdTokenWhenOpenIdScopeGranted() {
        UUID userId = UUID.randomUUID();
        TokenGrantStrategy strategy = mock(TokenGrantStrategy.class);
        when(strategy.issueTokens(any())).thenReturn(new TokenResponse("access-jwt", 600, "refresh-raw",
                Set.of("openid", "profile"), userId, "demo-client", "nonce-1", AUTH_TIME));

        TokenGrantStrategyFactory factory = mock(TokenGrantStrategyFactory.class);
        when(factory.resolve("authorization_code")).thenReturn(strategy);

        IdTokenService idTokenService = mock(IdTokenService.class);
        when(idTokenService.issue(any(), any(), any(), any(), any()))
                .thenReturn(new SignedJwt("id-token-jwt", "jti", clock.instant(), clock.instant().plusSeconds(600)));

        UserRepository userRepository = mock(UserRepository.class);
        when(userRepository.findById(userId)).thenReturn(Optional.of(
                new User(userId, "alice", "alice@example.com", "hash", true, Instant.now(), Set.of())));

        TokenController controller = new TokenController(factory, idTokenService, userRepository, dpopVerifier(), clock);

        Map<String, String> form = new HashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("client_id", "demo-client");
        form.put("client_secret", "secret");
        form.put("code", "abc");
        form.put("redirect_uri", "https://app.example.com/callback");
        form.put("code_verifier", "verifier");

        Map<String, Object> body = controller.token(form, null, null);

        assertThat(body).containsEntry("access_token", "access-jwt")
                .containsEntry("token_type", "Bearer")
                .containsEntry("refresh_token", "refresh-raw")
                .containsEntry("id_token", "id-token-jwt");
    }

    @Test
    void doesNotAttachIdTokenWithoutOpenIdScope() {
        TokenGrantStrategy strategy = mock(TokenGrantStrategy.class);
        when(strategy.issueTokens(any())).thenReturn(new TokenResponse("access-jwt", 600, null,
                Set.of("reports:read"), null, "service-client", null, null));
        TokenGrantStrategyFactory factory = mock(TokenGrantStrategyFactory.class);
        when(factory.resolve("client_credentials")).thenReturn(strategy);

        TokenController controller = new TokenController(factory, mock(IdTokenService.class), mock(UserRepository.class), dpopVerifier(), clock);

        Map<String, String> form = Map.of("grant_type", "client_credentials", "client_id", "service-client", "client_secret", "secret");
        Map<String, Object> body = controller.token(form, null, null);

        assertThat(body).doesNotContainKey("id_token").doesNotContainKey("refresh_token");
    }

    @Test
    void basicAuthHeaderOverridesFormClientCredentials() {
        TokenGrantStrategy strategy = mock(TokenGrantStrategy.class);
        when(strategy.issueTokens(any()))
                .thenReturn(new TokenResponse("jwt", 600, null, Set.of(), null, "demo-client", null, null));
        TokenGrantStrategyFactory factory = mock(TokenGrantStrategyFactory.class);
        when(factory.resolve(any())).thenReturn(strategy);

        TokenController controller = new TokenController(factory, mock(IdTokenService.class), mock(UserRepository.class), dpopVerifier(), clock);
        String basic = "Basic " + java.util.Base64.getEncoder().encodeToString("demo-client:s3cr3t".getBytes());

        controller.token(Map.of("grant_type", "client_credentials"), basic, null);

        // Assertions AFTER the call, via a captor. They used to sit inside the stub's lambda,
        // so if issueTokens were never invoked, the lambda would never run and the test would
        // pass green without checking anything.
        ArgumentCaptor<TokenRequest> captor = ArgumentCaptor.forClass(TokenRequest.class);
        verify(strategy).issueTokens(captor.capture());
        assertThat(captor.getValue().clientId()).isEqualTo("demo-client");
        assertThat(captor.getValue().clientSecret()).isEqualTo("s3cr3t");
    }

    @Test
    void formCredentialsAreUsedWhenThereIsNoBasicHeader() {
        TokenGrantStrategy strategy = mock(TokenGrantStrategy.class);
        when(strategy.issueTokens(any()))
                .thenReturn(new TokenResponse("jwt", 600, null, Set.of(), null, "demo-client", null, null));
        TokenGrantStrategyFactory factory = mock(TokenGrantStrategyFactory.class);
        when(factory.resolve(any())).thenReturn(strategy);

        TokenController controller = new TokenController(factory, mock(IdTokenService.class), mock(UserRepository.class), dpopVerifier(), clock);
        controller.token(Map.of("grant_type", "client_credentials",
                "client_id", "form-client", "client_secret", "form-secret"), null, null);

        ArgumentCaptor<TokenRequest> captor = ArgumentCaptor.forClass(TokenRequest.class);
        verify(strategy).issueTokens(captor.capture());
        assertThat(captor.getValue().clientId()).isEqualTo("form-client");
        assertThat(captor.getValue().clientSecret()).isEqualTo("form-secret");
    }

    /**
     * A verifier wired to a replay store that accepts everything: these tests are about the
     * controller's behaviour, and DPoP proof validation itself is covered in auth-jwt.
     */
    private static DPoPVerifier dpopVerifier() {
        return new DPoPVerifier(new DPoPProofValidator(Clock.systemUTC()), (jwtId, ttl) -> true,
                "https://auth.test");
    }
}
