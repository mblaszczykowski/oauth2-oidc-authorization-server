package com.oauthserver.pipeline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuthorizePipelineTest {

  private static final String REGISTERED_REDIRECT = "https://app.example.com/callback";

  private ClientRepository clientRepository;
  private AuthorizeRequestHandler pipeline;

  @BeforeEach
  void setUp() {
    clientRepository = mock(ClientRepository.class);
    pipeline = AuthorizeRequestHandler.chain(clientRepository);
  }

  private Client confidentialClient() {
    return new Client(
        "demo-client",
        "hash",
        "Demo",
        true,
        Set.of(REGISTERED_REDIRECT),
        Set.of(GrantType.AUTHORIZATION_CODE),
        Set.of("openid", "profile"),
        TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
        Instant.now(),
        Instant.now());
  }

  private AuthorizeRequestContext validContext(String redirectUri) {
    return new AuthorizeRequestContext(
        "demo-client",
        redirectUri,
        "code",
        "openid profile",
        "xyz-state",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "S256",
        null);
  }

  @Test
  void validRequestPassesEveryHandler() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));

    AuthorizeRequestContext ctx = validContext(REGISTERED_REDIRECT);
    pipeline.handle(ctx);

    assertThat(ctx.resolvedClient()).isNotNull();
    assertThat(ctx.requestedScope()).containsExactlyInAnyOrder("openid", "profile");
    assertThat(ctx.codeChallengeMethod().name()).isEqualTo("S256");
  }

  @Test
  void unknownClientIdIsRejectedAndNotRedirectable() {
    when(clientRepository.findByClientId("ghost")).thenReturn(Optional.empty());
    AuthorizeRequestContext ctx =
        new AuthorizeRequestContext(
            "ghost", REGISTERED_REDIRECT, "code", "openid", "s", "challenge", "S256", null);

    assertThatThrownBy(() -> pipeline.handle(ctx))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> {
              assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_REQUEST);
              assertThat(ex.isRedirectable()).isFalse();
            });
  }

  @Test
  void mismatchedRedirectUriIsRejectedAndNotRedirectable_evenWithExtraSegment() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));

    AuthorizeRequestContext ctx = validContext(REGISTERED_REDIRECT + "/evil");

    assertThatThrownBy(() -> pipeline.handle(ctx))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> {
              assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_REQUEST);
              assertThat(ex.isRedirectable()).isFalse();
            });
  }

  @Test
  void unsupportedResponseTypeIsRejectedButRedirectable() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));
    AuthorizeRequestContext ctx =
        new AuthorizeRequestContext(
            "demo-client", REGISTERED_REDIRECT, "token", "openid", "s", "challenge", "S256", null);

    assertThatThrownBy(() -> pipeline.handle(ctx))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> {
              assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.UNSUPPORTED_RESPONSE_TYPE);
              assertThat(ex.isRedirectable()).isTrue();
            });
  }

  @Test
  void missingScopeIsRejected() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));
    AuthorizeRequestContext ctx =
        new AuthorizeRequestContext(
            "demo-client",
            REGISTERED_REDIRECT,
            "code",
            "",
            "s",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "S256",
            null);

    assertThatThrownBy(() -> pipeline.handle(ctx))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_SCOPE));
  }

  @Test
  void scopeBeyondAllowedIsRejected() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));
    AuthorizeRequestContext ctx = validContext(REGISTERED_REDIRECT);
    AuthorizeRequestContext widerScope =
        new AuthorizeRequestContext(
            "demo-client",
            REGISTERED_REDIRECT,
            "code",
            "openid profile admin",
            "s",
            ctx.codeChallenge(),
            "S256",
            null);

    assertThatThrownBy(() -> pipeline.handle(widerScope))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_SCOPE));
  }

  @Test
  void plainCodeChallengeMethodIsRejected() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));
    AuthorizeRequestContext ctx =
        new AuthorizeRequestContext(
            "demo-client", REGISTERED_REDIRECT, "code", "openid", "s", "challenge", "plain", null);

    assertThatThrownBy(() -> pipeline.handle(ctx))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_REQUEST));
  }

  @Test
  void missingCodeChallengeIsRejected() {
    when(clientRepository.findByClientId("demo-client"))
        .thenReturn(Optional.of(confidentialClient()));
    AuthorizeRequestContext ctx =
        new AuthorizeRequestContext(
            "demo-client", REGISTERED_REDIRECT, "code", "openid", "s", null, null, null);

    assertThatThrownBy(() -> pipeline.handle(ctx)).isInstanceOf(OAuthException.class);
  }

  @Test
  void clientWithoutAuthorizationCodeGrantIsRejected() {
    Client clientCredsOnly =
        new Client(
            "service-client",
            "hash",
            "Service",
            true,
            Set.of(REGISTERED_REDIRECT),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("openid"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            Instant.now(),
            Instant.now());
    when(clientRepository.findByClientId("service-client"))
        .thenReturn(Optional.of(clientCredsOnly));

    AuthorizeRequestContext ctx =
        new AuthorizeRequestContext(
            "service-client",
            REGISTERED_REDIRECT,
            "code",
            "openid",
            "s",
            "challenge",
            "S256",
            null);

    assertThatThrownBy(() -> pipeline.handle(ctx))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.UNAUTHORIZED_CLIENT));
  }
}
