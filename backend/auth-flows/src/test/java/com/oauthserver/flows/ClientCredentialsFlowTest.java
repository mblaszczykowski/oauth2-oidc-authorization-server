package com.oauthserver.flows;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.jwt.AesGcmKeyEncryptionService;
import com.oauthserver.jwt.InMemorySigningKeyRepository;
import com.oauthserver.jwt.KeyEncryptionService;
import com.oauthserver.jwt.SigningKeyFactory;
import com.oauthserver.jwt.SigningKeyResolver;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ClientCredentialsFlowTest {

  private InMemoryClientRepository clientRepository;
  private ClientCredentialsFlow flow;
  private List<AuthEvent> publishedEvents;

  @BeforeEach
  void setUp() {
    Clock clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);
    clientRepository = new InMemoryClientRepository();

    InMemorySigningKeyRepository keyRepository = new InMemorySigningKeyRepository();
    byte[] kek = new byte[32];
    new SecureRandom().nextBytes(kek);
    KeyEncryptionService encryptionService = new AesGcmKeyEncryptionService(kek);
    keyRepository.save(
        new SigningKeyFactory(encryptionService, clock)
            .generate(com.oauthserver.core.model.SigningAlgorithm.RS256));
    AccessTokenIssuer accessTokenIssuer =
        new AccessTokenIssuer(
            new SigningKeyResolver(keyRepository, encryptionService),
            "https://auth.test",
            Duration.ofMinutes(10),
            clock);

    ClientAuthenticator clientAuthenticator =
        new ClientAuthenticator(clientRepository, new PlainSecretVerifier());
    publishedEvents = new ArrayList<>();
    AuthEventPublisher eventPublisher = publishedEvents::add;
    flow = new ClientCredentialsFlow(clientAuthenticator, accessTokenIssuer, eventPublisher, clock);
  }

  @Test
  void issuesAccessTokenWithoutRefreshToken() {
    clientRepository.add(
        new Client(
            "service-client",
            "secret",
            "Service",
            true,
            Set.of(),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("reports:read"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            Instant.now(),
            Instant.now()));

    TokenResponse response =
        flow.issueTokens(
            new TokenRequest(
                "client_credentials",
                "service-client",
                "secret",
                null,
                null,
                null,
                null,
                null,
                "reports:read"));

    assertThat(response.accessToken()).isNotBlank();
    assertThat(response.refreshToken()).isNull();
    assertThat(response.userId()).isNull();
    assertThat(response.scope()).containsExactly("reports:read");
    assertThat(publishedEvents)
        .singleElement()
        .isInstanceOfSatisfying(
            AuthEvent.TokenIssued.class,
            e -> {
              assertThat(e.clientId()).isEqualTo("service-client");
              assertThat(e.userId()).isNull();
              assertThat(e.grantType()).isEqualTo("client_credentials");
              assertThat(e.jti()).isNotBlank();
            });
  }

  @Test
  void publicClientIsRejected() {
    clientRepository.add(
        new Client(
            "public-client",
            null,
            "Public",
            false,
            Set.of(),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("reports:read"),
            TokenEndpointAuthMethod.NONE,
            Instant.now(),
            Instant.now()));

    assertThatThrownBy(
            () ->
                flow.issueTokens(
                    new TokenRequest(
                        "client_credentials",
                        "public-client",
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null)))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.UNAUTHORIZED_CLIENT));
  }

  @Test
  void scopeBeyondAllowedIsRejected() {
    clientRepository.add(
        new Client(
            "service-client",
            "secret",
            "Service",
            true,
            Set.of(),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("reports:read"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            Instant.now(),
            Instant.now()));

    assertThatThrownBy(
            () ->
                flow.issueTokens(
                    new TokenRequest(
                        "client_credentials",
                        "service-client",
                        "secret",
                        null,
                        null,
                        null,
                        null,
                        null,
                        "reports:write")))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_SCOPE));
  }
}
