package com.oauthserver.flows;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.crypto.Pkce;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.model.User;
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
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuthorizationCodeFlowTest {

  private static final String REDIRECT_URI = "https://app.example.com/callback";
  private static final String CODE_VERIFIER =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM1234567890123";

  private Clock clock;
  private InMemoryClientRepository clientRepository;
  private InMemoryAuthorizationCodeRepository codeRepository;
  private InMemoryUserRepository userRepository;
  private InMemoryRefreshTokenRepository refreshTokenRepository;
  private List<AuthEvent> publishedEvents;
  private AuthorizationCodeFlow flow;
  private User user;
  private Client client;

  @BeforeEach
  void setUp() {
    clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);
    clientRepository = new InMemoryClientRepository();
    codeRepository = new InMemoryAuthorizationCodeRepository();
    userRepository = new InMemoryUserRepository();
    refreshTokenRepository = new InMemoryRefreshTokenRepository();
    publishedEvents = new ArrayList<>();

    client =
        new Client(
            "demo-client",
            "secret123",
            "Demo",
            true,
            Set.of(REDIRECT_URI),
            Set.of(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
            Set.of("openid", "profile"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            Instant.now(),
            Instant.now());
    clientRepository.add(client);

    user =
        new User(
            UUID.randomUUID(), "alice", "alice@example.com", "hash", true, Instant.now(), Set.of());
    userRepository.add(user);

    InMemorySigningKeyRepository keyRepository = new InMemorySigningKeyRepository();
    byte[] kek = new byte[32];
    new SecureRandom().nextBytes(kek);
    KeyEncryptionService encryptionService = new AesGcmKeyEncryptionService(kek);
    SigningKeyFactory keyFactory = new SigningKeyFactory(encryptionService, clock);
    keyRepository.save(keyFactory.generate(com.oauthserver.core.model.SigningAlgorithm.RS256));
    AccessTokenIssuer accessTokenIssuer =
        new AccessTokenIssuer(
            new SigningKeyResolver(keyRepository, encryptionService),
            "https://auth.test",
            Duration.ofMinutes(10),
            clock);
    RefreshTokenIssuer refreshTokenIssuer =
        new RefreshTokenIssuer(
            refreshTokenRepository, "pepper", Duration.ofDays(14), Duration.ofDays(30), clock);

    ClientAuthenticator clientAuthenticator =
        new ClientAuthenticator(clientRepository, new PlainSecretVerifier());
    AuthEventPublisher eventPublisher = publishedEvents::add;

    flow =
        new AuthorizationCodeFlow(
            clientAuthenticator,
            codeRepository,
            userRepository,
            accessTokenIssuer,
            refreshTokenIssuer,
            eventPublisher,
            clock);
  }

  private AuthorizationCode issueCode(String redirectUri, String codeValue) {
    AuthorizationCode code =
        new AuthorizationCode(
            UUID.randomUUID(),
            Hashes.sha256Hex(codeValue),
            client.clientId(),
            user.id(),
            redirectUri,
            Set.of("openid", "profile"),
            Pkce.challengeFromVerifier(CODE_VERIFIER),
            CodeChallengeMethod.S256,
            "nonce-123",
            clock.instant(),
            false,
            clock.instant().plusSeconds(60),
            clock.instant());
    return codeRepository.save(code);
  }

  private TokenRequest tokenRequest(String code, String redirectUri, String codeVerifier) {
    return new TokenRequest(
        "authorization_code",
        client.clientId(),
        "secret123",
        code,
        redirectUri,
        codeVerifier,
        null,
        null,
        null);
  }

  @Test
  void doesNotIssueRefreshTokensWithoutTheRefreshGrant() {
    clientRepository.save(
        new Client(
            client.clientId(),
            client.clientSecretHash(),
            client.name(),
            true,
            client.redirectUris(),
            Set.of(GrantType.AUTHORIZATION_CODE),
            client.allowedScopes(),
            client.tokenEndpointAuthMethod(),
            client.createdAt(),
            client.updatedAt()));
    issueCode(REDIRECT_URI, "without-refresh");
    assertThat(
            flow.issueTokens(tokenRequest("without-refresh", REDIRECT_URI, CODE_VERIFIER))
                .refreshToken())
        .isNull();
  }

  @Test
  void exchangesValidCodeForTokens() {
    issueCode(REDIRECT_URI, "raw-code-1");

    TokenResponse response =
        flow.issueTokens(tokenRequest("raw-code-1", REDIRECT_URI, CODE_VERIFIER));

    assertThat(response.accessToken()).isNotBlank();
    assertThat(response.refreshToken()).isNotBlank();
    assertThat(response.userId()).isEqualTo(user.id());
    assertThat(response.clientId()).isEqualTo(client.clientId());
    assertThat(response.scope()).containsExactlyInAnyOrder("openid", "profile");
    assertThat(response.nonce()).isEqualTo("nonce-123");
    assertThat(publishedEvents)
        .singleElement()
        .isInstanceOfSatisfying(
            AuthEvent.TokenIssued.class,
            e -> {
              assertThat(e.clientId()).isEqualTo(client.clientId());
              assertThat(e.userId()).isEqualTo(user.id().toString());
              assertThat(e.grantType()).isEqualTo("authorization_code");
              assertThat(e.jti()).isNotBlank();
            });
  }

  @Test
  void codeCannotBeUsedTwice() {
    issueCode(REDIRECT_URI, "raw-code-2");
    flow.issueTokens(tokenRequest("raw-code-2", REDIRECT_URI, CODE_VERIFIER));

    assertThatThrownBy(
            () -> flow.issueTokens(tokenRequest("raw-code-2", REDIRECT_URI, CODE_VERIFIER)))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
  }

  @Test
  void wrongCodeVerifierIsRejected() {
    issueCode(REDIRECT_URI, "raw-code-3");

    assertThatThrownBy(
            () ->
                flow.issueTokens(
                    tokenRequest(
                        "raw-code-3",
                        REDIRECT_URI,
                        "wrong-verifier-wrong-verifier-wrong-verifier")))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
  }

  @Test
  void mismatchedRedirectUriIsRejected() {
    issueCode(REDIRECT_URI, "raw-code-4");

    assertThatThrownBy(
            () ->
                flow.issueTokens(
                    tokenRequest("raw-code-4", "https://evil.example.com", CODE_VERIFIER)))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
  }

  @Test
  void wrongClientSecretIsRejected() {
    issueCode(REDIRECT_URI, "raw-code-5");
    TokenRequest badAuth =
        new TokenRequest(
            "authorization_code",
            client.clientId(),
            "totally-wrong",
            "raw-code-5",
            REDIRECT_URI,
            CODE_VERIFIER,
            null,
            null,
            null);

    assertThatThrownBy(() -> flow.issueTokens(badAuth))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_CLIENT));
  }
}
