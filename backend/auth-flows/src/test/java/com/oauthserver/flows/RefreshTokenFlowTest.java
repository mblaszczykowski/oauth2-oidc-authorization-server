package com.oauthserver.flows;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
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

class RefreshTokenFlowTest {

  private static final String TOKEN_PEPPER = "pepper";

  private Clock clock;
  private InMemoryClientRepository clientRepository;
  private InMemoryUserRepository userRepository;
  private InMemoryRefreshTokenRepository refreshTokenRepository;
  private RefreshTokenIssuer refreshTokenIssuer;
  private List<AuthEvent> publishedEvents;
  private RefreshTokenFlow flow;
  private Client client;
  private User user;

  @BeforeEach
  void setUp() {
    clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);
    clientRepository = new InMemoryClientRepository();
    userRepository = new InMemoryUserRepository();
    refreshTokenRepository = new InMemoryRefreshTokenRepository();
    publishedEvents = new ArrayList<>();

    client =
        new Client(
            "demo-client",
            "secret123",
            "Demo",
            true,
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.REFRESH_TOKEN),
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
    refreshTokenIssuer =
        new RefreshTokenIssuer(
            refreshTokenRepository, TOKEN_PEPPER, Duration.ofDays(14), Duration.ofDays(30), clock);

    ClientAuthenticator clientAuthenticator =
        new ClientAuthenticator(clientRepository, new PlainSecretVerifier());
    AuthEventPublisher eventPublisher = publishedEvents::add;

    flow =
        new RefreshTokenFlow(
            clientAuthenticator,
            refreshTokenRepository,
            userRepository,
            accessTokenIssuer,
            refreshTokenIssuer,
            eventPublisher,
            TOKEN_PEPPER,
            clock);
  }

  private TokenRequest refreshRequest(String rawToken) {
    return new TokenRequest(
        "refresh_token", client.clientId(), "secret123", null, null, null, rawToken, null, null);
  }

  @Test
  void rotatesTokenOnSuccessfulUse() {
    IssuedRefreshToken issued =
        refreshTokenIssuer.issueNew(
            client.clientId(), user.id(), Set.of("openid", "profile"), clock.instant());

    TokenResponse response = flow.issueTokens(refreshRequest(issued.rawValue()));

    assertThat(response.refreshToken()).isNotBlank().isNotEqualTo(issued.rawValue());
    assertThat(response.userId()).isEqualTo(user.id());
    assertThat(publishedEvents)
        .singleElement()
        .isInstanceOfSatisfying(
            AuthEvent.TokenIssued.class,
            e -> {
              assertThat(e.clientId()).isEqualTo(client.clientId());
              assertThat(e.userId()).isEqualTo(user.id().toString());
              assertThat(e.grantType()).isEqualTo("refresh_token");
              assertThat(e.jti()).isNotBlank();
            });

    assertThatThrownBy(() -> flow.issueTokens(refreshRequest(issued.rawValue())))
        .isInstanceOf(OAuthException.class);
  }

  @Test
  void reusingRotatedTokenRevokesEntireFamilyAndEmitsReuseDetected() {
    IssuedRefreshToken first =
        refreshTokenIssuer.issueNew(
            client.clientId(), user.id(), Set.of("openid"), clock.instant());
    TokenResponse afterFirstRefresh = flow.issueTokens(refreshRequest(first.rawValue()));
    assertThat(afterFirstRefresh.refreshToken()).isNotBlank();

    assertThatThrownBy(() -> flow.issueTokens(refreshRequest(first.rawValue())))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));

    assertThat(publishedEvents).filteredOn(e -> e instanceof AuthEvent.ReuseDetected).hasSize(1);
    assertThat(refreshTokenRepository.isFamilyFullyRevoked(first.stored().familyId())).isTrue();

    RefreshToken latest =
        refreshTokenRepository
            .findByTokenHashForUpdate(
                com.oauthserver.core.crypto.Hashes.hmacSha256Hex(
                    TOKEN_PEPPER, extractRawTokenFromResponse(afterFirstRefresh)))
            .orElseThrow();
    assertThat(latest.revoked()).isTrue();
  }

  @Test
  void expiredTokenIsRejected() {
    IssuedRefreshToken issued =
        refreshTokenIssuer.issueNew(
            client.clientId(), user.id(), Set.of("openid"), clock.instant());
    Clock later = Clock.offset(clock, Duration.ofDays(15));

    RefreshTokenFlow expiredFlow = flowWithClock(later);
    assertThatThrownBy(() -> expiredFlow.issueTokens(refreshRequest(issued.rawValue())))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
  }

  @Test
  void scopeCannotBeWidenedOnRefresh() {
    IssuedRefreshToken issued =
        refreshTokenIssuer.issueNew(
            client.clientId(), user.id(), Set.of("openid"), clock.instant());
    TokenRequest wider =
        new TokenRequest(
            "refresh_token",
            client.clientId(),
            "secret123",
            null,
            null,
            null,
            issued.rawValue(),
            null,
            "openid profile");

    assertThatThrownBy(() -> flow.issueTokens(wider))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_SCOPE));
  }

  @Test
  void removedClientScopesCannotBeRestoredByRefreshing() {
    IssuedRefreshToken issued =
        refreshTokenIssuer.issueNew(
            client.clientId(), user.id(), Set.of("openid", "profile"), clock.instant());
    clientRepository.save(
        new Client(
            client.clientId(),
            client.clientSecretHash(),
            client.name(),
            true,
            client.redirectUris(),
            client.allowedGrantTypes(),
            Set.of("openid"),
            client.tokenEndpointAuthMethod(),
            client.createdAt(),
            client.updatedAt()));
    assertThatThrownBy(() -> flow.issueTokens(refreshRequest(issued.rawValue())))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_SCOPE));
    assertThat(publishedEvents).isEmpty();
  }

  @Test
  void firstRefreshTokenNeverOutlivesTheFamilyAbsoluteLimit() {
    RefreshTokenIssuer issuer =
        new RefreshTokenIssuer(
            refreshTokenRepository, TOKEN_PEPPER, Duration.ofDays(60), Duration.ofDays(30), clock);
    IssuedRefreshToken issued =
        issuer.issueNew(client.clientId(), user.id(), Set.of("openid"), clock.instant());
    assertThat(issued.stored().expiresAt()).isEqualTo(clock.instant().plus(Duration.ofDays(30)));
  }

  @Test
  void reducedAbsoluteLimitRejectsAnExistingFamilyBeforeIssuingTokens() {
    IssuedRefreshToken issued =
        refreshTokenIssuer.issueNew(
            client.clientId(), user.id(), Set.of("openid"), clock.instant());
    Clock later = Clock.offset(clock, Duration.ofDays(2));
    RefreshTokenIssuer restricted =
        new RefreshTokenIssuer(
            refreshTokenRepository, TOKEN_PEPPER, Duration.ofDays(14), Duration.ofDays(1), later);
    RefreshTokenFlow restrictedFlow =
        new RefreshTokenFlow(
            new ClientAuthenticator(clientRepository, new PlainSecretVerifier()),
            refreshTokenRepository,
            userRepository,
            new AccessTokenIssuer(null, "https://auth.test", Duration.ofMinutes(10), later),
            restricted,
            publishedEvents::add,
            TOKEN_PEPPER,
            later);
    assertThatThrownBy(() -> restrictedFlow.issueTokens(refreshRequest(issued.rawValue())))
        .isInstanceOfSatisfying(
            OAuthException.class,
            ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
    assertThat(publishedEvents).isEmpty();
  }

  private RefreshTokenFlow flowWithClock(Clock otherClock) {
    RefreshTokenIssuer issuerWithClock =
        new RefreshTokenIssuer(
            refreshTokenRepository,
            TOKEN_PEPPER,
            Duration.ofDays(14),
            Duration.ofDays(30),
            otherClock);
    ClientAuthenticator clientAuthenticator =
        new ClientAuthenticator(clientRepository, new PlainSecretVerifier());
    AccessTokenIssuer accessTokenIssuer =
        new AccessTokenIssuer(null, "https://auth.test", Duration.ofMinutes(10), otherClock);
    return new RefreshTokenFlow(
        clientAuthenticator,
        refreshTokenRepository,
        userRepository,
        accessTokenIssuer,
        issuerWithClock,
        publishedEvents::add,
        TOKEN_PEPPER,
        otherClock);
  }

  private String extractRawTokenFromResponse(TokenResponse response) {
    return response.refreshToken();
  }
}
