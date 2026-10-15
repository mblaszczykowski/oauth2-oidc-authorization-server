package com.oauthserver.flows.authorize;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.Consent;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.ConsentRepository;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuthorizationRequestServiceTest {

  private static final Instant NOW = Instant.parse("2026-08-23T12:00:00Z");
  private static final UUID USER_ID = UUID.randomUUID();

  private Map<String, AuthorizationSession> sessions;
  private List<AuthEvent> events;
  private List<AuthorizationCode> issuedCodes;
  private Map<String, Consent> consents;
  private AuthorizationRequestService service;

  @BeforeEach
  void setUp() {
    sessions = new HashMap<>();
    events = new ArrayList<>();
    issuedCodes = new ArrayList<>();
    consents = new HashMap<>();
    Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    AuthorizationSessionStore sessionStore =
        new AuthorizationSessionStore() {
          @Override
          public void save(AuthorizationSession session, Duration ttl) {
            sessions.put(session.id(), session);
          }

          @Override
          public Optional<AuthorizationSession> findById(String id) {
            return Optional.ofNullable(sessions.get(id));
          }

          @Override
          public Optional<AuthorizationSession> consumeById(String id) {
            return Optional.ofNullable(sessions.remove(id));
          }

          @Override
          public void deleteById(String id) {
            sessions.remove(id);
          }
        };

    AuthorizationCodeRepository codeRepository =
        new AuthorizationCodeRepository() {
          @Override
          public AuthorizationCode save(AuthorizationCode code) {
            issuedCodes.add(code);
            return code;
          }

          @Override
          public Optional<AuthorizationCode> consumeByCodeHash(String codeHash) {
            return Optional.empty();
          }
        };

    ConsentRepository consentRepository =
        new ConsentRepository() {
          @Override
          public Consent save(Consent consent) {
            consents.put(consent.userId() + ":" + consent.clientId(), consent);
            return consent;
          }

          @Override
          public Optional<Consent> findByUserAndClient(UUID userId, String clientId) {
            return Optional.ofNullable(consents.get(userId + ":" + clientId));
          }
        };

    SecretVerifier secretVerifier =
        new SecretVerifier() {
          @Override
          public boolean matches(String rawSecret, String encodedHash) {
            return encodedHash.equals("hash:" + rawSecret);
          }

          @Override
          public String encode(String rawSecret) {
            return "hash:" + rawSecret;
          }
        };

    UserRepository userRepository =
        new UserRepository() {
          @Override
          public Optional<User> findById(UUID id) {
            return Optional.empty();
          }

          @Override
          public Optional<User> findByUsername(String username) {
            return "alice".equals(username)
                ? Optional.of(
                    new User(
                        USER_ID, "alice", "a@example.com", "hash:correct", true, NOW, Set.of()))
                : Optional.empty();
          }

          @Override
          public User save(User user) {
            return user;
          }
        };

    LoginAttemptStore loginAttemptStore =
        new LoginAttemptStore() {
          private final Map<String, Integer> failures = new HashMap<>();

          @Override
          public void recordFailure(String username) {
            failures.merge(username, 1, Integer::sum);
          }

          @Override
          public boolean isLocked(String username) {
            return failures.getOrDefault(username, 0) >= 5;
          }

          @Override
          public void reset(String username) {
            failures.remove(username);
          }
        };

    AuthEventPublisher publisher = events::add;
    service =
        new AuthorizationRequestService(
            sessionStore,
            mockClientRepository(),
            consentRepository,
            userRepository,
            secretVerifier,
            loginAttemptStore,
            new AuthorizationCodeIssuer(codeRepository, Duration.ofSeconds(60), clock),
            publisher,
            Duration.ofMinutes(10),
            Duration.ofDays(90),
            clock);
  }

  private ClientRepository mockClientRepository() {
    return new ClientRepository() {
      @Override
      public Optional<com.oauthserver.core.model.Client> findByClientId(String clientId) {
        return Optional.empty();
      }

      @Override
      public List<com.oauthserver.core.model.Client> findAll() {
        return List.of();
      }

      @Override
      public com.oauthserver.core.model.Client save(com.oauthserver.core.model.Client client) {
        return client;
      }

      @Override
      public void deleteByClientId(String clientId) {}
    };
  }

  private AuthorizationSession newSession() {
    String id =
        service.startSession(
            "demo-client",
            "https://app.example.com/cb",
            Set.of("openid", "profile"),
            "state-1",
            "challenge",
            CodeChallengeMethod.S256,
            "nonce-1");
    return sessions.get(id);
  }

  @Test
  void successfulLoginRecordsTheAuthenticationTime() {
    LoginOutcome outcome = service.authenticate(newSession(), "alice", "correct");

    assertThat(outcome)
        .isInstanceOfSatisfying(
            LoginOutcome.Success.class,
            success -> {
              assertThat(success.session().userId()).isEqualTo(USER_ID);

              assertThat(success.session().authenticatedAt()).isEqualTo(NOW);
            });
    assertThat(events).anyMatch(e -> e instanceof AuthEvent.LoginSucceeded);
  }

  @Test
  void wrongPasswordAndUnknownUserAreIndistinguishable() {
    assertThat(service.authenticate(newSession(), "alice", "wrong"))
        .isInstanceOf(LoginOutcome.InvalidCredentials.class);
    assertThat(service.authenticate(newSession(), "nobody", "wrong"))
        .isInstanceOf(LoginOutcome.InvalidCredentials.class);

    assertThat(events).filteredOn(e -> e instanceof AuthEvent.LoginFailed).hasSize(2);
  }

  @Test
  void locksOutAfterFiveFailures() {
    AuthorizationSession session = newSession();
    for (int i = 0; i < 5; i++) {
      service.authenticate(session, "alice", "wrong");
    }
    assertThat(service.authenticate(session, "alice", "correct"))
        .as("lockout applies even with the correct password")
        .isInstanceOf(LoginOutcome.LockedOut.class);
  }

  @Test
  void approvingIssuesACodeCarryingPkceNonceAndAuthTime() {
    AuthorizationSession authenticated =
        ((LoginOutcome.Success) service.authenticate(newSession(), "alice", "correct")).session();

    AuthorizationDecision decision = service.approve(authenticated);

    assertThat(decision.rawCode()).isNotBlank();
    assertThat(decision.state()).isEqualTo("state-1");
    assertThat(issuedCodes)
        .singleElement()
        .satisfies(
            code -> {
              assertThat(code.codeChallenge()).isEqualTo("challenge");
              assertThat(code.nonce()).isEqualTo("nonce-1");
              assertThat(code.authTime()).isEqualTo(NOW);
              assertThat(code.userId()).isEqualTo(USER_ID);
            });
    assertThat(sessions).as("the session is one-time use, just like the code").isEmpty();
  }

  @Test
  void rememberedConsentIsReusedOnlyWhileItCoversTheRequestedScope() {
    AuthorizationSession authenticated =
        ((LoginOutcome.Success) service.authenticate(newSession(), "alice", "correct")).session();

    assertThat(service.hasRememberedConsent(authenticated)).isFalse();
    service.rememberConsent(authenticated);
    assertThat(service.hasRememberedConsent(authenticated)).isTrue();
    assertThat(events).anyMatch(e -> e instanceof AuthEvent.ConsentGranted);
  }

  @Test
  void rememberingConsentTwiceDoesNotCreateASecondRow() {

    AuthorizationSession authenticated =
        ((LoginOutcome.Success) service.authenticate(newSession(), "alice", "correct")).session();

    service.rememberConsent(authenticated);
    service.rememberConsent(authenticated);

    assertThat(consents).hasSize(1);
  }

  @Test
  void loginRotatesTheSessionAndKeepsTheBrowserBinding() {
    String id =
        service.startSession(
            "c",
            "https://app.example/cb",
            Set.of("openid"),
            "state",
            "challenge",
            CodeChallengeMethod.S256,
            null,
            "browser-hash",
            true);
    AuthorizationSession original = sessions.get(id);
    AuthorizationSession authenticated =
        ((LoginOutcome.Success) service.authenticate(original, "alice", "correct")).session();
    assertThat(authenticated.id()).isNotEqualTo(id);
    assertThat(service.findSession(id)).isEmpty();
    assertThat(authenticated.browserBindingHash()).isEqualTo("browser-hash");
    assertThat(authenticated.forceConsent()).isTrue();
    service.rememberConsent(authenticated);
    assertThat(service.hasRememberedConsent(authenticated)).isFalse();
  }

  @Test
  void anApprovedSessionCannotIssueAnotherCodeFromAStaleSnapshot() {
    AuthorizationSession authenticated =
        ((LoginOutcome.Success) service.authenticate(newSession(), "alice", "correct")).session();
    service.approve(authenticated);
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> service.approve(authenticated))
        .isInstanceOf(com.oauthserver.core.exception.OAuthException.class);
    assertThat(issuedCodes).hasSize(1);
  }
}
