package com.oauthserver.flows.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.Consent;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.ConsentRepository;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

public final class AuthorizationRequestService {

  private final AuthorizationSessionStore sessionStore;
  private final ClientRepository clientRepository;
  private final ConsentRepository consentRepository;
  private final UserRepository userRepository;
  private final SecretVerifier secretVerifier;
  private final LoginAttemptStore loginAttemptStore;
  private final AuthorizationCodeIssuer codeIssuer;
  private final AuthEventPublisher eventPublisher;
  private final Duration sessionTtl;
  private final Duration consentTtl;
  private final Clock clock;

  private final String dummyPasswordHash;

  public AuthorizationRequestService(
      AuthorizationSessionStore sessionStore,
      ClientRepository clientRepository,
      ConsentRepository consentRepository,
      UserRepository userRepository,
      SecretVerifier secretVerifier,
      LoginAttemptStore loginAttemptStore,
      AuthorizationCodeIssuer codeIssuer,
      AuthEventPublisher eventPublisher,
      Duration sessionTtl,
      Duration consentTtl,
      Clock clock) {
    this.sessionStore = sessionStore;
    this.clientRepository = clientRepository;
    this.consentRepository = consentRepository;
    this.userRepository = userRepository;
    this.secretVerifier = secretVerifier;
    this.loginAttemptStore = loginAttemptStore;
    this.codeIssuer = codeIssuer;
    this.eventPublisher = eventPublisher;
    this.sessionTtl = sessionTtl;
    this.consentTtl = consentTtl;
    this.clock = clock;
    this.dummyPasswordHash = secretVerifier.encode("dummy-password-for-constant-time-login");
  }

  public String startSession(
      String clientId,
      String redirectUri,
      Set<String> requestedScope,
      String state,
      String codeChallenge,
      CodeChallengeMethod codeChallengeMethod,
      String nonce) {
    return startSession(
        clientId,
        redirectUri,
        requestedScope,
        state,
        codeChallenge,
        codeChallengeMethod,
        nonce,
        null);
  }

  public String startSession(
      String clientId,
      String redirectUri,
      Set<String> requestedScope,
      String state,
      String codeChallenge,
      CodeChallengeMethod codeChallengeMethod,
      String nonce,
      String browserBindingHash) {
    return startSession(
        clientId,
        redirectUri,
        requestedScope,
        state,
        codeChallenge,
        codeChallengeMethod,
        nonce,
        browserBindingHash,
        false);
  }

  public String startSession(
      String clientId,
      String redirectUri,
      Set<String> requestedScope,
      String state,
      String codeChallenge,
      CodeChallengeMethod codeChallengeMethod,
      String nonce,
      String browserBindingHash,
      boolean forceConsent) {
    Instant now = clock.instant();
    AuthorizationSession session =
        new AuthorizationSession(
            Hashes.randomToken(),
            clientId,
            redirectUri,
            requestedScope,
            state,
            codeChallenge,
            codeChallengeMethod,
            nonce,
            null,
            null,
            now,
            now.plus(sessionTtl),
            browserBindingHash,
            forceConsent);
    sessionStore.save(session, sessionTtl);
    return session.id();
  }

  public Optional<AuthorizationSession> findSession(String sessionId) {
    return sessionStore
        .findById(sessionId)
        .filter(session -> clock.instant().isBefore(session.expiresAt()));
  }

  public Optional<Client> findClient(AuthorizationSession session) {
    return clientRepository.findByClientId(session.clientId());
  }

  public LoginOutcome authenticate(AuthorizationSession session, String username, String password) {
    if (loginAttemptStore.isLocked(username)) {
      return new LoginOutcome.LockedOut();
    }

    Optional<User> user = userRepository.findByUsername(username);

    String hashToCheck = user.map(User::passwordHash).orElse(dummyPasswordHash);
    boolean passwordMatches = secretVerifier.matches(password, hashToCheck);

    if (user.isEmpty() || !passwordMatches) {
      loginAttemptStore.recordFailure(username);
      eventPublisher.publish(new AuthEvent.LoginFailed(username, clock.instant()));
      return new LoginOutcome.InvalidCredentials();
    }

    consumeSession(session, false);
    loginAttemptStore.reset(username);
    AuthorizationSession authenticated =
        session
            .withAuthenticatedUser(user.get().id(), clock.instant())
            .withId(Hashes.randomToken());
    sessionStore.save(authenticated, remainingTtl(authenticated));
    eventPublisher.publish(
        new AuthEvent.LoginSucceeded(username, user.get().id(), clock.instant()));
    return new LoginOutcome.Success(authenticated);
  }

  private Duration remainingTtl(AuthorizationSession session) {
    Duration remaining = Duration.between(clock.instant(), session.expiresAt());
    return remaining.isNegative() ? Duration.ZERO : remaining;
  }

  public boolean hasRememberedConsent(AuthorizationSession session) {
    if (session.forceConsent()) {
      return false;
    }
    return consentRepository
        .findByUserAndClient(session.userId(), session.clientId())
        .filter(consent -> consent.covers(session.requestedScope(), clock.instant()))
        .isPresent();
  }

  public void rememberConsent(AuthorizationSession session) {
    Instant now = clock.instant();

    consentRepository.save(
        new Consent(
            UUID.randomUUID(),
            session.userId(),
            session.clientId(),
            session.requestedScope(),
            now,
            now.plus(consentTtl)));
    eventPublisher.publish(new AuthEvent.ConsentGranted(session.clientId(), session.userId(), now));
  }

  public void denyConsent(AuthorizationSession session) {
    consumeSession(session, true);
  }

  public AuthorizationDecision approve(AuthorizationSession session) {
    AuthorizationSession consumed = consumeSession(session, true);
    String rawCode = codeIssuer.issue(consumed);
    return new AuthorizationDecision(rawCode, consumed.state());
  }

  private AuthorizationSession consumeSession(
      AuthorizationSession expected, boolean requireAuthentication) {
    AuthorizationSession consumed =
        sessionStore
            .consumeById(expected.id())
            .orElseThrow(AuthorizationRequestService::invalidSession);
    if (!consumed.equals(expected)
        || !clock.instant().isBefore(consumed.expiresAt())
        || (requireAuthentication && !consumed.isAuthenticated())) {
      throw invalidSession();
    }
    return consumed;
  }

  private static OAuthException invalidSession() {
    return new OAuthException(
        OAuthErrorCode.INVALID_REQUEST, "Authorization session expired or already used", false);
  }
}
