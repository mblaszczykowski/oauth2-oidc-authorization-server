package com.oauthserver.flows;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

public final class UserAuthenticator {

  private final UserRepository userRepository;
  private final SecretVerifier secretVerifier;
  private final LoginAttemptStore loginAttemptStore;
  private final AuthEventPublisher eventPublisher;
  private final Clock clock;

  private final String dummyPasswordHash;

  public UserAuthenticator(
      UserRepository userRepository,
      SecretVerifier secretVerifier,
      LoginAttemptStore loginAttemptStore,
      AuthEventPublisher eventPublisher,
      Clock clock) {
    this.userRepository = userRepository;
    this.secretVerifier = secretVerifier;
    this.loginAttemptStore = loginAttemptStore;
    this.eventPublisher = eventPublisher;
    this.clock = clock;
    this.dummyPasswordHash = secretVerifier.encode("dummy-password-for-constant-time-login");
  }

  public UserAuthenticationOutcome authenticate(String username, String password) {

    String subject = username == null ? "" : username;

    if (loginAttemptStore.isLocked(subject)) {
      return new UserAuthenticationOutcome.LockedOut();
    }

    Optional<User> user = userRepository.findByUsername(subject);

    String hashToCheck = user.map(User::passwordHash).orElse(dummyPasswordHash);
    boolean passwordMatches = secretVerifier.matches(password, hashToCheck);

    if (user.isEmpty() || !passwordMatches) {
      loginAttemptStore.recordFailure(subject);
      eventPublisher.publish(new AuthEvent.LoginFailed(subject, clock.instant()));
      return new UserAuthenticationOutcome.InvalidCredentials();
    }

    loginAttemptStore.reset(subject);
    Instant at = clock.instant();
    eventPublisher.publish(new AuthEvent.LoginSucceeded(subject, user.get().id(), at));
    return new UserAuthenticationOutcome.Authenticated(user.get(), at);
  }
}
