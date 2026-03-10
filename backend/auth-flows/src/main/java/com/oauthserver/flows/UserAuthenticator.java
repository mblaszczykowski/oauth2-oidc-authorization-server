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

/**
 * End-user authentication — lockout, the constant-time password check, and the
 * LoginSucceeded/LoginFailed events — with no opinion about WHAT the user is authenticating
 * for. The user-facing counterpart to {@link ClientAuthenticator}, and deliberately its
 * neighbour in this package for that reason.
 * <p>
 * It exists because there is now more than one screen that signs a user in: {@code /login}
 * authenticates for a specific {@code /authorize} session, and the RFC 8628 verification page
 * at {@code /device} authenticates for a device authorization, which has no
 * {@code AuthorizationSession} to write into. Re-implementing the check on the second screen
 * would mean two copies of the dummy-hash defense below, and ADR-0006 is a list of what happens
 * when policy like this is copied instead of shared: the copies diverge, and the one nobody is
 * looking at is where the bug lives.
 * <p>
 * {@code AuthorizationRequestService.authenticate} still has its own copy of this logic and
 * should be reduced to a call into here plus the session write it uniquely needs.
 */
public final class UserAuthenticator {

    private final UserRepository userRepository;
    private final SecretVerifier secretVerifier;
    private final LoginAttemptStore loginAttemptStore;
    private final AuthEventPublisher eventPublisher;
    private final Clock clock;

    /**
     * A dummy hash with a real Argon2id cost. Verifying against it when the user doesn't exist
     * equalizes response time — without this, a missing user returned instantly while an
     * existing one took ~50ms, which is a single-request-readable account-enumeration oracle
     * (the same bug as with client_id, fixed there in {@link ClientAuthenticator}).
     */
    private final String dummyPasswordHash;

    public UserAuthenticator(UserRepository userRepository, SecretVerifier secretVerifier,
                              LoginAttemptStore loginAttemptStore, AuthEventPublisher eventPublisher, Clock clock) {
        this.userRepository = userRepository;
        this.secretVerifier = secretVerifier;
        this.loginAttemptStore = loginAttemptStore;
        this.eventPublisher = eventPublisher;
        this.clock = clock;
        this.dummyPasswordHash = secretVerifier.encode("dummy-password-for-constant-time-login");
    }

    public UserAuthenticationOutcome authenticate(String username, String password) {
        // Normalized before it becomes a lockout key: a form field can be absent, and
        // "attempts for the user called null" is a bucket every anonymous failure shares.
        String subject = username == null ? "" : username;

        if (loginAttemptStore.isLocked(subject)) {
            return new UserAuthenticationOutcome.LockedOut();
        }

        Optional<User> user = userRepository.findByUsername(subject);
        // The hash is ALWAYS computed — even when the user doesn't exist (see dummyPasswordHash).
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
