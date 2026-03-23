package com.oauthserver.flows.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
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

/**
 * The /authorize-side counterpart to {@code TokenGrantStrategy}: the full lifecycle of an
 * authorization request — starting the session, authenticating the user, consent, issuing
 * the code.
 * <p>
 * This exists because /token was nicely layered (Strategy + Template Method + issuers, thin
 * controllers), while /authorize wasn't: the validation pipeline did validation only, leaving
 * session lifecycle, authentication, and consent decisions to live directly in
 * {@code LoginController} and {@code ConsentController} instead of a testable domain layer.
 */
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

    /**
     * A dummy hash with a real Argon2id cost. Verifying against it when the user doesn't
     * exist equalizes response time — without this, a missing user would return instantly
     * while an existing one takes ~50ms, which is a single-request-readable account-enumeration
     * oracle. The same principle applies to {@code ClientAuthenticator.dummyClientSecretHash}.
     */
    private final String dummyPasswordHash;

    public AuthorizationRequestService(AuthorizationSessionStore sessionStore, ClientRepository clientRepository,
                                        ConsentRepository consentRepository, UserRepository userRepository,
                                        SecretVerifier secretVerifier, LoginAttemptStore loginAttemptStore,
                                        AuthorizationCodeIssuer codeIssuer, AuthEventPublisher eventPublisher,
                                        Duration sessionTtl, Duration consentTtl, Clock clock) {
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

    // --- session ---------------------------------------------------------------

    /** Starts a session once /authorize validation has passed, and returns its identifier. */
    public String startSession(String clientId, String redirectUri, Set<String> requestedScope, String state,
                                String codeChallenge, CodeChallengeMethod codeChallengeMethod, String nonce) {
        Instant now = clock.instant();
        AuthorizationSession session = new AuthorizationSession(Hashes.randomToken(), clientId, redirectUri,
                requestedScope, state, codeChallenge, codeChallengeMethod, nonce, null, null,
                now, now.plus(sessionTtl));
        sessionStore.save(session, sessionTtl);
        return session.id();
    }

    public Optional<AuthorizationSession> findSession(String sessionId) {
        return sessionStore.findById(sessionId);
    }

    public Optional<Client> findClient(AuthorizationSession session) {
        return clientRepository.findByClientId(session.clientId());
    }

    // --- login -----------------------------------------------------------

    public LoginOutcome authenticate(AuthorizationSession session, String username, String password) {
        if (loginAttemptStore.isLocked(username)) {
            return new LoginOutcome.LockedOut();
        }

        Optional<User> user = userRepository.findByUsername(username);
        // The hash is ALWAYS computed — even when the user doesn't exist (see dummyPasswordHash).
        String hashToCheck = user.map(User::passwordHash).orElse(dummyPasswordHash);
        boolean passwordMatches = secretVerifier.matches(password, hashToCheck);

        if (user.isEmpty() || !passwordMatches) {
            loginAttemptStore.recordFailure(username);
            eventPublisher.publish(new AuthEvent.LoginFailed(username, clock.instant()));
            return new LoginOutcome.InvalidCredentials();
        }

        loginAttemptStore.reset(username);
        AuthorizationSession authenticated = session.withAuthenticatedUser(user.get().id(), clock.instant());
        sessionStore.save(authenticated, remainingTtl(authenticated));
        eventPublisher.publish(new AuthEvent.LoginSucceeded(username, user.get().id(), clock.instant()));
        return new LoginOutcome.Success(authenticated);
    }

    private Duration remainingTtl(AuthorizationSession session) {
        Duration remaining = Duration.between(clock.instant(), session.expiresAt());
        return remaining.isNegative() ? Duration.ZERO : remaining;
    }

    // --- consent ---------------------------------------------------------------

    public boolean hasRememberedConsent(AuthorizationSession session) {
        return consentRepository.findByUserAndClient(session.userId(), session.clientId())
                .filter(consent -> consent.covers(session.requestedScope(), clock.instant()))
                .isPresent();
    }

    public void rememberConsent(AuthorizationSession session) {
        Instant now = clock.instant();
        // id: the adapter swaps it for the existing one if this (user, client) pair already
        // has a consent — the table has UNIQUE(user_id, client_id), so a blind INSERT of a
        // new UUID would violate it.
        consentRepository.save(new Consent(UUID.randomUUID(), session.userId(), session.clientId(),
                session.requestedScope(), now, now.plus(consentTtl)));
        eventPublisher.publish(new AuthEvent.ConsentGranted(session.clientId(), session.userId(), now));
    }

    public void denyConsent(AuthorizationSession session) {
        sessionStore.deleteById(session.id());
    }

    /** Issues the code and deletes the session — the session is one-time use, just like the code. */
    public AuthorizationDecision approve(AuthorizationSession session) {
        String rawCode = codeIssuer.issue(session);
        sessionStore.deleteById(session.id());
        return new AuthorizationDecision(rawCode, session.state());
    }
}
