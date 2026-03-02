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
 * Strona /authorize odpowiednika {@code TokenGrantStrategy}: cały cykl życia żądania
 * autoryzacji — założenie sesji, uwierzytelnienie użytkownika, zgoda, wydanie kodu.
 * <p>
 * Powstało dlatego, że /token był ładnie warstwowy (Strategy + Template Method + issuery,
 * kontrolery cienkie), a /authorize nie: {@code auth-pipeline} robił wyłącznie walidację,
 * a cała logika dziedzinowa siedziała w {@code LoginController} i {@code ConsentController}.
 * Wszystkie cztery blokujące błędy z audytu były w tych dwóch plikach. Patrz ADR-0006.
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
     * Dummy hash o realnym koszcie Argon2id. Weryfikacja względem niego, gdy użytkownik nie
     * istnieje, wyrównuje czas odpowiedzi — bez tego brak użytkownika wracał natychmiast,
     * a istniejący po ~50 ms, co jest oracle'em enumeracji kont czytelnym z jednego requestu
     * (ten sam błąd co przy client_id, tam naprawiony przez ujednolicenie komunikatów).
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

    // --- sesja ---------------------------------------------------------------

    /** Zakłada sesję po przejściu walidacji /authorize i zwraca jej identyfikator. */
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

    // --- logowanie -----------------------------------------------------------

    public LoginOutcome authenticate(AuthorizationSession session, String username, String password) {
        if (loginAttemptStore.isLocked(username)) {
            return new LoginOutcome.LockedOut();
        }

        Optional<User> user = userRepository.findByUsername(username);
        // Hash liczony ZAWSZE — także gdy użytkownika nie ma (patrz dummyPasswordHash).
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

    // --- zgoda ---------------------------------------------------------------

    public boolean hasRememberedConsent(AuthorizationSession session) {
        return consentRepository.findByUserAndClient(session.userId(), session.clientId())
                .filter(consent -> consent.covers(session.requestedScope(), clock.instant()))
                .isPresent();
    }

    public void rememberConsent(AuthorizationSession session) {
        Instant now = clock.instant();
        // id: adapter podmieni je na istniejące, jeśli para (user, client) już ma zgodę —
        // tabela ma UNIQUE(user_id, client_id), więc ślepy INSERT nowego UUID kończył się 500.
        consentRepository.save(new Consent(UUID.randomUUID(), session.userId(), session.clientId(),
                session.requestedScope(), now, now.plus(consentTtl)));
        eventPublisher.publish(new AuthEvent.ConsentGranted(session.clientId(), session.userId(), now));
    }

    public void denyConsent(AuthorizationSession session) {
        sessionStore.deleteById(session.id());
    }

    /** Wydaje kod i kasuje sesję — sesja jest jednorazowa, tak jak kod. */
    public AuthorizationDecision approve(AuthorizationSession session) {
        String rawCode = codeIssuer.issue(session);
        sessionStore.deleteById(session.id());
        return new AuthorizationDecision(rawCode, session.state());
    }
}
