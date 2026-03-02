package com.oauthserver.web.login;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.web.config.SimplePage;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.time.Duration;
import java.util.Optional;

/** Uwierzytelnienie usera dla KONKRETNEJ sesji /authorize (nie ogólne SSO — plan.md celowo
 *  nie modeluje trwałej sesji przeglądarki, żeby uniknąć dublowania Spring Security). */
@RestController
public class LoginController {

    private final AuthorizationSessionStore sessionStore;
    private final UserRepository userRepository;
    private final SecretVerifier secretVerifier;
    private final LoginAttemptStore loginAttemptStore;

    public LoginController(AuthorizationSessionStore sessionStore, UserRepository userRepository,
                            SecretVerifier secretVerifier, LoginAttemptStore loginAttemptStore) {
        this.sessionStore = sessionStore;
        this.userRepository = userRepository;
        this.secretVerifier = secretVerifier;
        this.loginAttemptStore = loginAttemptStore;
    }

    @GetMapping(value = "/login", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> loginForm(@RequestParam("session") String session, CsrfToken csrfToken) {
        if (sessionStore.findById(session).isEmpty()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(SimplePage.wrap("Błąd", "<h1>Sesja wygasła</h1><p>Zacznij od nowa od aplikacji klienckiej.</p>"));
        }
        return ResponseEntity.ok(renderForm(session, csrfToken, null));
    }

    @PostMapping(value = "/login", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<?> login(@RequestParam("session") String session, @RequestParam String username,
                                    @RequestParam String password, CsrfToken csrfToken, HttpServletResponse response) {
        if (loginAttemptStore.isLocked(username)) {
            response.setStatus(429);
            return ResponseEntity.status(429).contentType(MediaType.TEXT_HTML)
                    .body(renderForm(session, csrfToken, "Zbyt wiele nieudanych prób logowania. Spróbuj ponownie za 15 minut."));
        }

        Optional<AuthorizationSession> authzSession = sessionStore.findById(session);
        if (authzSession.isEmpty()) {
            return ResponseEntity.badRequest().contentType(MediaType.TEXT_HTML)
                    .body(SimplePage.wrap("Błąd", "<h1>Sesja wygasła</h1>"));
        }

        Optional<User> user = userRepository.findByUsername(username);
        if (user.isEmpty() || !secretVerifier.matches(password, user.get().passwordHash())) {
            loginAttemptStore.recordFailure(username);
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).contentType(MediaType.TEXT_HTML)
                    .body(renderForm(session, csrfToken, "Nieprawidłowy login lub hasło"));
        }
        loginAttemptStore.reset(username);

        AuthorizationSession updated = authzSession.get().withAuthenticatedUser(user.get().id());
        Duration remainingTtl = Duration.between(java.time.Instant.now(), updated.expiresAt());
        sessionStore.save(updated, remainingTtl.isNegative() ? Duration.ZERO : remainingTtl);

        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/consent?session=" + session)).build();
    }

    private String renderForm(String session, CsrfToken csrfToken, String error) {
        String errorHtml = error != null ? "<p class=\"error\">" + error + "</p>" : "";
        String body = """
                <h1>Zaloguj się</h1>
                %s
                <form method="post" action="/login">
                    <input type="hidden" name="session" value="%s">
                    <input type="hidden" name="%s" value="%s">
                    <label>Login</label>
                    <input type="text" name="username" autofocus required>
                    <label>Hasło</label>
                    <input type="password" name="password" required>
                    <button type="submit">Zaloguj</button>
                </form>
                """.formatted(errorHtml, session, csrfToken.getParameterName(), csrfToken.getToken());
        return SimplePage.wrap("Logowanie", body);
    }
}
