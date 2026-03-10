package com.oauthserver.web.login;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.Client;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.flows.authorize.LoginOutcome;
import com.oauthserver.web.view.SimplePage;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.util.Optional;

/** Authenticates the user for a SPECIFIC /authorize session (not general SSO — the design
 *  deliberately doesn't model a persistent browser session, to avoid duplicating Spring
 *  Security). The decision belongs to {@link AuthorizationRequestService}; this class is
 *  HTTP-only. */
@RestController
public class LoginController {

    private final AuthorizationRequestService authorizationRequestService;

    public LoginController(AuthorizationRequestService authorizationRequestService) {
        this.authorizationRequestService = authorizationRequestService;
    }

    @GetMapping(value = "/login", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> loginForm(@RequestParam("session") String session, CsrfToken csrfToken) {
        Optional<AuthorizationSession> authzSession = authorizationRequestService.findSession(session);
        if (authzSession.isEmpty()) {
            return SimplePage.sessionExpired();
        }
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML)
                .body(renderForm(session, authzSession.get(), csrfToken, null));
    }

    @PostMapping(value = "/login", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<String> login(@RequestParam("session") String session,
                                         @RequestParam String username,
                                         @RequestParam String password,
                                         CsrfToken csrfToken) {
        // Session validated BEFORE rendering anything — the lockout branch used to render the
        // form with an unverified `session` parameter, which was the only reflected XSS sink
        // in this file.
        Optional<AuthorizationSession> authzSession = authorizationRequestService.findSession(session);
        if (authzSession.isEmpty()) {
            return SimplePage.sessionExpired();
        }

        LoginOutcome outcome = authorizationRequestService.authenticate(authzSession.get(), username, password);
        return switch (outcome) {
            case LoginOutcome.Success ignored -> ResponseEntity.status(HttpStatus.FOUND)
                    .location(URI.create("/consent?session=" + session))
                    .build();
            case LoginOutcome.LockedOut ignored -> ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .contentType(MediaType.TEXT_HTML)
                    .body(renderForm(session, authzSession.get(), csrfToken,
                            "Too many failed sign-in attempts. Please try again in 15 minutes."));
            case LoginOutcome.InvalidCredentials ignored -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .contentType(MediaType.TEXT_HTML)
                    .body(renderForm(session, authzSession.get(), csrfToken, "Incorrect username or password"));
        };
    }

    private String renderForm(String session, AuthorizationSession authzSession, CsrfToken csrfToken, String error) {
        // The client name is untrusted (it comes from the client's own registration, same as
        // on the consent screen) — SimplePage.esc() wraps it below, same discipline as everywhere
        // else in this file.
        String clientName = authorizationRequestService.findClient(authzSession).map(Client::name).orElse(null);
        String subtitle = clientName != null
                ? "Continue to <strong>" + SimplePage.esc(clientName) + "</strong>"
                : "Sign in to continue";
        String errorHtml = error != null ? "<p class=\"error\">" + SimplePage.esc(error) + "</p>" : "";
        String body = """
                <h1>Sign in</h1>
                <p class="subtitle">%s</p>
                %s
                <form method="post" action="/login">
                    <input type="hidden" name="session" value="%s">
                    <input type="hidden" name="%s" value="%s">
                    <label for="username">Username</label>
                    <input id="username" type="text" name="username" autocomplete="username" autofocus required>
                    <label for="password">Password</label>
                    <input id="password" type="password" name="password" autocomplete="current-password" required>
                    <button type="submit">Sign in</button>
                </form>
                """.formatted(subtitle, errorHtml, SimplePage.esc(session),
                        SimplePage.esc(csrfToken.getParameterName()), SimplePage.esc(csrfToken.getToken()));
        return SimplePage.wrap("Sign in", body);
    }
}
