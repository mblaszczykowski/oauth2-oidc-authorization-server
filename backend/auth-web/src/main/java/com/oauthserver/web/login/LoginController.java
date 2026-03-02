package com.oauthserver.web.login;

import com.oauthserver.core.model.AuthorizationSession;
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

/** Uwierzytelnienie usera dla KONKRETNEJ sesji /authorize (nie ogólne SSO — plan celowo
 *  nie modeluje trwałej sesji przeglądarki, żeby uniknąć dublowania Spring Security).
 *  Decyzja należy do {@link AuthorizationRequestService}; tutaj zostaje tylko HTTP. */
@RestController
public class LoginController {

    private final AuthorizationRequestService authorizationRequestService;

    public LoginController(AuthorizationRequestService authorizationRequestService) {
        this.authorizationRequestService = authorizationRequestService;
    }

    @GetMapping(value = "/login", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> loginForm(@RequestParam("session") String session, CsrfToken csrfToken) {
        if (authorizationRequestService.findSession(session).isEmpty()) {
            return SimplePage.sessionExpired();
        }
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML)
                .body(renderForm(session, csrfToken, null));
    }

    @PostMapping(value = "/login", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<String> login(@RequestParam("session") String session,
                                         @RequestParam String username,
                                         @RequestParam String password,
                                         CsrfToken csrfToken) {
        // Sesja walidowana PRZED renderowaniem czegokolwiek — wcześniej gałąź lockoutu
        // renderowała formularz z niezweryfikowanym parametrem `session`, co było jedynym
        // odbiciowym sinkiem XSS w tym pliku.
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
                    .body(renderForm(session, csrfToken,
                            "Zbyt wiele nieudanych prób logowania. Spróbuj ponownie za 15 minut."));
            case LoginOutcome.InvalidCredentials ignored -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .contentType(MediaType.TEXT_HTML)
                    .body(renderForm(session, csrfToken, "Nieprawidłowy login lub hasło"));
        };
    }

    private String renderForm(String session, CsrfToken csrfToken, String error) {
        String errorHtml = error != null ? "<p class=\"error\">" + SimplePage.esc(error) + "</p>" : "";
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
                """.formatted(errorHtml, SimplePage.esc(session),
                        SimplePage.esc(csrfToken.getParameterName()), SimplePage.esc(csrfToken.getToken()));
        return SimplePage.wrap("Logowanie", body);
    }
}
