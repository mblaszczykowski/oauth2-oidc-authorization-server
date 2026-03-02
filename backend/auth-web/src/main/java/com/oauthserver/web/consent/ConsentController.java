package com.oauthserver.web.consent;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.Client;
import com.oauthserver.flows.authorize.AuthorizationDecision;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.web.view.RedirectResponses;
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

/**
 * RFC 6749 §4.1.1 — ekran zgody. Kontroler wyłącznie parsuje request, deleguje decyzję do
 * {@link AuthorizationRequestService} (auth-flows) i renderuje wynik; cała logika dziedzinowa
 * — pamiętanie zgody, wydanie authorization code, cykl życia sesji — żyje w warstwie domenowej,
 * symetrycznie do tego, jak /token deleguje do TokenGrantStrategy (ADR-0006).
 */
@RestController
public class ConsentController {

    private final AuthorizationRequestService authorizationRequestService;

    public ConsentController(AuthorizationRequestService authorizationRequestService) {
        this.authorizationRequestService = authorizationRequestService;
    }

    @GetMapping(value = "/consent", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<?> consentForm(@RequestParam("session") String session, CsrfToken csrfToken) {
        Optional<AuthorizationSession> maybeSession = authorizationRequestService.findSession(session);
        if (maybeSession.isEmpty()) {
            return SimplePage.sessionExpired();
        }
        AuthorizationSession authzSession = maybeSession.get();
        if (!authzSession.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/login?session=" + session)).build();
        }

        Optional<Client> client = authorizationRequestService.findClient(authzSession);
        if (client.isEmpty()) {
            return SimplePage.error(HttpStatus.BAD_REQUEST, "Błąd", "Aplikacja nie jest już zarejestrowana",
                    "Skontaktuj się z dostawcą aplikacji, która Cię tu przekierowała.");
        }

        // Zgoda zapamiętana i wciąż pokrywająca żądany zakres — pomijamy ekran (plan.md §3).
        if (authorizationRequestService.hasRememberedConsent(authzSession)) {
            return issueCode(authzSession);
        }
        return ResponseEntity.ok(renderForm(session, client.get(), authzSession, csrfToken));
    }

    @PostMapping(value = "/consent", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<?> decide(@RequestParam("session") String session,
                                     @RequestParam(value = "approved", defaultValue = "false") boolean approved) {
        Optional<AuthorizationSession> maybeSession = authorizationRequestService.findSession(session);
        if (maybeSession.isEmpty()) {
            return SimplePage.sessionExpired();
        }
        AuthorizationSession authzSession = maybeSession.get();

        // KRYTYCZNE: GET sprawdzał to, POST nie. Token CSRF jest wydawany każdemu, kto zrobi GET,
        // więc "POST wymaga CSRF, czyli musiał być wcześniej zalogowany" było błędnym rozumowaniem
        // — dało się dojść tu bez logowania i jedyną obroną było NOT NULL na user_id w bazie.
        if (!authzSession.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/login?session=" + session)).build();
        }

        if (authorizationRequestService.findClient(authzSession).isEmpty()) {
            return SimplePage.error(HttpStatus.BAD_REQUEST, "Błąd", "Aplikacja nie jest już zarejestrowana", null);
        }

        if (!approved) {
            authorizationRequestService.denyConsent(authzSession);
            return RedirectResponses.found(authzSession.redirectUri(),
                    "error", "access_denied", "state", authzSession.state());
        }

        authorizationRequestService.rememberConsent(authzSession);
        return issueCode(authzSession);
    }

    private ResponseEntity<?> issueCode(AuthorizationSession authzSession) {
        AuthorizationDecision decision = authorizationRequestService.approve(authzSession);
        return RedirectResponses.found(authzSession.redirectUri(),
                "code", decision.rawCode(), "state", decision.state());
    }

    private String renderForm(String session, Client client, AuthorizationSession authzSession, CsrfToken csrfToken) {
        StringBuilder scopeList = new StringBuilder();
        for (String scope : authzSession.requestedScope()) {
            // esc(): scope pochodzi z rejestracji klienta, czyli spoza tego kodu.
            scopeList.append("<li>").append(SimplePage.esc(scopeDescription(scope))).append("</li>");
        }
        String body = """
                <h1>%s prosi o dostęp</h1>
                <ul class="scope-list">%s</ul>
                <form method="post" action="/consent">
                    <input type="hidden" name="session" value="%s">
                    <input type="hidden" name="%s" value="%s">
                    <div class="actions">
                        <button type="submit" name="approved" value="true">Zezwól</button>
                        <button type="submit" name="approved" value="false" class="deny">Odmów</button>
                    </div>
                </form>
                """.formatted(SimplePage.esc(client.name()), scopeList, SimplePage.esc(session),
                        SimplePage.esc(csrfToken.getParameterName()), SimplePage.esc(csrfToken.getToken()));
        return SimplePage.wrap("Zgoda", body);
    }

    private String scopeDescription(String scope) {
        return switch (scope) {
            case "openid" -> "Potwierdzenie Twojej tożsamości";
            case "profile" -> "Podstawowe dane profilu (nazwa użytkownika)";
            case "email" -> "Adres e-mail";
            default -> scope;
        };
    }
}
