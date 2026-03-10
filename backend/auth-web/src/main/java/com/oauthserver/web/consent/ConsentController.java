package com.oauthserver.web.consent;

import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.Client;
import com.oauthserver.flows.authorize.AuthorizationDecision;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.web.view.RedirectResponses;
import com.oauthserver.web.view.SimplePage;
import org.springframework.beans.factory.annotation.Value;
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
 * RFC 6749 §4.1.1 — the consent screen. The controller only parses the request, delegates the
 * decision to {@link AuthorizationRequestService} (auth-flows), and renders the result; all
 * domain logic — remembering consent, issuing the authorization code, session lifecycle — lives
 * in the domain layer, symmetrically to how /token delegates to TokenGrantStrategy (ADR-0006).
 */
@RestController
public class ConsentController {

    private final AuthorizationRequestService authorizationRequestService;
    private final String issuer;

    public ConsentController(AuthorizationRequestService authorizationRequestService,
                              @Value("${oauth.issuer}") String issuer) {
        this.authorizationRequestService = authorizationRequestService;
        this.issuer = issuer;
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
            return SimplePage.error(HttpStatus.BAD_REQUEST, "Error", "The application is no longer registered",
                    "Contact the provider of the application that redirected you here.");
        }

        // Remembered consent that still covers the requested scope — skip the screen.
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

        // CRITICAL: GET checked this, POST didn't. A CSRF token is issued to anyone who does a
        // GET, so "POST requires CSRF, therefore must already be logged in" was flawed
        // reasoning — you could reach here without logging in, with the only defense being the
        // NOT NULL constraint on user_id in the database.
        if (!authzSession.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/login?session=" + session)).build();
        }

        if (authorizationRequestService.findClient(authzSession).isEmpty()) {
            return SimplePage.error(HttpStatus.BAD_REQUEST, "Error", "The application is no longer registered", null);
        }

        if (!approved) {
            authorizationRequestService.denyConsent(authzSession);
            return RedirectResponses.authorizationResponse(issuer, authzSession.redirectUri(),
                    "error", "access_denied", "state", authzSession.state());
        }

        authorizationRequestService.rememberConsent(authzSession);
        return issueCode(authzSession);
    }

    private ResponseEntity<?> issueCode(AuthorizationSession authzSession) {
        AuthorizationDecision decision = authorizationRequestService.approve(authzSession);
        return RedirectResponses.authorizationResponse(issuer, authzSession.redirectUri(),
                "code", decision.rawCode(), "state", decision.state());
    }

    private String renderForm(String session, Client client, AuthorizationSession authzSession, CsrfToken csrfToken) {
        StringBuilder scopeList = new StringBuilder();
        for (String scope : authzSession.requestedScope()) {
            // esc(): scope comes from the client's registration, i.e. from outside this code.
            scopeList.append("<li>").append(SimplePage.esc(scopeDescription(scope))).append("</li>");
        }
        // The initial is a character out of client.name(), which is just as untrusted as the
        // name itself — esc() below covers it the same way it covers the name.
        String initial = client.name().isBlank() ? "?" : client.name().substring(0, 1).toUpperCase();
        String body = """
                <div class="client-mark">%s</div>
                <h1>%s is requesting access</h1>
                <p class="subtitle">This will let it act on your behalf with the permissions below.</p>
                <ul class="scope-list">%s</ul>
                <form method="post" action="/consent">
                    <input type="hidden" name="session" value="%s">
                    <input type="hidden" name="%s" value="%s">
                    <div class="actions">
                        <button type="submit" name="approved" value="false" class="deny">Deny</button>
                        <button type="submit" name="approved" value="true">Allow</button>
                    </div>
                </form>
                """.formatted(SimplePage.esc(initial), SimplePage.esc(client.name()), scopeList,
                        SimplePage.esc(session), SimplePage.esc(csrfToken.getParameterName()),
                        SimplePage.esc(csrfToken.getToken()));
        return SimplePage.wrap("Consent", body);
    }

    private String scopeDescription(String scope) {
        return switch (scope) {
            case "openid" -> "Confirm your identity";
            case "profile" -> "Basic profile information (username)";
            case "email" -> "Email address";
            case "admin" -> "Administer this server (clients, audit log, signing keys)";
            default -> scope;
        };
    }
}
