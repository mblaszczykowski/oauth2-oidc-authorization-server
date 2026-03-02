package com.oauthserver.web.consent;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.Consent;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.ConsentRepository;
import com.oauthserver.web.config.SimplePage;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

/** RFC 6749 §4.1.1 consent step + zapamiętana zgoda (plan.md §3 "consents", 90 dni). */
@RestController
public class ConsentController {

    private static final Duration CODE_TTL = Duration.ofSeconds(60);
    private static final Duration CONSENT_REMEMBER_TTL = Duration.ofDays(90);

    private final AuthorizationSessionStore sessionStore;
    private final ClientRepository clientRepository;
    private final ConsentRepository consentRepository;
    private final AuthorizationCodeRepository codeRepository;
    private final Clock clock;

    public ConsentController(AuthorizationSessionStore sessionStore, ClientRepository clientRepository,
                              ConsentRepository consentRepository, AuthorizationCodeRepository codeRepository, Clock clock) {
        this.sessionStore = sessionStore;
        this.clientRepository = clientRepository;
        this.consentRepository = consentRepository;
        this.codeRepository = codeRepository;
        this.clock = clock;
    }

    @GetMapping(value = "/consent", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<?> consentForm(@RequestParam("session") String session, CsrfToken csrfToken) {
        Optional<AuthorizationSession> maybeSession = sessionStore.findById(session);
        if (maybeSession.isEmpty()) {
            return ResponseEntity.badRequest().body(SimplePage.wrap("Błąd", "<h1>Sesja wygasła</h1>"));
        }
        AuthorizationSession authzSession = maybeSession.get();
        if (!authzSession.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/login?session=" + session)).build();
        }
        Client client = clientRepository.findByClientId(authzSession.clientId())
                .orElseThrow(() -> new IllegalStateException("Klient zniknął pomiędzy /authorize a /consent"));

        Optional<Consent> remembered = consentRepository.findByUserAndClient(authzSession.userId(), client.clientId());
        if (remembered.isPresent() && remembered.get().covers(authzSession.requestedScope(), clock.instant())) {
            return issueCodeAndRedirect(authzSession, client);
        }

        return ResponseEntity.ok(renderForm(session, client, authzSession, csrfToken));
    }

    @PostMapping(value = "/consent", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<?> decide(@RequestParam("session") String session,
                                     @RequestParam(value = "approved", defaultValue = "false") boolean approved) {
        // Zwykle nieosiągalne (POST wymaga CSRF tokena, więc musiał być wcześniej GET /consent
        // z ważną sesją) — ale przy wyścigu "sesja wygasła między GET a POST" lepiej pokazać
        // tę samą przyjazną stronę błędu niż goły 500 (znalezione przy audycie).
        Optional<AuthorizationSession> maybeSession = sessionStore.findById(session);
        if (maybeSession.isEmpty()) {
            return ResponseEntity.badRequest().body(SimplePage.wrap("Błąd", "<h1>Sesja wygasła</h1>"));
        }
        AuthorizationSession authzSession = maybeSession.get();
        Client client = clientRepository.findByClientId(authzSession.clientId())
                .orElseThrow(() -> new IllegalStateException("Klient zniknął pomiędzy /authorize a /consent"));

        if (!approved) {
            sessionStore.deleteById(session);
            String redirect = UriComponentsBuilder.fromUriString(authzSession.redirectUri())
                    .queryParam("error", "access_denied")
                    .queryParamIfPresent("state", Optional.ofNullable(authzSession.state()))
                    .encode().build().toUriString();
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(redirect)).build();
        }

        consentRepository.save(new Consent(UUID.randomUUID(), authzSession.userId(), client.clientId(),
                authzSession.requestedScope(), clock.instant(), clock.instant().plus(CONSENT_REMEMBER_TTL)));

        return issueCodeAndRedirect(authzSession, client);
    }

    private ResponseEntity<?> issueCodeAndRedirect(AuthorizationSession authzSession, Client client) {
        String rawCode = Hashes.randomToken();
        AuthorizationCode code = new AuthorizationCode(UUID.randomUUID(), Hashes.sha256Hex(rawCode), client.clientId(),
                authzSession.userId(), authzSession.redirectUri(), authzSession.requestedScope(),
                authzSession.codeChallenge(), authzSession.codeChallengeMethod(), authzSession.nonce(),
                false, clock.instant().plus(CODE_TTL), clock.instant());
        codeRepository.save(code);
        sessionStore.deleteById(authzSession.id());

        String redirect = UriComponentsBuilder.fromUriString(authzSession.redirectUri())
                .queryParam("code", rawCode)
                .queryParamIfPresent("state", Optional.ofNullable(authzSession.state()))
                .build().toUriString();
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(redirect)).build();
    }

    private String renderForm(String session, Client client, AuthorizationSession authzSession, CsrfToken csrfToken) {
        StringBuilder scopeList = new StringBuilder();
        for (String scope : authzSession.requestedScope()) {
            scopeList.append("<li>").append(scopeDescription(scope)).append("</li>");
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
                """.formatted(client.name(), scopeList, session, csrfToken.getParameterName(), csrfToken.getToken());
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
