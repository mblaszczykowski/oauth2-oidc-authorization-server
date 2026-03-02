package com.oauthserver.web.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.pipeline.AuthorizePipelineFactory;
import com.oauthserver.pipeline.AuthorizeRequestContext;
import com.oauthserver.pipeline.AuthorizeRequestHandler;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * RFC 6749 §4.1.1 — GET /authorize. Cała walidacja idzie przez Chain of Responsibility z
 * auth-pipeline; ten kontroler tylko rozpakowuje request, tłumaczy wynik na HTTP i zakłada
 * {@link AuthorizationSession} w Valkey (plan.md §6.2: błąd niezaufanego redirect_uri/client_id
 * NIGDY nie wraca jako redirect — dokładnie to gwarantuje {@code OAuthException.isRedirectable()}).
 */
@RestController
public class AuthorizeController {

    private static final Duration SESSION_TTL = Duration.ofMinutes(10);

    private final AuthorizeRequestHandler pipeline;
    private final AuthorizationSessionStore sessionStore;
    private final Clock clock;

    public AuthorizeController(AuthorizePipelineFactory pipelineFactory, AuthorizationSessionStore sessionStore, Clock clock) {
        this.pipeline = pipelineFactory.build();
        this.sessionStore = sessionStore;
        this.clock = clock;
    }

    @GetMapping("/authorize")
    public ResponseEntity<?> authorize(@RequestParam Map<String, String> params) {
        AuthorizeRequestContext context = new AuthorizeRequestContext(
                params.get("client_id"), params.get("redirect_uri"), params.get("response_type"),
                params.get("scope"), params.get("state"), params.get("code_challenge"),
                params.get("code_challenge_method"), params.get("nonce"));

        try {
            pipeline.handle(context);
        } catch (OAuthException e) {
            if (!e.isRedirectable()) {
                Map<String, String> body = new LinkedHashMap<>();
                body.put("error", e.errorCode().wireValue());
                body.put("error_description", e.getMessage());
                return ResponseEntity.badRequest().body(body);
            }
            return ResponseEntity.status(HttpStatus.FOUND)
                    .location(URI.create(buildErrorRedirect(context.redirectUri(), e, context.state())))
                    .build();
        }

        String sessionId = Hashes.randomToken();
        AuthorizationSession session = new AuthorizationSession(sessionId, context.clientId(), context.redirectUri(),
                context.requestedScope(), context.state(), context.codeChallenge(), context.codeChallengeMethod(),
                context.nonce(), null, clock.instant(), clock.instant().plus(SESSION_TTL));
        sessionStore.save(session, SESSION_TTL);

        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create("/login?session=" + sessionId))
                .build();
    }

    private String buildErrorRedirect(String redirectUri, OAuthException e, String state) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(redirectUri)
                .queryParam("error", e.errorCode().wireValue())
                .queryParam("error_description", e.getMessage());
        if (state != null) {
            builder.queryParam("state", state);
        }
        // .encode() jest konieczne — build().toUriString() bez tego zostawia surowe znaki
        // (spacje, nawiasy) z error_description, co URI.create() odrzuca jako niepoprawne.
        return builder.encode().build().toUriString();
    }
}
