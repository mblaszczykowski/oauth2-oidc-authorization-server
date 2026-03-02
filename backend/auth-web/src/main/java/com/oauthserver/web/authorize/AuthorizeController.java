package com.oauthserver.web.authorize;

import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.pipeline.AuthorizePipelineFactory;
import com.oauthserver.pipeline.AuthorizeRequestContext;
import com.oauthserver.pipeline.AuthorizeRequestHandler;
import com.oauthserver.web.view.RedirectResponses;
import com.oauthserver.web.view.SimplePage;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * RFC 6749 §4.1.1 — GET /authorize. Walidacja idzie przez Chain of Responsibility
 * (auth-pipeline), stan sesji zakłada {@link AuthorizationRequestService} (auth-flows);
 * ten kontroler tylko rozpakowuje request i tłumaczy wynik na HTTP.
 * <p>
 * plan.md §6.2: błąd niezaufanego redirect_uri/client_id NIGDY nie wraca jako redirect —
 * gwarantuje to {@code OAuthException.isRedirectable()}.
 */
@RestController
public class AuthorizeController {

    private final AuthorizeRequestHandler pipeline;
    private final AuthorizationRequestService authorizationRequestService;

    public AuthorizeController(AuthorizePipelineFactory pipelineFactory,
                                AuthorizationRequestService authorizationRequestService) {
        this.pipeline = pipelineFactory.build();
        this.authorizationRequestService = authorizationRequestService;
    }

    @GetMapping("/authorize")
    public ResponseEntity<?> authorize(
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "redirect_uri", required = false) String redirectUri,
            @RequestParam(value = "response_type", required = false) String responseType,
            @RequestParam(value = "scope", required = false) String scope,
            @RequestParam(value = "state", required = false) String state,
            @RequestParam(value = "code_challenge", required = false) String codeChallenge,
            @RequestParam(value = "code_challenge_method", required = false) String codeChallengeMethod,
            @RequestParam(value = "nonce", required = false) String nonce,
            @RequestHeader(value = "Accept", required = false) String accept) {

        AuthorizeRequestContext context = new AuthorizeRequestContext(clientId, redirectUri, responseType,
                scope, state, codeChallenge, codeChallengeMethod, nonce);

        try {
            pipeline.handle(context);
        } catch (OAuthException e) {
            if (!e.isRedirectable()) {
                return nonRedirectableError(e, accept);
            }
            return RedirectResponses.found(context.redirectUri(), Map.of(
                    "error", e.errorCode().wireValue(),
                    "error_description", e.getMessage(),
                    "state", context.state() == null ? "" : context.state()));
        }

        String sessionId = authorizationRequestService.startSession(context.clientId(), context.redirectUri(),
                context.requestedScope(), context.state(), context.codeChallenge(),
                context.codeChallengeMethod(), context.nonce());

        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create("/login?session=" + sessionId))
                .build();
    }

    /**
     * Ta gałąź to jedyny błąd OAuth, który widzi CZŁOWIEK w przeglądarce (nieznany client_id,
     * niedopasowany redirect_uri) — renderujemy stronę, nie surowy JSON. Klient API dostaje
     * JSON, jeśli o niego poprosi.
     */
    private ResponseEntity<?> nonRedirectableError(OAuthException e, String accept) {
        boolean wantsJson = accept != null && accept.contains(MediaType.APPLICATION_JSON_VALUE);
        if (wantsJson) {
            Map<String, String> body = new LinkedHashMap<>();
            body.put("error", e.errorCode().wireValue());
            body.put("error_description", e.getMessage());
            return ResponseEntity.badRequest().body(body);
        }
        return SimplePage.error(HttpStatus.BAD_REQUEST, "Błąd autoryzacji",
                "Nie można kontynuować logowania", e.getMessage());
    }
}
