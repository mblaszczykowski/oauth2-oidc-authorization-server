package com.oauthserver.web.authorize;

import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.pipeline.AuthorizeRequestContext;
import com.oauthserver.pipeline.AuthorizeRequestHandler;
import com.oauthserver.web.view.RedirectResponses;
import com.oauthserver.web.view.SimplePage;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuthorizeController {

  private final AuthorizeRequestHandler pipeline;
  private final AuthorizationRequestService authorizationRequestService;
  private final String issuer;

  public AuthorizeController(
      AuthorizeRequestHandler pipeline,
      AuthorizationRequestService authorizationRequestService,
      @Value("${oauth.issuer}") String issuer) {
    this.pipeline = pipeline;
    this.authorizationRequestService = authorizationRequestService;
    this.issuer = issuer;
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

    AuthorizeRequestContext context =
        new AuthorizeRequestContext(
            clientId,
            redirectUri,
            responseType,
            scope,
            state,
            codeChallenge,
            codeChallengeMethod,
            nonce);

    try {
      pipeline.handle(context);
    } catch (OAuthException e) {
      if (!e.isRedirectable()) {
        return nonRedirectableError(e, accept);
      }
      Map<String, String> params = new LinkedHashMap<>();
      params.put("error", e.errorCode().wireValue());
      params.put("error_description", e.getMessage());

      if (context.state() != null) {
        params.put("state", context.state());
      }
      return RedirectResponses.authorizationResponse(issuer, context.redirectUri(), params);
    }

    String sessionId =
        authorizationRequestService.startSession(
            context.clientId(),
            context.redirectUri(),
            context.requestedScope(),
            context.state(),
            context.codeChallenge(),
            context.codeChallengeMethod(),
            context.nonce());

    return ResponseEntity.status(HttpStatus.FOUND)
        .location(URI.create("/login?session=" + sessionId))
        .build();
  }

  private ResponseEntity<?> nonRedirectableError(OAuthException e, String accept) {
    boolean wantsJson = accept != null && accept.contains(MediaType.APPLICATION_JSON_VALUE);
    if (wantsJson) {
      Map<String, String> body = new LinkedHashMap<>();
      body.put("error", e.errorCode().wireValue());
      body.put("error_description", e.getMessage());
      return ResponseEntity.badRequest().body(body);
    }
    return SimplePage.error(
        HttpStatus.BAD_REQUEST, "Authorization error", "Cannot continue sign-in", e.getMessage());
  }
}
